"""Rehearse approval, reconstruction and revocation on two real local M1 outputs."""
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'feasibility/qualification'))
from authority import Ledger
from checks import digest, require
from reproduce import IMAGES, pair


def run(a, b, tombstones):
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        def openssl(*args, data=None):
            return subprocess.check_output(['/usr/bin/openssl', *args], input=data, timeout=10, env={})

        for role in ('approval', 'receipt'):
            openssl('genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', root / role)
            openssl('pkey', '-in', root / role, '-pubout', '-out', root / (role + '.pub'))
        db = root / 'ledger'
        keys = root / 'approval.pub', root / 'receipt.pub'
        ledger = Ledger(db, *keys)
        manifest = json.dumps(dict(scope='test-only', promotion='blocked', images=IMAGES,
                                   evidence=[digest((d / 'latest.json').read_bytes()) for d in (a, b)]),
                              sort_keys=True).encode()

        def issue(role, **fields):
            now = int(time.time())
            doc = dict(attempt=attempt, role=role, issued=now, expires=now+300,
                       release=digest(manifest), **fields)
            data = json.dumps(doc, sort_keys=True, separators=(',', ':')).encode()
            signature = root / digest(data)
            signature.write_bytes(openssl('dgst', '-sha256', '-sign', root / role, data=data))
            return data, signature

        for generation in range(2):
            attempt = ledger.start(manifest)
            approval = issue('approval', byte_image=IMAGES['clamp_percent'],
                             sequence_image=IMAGES['count_nonzero'])
            runs = pair(a, b, tombstones)
            receipt = issue('receipt', approval=digest(approval[0]), runs=runs)
            ledger.publish(manifest, approval, receipt)
            reader = Ledger(db, *keys)
            require(reader.read(manifest)['runs'] == runs, 'reconstruction')
            reader.revoke(approval[0])
            try:
                ledger.read(manifest)
            except ValueError as exc:
                require(str(exc) == 'revoked', 'wrong refusal')
            else:
                raise AssertionError('revoked decision accepted')
            print('PASS throwaway receipt', generation, runs[0]['observed'])


if __name__ == '__main__':
    run(*map(Path, sys.argv[1:]))
