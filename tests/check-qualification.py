"""Local control fixtures, never qualification evidence."""
import json
from pathlib import Path
import subprocess
import sys
import time
import sqlite3
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'feasibility' / d) for d in ('qualification', 'self')]
from checks import budget, check_m1, digest
import wire
from authority import Ledger
from checks import LEVELS, evaluate
import workload


class Controls(unittest.TestCase):
    def test_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            def ssl(*args, data=None):
                subprocess.run(['openssl', *args], check=True, input=data, capture_output=True)

            def key(name):
                path = tmp + '/' + name
                ssl('genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', path)
                ssl('pkey', '-in', path, '-pubout', '-out', path + '.pub')
                return path

            reviewer, operator = key('reviewer'), key('operator')
            manifest = b'frozen inputs'
            images = dict(byte_image='a'*64, sequence_image='b'*64)

            attempt, issued, expires = 'new', 1, 10

            def sign(key, role, **fields):
                doc = dict(role=role, release=digest(manifest), attempt=attempt, issued=issued,
                           expires=expires, **fields)
                raw = json.dumps(doc, sort_keys=True, separators=(',', ':')).encode()
                sig = tmp + '/' + digest(raw)
                ssl('dgst', '-sha256', '-sign', key, '-out', sig, data=raw)
                return raw, sig

            approval = sign(reviewer, 'approval', **images)
            observed = dict(proofs=2, byte=256, public=86, fresh=32, overlong_refused=True, controls=22)
            runs = [dict(**images, observed=observed, retired_batch=c*64) for c in 'cd']

            def receipt():
                return sign(operator, 'receipt', approval=digest(approval[0]), runs=runs)

            args = dict(manifest=manifest, attempt='new', now=2, revoked=set(),
                        reviewer=reviewer+'.pub', operator=operator+'.pub', approval=approval,
                        receipt=receipt())
            check_m1(**args)
            raw, sig = args['receipt']
            forged = raw.replace(b'256', b'255')
            for change in [dict(now=10), dict(attempt='next'), dict(manifest=b'changed import'),
                           dict(reviewer=key('other')+'.pub'), dict(reviewer=operator+'.pub'),
                           dict(revoked={digest(approval[0])}), dict(revoked={digest(raw)}),
                           dict(receipt=(forged, sig)), dict(receipt=(raw, tmp+'/absent'))]:
                with self.assertRaises(ValueError):
                    check_m1(**(args | change))
            for field, value in [('retired_batch', 'c'*64), ('byte_image', 'e'*64),
                                 ('observed', observed | dict(proofs=2.0)),
                                 ('observed', observed | dict(controls=21))]:
                runs[1][field] = value
                with self.assertRaises(ValueError):
                    check_m1(**(args | dict(receipt=receipt())))
                runs[1] = dict(**images, observed=observed, retired_batch='d'*64)

            path = Path(tmp) / 'state.db'
            ledger = Ledger(path, reviewer+'.pub', operator+'.pub')
            issued = int(time.time())
            expires = issued + 600
            attempt = ledger.start(manifest)
            approval = sign(reviewer, 'approval', **images)
            ledger.publish(manifest, approval, receipt())
            reopened = Ledger(path, reviewer+'.pub', operator+'.pub')
            self.assertEqual(reopened.read(manifest)['attempt'], attempt)
            reopened.revoke(approval[0])
            with self.assertRaisesRegex(ValueError, 'revoked'):
                ledger.read(manifest)
            attempt = ledger.start(manifest)
            approval = sign(reviewer, 'approval', **images)
            with self.assertRaises(sqlite3.IntegrityError):
                ledger.publish(manifest, approval, receipt())
            with self.assertRaisesRegex(ValueError, 'incomplete'):
                ledger.read(manifest)
            for run, char in zip(runs, 'ef'):
                run['retired_batch'] = char*64
            ledger.publish(manifest, approval, receipt())
            self.assertEqual(ledger.read(manifest)['attempt'], attempt)
            ledger.start(manifest)
            with self.assertRaisesRegex(ValueError, 'incomplete'):
                ledger.read(manifest)

    def test_policy(self):
        facts = {k: True for level in LEVELS for k in level}
        for level, names in enumerate(LEVELS):
            self.assertTrue(evaluate(level, facts)['passed'])
            for name in names:
                result = evaluate(5, facts | {name: False})
                self.assertEqual(result['missing'], [name])
                self.assertFalse(result['passed'])
        facts['termination'] = False
        self.assertTrue(evaluate(4, facts)['passed'])
        self.assertFalse(evaluate(5, facts)['passed'])

    def test_graph_faults(self):
        def graph(value):
            return dict(feature_id='x', configuration='x', incomplete=False, units={
                'caller': dict(digest='a', dependencies=['leaf']),
                'leaf': dict(digest=value, dependencies=[])})
        old, current = graph('1'), graph('2')
        delta = workload.ORACLE['invalidation'](old, current)
        for key, values in [('changed', []), ('invalidated', ['leaf'])]:
            raw = json.dumps(dict(plan=dict(invalidation=delta | {key: values}))).encode()
            result = (0, raw, b'')
            with self.assertRaisesRegex(ValueError, 'graph oracle'):
                workload.compare(old, current, result, result)

    def test_workload(self):
        classes = sorted(workload.CLASSES)
        rows = [dict(package=str(i%3), before=str(i), after=str(i+1), real=True,
                     date=f'2026-01-{i%15+1:02}', held_out=i < 20,
                     **{'class': classes[i%len(classes)]}) for i in range(100)]
        workload.corpus(rows)
        for field, value in [('held_out', False), ('package', 'x'), ('date', '2026-01-01'),
                             ('class', 'changed'), ('real', False)]:
            with self.assertRaises(ValueError):
                workload.corpus([row | {field: value} for row in rows])
        with self.assertRaises(ValueError):
            workload.corpus(rows[:-1] + rows[:1])

    def test_budget(self):
        ms = 10**6
        pair = (100*ms, 110*ms, 1, 1+64*1024**2)
        def evaluate(rows):
            return budget(rows, 200*ms, True)
        self.assertEqual(evaluate([pair]*100)['median_delta_ns'], 10*ms)
        for count, time, peak, error in [(0, 0, 0, 'insufficient'), (1, 201, 1, 'deadline'),
                (1, 100, pair[3]+1, 'memory'), (50, 50, 1, 'MAD'), (6, 121, 1, 'latency'),
                (100, 111, 1, 'latency'), (5, 150, 1, 'throughput')]:
            rows = [pair]*(100-count) + [(pair[0], time*ms, 1, peak)]*count
            with self.assertRaisesRegex(ValueError, error):
                evaluate(rows if count else rows[:-1])

    def test_wire(self):
        with tempfile.TemporaryDirectory() as tmp:
            worker = Path(tmp) / 'worker'
            source = '''#!/usr/bin/env python3
import sys
b = sys.stdin.buffer.read()
if len(b)%128: sys.exit(2)
sys.stdout.buffer.write(bytes(b[i:i+64]!=b[i+64:i+128] for i in range(0,len(b),128)))
'''
            worker.write_text(source)
            worker.chmod(0o700)
            self.assertEqual(wire.check(worker, b'test')['position_values'], 16384)
            worker.write_text(source.replace('b[i:i+64]!=', '(b[i+64] != 17 or b[i]!=0) and b[i:i+64]!='))
            with self.assertRaisesRegex(ValueError, '65536 input bytes'):
                wire.check(worker, b'test')


if __name__ == '__main__':
    unittest.main()
