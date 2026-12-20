"""Reject a changed observation even when the local writer updates its evidence hashes."""
import json
from pathlib import Path
import shutil
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'feasibility/qualification'))
from checks import digest, require
from reproduce import reconstruct


def test(work):
    with TemporaryDirectory() as scratch:
        root = Path(scratch)
        retired = root / 'retired'
        retired.mkdir()
        original = reconstruct(work, retired)
        pointer = json.loads((work / 'latest.json').read_bytes())
        source = work / 'runs' / pointer['run']
        folder = root / 'runs' / pointer['run']
        require(not any(p.is_symlink() for p in source.rglob('*')), 'linked evidence')
        shutil.copytree(source, folder)
        target = folder / 'decision.json'
        decision = json.loads(target.read_bytes())
        key = 'clamp_percent/public.json'
        recording = folder / key
        raw = recording.read_bytes()
        forged = raw.replace(b'100,100\\n', b'100,099\\n')
        require(raw != forged, 'fixture changed')
        recording.write_bytes(forged)
        decision['evidence'][key] = digest(forged)
        for section in ('record', 'observed'):
            decision['units']['clamp_percent'][section]['recording_sha256'] = digest(forged)
        target.write_text(json.dumps(decision, sort_keys=True, indent=2) + '\n')
        pointer['digest'] = digest(target.read_bytes())
        (root / 'latest.json').write_text(json.dumps(pointer))
        try:
            reconstruct(root, retired)
        except ValueError as exc:
            require(str(exc) == 'forged recording', 'wrong failure')
        else:
            raise AssertionError('accepted forged recording')
        print('PASS independent observations, refusal after rehash:', original['observed'])


if __name__ == '__main__':
    test(Path(sys.argv[1]))
