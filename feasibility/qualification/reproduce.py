"""Re-observe fixed M1 candidates. Never sign or execute an image selected by a report."""
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from checks import digest, require
from record import COMPILER
from replay import compare, record

IMAGES = {
    'clamp_percent': '7a9f294ddea00e56add7acd2a28ab590063e079b4c3e89ee1ccc00f6f6e72eed',
    'count_nonzero': 'b1d5ef45ca2cf3785ba4322241506898d1d24a8d25c1f231b6b4943eef7088f8',
}
COMMON = {'omitted-function', 'proof-skipped', 'redirected-driver', 'wrong-binary'}
CONTROLS = {
    'clamp_percent': COMMON | {'changed-contract', 'duplicate-row', 'import-drift', 'missing-row',
                               'proved-wrong-policy', 'wrong-cap', 'wrong-model', 'wrong-row'},
    'count_nonzero': COMMON | {'constant-measure', 'length 4097', 'length 4098', 'no-conservation',
                               'partial-bounds', 'threshold'},
}


def reconstruct(work, retired):
    pointer = json.loads((work / 'latest.json').read_bytes())
    require(len(pointer['run']) == 32 and all(c in '0123456789abcdef' for c in pointer['run']), 'run id')
    folder = work / 'runs' / pointer['run']
    raw = (folder / 'decision.json').read_bytes()
    require(digest(raw) == pointer['digest'], 'incomplete or changed')
    decision = json.loads(raw)
    require(decision['run'] == pointer['run'] and decision['compiler_sha256'] == COMPILER
            and decision['status'] == 'pass' and decision['controls_requested'] is True
            and set(decision['units']) == set(IMAGES), 'incomplete decision')
    observations = {}
    for name, pin in IMAGES.items():
        unit = decision['units'][name]
        require(unit['proof'] == unit['replay'] == unit['control_status'] == 'pass'
                and set(unit['controls']) == CONTROLS[name], 'missing control or verdict')
        for action, stage in zip((unit['builds'][0], unit['builds'][-1]), ('baseline', 'restored')):
            require(action['name'] == stage and action['exit'] == 0 and action['verdict_sha256'] == pin
                    and action['theorem_sha256'], 'unapproved verdict')
        image = (folder / name / 'candidate').read_bytes()
        require(digest(image) == pin, 'wrong candidate')
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            binary = root / 'candidate'
            binary.write_bytes(image)
            binary.chmod(0o500)
            record(name, root)
            expected = json.loads((root / 'public.json').read_bytes())
            # Rebuilt Rust binaries can embed a different tool path. Compare
            # the case bytes independently, never execute the submitted reference.
            expected['reference_sha256'] = digest((folder / name / 'reference').read_bytes())
            submitted = (folder / name / 'public.json').read_bytes()
            require(submitted == (json.dumps(expected, sort_keys=True) + '\n').encode(),
                    'forged recording')
            for section in ('record', 'observed'):
                require(unit[section]['recording_sha256'] == digest(submitted) and
                        unit[section]['reference_sha256'] == expected['reference_sha256'],
                        'recording identity')
            obs = compare(name, root, binary, pin, retired=retired)
            for key in ('binary_sha256', 'source_sha256', 'public_cases', 'private_cases', 'rejection_cases'):
                require(unit['observed'][key] == obs[key], 'forged observation: ' + key)
            observations[name] = obs
    byte, seq = observations.values()
    return dict(byte_image=byte['binary_sha256'], sequence_image=seq['binary_sha256'],
                retired_batch=seq['private_sha256'], observed=dict(proofs=len(observations),
                byte=byte['public_cases'], public=seq['public_cases'], fresh=seq['private_cases'],
                overlong_refused=seq['rejection_cases'] == 1, controls=sum(map(len, CONTROLS.values()))))


def pair(a, b, retired):
    require(not a.samefile(b), 'same workspace')
    retired.mkdir(mode=0o700, exist_ok=True)
    decisions = []
    for work in (a, b):
        pointer = json.loads((work / 'latest.json').read_bytes())
        require(len(pointer['run']) == 32 and all(c in '0123456789abcdef' for c in pointer['run']), 'run id')
        decisions.append(json.loads((work / 'runs' / pointer['run'] / 'decision.json').read_bytes()))
    left, right = decisions
    require(left['run'] != right['run'] and all(left[k] == right[k] for k in
            ('revision', 'upstream', 'compiler_sha256', 'inputs', 'policy', 'rustc', 'rust_flags')),
            'different inputs or repeated run')
    require(left['units']['count_nonzero']['observed']['private_sha256'] !=
            right['units']['count_nonzero']['observed']['private_sha256'], 'reused original holdout')
    runs = [reconstruct(work, retired) for work in (a, b)]
    require(runs[0]['retired_batch'] != runs[1]['retired_batch'], 'reused holdout')
    return runs


if __name__ == '__main__':
    if len(sys.argv) != 4:
        sys.exit('usage: reproduce.py WORK_A WORK_B RETIRED')
    print(json.dumps(pair(*map(Path, sys.argv[1:]))))
