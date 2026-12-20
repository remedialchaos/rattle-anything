"""Exercise doctor through a symlinked launcher with decoys on PATH."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

PINS = {
    'rattle-difference': 'f417feb516b7b0877a7590ce0ce5a883e9be6779d1e57d6e1e5da497ba4df921',
    'rattle-budget': '4e28422bf6e55ecb71a27c2825bf976fff87e9b247ff042d281240b067c133ad',
}


def check(root, source, required):
    real = root / 'real'
    real.mkdir()
    cli = root / 'launcher'
    cli.symlink_to(shutil.copy2(source, real / 'rattle-anything'))
    for name in PINS:
        shutil.copy2('/bin/false', root / name)
    env = dict(os.environ, PATH=f"{root}:{os.environ['PATH']}", HOME=str(root))
    env.pop('RATTLE_ANYTHING_DATA_DIR', None)
    env.pop('XDG_CACHE_HOME', None)
    env.setdefault('RUSTUP_HOME', str(Path.home() / '.rustup'))

    def run(*args):
        return subprocess.check_output([cli, 'doctor', *args], cwd=root, env=env, text=True)

    baseline = json.loads(run('--json'))
    assert baseline['schema'] == 'rattle-anything/doctor-v1'
    assert baseline['checks'] == {
        'git': True, 'python3>=3.11': True, 'helper-assets': True, 'rustc-edition-2024': True,
        'bazel-on-PATH': bool(shutil.which('bazel', path=env['PATH'])), '--tree-upstream-root': False,
        'pinned-HEAD': False, 'clean-tree': False, 'rattle/build/rattle': False,
    }, baseline
    assert baseline['status'] == 'missing-toolchain'
    assert baseline['analysis_ready'] and baseline['source_ready'] and not baseline['verified_ready']

    def expect(diff='missing', budget='missing', actual=None):
        raw = run('--json')
        assert '/' not in raw.replace('rattle/build/rattle', '').replace(baseline['schema'], '')
        data = json.loads(raw)
        for key in ('checks', 'status', 'analysis_ready', 'source_ready', 'verified_ready',
                    'pin', 'schema', 'note', 'assets_source', 'assets_bundle'):
            assert data[key] == baseline[key], data
        ready = diff == budget == 'ok'
        assert data['workers_ready'] is ready and data['workers'].keys() == PINS.keys()
        lines = [f'Workers: ready={str(ready).lower()}']
        for (name, pin), state in zip(PINS.items(), (diff, budget)):
            lines.append(f'{state} {name}')
            msg = None
            if state == 'missing':
                msg = f'Install pinned {name} beside rattle-anything using install.sh or pass --engine rust'
            elif state == 'mismatch':
                msg = (f'Replace non-regular, non-executable, or tampered {name} '
                       f'with pinned verdict {pin[:8]} or pass --engine rust')
            if msg:
                lines.append('  remediation: ' + msg)
            assert data['workers'][name] == dict(status=state, expected_sha256=pin,
                actual_sha256=pin if state == 'ok' else actual if state == 'mismatch' else None,
                remediation=msg), data
        assert run().splitlines()[-len(lines):] == lines

    expect()
    diff, budget = (real / name for name in PINS)
    diff.write_bytes(b'untrusted')
    diff.chmod(0o755)
    expect('mismatch', actual=hashlib.sha256(b'untrusted').hexdigest())
    diff.chmod(0o644)
    expect('mismatch')
    diff.unlink()
    diff.symlink_to(root / diff.name)
    expect('mismatch')
    (root / diff.name).unlink()
    expect('mismatch')
    diff.unlink()
    diff.mkdir()
    expect('mismatch')
    diff.rmdir()
    if not required and not all((source.parent / name).exists() for name in PINS):
        print('NOT RUN: real worker pair (pass --require-worker)')
        return
    shutil.copy2(source.parent / diff.name, diff)
    expect('ok')
    shutil.copy2(source.parent / budget.name, budget)
    expect('ok', 'ok')
    budget.chmod(0o644)
    expect('ok', 'mismatch')
    budget.chmod(0o755)
    with budget.open('r+b') as f:
        byte = f.read(1)[0]
        f.seek(0)
        f.write(bytes([byte ^ 1]))
    expect('ok', 'mismatch', hashlib.sha256(budget.read_bytes()).hexdigest())
    budget.unlink()
    budget.symlink_to(source.parent / budget.name)
    expect('ok', 'mismatch')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('cli', type=Path)
    parser.add_argument('--require-worker', action='store_true')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        check(Path(tmp), args.cli.resolve(), args.require_worker)
    print('PASS doctor workers')
