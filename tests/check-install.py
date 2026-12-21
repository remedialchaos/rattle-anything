"""Exercise the real release installer with disposable prefixes and a shared build cache."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

import yaml

ROOT = Path(__file__).resolve().parents[1]
INSTALL = ROOT / 'scripts/install.sh'
DIFF, BUDGET = 'rattle-difference', 'rattle-budget'


def workflow():
    subprocess.run(['bash', '-n', INSTALL], check=True)
    text = (ROOT / '.github/workflows/ci.yml').read_text()
    ci = yaml.safe_load(text)
    assert ci['on'] == {'push': {'branches': ['main']}, 'pull_request': None}
    assert ci['permissions'] == {'contents': 'read'}
    assert '\nconcurrency:\n' in text and ci['concurrency'] == {
        'group': 'ci-${{ github.workflow }}-${{ github.ref }}', 'cancel-in-progress': True}
    job = ci['jobs']['linux']
    assert job['runs-on'] == 'ubuntu-24.04' and job['timeout-minutes'] == 30
    actions = {}
    for step in job['steps']:
        if 'uses' in step:
            name, sha = step['uses'].split('@')
            assert re.fullmatch('[0-9a-f]{40}', sha)
            actions[name] = step.get('with', {})
    assert set(actions) == {'actions/checkout', 'dtolnay/rust-toolchain', 'Swatinem/rust-cache'}
    assert actions['actions/checkout']['fetch-depth'] == 0
    assert actions['actions/checkout']['persist-credentials'] is False
    paths = set(re.findall(r'tests/check-[\w-]+\.py|scripts/install\.sh', text))
    assert {'scripts/install.sh', 'tests/check-doctor-workers.py', 'tests/check-install.py'} <= paths
    for path in paths:
        assert (ROOT / path).is_file(), path


def snapshot(prefix, staging_parent=None):
    def entry(p):
        st = p.lstat()
        data = None
        if p.is_symlink():
            data = p.readlink()
        elif p.is_file():
            with p.open('rb') as stream:
                data = hashlib.file_digest(stream, 'sha256').digest()
        # Creating and cleaning a private stage changes only its parent's mtime.
        return st.st_ino, st.st_mode, None if p == staging_parent else st.st_mtime_ns, data
    if not os.path.lexists(prefix):
        return None
    paths = [prefix] if prefix.is_symlink() else [prefix, *prefix.rglob('*')]
    return {p: entry(p) for p in paths}


def check(tmp, workers, offline):
    target = Path(os.environ.get('CARGO_TARGET_DIR', tmp / 'target')).absolute()
    env = dict(os.environ, CARGO_TARGET_DIR=os.path.relpath(target, tmp),
               RATTLE_ANYTHING_DATA_DIR=str(tmp / 'poison'), PYTHONPATH=str(tmp))
    (tmp / 'sitecustomize.py').write_text('raise SystemExit(23)\n')
    prefix = tmp / 'private prefix'
    bin_dir = prefix / 'bin'
    cli = bin_dir / 'rattle-anything'
    diff, budget = bin_dir / DIFF, bin_dir / BUDGET
    sentinel = bin_dir / 'keep-me'

    def run(dest, *flags, fail=False, staging_parent=None, **extra):
        before = snapshot(dest, staging_parent) if fail else None
        cmd = [INSTALL, '--prefix', dest.name + '///', *flags]
        if offline:
            cmd.append('--offline')
        p = subprocess.run(cmd, cwd=tmp, env={**env, **extra}, capture_output=True, text=True)
        if fail:
            assert p.returncode != 0 and snapshot(dest, staging_parent) == before, (cmd, p)
            return p
        assert p.returncode == 0, (cmd, p.stdout, p.stderr)
        return dict(line.split('=', 1) for line in p.stdout.splitlines())

    def install(action, ready, *flags, first=False):
        out = run(prefix, *flags)
        assert out == dict(prefix=str(prefix), cli_action='installed' if first else 'replaced',
                          workers_action=action, workers_ready=str(ready).lower(), smoke='pass',
                          assets_status='installed' if first else 'already_installed',
                          bundle_id=out['bundle_id']), out
        assert prefix.stat().st_mode & 0o777 == 0o700 and sentinel.read_bytes() == b'keep'
        data = json.loads(subprocess.check_output([cli, 'assets', 'verify', '--json'],
                          cwd=tmp, env={'PATH': '/usr/bin:/bin'}))
        assert data['files'] == 78 and data['bundle_id'] == out['bundle_id']
        assert data['source'] == 'installed'
        return Path(data['path'])

    absent = tmp / 'missing'
    assert run(absent, '--workers-dir', '.', '--no-workers', fail=True).returncode == 2
    run(absent, fail=True)
    run(absent, '--no-workers', '--offline', fail=True, CARGO_HOME=str(tmp / 'empty'))
    prefix.mkdir(mode=0o700)
    bin_dir.mkdir()
    sentinel.write_bytes(b'keep')
    outside = tmp / 'outside'
    outside.mkdir()
    share = prefix / 'share'
    share.symlink_to(outside)
    run(prefix, '--no-workers', fail=True)
    assert not list(outside.iterdir())
    share.unlink()
    cli.mkdir()
    run(prefix, '--no-workers', fail=True)
    cli.rmdir()
    bundle = install('none', False, '--no-workers', first=True)
    install('none', False, '--no-workers')
    diff.write_bytes(b'invalid')
    diff.chmod(0o755)
    run(prefix, '--no-workers', fail=True)
    diff.unlink()
    diff.symlink_to(cli)
    run(prefix, '--no-workers', fail=True)
    diff.unlink()

    triple = re.search(r'^host: (.+)$', subprocess.check_output(['rustc', '-vV'], text=True), re.M)[1]
    reused = tmp / 'reused'
    stale = reused / 'release/rattle-anything'
    stale.parent.mkdir(parents=True)
    stale.write_bytes(b'stale')
    stale.chmod(0o755)
    out = run(absent, '--target-dir', reused.name, '--no-workers', '--skip-smoke', CARGO_BUILD_TARGET=triple)
    assert out['smoke'] == 'skipped' and stale.read_bytes() == b'stale'
    assert (absent / 'bin/rattle-anything').read_bytes() == (reused / triple / 'release/rattle-anything').read_bytes()

    if workers:
        pair = tmp / 'pair'
        pair.mkdir()
        for name in (DIFF, BUDGET):
            src = workers / name
            assert not src.is_symlink() and src.is_file() and os.access(src, os.X_OK)
            shutil.copy2(src, pair / name)
        with (pair / DIFF).open('r+b') as f:
            byte = f.read(1)[0]
            f.seek(0)
            f.write(bytes([byte ^ 1]))
        run(prefix, '--workers-dir', pair.name, fail=True)
        shutil.copy2(workers / DIFF, pair / DIFF)
        (pair / BUDGET).unlink()
        (pair / BUDGET).symlink_to(workers / BUDGET)
        run(prefix, '--workers-dir', pair.name, fail=True)
        referent = outside / 'keep'
        referent.write_bytes(b'outside')
        budget.symlink_to(referent)
        install('replaced', True, '--workers-dir', workers)
        assert referent.read_bytes() == b'outside' and not budget.is_symlink()
        saved = snapshot(diff), snapshot(budget)
        install('reused', True)
        install('preserved', True, '--no-workers')
        assert saved == (snapshot(diff), snapshot(budget))
        budget.unlink()
        run(prefix, fail=True)
        install('preserved-partial', False, '--no-workers')
        assert saved[0] == snapshot(diff) and not os.path.lexists(budget)
        diff.unlink()
        install('installed', True, '--workers-dir', workers)
    else:
        print('NOT RUN: real worker installs (pass --workers-dir DIR)')

    cli.write_bytes(b'previous CLI')
    manifest = bundle / 'bundle-manifest.json'
    manifest.chmod(0o600)
    manifest.write_bytes(b'corrupt')
    failed = run(prefix, '--no-workers', fail=True, staging_parent=bin_dir)
    assert 'failed verification' in failed.stderr, failed


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--workers-dir', type=Path)
    parser.add_argument('--offline', action='store_true')
    args = parser.parse_args()
    workflow()
    with tempfile.TemporaryDirectory() as temp:
        check(Path(temp), args.workers_dir and args.workers_dir.absolute(), args.offline)
    print('PASS workflow and installer')
