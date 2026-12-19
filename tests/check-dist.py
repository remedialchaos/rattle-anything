"""Exercise the distribution CLI with real Git and a stand-in for Cargo."""

import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / 'release/dist.py'


def check(tmp):
    repo = tmp / 'repo'
    env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
    env.update(PATH=f"{tmp}:{env['PATH']}", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_CONFIG_NOSYSTEM='1', GIT_ALLOW_PROTOCOL='file')

    def run(*args, cwd=repo, refuse=False):
        result = subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True)
        if (result.returncode != 0) != refuse:
            raise AssertionError((args, result.returncode, result.stdout, result.stderr))
        return (result.stderr if refuse else result.stdout).strip()

    def dist(*args, **kwargs):
        return run(sys.executable, '-I', '-B', DIST, *args, **kwargs)

    run('git', 'clone', '-q', '--no-hardlinks', '--template=', ROOT, repo, cwd=tmp)
    head = run('git', 'rev-parse', 'HEAD')
    bundle = tmp / 'first.bundle'
    second = tmp / 'second.bundle'
    report = dist('pack', bundle)
    digest = hashlib.sha256(bundle.read_bytes()).hexdigest()
    assert report == f'SHA256 {digest}\nHEAD {head}'
    assert run('git', 'bundle', 'list-heads', bundle) == f'{head} HEAD'
    run('git', 'repack', '-adf')
    assert dist('pack', second) == report
    assert second.read_bytes() == bundle.read_bytes()

    second.write_bytes(b'unrelated')
    dist('pack', second, refuse=True)
    assert second.read_bytes() == b'unrelated'
    dirty = tmp / 'dirty.bundle'
    stray = repo / 'untracked.txt'
    stray.write_text('untracked')
    dist('pack', dirty, refuse=True)
    assert not dirty.exists()
    stray.unlink()
    (repo / 'README.md').write_text('dirty')
    dist('pack', dirty, refuse=True)
    assert not dirty.exists()

    cargo = tmp / 'cargo'
    cargo.write_text('''#!/bin/sh
set -eu
test "$PWD" = "$EXPECTED/source"
test "$#" = 6 && test "$*" = "build --offline --locked --release --target-dir $EXPECTED/target" || exit 1
mkdir -p "$6/release"
touch "$6/release/rattle-anything"
chmod +x "$6/release/rattle-anything"
''')
    cargo.chmod(0o700)
    prefix = tmp / 'private prefix'
    env['EXPECTED'] = str(prefix)
    install = ('install', bundle, '--prefix', prefix)
    assert '--sha256' in dist(*install, refuse=True)
    assert 'SHA256 mismatch' in dist(*install, '--sha256', '0' * 64, refuse=True)
    assert not prefix.exists()
    dist('install', bundle, '--prefix', 'relative', '--sha256', digest, refuse=True)
    occupied = tmp / 'occupied'
    occupied.mkdir()
    dist('install', bundle, '--prefix', occupied, '--sha256', digest, refuse=True)
    assert not list(occupied.iterdir())

    dist(*install, '--sha256', digest)
    source = prefix / 'source'
    link = prefix / 'bin/rattle-anything'
    assert link.is_symlink() and link.samefile(prefix / 'target/release/rattle-anything')
    assert run('git', 'rev-list', 'HEAD', cwd=source) == run('git', 'rev-list', 'HEAD')
    assert run('git', 'rev-parse', '--abbrev-ref', 'HEAD', cwd=source) == 'HEAD'
    assert not run('git', 'status', '--porcelain', cwd=source)
    run('git', 'fsck', '--full', cwd=source)


with tempfile.TemporaryDirectory() as directory:
    check(Path(directory).resolve())
print('distribution checks passed (stub Cargo)')
