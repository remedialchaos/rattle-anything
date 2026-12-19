"""Pack reviewed first-party history, or build it under a fresh private prefix."""

import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile


def git(*args, cwd=None, data=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
    env.update(GIT_ALLOW_PROTOCOL='file', GIT_NO_REPLACE_OBJECTS='1',
               GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull)
    return subprocess.run(['git', *args], cwd=cwd, env=env, input=data,
                          stdout=subprocess.PIPE, check=True).stdout


def pack(output):
    if git('rev-parse', '--show-prefix') != b'\n' or git(
            'status', '--porcelain', '--untracked-files=all', '--ignore-submodules=none'):
        raise SystemExit('pack requires a clean repository root')
    if git('rev-parse', '--is-shallow-repository') != b'false\n':
        raise SystemExit('pack requires full history')
    head = git('rev-parse', '--verify', 'HEAD').strip()
    if len(head) != 40:
        raise SystemExit('bundle v2 requires a SHA-1 repository')
    # Bundle v2 framing lets us pin the exact commit and disable pack reuse:
    # even a local git gc must not change the bytes shipped for this HEAD.
    objects = git('pack-objects', '--stdout', '--revs', '--threads=1',
                  '--no-reuse-object', '--no-use-bitmap-index', '--compression=6',
                  '--window=10', '--depth=50', data=head + b'\n')
    bundle = b'# v2 git bundle\n' + head + b' HEAD\n\n' + objects
    with output.open('xb') as stream:
        stream.write(bundle)
    print('SHA256', hashlib.sha256(bundle).hexdigest())
    print('HEAD', head.decode())


def install(bundle, sha256, prefix):
    if not prefix.is_absolute():
        raise SystemExit('--prefix must be absolute')
    data = bundle.read_bytes()
    if hashlib.sha256(data).hexdigest() != sha256.lower():
        raise SystemExit('SHA256 mismatch')
    prefix.mkdir(mode=0o700)
    source = prefix / 'source'
    target = prefix / 'target'
    # Clone the verified bytes, not a potentially changed input path.
    with tempfile.TemporaryDirectory(dir=prefix) as tmp:
        pinned = Path(tmp) / 'verified.bundle'
        pinned.write_bytes(data)
        git('clone', '--quiet', '--no-checkout', '--template=', '--', pinned, source)
        git('checkout', '--quiet', '--detach', 'HEAD', cwd=source)
        git('remote', 'remove', 'origin', cwd=source)
    subprocess.run(['cargo', 'build', '--offline', '--locked', '--release',
                    '--target-dir', target], cwd=source, check=True)
    binary = target / 'release' / 'rattle-anything'
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise SystemExit(f'missing executable: {binary}')
    (prefix / 'bin').mkdir()
    (prefix / 'bin' / binary.name).symlink_to(binary)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('pack').add_argument('output', type=Path)
    build = commands.add_parser('install')
    build.add_argument('bundle', type=Path)
    build.add_argument('--sha256', required=True)
    build.add_argument('--prefix', required=True, type=Path)
    args = parser.parse_args()
    if args.command == 'pack':
        pack(args.output)
    else:
        install(args.bundle, args.sha256, args.prefix)


if __name__ == '__main__':
    try:
        main()
    except (OSError, subprocess.CalledProcessError) as error:
        raise SystemExit(str(error)) from None
