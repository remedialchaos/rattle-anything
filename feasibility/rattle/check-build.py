"""Run one fixed pilot in a private, trusted workspace. Never consume a failed build."""
import argparse
from hashlib import sha256
from pathlib import Path
import subprocess
import tempfile

from build_gate import digest, executable, invocation, require, snapshot
from emit import emit

TARGETS = {'sentinel': ('//:sentinel', 'sentinel'),
           'percent': ('//percent:percent', 'percent/percent')}
HERE = Path(__file__).resolve().parent


def replay(name, image, tmp):
    program = tmp / name
    program.write_bytes(image)
    program.chmod(0o500)
    run = subprocess.run([program], cwd=tmp, env={}, stdin=subprocess.DEVNULL,
                         capture_output=True, timeout=5, check=True)
    require(not run.stderr, 'unexpected stderr')
    if name == 'sentinel':
        require(not run.stdout, 'unexpected stdout')
        return
    for tool in ('reference', 'compare'):
        subprocess.run(['rustc', '--edition=2024', '-Dwarnings', HERE.parent / (tool + '.rs'),
                        '-o', tmp / tool], timeout=60, check=True)
    reference = subprocess.run([tmp / 'reference'], capture_output=True, check=True, timeout=5)
    require(not reference.stderr, 'reference stderr')
    (tmp / 'expected').write_bytes(reference.stdout)
    (tmp / 'actual').write_bytes(run.stdout)
    subprocess.run([tmp / 'compare', 'expected', 'actual'], cwd=tmp, check=True, timeout=5)
    print('recording', sha256(run.stdout).hexdigest())


def probe(tree, root, name, negative, tmp):
    emit(tree, tmp / 'fixed')
    approved = snapshot(tmp / 'fixed/external')
    require(snapshot(root) == approved, 'unapproved project')
    compiler = digest(tree / 'rattle/build/rattle')
    label, artifact = TARGETS[name]
    source = root / ('src/main.rt' if name == 'sentinel' else 'percent/src/main.rt')
    original = source.read_text()
    changed = (original.replace('result ≡ x', 'result ≡ 0') if name == 'sentinel' else
               original.replace('if x > 100 { 100 }', 'if x > 99 { 99 }'))
    require(changed != original, 'missing mutation')
    cmd = invocation(label)
    try:
        if negative:
            source.write_text(changed)
        result = subprocess.run(cmd, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, timeout=2700)
        print(result.stdout, flush=True)
        output = root / 'bazel-bin'
        if negative:
            symbol = 'echo' if name == 'sentinel' else 'clamp_percent'
            require(result.returncode == 1 and f'`{symbol}` has goals' in result.stdout
                    and 'goal returns' in result.stdout, 'wrong rejection or false accept')
            try:
                executable(result.returncode, output, artifact, compiler)
            except ValueError as err:
                require(str(err) == 'failed build', 'did not reject at build status')
                print('REJECT', symbol, 'no replay, even if old files survive')
                return
            raise ValueError('consumed a stale output')
        require(snapshot(root) == approved, 'project changed during build')
        image = executable(result.returncode, output, artifact, compiler)
        print('compiler', compiler, 'program', sha256(image).hexdigest(), flush=True)
        replay(name, image, tmp)
    finally:
        if negative:
            source.write_text(original)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('tree', type=Path)
    parser.add_argument('pilot', type=Path)
    parser.add_argument('name', choices=TARGETS)
    parser.add_argument('--negative', action='store_true', help='mutate one disposable input, then restore')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        probe(args.tree.resolve(), args.pilot.resolve() / 'external', args.name, args.negative,
              Path(folder).resolve())
