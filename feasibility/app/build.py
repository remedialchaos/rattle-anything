"""Build one fresh, proof-enabled subprocess and retain only a verdict-bound image."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
from time import monotonic
from uuid import uuid4

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'rattle'))
from build_gate import digest, require
from demo import save
from emit import PIN, check_tree
from exchange import identity, read_tree
from native import workspace
from proof import hashes
from repair import native_build


def inputs(stage):
    files = read_tree(HERE / 'uniq')
    require(set(files) == {'src/main.rt', 'BUILD.bazel', 'proofs/Lib.antt', 'proofs/Invariants.antt'},
            'unexpected project file')
    code = files['src/main.rt']
    require(code.count(b'// DRIVER\n') == 1, 'invalid driver boundary')
    if stage == 'core':
        del files['proofs/Invariants.antt']
        code = code.split(b'// DRIVER\n')[0] + (HERE / 'probe.rt').read_bytes()
    if stage == 'negative':
        require(code.count(b'x + 32 } else') == 1, 'expected fold branch')
        code = code.replace(b'x + 32 } else', b'x + 31 } else')
    files['src/main.rt'] = code
    return files


def build(tree, root, stage):
    tree = check_tree(tree)
    run = uuid4().hex
    folder = root / ('app-' + run)
    folder.mkdir()
    files = inputs(stage)
    package = f'app/{run}/uniq'
    staged = {f'{package}/{k}': v for k, v in files.items()}
    staged.update({'.bazelversion': b'9.3.1\n', 'MODULE.bazel': b'bazel_dep(name = "rattle")\n'})
    compiler = tree / 'rattle/build/rattle'
    result = dict(schema=1, run=run, status='incomplete', stage=stage, upstream=PIN, builds=[],
                  contract=digest(HERE / 'contract.json'), inputs=hashes(files), compiler_sha256=digest(compiler))
    path = folder / 'build.json'
    save(path, result)
    print(folder, flush=True)
    image = native_build(root / 'external', folder, tree, staged, result, stage, monotonic()+3600,
                         unit='fold', candidate=identity(files), package=package)
    save(path, result)
    if stage == 'negative':
        require(image is None and result['builds'][0].get('goals'), 'expected a failed fold obligation')
        result['status'] = 'rejected'
    else:
        require(image is not None, 'build failed, inspect ' + str(folder / (stage + '.log')))
        require(files == inputs(stage) and digest(compiler) == result['compiler_sha256'], 'inputs changed')
        binary = folder / 'uniq'
        binary.write_bytes(image)
        binary.chmod(0o500)
        if stage == 'core':
            output = subprocess.run([binary], timeout=5, capture_output=True, env={}, check=True)
            expected = ''.join(f'{i},{i+32 if 65 <= i <= 90 else i},1,1,1,0,0,1\n' for i in range(256))
            require(output.stdout == expected.encode() and not output.stderr, 'core mismatch')
        result['status'] = 'pass'
    save(path, result)
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    os.umask(0o077)
    cli = argparse.ArgumentParser(allow_abbrev=False)
    cli.add_argument('--work', type=Path, required=True)
    cli.add_argument('--tree', type=Path, required=True)
    cli.add_argument('--stage', choices=['core', 'app', 'negative'], required=True)
    args = cli.parse_args()
    args.directory = HERE
    with workspace(args) as root:
        build(args.tree, root, args.stage)
