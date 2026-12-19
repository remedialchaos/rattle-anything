"""Reviewed targets only. Adapter data never supplies source, commands or proof flags."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'rattle'))
from build_gate import digest, require
from exchange import identity, materialize, read_tree
from proof import hashes
from repair import native_build


def target(crate):
    files = read_tree(HERE / crate)
    require(set(files) == {'BUILD.bazel', 'proofs/Lib.antt', 'src/main.rt'}, 'unexpected target files')
    return files


def replace(files, old, new):
    source = files['src/main.rt']
    require(source.count(old) == 1, 'mutation point changed')
    return files | {'src/main.rt': source.replace(old, new)}


def check(root, folder, tree, result, stage, files, deadline, *, crate, symbol):
    package = f"adapter/{result['run']}/{stage}/{crate}"
    inputs = {f'{package}/{name}': data for name, data in files.items()}
    inputs.update({'.bazelversion': b'9.3.1\n', 'MODULE.bazel': b'bazel_dep(name = "rattle")\n'})
    materialize(folder / stage, files)
    image = native_build(root / 'external', folder, tree, inputs, result, stage, deadline,
                         unit=symbol, candidate=identity(files), package=package)
    require(read_tree(folder / stage) == files, 'frozen source changed')
    result['builds'][-1]['inputs'] = hashes(files)
    if image is None or stage == 'probe':
        return None
    binary = folder / (stage + '.bin')
    binary.write_bytes(image)
    binary.chmod(0o500)
    require(digest(binary) == result['builds'][-1]['verdict_sha256'], 'verdict mismatch')
    return binary
