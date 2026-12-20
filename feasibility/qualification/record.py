"""M11 local full-target checks. A research report is not independent approval."""
import argparse
import os
from pathlib import Path
from secrets import token_bytes
import sys
from time import monotonic
from uuid import uuid4

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / part) for part in ('adapters', 'self')]
from targets import check, digest, hashes, read_tree, require
from demo import save
from emit import PIN, check_tree
from native import workspace
from wire import check as replay

COMPILER = '358439cdcbcdf397b0e18b3fbd721932bcc2cd98c2d18a902a64bf4b604cd654'
IMAGE = 'f417feb516b7b0877a7590ce0ce5a883e9be6779d1e57d6e1e5da497ba4df921'
SOURCE = 'src/main.rt'
INV = 'proofs/Invariants.antt'
FILES = {
    SOURCE: 'beed3c8a1d28481c647e43d258e60f59c893faf19bb0375b4de5ce5cfd53c2a2',
    INV: '557474ffe6ae9dbb92897af8f648a5108eae787b1e81416e11203f64d64a4e3b',
    'proofs/Lib.antt': '24e82b583806c68ea74ac941ecfc520565b0177c4fa8bf7edc2d8073eaa7659f',
    'BUILD.bazel': 'fcce62c5cdb8046b9dc9e293f8e5f3816941e45473fa2cde585c3765638b39dd',
}


def reviewed(files, compiler, policy):
    require(hashes(files) == FILES and compiler == COMPILER and policy == 'L5',
            'unreviewed target, policy or compiler')


def controls(files, image):
    reviewed(files, COMPILER, 'L5')
    require(digest(image) == IMAGE, 'image drift')
    checks = {}
    for name, path, old, new in [
        ('redirect', SOURCE, b'different(old, new)', b'different(old, old)'),
        ('omit', SOURCE, b'fn different(', b'fn other('),
        ('skip', 'BUILD.bazel', b'proved = True', b'proved = False'),
        ('contract', SOURCE, 'left.now ≢ right.now'.encode(), 'left.now ≢ left.now'.encode()),
        ('reset', SOURCE, b'out.push(if different', b'out.push(if out.len() > 0 || different'),
        ('import', 'proofs/Lib.antt', b'auto', b'other'),
        ('build', 'BUILD.bazel', b'std', b'core'),
        ('compiler', SOURCE, b'', b''), ('policy', SOURCE, b'', b''),
    ]:
        inputs = files | {path: files[path].replace(old, new)}
        try:
            reviewed(inputs, 'changed' if name == 'compiler' else COMPILER,
                     'L4' if name == 'policy' else 'L5')
        except ValueError:
            checks[name] = 'refused before build'
        else:
            raise ValueError('false acceptance: ' + name)
    return checks


def mutations(files):
    for name, path, old, new, goal in [
        ('false_claim', SOURCE, 'result ≡ false', 'result ≡ true', 'returns-clause-same'),
        ('measure', INV, 'length now.left;', '0;', 'loop-left-smaller'),
        ('invariant', INV, 'now.left.now ≡ now.right.now → now.args.left.now ≡ now.args.right.now',
         'now.left.now ≡ now.left.now', 'returns-clause-changed'),
        ('first', SOURCE, 'if *first != *other', 'if left.len() != 64 && *first != *other', 'loop-left-preserved'),
        ('last', SOURCE, 'if *first != *other', 'if left.len() != 1 && *first != *other', 'loop-left-preserved'),
        ('sticky', SOURCE, 'return true;', 'return false;', 'returns-then-first-other-clause-changed'),
    ]:
        require(files[path].count(old.encode()) == 1, 'mutation point drift')
        yield name, files | {path: files[path].replace(old.encode(), new.encode())}, goal


def run(args, root):
    tree = check_tree(args.tree)
    compiler = tree / 'rattle/build/rattle'
    files = read_tree(HERE / 'difference')
    require(hashes(files) == FILES and digest(compiler) == COMPILER, 'unreviewed target or compiler')
    report = dict(run=uuid4().hex, builds=[], compiler_sha256=COMPILER, upstream=PIN,
                  promotion='blocked', status='incomplete', requested='L5',
                  symbols={'different': 'required', 'main': 'excluded: framing and I/O'})
    folder = root / ('record-' + report['run'])
    folder.mkdir()
    print(folder, flush=True)
    path = folder / 'report.json'
    save(path, report)
    deadline = monotonic() + 3600
    for name, inputs, goal in [*mutations(files), ('final', files, None)]:
        image = check(root, folder, tree, report, name, inputs, deadline,
                      crate='difference', symbol='different')
        action = report['builds'][-1]
        save(path, report)
        names = [g['name'] for g in action.get('goals', [])]
        print(name, action['exit'], names, flush=True)
        if goal:
            require(not image and action.get('category') == 'obligation'
                    and goal in names, 'wrong failure: ' + name)
    require(image and digest(image) == IMAGE, 'unrecognized verdict')
    report['controls'] = controls(files, image)
    report['wire'] = replay(image, token_bytes(32))
    require(digest(image) == IMAGE and digest(compiler) == COMPILER and
            hashes(read_tree(HERE / 'difference')) == FILES and check_tree(tree) == tree,
            'inputs changed during replay')
    report['status'] = 'local checks passed'
    save(path, report)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--tree', required=True, type=Path)
    parser.add_argument('--work', required=True, type=Path)
    options = parser.parse_args()
    options.directory = HERE
    os.umask(0o077)
    with workspace(options) as work:
        run(options, work)
