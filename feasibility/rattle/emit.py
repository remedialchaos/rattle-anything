"""Materialize fixed, reviewable pilots, not a general Rust translator."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess

PIN = '3237c1496bb7566637d2bacf51c67d8c984d4e56'
HERE = Path(__file__).resolve().parent


def check_tree(tree):
    tree = tree.resolve(strict=True)
    def git(*args):
        return subprocess.check_output(['git', '-C', tree, *args], text=True).strip()
    if git('rev-parse', '--show-prefix') or git('rev-parse', 'HEAD') != PIN or git('status', '--porcelain', '--untracked-files=all'):
        raise ValueError('expected a clean pinned upstream tree')
    return tree


def emit(tree: Path, out: Path):
    tree = check_tree(tree)
    out.mkdir(parents=True, exist_ok=False)
    # Copy only the local fixtures. The compiler checkout stays separate.
    lib = tree / 'antt' / 'lib'
    project = {'name': 'Percent', 'native-extensions': ['nat'],
               'mounts': {'std': str(lib), 'native': str(lib / 'native')}}
    (out / 'spec').mkdir()
    (out / 'spec/antt-project.json').write_text(json.dumps(project, indent=2) + '\n')
    src = out / 'spec/src'
    src.mkdir()
    shutil.copyfile(HERE / 'percent.antt', src / 'Lib.antt')
    target = out / 'external'
    target.mkdir()
    (target / '.bazelversion').write_text('9.3.1\n')
    (target / 'MODULE.bazel').write_text('bazel_dep(name = "rattle")\n'
        f'local_path_override(module_name = "rattle", path = {json.dumps(str(tree / "rattle"))})\n')
    (target / 'BUILD.bazel').write_text('load("@rattle//bazel:rules.bzl", "rattle_binary")\n'
        'rattle_binary(name = "sentinel", proved = True)\n')
    (target / 'src').mkdir()
    (target / 'src/main.rt').write_text('''#[total]
fn echo(x: u8) -> u8
    ensures { result ≡ x }
{
    x
}

#[total]
fn main() -> u8
    ensures { result ≡ 0 }
{
    echo(0)
}
''')
    for crate in (target, target / 'percent'):
        (crate / 'proofs').mkdir(parents=True)
        (crate / 'proofs/Lib.antt').write_text(
            'pub from Rattle.core.specs.Lemmas.Auto use auto as default_tactic\n')
    percent = target / 'percent'
    (percent / 'BUILD.bazel').write_text('load("@rattle//bazel:rules.bzl", "rattle_binary")\n'
        'rattle_binary(name = "percent", proved = True, deps = ["@rattle//library/std"])\n')
    (percent / 'src').mkdir()
    (percent / 'specs').mkdir()
    shutil.copyfile(HERE / 'main.rt', percent / 'src/main.rt')
    shutil.copyfile(src / 'Lib.antt', percent / 'specs/Lib.antt')
    sequence = target / 'sequence'
    for name in ('BUILD.bazel', 'src/main.rt', 'specs/Lib.antt', 'proofs/Lib.antt', 'proofs/Invariants.antt'):
        (sequence / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(HERE / 'sequence' / name, sequence / name)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('tree', type=Path)
    parser.add_argument('out', type=Path)
    args = parser.parse_args()
    emit(args.tree, args.out)
    print(f'Generated {args.out} (not verified)')
