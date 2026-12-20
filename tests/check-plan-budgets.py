"""Exercise the six benchmark cells on synthetic packages. Never counts as caller traffic."""
import argparse
import json
from pathlib import Path
import shutil
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'feasibility/qualification'))
from checks import require
from workload import ORACLE, exact, exercise, inventory, invoke, timed
from pilot import recovery


def check_recovery(cli):
    with tempfile.TemporaryDirectory() as tmp:
        rows, expectations = [], []
        for i in range(2):
            folder = Path(tmp) / str(i)
            root = shutil.copytree(ORACLE['FIXTURE'], folder / 'package')
            old = folder / 'old.json'
            old.write_bytes(invoke(cli, root, None, None, 15)[0][1] if not i else b'{')
            rows.append(dict(files=inventory(folder), benchmark='small' if not i else ''))
            expectations.append(invoke(cli, root, old, 'rust', 15)[0])
        args = argparse.Namespace(candidate=cli, manifest=Path(tmp) / 'manifest.json')
        print('recovery_ns', recovery(args, rows, expectations, 15), flush=True)


def run(cli, parent, output):
    check_recovery(cli)
    output.mkdir(mode=0o700)
    results = {}
    with tempfile.TemporaryDirectory() as tmp:
        package = shutil.copytree(ORACLE['FIXTURE'], Path(tmp) / 'branches')
        snapshot = Path(tmp) / 'old.json'
        for size, count in [('small', 9), ('typical', 129), ('maximum', 1024)]:
            def generate(edit):
                source = '\n'.join(f'pub fn item{i:04}() -> usize {{ {i+int(edit and i%3==0)} }}'
                                   for i in range(count))
                (package / 'src/lib.rs').write_text(source)
            generate(False)
            base = invoke(cli, package, None, None, 10)[0]
            require(len(exact(base)['units']) == count, 'synthetic batch width')
            snapshot.write_bytes(base[1])
            generate(True)
            expected = exercise(cli, cli, package, snapshot)
            for cold, mode in [(True, 'cold'), (False, 'warm')]:
                name = size + '-' + mode
                try:
                    results[name] = timed(cli, package, snapshot, size, cold, 10**10, parent,
                                          output / (name + '.jsonl'), expected)
                except ValueError as exc:
                    if str(exc) not in ('inconclusive: MAD', 'latency', 'memory', 'throughput'):
                        raise
                    results[name] = str(exc)
                print(name, results[name], flush=True)
    (output / 'summary.json').write_text(json.dumps(results, indent=2))
    require(all(isinstance(v, dict) for v in results.values()), 'synthetic budget not met')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    for name in ('cli', 'parent', 'output'):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    run(args.cli, args.parent, args.output)
