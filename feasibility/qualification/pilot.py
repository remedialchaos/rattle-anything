"""Private, pre-frozen manifest reader and paired full-plan runner. No live routing."""
import argparse
import json
from pathlib import Path
import shutil
import sys
import tempfile
from time import monotonic_ns

sys.path.insert(0, str(Path(__file__).resolve().parent))
from checks import digest, require
from record import IMAGE
from workload import SIZES, corpus, exact, exercise, inventory, invoke, timed


def classify(old, new, label, maximum):
    a, b = old['units'], new['units']
    shared = a.keys() & b.keys()
    pairs = [(a[k]['digest'].encode(), b[k]['digest'].encode()) for k in shared]
    count = sum(len(x) == len(y) == 64 for x, y in pairs)
    require(count <= maximum, 'out of route')
    matches = {
        'unchanged': a == b,
        'changed': any(x != y for x, y in pairs),
        'first': any(x[:1] != y[:1] and x[1:] == y[1:] for x, y in pairs),
        'last': any(x[:-1] == y[:-1] and x[-1:] != y[-1:] for x, y in pairs),
        'dependency': a.keys() == b.keys() and all(x == y for x, y in pairs) and any(
            set(a[k]['dependencies']) != set(b[k]['dependencies']) for k in shared),
        'addition': bool(b.keys() - a.keys()), 'removal': bool(a.keys() - b.keys()),
        'features': old['feature_id'] != new['feature_id'],
        'unresolved': old['incomplete'] or new['incomplete'], 'maximum': count == maximum,
    }
    require(matches[label], 'class not demonstrated')
    return count


def recovery(args, rows, expectations, timeout):
    # Remove or replace the worker only in separate private bundles. Check
    # every previously established answer, including contracted refusals.
    elapsed = []
    with tempfile.TemporaryDirectory() as tmp:
        cli = Path(shutil.copy(args.candidate, tmp))
        worker = cli.with_name('rattle-difference')
        approved = args.candidate.with_name(worker.name)
        probe = next(i for i, row in enumerate(rows) if row.get('benchmark') == 'small')

        def run(i, engine):
            directory = args.manifest.parent / str(i)
            require(inventory(directory) == rows[i]['files'], 'rollback input drift')
            with tempfile.TemporaryDirectory() as scratch:
                root = shutil.copytree(directory / 'package', Path(scratch) / 'package')
                old = directory / 'old.json'
                result = invoke(cli, root, old, engine, timeout, features=rows[i].get('features', ''))[0]
                require(inventory(root) == inventory(directory / 'package'), 'rollback state drift')
                return result

        for cycle in range(2):
            shutil.copy(approved, worker)
            require(run(probe, 'rattle') == expectations[probe], 'switch')
            worker.unlink()
            if cycle:
                worker.write_bytes(approved.read_bytes() + b'changed')
            start = monotonic_ns()
            code, out, err = run(probe, 'rattle')
            require(code == 1 and not out and b'Rattle comparison:' in err, 'fallback')
            require(run(probe, 'rust') == expectations[probe], 'rollback')
            elapsed.append(monotonic_ns() - start)
            require(elapsed[-1] <= 60_000_000_000, 'late rollback')
            for i, expected in enumerate(expectations):
                require(run(i, 'rust') == expected, 'rollback result drift')
            if worker.exists():
                worker.unlink()
            shutil.copy(approved, worker)
            require(run(probe, 'rattle') == expectations[probe], 'reapply')
            worker.unlink()
    return elapsed


def run(args):
    raw = args.manifest.read_bytes()
    require(digest(raw) == args.freeze, 'manifest drift')
    config = json.loads(raw)
    rows = config['pairs']
    corpus(rows)
    require(all(config[k] for k in ('caller', 'owner', 'permissions', 'retention', 'platform')),
            'missing scope')
    sizes = config['sizes']
    require(0 < sizes['small'] < sizes['typical'] < sizes['maximum'], 'size order')
    deadline = config['deadline_ns']
    require(type(deadline) is int and deadline > 0, 'deadline')
    artifacts = [(args.reference, config['reference']), (args.candidate, config['candidate']),
                 (args.candidate.with_name('rattle-difference'), IMAGE)]
    def check_artifacts():
        for path, pin in artifacts:
            require(digest(path.read_bytes()) == pin, 'image drift')
    check_artifacts()
    args.output.mkdir(mode=0o700)
    results = {}
    expectations = []
    for i, row in enumerate(rows):
        directory = args.manifest.parent / str(i)
        require(not directory.is_symlink() and inventory(directory) == row['files'], 'input drift')
        with tempfile.TemporaryDirectory() as tmp:
            package = shutil.copytree(directory / 'package', Path(tmp) / 'package')
            # Keep the immutable input name stable: error messages contain it.
            snapshot = directory / 'old.json'
            features = row.get('features', '')
            timeout = deadline / 1e9
            if row['class'] == 'malformed':
                require(not row['real'], 'malformed controls do not count as traffic')
                expected = invoke(args.reference, package, snapshot, None, timeout, features=features)[0]
                require(expected[0] == 1 and not expected[1] and expected[2], 'malformed guard')
                require(expected == invoke(args.candidate, package, snapshot, 'rattle', timeout,
                                           features=features)[0], 'diagnostics')
                expectations.append(expected)
                continue
            current = exact(invoke(args.reference, package, None, None, timeout, features=features)[0])
            old = json.loads(snapshot.read_bytes())
            require(old['package'] == current['package'] == row['package'] and
                    old['revision'] == row['before'] and current['revision'] == row['after'], 'identity')
            count = classify(old, current, row['class'], sizes['maximum'])
            expected = exercise(args.reference, args.candidate, package, snapshot, features, timeout)
            expectations.append(expected)
            if 'benchmark' in row:
                size = row['benchmark']
                require(size in SIZES and sizes[size] == count and size not in results, 'benchmark class')
                results[size] = {}
                for cold, mode in [(True, 'cold'), (False, 'warm')]:
                    samples = args.output / f'{size}-{mode}.jsonl'
                    results[size][mode] = timed(args.candidate, package, snapshot, size, cold, deadline,
                                                args.cgroup, samples, expected, features)
            require(inventory(package) == inventory(directory / 'package'), 'persistent change')
    require(set(results) == set(SIZES), 'incomplete timing')
    check_artifacts()
    recovery_ns = recovery(args, rows, expectations, timeout)
    check_artifacts()
    return dict(manifest=args.freeze, pairs=len(rows), budgets=results, recovery_ns=recovery_ns,
                promotion='blocked')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    for arg in ('reference', 'candidate', 'manifest', 'output', 'cgroup'):
        parser.add_argument(arg, type=Path)
    parser.add_argument('--freeze', required=True)
    print(json.dumps(run(parser.parse_args())))
