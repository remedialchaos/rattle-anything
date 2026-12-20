"""Offline plan qualification. Never invoke an inspected package or change a live route."""
import argparse
from contextlib import contextmanager
from datetime import date
import json
import os
from pathlib import Path
import runpy
import shutil
import signal
import subprocess
import tempfile
from time import monotonic_ns

from checks import budget, digest, require

ROOT = Path(__file__).resolve().parents[2]
ORACLE = runpy.run_path(str(ROOT / 'tests/check-self.py'))
CLASSES = {'unchanged', 'changed', 'first', 'last', 'dependency', 'addition', 'removal',
           'features', 'unresolved', 'maximum', 'malformed'}
SIZES = ('small', 'typical', 'maximum')


def inventory(root):
    require(root.is_dir() and not root.is_symlink(), 'expected directory')
    files = {}
    for path in root.rglob('*'):
        require(not path.is_symlink() and (path.is_dir() or path.is_file()), 'unsafe input')
        if path.is_file():
            files[str(path.relative_to(root))] = digest(path.read_bytes())
    return files


def corpus(rows):
    real = [r for r in rows if r['real'] is True]
    pairs = {(r['package'], r['before'], r['after']) for r in real}
    require(len(pairs) == len(real) >= 100, 'distinct real pairs')
    require(len({r['package'] for r in real}) >= 3, 'packages')
    dates = [date.fromisoformat(r['date']) for r in real]
    require((max(dates) - min(dates)).days >= 14, 'span')
    require(sum(r['held_out'] is True for r in real) >= 20, 'holdout')
    require(CLASSES <= {r['class'] for r in rows}, 'classes')


@contextmanager
def group(parent):
    # Qualification requires an empty delegated cgroup v2 subtree. Never move
    # the Python launcher into the group or substitute its high-water mark.
    if parent is None:
        yield None
        return
    require(parent.resolve().is_relative_to('/sys/fs/cgroup'), 'not cgroup v2')
    path = parent / ('plan-' + os.urandom(12).hex())
    path.mkdir()
    try:
        require((path / 'memory.peak').exists(), 'memory controller required')
        yield path
    finally:
        path.rmdir()


def invoke(cli, root, snapshot, engine, timeout, parent=None, features=''):
    args = [cli, 'plan', root, '--json']
    if snapshot:
        args.extend(['--since', snapshot])
    if engine:
        args.extend(['--engine', engine])
    if features:
        args.extend(['--features', features])
    with group(parent) as cg:
        def enter():
            (cg / 'cgroup.procs').write_text('0')
        start = monotonic_ns()
        with subprocess.Popen(args, env={}, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, start_new_session=True,
                              preexec_fn=enter if cg else None) as proc:
            try:
                out, err = proc.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                out, err = proc.communicate()
                require(not out, 'partial output on timeout')
                raise
            elapsed = monotonic_ns() - start
            peak = int((cg / 'memory.peak').read_text()) if cg else None
            return (proc.returncode, out, err), elapsed, peak


def exact(result):
    status, out, err = result
    require(status == 0 and not err, 'unexpected plan status or diagnostic')
    return json.loads(out)


def compare(old, current, expected, actual):
    require(actual == expected, 'plan bytes, status or diagnostics')
    plan = exact(actual)
    require(plan['plan']['invalidation'] == ORACLE['invalidation'](old, current), 'graph oracle')


def exercise(reference, candidate, root, snapshot, features='', timeout=15):
    before = inventory(root)
    old = json.loads(snapshot.read_bytes())
    current = exact(invoke(reference, root, None, None, timeout, features=features)[0])
    expected = invoke(reference, root, snapshot, None, timeout, features=features)[0]
    for engine in ('rust', 'rattle'):
        actual = invoke(candidate, root, snapshot, engine, timeout, features=features)[0]
        compare(old, current, expected, actual)
    require(inventory(root) == before, 'package changed')
    return expected


def timed(cli, root, snapshot, size, cold, deadline_ns, parent, samples, expected, features=''):
    require(size in SIZES and parent is not None, 'size and delegated memory accounting required')
    rows = []
    with samples.open('x') as stream:
        for i in range(100):
            values = {}
            order = ('rust', 'rattle') if i % 2 == 0 else ('rattle', 'rust')
            for engine in order:
                with tempfile.TemporaryDirectory() as tmp:
                    # Cold here means a fresh package copy, not a flushed OS cache.
                    package = shutil.copytree(root, Path(tmp) / root.name) if cold else root
                    result, elapsed, peak = invoke(cli, package, snapshot, engine,
                                                   deadline_ns / 1e9, parent, features)
                    require(result == expected, 'timed result mismatch')
                    values[engine] = elapsed, peak
            rust, native = values['rust'], values['rattle']
            rows.append((rust[0], native[0], rust[1], native[1]))
            print(json.dumps(dict(order=order, samples=values)), file=stream, flush=True)
    return budget(rows, deadline_ns, size == 'maximum' and not cold)


def recovery(reference, candidate, root, snapshot):
    """Exercise an isolated copy. Rollback is an explicit Rust command, not a config rewrite."""
    expected = exercise(reference, candidate, root, snapshot)
    with tempfile.TemporaryDirectory() as tmp:
        cli = Path(shutil.copy(candidate, tmp))
        worker = cli.with_name('rattle-difference')
        clean = candidate.with_name(worker.name)
        staged = Path(tmp) / 'case.json'
        baseline = json.loads(snapshot.read_bytes())
        corpus_cases = []
        for _, old in ORACLE['cases'](baseline):
            data = json.dumps(old).encode()
            staged.write_bytes(data)
            result = invoke(reference, root, staged, None, 15)[0]
            exact(result)
            corpus_cases.append((data, result))

        def routed():
            # This private configuration is a read-only input. A changed
            # generation must not authorize a switch or be written back.
            require(route.read_bytes() == b'rattle', 'configuration drift')
            return invoke(cli, root, snapshot, 'rattle', 15)[0]

        times = []
        for cycle in range(2):
            shutil.copy(clean, worker)
            route = Path(tmp) / f'route-{cycle}'
            route.write_text('rattle')
            require(routed() == expected, 'switch')
            worker.unlink()
            if cycle:
                worker.write_bytes(clean.read_bytes() + b'changed')
                worker.chmod(0o500)
            start = monotonic_ns()
            status, out, err = routed()
            require(status == 1 and not out and b'Rattle comparison:' in err, 'silent fallback')
            route.write_text('concurrent edit')
            try:
                routed()
            except ValueError as exc:
                require(str(exc) == 'configuration drift', 'wrong route failure')
            else:
                raise ValueError('stale route accepted')
            require(invoke(cli, root, snapshot, 'rust', 15)[0] == expected, 'rollback')
            times.append(monotonic_ns() - start)
            require(times[-1] <= 60_000_000_000 and route.read_text() == 'concurrent edit', 'recovery')
            for data, result in corpus_cases:
                staged.write_bytes(data)
                require(invoke(cli, root, staged, 'rust', 15)[0] == result, 'rollback corpus')
            if worker.exists():
                worker.unlink()
            shutil.copy(clean, worker)
            require(invoke(cli, root, snapshot, 'rattle', 15)[0] == expected, 'reapply')
            worker.unlink()
        return times


def local(reference, candidate):
    with tempfile.TemporaryDirectory() as tmp:
        root = shutil.copytree(ORACLE['FIXTURE'], Path(tmp) / 'branches')
        snapshot = Path(tmp) / 'old.json'
        base = invoke(reference, root, None, None, 15)[0]
        rows = list(ORACLE['cases'](exact(base)))
        for name, old in rows:
            snapshot.write_text(json.dumps(old))
            exercise(reference, candidate, root, snapshot)
        snapshot.write_bytes(b'{')
        malformed = invoke(reference, root, snapshot, None, 15)[0]
        require(malformed[0] and not malformed[1] and malformed[2], 'malformed baseline')
        require(invoke(candidate, root, snapshot, 'rattle', 15)[0] == malformed, 'malformed response')
        snapshot.write_bytes(base[1])
        print(json.dumps(dict(cases=len(rows), recovery_ns=recovery(reference, candidate, root, snapshot),
                              promotion='blocked')))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('reference', type=Path)
    parser.add_argument('candidate', type=Path)
    args = parser.parse_args()
    local(args.reference.resolve(strict=True), args.candidate.resolve(strict=True))
