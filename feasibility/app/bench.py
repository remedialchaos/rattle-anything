"""Linux uniq measurements. Warm means cached inputs and binaries, not a persistent process."""

import os
from pathlib import Path
import select
import signal
from shutil import copyfile
from statistics import median
import subprocess
from tempfile import TemporaryDirectory, TemporaryFile
from time import perf_counter_ns


_PAIRS = 20
_TIMEOUT_MS = 2000
_FACTOR = 3
_ALLOWANCE_NS = 5_000_000
_NOISE = 0.25


def _workloads():
    # Independent expected outputs: first spelling of each adjacent pair/run.
    logs = [f"INFO event {i:04d}\n".encode('ascii') for i in range(512)]
    dense = [f"id-{i:04d}\n".encode('ascii') for i in range(128)]
    return {
        'startup': ([], b'', b''),
        'logs_i': (['-i'], b''.join(row + row.lower() for row in logs), b''.join(logs)),
        'dense': ([], b''.join(row * 128 for row in dense), b''.join(dense)),
    }


def _run(binary, folder, args, source, expected):
    source.seek(0)
    with TemporaryFile(dir=folder) as out, TemporaryFile(dir=folder) as err:
        started = perf_counter_ns()
        with subprocess.Popen(
            ['uniq', *args], executable=binary, cwd=folder, env={'LC_ALL': 'C'},
            stdin=source, stdout=out, stderr=err, start_new_session=True,
        ) as proc:
            # Popen.wait(timeout) polls with backoff and loses per-child rusage.
            try:
                fd = os.pidfd_open(proc.pid)
                try:
                    poller = select.poll()
                    poller.register(fd, select.POLLIN)
                    if not poller.poll(_TIMEOUT_MS):
                        raise RuntimeError(f'{binary}: timeout')
                finally:
                    os.close(fd)
                _, status, usage = os.wait4(proc.pid, 0)
                elapsed = perf_counter_ns() - started
                proc.returncode = os.waitstatus_to_exitcode(status)
            finally:
                if proc.returncode is None:
                    os.killpg(proc.pid, signal.SIGKILL)
            if proc.returncode != 0:
                raise RuntimeError(f'{binary}: exit status {proc.returncode}')
        out.seek(0)
        err.seek(0)
        if out.read(len(expected) + 1) != expected or err.read(1):
            raise RuntimeError(f'{binary}: unexpected output for uniq {args}')
    return {'elapsed_ns': elapsed, 'maxrss_kib': usage.ru_maxrss}


def _summary(samples, size):
    times = sorted(s['elapsed_ns'] for s in samples)
    center = median(times)
    mad = median(abs(t - center) for t in times)
    return {
        'samples': samples, 'median_ns': center,
        'p95_ns': times[(95 * len(times) - 1) // 100],
        'mad_ns': mad, 'mad_ratio': mad / center,
        'median_maxrss_kib': median(s['maxrss_kib'] for s in samples),
        'throughput_mib_s': size * 1e9 / (center * 2**20) if size else None,
    }


def _first_launch(binary, folder):
    # Never evict the installed tool, shared libraries, or the machine's cache.
    with TemporaryDirectory(dir=folder) as scratch, TemporaryFile(dir=folder) as empty:
        copy = Path(scratch) / 'uniq'
        copyfile(binary, copy)
        copy.chmod(0o500)
        with copy.open('rb') as image:
            os.fsync(image.fileno())
            os.posix_fadvise(image.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
        return _run(copy, folder, [], empty, b'')


def _measure(binaries, folder):
    start = perf_counter_ns()
    cases = _workloads()
    preparation = perf_counter_ns() - start
    results = {}
    roles = list(binaries)
    for name, (args, data, expected) in cases.items():
        samples = {role: [] for role in roles}
        with TemporaryFile(dir=folder) as source:
            start = perf_counter_ns()
            source.write(data)
            source.flush()
            serialization = perf_counter_ns() - start
            warmup = {r: _run(binaries[r], folder, args, source, expected) for r in roles}
            for i in range(_PAIRS):
                for role in (roles if i % 2 == 0 else roles[::-1]):
                    samples[role].append(_run(binaries[role], folder, args, source, expected))
        stats = {r: _summary(samples[r], len(data)) for r in roles}
        noisy = any(s['mad_ratio'] > _NOISE for s in stats.values())
        status = 'inconclusive' if noisy else 'pass'
        if 'candidate' in stats:
            baseline = stats['original']['median_ns']
            limit = max(_FACTOR * baseline, baseline + _ALLOWANCE_NS)
            if stats['candidate']['median_ns'] > limit:
                status = 'regression'
            stats['limit_ns'] = limit
        results[name] = {
            'args': args, 'input_bytes': len(data), 'output_bytes': len(expected),
            'serialization_ns': serialization, 'warmup': warmup, **stats,
            'noisy': noisy, 'status': status,
        }
    statuses = {case['status'] for case in results.values()}
    return {
        'status': next(s for s in ('regression', 'inconclusive', 'pass') if s in statuses),
        'policy': {
            'median_limit': 'max(factor * original, original + allowance_ns)',
            'factor': _FACTOR, 'allowance_ns': _ALLOWANCE_NS, 'mad_ratio_limit': _NOISE,
            'trials_per_binary': _PAIRS, 'timeout_ms': _TIMEOUT_MS,
            'order': 'one excluded warmup each, then alternating original first on even indices',
            'timing': 'warm-cache fresh process launch through wait4, including stdin/stdout IO',
            'memory': 'wait4 ru_maxrss KiB may include pre-exec launcher RSS',
            'p95': 'nearest rank',
            'throughput': 'input MiB per median elapsed second including startup',
        },
        'first_launch': {r: _first_launch(binary, folder) for r, binary in binaries.items()},
        'first_launch_scope': 'single fresh private copy, advisory DONTNEED, shared libraries may be warm, not gated',
        'preparation_ns': preparation, 'workloads': results,
    }


def profile(original: Path, folder: Path) -> dict:
    return _measure({'original': original}, folder)


def benchmark(original: Path, candidate: Path, folder: Path) -> dict:
    return _measure({'original': original, 'candidate': candidate}, folder)
