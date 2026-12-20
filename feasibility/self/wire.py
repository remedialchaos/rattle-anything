"""Independent raw-frame oracle and checked process round-trip timings."""

import subprocess
from pathlib import Path
from random import Random
from statistics import median
from time import perf_counter_ns


def check(binary: Path, seed: bytes) -> dict:
    executable = binary.absolute()
    rng = Random(seed)

    def run(data: bytes, expected: bytes, status: int = 0) -> int:
        start = perf_counter_ns()
        result = subprocess.run([executable], input=data, capture_output=True, timeout=10)
        elapsed = perf_counter_ns() - start
        if result.returncode != status or result.stderr or result.stdout != expected:
            raise ValueError(
                f"{binary}: {len(data)} input bytes: exit {result.returncode} "
                f"(expected {status}), stderr={result.stderr[:160]!r}, "
                f"stdout={result.stdout[:32]!r} ({len(result.stdout)} bytes), "
                f"expected={expected[:32]!r} ({len(expected)} bytes)"
            )
        return elapsed

    def encode(rows):
        return b''.join(a + b for a, b in rows), bytes(a != b for a, b in rows)

    def fresh():
        old = rng.randbytes(64)
        return old, old if rng.getrandbits(1) else rng.randbytes(64)

    run(b'', b'')
    edges = []
    for value in range(256):
        old = bytes([value]) * 64
        edges.append((old, old))
        edges.append((old, bytes([255 - value]) * 64))
    old = bytes(range(64))
    for i in range(64):
        edges.append((old, old[:i] + bytes([old[i] ^ 128]) + old[i + 1:]))
    run(*encode(edges))

    # One changed position at a time, with an equal record after every probe
    # to expose an accumulator that leaks across records.
    probes = 0
    for i in range(64):
        pairs = [(old, old[:i] + bytes([value]) + old[i + 1:]) for value in range(256)]
        run(*encode([row for pair in pairs for row in (pair, (old, old))]))
        probes += len(pairs)

    rows = [fresh() for _ in range(4096)]
    batch, expected = encode(rows)
    run(*encode(rows + [fresh() for _ in range(4097)]))
    malformed = [prefix + rng.randbytes(n) for prefix in (b'', batch[:128], batch)
                 for n in (1, 63, 64, 65, 127)]
    for data in malformed:
        run(data, b'', 2)

    dev_full = Path('/dev/full')
    if not dev_full.exists():
        raise ValueError('/dev/full required for write-error check')
    with dev_full.open('wb') as sink:
        err = subprocess.run([executable], input=batch[:128], stdout=sink,
                             stderr=subprocess.PIPE, timeout=10)
    if err.returncode != 1 or err.stderr:
        raise ValueError(
            f"{binary}: write-error check: exit {err.returncode} (expected 1), "
            f"stderr={err.stderr[:160]!r}"
        )

    timings = {}
    for data, output in (encode(rows[:1]), (batch, expected)):
        samples = [run(data, output) for _ in range(11)]
        timings[str(len(output))] = {'elapsed_ns': samples, 'median_ns': median(samples)}
    return {'position_values': probes, 'edge_rows': len(edges), 'seeded_rows': len(rows), 'multi_batch_rows': 8193,
            'malformed_lengths': list(map(len, malformed)), 'write_error_exit': err.returncode, 'roundtrip': timings}
