"""Offline experiment. Never compile a project file or invoke Cargo."""
from hashlib import sha256
from pathlib import Path
from random import Random
from secrets import token_bytes
from subprocess import run
from tempfile import TemporaryDirectory
import sys

from plan import analyze, check

HERE = Path(__file__).resolve().parent
RUSTC = Path(run(['rustc', '--print', 'sysroot'], text=True, check=True,
                 capture_output=True).stdout.strip()) / 'bin/rustc'
HEADERS = (b'', b'etag', b'last-modified', b'ETag', b'etag ', b'date', b'\0', 'é'.encode(), b'x'*4098)
ANSWERS = ['false', 'true', 'true'] + ['false'] * 6
BOUNDARY = (b'', b'\0', b'\x01', b'\xff', b'\x00\xff', b'\xff\x00') + tuple(
    (pattern * n)[:n] for n in (4095, 4096, 4097, 4098)
    for pattern in (b'\0', b'\xff', b'\x00\x01', b'\x01\x00'))


def generate(seed, count):
    rng = Random(seed)
    return tuple(rng.randbytes(n) for n in rng.sample(range(3, 4095), count))


PUBLIC = generate(20261219, 64)


def batch(seed):
    # Additional randomized witness at the repair boundary, not a public duplicate.
    return generate(seed, 31) + (Random(seed + b'edge').randbytes(4098),)


def admit(public, private, seed, retired):
    check(public == BOUNDARY + PUBLIC, 'stale or incomplete public corpus')
    check(seed not in retired and private == batch(seed), 'stale or incomplete holdout')
    check(len(set(public + private)) == len(BOUNDARY) + 64 + 32, 'duplicate or short corpus')
    retired.add(seed)


def reject(*args):
    try:
        admit(*args)
    except ValueError:
        return
    raise ValueError('accepted invalid corpus')


def record(binary, cases):
    def row(tag, data):
        return bytes([tag]) + len(data).to_bytes(2, 'little') + data
    payload = b''.join(row(0, h) for h in HEADERS) + b''.join(row(1, x) for x in cases)
    out = run([binary], input=payload, capture_output=True, check=True, timeout=5, env={}).stdout
    rows = out.decode('ascii').splitlines()
    check(len(rows) == len(HEADERS) + len(cases), 'missing or extra observations')
    check(rows[:len(HEADERS)] == ANSWERS, 'presence_only mismatch')
    return list(map(int, rows[len(HEADERS):]))


def main():
    if len(sys.argv) != 2:
        raise SystemExit('usage: run.py PATH_TO_RUST_ANYTHING')
    leaf = analyze(Path(sys.argv[1]))
    source = (HERE / 'fixture.rs').read_text()
    retired = set()
    public = BOUNDARY + PUBLIC
    print('compiler:', run([RUSTC, '-V'], capture_output=True, check=True, text=True).stdout.strip())
    for limit in (None, 4096, 4097):
        code = source
        if limit:
            code = code.replace('let mut count', f'if bytes.len() > {limit} {{ return 0; }}\n    let mut count')
        with TemporaryDirectory() as tmp:
            binary = Path(tmp) / 'fixture'
            run([RUSTC, '--edition=2024', '-C', 'overflow-checks=yes', '-', '-o', binary],
                input=(leaf + '\n' + code).encode(), cwd=tmp, timeout=20, check=True,
                env={'PATH': '/usr/bin:/bin', 'TMPDIR': tmp})
            frozen = sha256(binary.read_bytes()).digest()
            seed = token_bytes(32)
            private = batch(seed)
            reject(public[:3], private, seed, retired)
            reject(public[1:], private, seed, retired)
            reject(public, private[:-1], seed, retired)
            reject(public, private, token_bytes(32), retired)
            admit(public, private, seed, retired)
            reject(public, private, seed, retired)
            cases = public + private
            check(sha256(binary.read_bytes()).digest() == frozen, 'binary changed')
            got = record(binary, cases)
            check(all(0 <= y <= len(x) for x, y in zip(cases, got)), 'weak bounds failed')
            misses = [i for i, (x, y) in enumerate(zip(cases, got)) if y != len(x) - x.count(0)]
            if limit is None:
                check(not misses, f'full model mismatch at {misses[:1]}')
                print('PASS presence_only 9, count_nonzero', len(BOUNDARY), '+ 64 + 32, corpus controls')
            else:
                expected = [i for i, x in enumerate(cases) if len(x) > limit and any(x)]
                check(misses == expected and misses, 'mutation escaped or unexpected mismatch')
                for n in (4097, 4098):
                    index = BOUNDARY.index(b'\xff' * n)
                    check((index in misses) == (n > limit), f'fault witness {n}')
                check(len(cases)-1 in misses, 'fresh 4098 missed')
                print('REJECT zero above', limit, 'first mismatch length', len(cases[misses[0]]),
                      'weak bounds passed, full model mismatches', len(misses))
    print('PASS detected 2/2 seeded faults, missed 0; no proof or switch')


if __name__ == '__main__':
    main()
