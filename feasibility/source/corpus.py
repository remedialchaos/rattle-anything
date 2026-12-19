"""Version 1 sequence domain shared by source probes and real candidate replay."""
from random import Random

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
