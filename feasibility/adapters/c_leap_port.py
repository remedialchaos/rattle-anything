"""C11 leap-year boundary, fixed-width C integer/UB witnesses, and faults."""
from datetime import date
from random import Random

from c_leap import _CANONICAL, analyze, observe
from kit import Boundary

UINT16_WRAP = 65536 + 100
BOUNDARIES = (
    UINT16_WRAP, 65535, 65536, -65536, -UINT16_WRAP,
    2**31 - 1, -2**31, 2**63 - 1, -2**63, 2**64 + 100,
    -1, -4, -100, -400, 1582, 1900, 2000, 2100,
    10**128 - 1, 1 - 10**128,
)


def oracle(year):
    try:
        date(2000 + year % 400, 2, 29)
    except ValueError:
        return False
    return True


def generate(seed, count):
    rng = Random(seed)
    rows = []
    for i in range(count):
        width = rng.randrange(7, 129)
        magnitude = rng.randrange(10**(width - 1), 10**width - 400)
        magnitude += ((0, 100, 4, 3)[i % 4] - magnitude) % 400
        rows.append(-magnitude if i % 8 >= 4 else magnitude)
    return rows


def public():
    return list(range(400)) + list(BOUNDARIES) + generate(20261219, 64)


def response(value):
    if type(value) is not bool:
        raise ValueError('expected an exact bool')
    return b'true\n' if value else b'false\n'


C_LEAP = Boundary(
    key='c-leap', crate='leap', symbol='isleap',
    analyze=analyze, observe=observe, oracle=oracle, public=public,
    fresh=lambda seed: generate(seed, 32), public_count=484, fresh_count=32,
    encode=lambda year: str(year).encode('ascii'), response=response,
    malformed=(b'', b'-', b'-0', b'+4', b'04', b'20\x000', b'4.0', b'NULL', b'\xff',
               b'1' + b'0'*128, b'-1' + b'0'*128),
    proof_fault=(b'100 == 0 { false }', b'100 == 0 { true }'),
    goal='returns-clause-century',
    # Narrowing modulo 2^16 (C uint16_t truncation) passes the u64 predicate proof,
    # yet maps 65636 (2^16 + 100, leap) to 100 (non-leap century).
    semantic_fault=(b'modulus: u64 = 400;', b'modulus: u64 = 65536;'),
    witness=UINT16_WRAP, wrong_answer=False,
    default_source=_CANONICAL,
)
