"""Calendar-specific semantics, generators and faults. No authority to issue a pass."""
from datetime import date
from random import Random

from kit import Boundary
from python_calendar import analyze, observe

WIDE = 2**64 + 100
BOUNDARIES = (WIDE, 2**64 + 84, -WIDE, -1, -4, -100, -400, 1582, 1900, 2000,
              2100, 2**31, 2**32, 2**63, 10**128 - 1, 1 - 10**128)


def oracle(year):
    # Ask the date constructor, not the Python function being ported.
    try:
        date(2000 + year % 400, 2, 29)
    except ValueError:
        return False
    return True


def generate(seed, count):
    rng = Random(seed)
    rows = []
    for i in range(count):
        width = rng.randrange(21, 129)
        magnitude = rng.randrange(10**(width-1), 10**width - 400)
        # Balance multiples of 400, ordinary centuries, leap and ordinary years.
        magnitude += ((0, 100, 4, 3)[i % 4] - magnitude) % 400
        rows.append(-magnitude if i % 8 >= 4 else magnitude)
    return rows


def public():
    return list(range(400)) + list(BOUNDARIES) + generate(20261219, 64)


def response(value):
    if type(value) is not bool:
        raise ValueError('expected an exact bool')
    return b'true\n' if value else b'false\n'


CALENDAR = Boundary(
    key='python-calendar', crate='leap', symbol='isleap',
    analyze=analyze, observe=observe, oracle=oracle, public=public,
    fresh=lambda seed: generate(seed, 32), public_count=480, fresh_count=32,
    encode=lambda year: str(year).encode('ascii'), response=response,
    malformed=(b'', b'-', b'-0', b'+4', b'04', b'4\n', b'4.0', b'true', b'\xff',
               b'1' + b'0'*128, b'-1' + b'0'*128),
    proof_fault=(b'100 == 0 { false }', b'100 == 0 { true }'),
    goal='returns-clause-century',
    semantic_fault=(b'modulus: u64 = 400;', b'modulus: u64 = 4294967296;'),
    witness=WIDE, wrong_answer=False,
)
