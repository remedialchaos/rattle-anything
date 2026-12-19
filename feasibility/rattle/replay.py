"""Record trusted Rust observations before building the candidate, then replay."""
from hashlib import sha256
import json
from pathlib import Path
import sys
from secrets import token_bytes
from subprocess import TimeoutExpired, run

ROOT = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(ROOT / 'source'))
from corpus import BOUNDARY, PUBLIC, batch


def _source(unit):
    if unit == 'clamp_percent':
        return (ROOT / 'reference.rs').read_bytes()
    if unit == 'checked_percent':
        return (ROOT / 'rattle/checked/reference.rs').read_bytes()
    if unit != 'count_nonzero':
        raise ValueError(f'unknown unit: {unit}')
    # Keep only the existing function, not the unrelated presence_only driver.
    fixture = (ROOT / 'source/fixture.rs').read_bytes()
    function, marker, _ = fixture.partition(b'\nfn main() {')
    if not marker:
        raise ValueError('missing fixture driver boundary')
    return function + b'''
fn main() {
    use std::io::Read;
    let mut input = Vec::new();
    std::io::stdin().take(4099).read_to_end(&mut input).unwrap();
    if input.len() > 4098 { std::process::exit(2); }
    println!("{}", count_nonzero(&input));
}
'''


def _hash(data):
    return sha256(data).hexdigest()


def _observe(binary, data, status, expected, label):
    try:
        result = run([binary], input=data, capture_output=True, timeout=3, env={})
    except (OSError, TimeoutExpired) as exc:
        raise ValueError(f'{label}: execution failed: {exc}') from exc
    if result.returncode != status:
        raise ValueError(f'{label}: expected exit {status}, got {result.returncode}')
    if result.stderr:
        raise ValueError(f'{label}: unexpected stderr ({len(result.stderr)} bytes)')
    check_output(label, expected, result.stdout)
    return result.stdout


def check_output(label, expected, actual):
    if actual == expected:
        return
    if label.endswith('percent'):
        from itertools import zip_longest
        rows = zip_longest(expected.splitlines(True), actual.splitlines(True), fillvalue=b'')
        for i, (want, got) in enumerate(rows):
            if want != got:
                prefix = f'{i},'.encode()
                if (want.startswith(prefix) and got.startswith(prefix)
                        and got.endswith(b'\n') and got[len(prefix):-1].isdigit()):
                    raise ValueError(f'input {i}, expected {want[len(prefix):-1].decode()}, '
                                     f'got {got[len(prefix):-1].decode()}')
                raise ValueError(f'row {i}: expected {want!r}, got {got[:32]!r}')
    raise ValueError(f'{label}: expected {expected[:32]!r}, got {actual[:32]!r}')


def _public(unit):
    if unit == 'clamp_percent':
        rows = b''.join(f'{x},{min(x, 100)}\n'.encode() for x in range(256))
        yield 'percent', b'', 0, rows
    elif unit == 'checked_percent':
        rows = b''.join(f"{x},{'Err' if x > 100 else 'Ok'}({x})\n".encode() for x in range(256))
        yield 'checked_percent', b'', 0, rows
    else:
        for i, data in enumerate(BOUNDARY + PUBLIC):
            yield f'public[{i}] length {len(data)}', data, 0, _count(data)
        yield 'overlong length 4099', b'\xff' * 4099, 2, b''


def _count(data):
    return f'{len(data) - data.count(0)}\n'.encode()


def public_cases(unit, reference=None):
    cases = []
    for label, data, status, expected in _public(unit):
        output = (_observe(reference, data, status, expected, f'reference {label}')
                  if reference is not None else expected)
        cases.append(dict(stdin_sha256=_hash(data), length=len(data), status=status,
                          stdout=output.decode('ascii'), stderr=''))
    return cases


def _recording(unit, source, reference, *, capture):
    return dict(schema='rattle-anything/cases-v1', unit=unit, source_sha256=_hash(source),
                reference_sha256=_hash(reference.read_bytes()),
                cases=public_cases(unit, reference if capture else None))


def _encode(value):
    return (json.dumps(value, sort_keys=True) + '\n').encode()


def _summary(recording):
    unit = recording['unit']
    return dict(unit=unit, public_cases=256 if unit != 'count_nonzero' else len(BOUNDARY + PUBLIC),
                rejection_cases=int(unit == 'count_nonzero'),
                source_sha256=recording['source_sha256'],
                reference_sha256=recording['reference_sha256'],
                recording_sha256=_hash(_encode(recording)))


def record(unit: str, folder: Path) -> dict:
    folder = folder.absolute()
    reference = folder / 'reference'
    evidence = folder / 'public.json'
    if reference.exists() or evidence.exists():
        raise ValueError('existing reference or recording')
    source = _source(unit)
    try:
        build = run(['rustc', '--edition=2024', '-Dwarnings', '-', '-o', reference],
                    input=source, capture_output=True, timeout=30)
    except (OSError, TimeoutExpired) as exc:
        raise ValueError(f'reference build failed: {exc}') from exc
    if build.returncode:
        raise ValueError(f'reference build failed: {build.stderr.decode(errors="replace")}')
    recording = _recording(unit, source, reference, capture=True)
    if unit != 'count_nonzero' and recording != _recording(unit, source, reference, capture=True):
        raise ValueError('unstable byte reference')
    with evidence.open('xb') as stream:
        stream.write(_encode(recording))
    return _summary(recording)


def _private(folder, reference, retired=None):
    inputs = batch(token_bytes(32))
    if len(inputs) != 32 or len(set(BOUNDARY + PUBLIC + inputs)) != 118:
        raise ValueError('duplicate or incomplete holdout')
    digest = _hash(b''.join(sha256(data).digest() for data in inputs))
    # Retire even a failed attempt. Never persist raw inputs or the seed.
    try:
        ((retired or folder) / f'used-{digest}').touch(exist_ok=False)
    except FileExistsError as exc:
        raise ValueError('reused holdout') from exc
    cases = []
    for i, data in enumerate(inputs):
        label = f'private[{i}] length {len(data)}'
        output = _observe(reference, data, 0, _count(data), f'reference {label}')
        cases.append((label, data, output))
    return digest, cases


def compare(unit: str, folder: Path, binary: Path, verified_sha256: str, *, retired=None) -> dict:
    reference = folder.absolute() / 'reference'
    evidence = folder / 'public.json'
    binary = binary.absolute()
    try:
        expected = _recording(unit, _source(unit), reference, capture=False)
        raw = evidence.read_bytes()
        if raw != _encode(expected):
            raise ValueError('stale reference or invalid public recording')
        recording = json.loads(raw)
        frozen = _hash(binary.read_bytes())
        if frozen != verified_sha256:
            raise ValueError('candidate differs from verdict')
        summary = dict(_summary(recording), binary_sha256=frozen, private_cases=0)
        private = []
        if unit == 'count_nonzero':
            digest, private = _private(folder, reference, retired)
            summary.update(private_cases=len(private), private_sha256=digest)
            if _hash(binary.read_bytes()) != frozen:
                raise ValueError('candidate changed during sampling')
        for case, (label, data, status, _) in zip(recording['cases'], _public(unit), strict=True):
            _observe(binary, data, status, case['stdout'].encode(), label)
        for label, data, output in private:
            _observe(binary, data, 0, output, label)
        if _hash(binary.read_bytes()) != frozen:
            raise ValueError('candidate changed during replay')
        if (evidence.read_bytes() != raw or _hash(_source(unit)) != summary['source_sha256']
                or _hash(reference.read_bytes()) != summary['reference_sha256']):
            raise ValueError('reference evidence changed during replay')
        return summary
    except OSError as exc:
        raise ValueError(f'replay artifact unavailable: {exc}') from exc
