"""A closed caller profile. No user-supplied names or contents enter these cases."""
from dataclasses import dataclass, field
from itertools import groupby
from pathlib import Path
from random import Random
import subprocess

from bench import _workloads


@dataclass(frozen=True)
class Case:
    name: str
    args: tuple = ()
    stdin: bytes = b''
    files: dict = field(default_factory=dict)
    error: bytes = b''

    def expected(self):
        files = dict(self.files)
        if self.error:
            return b'', self.error, 1, files
        paths = [x for x in self.args if x not in ('-i', '-u', '-d')]
        data = files[paths[0]] if paths and paths[0] != '-' else self.stdin
        rows = data.removesuffix(b'\n').split(b'\n') if data else []
        output = bytearray()
        for _, group in groupby(rows, bytes.lower if '-i' in self.args else None):
            row = next(group)
            repeated = next(group, None) is not None
            if ('-u' in self.args and repeated) or ('-d' in self.args and not repeated):
                continue
            output.extend(row + b'\n')
        if len(paths) == 2 and paths[1] != '-':
            files[paths[1]] = bytes(output)
            output.clear()
        return bytes(output), b'', 0, files


def corpus(seed=None):
    simple = b'alpha\nalpha\nALPHA\nalpha\nbeta\n\n\nalpha'
    binary = b'\x00Z\n\x00z\n\xff\n\xfe\n\xfe\n\r\n\n\x00'
    yield Case('empty')
    yield Case('empty-lines', (), b'\n\n')
    yield Case('unterminated', (), b'x')
    yield Case('long-line', (), (b'A' * 65536 + b'\n') * 2)
    for index, args in enumerate([(), ('-i',), ('-d',), ('-u',), ('-i', '-d'), ('-u', '-i'),
                                  ('-d', '-u'), ('-u', '-u')]):
        yield Case(f'runs-{index}', args, simple)
        yield Case(f'bytes-{index}', args, binary)
    for name, (flags, data, _) in _workloads().items():
        if data:
            yield Case(name, tuple(flags), data)
    yield Case('named-input', ('in',), b'ignored', {'in': simple})
    yield Case('stdout', ('-d', 'in', '-'), b'', {'in': simple})
    yield Case('stdin', ('-i', '-', 'out'), binary)
    yield Case('both-dashes', ('-', '-'), simple)
    yield Case('replace', ('-u', 'in', 'out'), b'', {'in': simple, 'out': b'stale' * 200})
    yield Case('create', ('in', 'state'), b'', {'in': simple, 'untouched': binary})
    yield Case('empty-output', ('in', 'out'), b'', {'in': b'', 'out': binary})
    help_line = b"Try 'uniq --help' for more information.\n"
    yield Case('bad-flag', ('-x',), simple, {}, b"uniq: invalid option -- 'x'\n" + help_line)
    yield Case('extra', ('a', 'b', 'c'), b'', {}, b"uniq: extra operand 'c'\n" + help_line)
    yield Case('read-error', ('missing', 'out'), b'', {'out': simple},
               b'uniq: missing: No such file or directory\n')
    yield Case('write-error', ('-', 'missing/out'), simple, {},
               b'uniq: missing/out: No such file or directory\n')


    if seed is not None:
        rng = Random(seed)
        for i in range(32):
            args = ((), ('-i',), ('-d',), ('-u', '-i'))[i % 4]
            rows = []
            for _ in range(12):
                row = rng.randbytes(rng.randrange(80)).replace(b'\n', b'\0')
                rows.extend([row] * rng.randint(1, 3))
                if rng.randrange(2):
                    rows.append(row.swapcase())
            yield Case(f'fresh-{i:02d}', args, b'\n'.join(rows) + b'\n' * rng.randrange(2))


def setup(path: Path, case: Case):
    path.mkdir()
    for name, content in case.files.items():
        (path / name).write_bytes(content)


def check(case, path, stdout, stderr, status):
    listing = {}
    for p in path.iterdir():
        if p.is_symlink() or not p.is_file() or p.stat().st_mode & 0o7777 != 0o600:
            raise ValueError(f'{case.name}: unexpected file type or mode')
        listing[p.name] = p.read_bytes()
    if (stdout, stderr, status, listing) != case.expected():
        raise ValueError(f'{case.name}: original differs from frozen contract')


def compare(runner, original, candidate, root, case):
    folder = root / case.name
    folder.mkdir()
    (folder / 'stdin').write_bytes(case.stdin)
    for role in ('original', 'candidate'):
        setup(folder / role, case)
    pair = subprocess.run([runner, original, candidate, folder, *case.args],
                          capture_output=True, timeout=15, env={})
    if pair.returncode:
        raise ValueError(f'{case.name}: ' + pair.stderr.decode(errors='replace').strip())
    check(case, folder / 'original', (folder / 'stdout').read_bytes(),
          (folder / 'stderr').read_bytes(), int((folder / 'status').read_text()))


def replay(original, root, seed=None):
    root.mkdir()
    passed = []
    for case in corpus(seed):
        folder = root / case.name
        setup(folder, case)
        proc = subprocess.run(['uniq', *case.args], executable=original, cwd=folder,
                              env={'LC_ALL': 'C'}, input=case.stdin, capture_output=True, timeout=5)
        check(case, folder, proc.stdout, proc.stderr, proc.returncode)
        passed.append(case.name)
    return passed
