"""Recognize the exact native layouts that may cross the static audit boundary."""
from dataclasses import dataclass
import json
import re

from build_gate import require
from emit import HERE
from exchange import INVARIANT, encode, invariant_variants, project, regular, repair

EXACT = '    ensures exact { result ≡ specs.clip x }\n'.encode()
BOUND = '    ensures bound { result ≤ specs.limit }\n'.encode()


def source_files(root, *, omitted=None):
    """Read real files only. Never build in place or follow links to Bazel outputs."""
    require(root.absolute() == root.resolve() and root.is_dir(), 'expected a real project directory')
    files = {}
    outputs = {'bazel-out', 'bazel-bin', 'bazel-testlogs', 'bazel-' + root.name}

    def visit(folder):
        for path in folder.iterdir():
            if folder == root and (path.name == '.git' or (path.name in outputs and path.is_symlink())):
                continue
            require(not path.is_symlink(), 'source link refused')
            if path.is_dir():
                visit(path)
            else:
                rel = path.relative_to(root).as_posix()
                if omitted is not None and path.name not in ('BUILD', '.bazelversion', 'requirements.json') and not (
                        path.name.endswith(('.rt', '.rs', '.antt', '.bazel', '.bazelrc'))):
                    omitted.append(rel)
                else:
                    files[rel] = regular(path)
    visit(root)
    return files


def _unique(pairs):
    unique = dict(pairs)
    require(len(unique) == len(pairs), 'duplicate requirement')
    return unique


def requirements(raw):
    spec = json.loads(raw, object_pairs_hook=_unique)
    require(isinstance(spec, dict) and set(spec) == {'kind', 'library', 'limit', 'examples',
            'counterexample', 'errors', 'non_goals'}, 'incomplete or unexpected requirement')
    require(spec['kind'] == 'byte-clamp-v1' and spec['errors'] == 'none for u8',
            'only total byte-clamp-v1 with no errors is supported')
    name, limit = spec['library'], spec['limit']
    require(isinstance(name, str) and re.fullmatch(r'[a-z][a-z0-9_]{0,30}', name) and
            name not in ('observer std core rattle native crate self super as async await break const '
                         'continue dyn else enum extern false fn for if impl in let loop match mod move mut '
                         'pub ref return static struct trait true type unsafe use where while yields '
                         'requires ensures invariant decreases').split(),
            'invalid or reserved library name')
    require(type(limit) is int and 1 <= limit <= 254, 'limit must be 1..254')
    goals = spec['non_goals']
    require(isinstance(goals, list) and goals and all(isinstance(g, str) and g.strip() for g in goals),
            'state explicit non-goals')

    def pair(row):
        require(isinstance(row, list) and len(row) == 2 and
                all(type(v) is int and 0 <= v <= 255 for v in row), 'expected [input, output] bytes')
        return row
    require(isinstance(spec['examples'], list), 'expected examples')
    inputs = set()
    for row in spec['examples']:
        x, y = pair(row)
        require(y == min(x, limit) and x not in inputs, f'contradictory or duplicate example at {x}')
        inputs.add(x)
    require({0, limit, limit + 1, 255} <= inputs, 'missing example for 0, limit, limit+1 or 255')
    x, wrong = pair(spec['counterexample'])
    require(x in inputs and min(x, limit) != wrong, 'counterexample must give a wrong output on an example')
    return spec


def generate(spec, *, exact=True):
    """Only validated identifiers and integer literals enter source, never prose."""
    files = {'requirements.json': encode(spec)}
    for path in ('.bazelversion', 'MODULE.bazel', 'scale/BUILD.bazel', 'scale/src/lib.rt',
                 'scale/proofs/Lib.antt', 'scale/specs/Lib.antt', 'observer/BUILD.bazel',
                 'observer/src/main.rt', 'observer/proofs/Lib.antt'):
        data = regular(HERE / 'scale' / path)
        if exact and path == 'scale/src/lib.rt':
            require(data.count(BOUND) == 1, 'expected a single bound')
            data = data.replace(BOUND, BOUND + EXACT)
        data = data.replace(b'80', str(spec['limit']).encode()).replace(b'scale', spec['library'].encode())
        files[path.replace('scale/', spec['library'] + '/')] = data
    return files


@dataclass(frozen=True)
class Layout:
    unit: str
    driver: str
    library: str | None
    spec: dict
    exact: bool
    broken: bool


def recognize(files):
    """Do not treat static inventory guesses or project configuration as build permission."""
    if 'requirements.json' in files:
        spec = requirements(files['requirements.json'])
        name = spec['library']
        exact = EXACT in files.get(f'{name}/src/lib.rt', b'')
        approved = generate(spec, exact=exact)
        approved['requirements.json'] = files['requirements.json']
        proof = f'{name}/proofs/Lib.antt'
        submitted = files.get(proof, b'')
        broken = not submitted.strip() or submitted == b'-- Missing automation\n'
        if broken:
            approved[proof] = submitted
        require(approved == files, 'unrecognized library edit, static audit only')
        return Layout('clamp', 'observer', name, spec, exact, broken)
    approved = project('count_nonzero')
    inv = files.get(INVARIANT)
    require(inv in invariant_variants(approved[INVARIANT]) and files == approved | {INVARIANT: inv},
            'unsupported native layout, static audit only')
    return Layout('count_nonzero', 'sequence', None, {}, True, inv != approved[INVARIANT])


def change(layout, files, command, goals):
    """One clause or one diagnosed proof edit, never both."""
    if command == 'strengthen':
        require(layout.library and not layout.exact, 'exact property already present')
        path = f'{layout.library}/src/lib.rt'
        after = files | {path: files[path].replace(BOUND, BOUND + EXACT)}
    else:
        require(layout.broken and goals, 'no supported failed proof obligation')
        if layout.library:
            path = f'{layout.library}/proofs/Lib.antt'
            after = files | {path: (HERE / 'scale/scale/proofs/Lib.antt').read_bytes()}
        else:
            after = repair(layout.unit, files, goals)
            require(after is not None, 'no matching invariant repair')
    revised = recognize(after)
    require(revised.exact or command == 'repair', 'missing strengthened property')
    return after
