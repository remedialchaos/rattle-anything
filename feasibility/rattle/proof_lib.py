"""Compose only verified, pinned, single-module AnTT sources."""
from hashlib import sha256
import re

from build_gate import require, strict
from emit import HERE, PIN

ROOT = HERE / 'proof_lib'
IDS = (
    'byte_predicates',
    'checked_arith',
    'option_result',
    'range',
    'slice_invariants',
    'string_utf8',
    'struct_fields',
    'vec_invariants',
)
FIELDS = set('id file sha256 category keywords exports assumptions applicability near_miss example_unit'.split())


def _catalog():
    index = strict((ROOT / 'index.json').read_bytes())
    require(set(index) == {'schema', 'toolchain_pin', 'modules'} and
            index['schema'] == 'rattle-anything/proof-lib-v1' and index['toolchain_pin'] == PIN and
            [m['id'] for m in index['modules']] == list(IDS), 'invalid proof catalog')
    sources = {}
    for m in index['modules']:
        name = m['id']
        require(set(m) == FIELDS and m['file'] == name+'.antt' and
                m['category'] == ('range_bounds' if name == 'range' else name), 'invalid proof entry')
        for key in ('keywords', 'exports', 'assumptions'):
            require(isinstance(m[key], list) and m[key] and all(type(v) is str and v for v in m[key]), key)
        for key in ('applicability', 'near_miss', 'example_unit'):
            require(type(m[key]) is str and m[key], key)
        path = ROOT / m['file']
        require(not path.is_symlink(), 'linked proof source')
        data = path.read_bytes()
        require(sha256(data).hexdigest() == m['sha256'], 'proof digest mismatch')
        sources[name] = data.decode()
    return index, sources


def load_catalog():
    return _catalog()[0]


def compose_specs(module_ids: list[str], extra_body: str = '') -> tuple[bytes, dict]:
    catalog, sources = _catalog()
    require(module_ids and len(set(module_ids)) == len(module_ids) and set(module_ids) <= sources.keys(),
            'unknown or duplicate module')
    imports, digests, bodies, exports = {}, {}, [], set()
    for m in catalog['modules']:
        name = m['id']
        if name not in module_ids:
            continue
        digests[name] = m['sha256']
        lines = sources[name].splitlines()
        while lines and (not lines[0].strip() or lines[0].startswith('--')):
            lines.pop(0)
        require(lines and lines.pop(0) == 'mod specs where', 'missing module header')
        body = []
        for line in lines:
            if line.lstrip().startswith('from '):
                match = re.fullmatch(r'from ([\w.]+) use ([^,\s]+(?:, [^,\s]+)*)', line)
                require(match and not body, 'expected single-line imports before definitions')
                imports.setdefault(match[1], set()).update(match[2].split(', '))
            elif body or line.strip():
                require(body or line.startswith(('abbrev pub ', 'pub ', '--')), 'unexpected continuation')
                body.append(line)
        text = '\n'.join(body).strip()
        require(re.findall(r'^(?:abbrev )?pub (\w+) :', text, re.M) == m['exports'], 'exports mismatch')
        bodies.append(text)
    bodies.append(extra_body.strip())
    for body in bodies:
        for symbol in re.findall(r'^(?:abbrev )?pub (\w+)', body, re.M):
            require(symbol not in exports, 'duplicate export')
            exports.add(symbol)
    banner = [f'-- {key} sha256:{value}' for key, value in digests.items()]
    uses = [f'from {mod} use {", ".join(sorted(items))}' for mod, items in sorted(imports.items())]
    data = ('\n'.join(['mod specs where', '', *banner, *uses]) + '\n\n' +
            '\n\n'.join(filter(None, bodies)) + '\n').encode()
    return data, dict(modules=digests, composed_sha256=sha256(data).hexdigest())
