"""A closed manual exchange: trust the local distribution, never a proposed patch."""
import json
import re
import subprocess
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

import contracts
import replay
from build_gate import require
from emit import HERE, PIN
from proof import CRATES, hashes

TARGETS = {**CRATES, 'checked_percent': 'checked'}
BEGIN = b'    // BEGIN implementation\n'
END = b'    // END implementation\n'
INVARIANT = 'sequence/proofs/Invariants.antt'
CONSERVATION = '(now.count + nonzeros now.bytes.now ≡ nonzeros now.args.bytes.now)\n      × '.encode()
MEASURE = 'λ now. length now.bytes;'.encode()
CONSTANT = 'λ now. 0;'.encode()


def encode(obj):
    return (json.dumps(obj, ensure_ascii=False, sort_keys=True, indent=2) + '\n').encode()


def identity(files):
    return sha256(encode(hashes(files))).hexdigest()


def regular(path):
    require(not path.is_symlink() and path.is_file() and path.stat().st_nlink == 1,
            f'expected unaliased regular file: {path.name}')
    return path.read_bytes()


def read_tree(root):
    require(not root.is_symlink() and root.is_dir(), f'missing or linked {root.name}')
    files = {}
    for path in root.rglob('*'):
        require(not path.is_symlink(), 'link in exchange')
        if not path.is_dir():
            files[path.relative_to(root).as_posix()] = regular(path)
    return files


def materialize(root, files):
    # Keys come only from local templates, never from task metadata.
    root.mkdir()
    for key, data in files.items():
        path = root / key
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('xb') as stream:
            stream.write(data)


def project(unit):
    crate = TARGETS[unit]
    source = {'percent': 'main.rt', 'sequence': 'sequence/src/main.rt', 'checked': 'checked/main.rt'}
    header, rest = (HERE / source[crate]).read_bytes().split(b'\n{\n', 1)
    body, driver = rest.split(b'\n}\n', 1)
    code = header + b'\n{\n' + BEGIN + body + b'\n' + END + b'}\n' + driver
    seq = HERE / 'sequence'
    files = {
        '.bazelversion': b'9.3.1\n',
        'MODULE.bazel': b'bazel_dep(name = "rattle")\n',
        f'{crate}/BUILD.bazel': (seq / 'BUILD.bazel').read_bytes().replace(b'"sequence"', f'"{crate}"'.encode()),
        f'{crate}/src/main.rt': code,
        f'{crate}/proofs/Lib.antt': (seq / 'proofs/Lib.antt').read_bytes(),
    }
    if crate == 'sequence':
        files[INVARIANT] = (HERE / INVARIANT).read_bytes()
        files['sequence/specs/Lib.antt'] = (seq / 'specs/Lib.antt').read_bytes()
    else:
        files[f'{crate}/specs/Lib.antt'] = (HERE / 'percent.antt').read_bytes() + (HERE / 'bounds.antt').read_bytes()
    return files


def review_files(cli, unit):
    crate = TARGETS[unit]
    target = project(unit)
    spec = contracts.draft(unit)
    contracts.validate(unit, spec)
    baseline = {'Cargo.toml': b'[package]\nname="pilot"\nversion="0.0.0"\nedition="2024"\n',
                'src/main.rs': replay._source(unit)}
    with TemporaryDirectory() as tmp:
        root = Path(tmp) / 'baseline'
        materialize(root, baseline)
        plan = json.loads(subprocess.check_output([cli, 'plan', root, '--json'], timeout=10))
    key = f'pilot::{unit}'
    symbol = plan['units'][key]
    regions = {f'{crate}/src/main.rt': 'implementation markers: same control flow, byte literals only'}
    consumers = (['count_nonzero'] if crate == 'sequence' else ['clamp_percent', 'checked_percent'])
    if crate == 'sequence':
        regions[INVARIANT] = 'prefix conservation and remaining-length measure only'
    corpus = [{'input': sha256(data).hexdigest(), 'exit': status, 'output': sha256(output).hexdigest()}
              for _, data, status, output in replay._public(unit)]
    task = dict(schema=1, unit=unit, upstream=PIN, target=f'//{crate}:{crate}',
                rust=dict(key=key, signature=symbol['signature'], digest=symbol['digest'],
                          revision=plan['revision'], features=plan['feature_id']),
                rattle=f'{crate}::{unit}', baseline=hashes(baseline), template=hashes(target),
                lemma_consumers=consumers, editable=regions,
                request='Return only the changed files under candidate/. No contract changes.',
                review='External acknowledgement of this entire review tree required before porting.',
                policy=dict(attempts_per_goal=3, max_seconds=7200, comparator='exact-v1',
                            level='L5 pure computation', exceptions=[], promotion='blocked'),
                cases=spec['clauses'][0]['examples'], diagnostics=[],
                public_corpus=sha256(encode(corpus)).hexdigest(),
                private_cases=32 if crate == 'sequence' else 0,
                comparator=hashes({'replay.py': (HERE / 'replay.py').read_bytes(),
                                   'corpus.py': (HERE.parent / 'source/corpus.py').read_bytes()}))
    return {'task.json': encode(task), 'contract.json': encode(spec),
            **{f'baseline/{k}': v for k, v in baseline.items()},
            **{f'example/{k}': v for k, v in target.items()}}


def scaffold(unit, example):
    files = project(unit)
    if not example:
        key = f'{TARGETS[unit]}/src/main.rt'
        before, rest = files[key].split(BEGIN)
        files[key] = before + BEGIN + b'    // TODO: supply the pure body\n' + END + rest.split(END)[1]
    return files


def invariant_variants(good):
    require(good.count(CONSERVATION) == good.count(MEASURE) == 1, 'unknown invariant template')
    for prefix in (True, False):
        for decreasing in (True, False):
            value = good if prefix else good.replace(CONSERVATION, b'')
            yield value if decreasing else value.replace(MEASURE, CONSTANT)


def validate_patch(unit, files):
    approved = project(unit)
    require(files.keys() == approved.keys(), 'unexpected or missing project file')
    key = f'{TARGETS[unit]}/src/main.rt'
    for path, data in files.items():
        expected = approved[path]
        if path == key:
            before, rest = expected.split(BEGIN)
            body, after = rest.split(END)
            require(data.startswith(before + BEGIN) and data.endswith(END + after),
                    'inline contract, signature or driver changed')
            edit = data[len(before + BEGIN):-len(END + after)]
            require(b'TODO' not in edit and edit.strip(), 'incomplete scaffold')
            # Match the entire reviewed grammar, not a blacklist of directives.
            chunks = re.split(rb'(?<![a-zA-Z0-9_])(?:100|0|1)\b', body)
            pattern = rb'(?:0|[1-9][0-9]{0,2})'.join(map(re.escape, chunks))
            require(re.fullmatch(pattern, edit) and all(int(n) <= 255 for n in re.findall(rb'\d+', edit)),
                    'implementation outside reviewed grammar, review changed execution paths separately')
        elif path == INVARIANT:
            require(data in invariant_variants(expected), 'unreviewed proof change')
        else:
            require(data == expected, f'protected file or stale lemma: {path}')


def repair(unit, files, goals):
    """Only reinstate a known fact for the actual failing obligation."""
    if unit != 'count_nonzero':
        return None
    good = project(unit)[INVARIANT]
    old = new = files[INVARIANT]
    for goal in goals:
        if goal['name'] == 'returns' and CONSERVATION not in new:
            new = good if MEASURE in new else good.replace(MEASURE, CONSTANT)
        if goal['name'] == 'loop-bytes-smaller':
            new = new.replace(CONSTANT, MEASURE)
    if new != old:
        patched = files | {INVARIANT: new}
        validate_patch(unit, patched)
        return patched
