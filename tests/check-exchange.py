"""CLI exchange and diagnosis controls. Never run an edited build as a test oracle."""
from contextlib import contextmanager
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'feasibility/rattle'))
from exchange import CONSERVATION, CONSTANT, INVARIANT, MEASURE, project, repair
from repair import diagnose


def check(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def call(work, unit, *args, reject=None):
    process = subprocess.run([sys.argv[1], *args, '--work', work, '--unit', unit, '--json'],
                             capture_output=True, text=True, timeout=15)
    data = json.loads(process.stdout)
    check(data['promotion'] == 'blocked', 'local approval authorized promotion')
    if reject:
        check(process.returncode == 1 and reject in data.get('error', ''), (reject, data))
        check(not (work / unit / 'runs').exists(), 'ran before patch validation')
    else:
        check(process.returncode == 0 and data['proof'] == 'not_run', data)
    return data


@contextmanager
def change(path, before, after):
    original = path.read_bytes()
    check(before in original, 'mutation missing')
    try:
        path.write_bytes(original.replace(before, after, 1))
        yield
    finally:
        path.write_bytes(original)


with TemporaryDirectory() as tmp:
    root = Path(tmp)
    prove = ['prove', '--candidate', '--tree', root.with_name(root.name + '-missing-upstream')]
    unit = 'clamp_percent'
    home = root / unit
    draft = call(root, unit, 'specify')
    task = json.loads((home / 'review/task.json').read_text())
    check(task['rust']['key'] == 'pilot::clamp_percent' and task['rattle'] == 'percent::clamp_percent',
          'wrong symbol mapping')
    call(root, unit, 'port', '--review', '0'*64, reject='incorrect review')
    call(root, unit, 'port', '--review', draft['review'])
    call(root, unit, *prove, reject='incomplete scaffold')
    src = home / 'candidate/percent/src/main.rt'
    src.write_bytes((home / 'review/example/percent/src/main.rt').read_bytes())
    for rel, old, new, reason in (
        ('review/contract.json', b'min(x, 100)', b'result', 'stale review'),
        ('review/baseline/src/main.rs', b'100', b'99', 'baseline'),
        ('reviewed.json', b'clamp_percent', b'other', 'acknowledgement'),
        ('candidate/percent/src/main.rt', b'ensures', b'requires', 'inline contract'),
        ('candidate/percent/src/main.rt', b'if x', b'evil(); if x', 'grammar'),
        ('candidate/percent/src/main.rt', b'clamp_percent(x)', b'twin(x)', 'driver'),
        ('candidate/percent/specs/Lib.antt', b'min n 100', b'min n 99', 'stale lemma'),
        ('candidate/percent/proofs/Lib.antt', b'pub', b'axiom', 'protected'),
        ('candidate/percent/BUILD.bazel', b'True', b'False', 'protected'),
    ):
        with change(home / rel, old, new):
            call(root, unit, *prove, reject=reason)
    extra = home / 'candidate/.bazelrc'
    extra.write_text('build --nobuild\n')
    call(root, unit, *prove, reject='unexpected')
    extra.unlink()
    extra.symlink_to(src)
    call(root, unit, *prove, reject='link')
    extra.unlink()
    alias = root / 'alias'
    alias.hardlink_to(src)
    call(root, unit, *prove, reject='unaliased')
    alias.unlink()
    print('PASS M2 mapping, manual review, scaffold and protected exchange boundaries')

    unit = 'count_nonzero'
    token = call(root, unit, 'specify')['review']
    call(root, unit, 'port', '--example', '--review', token)
    path = root / unit / 'candidate' / INVARIANT
    with change(path, b'loop-bytes =', b'axiom loop-bytes ='):
        call(root, unit, *prove, reject='unreviewed proof')
    original = project(unit)
    broken = original | {INVARIANT: original[INVARIANT].replace(CONSERVATION, b'').replace(MEASURE, CONSTANT)}
    diagnostic = '''error: `count_nonzero` has goals that its tactic doesn't prove
 --> sequence/src/main.rt:2:1
      args : { bytes : slice-RefSlice-Value ℕ; }
    goal returns, line 13 : ⟦result ≡ specs.nonzeros bytes.now⟧
'''
    category, goals = diagnose(unit, 1, diagnostic)
    check(category == 'obligation' and goals[0]['line'] == 13 and goals[0]['facts'], 'lost goal scope')
    prefix = repair(unit, broken, goals)
    check(prefix[INVARIANT] == original[INVARIANT].replace(MEASURE, CONSTANT), 'repaired unrelated goal')
    check(repair(unit, prefix, [{'name': 'loop-bytes-smaller'}]) == original, 'wrong measure')
    for message, expected in [('not yet supported', 'unsupported'), ('OutOfMemory', 'resource'),
                              ('missing Bazel', 'tool')]:
        check(diagnose(unit, 1, message) == (expected, []), 'mistook tool failure for a goal')
    print('PASS proof scope, diagnostic categories and targeted repair')
