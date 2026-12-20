"""M7 snapshot oracle and optional differential test of a research CLI."""
from copy import deepcopy
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

FIXTURE = Path(__file__).resolve().parent / 'fixtures/branches'
CAP = 'branches::limits::cap'
LEFT = 'branches::api::left'


def invalidation(old, current):
    before, after = old['units'], current['units']
    keys = before.keys() | after.keys()
    mode = current.get('analysis_mode', 'syntax')

    def signature(unit):
        return unit['digest'].encode('utf-8'), set(unit['dependencies'])

    changed = {key for key in keys if key not in before or key not in after
               or signature(before[key]) != signature(after[key])}
    reason = None
    if (old['feature_id'] != current['feature_id']
            or old.get('default_features', True) != current.get('default_features', True)):
        reason = 'feature set changed'
    elif old['configuration'] != current['configuration']:
        reason = 'manifest, lock, build or module context changed'
    elif mode == 'syntax':
        if (old['incomplete'] or current['incomplete']) and (changed or old['revision'] != current['revision']):
            reason = 'possible hidden edges in old or new inventory'
    else:
        old_haz = bool((old.get('resolution') or {}).get('package_wide_hazards', ['missing']))
        new_haz = bool((current.get('resolution') or {}).get('package_wide_hazards', ['missing']))
        if (old_haz or new_haz) and (changed or old['revision'] != current['revision']):
            reason = 'package-wide unresolved hazard in old or new inventory'
    if reason:
        return dict(scope='package', reason=reason, changed=sorted(changed), invalidated=sorted(keys))

    if mode == 'metadata':
        if not changed and old['revision'] == current['revision']:
            return dict(scope='callers', reason='changed units and their transitive callers in either snapshot',
                        changed=[], invalidated=[])
        catalog = current['catalog']
        def has_unknown(unit):
            return any(catalog.get(f['rule'], {}).get('severity') == 'unknown' for f in unit['findings'])
        uncertain = {k for k in keys if (k in before and has_unknown(before[k]))
                     or (k in after and has_unknown(after[k]))}
        affected = changed | uncertain
        while True:
            callers = {key for units in (before, after) for key, unit in units.items()
                       if affected.intersection(unit['dependencies'])}
            if callers <= affected:
                break
            affected.update(callers)
        if not uncertain:
            return dict(scope='callers', reason='changed units and their transitive callers in either snapshot',
                        changed=sorted(changed), invalidated=sorted(affected))
        return dict(scope='callers_and_uncertain',
                    reason='changed units, units with unresolved edges/dispatch/macros, and their transitive callers',
                    changed=sorted(changed), invalidated=sorted(affected))

    # Fixed point over both snapshots, independent of planner traversal order.
    affected = changed.copy()
    while True:
        callers = {key for units in (before, after) for key, unit in units.items()
                   if affected.intersection(unit['dependencies'])}
        if callers <= affected:
            break
        affected.update(callers)
    return dict(scope='callers', reason='changed units and their transitive callers in either snapshot',
                changed=sorted(changed), invalidated=sorted(affected))


def cases(base):
    yield 'unchanged', base
    digest = base['units'][CAP]['digest']
    for i in range(64):
        old = deepcopy(base)
        replacement = '1' if digest[i] == '0' else '0'
        old['units'][CAP]['digest'] = digest[:i] + replacement + digest[i + 1:]
        yield f'byte-{i}', old
    for name, value in [('empty', ''), ('short', digest[:-1]), ('overlong', digest + '0'),
                        ('unicode-64-bytes', 'é' * 32), ('unicode-64-chars', 'é' * 64),
                        ('nul', digest[:-1] + '\0'), ('case', digest.upper())]:
        old = deepcopy(base)
        old['units'][CAP]['digest'] = value
        yield name, old

    for name, deps in [('dependency-only', []), ('duplicate-edge', [CAP, CAP])]:
        old = deepcopy(base)
        old['units'][LEFT]['dependencies'] = deps
        yield name, old
    old = deepcopy(base)
    del old['units'][CAP]
    yield 'added', old
    old = deepcopy(base)
    old['units']['branches::gone'] = old['units'].pop(CAP)
    old['units'][LEFT]['dependencies'] = ['branches::gone']
    yield 'removed-and-added', old
    old = deepcopy(base)
    old['units']['branches::gone'] = deepcopy(old['units'][CAP])
    yield 'removed', old
    old = deepcopy(base)
    for key in sorted(old['units'])[::2]:
        old['units'][key]['digest'] = '!' * 64
    yield 'alternating', old
    old = deepcopy(old)
    old['incomplete'] = True
    yield 'hidden', old
    yield 'configuration-before-hidden', dict(old, configuration='different')
    yield 'no-shared-keys', dict(base, units={})


def plan(cli, root, *args):
    result = subprocess.run([cli, 'plan', root, *args, '--json'], capture_output=True,
                            env={'PATH': str(root / 'no-tools')}, timeout=15)
    if result.returncode:
        raise RuntimeError(f'{cli} {args}: exit {result.returncode}: {result.stderr[:500]!r}')
    return result.stdout


def rollback(tmp, reference, candidate):
    fixture = tmp / 'branches'
    snapshot = tmp / 'rollback.json'
    snapshot.write_bytes(plan(reference, fixture))
    args = ('--since', snapshot)
    expected = plan(reference, fixture, *args)
    # A private copy proves which implementation ran without touching the bundle.
    cli = shutil.copy(candidate, tmp / 'isolated-cli')
    worker = tmp / 'rattle-difference'
    for fault in ('missing', 'substituted'):
        if fault == 'substituted':
            worker.write_bytes(b'unapproved executable')
            worker.chmod(0o500)
        for mode in [(), ('--engine', 'shadow'), ('--engine', 'rattle')]:
            proc = subprocess.run([cli, 'plan', fixture, '--json', *args, *mode],
                                  env={}, capture_output=True, timeout=10)
            message = b'wrong comparator image' if fault == 'substituted' else b'Rattle comparison:'
            if proc.returncode != 1 or proc.stdout or message not in proc.stderr:
                raise AssertionError(f'{fault} comparator did not block {mode or "default"}')
        if plan(cli, fixture, *args, '--engine', 'rust') != expected:
            raise AssertionError('rollback still depends on native worker')
    shutil.copy(candidate.with_name(worker.name), worker.with_suffix('.clean'))
    worker.with_suffix('.clean').replace(worker)
    if plan(cli, fixture, *args) != expected:
        raise AssertionError('restored worker changed the plan')
    print('PASS default and shadow fail closed, Rust rollback, restored default')


def check_metadata_oracle(tmp, cli):
    ws_fixture = Path(__file__).resolve().parent / 'fixtures/workspace'
    if not ws_fixture.exists():
        return
    ws = shutil.copytree(ws_fixture, tmp / 'meta-ws')
    snap = tmp / 'meta-old.json'

    def meta_plan(*args):
        result = subprocess.run(
            [cli, 'plan', ws, '--package', 'app-lib', '--metadata', *args, '--json'],
            capture_output=True, timeout=30,
        )
        if result.returncode:
            raise RuntimeError(f'metadata plan {args}: exit {result.returncode}: {result.stderr[:500]!r}')
        return result.stdout

    base = json.loads(meta_plan())
    cases_meta = []
    # 1. Unchanged
    cases_meta.append(('meta-unchanged', base))
    # 2. Clean single-unit digest change -> scope=callers
    edited = deepcopy(base)
    d = edited['units']['math-ops::double_meter']['digest']
    edited['units']['math-ops::double_meter']['digest'] = ('1' if d[0] == '0' else '0') + d[1:]
    cases_meta.append(('meta-clean-callers', edited))
    # 3. Uncertain unit present -> scope=callers_and_uncertain
    unc = deepcopy(edited)
    unc['units']['app-lib::caller_fast']['findings'].append(
        {'rule': 'dispatch', 'line': 1, 'evidence': 'synthetic unknown'}
    )
    cases_meta.append(('meta-uncertain', unc))
    # 4. Package-wide hazard -> scope=package
    haz = deepcopy(edited)
    haz['resolution']['package_wide_hazards'] = ['impl_Drop:app-lib:1']
    cases_meta.append(('meta-hazard', haz))
    # 5. default_features change -> scope=package
    ndf = deepcopy(base)
    ndf['default_features'] = False
    cases_meta.append(('meta-default-features', ndf))

    for name, old in cases_meta:
        snap.write_text(json.dumps(old, ensure_ascii=False), encoding='utf-8')
        expected = deepcopy(base)
        expected['plan']['invalidation'] = invalidation(old, base)
        raw = meta_plan('--since', snap)
        actual = json.loads(raw)
        if actual != expected:
            raise AssertionError(
                f"{name}: metadata oracle mismatch, expected {expected['plan']['invalidation']}, "
                f"got {actual['plan'].get('invalidation')}"
            )
    print(f'PASS {len(cases_meta)} metadata snapshot oracle cases')


def check(tmp, reference, candidate=None):
    root = shutil.copytree(FIXTURE, tmp / 'branches')
    snapshot = tmp / 'old.json'
    base = json.loads(plan(reference, root))
    if len(base['units']) != 9 or base['incomplete'] or any(
            len(unit['digest'].encode()) != 64 for unit in base['units'].values()):
        raise AssertionError('unexpected M2 fixture inventory')

    def compare(name, old, current, *flags):
        snapshot.write_text(json.dumps(old, ensure_ascii=False), encoding='utf-8')
        args = ('--since', snapshot)
        expected = deepcopy(current)
        expected['plan']['invalidation'] = invalidation(old, current)
        raw = plan(reference, root, *args, *flags)
        actual = json.loads(raw)
        if actual != expected:
            raise AssertionError(f"{name}: reference plan mismatch, expected {expected['plan']['invalidation']}, "
                                 f"got {actual['plan'].get('invalidation')}")
        if candidate:
            for engine in (None, 'rust', 'shadow', 'rattle'):
                option = ('--engine', engine) if engine else ()
                output = plan(candidate, root, *args, *option, *flags)
                if output != raw:
                    offset = next((i for i, (a, b) in enumerate(zip(raw, output)) if a != b),
                                  min(len(raw), len(output)))
                    raise AssertionError(f'{name}: {engine or "default"} stdout differs at byte {offset}: '
                                         f'{raw[offset:offset+60]!r} != {output[offset:offset+60]!r}')

    count = 0
    for name, old in cases(base):
        compare(name, old, base)
        count += 1
    flags = ('--features', 'fast,small')
    featured = json.loads(plan(reference, root, *flags))
    if featured['feature_id'] == base['feature_id']:
        raise AssertionError('feature selection did not change feature identity')
    compare('features', base, featured, *flags)
    source = root / 'src/limits.rs'
    source.write_text(source.read_text().replace('100', '99'))
    current = json.loads(plan(reference, root))
    if invalidation(base, current)['changed'] != [CAP]:
        raise AssertionError('expected a single cap change in M2 fixture')
    compare('source-edit', base, current)
    # Generate a longer batch with a mix of real source changes and unchanged units.
    def generated(edit):
        functions = [f'pub fn item{i:03}() -> u8 {{ {i + int(edit and i % 3 == 0)} }}'
                     for i in range(129)]
        (root / 'src/lib.rs').write_text('\n'.join(functions))
        return json.loads(plan(reference, root))

    before, after = generated(False), generated(True)
    if len(invalidation(before, after)['changed']) != 43:
        raise AssertionError('expected every third generated unit to change')
    compare('generated-batch', before, after)
    if candidate:
        rollback(tmp, reference, candidate)
        check_metadata_oracle(tmp, candidate)
    print(f'PASS {count + 3} snapshot cases: reference oracle' +
          (' and exact default/rust/shadow/rattle stdout' if candidate else ''))


if __name__ == '__main__':
    if len(sys.argv) not in (2, 3):
        sys.exit('usage: python3 -B tests/check-self.py OLD_CLI [NEW_CLI]')
    with tempfile.TemporaryDirectory() as directory:
        check(Path(directory), *(Path(arg).resolve(strict=True) for arg in sys.argv[1:]))
