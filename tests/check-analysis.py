"""Black-box M2 gates. Only compile the trusted fixture and generated drivers."""
from ast import literal_eval
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

CLI = Path(sys.argv[1]).resolve(strict=True)
FIXTURE = Path(__file__).parent / 'fixtures/branches'
CAP = 'branches::limits::cap'
LEFT = 'branches::api::left'
RIGHT = 'branches::api::right'
OUTER = 'branches::outer'


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def invoke(root, command, *args, fail=False):
    # An analyzed package has no permission to start tools, even for --since.
    result = subprocess.run([CLI, command, root, *args], capture_output=True, text=True,
                            env={'PATH': str(root / 'no-tools')}, timeout=15)
    require(result.returncode == int(fail), f'{command}: {result.stderr[:300]}')
    if fail:
        require(not result.stdout, 'failed command produced usable output')
        return result.stderr
    return result.stdout


def plan(root, *args):
    needs_diff = '--since' in args and not CLI.with_name('rattle-difference').exists()
    needs_budget = '--routes' in args and not CLI.with_name('rattle-budget').exists()
    if (needs_diff or needs_budget) and '--engine' not in args:
        args = (*args, '--engine', 'rust')
    return json.loads(invoke(root, 'plan', '--json', *args))


def save(path, obj):
    path.write_text(json.dumps(obj))
    return path


def graph(root, tmp):
    raw = invoke(root, 'plan', '--json')
    require(raw == invoke(root, 'plan', '--json'), 'non-deterministic plan')
    first = json.loads(raw)
    units, order = first['units'], first['plan']['proof_order']
    require(not first['incomplete'] and len(units) == 9, 'resolved fixture is incomplete')
    require(units[LEFT]['dependencies'] == units[RIGHT]['dependencies'] == [CAP], 'alias or super lost')
    require(units['branches::unsupported']['status'] == 'blocked', 'async export not blocked')
    require([g['members'] for g in order if g['cycle']] == [['branches::first', 'branches::second']],
            'mutual recursion split')
    ranks = {key: i for i, group in enumerate(order) for key in group['members']}
    require(ranks[CAP] < ranks[LEFT] < ranks[OUTER] and ranks[CAP] < ranks[RIGHT], 'caller before callee')
    require(not first['plan']['switch_order'] and not first['plan']['switch_authorized'], 'unqualified switch')
    old = save(tmp / 'first.json', first)
    require(first['catalog_version'] == 3, 'expected catalog_version 3')
    stale_v2 = save(tmp / 'v2.json', dict(first, catalog_version=2))
    require('catalog_version' in invoke(root, 'plan', '--since', stale_v2, fail=True),
            'accepted mismatched catalog_version 2 snapshot')
    missing_cv = dict(first)
    missing_cv.pop('catalog_version')
    stale_none = save(tmp / 'none.json', missing_cv)
    require('catalog_version' in invoke(root, 'plan', '--since', stale_none, fail=True),
            'accepted snapshot missing catalog_version')
    require(plan(root, '--since', old)['plan']['invalidation']['invalidated'] == [], 'false drift')
    a = plan(root, '--features', 'fast,small', '--since', old)
    b = plan(root, '--features', 'small,fast', '--since', old)
    require(a == b and a['revision'] == first['revision'] and a['feature_id'] != first['feature_id']
            and a['plan']['invalidation']['scope'] == 'package', 'feature snapshot is not independent')
    cost = dict(route='process', qualified=True, cost_ns=100, calls_per_second=1, budget_ns_per_second=500)
    measurements = {LEFT: cost, RIGHT: dict(cost, calls_per_second=3),
                    CAP: dict(cost, calls_per_second=2000), OUTER: dict(cost, route='abi')}
    routes = save(tmp / 'routes.json', dict(revision=first['revision'], feature_id=first['feature_id'],
                                            measurements=measurements))
    p = plan(root, '--routes', routes)['plan']
    require(p['switch_order'] == [LEFT, RIGHT] and not p['switch_authorized'], 'route cost or qualification ignored')
    require(p['switch_cost_ns_per_second'] == {LEFT: 100, RIGHT: 300}, 'wrong cost estimates')
    path = root / 'src/limits.rs'
    path.write_text(path.read_text().replace('100', '99'))
    impact = plan(root, '--since', old)['plan']['invalidation']
    require(impact['changed'] == [CAP] and set(impact['invalidated']) == {CAP, LEFT, RIGHT, OUTER},
            'affected caller set is not exact')
    require('do not match' in invoke(root, 'plan', '--routes', routes, fail=True), 'stale measurements')
    print('PASS resolved edges, recursion, blocked exports, proof and process ranks, precise impact')


def hidden(root, tmp):
    src = root / 'src/lib.rs'
    for name, body in [('macro', '''macro_rules! hidden { () => { secret() } }
pub fn caller() -> bool { hidden!() }
fn secret() -> bool { true }'''),
                       ('dispatch', '''pub trait Choice { fn secret(&self) -> bool; }
pub struct Hidden;
impl Choice for Hidden { fn secret(&self) -> bool { true } }
pub fn caller(x: &dyn Choice) -> bool { x.secret() }''')]:
        src.write_text(body)
        before = json.loads(invoke(root, 'analyze', '--json'))
        caller = before['units']['branches::caller']
        require(not caller['dependencies'] and name in {f['rule'] for f in caller['findings']},
                f'{name}: invented target or lost uncertainty')
        src.write_text(body.replace('true', 'false'))
        impact = plan(root, '--since', save(tmp / 'before.json', before))['plan']['invalidation']
        require(impact['scope'] == 'package' and 'branches::caller' in impact['invalidated'],
                f'{name}: missed hidden dependency')
    src.write_text('pub fn a() -> bool { true }\npub fn b(a: fn()->bool)->bool { a() }')
    shadow = plan(root)['units']['branches::b']
    require(not shadow['dependencies'], 'function pointer guessed to be same-named function')
    src.write_text('fn a() -> bool { true } mod other { pub fn a() -> bool { false } } '
                   'fn b() -> bool { use crate::other::a; a() }')
    require(not plan(root)['units']['branches::b']['dependencies'], 'invented a shadowed import edge')
    src.write_text('fn a() -> bool { true } fn longer() -> bool { true } '
                   '#[test] fn check() { let ok = longer(); assert!(ok); }')
    check = plan(root)
    require(check['plan']['proof_order'][0]['members'] == ['branches::longer'] and
            check['units']['branches::longer']['tested_by'] == ['branches::check'], 'ignored direct test reference')
    # B6 regression tests: const pattern, turbofish const arg, array length, enum discriminant, associated const.
    for name, before_src, after_src, affected in [
        ('const-pattern',
         'const fn compute() -> u32 { 1 }\nconst K: u32 = compute();\n'
         'pub fn matcher(x: u32) -> u32 { match x { K => 10, _ => 20 } }\n',
         'const fn compute() -> u32 { 2 }\nconst K: u32 = compute();\n'
         'pub fn matcher(x: u32) -> u32 { match x { K => 10, _ => 20 } }\n',
         'branches::matcher'),
        ('turbofish-const',
         'const fn g() -> usize { 1 }\nfn f2<const N: usize>() -> usize { 1 }\n'
         'pub fn caller() -> usize { f2::<{ g() }>() }\n',
         'const fn g() -> usize { 2 }\nfn f2<const N: usize>() -> usize { 1 }\n'
         'pub fn caller() -> usize { f2::<{ g() }>() }\n',
         'branches::caller'),
        ('array-length',
         'const fn n() -> usize { 4 }\npub struct S([u8; n()]);\n'
         'pub fn use_s(_: S) -> u8 { 1 }\n',
         'const fn n() -> usize { 8 }\npub struct S([u8; n()]);\n'
         'pub fn use_s(_: S) -> u8 { 1 }\n',
         'branches::use_s'),
        ('enum-discriminant',
         'const fn d() -> isize { 1 }\npub enum E { A = d() }\n'
         'pub fn use_e(_: E) -> u8 { 1 }\n',
         'const fn d() -> isize { 2 }\npub enum E { A = d() }\n'
         'pub fn use_e(_: E) -> u8 { 1 }\n',
         'branches::use_e'),
    ]:
        src.write_text(before_src)
        snap = json.loads(invoke(root, 'analyze', '--json'))
        src.write_text(after_src)
        impact = plan(root, '--since', save(tmp / f'b6-{name}.json', snap))['plan']['invalidation']
        require(affected in impact['invalidated'],
                f'B6 {name}: missed invalidation of {affected} (got {impact})')
    # T2: plain literal & resolved literal-const arithmetic stays clean (not incomplete),
    # and #[expect(...)] is an inert lint attribute.
    src.write_text(
        'const BASE: usize = 16 * 1024 * 1024;\n'
        'const OVERLAP: usize = BASE * 15 / 100;\n'
        'pub struct Buf([u8; OVERLAP]);\n'
        '#[expect(dead_code)]\n'
        'pub fn pure_fn(x: u8) -> u8 { x }\n'
    )
    clean_const = json.loads(invoke(root, 'analyze', '--json'))
    require(not clean_const['incomplete'], f'T2 plain literal const flagged incomplete: {clean_const["issues"]}')
    require(clean_const['units']['branches::pure_fn']['status'] == 'supported',
            f'#[expect] broke supported status: {clean_const["units"]["branches::pure_fn"]}')
    # Impl/trait header (including where clauses) and associated consts change configuration / flag non-literal exprs.
    src.write_text('pub struct W<T>(T);\nimpl<T> W<T> { pub fn id(&self) -> u8 { 1 } }\n')
    impl_before = json.loads(invoke(root, 'analyze', '--json'))
    src.write_text('pub struct W<T>(T);\nimpl<T: Copy> W<T> { pub fn id(&self) -> u8 { 1 } }\n')
    impl_after = json.loads(invoke(root, 'analyze', '--json'))
    require(impl_before['configuration'] != impl_after['configuration'],
            'impl header edit did not change configuration hash')
    src.write_text('pub struct W<T>(T);\nimpl<T> W<T> where T: Copy { pub fn id(&self) -> u8 { 1 } }\n')
    impl_where = json.loads(invoke(root, 'analyze', '--json'))
    require(impl_before['configuration'] != impl_where['configuration'],
            'impl where-clause edit did not change configuration hash')
    src.write_text('pub trait Tr<T> { fn id(&self) -> u8; }\n')
    tr_before = json.loads(invoke(root, 'analyze', '--json'))
    src.write_text('pub trait Tr<T> where T: Copy { fn id(&self) -> u8; }\n')
    tr_where = json.loads(invoke(root, 'analyze', '--json'))
    require(tr_before['configuration'] != tr_where['configuration'],
            'trait where-clause edit did not change configuration hash')
    src.write_text('const fn c() -> usize { 1 }\npub struct W;\nimpl W { pub const N: usize = c(); }\n')
    assoc_const = json.loads(invoke(root, 'analyze', '--json'))
    require(any('associated const' in f['evidence'] for f in assoc_const['issues'].get('src/lib.rs', [])),
            f'non-literal associated const not flagged: {assoc_const["issues"]}')
    print('PASS hidden dependencies, shadowing, B6 non-body const checks and test-aware proof order')


def static(root, tmp):
    marker = tmp / 'ran'
    (root / 'build.rs').write_text(f'fn main() {{ std::fs::write("{marker}", "ran").unwrap(); }}')
    src = root / 'src/lib.rs'
    src.write_text('''#[cfg(feature="fast")] pub fn option() -> bool { true }
#[cfg(not(feature="fast"))] pub fn option() -> bool { false }
pub fn use_it() -> bool { option() }
pub fn output() -> bool { println!("side effect"); true }''')
    def snapshot():
        return {p: p.read_bytes() for p in root.rglob('*') if p.is_file()}
    before = snapshot()
    report = plan(root)
    require(before == snapshot() and not marker.exists(), 'inspection modified source or executed a hook')
    require(report['issues']['Cargo.toml'][0]['rule'] == 'build', 'build script hidden')
    require(report['units']['branches::output']['status'] == 'blocked', 'missed IO')
    require(not report['units']['branches::use_it']['dependencies'], 'guessed a cfg choice')
    invoke(root, 'harness', '--unit', 'branches::option', fail=True)
    src.write_text('mod link;')
    (root / 'src/link.rs').symlink_to(root / 'build.rs')
    require('symlink' in invoke(root, 'analyze', fail=True), 'followed source link')
    print('PASS read-only source and hook policy, ambiguous cfg, effects and path boundary')


def runners(root, tmp):
    lib = root / 'src/lib.rs'
    lib.write_text(lib.read_text() + '''
pub fn invert(x: bool) -> bool { !x }
pub fn increment(x: u8) -> u8 { x + 1 }
pub fn count(data: &[u8]) -> Result<usize, u8> {
    if data.is_empty() { Err(7) } else { Ok(data.len()) }
}
''')
    flags = ['rustc', '--edition=2024', '-C', 'overflow-checks=yes', '-C', 'panic=unwind']
    subject = tmp / 'libsubject.rlib'
    subprocess.run([*flags, '--crate-name', 'subject', '--crate-type', 'lib', lib, '-o', subject],
                   check=True, timeout=45)
    exe = tmp / 'driver'
    def build(name, *args):
        source = invoke(root, 'harness', '--unit', name, *(args or ('--seed', '42')))
        path = tmp / 'driver.rs'
        path.write_text(source)
        subprocess.run([*flags, '--extern', f'subject={subject}', path, '-o', exe], check=True, timeout=45)
    def rows(*args):
        out = subprocess.run([exe, *args], timeout=10, text=True, capture_output=True, check=True)
        require(not out.stderr, 'runner diagnostic')
        return [row.split('\t') for row in out.stdout.splitlines()]
    build(CAP)
    require(rows() == [[f'42:{x}', f'({x},)', str(min(x, 100))] for x in range(256)], 'byte coverage')
    build('branches::invert')
    require(rows() == [['42:0', '(false,)', 'true'], ['42:1', '(true,)', 'false']], 'boolean coverage')
    build('branches::increment')
    require(rows()[-1] == ['42:255', '(255,)', 'Panic'], 'overflow did not produce a separate outcome')
    build('branches::count')
    batch = rows()
    require(len(batch) == 133 and batch[0][2] == 'Err(7)' and batch[1][2] == 'Ok(64)', 'slice edges')
    require(batch == rows() and batch[-1][1] != rows('123')[-1][1], 'sampling or independent seed')
    for _, encoded, actual in batch:
        data, = literal_eval(encoded)
        require(actual == (f'Ok({len(data)})' if data else 'Err(7)'), 'result encoding')
    # The compiled sample is a private stand-in for a frozen candidate, never executed by inspection.
    holdout = ('--holdout', subject)
    build('branches::count', *holdout)
    private_source = (tmp / 'driver.rs').read_text()
    require(sha256(subject.read_bytes()).hexdigest() in private_source, 'missing frozen identity')
    private = rows()
    require(len(private) == 32 and private == rows(), 'holdout budget or replay')
    require(subprocess.run([exe, '42'], capture_output=True, timeout=10).returncode != 0, 'overridden private seed')
    require(private_source != invoke(root, 'harness', '--unit', 'branches::count', *holdout), 'reused seed')
    invoke(root, 'harness', '--unit', 'branches::count', '--seed', '1', *holdout, fail=True)
    invoke(root, 'harness', '--unit', CAP, *holdout, fail=True)
    invoke(root, 'harness', '--unit', 'branches::unsupported', fail=True)
    print('PASS generated byte, bool, checked overflow, bounded sequence and Result drivers')


with tempfile.TemporaryDirectory() as directory:
    base = Path(directory)
    for test in (graph, hidden, static, runners):
        test(shutil.copytree(FIXTURE, base / test.__name__), base)
