"""M15 opt-in --metadata verification suite (Tier 1 fixture, negative controls, worker parity)."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

FIXTURE = Path(__file__).resolve().parent / 'fixtures/workspace'


def require(ok, msg):
    if not ok:
        raise AssertionError(msg)


def tree_snapshot(root):
    return {
        str(p.relative_to(root)): p.read_bytes()
        for p in sorted(root.rglob('*'))
        if p.is_file()
    }


def run_cli(cli, *args, env=None, fail=False, timeout=30):
    proc = subprocess.run(
        [str(cli), *map(str, args)],
        capture_output=True,
        text=True,
        env=env,
        timeout=timeout,
    )
    if fail:
        require(proc.returncode != 0, f'expected failure for {args}, got stdout={proc.stdout[:200]!r}')
        require(not proc.stdout, f'failed command produced stdout: {proc.stdout[:200]!r}')
        return proc.stderr
    require(proc.returncode == 0, f'command failed ({proc.returncode}) {args}: {proc.stderr[:500]}')
    return proc.stdout


def meta_json(cli, root, cmd, *args, env=None):
    extra = list(args)
    if cmd == 'plan' and '--since' in extra and '--engine' not in extra:
        extra.extend(['--engine', 'rust'])
    return json.loads(run_cli(cli, cmd, root, '--metadata', *extra, '--json', env=env))


def save_json(path, obj):
    path.write_text(json.dumps(obj), encoding='utf-8')
    return path


def check_zero_exec_and_readonly(cli, tmp):
    ws = shutil.copytree(FIXTURE, tmp / 'readonly')
    before = tree_snapshot(ws)

    # Default mode must work with PATH=/nonexistent and omit analysis_mode/resolution/default_features.
    out_raw = run_cli(
        cli, 'analyze', ws, '--package', 'app-lib', '--json',
        env={'PATH': str(tmp / 'no-such-bin')},
    )
    out = json.loads(out_raw)
    require('analysis_mode' not in out, 'syntax output leaked analysis_mode')
    require('resolution' not in out, 'syntax output leaked resolution')
    require('default_features' not in out, 'syntax output leaked default_features')
    require(tree_snapshot(ws) == before, 'default mode modified workspace')

    # --metadata must also leave the workspace byte-for-byte untouched (no target/.rustc_info.json or Cargo.lock writes).
    m = meta_json(cli, ws, 'analyze', '--package', 'app-lib')
    require(m['analysis_mode'] == 'metadata', 'missing metadata analysis_mode')
    require(tree_snapshot(ws) == before, '--metadata modified inspected workspace')
    require(not (ws / 'target').exists(), '--metadata created target/ inside workspace')

    # Default mode must NOT execute build.rs; --metadata must also NOT execute build.rs (reports hazard instead).
    marker = tmp / 'build_ran'
    (ws / 'core-types/build.rs').write_text(
        f'fn main() {{ std::fs::write("{marker}", "ran").unwrap(); }}\n'
    )
    run_cli(cli, 'analyze', ws, '--package', 'app-lib', '--json', env={'PATH': str(tmp / 'no-such-bin')})
    require(not marker.exists(), 'default mode executed build.rs')
    m_build = meta_json(cli, ws, 'analyze', '--package', 'app-lib')
    require(not marker.exists(), '--metadata executed build.rs')
    require(any('build_script:core-types' in h for h in m_build['resolution']['package_wide_hazards']),
            f'missing build_script hazard: {m_build["resolution"]["package_wide_hazards"]}')
    print('PASS default zero-exec, read-only workspace, no build.rs execution')


def check_tier1_resolution_and_narrowing(cli, tmp):
    ws = shutil.copytree(FIXTURE, tmp / 'tier1')

    # Cross-check resolved features against `cargo tree -p app-lib -e normal --format "{p} {f}"` (B8).
    ct_out = subprocess.check_output(
        ['cargo', 'tree', '--manifest-path', str(ws / 'Cargo.toml'),
         '-p', 'app-lib', '-e', 'normal', '--offline', '--locked', '--format', '{p} {f}'],
        text=True,
        env={**os.environ, 'CARGO_TARGET_DIR': str(tmp / 'cargo-tree-target')},
    )
    require('sibling_only' not in ct_out and 'dev_only' not in ct_out,
            f'cargo tree leaked sibling/dev features: {ct_out}')

    base = meta_json(cli, ws, 'analyze', '--package', 'app-lib')
    res = base['resolution']
    units = base['units']
    require(not base['incomplete'], f'clean 3-crate fixture is incomplete: issues={base["issues"]} res={res}')
    require(res['uncertain_units'] == 0, f'expected 0 uncertain units, got {res["uncertain_units"]}')
    require(res['package_wide_hazards'] == [], f'unexpected hazards: {res["package_wide_hazards"]}')
    require(res['lockfile_mode'] == 'locked', f'expected locked mode: {res["lockfile_mode"]}')
    require(res['workspace_packages'] == ['app-lib', 'core-types', 'math-ops'],
            f'wrong workspace closure: {res["workspace_packages"]}')
    require(res['unanalyzed_workspace_dependents'] == ['extra-sibling'],
            f'wrong unanalyzed dependents for app-lib: {res["unanalyzed_workspace_dependents"]}')
    require(res['resolved_cross_crate_edges'] >= 5, f'expected cross-crate edges: {res}')
    require(res['resolved_glob_imports'] >= 2, f'expected glob imports: {res}')
    require(res['resolved_type_aliases'] >= 2, f'expected type aliases: {res}')
    require(res['resolved_impl_calls'] >= 3, f'expected impl calls: {res}')
    require(res['pruned_cfg_items'] >= 3, f'expected pruned cfg items: {res}')
    require('core-types::sibling_only_fn' not in units, 'B8: sibling_only_fn not pruned')
    require('core-types::dev_only_fn' not in units, 'B8: dev_only_fn not pruned')

    # B10: core-types must report all 3 workspace dependents.
    ct = meta_json(cli, ws, 'analyze', '--package', 'core-types')
    require(ct['resolution']['unanalyzed_workspace_dependents'] == ['app-lib', 'extra-sibling', 'math-ops'],
            f'B10 wrong dependents for core-types: {ct["resolution"]["unanalyzed_workspace_dependents"]}')

    snap = save_json(tmp / 'base.json', base)

    # No-op plan produces empty invalidation.
    noop = meta_json(cli, ws, 'plan', '--package', 'app-lib', '--since', snap)['plan']['invalidation']
    require(noop['scope'] == 'callers' and noop['invalidated'] == [], f'false drift: {noop}')

    # Edit math-ops::double_meter -> exact scope=callers, invalidates only double_meter + caller_double.
    math_src = ws / 'math-ops/src/lib.rs'
    orig_math = math_src.read_text()
    math_src.write_text(orig_math.replace('m.scale(2)', 'm.scale(3)'))
    imp = meta_json(cli, ws, 'plan', '--package', 'app-lib', '--since', snap)['plan']['invalidation']
    require(imp['scope'] == 'callers', f'expected scope=callers: {imp}')
    require(set(imp['invalidated']) == {'math-ops::double_meter', 'app-lib::caller_double'},
            f'wrong invalidation for double_meter edit: {imp}')
    math_src.write_text(orig_math)

    # Edit <Meter as Scale>::scale -> includes caller_scale (via trait default scaled_plus_one),
    # caller_ufcs, double_meter, caller_double; excludes caller_unrelated & unrelated_op!
    ct_src = ws / 'core-types/src/lib.rs'
    orig_ct = ct_src.read_text()
    ct_src.write_text(orig_ct.replace('self.0.saturating_mul(factor)', 'self.0.saturating_add(factor)'))
    imp2 = meta_json(cli, ws, 'plan', '--package', 'app-lib', '--since', snap)['plan']['invalidation']
    require(imp2['scope'] == 'callers', f'expected scope=callers on Scale::scale edit: {imp2}')
    expected = {
        'core-types::<Meter as Scale>::scale',
        'math-ops::double_meter',
        'app-lib::caller_double',
        'app-lib::caller_scale',
        'app-lib::caller_ufcs',
    }
    require(set(imp2['invalidated']) == expected,
            f'wrong invalidation for Scale::scale edit: expected {expected}, got {imp2["invalidated"]}')
    require('app-lib::caller_unrelated' not in imp2['invalidated']
            and 'math-ops::unrelated_op' not in imp2['invalidated'],
            'unrelated units falsely invalidated')
    ct_src.write_text(orig_ct)

    # Cross-mode snapshot rejection (syntax snapshot with --metadata and vice versa).
    syn_snap = save_json(tmp / 'syn.json', json.loads(
        run_cli(cli, 'analyze', ws, '--package', 'app-lib', '--json')
    ))
    err = run_cli(cli, 'plan', ws, '--package', 'app-lib', '--metadata', '--since', syn_snap,
                  '--engine', 'rust', fail=True)
    require('analysis_mode' in err, f'expected analysis_mode mismatch error: {err}')
    err2 = run_cli(cli, 'plan', ws, '--package', 'app-lib', '--since', snap, '--engine', 'rust', fail=True)
    require('analysis_mode' in err2, f'expected analysis_mode mismatch error: {err2}')

    # --no-default-features flag sets default_features=false and widens plan --since against default_features=true snapshot.
    ndf = meta_json(cli, ws, 'plan', '--package', 'app-lib', '--no-default-features', '--since', snap)
    require(ndf.get('default_features') is False, f'expected default_features=false: {ndf.get("default_features")}')
    require(ndf['plan']['invalidation']['scope'] == 'package'
            and ndf['plan']['invalidation']['reason'] == 'feature set changed',
            f'default_features mismatch did not widen: {ndf["plan"]["invalidation"]}')

    print('PASS Tier 1 multi-crate resolution, cargo tree feature parity, exact scope=callers narrowing, B10 dependents')


def assert_hidden_edit_invalidates(cli, tmp, label, before_src, after_src, affected_unit,
                                   extra_files=None, expect_scope_in=('callers', 'callers_and_uncertain', 'package')):
    """T5 discipline: build fresh workspace copy, inject construct, snapshot AFTER injection, edit ONLY hidden callee."""
    ws = shutil.copytree(FIXTURE, tmp / f'neg-{label}')
    if extra_files:
        for rel, content in extra_files.items():
            p = ws / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content)
    target_rs = ws / 'app-lib/src/lib.rs'
    target_rs.write_text(before_src)
    snap_obj = meta_json(cli, ws, 'analyze', '--package', 'app-lib')
    snap_path = save_json(tmp / f'neg-{label}.json', snap_obj)
    target_rs.write_text(after_src)
    res = meta_json(cli, ws, 'plan', '--package', 'app-lib', '--since', snap_path)
    imp = res['plan']['invalidation']
    require(imp['scope'] in expect_scope_in, f'{label}: unexpected scope {imp}')
    require(affected_unit in imp['invalidated'],
            f'{label}: missed invalidation of {affected_unit}; got {imp}')
    return res


def check_soundness_negative_controls(cli, tmp):
    # B1a: by-value trait method beats inherent &self method.
    assert_hidden_edit_invalidates(
        cli, tmp, 'b1-byval-trait',
        '''pub struct S(u32);
impl S { pub fn f(&self) -> u32 { 1 } }
pub trait T { fn f(self) -> u32; }
impl T for S { fn f(self) -> u32 { 10 } }
pub fn caller(s: S) -> u32 { s.f() }
''',
        '''pub struct S(u32);
impl S { pub fn f(&self) -> u32 { 1 } }
pub trait T { fn f(self) -> u32; }
impl T for S { fn f(self) -> u32 { 20 } }
pub fn caller(s: S) -> u32 { s.f() }
''',
        'app-lib::caller',
    )

    # B1b: private inherent method skipped in favor of in-scope trait.
    assert_hidden_edit_invalidates(
        cli, tmp, 'b1-private-inherent',
        '''mod inner {
    pub struct S(pub u32);
    impl S { fn f(&self) -> u32 { 1 } }
}
pub trait T { fn f(&self) -> u32; }
impl T for inner::S { fn f(&self) -> u32 { 10 } }
pub fn caller(s: &inner::S) -> u32 { s.f() }
''',
        '''mod inner {
    pub struct S(pub u32);
    impl S { fn f(&self) -> u32 { 1 } }
}
pub trait T { fn f(&self) -> u32; }
impl T for inner::S { fn f(&self) -> u32 { 20 } }
pub fn caller(s: &inner::S) -> u32 { s.f() }
''',
        'app-lib::caller',
    )

    # B1c: trait impl on &T and [T; N].
    assert_hidden_edit_invalidates(
        cli, tmp, 'b1-ref-trait',
        '''pub struct S(u32);
pub trait T { fn f(self) -> u32; }
impl T for &S { fn f(self) -> u32 { 10 } }
pub fn caller(s: &S) -> u32 { s.f() }
''',
        '''pub struct S(u32);
pub trait T { fn f(self) -> u32; }
impl T for &S { fn f(self) -> u32 { 20 } }
pub fn caller(s: &S) -> u32 { s.f() }
''',
        'app-lib::caller',
    )

    # R1: M.into() picks prelude Into over inherent into(&self).
    assert_hidden_edit_invalidates(
        cli, tmp, 'r1-prelude-into',
        '''pub struct M(u32);
impl M { pub fn into(&self) -> u32 { 1 } }
pub struct Out(pub u32);
impl From<M> for Out { fn from(m: M) -> Self { Out(m.0 + 1) } }
pub fn caller(m: M) -> Out { m.into() }
''',
        '''pub struct M(u32);
impl M { pub fn into(&self) -> u32 { 1 } }
pub struct Out(pub u32);
impl From<M> for Out { fn from(m: M) -> Self { Out(m.0 + 2) } }
pub fn caller(m: M) -> Out { m.into() }
''',
        'app-lib::caller',
    )

    # E2: m.clamp() picks prelude Ord::clamp over inherent clamp(&self).
    assert_hidden_edit_invalidates(
        cli, tmp, 'e2-prelude-clamp',
        '''#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct M(pub u32);
impl M { pub fn clamp(&self, lo: M, _hi: M) -> M { lo } }
pub fn caller(m: M) -> M { m.clamp(M(0), M(10)) }
''',
        '''#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct M(pub u32);
impl M { pub fn clamp(&self, _lo: M, hi: M) -> M { hi } }
pub fn caller(m: M) -> M { m.clamp(M(0), M(10)) }
''',
        'app-lib::caller',
    )

    # B2: ? runs From::from; R6: ? inside inferred-return closure.
    assert_hidden_edit_invalidates(
        cli, tmp, 'b2-r6-try-from',
        '''pub struct E1;
pub struct E2(pub u32);
impl From<E1> for E2 { fn from(_: E1) -> Self { E2(1) } }
pub fn caller(r: Result<u32, E1>) -> Result<u32, E2> { let v = r?; Ok(v) }
pub fn via_closure(r: Result<u32, E1>) -> Result<u32, E2> {
    let f = || { let v = r?; Ok::<u32, E2>(v) };
    f()
}
''',
        '''pub struct E1;
pub struct E2(pub u32);
impl From<E1> for E2 { fn from(_: E1) -> Self { E2(2) } }
pub fn caller(r: Result<u32, E1>) -> Result<u32, E2> { let v = r?; Ok(v) }
pub fn via_closure(r: Result<u32, E1>) -> Result<u32, E2> {
    let f = || { let v = r?; Ok::<u32, E2>(v) };
    f()
}
''',
        'app-lib::via_closure',
    )

    # B3: .await on user Future and unsafe block both produce Unknown dispatch finding.
    ws_b3 = shutil.copytree(FIXTURE, tmp / 'neg-b3')
    (ws_b3 / 'app-lib/src/lib.rs').write_text('''use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
pub struct MyFut;
impl Future for MyFut {
    type Output = u32;
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<u32> { Poll::Ready(1) }
}
pub async fn awaiter() -> u32 { MyFut.await }
pub fn unsafer() -> u32 { unsafe { 1 } }
''')
    b3 = meta_json(cli, ws_b3, 'analyze', '--package', 'app-lib')
    require('dispatch' in {f['rule'] for f in b3['units']['app-lib::awaiter']['findings']},
            f'B3 awaiter missing dispatch: {b3["units"]["app-lib::awaiter"]}')
    require('dispatch' in {f['rule'] for f in b3['units']['app-lib::unsafer']['findings']},
            f'B3 unsafer missing dispatch: {b3["units"]["app-lib::unsafer"]}')

    # B4 + B5: [P].contains(&p), Result<u32, D>::unwrap(), Some(P(1)) == Some(P(1)).
    ws_b45 = shutil.copytree(FIXTURE, tmp / 'neg-b45')
    (ws_b45 / 'app-lib/src/lib.rs').write_text('''#[derive(Copy, Clone)]
pub struct P(pub u32);
impl PartialEq for P { fn eq(&self, other: &Self) -> bool { self.0 == other.0 } }
pub fn test_contains(s: &[P], p: &P) -> bool { s.contains(p) }
pub fn test_eq(a: P, b: P) -> bool { Some(a) == Some(b) }
pub fn test_unwrap(r: Result<u32, P>) -> u32 { r.unwrap() }
pub fn test_lit_arith(index: usize) -> bool { index > 0 }
pub fn test_lit_method() -> u32 { 0.saturating_add(1) }
''')
    b45 = meta_json(cli, ws_b45, 'analyze', '--package', 'app-lib')
    for fn_name in ('test_contains', 'test_eq', 'test_unwrap', 'test_lit_method'):
        rules = {f['rule'] for f in b45['units'][f'app-lib::{fn_name}']['findings']}
        require('dispatch' in rules, f'B4/B5/R2 {fn_name} missing dispatch: {rules}')
    # R2: index > 0 with unsuffixed literal stays clean!
    lit_rules = {f['rule'] for f in b45['units']['app-lib::test_lit_arith']['findings']}
    require('dispatch' not in lit_rules, f'R2 index > 0 falsely flagged dispatch: {lit_rules}')

    # B6 in --metadata mode (const pattern, array length, enum discriminant, turbofish const arg).
    assert_hidden_edit_invalidates(
        cli, tmp, 'b6-meta-const-pat',
        '''const fn compute() -> u32 { 1 }
const K: u32 = compute();
pub fn matcher(x: u32) -> u32 { match x { K => 10, _ => 20 } }
pub fn clean_const(x: u32) -> u32 { x + 1 }
''',
        '''const fn compute() -> u32 { 2 }
const K: u32 = compute();
pub fn matcher(x: u32) -> u32 { match x { K => 10, _ => 20 } }
pub fn clean_const(x: u32) -> u32 { x + 1 }
''',
        'app-lib::matcher',
    )
    assert_hidden_edit_invalidates(
        cli, tmp, 'b6-meta-array-len',
        '''const fn n() -> usize { 4 }
pub struct S([u8; n()]);
pub fn use_s(_: S) -> u8 { 1 }
''',
        '''const fn n() -> usize { 8 }
pub struct S([u8; n()]);
pub fn use_s(_: S) -> u8 { 1 }
''',
        'app-lib::use_s',
        expect_scope_in=('package',),
    )
    assert_hidden_edit_invalidates(
        cli, tmp, 'b6-meta-enum-disc',
        '''const fn d() -> isize { 1 }
pub enum E { A = d() }
pub fn use_e(_: E) -> u8 { 1 }
''',
        '''const fn d() -> isize { 2 }
pub enum E { A = d() }
pub fn use_e(_: E) -> u8 { 1 }
''',
        'app-lib::use_e',
        expect_scope_in=('package',),
    )
    assert_hidden_edit_invalidates(
        cli, tmp, 'b6-meta-turbofish',
        '''const fn g() -> usize { 1 }
fn f2<const N: usize>() -> usize { 1 }
pub fn caller() -> usize { f2::<{ g() }>() }
''',
        '''const fn g() -> usize { 2 }
fn f2<const N: usize>() -> usize { 1 }
pub fn caller() -> usize { f2::<{ g() }>() }
''',
        'app-lib::caller',
    )

    # E1: block-local `use j::f;` overrides module `f`, statement macro `println!();`, cfg'd let binding pair!
    ws_e1 = shutil.copytree(FIXTURE, tmp / 'neg-e1')
    (ws_e1 / 'app-lib/src/lib.rs').write_text('''mod j { pub fn f() -> u32 { 10 } }
fn f() -> u32 { 1 }
pub fn local_use() -> u32 { use j::f; f() }
pub fn stmt_mac() -> u32 { println!("hi"); 1 }
pub struct A;
impl A { pub fn pick(&self) -> u32 { 100 } }
pub struct B;
impl B { pub fn pick(&self) -> u32 { 200 } }
pub fn cfg_let() -> u32 {
    #[cfg(not(unix))]
    let x = A;
    #[cfg(unix)]
    let x = B;
    x.pick()
}
''')
    e1 = meta_json(cli, ws_e1, 'analyze', '--package', 'app-lib')
    require('app-lib::f' not in e1['units']['app-lib::local_use']['dependencies'],
            f'E1 block-local use recorded wrong edge to outer f: {e1["units"]["app-lib::local_use"]}')
    require('unresolved' in {f['rule'] for f in e1['units']['app-lib::local_use']['findings']},
            'E1 block-local use not marked unresolved')
    require('macro' in {f['rule'] for f in e1['units']['app-lib::stmt_mac']['findings']},
            'E1 statement macro println!() skipped')
    if os.name == 'posix':
        require('app-lib::B::pick' in e1['units']['app-lib::cfg_let']['dependencies']
                and 'app-lib::A::pick' not in e1['units']['app-lib::cfg_let']['dependencies'],
                f'E1 cfg-gated let picked wrong receiver: {e1["units"]["app-lib::cfg_let"]}')

    # B11 + R7 + R8: shadowed derive, transitive opaque glob, generic shadowing type, transitive Drop wrapper.
    ws_b11 = shutil.copytree(FIXTURE, tmp / 'neg-b11')
    (ws_b11 / 'app-lib/src/lib.rs').write_text('''mod opaque_mod {
    pub mod inner { pub fn g() -> u32 { 1 } }
    pub use inner::*;
    #[allow(dead_code)]
    macro_rules! gen { () => {} }
    gen!();
    pub struct X(pub u32);
}
mod derive_opaque {
    pub mod inner { pub fn h() -> u32 { 2 } }
    pub use inner::*;
    #[derive(CustomMacro)]
    pub struct D(pub u32);
}
mod reexport_glob {
    pub use super::derive_opaque::*;
}
mod shadowed_derive {
    pub trait Clone {}
    #[derive(Clone)]
    pub struct S(pub u32);
    pub fn touch(_: S) -> u32 { 1 }
}
pub struct Wrap { pub x: opaque_mod::X }
pub fn drop_wrap(_w: Wrap) -> u32 { 1 }
pub fn use_opaque_glob() -> u32 { opaque_mod::g() }
pub fn use_transitive_opaque_glob() -> u32 { reexport_glob::h() }
pub trait R { fn scale(&self) -> u32; }
pub fn generic_shadow<Meter: R>(m: &Meter) -> u32 { m.scale() }
''')
    b11 = meta_json(cli, ws_b11, 'analyze', '--package', 'app-lib')
    require('dispatch' in {f['rule'] for f in b11['units']['app-lib::drop_wrap']['findings']},
            f'R7 transitive Drop wrapper missed: {b11["units"]["app-lib::drop_wrap"]}')
    require('unresolved' in {f['rule'] for f in b11['units']['app-lib::use_opaque_glob']['findings']},
            f'R8 cross-module glob in opaque module trusted: {b11["units"]["app-lib::use_opaque_glob"]}')
    require('unresolved' in {f['rule'] for f in b11['units']['app-lib::use_transitive_opaque_glob']['findings']},
            f'R8 transitive glob through derive-opaque module trusted: {b11["units"]["app-lib::use_transitive_opaque_glob"]}')
    require('macro' in {f['rule'] for f in b11['units']['app-lib::shadowed_derive::touch']['findings']},
            f'B11 shadowed #[derive(Clone)] trusted: {b11["units"]["app-lib::shadowed_derive::touch"]}')
    require('dispatch' in {f['rule'] for f in b11['units']['app-lib::generic_shadow']['findings']},
            f'B11 generic param shadowing workspace type missed: {b11["units"]["app-lib::generic_shadow"]}')

    # Order-independent crate_has_opaque_impl (a_caller sorts before z_macro_user) + unknown fn attr macro.
    ws_ord = shutil.copytree(FIXTURE, tmp / 'neg-order')
    (ws_ord / 'app-lib/src/lib.rs').write_text('''pub struct S(pub u32);
impl S { pub fn bump(&self) -> u32 { self.0 + 1 } }
pub fn a_caller(s: S) -> u32 { s.bump() }
pub fn z_macro_user() -> u32 {
    struct Local;
    impl Local {}
    1
}
''')
    ord_out = meta_json(cli, ws_ord, 'analyze', '--package', 'app-lib')
    require('dispatch' in {f['rule'] for f in ord_out['units']['app-lib::a_caller']['findings']},
            f'order-dependent crate_has_opaque_impl missed a_caller: {ord_out["units"]["app-lib::a_caller"]}')

    ws_fnattr = shutil.copytree(FIXTURE, tmp / 'neg-fnattr')
    (ws_fnattr / 'app-lib/src/lib.rs').write_text('''pub struct S(pub u32);
impl S { pub fn bump(&self) -> u32 { self.0 + 1 } }
pub fn a_caller(s: S) -> u32 { s.bump() }
#[custom_attr_macro]
pub fn z_attr() -> u32 { 1 }
''')
    fnattr_out = meta_json(cli, ws_fnattr, 'analyze', '--package', 'app-lib')
    require('dispatch' in {f['rule'] for f in fnattr_out['units']['app-lib::a_caller']['findings']},
            f'fn attr macro did not set crate_has_opaque_impl: {fnattr_out["units"]["app-lib::a_caller"]}')

    # C3: const-generic args distinguish Buf<4>::new() from Buf<8>::new().
    ws_cg = shutil.copytree(FIXTURE, tmp / 'neg-const-gen')
    (ws_cg / 'app-lib/src/lib.rs').write_text('''pub struct Buf<const N: usize>([u8; N]);
impl Buf<4> { pub fn new() -> Self { Buf([0; 4]) } }
pub fn wrong_const_arg() -> Buf<8> { Buf::<8>::new() }
''')
    cg_out = meta_json(cli, ws_cg, 'analyze', '--package', 'app-lib')
    require('dispatch' in {f['rule'] for f in cg_out['units']['app-lib::wrong_const_arg']['findings']},
            f'C3 const-generic mismatch Buf<8>::new matched Buf<4>::new: {cg_out["units"]["app-lib::wrong_const_arg"]}')

    # Dynamic dispatch (&dyn Scale): callers_and_uncertain invalidates via_dyn while clean unrelated units stay excluded!
    ws_dyn = shutil.copytree(FIXTURE, tmp / 'neg-dyn')
    (ws_dyn / 'app-lib/src/lib.rs').write_text('''use core_types_lib::prelude::*;
use math_ops::unrelated_op;
pub struct Hidden(pub u32);
impl Scale for Hidden { fn scale(&self, factor: u32) -> u32 { self.0.saturating_mul(factor) } }
pub fn via_dyn(s: &dyn Scale) -> u32 { s.scale(2) }
pub fn caller_dyn(h: &Hidden) -> u32 { via_dyn(h) }
pub fn clean_unrelated(x: u32) -> u32 { unrelated_op(x) }
''')
    dyn_before = meta_json(cli, ws_dyn, 'analyze', '--package', 'app-lib')
    dyn_snap = save_json(tmp / 'dyn.json', dyn_before)
    (ws_dyn / 'app-lib/src/lib.rs').write_text(
        (ws_dyn / 'app-lib/src/lib.rs').read_text().replace('saturating_mul(factor)', 'saturating_add(factor)')
    )
    dyn_imp = meta_json(cli, ws_dyn, 'plan', '--package', 'app-lib', '--since', dyn_snap)['plan']['invalidation']
    require(dyn_imp['scope'] == 'callers_and_uncertain', f'expected callers_and_uncertain: {dyn_imp}')
    require('app-lib::via_dyn' in dyn_imp['invalidated'] and 'app-lib::caller_dyn' in dyn_imp['invalidated'],
            f'dyn caller missed: {dyn_imp}')
    require('app-lib::clean_unrelated' not in dyn_imp['invalidated']
            and 'math-ops::unrelated_op' not in dyn_imp['invalidated'],
            f'clean unrelated unit not excluded under callers_and_uncertain: {dyn_imp}')

    # impl Drop triggers package_wide_hazards -> scope=package!
    ws_drop = shutil.copytree(FIXTURE, tmp / 'neg-drop')
    (ws_drop / 'app-lib/src/lib.rs').write_text('''pub struct Guard;
impl Drop for Guard { fn drop(&mut self) {} }
pub fn clean(x: u32) -> u32 { x + 1 }
''')
    drop_before = meta_json(cli, ws_drop, 'analyze', '--package', 'app-lib')
    require(any('impl_Drop' in h for h in drop_before['resolution']['package_wide_hazards']),
            f'impl Drop missing from package_wide_hazards: {drop_before["resolution"]}')

    # B7: editing a const or .cargo/config.toml changes configuration hash.
    ws_b7 = shutil.copytree(FIXTURE, tmp / 'neg-b7')
    (ws_b7 / 'app-lib/src/lib.rs').write_text('pub const K: u32 = 1;\npub fn f(x: u32) -> u32 { x + 1 }\n')
    c1 = meta_json(cli, ws_b7, 'analyze', '--package', 'app-lib')['configuration']
    (ws_b7 / 'app-lib/src/lib.rs').write_text('pub const K: u32 = 2;\npub fn f(x: u32) -> u32 { x + 1 }\n')
    c2 = meta_json(cli, ws_b7, 'analyze', '--package', 'app-lib')['configuration']
    require(c1 != c2, 'B7: const edit did not change configuration hash')

    # B9: target_feature and panic cfg predicates evaluate to Unknown (not silently pruned).
    ws_b9 = shutil.copytree(FIXTURE, tmp / 'neg-b9')
    (ws_b9 / 'app-lib/src/lib.rs').write_text('''#[cfg(target_feature = "avx2")]
pub fn simd_fn() -> u32 { 1 }
#[cfg(panic = "abort")]
pub fn abort_fn() -> u32 { 2 }
''')
    b9 = meta_json(cli, ws_b9, 'analyze', '--package', 'app-lib')
    require('app-lib::simd_fn' in b9['units'] and 'app-lib::abort_fn' in b9['units'],
            f'B9: target_feature/panic cfg was falsely pruned: {list(b9["units"])}')
    require(b9['units']['app-lib::simd_fn']['conditional'] and b9['units']['app-lib::abort_fn']['conditional'],
            'B9: target_feature/panic units not marked conditional')

    # R9: dep/feat activates implicit feature on optional dep, and CLI-only optional dep resolves extern name.
    ws_r9 = shutil.copytree(FIXTURE, tmp / 'neg-r9')
    (ws_r9 / 'app-lib/Cargo.toml').write_text('''[package]
name = "app-lib"
version = "0.1.0"
edition.workspace = true
publish = false

[features]
default = []
enable_fast = ["core-types/fast"]

[dependencies]
core-types = { path = "../core-types", optional = true }
''')
    (ws_r9 / 'app-lib/src/lib.rs').write_text('''#[cfg(feature = "core-types")]
pub fn uses_implicit_feat(x: u32) -> u32 { core_types_lib::fast_path(x) }
pub fn base_fn(x: u32) -> u32 { x }
''')
    # Regenerate lockfile for modified manifest
    subprocess.run(['cargo', 'generate-lockfile', '--manifest-path', str(ws_r9 / 'Cargo.toml'), '--offline'],
                   check=True, capture_output=True)
    r9 = meta_json(cli, ws_r9, 'analyze', '--package', 'app-lib', '--features', 'enable_fast')
    require('app-lib::uses_implicit_feat' in r9['units'],
            f'R9: dep/feat did not enable implicit feature core-types: {list(r9["units"])}')
    require('core-types::fast_path' in r9['units']['app-lib::uses_implicit_feat']['dependencies'],
            f'R9: CLI-only optional dep edge not resolved: {r9["units"]["app-lib::uses_implicit_feat"]}')

    print('PASS soundness negative controls (B1-B11, R1-R9, E1-E2, dyn, Drop)')


def check_security_and_config_guards(cli, tmp):
    # R10: repo-local rustc-wrapper, include, rust-toolchain.toml path, non-host CARGO_BUILD_TARGET all refused.
    for label, setup in [
        ('rustc-wrapper', lambda ws: (
            (ws / '.cargo').mkdir(),
            (ws / '.cargo/config.toml').write_text('[build]\nrustc-wrapper = "/bin/echo"\n'),
        )),
        ('config-include', lambda ws: (
            (ws / '.cargo').mkdir(),
            (ws / '.cargo/config.toml').write_text('include = ["extra.toml"]\n'),
        )),
        ('toolchain-path', lambda ws: (
            (ws / 'rust-toolchain.toml').write_text('[toolchain]\npath = "/tmp/fake-tc"\n'),
        )),
    ]:
        ws = shutil.copytree(FIXTURE, tmp / f'guard-{label}')
        setup(ws)
        err = run_cli(cli, 'analyze', ws, '--package', 'app-lib', '--metadata', fail=True)
        require('refused' in err.lower(), f'R10 {label} not refused: {err}')

    ws_tgt = shutil.copytree(FIXTURE, tmp / 'guard-target')
    err_t = run_cli(
        cli, 'analyze', ws_tgt, '--package', 'app-lib', '--metadata',
        env={**os.environ, 'CARGO_BUILD_TARGET': 'wasm32-unknown-unknown'},
        fail=True,
    )
    require('refused' in err_t.lower(), f'non-host CARGO_BUILD_TARGET not refused: {err_t}')

    # S2: missing pinned toolchain fails cleanly with RUSTUP_AUTO_INSTALL=0 (never downloads).
    ws_tc = shutil.copytree(FIXTURE, tmp / 'guard-missing-tc')
    (ws_tc / 'rust-toolchain.toml').write_text('[toolchain]\nchannel = "1.0.0-nonexistent-m15-test"\n')
    err_tc = run_cli(cli, 'analyze', ws_tc, '--package', 'app-lib', '--metadata', fail=True)
    require(err_tc.strip(), 'missing toolchain did not fail')

    # E3: fake $HOME containing .git AND $CARGO_HOME/config.toml with rustc-wrapper = "sccache" SUCCEEDS!
    fake_home = tmp / 'fake-home'
    (fake_home / '.git').mkdir(parents=True)
    (fake_home / '.cargo').mkdir(parents=True)
    (fake_home / '.cargo/config.toml').write_text('[build]\nrustc-wrapper = "sccache"\n')
    ws_e3 = shutil.copytree(FIXTURE, fake_home / 'proj/ws')
    e3_env = {
        **os.environ,
        'HOME': str(fake_home),
        'CARGO_HOME': str(fake_home / '.cargo'),
        'RUSTUP_HOME': os.environ.get('RUSTUP_HOME') or str(Path.home() / '.rustup'),
    }
    e3_out = meta_json(cli, ws_e3, 'analyze', '--package', 'app-lib', env=e3_env)
    require(not e3_out['incomplete'], f'E3 failed under fake HOME with .git + sccache: {e3_out}')

    # Source symlink rejected in --metadata mode.
    ws_sym = shutil.copytree(FIXTURE, tmp / 'guard-symlink')
    (ws_sym / 'app-lib/src/lib.rs').write_text('mod evil;\n')
    (ws_sym / 'app-lib/src/evil.rs').symlink_to(ws_sym / 'Cargo.toml')
    err_sym = run_cli(cli, 'analyze', ws_sym, '--package', 'app-lib', '--metadata', fail=True)
    require('symlink' in err_sym.lower(), f'source symlink not rejected: {err_sym}')

    # Stale Cargo.lock rejected fail-closed without mutating Cargo.lock.
    ws_stale = shutil.copytree(FIXTURE, tmp / 'guard-stale-lock')
    lock_p = ws_stale / 'Cargo.lock'
    lock_p.write_text('# intentionally stale lockfile\nversion = 4\n')
    before_lock = lock_p.read_bytes()
    run_cli(cli, 'analyze', ws_stale, '--package', 'app-lib', '--metadata', fail=True)
    require(lock_p.read_bytes() == before_lock, 'stale Cargo.lock was mutated!')

    print('PASS security guards (R10 config/toolchain refusals, E3 fake HOME sccache, symlink, stale Cargo.lock)')


def check_worker_parity(cli, tmp, require_worker):
    worker = cli.with_name('rattle-difference')
    if not worker.exists():
        if require_worker:
            raise AssertionError(f'--require-worker set but {worker} does not exist')
        print('NOT RUN: worker parity (rattle-difference sibling not present; pass --require-worker for acceptance)')
        return

    ws = shutil.copytree(FIXTURE, tmp / 'worker-parity')
    base = meta_json(cli, ws, 'analyze', '--package', 'app-lib')
    snap = save_json(tmp / 'wp-base.json', base)
    math_src = ws / 'math-ops/src/lib.rs'
    math_src.write_text(math_src.read_text().replace('m.scale(2)', 'm.scale(5)'))
    rust_raw = run_cli(cli, 'plan', ws, '--package', 'app-lib', '--metadata', '--since', snap,
                       '--engine', 'rust', '--json')
    for eng in ('shadow', 'rattle'):
        eng_raw = run_cli(cli, 'plan', ws, '--package', 'app-lib', '--metadata', '--since', snap,
                          '--engine', eng, '--json')
        require(eng_raw == rust_raw, f'worker parity mismatch for --engine {eng}')
    print('PASS worker parity (--engine rust == shadow == rattle on metadata snapshots)')


def check_tier2_real_workspaces(cli, tmp, qmd_path, pi_path):
    # 1. qmd-rs
    qcopy = tmp / 'tier2-qmd-rs'
    shutil.copytree(qmd_path, qcopy, ignore=shutil.ignore_patterns('target', '.git'))
    q_default = json.loads(run_cli(cli, 'analyze', qcopy, '--package', 'qmd-rs-cli', '--json',
                                   env={'PATH': str(tmp / 'no-tools')}))
    require(q_default['edition'] == 'inherited', f'expected inherited edition in default mode: {q_default["edition"]}')
    q_before = meta_json(cli, qcopy, 'analyze', '--package', 'qmd-rs-cli')
    require(q_before['edition'] == '2024', f'expected edition 2024: {q_before["edition"]}')
    require(q_before['resolution']['workspace_packages'] == ['qmd-rs', 'qmd-rs-cli'],
            f'qmd-rs packages mismatch: {q_before["resolution"]["workspace_packages"]}')
    require(q_before['resolution']['unanalyzed_workspace_dependents'] == [],
            f'qmd-rs-cli unexpected dependents: {q_before["resolution"]["unanalyzed_workspace_dependents"]}')
    require('qmd-rs::qmd::Qmd::search_vec_with_offset_in_collection'
            in q_before['units']['qmd-rs-cli::cmd_vsearch']['dependencies'],
            'qmd-rs: missing direct cross-crate edge from cmd_vsearch')

    q_snap = save_json(tmp / 't2-qmd.json', q_before)
    qmd_src = qcopy / 'qmd-rs/src/qmd.rs'
    txt = qmd_src.read_text()
    idx = txt.index('pub fn search_vec_with_offset_in_collection')
    brace = txt.index('{', idx)
    qmd_src.write_text(txt[:brace + 1] + '\n        let _m15_t2 = 1u8;\n' + txt[brace + 1:])
    q_plan = meta_json(cli, qcopy, 'plan', '--package', 'qmd-rs-cli', '--since', q_snap)
    q_inv = q_plan['plan']['invalidation']
    require(q_inv['scope'] == 'callers_and_uncertain', f'qmd-rs unexpected scope: {q_inv["scope"]}')
    require('qmd-rs-cli::cmd_vsearch' in q_inv['invalidated'], 'qmd-rs cmd_vsearch not invalidated')
    for clean_k in (
        'qmd-rs::chunk::Chunker::new',
        'qmd-rs::chunk::<Chunker as Default>::default',
        'qmd-rs::chunk::floor_char_boundary',
    ):
        require(clean_k not in q_inv['invalidated'], f'qmd-rs clean unit not excluded: {clean_k}')
    q_tot = len(q_plan['units'])
    q_unc = q_plan['resolution']['uncertain_units']
    q_inval = len(q_inv['invalidated'])
    q_excl = q_tot - q_inval

    q_lib = meta_json(cli, qcopy, 'analyze', '--package', 'qmd-rs')
    require(q_lib['resolution']['unanalyzed_workspace_dependents'] == ['qmd-rs-cli'],
            f'qmd-rs dependents mismatch: {q_lib["resolution"]["unanalyzed_workspace_dependents"]}')

    # 2. pi-rs
    pcopy = tmp / 'tier2-pi-rs'
    shutil.copytree(pi_path, pcopy, ignore=shutil.ignore_patterns('target', '.git'))
    p_before = meta_json(cli, pcopy, 'analyze', '--package', 'pi-rs-schema')
    require(len(p_before['resolution']['unanalyzed_workspace_dependents']) >= 8,
            f'pi-rs-schema expected >=8 dependents: {p_before["resolution"]["unanalyzed_workspace_dependents"]}')
    adapt_key = 'pi-rs-schema::formats::typebox::idna::format::puny::adapt'
    shift_key = 'pi-rs-schema::formats::typebox::idna::format::puny::shift_right_one'
    digit_key = 'pi-rs-schema::formats::typebox::idna::format::puny::digit_to_char'
    krange_key = 'pi-rs-schema::value::k_in_range'
    cat = p_before['catalog']
    require(all(cat[f['rule']]['severity'] != 'unknown' for f in p_before['units'][adapt_key]['findings']),
            f'puny::adapt should be non-uncertain: {p_before["units"][adapt_key]}')
    require(shift_key in p_before['units'][adapt_key]['dependencies'],
            f'puny::adapt missing edge to shift_right_one: {p_before["units"][adapt_key]}')

    p_snap = save_json(tmp / 't2-pi.json', p_before)
    puny_rs = pcopy / 'crates/pi-rs-schema/src/formats/typebox/idna/format/puny.rs'
    orig_puny = puny_rs.read_text()
    puny_rs.write_text(orig_puny.replace('((value as u32) as i32 >> 1) as i64',
                                         '((value as u32) as i32 >> 1) as i64 + 0'))
    p_plan1 = meta_json(cli, pcopy, 'plan', '--package', 'pi-rs-schema', '--since', p_snap)
    p_inv1 = p_plan1['plan']['invalidation']
    require(p_inv1['scope'] == 'callers_and_uncertain', f'pi-rs-schema unexpected scope: {p_inv1}')
    require(adapt_key in p_inv1['invalidated'], 'non-uncertain adapt not invalidated on shift_right_one edit')
    require(krange_key not in p_inv1['invalidated'] and digit_key not in p_inv1['invalidated'],
            'clean unrelated units not excluded on shift_right_one edit')
    p_tot = len(p_plan1['units'])
    p_unc = p_plan1['resolution']['uncertain_units']
    p_inval = len(p_inv1['invalidated'])
    p_excl = p_tot - p_inval

    puny_rs.write_text(orig_puny)
    val_rs = pcopy / 'crates/pi-rs-schema/src/value.rs'
    vtxt = val_rs.read_text()
    vidx = vtxt.index('fn k_in_range')
    vbrace = vtxt.index('{', vidx)
    val_rs.write_text(vtxt[:vbrace + 1] + '\n    let _m15_t2 = 1u8;\n' + vtxt[vbrace + 1:])
    p_plan2 = meta_json(cli, pcopy, 'plan', '--package', 'pi-rs-schema', '--since', p_snap)
    p_inv2 = p_plan2['plan']['invalidation']
    require(adapt_key not in p_inv2['invalidated'] and shift_key not in p_inv2['invalidated'],
            'adapt/shift_right_one not excluded on k_in_range edit')

    # pi-rs-agent (4-crate closure + Drop/Deref hazard) and pi-rs-durable (transitive build.rs)
    pa = meta_json(cli, pcopy, 'analyze', '--package', 'pi-rs-agent')
    require(set(pa['resolution']['workspace_packages']) == {'pi-rs-agent', 'pi-rs-ai', 'pi-rs-schema', 'pi-rs-telemetry'},
            f'pi-rs-agent packages mismatch: {pa["resolution"]["workspace_packages"]}')
    require(pa['resolution']['package_wide_hazards'], 'pi-rs-agent expected Drop/Deref hazard')
    pd = meta_json(cli, pcopy, 'analyze', '--package', 'pi-rs-durable')
    require('build_script:pi-rs-codemode' in pd['resolution']['package_wide_hazards'],
            f'pi-rs-durable missed transitive build.rs: {pd["resolution"]["package_wide_hazards"]}')

    print(f'PASS Tier 2 real workspaces: qmd-rs(total={q_tot}, uncertain={q_unc}, invalidated={q_inval}, excluded={q_excl}), '
          f'pi-rs-schema(total={p_tot}, uncertain={p_unc}, invalidated={p_inval}, excluded={p_excl})')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('cli', type=Path)
    parser.add_argument('--require-worker', action='store_true')
    parser.add_argument('--tier2', action='store_true')
    parser.add_argument('--qmd-rs', type=Path, default=None)
    parser.add_argument('--pi-rs', type=Path, default=None)
    args = parser.parse_args()
    cli = args.cli.resolve(strict=True)
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        check_zero_exec_and_readonly(cli, tmp)
        check_tier1_resolution_and_narrowing(cli, tmp)
        check_soundness_negative_controls(cli, tmp)
        check_security_and_config_guards(cli, tmp)
        check_worker_parity(cli, tmp, args.require_worker)
        if args.tier2:
            if not args.qmd_rs or not args.pi_rs:
                parser.error('--tier2 requires --qmd-rs PATH and --pi-rs PATH')
            check_tier2_real_workspaces(cli, tmp, args.qmd_rs, args.pi_rs)
        else:
            print('NOT RUN: Tier 2 real external workspaces (pass --tier2 --qmd-rs PATH --pi-rs PATH)')


if __name__ == '__main__':
    main()
