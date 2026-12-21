"""End-to-end relocation, isolation, and fail-closed verification for M16."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import sysconfig
from tempfile import TemporaryDirectory

REPO_ROOT = Path(__file__).resolve().parents[1]
STDLIB_CALENDAR = Path(sysconfig.get_path('stdlib')) / 'calendar.py'


def fail(msg):
    raise AssertionError(msg)


def run(argv, *, cwd, env, stdin=None, expect_status=0, timeout=60):
    proc = subprocess.run(
        [str(a) for a in argv],
        cwd=str(cwd),
        env=env,
        input=stdin,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if expect_status is not None and proc.returncode != expect_status:
        fail(
            f"command {argv!r} exited {proc.returncode}, expected {expect_status}\n"
            f"stdout:\n{proc.stdout[:800]}\nstderr:\n{proc.stderr[:800]}"
        )
    return proc


def clean_env(base_tmp: Path, *, extra=None):
    home = base_tmp / 'home'
    xdg_data = base_tmp / 'xdg-data'
    xdg_cache = base_tmp / 'xdg-cache'
    tmp_dir = base_tmp / 'tmpdir'
    for d in (home, xdg_data, xdg_cache, tmp_dir):
        d.mkdir(parents=True, exist_ok=True)
    env = {
        'PATH': os.environ.get('PATH', '/usr/bin:/bin'),
        'HOME': str(home),
        'XDG_DATA_HOME': str(xdg_data),
        'XDG_CACHE_HOME': str(xdg_cache),
        'TMPDIR': str(tmp_dir),
    }
    for key, default_dir in (('RUSTUP_HOME', '.rustup'), ('CARGO_HOME', '.cargo')):
        if key in os.environ:
            env[key] = os.environ[key]
        else:
            candidate = Path.home() / default_dir
            if candidate.is_dir():
                env[key] = str(candidate)
    if extra:
        env.update(extra)
    return env


def make_poison_pythonpath(base: Path) -> Path:
    poison = base / 'poison-py'
    poison.mkdir(parents=True, exist_ok=True)
    for name in ('sitecustomize.py', 'json.py', 'demo.py'):
        (poison / name).write_text('raise SystemExit(99)\n')
    return poison


def make_sample_crate(dest: Path) -> Path:
    dest.mkdir(parents=True, exist_ok=True)
    (dest / 'Cargo.toml').write_text(
        '[package]\nname = "sample"\nversion = "0.1.0"\nedition = "2024"\n'
    )
    (dest / 'src').mkdir()
    (dest / 'src/lib.rs').write_text(
        'pub fn leaf(x: u8) -> u8 { if x > 10 { 10 } else { x } }\n'
        'pub fn caller(x: u8) -> u8 { leaf(x) }\n'
    )
    return dest


def mcp_roundtrip(cli: Path, work: Path, unit: str, run_id: str, *, cwd: Path, env: dict,
                  allow_propose: bool, proposal_files: dict):
    frames = [
        {'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {
            'protocolVersion': '2025-06-18', 'capabilities': {},
            'clientInfo': {'name': 'check-relocatable', 'version': '1'},
        }},
        {'jsonrpc': '2.0', 'method': 'notifications/initialized', 'params': {}},
        {'jsonrpc': '2.0', 'id': 2, 'method': 'tools/list', 'params': {}},
        {'jsonrpc': '2.0', 'id': 3, 'method': 'tools/call', 'params': {
            'name': 'rattle_task', 'arguments': {'run': run_id},
        }},
    ]
    stdin = ''.join(json.dumps(f) + '\n' for f in frames)
    cmd = [cli, 'mcp', '--work', work, '--unit', unit, '--run', run_id]
    if allow_propose:
        cmd.append('--allow-propose')
    out = run(cmd, cwd=cwd, env=env, stdin=stdin).stdout
    replies = [json.loads(line) for line in out.splitlines()]
    if len(replies) != 3 or replies[2]['result']['isError']:
        fail(f'unexpected mcp task replies: {replies}')
    task = json.loads(replies[2]['result']['content'][0]['text'])
    tools = {t['name'] for t in replies[1]['result']['tools']}
    if ('rattle_propose' in tools) != allow_propose:
        fail(f'mcp propose tool mismatch: allow={allow_propose} tools={tools}')

    # Attempt rattle_propose in a second session.
    frames.append({'jsonrpc': '2.0', 'id': 4, 'method': 'tools/call', 'params': {
        'name': 'rattle_propose',
        'arguments': {'run': run_id, 'base': task['base'], 'files': proposal_files},
    }})
    out2 = run(cmd, cwd=cwd, env=env, stdin=''.join(json.dumps(f) + '\n' for f in frames)).stdout
    replies2 = [json.loads(line) for line in out2.splitlines()]
    last = replies2[-1]
    if allow_propose:
        if 'result' not in last or last['result']['isError']:
            fail(f'mcp propose failed when allowed: {last}')
    else:
        if 'error' not in last or last['error']['code'] != -32602:
            fail(f'mcp propose was not refused in read-only mode: {last}')


def exercise_full_workflow(cli: Path, *, work_root: Path, env: dict, expect_source: str,
                           has_diff_worker: bool, has_budget_worker: bool):
    cwd = work_root / 'cwd'
    cwd.mkdir(parents=True, exist_ok=True)

    # 1. doctor (JSON + text)
    doc = json.loads(run([cli, 'doctor', '--json'], cwd=cwd, env=env).stdout)
    if doc['schema'] != 'rattle-anything/doctor-v1':
        fail(f'unexpected doctor schema: {doc}')
    if not doc['checks']['helper-assets'] or not doc['analysis_ready']:
        fail(f'doctor helper-assets/analysis not ready: {doc}')
    if doc['assets_source'] != expect_source:
        fail(f'doctor assets_source={doc["assets_source"]!r}, expected {expect_source!r}')
    if '/' in json.dumps(doc):
        # Allow only the fixed check key 'rattle/build/rattle' and schema 'rattle-anything/doctor-v1'.
        cleaned = json.dumps(doc).replace('rattle/build/rattle', '').replace('rattle-anything/doctor-v1', '')
        if '/' in cleaned:
            fail(f'doctor --json leaked path: {doc}')
    doc_txt = run([cli, 'doctor'], cwd=cwd, env=env).stdout
    if doc['assets_bundle'] not in doc_txt or 'ok helper-assets' not in doc_txt:
        fail(f'doctor text missing bundle info:\n{doc_txt}')

    # 2. assets verify
    ver = json.loads(run([cli, 'assets', 'verify', '--json'], cwd=cwd, env=env).stdout)
    if ver['status'] != 'ok' or ver['source'] != expect_source:
        fail(f'assets verify mismatch: {ver}')

    # 3. plan (syntax, --since, --routes, --metadata) & diff
    crate = make_sample_crate(work_root / 'sample-crate')
    plan_engine_args = [] if has_diff_worker else ['--engine', 'rust']
    plan1_raw = run([cli, 'plan', crate, '--json'], cwd=cwd, env=env).stdout
    plan1 = json.loads(plan1_raw)
    if plan1['schema'] != 'rattle-anything/rust-v1':
        fail(f'unexpected plan schema: {plan1}')
    snap = work_root / 'snap.json'
    snap.write_text(plan1_raw)
    # Edit leaf and verify plan --since and diff --since.
    (crate / 'src/lib.rs').write_text(
        'pub fn leaf(x: u8) -> u8 { if x > 9 { 9 } else { x } }\n'
        'pub fn caller(x: u8) -> u8 { leaf(x) }\n'
    )
    plan2 = json.loads(
        run([cli, 'plan', crate, '--since', snap, *plan_engine_args, '--json'], cwd=cwd, env=env).stdout
    )
    if plan2['plan']['invalidation']['invalidated'] != ['sample::caller', 'sample::leaf']:
        fail(f'unexpected invalidation: {plan2["plan"]["invalidation"]}')
    diff_out = json.loads(
        run([cli, 'diff', crate, '--since', snap, *plan_engine_args, '--json'], cwd=cwd, env=env).stdout
    )
    if diff_out['plan']['invalidation']['changed'] != ['sample::leaf']:
        fail(f'unexpected diff output: {diff_out}')
    # --routes
    routes_file = work_root / 'routes.json'
    routes_file.write_text(json.dumps({
        'revision': plan2['revision'],
        'feature_id': plan2['feature_id'],
        'measurements': {
            'sample::leaf': {
                'route': 'process',
                'qualified': True,
                'cost_ns': 100,
                'calls_per_second': 1,
                'budget_ns_per_second': 500,
            }
        },
    }))
    routes_engine = [] if has_budget_worker else ['--engine', 'rust']
    plan_routes = json.loads(
        run([cli, 'plan', crate, '--routes', routes_file, *routes_engine, '--json'], cwd=cwd, env=env).stdout
    )
    if not plan_routes['plan']['switch_order']:
        fail(f'expected switch_order from plan --routes: {plan_routes}')
    # --metadata (requires Cargo.lock or crate with no deps -> offline works cleanly)
    meta_plan = json.loads(run([cli, 'plan', crate, '--metadata', '--json'], cwd=cwd, env=env).stdout)
    if meta_plan.get('analysis_mode') != 'metadata':
        fail(f'expected metadata mode: {meta_plan}')

    # 4. specify, port, assist (preview + --patch), recheck refusal
    exch = work_root / 'exchange'
    run_id = 'a' * 32
    spec = json.loads(run([cli, 'specify', '--work', exch, '--unit', 'clamp_percent', '--json'], cwd=cwd, env=env).stdout)
    run([cli, 'port', '--work', exch, '--unit', 'clamp_percent', '--review', spec['review'], '--json'], cwd=cwd, env=env)
    preview = json.loads(run([cli, 'assist', '--work', exch, '--unit', 'clamp_percent', '--run', run_id], cwd=cwd, env=env).stdout)
    code_key = 'percent/src/main.rt'
    example_code = (exch / 'clamp_percent/review/example' / code_key).read_text()
    patch_file = work_root / 'patch.json'
    patch_file.write_text(json.dumps({'run': run_id, 'base': preview['base'], 'files': {code_key: example_code}}))
    staged = json.loads(run([cli, 'assist', '--work', exch, '--unit', 'clamp_percent', '--run', run_id, '--patch', patch_file], cwd=cwd, env=env).stdout)
    if staged['status'] != 'proposed':
        fail(f'assist patch failed: {staged}')
    # Recheck refusal: private inside exchange
    recheck_overlap = run(
        [cli, 'recheck', '--work', exch, '--unit', 'clamp_percent', '--run', run_id,
         '--accept', staged['approval_digest'], '--private', exch / 'nested', '--tree', work_root / 'no-tree'],
        cwd=cwd, env=env, expect_status=1,
    )
    if 'outside' not in recheck_overlap.stdout:
        fail(f'recheck did not refuse overlapping private dir: {recheck_overlap.stdout} {recheck_overlap.stderr}')
    # Recheck refusal: wrong accept digest
    recheck_bad = run(
        [cli, 'recheck', '--work', exch, '--unit', 'clamp_percent', '--run', run_id,
         '--accept', '0' * 64, '--private', work_root / 'priv-recheck', '--tree', work_root / 'no-tree'],
        cwd=cwd, env=env, expect_status=1,
    )
    if 'exact proposal' not in recheck_bad.stdout:
        fail(f'recheck did not refuse wrong digest: {recheck_bad.stdout} {recheck_bad.stderr}')

    # 5. mcp (read-only deny + allow-propose accept)
    mcp_work = work_root / 'mcp-work'
    mcp_run = 'b' * 32
    spec2 = json.loads(run([cli, 'specify', '--work', mcp_work, '--unit', 'clamp_percent', '--json'], cwd=cwd, env=env).stdout)
    run([cli, 'port', '--work', mcp_work, '--unit', 'clamp_percent', '--review', spec2['review'], '--json'], cwd=cwd, env=env)
    mcp_roundtrip(cli, mcp_work, 'clamp_percent', mcp_run, cwd=cwd, env=env,
                  allow_propose=False, proposal_files={code_key: example_code})
    mcp_roundtrip(cli, mcp_work, 'clamp_percent', mcp_run, cwd=cwd, env=env,
                  allow_propose=True, proposal_files={code_key: example_code})

    # 6. adapter analyze (all 4 pinned adapters + generalized python-pure with spaces/Unicode + poisoned RATTLE_ANYTHING_CLI)
    py_an = json.loads(run([cli, 'adapter', 'analyze', 'python-calendar', STDLIB_CALENDAR, '--json'], cwd=cwd, env=env).stdout)
    if py_an['status'] != 'pass':
        fail(f'python-calendar analyze failed: {py_an}')
    py_pure_dir = work_root / 'py-pure-src'
    py_pure_dir.mkdir(parents=True, exist_ok=True)
    py_pure_src = py_pure_dir / 'py pure café.py'
    py_pure_src.write_text('def clamp_i32(x: int, lo: int, hi: int) -> int:\n    if lo > hi:\n        return lo\n    if x < lo:\n        return lo\n    if x > hi:\n        return hi\n    return x\n')
    poison_cli_env = dict(env, RATTLE_ANYTHING_CLI='/nonexistent/poisoned-cli')
    pp_an = json.loads(run(
        [cli, 'adapter', 'analyze', 'python-pure', py_pure_src, '--unit', 'clamp_i32',
         '--sig', '(i32, i32, i32) -> i32', '--json'],
        cwd=cwd, env=poison_cli_env,
    ).stdout)
    if pp_an['status'] != 'pass' or pp_an['analysis']['unit'] != 'python::clamp_i32':
        fail(f'relocated adapter analyze python-pure failed: {pp_an}')
    pp_rec = json.loads(run(
        [cli, 'adapter', 'record', 'python-pure', py_pure_src, '--unit', 'clamp_i32',
         '--sig', '(i32, i32, i32) -> i32', '--work', work_root / 'ad-py-pure', '--json'],
        cwd=cwd, env=poison_cli_env,
    ).stdout)
    if pp_rec['status'] != 'pass' or pp_rec['recorded'] != 384 or not Path(pp_rec['scaffold_dir']).is_dir():
        fail(f'relocated adapter record python-pure failed: {pp_rec}')
    for key in ('js-leap', 'go-leap', 'c-leap'):
        an = json.loads(run([cli, 'adapter', 'analyze', key, '--json'], cwd=cwd, env=env).stdout)
        if an['status'] != 'pass':
            fail(f'{key} analyze failed (Node/Go/GCC required): {an}')
    # Passing a copied js_leap.mjs must still be refused (B1).
    copied_js = work_root / 'copied_js_leap.mjs'
    copied_js.write_text(
        "export function isLeap(year) {\n"
        "  if (typeof year !== 'bigint') {\n"
        "    throw new TypeError('expected exact BigInt year');\n"
        "  }\n"
        "  return year % 4n === 0n && (year % 100n !== 0n || year % 400n === 0n);\n"
        "}\n"
    )
    refused_copy = json.loads(
        run([cli, 'adapter', 'analyze', 'js-leap', copied_js, '--json'], cwd=cwd, env=env, expect_status=1).stdout
    )
    if refused_copy['status'] != 'blocked':
        fail(f'copied js_leap.mjs was not refused: {refused_copy}')
    # adapter record python-calendar with --work BEFORE SOURCE (E5)
    ad_work = work_root / 'adapter-work'
    ad_rec = json.loads(
        run([cli, 'adapter', 'record', 'python-calendar', '--work', ad_work, STDLIB_CALENDAR, '--json'], cwd=cwd, env=env).stdout
    )
    if ad_rec['status'] != 'pass' or ad_rec['recorded'] != 480:
        fail(f'adapter record failed: {ad_rec}')

    # 7. record, report, migrate-recording
    rec_work = work_root / 'rec-work'
    rec = json.loads(run([cli, 'record', '--work', rec_work, '--unit', 'clamp_percent', '--json'], cwd=cwd, env=env).stdout)
    if rec['status'] != 'pass' or not rec['revision'].startswith('bundle:'):
        fail(f'record failed or missing bundle revision: {rec}')
    rep = json.loads(run([cli, 'report', '--work', rec_work, '--json'], cwd=cwd, env=env).stdout)
    if rep != rec:
        fail(f'report != record:\n{rep}\nvs\n{rec}')
    pub_path = rec_work / 'runs' / rec['run'] / 'clamp_percent/public.json'
    current_pub = json.loads(pub_path.read_bytes())
    # Fresh schema'd public.json must be refused by migrate-recording (S9).
    run([cli, 'migrate-recording', pub_path, '--json'], cwd=cwd, env=env, expect_status=1)
    legacy = dict(current_pub)
    legacy.pop('schema')
    legacy_path = work_root / 'legacy.json'
    legacy_path.write_text(json.dumps(legacy, sort_keys=True) + '\n')
    mig = json.loads(run([cli, 'migrate-recording', legacy_path, '--json'], cwd=cwd, env=env).stdout)
    if mig['schema'] != 'rattle-anything/historical-cases-v1' or mig['recording'] != current_pub:
        fail(f'migrate-recording failed: {mig}')

    # 8. new, audit, strengthen (S9)
    req_file = work_root / 'requirements.json'
    req_file.write_text(json.dumps({
        'kind': 'byte-clamp-v1',
        'library': 'clamp_demo',
        'limit': 80,
        'examples': [[0, 0], [80, 80], [81, 80], [255, 80]],
        'counterexample': [255, 255],
        'errors': 'none for u8',
        'non_goals': ['no I/O'],
    }))
    nat_dir = work_root / 'native-proj'
    new_out = json.loads(run([cli, 'new', nat_dir, '--requirements', req_file, '--json'], cwd=cwd, env=env).stdout)
    if new_out['status'] != 'generated':
        fail(f'new failed: {new_out}')
    aud_out = json.loads(run([cli, 'audit', nat_dir, '--json'], cwd=cwd, env=env).stdout)
    if aud_out['status'] != 'inspected':
        fail(f'audit failed: {aud_out}')
    # On a fresh `new` project, exact property is already present -> exit 1.
    str_already = json.loads(run([cli, 'strengthen', nat_dir, '--json'], cwd=cwd, env=env, expect_status=1).stdout)
    if 'exact property already present' not in str_already.get('error', ''):
        fail(f'expected exact-already-present error: {str_already}')
    # Strip the exact ensures line -> strengthen succeeds.
    lib_rt = nat_dir / 'clamp_demo/src/lib.rt'
    lib_text = lib_rt.read_text()
    exact_line = '    ensures exact { result ≡ specs.clip x }\n'
    if exact_line not in lib_text:
        fail('missing exact ensures line in generated lib.rt')
    lib_rt.write_text(lib_text.replace(exact_line, ''))
    str_ok = json.loads(run([cli, 'strengthen', nat_dir, '--json'], cwd=cwd, env=env).stdout)
    if str_ok['status'] != 'proposed':
        fail(f'strengthen on bound-only project failed: {str_ok}')

    # 9. bench (proves pilot.py + workload.py + tests/check-self.py loaded without source tree)
    bogus_manifest = work_root / 'manifest.json'
    bogus_manifest.write_text('{}')
    bench_proc = run(
        [cli, 'bench', cli, cli, bogus_manifest, work_root / 'bench-out', work_root / 'no-cg', '--freeze', '0' * 64],
        cwd=cwd, env=env, expect_status=1,
    )
    if 'manifest drift' not in bench_proc.stderr:
        fail(f'bench did not reach pilot.py manifest check:\n{bench_proc.stderr}')


def check_mode_a(cli_src: Path, diff_worker: Path | None, budget_worker: Path | None, tmp: Path):
    prefix = tmp / 'mode-a/prefix'
    bin_dir = prefix / 'bin'
    bin_dir.mkdir(parents=True)
    cli = Path(shutil.copy2(cli_src, bin_dir / 'rattle-anything'))
    if diff_worker:
        shutil.copy2(diff_worker, bin_dir / 'rattle-difference')
    if budget_worker:
        shutil.copy2(budget_worker, bin_dir / 'rattle-budget')

    share_dir = prefix / 'share/rattle-anything'
    poison = make_poison_pythonpath(tmp / 'mode-a')
    env = clean_env(tmp / 'mode-a/env', extra={'PYTHONPATH': str(poison)})

    inst1 = json.loads(run([cli, 'assets', 'install', share_dir, '--json'], cwd=tmp, env=env).stdout)
    if inst1['status'] != 'installed' or inst1['files'] != 81:
        fail(f'unexpected assets install output: {inst1}')
    run([sys.executable, '-I', '-B', '-c',
         'import sys; sys.path.insert(0, sys.argv[1]); import proof_lib, repair_packet; '
         'proof_lib.compose_specs(["byte_predicates", "slice_invariants"])',
         Path(inst1['path']) / 'feasibility/rattle'], cwd=tmp, env=env)
    inst2 = json.loads(run([cli, 'assets', 'install', share_dir, '--json'], cwd=tmp, env=env).stdout)
    if inst2['status'] != 'already_installed':
        fail(f'assets install not idempotent: {inst2}')
    ver_dir = json.loads(run([cli, 'assets', 'verify', share_dir, '--json'], cwd=tmp, env=env).stdout)
    if ver_dir['status'] != 'ok':
        fail(f'assets verify DIR failed: {ver_dir}')

    exercise_full_workflow(
        cli,
        work_root=tmp / 'mode-a/work',
        env=env,
        expect_source='installed',
        has_diff_worker=diff_worker is not None,
        has_budget_worker=budget_worker is not None,
    )
    print('PASS Mode A (installed prefix + PYTHONPATH traps + all subcommands)')
    return cli, share_dir, Path(inst1['path'])


def check_mode_b(cli_src: Path, tmp: Path):
    base = tmp / 'mode-b'
    bin_dir = base / 'standalone/bin'
    bin_dir.mkdir(parents=True)
    cli = Path(shutil.copy2(cli_src, bin_dir / 'rattle-anything'))
    env = clean_env(base / 'env')
    cwd = base / 'cwd'
    cwd.mkdir()

    # Read-only doctor must report embedded and NOT create cache dir.
    doc1 = json.loads(run([cli, 'doctor', '--json'], cwd=cwd, env=env).stdout)
    if doc1['assets_source'] != 'embedded' or not doc1['checks']['helper-assets']:
        fail(f'expected embedded source before execution: {doc1}')
    cache_app = Path(env['XDG_CACHE_HOME']) / 'rattle-anything'
    if cache_app.exists():
        fail('doctor mutated cache directory')

    # Run Python commands -> materializes cache -> doctor now reports cached.
    an = json.loads(run([cli, 'adapter', 'analyze', 'js-leap', '--json'], cwd=cwd, env=env).stdout)
    if an['status'] != 'pass':
        fail(f'standalone js-leap analyze failed: {an}')
    doc2 = json.loads(run([cli, 'doctor', '--json'], cwd=cwd, env=env).stdout)
    if doc2['assets_source'] != 'cached':
        fail(f'expected cached after first execution: {doc2}')

    # Ephemeral minimal-env (no HOME, no XDG_*) + SIGTERM signal delivery & cleanup (B3).
    ephem_tmp = base / 'ephem-tmp'
    ephem_tmp.mkdir()
    min_env = {'PATH': env['PATH'], 'TMPDIR': str(ephem_tmp)}
    req_file = base / 'req.json'
    req_file.write_text(json.dumps({
        'kind': 'byte-clamp-v1', 'library': 'min_lib', 'limit': 50,
        'examples': [[0, 0], [50, 50], [51, 50], [255, 50]],
        'counterexample': [255, 255], 'errors': 'none for u8', 'non_goals': ['none'],
    }))
    run([cli, 'new', base / 'min-proj', '--requirements', req_file, '--json'], cwd=cwd, env=min_env)
    run([cli, 'audit', base / 'min-proj', '--json'], cwd=cwd, env=min_env)
    if list(ephem_tmp.glob('rattle-anything-*')):
        fail(f'ephemeral dir leaked after new/audit: {list(ephem_tmp.iterdir())}')

    # Ephemeral SIGTERM via assist --send --exec (B3).
    exch = base / 'ephem-exch'
    run_id = 'c' * 32
    spec = json.loads(run([cli, 'specify', '--work', exch, '--unit', 'clamp_percent', '--json'], cwd=cwd, env=min_env).stdout)
    run([cli, 'port', '--work', exch, '--unit', 'clamp_percent', '--review', spec['review'], '--json'], cwd=cwd, env=min_env)
    old_latest = exch / 'clamp_percent/latest.json'
    old_latest.write_text('keep')
    marker = base / 'sigterm-started'
    killer = (
        'import json, os, signal, sys\n'
        'from pathlib import Path\n'
        'Path(sys.argv[1]).touch()\n'
        'json.load(sys.stdin)\n'
        'os.kill(os.getppid(), signal.SIGTERM)\n'
    )
    run(
        [cli, 'assist', '--work', exch, '--unit', 'clamp_percent', '--run', run_id,
         '--send', '--exec', sys.executable, '-B', '-c', killer, marker],
        cwd=cwd, env=min_env, expect_status=1,
    )
    if not marker.exists() or old_latest.read_text() != 'keep':
        fail('ephemeral SIGTERM test failed to reach Python or corrupted latest.json')
    if list(ephem_tmp.glob('rattle-anything-*')):
        fail(f'ephemeral dir leaked after SIGTERM: {list(ephem_tmp.iterdir())}')

    # HOME=/dev/null (E6 ENOTDIR) falls through cleanly to ephemeral.
    devnull_tmp = base / 'devnull-tmp'
    devnull_tmp.mkdir()
    devnull_env = {
        'PATH': env['PATH'],
        'HOME': '/dev/null',
        'TMPDIR': str(devnull_tmp),
        **({k: env[k] for k in ('RUSTUP_HOME', 'CARGO_HOME') if k in env}),
    }
    rec_dn = json.loads(run([cli, 'record', '--work', base / 'dn-work', '--unit', 'clamp_percent', '--json'],
                            cwd=cwd, env=devnull_env).stdout)
    if rec_dn['status'] != 'pass':
        fail(f'HOME=/dev/null failed: {rec_dn}')
    if list(devnull_tmp.glob('rattle-anything-*')):
        fail(f'ephemeral dir leaked under HOME=/dev/null: {list(devnull_tmp.iterdir())}')

    # Unwritable existing cache assets dir (E6 staging fallthrough).
    ro_cache = base / 'ro-cache'
    ro_assets = ro_cache / 'rattle-anything/assets'
    ro_assets.mkdir(parents=True)
    ro_assets.parent.chmod(0o700)
    ro_assets.chmod(0o500)
    ro_tmp = base / 'ro-tmp'
    ro_tmp.mkdir()
    ro_env = {
        'PATH': env['PATH'],
        'XDG_CACHE_HOME': str(ro_cache),
        'TMPDIR': str(ro_tmp),
        **({k: env[k] for k in ('RUSTUP_HOME', 'CARGO_HOME') if k in env}),
    }
    try:
        rec_ro = json.loads(run([cli, 'record', '--work', base / 'ro-work', '--unit', 'clamp_percent', '--json'],
                                cwd=cwd, env=ro_env).stdout)
        if rec_ro['status'] != 'pass':
            fail(f'read-only cache fallthrough failed: {rec_ro}')
    finally:
        ro_assets.chmod(0o700)

    # User-namespace check (E2): root owned dirs show as 65534 under unshare -U.
    unshare = shutil.which('unshare')
    ns_status = 'NOT RUN: unshare unavailable'
    if unshare:
        probe = subprocess.run([unshare, '-U', '--', 'true'], capture_output=True)
        if probe.returncode == 0:
            ns_env = clean_env(base / 'ns-env')
            ns_doc = json.loads(run([unshare, '-U', '--', cli, 'doctor', '--json'], cwd=cwd, env=ns_env).stdout)
            if not ns_doc['checks']['helper-assets']:
                fail(f'doctor failed inside unshare -U: {ns_doc}')
            ns_rec = json.loads(
                run([unshare, '-U', '--', cli, 'record', '--work', base / 'ns-work', '--unit', 'clamp_percent', '--json'],
                    cwd=cwd, env=ns_env).stdout
            )
            if ns_rec['status'] != 'pass':
                fail(f'record failed inside unshare -U: {ns_rec}')
            ns_status = 'PASS (unshare -U)'
        else:
            ns_status = 'NOT RUN: unprivileged user namespaces disabled by kernel'

    print(f'PASS Mode B (embedded, cached, ephemeral+SIGTERM, HOME=/dev/null, RO cache, user-ns: {ns_status})')


def check_mode_c(cli_src: Path, tmp: Path):
    base = tmp / 'mode-c'
    real_dir = base / 'prefix/target/release'
    bin_dir = base / 'prefix/bin'
    real_dir.mkdir(parents=True)
    bin_dir.mkdir(parents=True)
    real_bin = Path(shutil.copy2(cli_src, real_dir / 'rattle-anything'))
    sym_bin = bin_dir / 'rattle-anything'
    sym_bin.symlink_to(real_bin)

    cwd = base / 'cwd'
    cwd.mkdir()
    env = clean_env(base / 'env')
    path_env = dict(env, PATH=f'{bin_dir}:{env["PATH"]}')

    # Both absolute path and PATH lookup must produce identical embedded source (B2).
    doc_abs = json.loads(run([sym_bin, 'doctor', '--json'], cwd=cwd, env=env).stdout)
    doc_path = json.loads(run(['rattle-anything', 'doctor', '--json'], cwd=cwd, env=path_env).stdout)
    if doc_abs['assets_source'] != 'embedded' or doc_path['assets_source'] != 'embedded':
        fail(f'symlinked launcher mismatch: abs={doc_abs} path={doc_path}')

    # Installing next to current_exe() (<prefix>/target/share/rattle-anything) gives 'installed' BOTH ways.
    target_share = base / 'prefix/target/share/rattle-anything'
    run([real_bin, 'assets', 'install', target_share, '--json'], cwd=cwd, env=env)
    doc_abs2 = json.loads(run([sym_bin, 'doctor', '--json'], cwd=cwd, env=env).stdout)
    doc_path2 = json.loads(run(['rattle-anything', 'doctor', '--json'], cwd=cwd, env=path_env).stdout)
    if doc_abs2['assets_source'] != 'installed' or doc_path2['assets_source'] != 'installed':
        fail(f'symlinked launcher installed mismatch: abs={doc_abs2} path={doc_path2}')

    print('PASS Mode C (symlinked launcher identical via absolute path and PATH)')


def check_mode_d(cli: Path, share_dir: Path, bundle_dir: Path, tmp: Path):
    base = tmp / 'mode-d'
    cwd = base / 'cwd'
    cwd.mkdir(parents=True)
    env = clean_env(base / 'env')

    def assert_fails_closed(label: str, *, use_env=None):
        e = use_env if use_env is not None else env
        doc = json.loads(run([cli, 'doctor', '--json'], cwd=cwd, env=e).stdout)
        if doc['checks']['helper-assets'] or doc['assets_source'] != 'invalid':
            fail(f'{label}: doctor did not report invalid: {doc}')
        proc = run([cli, 'record', '--work', base / f'w-{label}', '--unit', 'clamp_percent', '--json'],
                   cwd=cwd, env=e, expect_status=1)
        return proc

    demo_py = bundle_dir / 'feasibility/rattle/demo.py'
    orig_demo = demo_py.read_bytes()

    # 1. 1-byte tamper
    tampered = bytearray(orig_demo)
    tampered[0] ^= 1
    demo_py.write_bytes(bytes(tampered))
    assert_fails_closed('tamper-1-byte')
    demo_py.write_bytes(orig_demo)

    # 2. Extra file
    extra_py = bundle_dir / 'feasibility/rattle/json.py'
    extra_py.write_text('raise SystemExit(99)\n')
    assert_fails_closed('extra-file')
    extra_py.unlink()

    # 3. Extra dir (__pycache__)
    pycache = bundle_dir / 'feasibility/rattle/__pycache__'
    pycache.mkdir()
    assert_fails_closed('extra-pycache')
    pycache.rmdir()

    # 4. Symlinked file
    ext_file = base / 'ext.py'
    ext_file.write_bytes(orig_demo)
    demo_py.unlink()
    demo_py.symlink_to(ext_file)
    assert_fails_closed('symlink-file')
    demo_py.unlink()

    # 5. Hardlinked file
    os.link(ext_file, demo_py)
    assert_fails_closed('hardlink-file')
    demo_py.unlink()
    demo_py.write_bytes(orig_demo)
    demo_py.chmod(0o644)

    # 6. Group-writable (0o664) and world-writable (0o666) (B4)
    demo_py.chmod(0o664)
    assert_fails_closed('group-writable')
    demo_py.chmod(0o666)
    assert_fails_closed('world-writable')
    demo_py.chmod(0o644)

    # 7. Bad RATTLE_ANYTHING_DATA_DIR must NOT fall back to sibling share or embedded
    bad_data = base / 'empty-data'
    bad_data.mkdir()
    assert_fails_closed('bad-data-dir', use_env=dict(env, RATTLE_ANYTHING_DATA_DIR=str(bad_data)))

    # 8. Tampered cache in XDG_CACHE_HOME fails closed and prints exact path (S1)
    standalone_bin = base / 'standalone/rattle-anything'
    standalone_bin.parent.mkdir(parents=True)
    shutil.copy2(cli, standalone_bin)
    cache_env = clean_env(base / 'cache-env')
    run([standalone_bin, 'adapter', 'analyze', 'js-leap', '--json'], cwd=cwd, env=cache_env)
    cache_assets = Path(cache_env['XDG_CACHE_HOME']) / 'rattle-anything/assets'
    cached_bundle = next(cache_assets.iterdir())
    cached_demo = cached_bundle / 'feasibility/rattle/demo.py'
    cached_demo.write_bytes(b'corrupted')
    proc = run(
        [standalone_bin, 'record', '--work', base / 'w-bad-cache', '--unit', 'clamp_percent', '--json'],
        cwd=cwd, env=cache_env, expect_status=1,
    )
    if str(cached_bundle) not in proc.stderr:
        fail(f'tampered cache error did not name path {cached_bundle}:\n{proc.stderr}')

    # 9. Git-mode demo.revision() refuses planted bundle-manifest.json, dirty build.rs, dirty check-self.py (B6)
    git_clone = base / 'git-clone'
    shutil.copytree(
        REPO_ROOT,
        git_clone,
        ignore=shutil.ignore_patterns('.git', 'target', '__pycache__', '*.pyc'),
    )
    git_env = dict(
        env,
        GIT_AUTHOR_NAME='Test',
        GIT_AUTHOR_EMAIL='test@example.invalid',
        GIT_COMMITTER_NAME='Test',
        GIT_COMMITTER_EMAIL='test@example.invalid',
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_NOSYSTEM='1',
    )
    run(['git', 'init', '-q', '--template='], cwd=git_clone, env=git_env)
    run(['git', 'add', '-A'], cwd=git_clone, env=git_env)
    run(['git', 'commit', '-q', '-m', 'snapshot'], cwd=git_clone, env=git_env)
    def run_git_rev():
        return run(
            [sys.executable, '-I', '-S', '-B', '-c',
             f'import sys; sys.path.insert(0, {str(git_clone / "feasibility/rattle")!r}); import demo; print(demo.revision())'],
            cwd=base, env=git_env, expect_status=None,
        )
    # Clean clone passes
    if run_git_rev().returncode != 0:
        fail('clean git clone revision() failed unexpectedly')
    # (a) planted bundle-manifest.json
    planted = git_clone / 'bundle-manifest.json'
    planted.write_text('{}')
    if run_git_rev().returncode == 0:
        fail('git-mode revision() accepted planted bundle-manifest.json')
    planted.unlink()
    # (b) dirty build.rs
    build_rs = git_clone / 'build.rs'
    orig_build_rs = build_rs.read_bytes()
    build_rs.write_bytes(orig_build_rs + b'\n// dirty\n')
    if run_git_rev().returncode == 0:
        fail('git-mode revision() ignored dirty build.rs')
    build_rs.write_bytes(orig_build_rs)
    # (c) dirty tests/check-self.py
    check_self = git_clone / 'tests/check-self.py'
    orig_check_self = check_self.read_bytes()
    check_self.write_bytes(orig_check_self + b'\n# dirty\n')
    if run_git_rev().returncode == 0:
        fail('git-mode revision() ignored dirty tests/check-self.py')
    check_self.write_bytes(orig_check_self)

    # 10. Direct Python execution in bundle without RATTLE_ANYTHING_BUNDLE_DIGEST or RATTLE_ANYTHING_CLI fails
    no_digest = run(
        [sys.executable, '-I', '-S', '-B', bundle_dir / 'feasibility/rattle/demo.py',
         'record', '--work', base / 'w-no-digest', '--unit', 'clamp_percent', '--json'],
        cwd=cwd, env=env, expect_status=1,
    )
    if 'missing verified bundle digest' not in no_digest.stdout:
        fail(f'direct bundle demo.py did not require RATTLE_ANYTHING_BUNDLE_DIGEST: {no_digest.stdout}')

    pp_file = base / 'direct.py'
    pp_file.write_text("def id_u8(x: 'u8') -> 'u8':\n    return x\n")
    no_cli = run(
        [sys.executable, '-I', '-S', '-B', bundle_dir / 'feasibility/adapters/main.py',
         'analyze', 'python-pure', pp_file, '--unit', 'id_u8', '--json'],
        cwd=cwd, env=env, expect_status=1,
    )
    if 'RATTLE_ANYTHING_CLI' not in no_cli.stdout:
        fail(f'direct bundle adapters/main.py did not require RATTLE_ANYTHING_CLI: {no_cli.stdout}')

    # 11. Tamper detection on the two new M17 python-pure assets
    for rel_asset in ('feasibility/adapters/python_pure.py', 'feasibility/adapters/python_pure_port.py'):
        target_asset = bundle_dir / rel_asset
        orig_asset = target_asset.read_bytes()
        mut = bytearray(orig_asset)
        mut[0] ^= 1
        target_asset.write_bytes(bytes(mut))
        assert_fails_closed(f'tamper-{target_asset.name}')
        target_asset.write_bytes(orig_asset)

    print('PASS Mode D (all 11 fail-closed negative controls)')


def check_mode_e(diff_worker: Path | None, budget_worker: Path | None, tmp: Path):
    base = tmp / 'mode-e'
    base.mkdir(parents=True)
    env = clean_env(base / 'env')

    disposable_repo = base / 'disposable-repo'
    disposable_target = base / 'disposable-target'
    shutil.copytree(
        REPO_ROOT,
        disposable_repo,
        ignore=shutil.ignore_patterns('.git', 'target', '__pycache__', '*.pyc'),
    )
    build_env = dict(env, CARGO_TARGET_DIR=str(disposable_target), CARGO_BUILD_JOBS='4', RUSTC_WRAPPER='')
    run(['cargo', 'build', '--offline', '--locked'], cwd=disposable_repo, env=build_env, timeout=300)

    prefix = base / 'deleted-test-prefix'
    bin_dir = prefix / 'bin'
    bin_dir.mkdir(parents=True)
    cli = Path(shutil.copy2(disposable_target / 'debug/rattle-anything', bin_dir / 'rattle-anything'))
    if diff_worker:
        shutil.copy2(diff_worker, bin_dir / 'rattle-difference')
    if budget_worker:
        shutil.copy2(budget_worker, bin_dir / 'rattle-budget')

    share_dir = prefix / 'share/rattle-anything'
    run([cli, 'assets', 'install', share_dir, '--json'], cwd=base, env=env)

    # Delete BOTH the disposable source checkout AND the Cargo target directory!
    shutil.rmtree(disposable_repo)
    shutil.rmtree(disposable_target)
    if disposable_repo.exists() or disposable_target.exists():
        fail('failed to delete disposable checkout/target')

    poison = make_poison_pythonpath(base)
    run_env = clean_env(base / 'run-env', extra={'PYTHONPATH': str(poison)})
    exercise_full_workflow(
        cli,
        work_root=base / 'work',
        env=run_env,
        expect_source='installed',
        has_diff_worker=diff_worker is not None,
        has_budget_worker=budget_worker is not None,
    )
    print('PASS Mode E (deleted-checkout proof: source tree and target deleted before execution)')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('cli', type=Path)
    parser.add_argument('--require-worker', action='store_true')
    parser.add_argument('--delete-checkout', action='store_true')
    args = parser.parse_args()

    cli_src = args.cli.resolve(strict=True)

    # Static source check: zero CARGO_MANIFEST_DIR references in src/.
    for rs_file in sorted((REPO_ROOT / 'src').rglob('*.rs')):
        if 'CARGO_MANIFEST_DIR' in rs_file.read_text():
            fail(f'CARGO_MANIFEST_DIR found in {rs_file}')

    diff_worker = cli_src.with_name('rattle-difference')
    budget_worker = cli_src.with_name('rattle-budget')
    has_diff = diff_worker.is_file() and not diff_worker.is_symlink()
    has_budget = budget_worker.is_file() and not budget_worker.is_symlink()
    if args.require_worker and not (has_diff and has_budget):
        fail(f'--require-worker requires sibling rattle-difference and rattle-budget next to {cli_src}')
    if not (has_diff and has_budget):
        print('NOT RUN: sibling rattle-difference/rattle-budget worker checks (pass --require-worker with bundled workers)')

    with TemporaryDirectory(prefix='rattle-m16-') as td:
        tmp = Path(td).resolve()
        installed_cli, share_dir, bundle_dir = check_mode_a(
            cli_src,
            diff_worker if has_diff else None,
            budget_worker if has_budget else None,
            tmp,
        )
        check_mode_b(cli_src, tmp)
        check_mode_c(cli_src, tmp)
        check_mode_d(installed_cli, share_dir, bundle_dir, tmp)
        if args.delete_checkout:
            check_mode_e(
                diff_worker if has_diff else None,
                budget_worker if has_budget else None,
                tmp,
            )
        else:
            print('NOT RUN: Mode E deleted-checkout test (pass --delete-checkout)')


if __name__ == '__main__':
    main()
