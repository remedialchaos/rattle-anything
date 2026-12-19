"""Build the partially migrated research bundle. Never use an earlier trial as a verdict."""
import argparse
import json
import os
from pathlib import Path
from secrets import token_bytes
import shutil
import subprocess
import sys
from time import monotonic, perf_counter_ns
from statistics import median
from uuid import uuid4

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parents[1]
REFERENCE = 'a062078ede400587f460895997ca64c8c408786c'
BUDGET_NS = 10_000_000  # additional median wall time per incremental fixture plan
sys.path.insert(0, str(HERE))
import wire


def require(ok, message):
    if not ok:
        raise ValueError(message)


def clean(project):
    def git(*args):
        return subprocess.check_output(['git', *args], cwd=project, text=True).strip()
    require(not git('rev-parse', '--show-prefix') and not git('status', '--porcelain', '--untracked-files=all'),
            'need clean project roots')
    return git('rev-parse', 'HEAD')


def host(args):
    env = os.environ.copy()
    if args.host_bin:
        env['PATH'] = str(args.host_bin.resolve(strict=True)) + os.pathsep + env['PATH']
    if args.cargo_home:
        env['CARGO_HOME'] = str(args.cargo_home.resolve(strict=True))
    return env


def compile_cli(project, target, env, research=False):
    cmd = ['cargo', 'build', '--offline', '--locked', '--release', '--target-dir', target]
    if research:
        cmd.extend(['--features', 'research'])
    subprocess.run(cmd, cwd=project, env=env, timeout=1200, check=True)
    return target / 'release/rattle-anything'


def plan(cli, project, *args):
    result = subprocess.run([cli, 'plan', project, '--json', *args], env={},
                            timeout=20, capture_output=True, check=True)
    require(not result.stderr, 'unexpected diagnostic')
    return result.stdout


def compare_plans(old, new, project, snapshot):
    flags = ('--since', snapshot)
    expected = plan(old, project, *flags)
    for extra in [('--engine', 'shadow'), (), ('--engine', 'rust'), ('--engine', 'rattle')]:
        require(plan(new, project, *flags, *extra) == expected, 'different plan: ' + str(extra))
    delta = json.loads(expected)['plan']['invalidation']
    return dict(changed=len(delta['changed']), invalidated=len(delta['invalidated']), scope=delta['scope'])


def cost(old, new, folder):
    fixture = PROJECT / 'tests/fixtures/branches'
    snapshot = folder / 'fixture.json'
    snapshot.write_bytes(plan(old, fixture))
    flags = ('--since', snapshot)
    expected = plan(old, fixture, *flags)
    routes = {'reference': (old, ()), 'research': (new, ()), 'rollback': (new, ('--engine', 'rust'))}
    timings = {k: [] for k in routes}
    for i in range(15):
        order = list(routes)
        for key in order[i % 3:] + order[:i % 3]:
            cli, extra = routes[key]
            start = perf_counter_ns()
            raw = plan(cli, fixture, *flags, *extra)
            timings[key].append(perf_counter_ns() - start)
            require(raw == expected, 'timed plan mismatch')
    medians = {k: median(v) for k, v in timings.items()}
    delta = medians['research'] - medians['reference']
    return dict(samples_ns=timings, median_ns=medians, additional_ns=delta, budget_ns=BUDGET_NS)


def prove(root, folder, tree, report, save):
    # Imported from the frozen M7 checkout, never the new planner.
    from targets import check, read_tree, replace
    files = read_tree(HERE / 'difference')
    require(set(files) == {'src/main.rt', 'BUILD.bazel', 'proofs/Lib.antt'}, 'unexpected sources')
    deadline = monotonic() + 3600

    def build(name, sources):
        report['stage'] = name
        save(folder / 'report.json', report)
        binary = check(root, folder, tree, report, name, sources, deadline,
                       crate='difference', symbol='step')
        action = report['builds'][-1]
        save(folder / 'report.json', report)
        print(name, action['exit'], action['seconds'], flush=True)
        if name == 'broken':
            require(action['exit'] == 1 and action.get('category') == 'obligation' and
                    any(g['name'] == 'returns-clause-sticky' for g in action['goals']),
                    'expected a rejected sticky proof, not a tool failure')
        else:
            require(action['exit'] == 0 and binary, 'failed native build: ' + name)
        return binary

    build('broken', replace(files, b'if changed { true }', b'if changed { false }'))
    wrong = build('wrong', replace(files, b'i: usize = 0;', b'i: usize = 1;'))
    # A proved step can still be skipped by the loop. Compare a real M7 digest.
    units = json.loads((folder / 'old.json').read_bytes())['units']
    original = next(iter(units.values()))['digest'].encode()
    other = (b'1' if original[:1] == b'0' else b'0') + original[1:]
    observed = subprocess.run([wrong], input=other + original, env={}, capture_output=True, timeout=5)
    require(original != other and observed.returncode == 0 and not observed.stderr
            and observed.stdout == bytes([0]), 'expected one incorrect equality decision')
    report['control'] = dict(changed_byte=0, expected=1, actual=0)
    final = build('final', files)
    require(files == read_tree(HERE / 'difference'), 'source changed')
    seed = token_bytes(32)
    (folder / 'seed').write_bytes(seed)
    report['wire'] = wire.check(final, seed)
    return final


def run(args, root, tree, revision):
    from demo import save
    from targets import digest
    from emit import PIN
    env = host(args)
    run_id = uuid4().hex
    folder = root / ('self-' + run_id)
    folder.mkdir()
    print(folder, flush=True)
    compiler = tree / 'rattle/build/rattle'
    report = dict(run=run_id, schema=1, revision=revision, reference=REFERENCE, upstream=PIN,
                  compiler_sha256=digest(compiler), contract_sha256=digest(HERE / 'CONTRACT.md'),
                  rustc=subprocess.check_output(['rustc', '-V'], env=env, text=True).strip(),
                  builds=[], status='incomplete', promotion='blocked', stage='reference')
    save(folder / 'report.json', report)
    old = compile_cli(args.reference, folder / 'baseline', env)
    snapshot = folder / 'old.json'
    snapshot.write_bytes(plan(old, args.reference))
    report['old_sha256'] = digest(old)
    report['snapshot_sha256'] = digest(snapshot)
    final = prove(root, folder, tree, report, save)
    report['stage'] = 'integration'
    save(folder / 'report.json', report)
    new = compile_cli(PROJECT, folder / 'candidate', env, research=True)
    sidecar = new.with_name('rattle-difference')
    shutil.copy(final, sidecar)
    approved = report['builds'][-1]['verdict_sha256']
    require(digest(sidecar) == approved, 'candidate changed')
    report['new_sha256'] = digest(new)
    report['self_plan'] = compare_plans(old, new, PROJECT, snapshot)
    for cli in (old, new):
        subprocess.run([sys.executable, '-B', args.reference / 'tests/check-analysis.py', cli],
                       check=True, cwd=args.reference, env=env, timeout=180)
    subprocess.run([sys.executable, '-B', PROJECT / 'tests/check-self.py', old, new],
                   check=True, cwd=PROJECT, env=env, timeout=180)
    report['timing'] = cost(old, new, folder)
    save(folder / 'report.json', report)
    require(report['timing']['additional_ns'] <= BUDGET_NS, 'process overhead exceeds budget')
    require(clean(PROJECT) == revision and clean(args.reference) == REFERENCE
            and digest(compiler) == report['compiler_sha256'] and digest(old) == report['old_sha256']
            and digest(new) == report['new_sha256'] and digest(final) == digest(sidecar) == approved,
            'trial inputs changed')
    bundle = folder / 'research'
    bundle.mkdir()
    for artifact in (new, sidecar):
        shutil.copy(artifact, bundle)
        require(digest(bundle / artifact.name) == digest(artifact), 'copy changed')
    require(compare_plans(old, bundle / new.name, PROJECT, snapshot) == report['self_plan'],
            'published plan changed')
    report.update(stage='complete', status='pass')
    save(folder / 'report.json', report)
    print('PASS partial self-migration:', bundle, report['self_plan'], report['timing']['median_ns'])


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(allow_abbrev=False)
    for name in ('work', 'tree', 'reference'):
        parser.add_argument('--' + name, required=True, type=Path)
    parser.add_argument('--host-bin', type=Path, help='stable Rust bin directory if separate from proof tools')
    parser.add_argument('--cargo-home', type=Path, help='offline host dependency cache if separate')
    args = parser.parse_args()
    args.reference = args.reference.resolve(strict=True)
    require(clean(args.reference) == REFERENCE, 'expected clean M7 checkout')
    revision = clean(PROJECT)
    args.directory = PROJECT
    sys.path.insert(0, str(args.reference / 'feasibility/adapters'))
    sys.path.insert(1, str(args.reference / 'feasibility/rattle'))
    from native import workspace
    from emit import check_tree
    with workspace(args) as root:
        run(args, root, check_tree(args.tree), revision)


if __name__ == '__main__':
    main()
