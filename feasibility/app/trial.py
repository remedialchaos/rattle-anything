"""Rehearse one specific process migration. No arbitrary executables or caller paths."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
from uuid import uuid4

from bench import benchmark
from build import HERE, PIN, check_tree, digest, hashes, identity, inputs, require, save, workspace
from cases import compare, corpus, replay
from build_gate import invocation
from demo import revision
from exchange import regular
from switch import Caller

ORIGINAL = Path('/usr/bin/uniq')


def receipt(root, stage, run, compiler):
    require(re.fullmatch('[a-f0-9]{32}', run), 'invalid run id')
    folder = root / ('app-' + run)
    require(not folder.is_symlink(), 'linked receipt')
    result = json.loads(regular(folder / 'build.json'))
    files = inputs(stage)
    require(result['schema'] == 1 and result['run'] == run and result['stage'] == stage
            and result['upstream'] == PIN and result['compiler_sha256'] == compiler
            and result['contract'] == digest(HERE / 'contract.json') and result['inputs'] == hashes(files),
            'stale build')
    action, = result['builds']
    target = f'//app/{run}/uniq:uniq'
    command = invocation(target)
    command.insert(1, '--ignore_all_rc_files')
    command.insert(-1, '--override_module=rattle=$TREE/rattle')
    require(action['stage'] == stage and action['target'] == target and action['argv'] == command
            and action['candidate'] == identity(files)
            and action['log_sha256'] == sha256(regular(folder / (stage + '.log'))).hexdigest(),
            'stale build action')
    image = folder / 'uniq'
    if stage == 'negative':
        require(result['status'] == 'rejected' and action['exit'] == 1
                and action['category'] == 'obligation'
                and any(goal['name'] == 'returns-clause-letter' for goal in action['goals'])
                and not os.path.lexists(image), 'missing fold control')
    else:
        require(result['status'] == 'pass' and action['exit'] == 0 and action['theorem_sha256']
                and action['verdict_sha256'] == sha256(regular(image)).hexdigest(), 'stale verdict')
    return result


def evidence(root, args):
    compiler = digest(args.tree / 'rattle/build/rattle')
    contract = json.loads(regular(HERE / 'contract.json'))
    require(digest(ORIGINAL) == contract['sha256'], 'not the pinned GNU uniq executable')
    return {stage: receipt(root, stage, getattr(args, stage), compiler)
            for stage in ('core', 'app', 'negative')}


def static_image(image):
    headers = subprocess.check_output(['/usr/bin/readelf', '-l', '-d', image],
                                      env={'LC_ALL': 'C'}, timeout=5)
    require(b'LOAD' in headers and b'INTERP' not in headers and b'NEEDED' not in headers,
            'unexpected runtime dependency')


def controls(folder, runner, image):
    # A genuinely different child exit, not a changed comparison result.
    fault = folder / 'fault.rs'
    fault.write_text('fn main() { if std::env::args().next().as_deref() == Some("uniq") '
                     '{ std::process::exit(7); } }\n')
    bad = folder / 'exit-seven'
    subprocess.run(['rustc', '--edition=2024', '-C', 'target-feature=+crt-static',
                    fault, '-o', bad], check=True, timeout=60)
    static_image(bad)
    caller = Caller(folder / 'exit-control', ORIGINAL, bad)
    def changed_exit():
        compare(runner, ORIGINAL, bad, folder, next(corpus()))
        return {'benchmark': {'status': 'pass'}}
    expect_block(caller, changed_exit, 'empty: mismatch: exit')
    caller = Caller(folder / 'state-control', ORIGINAL, image)
    caller.state.write_bytes(b'unsupported\x00format\n')
    expect_block(caller, lambda: {'benchmark': {'status': 'pass'}}, 'incompatible state')
    caller = Caller(folder / 'edit-control', ORIGINAL, image)
    def edit():
        caller.route.write_bytes(b'concurrent edit\n')
        return {'benchmark': {'status': 'pass'}}
    expect_block(caller, edit, 'concurrent caller edit')
    require(regular(caller.route) == b'concurrent edit\n', 'clobbered edit')
    return ['changed exit', 'incompatible state', 'concurrent edit']


def expect_block(caller, qualify, reason):
    try:
        caller.apply(qualify)
    except ValueError as error:
        require(str(error) == reason and caller.history == ['original'], 'wrong control failure')
        if reason != 'concurrent caller edit':
            caller.selected('original')
        return
    raise ValueError('switch allowed: ' + reason)


def trial(args, root, folder, report):
    args.tree = check_tree(args.tree)
    builds = evidence(root, args)
    image = root / ('app-' + args.app) / 'uniq'
    static_image(image)
    caller = Caller(folder / 'private', ORIGINAL, image)
    runner = folder / 'runner'
    subprocess.run(['rustc', '--edition=2024', '-O', '-Dwarnings', HERE / 'runner.rs', '-o', runner],
                   check=True, timeout=120)
    report.update(revision=revision(), runner_sha256=digest(runner),
                  rustc=subprocess.check_output(['rustc', '-vV'], text=True).strip(),
                  sources={p.name: digest(p) for p in HERE.iterdir() if p.suffix in ('.py', '.rs')},
                  builds=builds, images=caller.ids, route=caller.history, runtime_dependencies=[],
                  controls=controls(folder, runner, image), original=replay(ORIGINAL, folder / 'before'),
                  attempts=[])
    def qualify(name):
        stage = folder / name
        stage.mkdir()
        result = dict(name=name, seed=uuid4().hex, candidate_only=[], fallbacks=0, callbacks=0)
        report['attempts'].append(result)
        for case in corpus(result['seed']):
            compare(runner, ORIGINAL, image, stage, case)
            result['candidate_only'].append(case.name)
        require(len(report['original']) == 33 and result['candidate_only'] == report['original'] +
                [f'fresh-{i:02d}' for i in range(32)], 'incomplete corpus')
        timing = stage / 'timing'
        timing.mkdir()
        result['benchmark'] = benchmark(ORIGINAL, image, timing)
        require(builds == evidence(root, args) and report['runner_sha256'] == digest(runner)
                and report['revision'] == revision(), 'evidence changed during replay')
        return result
    if args.rehearse:
        for name in ('initial', 'reapply'):
            outcome = caller.cycle(lambda: qualify(name), name)
            require(outcome['rollback_cases'] == outcome['candidate_only'], 'incomplete rollback')
        report['status'] = 'rehearsed'
    else:
        require(qualify('plan')['benchmark']['status'] == 'pass', 'performance policy blocked')
        report['status'] = 'planned'
    caller.selected('original')


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(allow_abbrev=False)
    for flag in ('work', 'tree'):
        parser.add_argument('--' + flag, type=Path, required=True)
    for stage in ('core', 'app', 'negative'):
        parser.add_argument('--' + stage, required=True, help='32-character build run ID')
    parser.add_argument('--rehearse', action='store_true', help='exercise a new private caller twice')
    args = parser.parse_args()
    args.directory = HERE
    with workspace(args) as root:
        folder = root / ('trial-' + uuid4().hex)
        folder.mkdir()
        report = dict(schema=1, scope='private-process', promotion='blocked', status='incomplete')
        path = folder / 'report.json'
        print(path, flush=True)
        save(path, report)
        try:
            trial(args, root, folder, report)
        except Exception as error:
            report.update(status='blocked', error=str(error))
            raise
        finally:
            save(path, report)
        for attempt in report['attempts']:
            print(attempt['name'], len(attempt['candidate_only']), 'candidate-only matches,',
                  attempt['fallbacks'], 'fallbacks,', len(attempt.get('rollback_cases', [])), 'rollback matches')
        print(report['status'], ' -> '.join(report['route']))


if __name__ == '__main__':
    main()
