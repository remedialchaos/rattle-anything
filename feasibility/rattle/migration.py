"""Local manual exchange and evidence journal. No provider, authority or switch."""
import argparse
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
from time import monotonic
from uuid import UUID, uuid4

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_gate import digest, require
from demo import PROJECT, revision, save
from emit import check_tree
from exchange import (TARGETS, identity, materialize, read_tree, regular, review_files,
                      scaffold, validate_patch)
from proof import hashes
from repair import prove, prove_scaffold
import scaffold as m14

ERRORS = (RecursionError, ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError)


def parse():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('cli')
    parser.add_argument('command', choices=('specify', 'port', 'prove', 'report'))
    command = sys.argv[2] if len(sys.argv) > 2 else None
    if command in ('specify', 'port', 'prove'):
        parser.add_argument('package_dir', nargs='?', type=Path, default=None)
    parser.add_argument('--unit', required=True)
    parser.add_argument('--work', required=True, type=Path)
    parser.add_argument('--json', action='store_true')
    if command in ('specify', 'port', 'prove'):
        parser.add_argument('--package', dest='package_name', default=None)
        parser.add_argument('--features', default=None)
        parser.add_argument('--no-default-features', action='store_true')
        parser.add_argument('--max-slice-len', type=int, default=4098)
        parser.add_argument('--standalone-copy', action='store_true')
        parser.add_argument('--allow-target-build-hooks', action='store_true')
    if command == 'specify':
        parser.add_argument('--freeze', action='store_true')
        parser.add_argument('--tree', type=Path, default=None)
    if command == 'port':
        parser.add_argument('--review', required=True)
        parser.add_argument('--example', action='store_true')
    if command in ('prove', 'report'):
        parser.add_argument('--candidate', required=True, action='store_true')
    if command == 'prove':
        parser.add_argument('--tree', required=True, type=Path)
        parser.add_argument('--review', default=None)
        parser.add_argument('--repair', action='store_true')
        parser.add_argument('--seconds', type=int, default=3600)
        parser.add_argument('--attempts', type=int, default=3, choices=(1, 2, 3))
        parser.add_argument('--repair-timeout', type=int, default=60)
    argv = sys.argv[1:]
    repair_exec = None
    if command == 'prove' and '--exec' in argv:
        index = argv.index('--exec')
        argv, repair_exec = argv[:index], argv[index+1:]
    options = [arg for arg in argv[2:] if arg.startswith('--')]
    if len(set(arg.split('=')[0] for arg in options)) != len(options):
        parser.error('duplicate option')
    args = parser.parse_intermixed_args(argv)
    if not 1 <= getattr(args, 'seconds', 1) <= 7200:
        parser.error('seconds must be in 1..7200')
    if getattr(args, 'features', None) is not None and getattr(args, 'no_default_features', False):
        parser.error('choose --features or --no-default-features, not both')
    args.unit_raw = args.unit
    args.unit = m14.resolve_unit_slug(args.cli, args.unit, args.work)
    if command == 'prove':
        args.repair_exec = repair_exec
        if not 1 <= args.repair_timeout <= 600:
            parser.error('repair timeout must be 1..600')
        if repair_exec is not None:
            if not repair_exec or not args.repair or m14.is_m3_unit(args.unit):
                parser.error('--exec requires scaffold --repair and an absolute executable')
            exe = Path(repair_exec[0])
            try:
                if not (exe.is_absolute() and exe.resolve(strict=True) == exe and exe.is_file()
                        and os.access(exe, os.X_OK)):
                    parser.error('need absolute executable without links')
            except (OSError, RuntimeError):
                parser.error('invalid repair executable')
    return args


def _m14_opts(args):
    feats = getattr(args, 'features', None)
    no_def = getattr(args, 'no_default_features', False)
    default_features = (feats is None) and (not no_def)
    feat_list = [f for f in feats.split(',') if f] if feats else []
    return dict(
        package_name=getattr(args, 'package_name', None),
        default_features=default_features,
        features=feat_list,
        max_slice_len=getattr(args, 'max_slice_len', 4098),
        standalone_copy=getattr(args, 'standalone_copy', False),
        allow_target_build_hooks=getattr(args, 'allow_target_build_hooks', False),
    )


@contextmanager
def workspace(args):
    root = args.work.resolve()
    require(root == args.work.absolute(), 'use a real work path without links or ..')
    checkouts = [PROJECT]
    if getattr(args, 'tree', None) is not None:
        checkouts.append(args.tree.resolve())
    if getattr(args, 'package_dir', None) is not None:
        checkouts.append(args.package_dir.resolve())
    for checkout in checkouts:
        require(not root.is_relative_to(checkout) and not checkout.is_relative_to(root),
                'use a separate work directory outside checkouts and target package')
    is_freeze = args.command == 'specify' and getattr(args, 'freeze', False)
    if args.command == 'specify' and not is_freeze:
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(root.stat().st_uid == os.getuid() and not root.stat().st_mode & 0o077, 'need private 0700 work')
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        home = root / args.unit
        require(home.parent == root, f'unit slug escapes work directory: {args.unit}')
        if args.command == 'specify' and not is_freeze:
            home.mkdir()
        require(home.is_dir() and not home.is_symlink(), 'missing or linked unit')
        allowed = {'review', 'candidate', 'reviewed.json', 'runs', 'latest.json', 'retired', 'proposals'}
        if not m14.is_m3_unit(args.unit):
            allowed.add('draft')
        require(all(not p.is_symlink() and p.name in allowed for p in home.iterdir()),
                'unexpected or linked unit entry')
        yield home
    finally:
        os.close(fd)


def acknowledged(args, home, *, verify_package=True):
    if m14.is_m3_unit(args.unit):
        review = review_files(args.cli, args.unit)
        require(read_tree(home / 'review') == review, 'stale review, baseline or lemma')
        token = identity(review)
        require(json.loads(regular(home / 'reviewed.json')) == dict(unit=args.unit, review=token),
                'missing or changed review acknowledgement')
        return token, review
    review_tree = read_tree(home / 'review')
    expected = getattr(args, 'review', None)
    pkg = getattr(args, 'package_dir', None) if verify_package else None
    cli_opts = None
    if verify_package:
        feats = getattr(args, 'features', None)
        no_def = getattr(args, 'no_default_features', False)
        cli_opts = dict(
            package_name=getattr(args, 'package_name', None),
            explicit_features=(feats is not None) or no_def,
            default_features=(feats is None) and (not no_def),
            features=[f for f in feats.split(',') if f] if feats else [],
        )
    token, _ = m14.verify_review(args.cli, review_tree, expected_review=expected,
                                 package_dir=pkg, cli_opts=cli_opts)
    require(json.loads(regular(home / 'reviewed.json')) == dict(unit=home.name, review=token),
            'missing or changed review acknowledgement')
    return token, review_tree


def inputs(args, home, *, verify_package=True):
    token, review = acknowledged(args, home, verify_package=verify_package)
    files = read_tree(home / 'candidate')
    if m14.is_m3_unit(args.unit):
        validate_patch(args.unit, files)
    else:
        m14.validate_candidate(args.cli, review, files, home.name)
    return token, files, review


def current(home):
    pointer = json.loads(regular(home / 'latest.json'))
    run_id = UUID(hex=pointer['run']).hex
    require('digest' in pointer, 'interrupted run, rerun prove')
    folder = home / 'runs' / run_id
    evidence = read_tree(folder)
    path = folder / 'decision.json'
    require(pointer['digest'] == digest(path), 'stale decision')
    decision = json.loads(evidence.pop('decision.json'))
    require(decision['run'] == run_id and decision['unit'] == home.name and
            decision['evidence'] == hashes(evidence), 'stale evidence')
    return decision


def report(args, home):
    decision = current(home)
    is_m3 = m14.is_m3_unit(args.unit)
    token, files, _ = inputs(args, home, verify_package=False)
    require(token == decision['review'] and hashes(files) == decision['submitted'], 'stale candidate')
    if decision['status'] == 'pass':
        require(revision() == decision['revision'], 'checkout changed')
        folder = home / 'runs' / decision['run']
        tree = Path((folder / 'tree').read_text())
        require(digest(tree / 'rattle/build/rattle') == decision['compiler_sha256'], 'stale compiler')
        if 'private_sha256' in decision['observed']:
            regular(home / 'retired' / ('used-' + decision['observed']['private_sha256']))
    if not is_m3:
        decision = dict(decision, source_freshness='not_checked')
    return decision


class BudgetExceeded(Exception):
    pass


def expired(*_):
    raise BudgetExceeded('total proof budget exhausted')


def run(args, home, *, external=None):
    is_m3 = m14.is_m3_unit(args.unit)
    if not is_m3:
        require(getattr(args, 'package_dir', None) is not None,
                'M14 prove requires explicit PACKAGE directory')
        require(getattr(args, 'review', None) is not None,
                'M14 prove requires explicit operator-pinned --review SHA256')
    token, files, review_tree = inputs(args, home, verify_package=True)
    external = external or home.parent / 'external'
    require(not os.path.lexists(external),
            'reserved external directory is not empty, move it aside before resuming')
    for key in ('runs', 'retired'):
        (home / key).mkdir(exist_ok=True)
    latest = home / 'latest.json'
    previous = None
    if latest.exists():
        try:
            previous = current(home)
        except ERRORS:
            pass  # Interrupted or stale attempts can never supply evidence.
    run_id = uuid4().hex
    folder = home / 'runs' / run_id
    folder.mkdir()
    result = dict(schema=1, unit=args.unit, run=run_id, review=token, submitted=hashes(files),
                  status='fail', category='prerequisite', scope='exploratory', promotion='blocked')
    save(latest, dict(run=run_id))
    start = monotonic()
    signal.signal(signal.SIGALRM, expired)
    signal.alarm(args.seconds)
    try:
        result['revision'] = revision()
        if is_m3:
            prove(args, home, folder, files, result, start + args.seconds, previous, external)
        else:
            prove_scaffold(args, home, folder, review_tree, files, result, start + args.seconds, external)
        require((token, files) == inputs(args, home, verify_package=True)[:2],
                'submitted files changed during proof')
        if result['status'] == 'pass':
            require(revision() == result['revision'] and
                    digest(check_tree(args.tree) / 'rattle/build/rattle') == result['compiler_sha256'],
                    'changed toolchain or checkout')
    except (BudgetExceeded, subprocess.TimeoutExpired):
        result.update(status='fail', category='budget', next_action='Resume with more seconds. Candidate preserved.')
    except ERRORS as exc:
        result.update(status='fail', category='stale' if result['status'] == 'pass' else result['category'],
                      error=str(exc), next_action='Inspect inputs and retry. No prior success reused.')
    finally:
        signal.alarm(0)
    result['seconds'] = round(monotonic() - start, 3)
    task = json.loads(review_files(args.cli, args.unit)['task.json'] if is_m3 else review_tree['task.json'])
    task.update(review=token, submitted=result['submitted'], diagnostics=result.get('goals', []),
                next_action=result.get('next_action', ''), run=run_id)
    save(folder / 'task.json', task)
    result['evidence'] = hashes(read_tree(folder))
    path = folder / 'decision.json'
    save(path, result)
    save(latest, dict(run=run_id, digest=digest(path)))
    return result


def execute(args, home):
    if args.command == 'prove':
        return run(args, home)
    if args.command == 'report':
        return report(args, home)
    if m14.is_m3_unit(args.unit):
        require(getattr(args, 'package_dir', None) is None, 'M3 fixture units do not take a PACKAGE path')
        review = review_files(args.cli, args.unit)
        token = identity(review)
        if args.command == 'specify':
            materialize(home / 'review', review)
            status = 'draft'
        else:
            require(args.review == token and read_tree(home / 'review') == review, 'stale or incorrect review digest')
            require(not (home / 'reviewed.json').exists(), 'already ported, preserve human edits')
            materialize(home / 'candidate', scaffold(args.unit, args.example))
            save(home / 'reviewed.json', dict(unit=args.unit, review=token))
            status = 'example' if args.example else 'scaffold'
        return dict(status=status, unit=args.unit, review=token, promotion='blocked', proof='not_run')

    # M14 scaffold workflow
    require(getattr(args, 'package_dir', None) is not None,
            f'M14 {args.command} requires PACKAGE directory')
    if args.command == 'specify':
        if args.freeze:
            return m14.freeze(args.cli, home, args.package_dir, args.unit_raw,
                              tree_path=args.tree, **_m14_opts(args))
        return m14.draft(args.cli, home, args.package_dir, args.unit_raw, **_m14_opts(args))
    # port
    require(not args.example, '--example is only supported for M3 fixture units')
    review_tree = read_tree(home / 'review')
    feats = getattr(args, 'features', None)
    no_def = getattr(args, 'no_default_features', False)
    cli_opts = dict(
        package_name=getattr(args, 'package_name', None),
        explicit_features=(feats is not None) or no_def,
        default_features=(feats is None) and (not no_def),
        features=[f for f in feats.split(',') if f] if feats else [],
    )
    token, _ = m14.verify_review(args.cli, review_tree, expected_review=args.review,
                                 package_dir=args.package_dir, cli_opts=cli_opts)
    require(not (home / 'reviewed.json').exists(), 'already ported, preserve human edits')
    materialize(home / 'candidate', m14.scaffold_template(review_tree))
    save(home / 'reviewed.json', dict(unit=home.name, review=token))
    return dict(status='scaffold', mode='scaffold', unit=home.name, review=token,
                promotion='blocked', proof='not_run')


def main():
    os.umask(0o077)
    args = parse()
    try:
        with workspace(args) as home:
            result = execute(args, home)
    except ERRORS as exc:
        result = dict(unit=args.unit, status='fail', category='input', error=str(exc), promotion='blocked')
    if args.json:
        print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    else:
        print(f"{args.unit}: {result['status']} (exploratory, promotion blocked)")
        for key in ('review', 'run', 'refute', 'refute_check', 'proof', 'replay', 'source_freshness',
                    'category', 'error', 'next_action'):
            if key in result:
                print(f'{key}: {result[key]}')
        if result.get('spec_diff'):
            print(result['spec_diff'])
        for goal in result.get('goals', []):
            print(f"{goal['file']}:{goal['line']} {goal['name']}: {goal['statement']}")
    return int(result['status'] == 'fail')


if __name__ == '__main__':
    sys.exit(main())
