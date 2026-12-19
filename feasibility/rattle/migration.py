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

from build_gate import digest, require
from demo import PROJECT, revision, save
from emit import check_tree
from exchange import (TARGETS, identity, materialize, read_tree, regular, review_files,
                      scaffold, validate_patch)
from proof import hashes
from repair import prove

ERRORS = (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError)


def parse():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('cli')
    parser.add_argument('command', choices=('specify', 'port', 'prove', 'report'))
    parser.add_argument('--unit', required=True, choices=TARGETS)
    parser.add_argument('--work', required=True, type=Path)
    parser.add_argument('--json', action='store_true')
    command = sys.argv[2] if len(sys.argv) > 2 else None
    if command == 'port':
        parser.add_argument('--review', required=True)
        parser.add_argument('--example', action='store_true')
    if command in ('prove', 'report'):
        parser.add_argument('--candidate', required=True, action='store_true')
    if command == 'prove':
        parser.add_argument('--tree', required=True, type=Path)
        parser.add_argument('--repair', action='store_true')
        parser.add_argument('--seconds', type=int, default=3600)
        parser.add_argument('--attempts', type=int, default=3, choices=(1, 2, 3))
    options = [arg for arg in sys.argv[3:] if arg.startswith('--')]
    if len(set(arg.split('=')[0] for arg in options)) != len(options):
        parser.error('duplicate option')
    args = parser.parse_args()
    if not 1 <= getattr(args, 'seconds', 1) <= 7200:
        parser.error('seconds must be in 1..7200')
    return args


@contextmanager
def workspace(args):
    root = args.work.resolve()
    require(root == args.work.absolute(), 'use a real work path without links or ..')
    for checkout in (PROJECT, getattr(args, 'tree', PROJECT).resolve()):
        require(not root.is_relative_to(checkout) and not checkout.is_relative_to(root),
                'use a separate work directory outside both checkouts')
    if args.command == 'specify':
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(root.stat().st_uid == os.getuid() and not root.stat().st_mode & 0o077, 'need private 0700 work')
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        home = root / args.unit
        if args.command == 'specify':
            home.mkdir()
        require(home.is_dir() and not home.is_symlink(), 'missing or linked unit')
        require(all(not p.is_symlink() and p.name in {'review', 'candidate', 'reviewed.json',
                    'runs', 'latest.json', 'retired', 'proposals'} for p in home.iterdir()), 'unexpected or linked unit entry')
        yield home
    finally:
        os.close(fd)


def acknowledged(args, home):
    review = review_files(args.cli, args.unit)
    require(read_tree(home / 'review') == review, 'stale review, baseline or lemma')
    token = identity(review)
    require(json.loads(regular(home / 'reviewed.json')) == dict(unit=args.unit, review=token),
            'missing or changed review acknowledgement')
    return token, review


def inputs(args, home):
    token, _ = acknowledged(args, home)
    files = read_tree(home / 'candidate')
    validate_patch(args.unit, files)
    return token, files


def current(home):
    pointer = json.loads(regular(home / 'latest.json'))
    run = UUID(hex=pointer['run']).hex
    require('digest' in pointer, 'interrupted run, rerun prove')
    folder = home / 'runs' / run
    evidence = read_tree(folder)
    path = folder / 'decision.json'
    require(pointer['digest'] == digest(path), 'stale decision')
    decision = json.loads(evidence.pop('decision.json'))
    require(decision['run'] == run and decision['unit'] == home.name and
            decision['evidence'] == hashes(evidence), 'stale evidence')
    return decision


def report(args, home):
    decision = current(home)
    token, files = inputs(args, home)
    require(token == decision['review'] and hashes(files) == decision['submitted'], 'stale candidate')
    if decision['status'] == 'pass':
        require(revision() == decision['revision'], 'checkout changed')
        folder = home / 'runs' / decision['run']
        tree = Path((folder / 'tree').read_text())
        require(digest(tree / 'rattle/build/rattle') == decision['compiler_sha256'], 'stale compiler')
        if 'private_sha256' in decision['observed']:
            regular(home / 'retired' / ('used-' + decision['observed']['private_sha256']))
    return decision


class BudgetExceeded(Exception):
    pass


def expired(*_):
    raise BudgetExceeded('total proof budget exhausted')


def run(args, home, *, external=None):
    token, files = inputs(args, home)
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
        prove(args, home, folder, files, result, start + args.seconds, previous, external)
        require((token, files) == inputs(args, home), 'submitted files changed during proof')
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
    result['seconds'] = round(monotonic()-start, 3)
    task = json.loads(review_files(args.cli, args.unit)['task.json'])
    task.update(review=token, submitted=result['submitted'], diagnostics=result.get('goals', []),
                next_action=result['next_action'], run=run_id)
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
        for key in ('review', 'run', 'proof', 'replay', 'category', 'error', 'next_action'):
            if key in result:
                print(f'{key}: {result[key]}')
        for goal in result.get('goals', []):
            print(f"{goal['file']}:{goal['line']} {goal['name']}: {goal['statement']}")
    return int(result['status'] == 'fail')


if __name__ == '__main__':
    sys.exit(main())
