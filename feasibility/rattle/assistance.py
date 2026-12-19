"""One reviewed M3 task, untrusted proposals, operator-only fresh verification."""
import argparse
from contextlib import contextmanager
from difflib import unified_diff
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sys
from uuid import uuid4

from build_gate import require
from demo import PROJECT, revision, save
from exchange import (TARGETS, encode, identity, materialize, read_tree, regular,
                      scaffold, validate_patch)
import migration

ERRORS = migration.ERRORS + (RecursionError,)
LIMIT = 65536


def strict(raw):
    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), 'duplicate JSON key')
        return obj

    def invalid(_):
        raise ValueError('non-finite JSON number')
    return json.loads(raw.decode('utf-8'), object_pairs_hook=unique, parse_constant=invalid)


def parse():
    cli = argparse.ArgumentParser(allow_abbrev=False)
    cli.add_argument('cli')
    commands = cli.add_subparsers(dest='command', required=True)
    for name in ('assist', 'mcp', 'recheck'):
        p = commands.add_parser(name, allow_abbrev=False)
        p.add_argument('--work', required=True, type=Path)
        p.add_argument('--unit', required=True, choices=TARGETS)
        p.add_argument('--run', required=name != 'assist', default=uuid4().hex)
        if name == 'assist':
            p.add_argument('--patch', type=Path)
            p.add_argument('--timeout', type=int, default=60)
            p.add_argument('--send', action='store_true')
            p.add_argument('--exec', dest='argv', nargs=argparse.REMAINDER)
        else:
            p.add_argument('--private', type=Path, required=name == 'recheck')
            if name == 'mcp':
                p.add_argument('--allow-propose', action='store_true')
            else:
                p.add_argument('--tree', type=Path, required=True)
                p.add_argument('--accept', required=True)
    args = cli.parse_args()
    flags = sys.argv[3:]
    if '--exec' in flags:
        flags = flags[:flags.index('--exec')]
    options = [s.split('=')[0] for s in flags if s.startswith('--')]
    if len(options) != len(set(options)) or not re.fullmatch('[0-9a-f]{32}', args.run):
        cli.error('use unique flags and a 32-character lowercase hexadecimal run ID')
    if args.command == 'assist':
        if args.send != (args.argv is not None) or args.argv == [] or (args.patch and args.send):
            cli.error('choose a local --patch or explicitly --send --exec /absolute/program [args...]')
        if not 1 <= args.timeout <= 600:
            cli.error('timeout must be 1..600 seconds')
    return args


def task(args, home):
    token, review = migration.acknowledged(args, home)
    files = read_tree(home / 'candidate')
    if files != scaffold(args.unit, False):
        validate_patch(args.unit, files)
    # Regenerate rather than forwarding an agent-writable task, log, or observation.
    envelope = strict(review['task.json'])
    envelope.update(run=args.run, review=token, base=identity(files),
                    contract=strict(review['contract.json']),
                    files={k: files[k].decode() for k in envelope['editable']},
                    request='Return JSON {run, base, files}. Repeat run and base. '
                            'Supply full text only for changed editable paths relative to candidate/.')
    return envelope, files, review


def validate(envelope, files, proposal):
    require(isinstance(proposal, dict) and set(proposal) == {'run', 'base', 'files'}, 'invalid patch envelope')
    require(all(proposal[k] == envelope[k] for k in ('run', 'base')), 'wrong run or stale base')
    edits = proposal['files']
    require(isinstance(edits, dict) and edits and edits.keys() <= envelope['editable'].keys(),
            'expected only editable paths')
    require(all(isinstance(value, str) and value != envelope['files'][key] for key, value in edits.items()),
            'expected changed file text')
    candidate = files | {k: v.encode() for k, v in edits.items()}
    validate_patch(envelope['unit'], candidate)
    return candidate


def inspect(envelope, files, candidate):
    diff = ''.join(line for path in sorted(candidate) for line in unified_diff(
        files[path].decode().splitlines(True), candidate[path].decode().splitlines(True),
        fromfile='a/' + path, tofile='b/' + path))
    frozen = dict(unit=envelope['unit'], run=envelope['run'], review=envelope['review'],
                  base=envelope['base'], candidate=identity(candidate), revision=revision())
    return dict(**frozen, status='proposed', proof='not_run', promotion='blocked', diff=diff,
                target=envelope['target'], approval_digest=sha256(encode(frozen)).hexdigest())


def proposal_path(home, run):
    return home / 'proposals' / (run + '.json')


def bounded(path):
    require(path.stat().st_size <= LIMIT, 'patch exceeds 64 KiB')
    data = regular(path)
    require(len(data) <= LIMIT, 'patch exceeds 64 KiB')
    return strict(data)


def submit(args, home, proposal):
    envelope, files, _ = task(args, home)
    candidate = validate(envelope, files, proposal)
    result = inspect(envelope, files, candidate)
    data = encode(proposal)
    require(len(data) <= LIMIT, 'patch exceeds 64 KiB')
    dest = proposal_path(home, args.run)
    dest.parent.mkdir(exist_ok=True)
    # A complete file becomes visible once, never replace a prior submission.
    temp = dest.with_name('.' + uuid4().hex)
    try:
        with temp.open('xb') as stream:
            stream.write(data)
        os.link(temp, dest)
    finally:
        temp.unlink(missing_ok=True)
    return result


def pending(args, home):
    envelope, files, review = task(args, home)
    candidate = validate(envelope, files, bounded(proposal_path(home, args.run)))
    return inspect(envelope, files, candidate), candidate, review


def assist(args):
    with migration.workspace(args) as home:
        if args.patch:
            return submit(args, home, bounded(args.patch))
        if os.path.lexists(proposal_path(home, args.run)):
            require(not args.send, 'proposal already staged, refusing another export')
            return pending(args, home)[0]
        packet = task(args, home)[0]
    if not args.send:
        return packet
    from adapter import invoke
    response = strict(invoke(args.argv, encode(packet), args.timeout))
    with migration.workspace(args) as home:
        require(task(args, home)[0] == packet, 'task changed during adapter execution')
        return submit(args, home, response)


@contextmanager
def private_root(args, create):
    root = args.private.resolve()
    require(root == args.private.absolute(), 'use a real private path')
    for other in (args.work.resolve(), PROJECT, getattr(args, 'tree', PROJECT).resolve()):
        require(not root.is_relative_to(other) and not other.is_relative_to(root),
                'private evidence must be outside the exchange and checkouts')
    if create:
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(root.stat().st_uid == os.getuid() and not root.stat().st_mode & 0o077, 'need private 0700 root')
    fd = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield root / ('assisted-' + args.run)
    finally:
        os.close(fd)


def recheck(args):
    # Consume only validated source bytes. Never resume a run from the proposal side.
    with migration.workspace(args) as home:
        record, files, review = pending(args, home)
        require(record['approval_digest'] == args.accept, 'inspect and accept this exact proposal')
    with private_root(args, True) as work:
        work.mkdir()
        home = work / args.unit
        home.mkdir()
        materialize(home / 'review', review)
        materialize(home / 'candidate', files)
        save(home / 'reviewed.json', dict(unit=args.unit, review=record['review']))
        save(work / 'accepted.json', record)
        options = argparse.Namespace(**(vars(args) | dict(work=work, command='prove', repair=False,
                                                         attempts=1, seconds=3600)))
        with migration.workspace(options) as trusted:
            require(revision() == record['revision'], 'checkout changed after review')
            return migration.run(options, trusted, external=work.parent / 'external')


def receipt(args):
    # Operator explicitly provided a separate verifier location. No exchange-side results.
    with private_root(args, False) as work:
        options = argparse.Namespace(**(vars(args) | dict(work=work, command='report')))
        with migration.workspace(options) as home:
            decision = migration.report(options, home)
            accepted = strict(regular(work / 'accepted.json'))
            require(accepted['run'] == args.run and accepted['unit'] == args.unit and
                    accepted['candidate'] == identity(read_tree(home / 'candidate')) and
                    accepted['review'] == decision['review'], 'wrong verifier receipt')
            return dict(proposal=args.run, candidate=accepted['candidate'], **{
                k: decision.get(k, 'not_run') for k in ('unit', 'run', 'status', 'category', 'proof',
                                                        'replay', 'promotion', 'scope')})


def main():
    os.umask(0o077)
    args = parse()
    if args.command == 'mcp':
        from server import serve
        return serve(args, sys.modules[__name__])
    try:
        result = assist(args) if args.command == 'assist' else recheck(args)
    except ERRORS as exc:
        result = dict(status='fail', category='input', error=str(exc), promotion='blocked')
    print(json.dumps(result, sort_keys=True))
    return int(result.get('status') == 'fail')


if __name__ == '__main__':
    sys.exit(main())
