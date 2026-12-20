"""One reviewed M3/M14 task, untrusted proposals, operator-only fresh verification."""
import argparse
from contextlib import contextmanager, ExitStack
import stat
from difflib import unified_diff
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sys
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_gate import digest, require, strict
from demo import PROJECT, revision, save
from exchange import (INVARIANT, TARGETS, encode, identity, materialize, read_tree, regular,
                      scaffold, validate_patch)
import migration
import repair_packet
from proof import hashes
import scaffold as m14

ERRORS = migration.ERRORS + (IndexError, RuntimeError,)
LIMIT = 65536


def parse():
    cli = argparse.ArgumentParser(allow_abbrev=False)
    cli.add_argument('cli')
    commands = cli.add_subparsers(dest='command', required=True)
    for name in ('assist', 'mcp', 'recheck'):
        p = commands.add_parser(name, allow_abbrev=False)
        if name == 'recheck':
            p.add_argument('package_dir', nargs='?', type=Path, default=None)
        p.add_argument('--work', required=True, type=Path)
        p.add_argument('--unit', required=True)
        p.add_argument('--run', required=name != 'assist', default=uuid4().hex)
        if name != 'recheck':
            p.add_argument('--diagnostics-from', type=Path)
            p.add_argument('--proof-run')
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
                p.add_argument('--review', default=None)
                p.add_argument('--package', dest='package_name', default=None)
                p.add_argument('--features', default=None)
                p.add_argument('--no-default-features', action='store_true')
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
    if args.command != 'recheck':
        if (args.diagnostics_from is None) != (args.proof_run is None) or (
                args.proof_run is not None and not re.fullmatch('[0-9a-f]{32}', args.proof_run)):
            cli.error('pair --diagnostics-from with --proof-run 32HEX')
    args.unit_raw = args.unit
    args.unit = m14.resolve_unit_slug(args.cli, args.unit, args.work)
    return args


TASK_FIELDS = dict.fromkeys('unit unit_key fn_name mode target wire_schema upstream rattle public_corpus cli_sha256'.split(), str)
TASK_FIELDS.update(dict.fromkeys('rust baseline template policy comparator'.split(), dict))
TASK_FIELDS.update(schema=int, max_slice_len=int, private_cases=int, cases=list, lemma_consumers=list)
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def _snapshot(fd):
    # Anchor every lookup to an open parent, including nested evidence files.
    data = {}
    for name in os.listdir(fd):
        child = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        try:
            info = os.fstat(child)
            if stat.S_ISDIR(info.st_mode):
                data.update({name+'/'+k: v for k, v in _snapshot(child).items()})
            else:
                require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, 'invalid evidence file')
                with os.fdopen(child, 'rb', closefd=False) as stream:
                    data[name] = stream.read()
        finally:
            os.close(child)
    return data


def _diagnostics(args, review, files):
    root = args.diagnostics_from.resolve(strict=True)
    require(root == args.diagnostics_from.absolute(), 'linked proof work')
    for other in (args.work, PROJECT, getattr(args, 'private', None)):
        if other:
            path = other.resolve()
            require(not root.is_relative_to(path) and not path.is_relative_to(root), 'overlapping proof work')
    with ExitStack() as stack:
        fd = os.open(root, DIR_FLAGS)
        stack.callback(os.close, fd)
        info = os.fstat(fd)
        require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700, 'need private proof work')
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        for name in (args.unit, 'runs', args.proof_run):
            require(name not in ('', '.', '..') and '/' not in name, 'invalid evidence path')
            fd = os.open(name, DIR_FLAGS, dir_fd=fd)
            stack.callback(os.close, fd)
        evidence = _snapshot(fd)
    decision = strict(evidence.pop('decision.json'))
    require(isinstance(decision, dict) and decision['evidence'] == hashes(evidence) and
            decision['run'] == args.proof_run and decision['unit'] == args.unit and
            decision['review'] == identity(review) and decision['revision'] == revision() and
            decision['status'] == 'fail' and decision['category'] == 'obligation' and decision['goals'],
            'invalid proof evidence')
    name = decision['goal_packet']
    match = re.fullmatch(r'goal-packet-([1-3])\.json', name)
    require(match and sha256(evidence[name]).hexdigest() == decision['goal_packet_sha256'], 'invalid packet')
    attempt = int(match[1])
    build = decision['builds'][-1]
    require(build['stage'] == f'probe-{attempt}' and build['category'] == 'obligation' and
            build['candidate'] == identity(files) and build['goals'] == decision['goals'], 'stale probe')
    packet = strict(evidence[name])
    seconds = packet['seconds_remaining']
    require(type(seconds) is int and 0 <= seconds <= decision['options']['seconds'], 'invalid time')
    expected = repair_packet.packet(review, files, args.proof_run, attempt,
                                    decision['options']['attempts']-attempt, seconds, decision['goals'])
    require(encode(packet) == encode(expected), 'stale diagnostic')
    expected['run'] = args.run
    repair_packet.bounded(expected)
    return expected


def task(args, home):
    is_m3 = m14.is_m3_unit(args.unit)
    token, review = migration.acknowledged(args, home, verify_package=False)
    files = read_tree(home / 'candidate')
    if is_m3:
        if files != scaffold(args.unit, False):
            validate_patch(args.unit, files)
    else:
        if files != m14.scaffold_template(review):
            m14.validate_candidate(args.cli, review, files, home.name)
    # Regenerate rather than forwarding an agent-writable task, log, or observation.
    raw = strict(review['task.json'])
    envelope = {key: raw[key] for key, typ in TASK_FIELDS.items() if key in raw and type(raw[key]) is typ}
    require(envelope['unit'] == home.name == args.unit, 'unit mismatch')
    if is_m3:
        crate = TARGETS[home.name]
        editable = {f'{crate}/src/main.rt': 'implementation markers: same control flow, byte literals only'}
        if crate == 'sequence':
            editable[INVARIANT] = 'prefix conservation and remaining-length measure only'
    else:
        require(strict(review['meta.json'])['unit_slug'] == home.name, 'slug mismatch')
        editable = m14.editable_regions(home.name)
    envelope.update(editable=editable, diagnostics=[])
    envelope.update(
        run=args.run,
        review=token,
        base=identity(files),
        contract=strict(review['contract.json']),
        files={k: files[k].decode() for k in envelope['editable']},
        request='Return JSON {run, base, files}. Repeat run and base. '
                'Supply full text only for changed editable paths relative to candidate/.',
    )
    if getattr(args, 'diagnostics_from', None):
        goal = _diagnostics(args, review, files)
        envelope.update(diagnostics=goal['goals'], repair_goal=goal, suggested_lemmas=goal['suggested_lemmas'])
        repair_packet.bounded(envelope)
    return envelope, files, review


def validate(args, envelope, files, review, proposal):
    require(isinstance(proposal, dict) and set(proposal) == {'run', 'base', 'files'}, 'invalid patch envelope')
    require(all(proposal[k] == envelope[k] for k in ('run', 'base')), 'wrong run or stale base')
    edits = proposal['files']
    require(isinstance(edits, dict) and edits and edits.keys() <= envelope['editable'].keys(),
            'expected only editable paths')
    require(all(isinstance(value, str) and value != envelope['files'][key] for key, value in edits.items()),
            'expected changed file text')
    candidate = files | {k: v.encode() for k, v in edits.items()}
    if m14.is_m3_unit(envelope['unit']):
        validate_patch(envelope['unit'], candidate)
    else:
        m14.validate_candidate(args.cli, review, candidate, args.unit)
    return candidate


def inspect(args, envelope, files, review, candidate):
    diff = ''.join(line for path in sorted(candidate) for line in unified_diff(
        files[path].decode().splitlines(True), candidate[path].decode().splitlines(True),
        fromfile='a/' + path, tofile='b/' + path))
    frozen = dict(unit=envelope['unit'], run=envelope['run'], review=envelope['review'],
                  base=envelope['base'], candidate=identity(candidate), revision=revision())
    extra = {}
    if not m14.is_m3_unit(envelope['unit']):
        frozen['cli_sha256'] = digest(Path(args.cli).resolve(strict=True))
        extra['contract_preview'] = m14.contract_preview(review)
    return dict(**frozen, status='proposed', proof='not_run', promotion='blocked', diff=diff,
                target=envelope['target'], approval_digest=sha256(encode(frozen)).hexdigest(), **extra)


def proposal_path(home, run):
    return home / 'proposals' / (run + '.json')


def bounded(path):
    require(path.stat().st_size <= LIMIT, 'patch exceeds 64 KiB')
    data = regular(path)
    require(len(data) <= LIMIT, 'patch exceeds 64 KiB')
    return strict(data)


def submit(args, home, proposal):
    envelope, files, review = task(args, home)
    candidate = validate(args, envelope, files, review, proposal)
    result = inspect(args, envelope, files, review, candidate)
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
    candidate = validate(args, envelope, files, review, bounded(proposal_path(home, args.run)))
    return inspect(args, envelope, files, review, candidate), candidate, review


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
    others = [args.work.resolve(), PROJECT, getattr(args, 'tree', PROJECT).resolve()]
    if getattr(args, 'package_dir', None) is not None:
        others.append(args.package_dir.resolve())
    for other in others:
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
    is_m3 = m14.is_m3_unit(args.unit)
    if not is_m3:
        require(args.package_dir is not None, 'M14 recheck requires explicit PACKAGE directory')
        require(args.review is not None, 'M14 recheck requires explicit operator-pinned --review SHA256')
    # Consume only validated source bytes. Never resume a run from the proposal side.
    with migration.workspace(args) as home:
        record, files, review = pending(args, home)
        if not is_m3:
            feats = getattr(args, 'features', None)
            no_def = getattr(args, 'no_default_features', False)
            cli_opts = dict(
                package_name=getattr(args, 'package_name', None),
                explicit_features=(feats is not None) or no_def,
                default_features=(feats is None) and (not no_def),
                features=[f for f in feats.split(',') if f] if feats else [],
            )
            token, _ = m14.verify_review(args.cli, review, expected_review=args.review,
                                         package_dir=args.package_dir, cli_opts=cli_opts)
            require(token == record['review'], 'review digest mismatch')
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
                                                         repair_exec=None, repair_timeout=60, attempts=1, seconds=3600)))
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
            out = dict(proposal=args.run, candidate=accepted['candidate'], **{
                k: decision.get(k, 'not_run') for k in ('unit', 'run', 'status', 'category', 'proof',
                                                        'replay', 'promotion', 'scope')})
            if not m14.is_m3_unit(args.unit):
                out['source_freshness'] = decision.get('source_freshness', 'not_checked')
            return out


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
