"""Local exploratory decisions for the two checked-in ports. Never switch callers."""
import argparse
from contextlib import contextmanager
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic
from uuid import uuid4, UUID

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_gate import digest, require, snapshot, strict
from controls import check_controls
from emit import PIN, HERE, check_tree, emit
from proof import CRATES, Proof, hashes
from replay import compare, record

PROJECT = HERE.parents[1]
INTERFACES = json.loads((HERE / 'interfaces.json').read_text())
POLICY = INTERFACES['policy']
DECISION = dict(schema=2, format=INTERFACES['evidence'], policy=POLICY,
                scope='exploratory', promotion='blocked')
require(POLICY['upstream'] == PIN and POLICY['scope'] == 'exploratory'
        and POLICY['promotion'] == 'blocked', 'unexpected research policy')
ERRORS = (OSError, ValueError, subprocess.SubprocessError)


def _bundle_revision():
    expected = os.environ.get('RATTLE_ANYTHING_BUNDLE_DIGEST', '')
    require(bool(re.fullmatch('[0-9a-f]{64}', expected)), 'missing verified bundle digest')
    require(not PROJECT.is_symlink() and PROJECT.is_dir(), 'invalid bundle directory')
    manifest_path = PROJECT / 'bundle-manifest.json'
    require(not manifest_path.is_symlink() and manifest_path.is_file()
            and manifest_path.stat().st_nlink == 1, 'missing or aliased bundle manifest')
    manifest = strict(manifest_path.read_bytes())
    require(isinstance(manifest, dict) and set(manifest) == {
        'schema', 'release', 'cli_source_digest', 'bundle_digest', 'bundle_id', 'files'
    }, 'unexpected bundle manifest fields')
    require(manifest['schema'] == INTERFACES['assets'], 'unexpected bundle manifest schema')
    require(manifest['release'] == INTERFACES['release'], 'unexpected bundle manifest release')
    cli_digest = manifest['cli_source_digest']
    bundle_digest = manifest['bundle_digest']
    require(isinstance(cli_digest, str) and bool(re.fullmatch('[0-9a-f]{64}', cli_digest)),
            'invalid cli_source_digest')
    require(isinstance(bundle_digest, str) and bundle_digest == expected,
            'bundle digest mismatch')
    require(manifest['bundle_id'] == f"{manifest['release']}-{bundle_digest[:16]}",
            'bundle_id mismatch')
    files = manifest['files']
    require(isinstance(files, dict) and files, 'invalid bundle file map')
    lines = [
        manifest['schema'],
        f"release {manifest['release']}",
        f"cli {cli_digest}",
    ]
    for rel in sorted(files):
        file_hash = files[rel]
        require(isinstance(rel, str) and isinstance(file_hash, str)
                and bool(re.fullmatch('[0-9a-f]{64}', file_hash)), 'invalid bundle file digest')
        lines.append(f'{file_hash}  {rel}')
    computed = sha256(('\n'.join(lines) + '\n').encode('utf-8')).hexdigest()
    require(computed == bundle_digest, 'bundle manifest self-check failed')
    observed = set()
    for path in PROJECT.rglob('*'):
        require(not path.is_symlink(), 'symlink in asset bundle')
        if path.is_dir():
            continue
        require(path.is_file() and path.stat().st_nlink == 1, 'aliased or special file in bundle')
        rel = path.relative_to(PROJECT).as_posix()
        observed.add(rel)
        if rel != 'bundle-manifest.json':
            require(rel in files and digest(path) == files[rel], f'bundle file mismatch: {rel}')
    require(observed == set(files) | {'bundle-manifest.json'}, 'bundle file set mismatch')
    return f'bundle:{bundle_digest}'


def revision():
    if (PROJECT / '.git').exists():
        require(not (PROJECT / 'bundle-manifest.json').exists(),
                'unexpected bundle-manifest.json inside git checkout')
        def git(*args):
            return subprocess.check_output(['git', *args], cwd=PROJECT, text=True).strip()
        files = ('feasibility', 'src', 'Cargo.toml', 'Cargo.lock', 'build.rs', 'tests/check-self.py')
        require(not git('status', '--porcelain', '--untracked-files=all', '--', *files),
                'run from a clean checkout of the tutorial code')
        return git('rev-parse', 'HEAD')
    return _bundle_revision()


def save(path, data):
    tmp = path.with_name(f'.{uuid4().hex}')
    tmp.write_text(json.dumps(data, sort_keys=True, indent=2) + '\n')
    tmp.replace(path)


@contextmanager
def workspace(args):
    work = args.work.resolve()
    require(not args.work.is_symlink(), 'work must not be a symlink')
    for protected in (PROJECT, args.tree):
        if protected:
            path = protected.resolve()
            require(not work.is_relative_to(path) and not path.is_relative_to(work),
                    'use a separate private work directory outside both checkouts')
    if args.command != 'report':
        work.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = work.stat()
    require(info.st_uid == os.getuid() and not info.st_mode & 0o077, 'need a private 0700 work directory')
    fd = os.open(work, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(not any((work / key).is_symlink() for key in ('runs', 'external', 'latest.json')),
                'unexpected work link')
        latest = work / 'latest.json'
        if latest.exists():
            previous = json.loads(latest.read_text())
            require(set(previous) in ({'run'}, {'run', 'digest'}), 'unrecognized work directory')
            UUID(hex=previous['run'])
        else:
            require({p.name for p in work.iterdir()} <= {'spec', 'external'}, 'use an empty work directory')
        yield work
    finally:
        os.close(fd)


def prepare(work, tree):
    with TemporaryDirectory(dir=work) as scratch:
        fresh = Path(scratch) / 'pilot'
        emit(tree, fresh)
        approved = snapshot(fresh / 'external')
        if not (work / 'external').exists():
            (fresh / 'external').rename(work / 'external')
    require(snapshot(work / 'external') == approved, 'unapproved project, use fresh --work')
    return approved


def evidence(folder):
    return {p.relative_to(folder).as_posix(): digest(p) for p in folder.rglob('*')
            if p.is_file() and p != folder / 'decision.json'}


def fresh(work, decision):
    require(revision() == decision['revision'], 'checkout changed')
    if 'compiler_sha256' in decision:
        tree = check_tree(Path((work / 'runs' / decision['run'] / 'tree').read_text()))
        require(digest(tree / 'rattle/build/rattle') == decision['compiler_sha256'], 'compiler changed')
        require(hashes(snapshot(work / 'external')) == decision['inputs'], 'project inputs changed')


def report(work):
    pointer = json.loads((work / 'latest.json').read_text())
    run = UUID(hex=pointer['run']).hex
    folder = work / 'runs' / run
    path = folder / 'decision.json'
    require('digest' in pointer, 'incomplete run')
    require(digest(path) == pointer['digest'], 'stale decision')
    decision = json.loads(path.read_text())
    require(type(decision['schema']) is int and decision['run'] == run
            and all(decision.get(k) == value for k, value in DECISION.items()),
            'incompatible evidence or policy: rerun in a new work directory')
    require(decision['status'] in ('pass', 'fail'), 'invalid decision status')
    if decision['status'] == 'pass':
        require(evidence(folder) == decision['evidence'], 'stale or missing evidence')
        fresh(work, decision)
    return decision


def execute(args, work, folder, decision):
    decision['revision'] = revision()
    units = list(CRATES) if args.unit == 'all' else [args.unit]
    facts = decision['units'] = {unit: dict(proof='not_run', replay='not_run') for unit in units}
    recording = args.command != 'prove' or args.controls
    if recording:
        decision['rustc'] = subprocess.check_output(['rustc', '-vV'], text=True).strip()
        decision['rust_flags'] = ['--edition=2024', '-Dwarnings']
    for unit in units:
        (folder / unit).mkdir()
        if recording:
            facts[unit]['record'] = record(unit, folder / unit)
    if args.tree:
        tree = args.tree.resolve(strict=True)
        approved = prepare(work, tree)
        (folder / 'tree').write_text(str(tree))
        compiler = digest(tree / 'rattle/build/rattle')
        decision.update(upstream=PIN, compiler_sha256=compiler, inputs=hashes(approved))
        for unit in units:
            item = facts[unit]
            location = folder / unit
            proof = Proof(work / 'external', approved, compiler, unit, location, item)
            item['proof'] = 'blocked'
            image = proof.build('baseline')
            item['proof'] = 'pass'
            if args.controls:
                item['control_status'] = 'fail'
                check_controls(proof, image)
                require(proof.build('restored') == image, 'restored executable changed')
                item['control_status'] = 'pass'
            if args.command != 'prove':
                item['replay'] = 'fail'
                program = location / 'candidate'
                program.write_bytes(image)
                program.chmod(0o500)
                observed = compare(unit, location, program, item['builds'][-1]['verdict_sha256'])
                require(item['record'].items() <= observed.items(), 'recording changed')
                item.update(replay='pass', observed=observed)
    fresh(work, decision)


def start(args, work):
    start_time = monotonic()
    run = uuid4().hex
    latest = work / 'latest.json'
    save(latest, dict(run=run))  # A crash must not expose a previous success as current.
    folder = work / 'runs' / run
    folder.mkdir(parents=True)
    decision = dict(DECISION, run=run, command=args.command, requested=args.unit,
                    controls_requested=args.controls)
    try:
        execute(args, work, folder, decision)
        decision.update(evidence=evidence(folder), status='pass')
    except ERRORS as err:
        decision.update(status='fail', error=str(err))
    decision['seconds'] = round(monotonic()-start_time, 3)
    path = folder / 'decision.json'
    save(path, decision)
    save(latest, dict(run=run, digest=digest(path)))
    return decision


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('command', choices=['demo', 'verify', 'prove', 'record', 'report'])
    parser.add_argument('--tree', type=Path)
    parser.add_argument('--unit', choices=[*CRATES, 'all'])
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--controls', action='store_true')
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args()
    build = args.command in ('demo', 'verify', 'prove')
    if build != bool(args.tree) or bool(args.unit) != (args.command != 'report') or (args.controls and not build):
        parser.error('invalid stage options')
    os.umask(0o077)
    for key in ('GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE'):
        os.environ.pop(key, None)
    os.environ['GIT_OPTIONAL_LOCKS'] = '0'
    try:
        with workspace(args) as work:
            result = report(work) if args.command == 'report' else start(args, work)
    except (*ERRORS, KeyError, TypeError, AttributeError) as err:
        result = dict(DECISION, status='fail', error=str(err))
    if args.json:
        print(json.dumps(result, sort_keys=True))
    else:
        print(f"{result['status'].upper()}: exploratory only, promotion blocked")
        for unit, item in result.get('units', {}).items():
            obs = item.get('observed', {})
            matched = obs.get('public_cases', 0) + obs.get('private_cases', 0)
            count = item.get('record', {}).get('public_cases', 0)
            print(f"{unit}: recorded={count} proof={item['proof']} replay={item['replay']} "
                  f"matched={matched} controls={len(item.get('controls', {}))}")
        if 'error' in result:
            print(result['error'])
    return int(result['status'] != 'pass')


if __name__ == '__main__':
    raise SystemExit(main())
