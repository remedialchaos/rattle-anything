"""A closed adapter kit for deterministic, pure, one-request scalar processes."""
from collections.abc import Callable
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from secrets import token_bytes
import subprocess
from time import monotonic

from targets import check, digest, identity, replace, require, target
from demo import revision, save
from emit import PIN, check_tree
from exchange import encode, read_tree, regular


@dataclass(frozen=True, kw_only=True)
class Boundary:
    key: str
    crate: str
    symbol: str
    analyze: Callable[[Path], dict]
    observe: Callable[[Path, list], list]
    oracle: Callable
    public: Callable[[], list]
    fresh: Callable[[bytes], list]
    public_count: int
    fresh_count: int
    encode: Callable
    response: Callable
    malformed: tuple[bytes, ...]
    proof_fault: tuple[bytes, bytes]
    goal: str
    semantic_fault: tuple[bytes, bytes]
    witness: object
    wrong_answer: object
    default_source: Path | None = None


def record(port, source, cases, count, folder, name):
    require(len(cases) == count > 0, 'incomplete case batch')
    observed = port.observe(source, cases)
    repeated = port.observe(source, cases)
    require(len(observed) == len(repeated) == count, 'incomplete source response')
    rows = []
    for arg, value, again in zip(cases, observed, repeated, strict=True):
        expected = port.oracle(arg)
        require(type(value) is type(again) is type(expected) and value == again == expected,
                'indeterminate or unexpected reference behavior')
        rows.append(dict(stdin=port.encode(arg).hex(), stdout=port.response(value).hex()))
    require(len({r['stdin'] for r in rows}) == count, 'duplicate request')
    path = folder / (name + '.json')
    save(path, rows)
    return rows


def run(binary, data, status=0):
    proc = subprocess.run([binary], input=data, cwd=binary.parent, env={},
                          capture_output=True, timeout=3)
    require(proc.returncode == status and not proc.stderr, 'unexpected exit or stderr')
    return proc.stdout


def replay(binary, rows, malformed):
    for index, row in enumerate(rows):
        output = run(binary, bytes.fromhex(row['stdin']))
        require(output == bytes.fromhex(row['stdout']), f'replay difference at index {index}')
    for data in malformed:
        require(run(binary, data, 2) == b'', 'malformed request produced output')
    return dict(matched=len(rows), rejected=len(malformed))


def qualify(port, args, root, folder, report, public):
    tree = check_tree(args.tree)
    compiler = tree / 'rattle/build/rattle'
    files = target(port.crate)
    report.update(upstream=PIN, compiler_sha256=digest(compiler), builds=[],
                  candidate=identity(files), proof='blocked', controls={})
    deadline = monotonic() + 7200

    def stage(name, snapshot):
        report['stage'] = name
        save(folder / 'report.json', report)
        binary = check(root, folder, tree, report, name, snapshot, deadline,
                       crate=port.crate, symbol=port.symbol)
        action = report['builds'][-1]
        if name == 'false_contract':
            require(action.get('category') == 'obligation' and action['exit'] == 1
                    and any(g['name'] == port.goal for g in action['goals']),
                    'expected specific proof failure')
        else:
            require(action['exit'] == 0, f'{name} proof failed, inspect private log')
        return binary

    stage('probe', files)
    stage('false_contract', replace(files, *port.proof_fault))
    report['controls']['proof_rejected'] = port.goal
    wrong = stage('wrong_port', replace(files, *port.semantic_fault))
    # A wrong answer, never just a crash, must disagree with the recorded Python row.
    wire = port.encode(port.witness)
    row, = (row for row in public if row['stdin'] == wire.hex())
    output = run(wrong, wire)
    require(output == port.response(port.wrong_answer) and output.hex() != row['stdout'],
            'wrong port did not reproduce the expected semantic mismatch')
    report['controls']['replay_rejected'] = dict(input=port.witness,
        expected=bytes.fromhex(row['stdout']).decode('ascii'), actual=output.decode('ascii'))

    binary = stage('final', files)
    report.update(proof='pass', replay='blocked', stage='replay')
    # Never read previous observations. Draw holdouts only after the final verdict.
    seed = token_bytes(32)
    retired = root / 'adapter-seeds'
    retired.mkdir(exist_ok=True)
    require(not retired.is_symlink(), 'linked seed registry')
    (retired / sha256(seed).hexdigest()).touch(exist_ok=False)
    (folder / 'seed').write_bytes(seed)
    private = record(port, args.source, port.fresh(seed), port.fresh_count, folder, 'private')
    require(not {r['stdin'] for r in public}.intersection(r['stdin'] for r in private),
            'holdouts overlap public cases')
    results = replay(binary, public + private, port.malformed)
    require(digest(binary) == report['builds'][-1]['verdict_sha256']
            and digest(compiler) == report['compiler_sha256']
            and read_tree(folder / 'final') == files == target(port.crate)
            and regular(folder / 'private.json') == encode(private), 'stale qualification evidence')
    report.update(observed=results, holdouts=len(private), replay='pass')


def evaluate(port, args, root, folder, report):
    report.update(revision=revision(), stage='source', analysis=port.analyze(args.source))
    public = record(port, args.source, port.public(), port.public_count, folder, 'public')
    report.update(recorded=len(public), recording_sha256=digest(folder / 'public.json'))
    if args.action == 'qualify':
        qualify(port, args, root, folder, report, public)
    require(regular(folder / 'public.json') == encode(public)
            and port.analyze(args.source) == report['analysis'] and revision() == report['revision'],
            'stale source or recording')
    report.update(status='pass', stage='complete')
