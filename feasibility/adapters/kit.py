"""A closed adapter kit for deterministic, pure, one-request scalar processes."""
from collections.abc import Callable
from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
from secrets import token_bytes
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic

from targets import check, digest, identity, replace, require, target
from demo import revision, save
from emit import PIN, check_tree
from exchange import encode, read_tree, regular
import scaffold as rattle_scaffold
import python_pure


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


def validate_false_contract_action(
    action: dict,
    *,
    run_id: str,
    slug: str,
    allowed_return_goals: list[str],
    expected_goal: str | None = None,
) -> str:
    """Validate that a false_contract stage failed on an allowed returns-clause-* obligation."""
    require(action.get('exit') == 1, f"false_contract expected exit 1, got {action.get('exit')}")
    require(
        action.get('category') == 'obligation',
        f"false_contract expected category 'obligation', got {action.get('category')!r}",
    )
    goals = action.get('goals')
    require(isinstance(goals, list) and len(goals) > 0, 'false_contract reported no failing goals')
    expected_files = {f'adapter/{run_id}/false_contract/{slug}/src/unit.rt', 'src/unit.rt'}
    for g in goals:
        require(
            isinstance(g, dict) and g.get('file') in expected_files,
            f"false_contract failing goal in unexpected file: {g!r}",
        )
    allowed_set = set(allowed_return_goals)
    matched = [g['name'] for g in goals if g.get('name') in allowed_set]
    require(
        len(matched) > 0,
        f"false_contract failed only non-return goals ({[g.get('name') for g in goals]}); expected one of {allowed_return_goals}",
    )
    if expected_goal is not None:
        require(
            expected_goal in matched,
            f"false_contract did not fail --expected-goal {expected_goal!r} (matched {matched})",
        )
        return expected_goal
    return matched[0]


def _run_wire_binary(binary: Path, data: bytes, expected_exit: int, label: str, deadline: float) -> bytes:
    timeout = min(15.0, deadline - monotonic())
    rc, stdout, stderr = python_pure.run_bounded_subprocess(
        [str(binary)],
        input_bytes=data,
        env={},
        timeout=timeout,
        max_stdout=python_pure.MAX_STREAM_BYTES,
        max_stderr=python_pure.MAX_STDERR_BYTES,
        cwd=binary.parent,
    )
    require(
        rc == expected_exit and not stderr,
        f"{label}: expected exit {expected_exit} with empty stderr, got exit {rc} "
        f"(stderr={stderr.decode(errors='replace')[:160]!r})",
    )
    return stdout


def _run_cli_json(cmd: list[str], *, max_stdout: int, deadline: float, label: str) -> dict:
    timeout = min(60.0, deadline - monotonic())
    rc, stdout, stderr = python_pure.run_bounded_subprocess(
        cmd,
        input_bytes=b'',
        env=None,
        timeout=timeout,
        max_stdout=max_stdout,
        max_stderr=python_pure.MAX_STDERR_BYTES,
    )
    if rc != 0:
        msg = stderr.decode('utf-8', errors='replace').strip()
        raise ValueError(f'{label}: {msg or f"exit {rc}"}')
    try:
        return json.loads(stdout.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f'{label}: invalid JSON output ({exc})') from exc


def qualify_dynamic(
    *,
    cli_path: Path,
    cli_sha256: str,
    canonical_interpreter: Path,
    interpreter_version: str,
    source_path: Path,
    source_bytes: bytes,
    sig_str: str | None,
    analysis: dict,
    slug: str,
    cand_crate_files: dict[str, bytes],
    frozen_contract_raw: bytes,
    refute_files: dict[str, bytes],
    witness_wire: list[dict],
    allowed_return_goals: list[str],
    false_unit_bytes: bytes,
    wrong_unit_bytes: bytes | None,
    expected_goal: str | None,
    public_corpus: dict,
    public_in_batches: list[bytes],
    public_out_batches: list[bytes],
    public_raw: bytes,
    tree_arg: Path,
    root: Path,
    folder: Path,
    report: dict,
    deadline: float,
) -> None:
    """Execute M17 dynamic qualification reusing M7 targets.check and M14 _build_refute_library."""
    tree = check_tree(tree_arg)
    compiler = tree / 'rattle/build/rattle'
    compiler_sha = digest(compiler)
    symbol = f"unit-{analysis['fn_name']}"
    sig_dict = analysis['unit_sig']
    max_slice_len = analysis['max_slice_len']
    ret_dict = sig_dict['ret']

    report.update(
        upstream=PIN,
        compiler_sha256=compiler_sha,
        builds=[],
        candidate=identity(cand_crate_files),
        refute='blocked',
        proof='blocked',
        controls={},
    )

    # Stage 0: protected <slug>_refute non-vacuity proof (never imports candidate proofs).
    report['stage'] = 'refute'
    save(folder / 'report.json', report)
    refute_inputs = {
        '.bazelversion': b'9.3.1\n',
        'MODULE.bazel': b'bazel_dep(name = "rattle")\n',
        **refute_files,
    }
    refute_ok = rattle_scaffold._build_refute_library(
        root / 'external',
        folder,
        tree,
        refute_inputs,
        report,
        'refute',
        deadline,
        f'{slug}_refute',
    )
    require(refute_ok, 'contract non-vacuity refute proof failed, inspect private log')
    report['refute'] = 'pass'
    save(folder / 'report.json', report)

    def run_stage(name: str, snapshot: dict[str, bytes]):
        report['stage'] = name
        save(folder / 'report.json', report)
        binary = check(
            root, folder, tree, report, name, snapshot, deadline,
            crate=slug, symbol=symbol,
        )
        action = report['builds'][-1]
        if name == 'false_contract':
            matched_goal = validate_false_contract_action(
                action,
                run_id=report['run'],
                slug=slug,
                allowed_return_goals=allowed_return_goals,
                expected_goal=expected_goal,
            )
            report['controls']['proof_rejected'] = matched_goal
        else:
            require(action.get('exit') == 0, f'{name} proof failed, inspect private log')
        return binary

    # Stage 1: probe
    run_stage('probe', cand_crate_files)

    # Stage 2: false_contract (implementation-only mutation rejected at returns-clause-*)
    run_stage('false_contract', cand_crate_files | {'src/unit.rt': false_unit_bytes})

    # Stage 3: optional wrong_port (proved semantically wrong port caught on full public replay)
    if wrong_unit_bytes is not None:
        wrong_bin = run_stage('wrong_port', cand_crate_files | {'src/unit.rt': wrong_unit_bytes})
        require(
            wrong_bin is not None and digest(wrong_bin) == report['builds'][-1]['verdict_sha256'],
            'wrong_port verdict digest mismatch',
        )
        witness_by_input = {w['input_hex']: w for w in witness_wire}
        first_mismatch = None
        witness_mismatches = []
        mismatch_count = 0
        global_idx = 0
        for batch_idx, (in_batch, exp_out) in enumerate(
            zip(public_in_batches, public_out_batches, strict=True)
        ):
            in_recs = python_pure.split_wire_input_records(sig_dict, max_slice_len, in_batch)
            exp_recs = python_pure.decode_wire_outputs(ret_dict, exp_out, len(in_recs))
            act_out = _run_wire_binary(wrong_bin, in_batch, 0, f'wrong_port batch[{batch_idx}]', deadline)
            act_recs = python_pure.decode_wire_outputs(ret_dict, act_out, len(in_recs))
            for in_rec, exp_rec, act_rec in zip(in_recs, exp_recs, act_recs, strict=True):
                if act_rec != exp_rec:
                    mismatch_count += 1
                    row = dict(
                        batch=batch_idx,
                        index=global_idx,
                        input_hex=in_rec.hex(),
                        expected_hex=exp_rec.hex(),
                        actual_hex=act_rec.hex(),
                    )
                    if first_mismatch is None:
                        first_mismatch = row
                    w = witness_by_input.get(in_rec.hex())
                    if w is not None:
                        witness_mismatches.append(dict(witness_index=w['index'], **row))
                global_idx += 1
        require(first_mismatch is not None, 'wrong_port did not disagree with Python on public corpus')
        report['controls']['replay_rejected'] = dict(
            first_mismatch=first_mismatch,
            witness_mismatches=witness_mismatches,
            mismatched_records=mismatch_count,
        )
    else:
        report['controls']['replay_rejected'] = 'not_run'

    # Stage 4: final proved binary
    binary = run_stage('final', cand_crate_files)
    require(
        binary is not None and digest(binary) == report['builds'][-1]['verdict_sha256'],
        'final verdict digest mismatch',
    )
    report.update(proof='pass', replay='blocked', stage='replay')
    save(folder / 'report.json', report)

    # Stage 5: Post-verdict fresh retired holdouts (non-exhaustive only) + full replay.
    private_in_batches: list[bytes] = []
    private_out_batches: list[bytes] = []
    private_raw: bytes | None = None
    seed_marker: Path | None = None
    holdouts = 0

    if not public_corpus['exhaustive']:
        seed = token_bytes(32)
        retired = root / 'adapter-seeds'
        retired.mkdir(exist_ok=True)
        require(not retired.is_symlink(), 'linked seed registry')
        seed_marker = retired / sha256(seed).hexdigest()
        seed_marker.touch(exist_ok=False)

        seed_file = folder / 'seed'
        seed_fd = os.open(str(seed_file), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(seed_fd, seed)
        finally:
            os.close(seed_fd)

        with TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            cpath = tmp_dir / 'contract.json'
            cpath.write_bytes(frozen_contract_raw)
            excl_path = tmp_dir / 'exclude.json'
            excl_path.write_bytes(encode([b.hex() for b in public_in_batches]))
            holdout = _run_cli_json(
                [
                    str(cli_path), '__scaffold-corpus',
                    '--contract', str(cpath),
                    '--holdout',
                    '--seed-file', str(seed_file),
                    '--exclude-batches', str(excl_path),
                ],
                max_stdout=python_pure.MAX_CORPUS_JSON_BYTES,
                deadline=deadline,
                label='holdout corpus generation',
            )

        private_in_batches = [bytes.fromhex(h) for h in holdout['batches_hex']]
        private_out_batches = python_pure.observe_wire_batches(
            canonical_interpreter,
            interpreter_version,
            source_bytes,
            analysis,
            private_in_batches,
            sig_str,
            deadline=deadline,
        )

        # Independently verify 32 distinct holdout records, zero overlap, and exact private_records_sha256.
        public_rec_set: set[bytes] = set()
        for b in public_in_batches:
            public_rec_set.update(python_pure.split_wire_input_records(sig_dict, max_slice_len, b))
        holdout_recs: list[bytes] = []
        for b in private_in_batches:
            holdout_recs.extend(python_pure.split_wire_input_records(sig_dict, max_slice_len, b))
        require(len(holdout_recs) == 32 and len(set(holdout_recs)) == 32, 'incomplete or duplicate holdout records')
        require(set(holdout_recs).isdisjoint(public_rec_set), 'holdouts overlap public corpus')
        rec_hasher = sha256()
        for rec in holdout_recs:
            rec_hasher.update(sha256(rec).digest())
        private_records_sha256 = rec_hasher.hexdigest()
        require(private_records_sha256 == holdout['private_sha256'], 'holdout record hash mismatch')

        private_cases = []
        for in_b, out_b in zip(private_in_batches, private_out_batches, strict=True):
            private_cases.append(dict(
                stdin_sha256=sha256(in_b).hexdigest(),
                stdin_len=len(in_b),
                stdout_sha256=sha256(out_b).hexdigest(),
                stdout_len=len(out_b),
                stdout_hex=out_b.hex() if len(out_b) <= 4096 else None,
                status=0,
                stderr='',
            ))
        private_doc = dict(
            schema='rattle-anything/cases-v2',
            unit=slug,
            unit_key=analysis['unit'],
            wire_schema='rattle-anything/wire-v1',
            reference_sha256=analysis['reference_sha256'],
            exhaustive=False,
            total_records=len(holdout_recs),
            boundary_cases=0,
            boundary_truncated=False,
            boundary_dropped=0,
            witness_cases=0,
            literal_neighbor_cases=0,
            seeded_cases=len(holdout_recs),
            truncation_applicable=public_corpus['truncation_applicable'],
            cases=private_cases,
        )
        private_raw = encode(private_doc)
        with (folder / 'private.json').open('xb') as f:
            f.write(private_raw)
        holdouts = len(holdout_recs)
        report['private_records_sha256'] = private_records_sha256
        report['private_file_sha256'] = sha256(private_raw).hexdigest()

    # Full replay of public + private batches.
    matched_records = 0
    for idx, (in_b, exp_out) in enumerate(zip(public_in_batches, public_out_batches, strict=True)):
        in_recs = python_pure.split_wire_input_records(sig_dict, max_slice_len, in_b)
        act_out = _run_wire_binary(binary, in_b, 0, f'public replay batch[{idx}]', deadline)
        python_pure.decode_wire_outputs(ret_dict, act_out, len(in_recs))
        require(act_out == exp_out, f'public replay batch[{idx}] output mismatch')
        matched_records += len(in_recs)

    for idx, (in_b, exp_out) in enumerate(zip(private_in_batches, private_out_batches, strict=True)):
        in_recs = python_pure.split_wire_input_records(sig_dict, max_slice_len, in_b)
        act_out = _run_wire_binary(binary, in_b, 0, f'private replay batch[{idx}]', deadline)
        python_pure.decode_wire_outputs(ret_dict, act_out, len(in_recs))
        require(act_out == exp_out, f'private replay batch[{idx}] output mismatch')
        matched_records += len(in_recs)

    # Conditional negative wire probes using each probe's own expected_exit.
    probes = public_corpus['negative_probes']
    for probe in probes:
        probe_in = bytes.fromhex(probe['stdin_hex'])
        out = _run_wire_binary(binary, probe_in, probe['expected_exit'], f"wire probe {probe['label']}", deadline)
        require(out == b'', f"wire probe {probe['label']} produced unexpected stdout")

    # /dev/full write-error probe.
    dev_full = Path('/dev/full')
    require(dev_full.exists(), '/dev/full required for write-error check')
    valid_rec = bytes.fromhex(public_corpus['valid_record_hex'])
    with dev_full.open('wb') as sink:
        proc = subprocess.run(
            [str(binary)],
            input=valid_rec,
            stdout=sink,
            stderr=subprocess.PIPE,
            timeout=max(1.0, min(15.0, deadline - monotonic())),
            env={},
            cwd=str(binary.parent),
        )
    require(
        proc.returncode == 1 and not proc.stderr,
        f'/dev/full write-error check failed: exit {proc.returncode}',
    )

    # End-of-run freshness re-checks.
    require(digest(binary) == report['builds'][-1]['verdict_sha256'], 'final binary changed during replay')
    require(digest(compiler) == compiler_sha, 'compiler changed during qualification')
    require(check_tree(tree_arg) == tree, 'upstream tree changed during qualification')
    require(
        python_pure.check_trusted_executable(cli_path, 'rattle-anything CLI')[1] == cli_sha256,
        'rattle-anything CLI changed during qualification',
    )
    require(
        python_pure.check_trusted_executable(canonical_interpreter, 'python interpreter')[1]
        == analysis['interpreter_sha256'],
        'python interpreter changed during qualification',
    )
    require(read_tree(folder / 'final') == cand_crate_files, 'final snapshot changed during replay')
    require(regular(folder / 'public.json') == public_raw, 'public.json changed during replay')
    require(regular(folder / 'contract.json') == frozen_contract_raw, 'contract.json changed during replay')
    if private_raw is not None:
        require(regular(folder / 'private.json') == private_raw, 'private.json changed during replay')
        require(
            seed_marker is not None and seed_marker.is_file() and not seed_marker.is_symlink(),
            'retired seed marker missing or linked',
        )
    require(
        python_pure.read_regular_bounded(source_path, python_pure.MAX_SOURCE_BYTES, 'source') == source_bytes,
        'source file changed during qualification',
    )
    require(revision() == report['revision'], 'repository revision changed during qualification')

    report.update(
        observed=dict(matched=matched_records, rejected=len(probes) + 1),
        holdouts=holdouts,
        replay='pass',
        status='pass',
        stage='complete',
    )
