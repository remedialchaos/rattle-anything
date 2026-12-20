"""Dynamic orchestration for the generalized `python-pure` source adapter."""

from hashlib import sha256
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic

from demo import revision, save
from exchange import encode, identity, materialize, read_tree, regular
from kit import _run_cli_json, qualify_dynamic
import python_pure
from targets import require

CRATE_FILES = (
    'BUILD.bazel',
    'src/unit.rt',
    'src/main.rt',
    'specs/Lib.antt',
    'proofs/Lib.antt',
    'proofs/Invariants.antt',
)

CANDIDATE_ALLOWED_LIMITS = {
    'BUILD.bazel': python_pure.MAX_GEN_FILE_BYTES,
    'src/main.rt': python_pure.MAX_GEN_FILE_BYTES,
    'src/unit.rt': python_pure.MAX_EDIT_BYTES,
    'specs/Lib.antt': python_pure.MAX_EDIT_BYTES,
    'proofs/Lib.antt': python_pure.MAX_EDIT_BYTES,
    'proofs/Invariants.antt': python_pure.MAX_EDIT_BYTES,
    'contract.json': python_pure.MAX_EDIT_BYTES,
}


def _paths_overlap(a: Path, b: Path) -> bool:
    ra = a.resolve(strict=False)
    rb = b.resolve(strict=False)
    return ra == rb or ra.is_relative_to(rb) or rb.is_relative_to(ra)


def _check_no_workspace_overlap(paths: list[Path], forbidden: list[Path]) -> None:
    for user_path in paths:
        for active in forbidden:
            if _paths_overlap(user_path, active):
                raise ValueError(f'input path {user_path} overlaps active workspace path {active}')


def _build_cases_v2(
    *,
    slug: str,
    analysis: dict,
    corpus: dict,
    in_batches: list[bytes],
    out_batches: list[bytes],
) -> dict:
    cases = []
    for in_b, out_b in zip(in_batches, out_batches, strict=True):
        cases.append(dict(
            stdin_sha256=sha256(in_b).hexdigest(),
            stdin_len=len(in_b),
            stdout_sha256=sha256(out_b).hexdigest(),
            stdout_len=len(out_b),
            stdout_hex=out_b.hex() if len(out_b) <= 4096 else None,
            status=0,
            stderr='',
        ))
    return dict(
        schema='rattle-anything/cases-v2',
        unit=slug,
        unit_key=analysis['unit'],
        wire_schema='rattle-anything/wire-v1',
        reference_sha256=analysis['reference_sha256'],
        exhaustive=corpus['exhaustive'],
        total_records=corpus['total_records'],
        boundary_cases=corpus['boundary_cases'],
        boundary_truncated=corpus['boundary_truncated'],
        boundary_dropped=corpus['boundary_dropped'],
        witness_cases=corpus['witness_cases'],
        literal_neighbor_cases=corpus['literal_neighbor_cases'],
        seeded_cases=corpus['seeded_cases'],
        truncation_applicable=corpus['truncation_applicable'],
        cases=cases,
    )


def prepare_snapshot(args, cli_raw: str | None) -> dict:
    """Pre-workspace read-once validation and supervised AST analysis."""
    if not cli_raw:
        raise ValueError('missing RATTLE_ANYTHING_CLI binding (invoke via rattle-anything adapter)')
    cli_path, cli_sha256 = python_pure.check_trusted_executable(Path(cli_raw), 'rattle-anything CLI')
    canonical_interp, interp_sha256, interp_ver = python_pure.resolve_canonical_interpreter()
    source_bytes = python_pure.read_regular_bounded(args.source, python_pure.MAX_SOURCE_BYTES, 'source')
    max_slice_len = python_pure.DEFAULT_MAX_SLICE_LEN if args.max_slice_len is None else args.max_slice_len
    analysis = python_pure.analyze_bytes(
        args.source,
        source_bytes,
        args.unit,
        args.sig,
        max_slice_len,
        canonical_interpreter=canonical_interp,
        interpreter_sha256=interp_sha256,
        interpreter_version=interp_ver,
    )
    return dict(
        cli_path=cli_path,
        cli_sha256=cli_sha256,
        canonical_interpreter=canonical_interp,
        interpreter_version=interp_ver,
        source_bytes=source_bytes,
        max_slice_len=max_slice_len,
        analysis=analysis,
    )


def evaluate_dynamic(args, root: Path, folder: Path, report: dict, snapshot: dict) -> None:
    """Execute `record` or `qualify` for `python-pure` using the pre-workspace snapshot."""
    deadline = monotonic() + 7200.0
    cli_path: Path = snapshot['cli_path']
    cli_sha256: str = snapshot['cli_sha256']
    canonical_interp: Path = snapshot['canonical_interpreter']
    interp_ver: str = snapshot['interpreter_version']
    source_bytes: bytes = snapshot['source_bytes']
    max_slice_len: int = snapshot['max_slice_len']
    analysis: dict = snapshot['analysis']

    report.update(
        revision=revision(),
        stage='scaffold',
        oracle='none',
        refute='not_run',
        cli_sha256=cli_sha256,
        interpreter_path=analysis['interpreter_path'],
        interpreter_sha256=analysis['interpreter_sha256'],
        slice_coverage_max_bytes=max_slice_len,
    )
    save(folder / 'report.json', report)

    # Emit draft scaffold + draft contract.json via Rust helper.
    with TemporaryDirectory() as tmp:
        sig_path = Path(tmp) / 'signature.json'
        sig_path.write_bytes(encode(analysis['unit_sig']))
        emitted = _run_cli_json(
            [
                str(cli_path), '__scaffold-adapter-emit',
                '--unit-key', analysis['unit'],
                '--source-name', args.source.name,
                '--source-digest', analysis['sha256'],
                '--signature-json', str(sig_path),
                '--max-slice-len', str(max_slice_len),
            ],
            max_stdout=python_pure.MAX_EMIT_JSON_BYTES,
            deadline=deadline,
            label='adapter scaffold emit',
        )

    slug = emitted['unit_slug']
    draft_crate_files = {k: v.encode('utf-8') for k, v in emitted['scaffold_files'].items()}
    require(set(draft_crate_files) == set(CRATE_FILES), 'unexpected draft scaffold file set')
    draft_contract_raw = encode(emitted['contract'])
    report['unit_slug'] = slug

    if args.action == 'record':
        report['stage'] = 'record'
        save(folder / 'report.json', report)
        with TemporaryDirectory() as tmp:
            cpath = Path(tmp) / 'contract.json'
            cpath.write_bytes(draft_contract_raw)
            corpus = _run_cli_json(
                [
                    str(cli_path), '__scaffold-corpus',
                    '--contract', str(cpath),
                    '--body-literals', json.dumps(analysis['body_literals']),
                ],
                max_stdout=python_pure.MAX_CORPUS_JSON_BYTES,
                deadline=deadline,
                label='public corpus generation',
            )
        in_batches = [bytes.fromhex(h) for h in corpus['batches_hex']]
        out_batches = python_pure.observe_wire_batches(
            canonical_interp, interp_ver, source_bytes, analysis, in_batches, args.sig, deadline=deadline
        )
        public_doc = _build_cases_v2(
            slug=slug, analysis=analysis, corpus=corpus, in_batches=in_batches, out_batches=out_batches
        )
        public_raw = encode(public_doc)
        with (folder / 'public.json').open('xb') as f:
            f.write(public_raw)

        scaffold_tree = draft_crate_files | {'contract.json': draft_contract_raw}
        scaffold_dir = folder / 'scaffold'
        materialize(scaffold_dir, scaffold_tree)
        # Re-read and re-hash materialized scaffold tree (Clarification 6).
        re_read_scaffold = read_tree(scaffold_dir)
        require(re_read_scaffold == scaffold_tree, 'materialized scaffold changed')
        draft_scaffold_sha256 = identity(re_read_scaffold)

        # Final freshness checks for record.
        require(
            python_pure.check_trusted_executable(cli_path, 'rattle-anything CLI')[1] == cli_sha256,
            'rattle-anything CLI changed during record',
        )
        require(
            python_pure.check_trusted_executable(canonical_interp, 'python interpreter')[1]
            == analysis['interpreter_sha256'],
            'python interpreter changed during record',
        )
        require(regular(folder / 'public.json') == public_raw, 'public.json changed during record')
        require(
            python_pure.read_regular_bounded(args.source, python_pure.MAX_SOURCE_BYTES, 'source') == source_bytes,
            'source file changed during record',
        )
        require(revision() == report['revision'], 'repository revision changed during record')

        report.update(
            recorded=corpus['total_records'],
            exhaustive=corpus['exhaustive'],
            boundary_truncated=corpus['boundary_truncated'],
            boundary_dropped=corpus['boundary_dropped'],
            recording_sha256=sha256(public_raw).hexdigest(),
            scaffold_dir=str(scaffold_dir),
            draft_scaffold_sha256=draft_scaffold_sha256,
            status='pass',
            stage='complete',
        )
        return

    # action == 'qualify'
    require(args.action == 'qualify', f'unexpected action {args.action!r}')
    user_paths = [args.candidate, args.false_contract]
    if args.wrong_port is not None:
        user_paths.append(args.wrong_port)
    _check_no_workspace_overlap(user_paths, [folder, root / 'external', root / 'adapter-seeds'])

    # Read candidate directory and control files once into memory.
    cand_raw = python_pure.read_dir_bounded(args.candidate, CANDIDATE_ALLOWED_LIMITS, '--candidate')
    require('src/unit.rt' in cand_raw, '--candidate missing src/unit.rt')
    require('contract.json' in cand_raw, '--candidate missing contract.json')
    for immutable in ('BUILD.bazel', 'src/main.rt'):
        if immutable in cand_raw:
            require(
                cand_raw[immutable] == draft_crate_files[immutable],
                f'--candidate tampered immutable file {immutable}',
            )
    cand_crate_files = {
        rel: cand_raw.get(rel, draft_crate_files[rel])
        for rel in CRATE_FILES
    }
    cand_contract_raw = cand_raw['contract.json']

    false_unit_bytes = python_pure.read_regular_bounded(
        args.false_contract, python_pure.MAX_EDIT_BYTES, '--false-contract'
    )
    wrong_unit_bytes = (
        python_pure.read_regular_bounded(args.wrong_port, python_pure.MAX_EDIT_BYTES, '--wrong-port')
        if args.wrong_port is not None
        else None
    )

    # Validate & freeze candidate contract, spec, impl, and proof files; generate protected refute library.
    report['stage'] = 'freeze'
    save(folder / 'report.json', report)
    with TemporaryDirectory() as tmp:
        t = Path(tmp)
        sig_path = t / 'signature.json'
        unit_path = t / 'unit.rt'
        contract_path = t / 'contract.json'
        specs_path = t / 'specs_Lib.antt'
        proof_lib_path = t / 'proofs_Lib.antt'
        proof_inv_path = t / 'proofs_Invariants.antt'
        sig_path.write_bytes(encode(analysis['unit_sig']))
        unit_path.write_bytes(cand_crate_files['src/unit.rt'])
        contract_path.write_bytes(cand_contract_raw)
        specs_path.write_bytes(cand_crate_files['specs/Lib.antt'])
        proof_lib_path.write_bytes(cand_crate_files['proofs/Lib.antt'])
        proof_inv_path.write_bytes(cand_crate_files['proofs/Invariants.antt'])

        frozen = _run_cli_json(
            [
                str(cli_path), '__scaffold-adapter-freeze',
                '--unit-key', analysis['unit'],
                '--source-digest', analysis['sha256'],
                '--signature-json', str(sig_path),
                '--max-slice-len', str(max_slice_len),
                '--candidate-unit', str(unit_path),
                '--contract', str(contract_path),
                '--specs-antt', str(specs_path),
                '--proof-file', f'proofs/Lib.antt={proof_lib_path}',
                '--proof-file', f'proofs/Invariants.antt={proof_inv_path}',
            ],
            max_stdout=python_pure.MAX_EMIT_JSON_BYTES,
            deadline=deadline,
            label='adapter candidate freeze',
        )

        # Validate --false-contract (impl-only) and optional --wrong-port (spec-and-impl).
        false_path = t / 'false_unit.rt'
        false_path.write_bytes(false_unit_bytes)
        _run_cli_json(
            [
                str(cli_path), '__scaffold-adapter-validate-control',
                '--unit-key', analysis['unit'],
                '--source-digest', analysis['sha256'],
                '--max-slice-len', str(max_slice_len),
                '--signature-json', str(sig_path),
                '--candidate-unit', str(unit_path),
                '--control-unit', str(false_path),
                '--mode', 'impl-only',
            ],
            max_stdout=python_pure.MAX_SMALL_JSON_BYTES,
            deadline=deadline,
            label='--false-contract validation',
        )
        if wrong_unit_bytes is not None:
            wrong_path = t / 'wrong_unit.rt'
            wrong_path.write_bytes(wrong_unit_bytes)
            _run_cli_json(
                [
                    str(cli_path), '__scaffold-adapter-validate-control',
                    '--unit-key', analysis['unit'],
                    '--source-digest', analysis['sha256'],
                    '--max-slice-len', str(max_slice_len),
                    '--signature-json', str(sig_path),
                    '--candidate-unit', str(unit_path),
                    '--control-unit', str(wrong_path),
                    '--mode', 'spec-and-impl',
                ],
                max_stdout=python_pure.MAX_SMALL_JSON_BYTES,
                deadline=deadline,
                label='--wrong-port validation',
            )

    allowed_return_goals: list[str] = frozen['allowed_return_goals']
    if args.expected_goal is not None:
        require(
            args.expected_goal in allowed_return_goals,
            f'--expected-goal {args.expected_goal!r} is not in frozen return goals {allowed_return_goals}',
        )

    frozen_contract_raw = encode(frozen['contract'])
    with (folder / 'contract.json').open('xb') as f:
        f.write(frozen_contract_raw)
    report['contract_sha256'] = sha256(frozen_contract_raw).hexdigest()

    # Build qualified public corpus from the FROZEN contract.json and verify every witness against Python.
    report['stage'] = 'source'
    save(folder / 'report.json', report)
    with TemporaryDirectory() as tmp:
        cpath = Path(tmp) / 'contract.json'
        cpath.write_bytes(frozen_contract_raw)
        public_corpus = _run_cli_json(
            [
                str(cli_path), '__scaffold-corpus',
                '--contract', str(cpath),
                '--body-literals', json.dumps(analysis['body_literals']),
            ],
            max_stdout=python_pure.MAX_CORPUS_JSON_BYTES,
            deadline=deadline,
            label='qualified public corpus generation',
        )

    public_in_batches = [bytes.fromhex(h) for h in public_corpus['batches_hex']]
    public_out_batches = python_pure.observe_wire_batches(
        canonical_interp, interp_ver, source_bytes, analysis, public_in_batches, args.sig, deadline=deadline
    )

    # Verify every frozen contract.json witness directly against double-observed Python output.
    witness_wire = frozen['witness_wire']
    witness_in_batches = [bytes.fromhex(w['input_hex']) for w in witness_wire]
    witness_outs = python_pure.observe_wire_batches(
        canonical_interp, interp_ver, source_bytes, analysis, witness_in_batches, args.sig, deadline=deadline
    )
    for w, got in zip(witness_wire, witness_outs, strict=True):
        exp = bytes.fromhex(w['expected_hex'])
        require(
            got == exp,
            f"contract witness[{w['index']}] disagrees with Python reference "
            f"(expected {exp.hex()}, got {got.hex()})",
        )

    public_doc = _build_cases_v2(
        slug=slug,
        analysis=analysis,
        corpus=public_corpus,
        in_batches=public_in_batches,
        out_batches=public_out_batches,
    )
    public_raw = encode(public_doc)
    with (folder / 'public.json').open('xb') as f:
        f.write(public_raw)

    report.update(
        recorded=public_corpus['total_records'],
        exhaustive=public_corpus['exhaustive'],
        boundary_truncated=public_corpus['boundary_truncated'],
        boundary_dropped=public_corpus['boundary_dropped'],
        recording_sha256=sha256(public_raw).hexdigest(),
    )

    refute_files = {k: v.encode('utf-8') for k, v in frozen['refute_files'].items()}
    qualify_dynamic(
        cli_path=cli_path,
        cli_sha256=cli_sha256,
        canonical_interpreter=canonical_interp,
        interpreter_version=interp_ver,
        source_path=args.source,
        source_bytes=source_bytes,
        sig_str=args.sig,
        analysis=analysis,
        slug=slug,
        cand_crate_files=cand_crate_files,
        frozen_contract_raw=frozen_contract_raw,
        refute_files=refute_files,
        witness_wire=witness_wire,
        allowed_return_goals=allowed_return_goals,
        false_unit_bytes=false_unit_bytes,
        wrong_unit_bytes=wrong_unit_bytes,
        expected_goal=args.expected_goal,
        public_corpus=public_corpus,
        public_in_batches=public_in_batches,
        public_out_batches=public_out_batches,
        public_raw=public_raw,
        tree_arg=args.tree,
        root=root,
        folder=folder,
        report=report,
        deadline=deadline,
    )
