"""M14 general Rust-to-Rattle scaffold orchestration, hermetic snapshot reference build,
protected refutation proof, and rattle-anything/wire-v1 binary differential replay."""
from difflib import unified_diff
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import tomllib

from build_gate import digest, require
from demo import PROJECT, save
from emit import PIN, check_tree
from exchange import TARGETS, encode, identity, materialize, read_tree, regular
from proof import hashes


def is_m3_unit(unit: str) -> bool:
    return unit in TARGETS


def is_scaffold_home(home: Path) -> bool:
    for rel in ('review/meta.json', 'draft/meta.json'):
        if (home / rel).is_file():
            return True
    return False


def resolve_unit_slug(cli: str, unit: str, work: Path | None = None) -> str:
    if is_m3_unit(unit):
        return unit
    if '::' not in unit:
        require(bool(re.fullmatch(r'[a-z0-9_]+', unit)),
                f'invalid unit slug (expected lowercase [a-z0-9_]+ or PKG::MOD::FN): {unit}')
        return unit
    out = subprocess.check_output([cli, '__scaffold-slug', unit], text=True, timeout=10).strip()
    require(bool(re.fullmatch(r'[a-z0-9_]+', out)), f'invalid unit key: {unit}')
    return out


def _scaffold_cli_flags(package_dir: Path, unit_key: str, *, package_name=None,
                        default_features=True, features=(), max_slice_len=4098,
                        standalone_copy=False, allow_target_build_hooks=False):
    cmd = [str(package_dir), '--unit', unit_key, '--max-slice-len', str(max_slice_len)]
    if package_name:
        cmd.extend(['--package', package_name])
    if not default_features:
        if features:
            cmd.extend(['--features', ','.join(sorted(features))])
        else:
            cmd.append('--no-default-features')
    if standalone_copy:
        cmd.append('--standalone-copy')
    if allow_target_build_hooks:
        cmd.append('--allow-target-build-hooks')
    return cmd


def _run_json(cmd, *, timeout=30):
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        msg = (proc.stderr or proc.stdout).strip()
        raise ValueError(msg or f'command failed with exit {proc.returncode}')
    return json.loads(proc.stdout)


def emit_bundle(cli: str, package_dir: Path, unit_key: str, **opts) -> dict:
    flags = _scaffold_cli_flags(package_dir, unit_key, **opts)
    return _run_json([cli, '__scaffold-emit', *flags])


def _bundle_scaffold_bytes(bundle: dict) -> dict[str, bytes]:
    return {k: v.encode('utf-8') for k, v in bundle['scaffold_files'].items()}


def _bundle_reference_bytes(bundle: dict) -> dict[str, bytes]:
    return {k: v.encode('utf-8') for k, v in bundle['reference_files'].items()}


def _cli_sha256(cli: str) -> str:
    return digest(Path(cli).resolve(strict=True))


def draft(cli: str, home: Path, package_dir: Path, unit_key: str, **opts) -> dict:
    bundle = emit_bundle(cli, package_dir, unit_key, **opts)
    slug = bundle['unit_slug']
    require(home.name == slug, f'workspace directory mismatch: expected {slug}, got {home.name}')
    require(not (home / 'draft').exists() and not (home / 'review').exists(),
            'draft or review already exists; remove draft/ or use a fresh work directory')
    meta = dict(
        schema=1,
        mode='scaffold',
        unit_key=bundle['unit_key'],
        unit_slug=slug,
        fn_name=bundle['fn_name'],
        package_name=opts.get('package_name'),
        default_features=opts.get('default_features', True),
        features=sorted(opts.get('features', ())),
        max_slice_len=bundle['max_slice_len'],
        standalone_copy=bundle['standalone_copy'],
        allow_target_build_hooks=bundle['allow_target_build_hooks'],
        cli_sha256=_cli_sha256(cli),
    )
    files = {
        'meta.json': encode(meta),
        'plan.json': encode(bundle['plan']),
        'context.json': encode(bundle['context']),
        'contract.json': encode(bundle['contract']),
        **{f'scaffold/{k}': v for k, v in _bundle_scaffold_bytes(bundle).items()},
        **{f'reference/{k}': v for k, v in _bundle_reference_bytes(bundle).items()},
    }
    materialize(home / 'draft', files)
    return dict(
        status='draft',
        mode='scaffold',
        unit=slug,
        unit_key=bundle['unit_key'],
        fn_name=bundle['fn_name'],
        draft_dir=str(home / 'draft'),
        promotion='blocked',
        proof='not_run',
        next_action=(
            f'Edit {home}/draft/contract.json and the // BEGIN spec block in '
            f'{home}/draft/scaffold/{slug}/src/unit.rt, then run `specify --freeze`.'
        ),
    )


def _protected_scaffold_keys(slug: str) -> set[str]:
    return {
        '.bazelversion',
        'MODULE.bazel',
        f'{slug}/BUILD.bazel',
        f'{slug}/src/main.rt',
    }


def _check_draft_options_match(meta: dict, unit_key: str, opts: dict):
    require(meta.get('mode') == 'scaffold', 'not a scaffold unit')
    require(meta.get('unit_key') == unit_key, f"unit_key mismatch: expected {meta.get('unit_key')}, got {unit_key}")
    require(meta.get('package_name') == opts.get('package_name'), '--package differs from draft')
    require(meta.get('default_features') == opts.get('default_features', True), 'default-features differs from draft')
    require(meta.get('features') == sorted(opts.get('features', ())), '--features differs from draft')
    require(meta.get('max_slice_len') == opts.get('max_slice_len', 4098), '--max-slice-len differs from draft')
    require(meta.get('standalone_copy') == opts.get('standalone_copy', False), '--standalone-copy differs from draft')
    require(meta.get('allow_target_build_hooks') == opts.get('allow_target_build_hooks', False),
            '--allow-target-build-hooks differs from draft')


def _extract_sub(tree: dict[str, bytes], prefix: str) -> dict[str, bytes]:
    return {k[len(prefix):]: v for k, v in tree.items() if k.startswith(prefix)}


def editable_regions(slug):
    return {
        f'{slug}/src/unit.rt': 'implementation markers only (// BEGIN implementation .. // END implementation)',
        f'{slug}/proofs/Lib.antt': 'AnTT tactics and lemmas only (no axioms)',
        f'{slug}/proofs/Invariants.antt': 'AnTT loop invariants and termination measures only',
    }


def _proof_flags(cmd, tdir, slug, files, *, specs=False):
    paths = ['proofs/Lib.antt', 'proofs/Invariants.antt']
    if specs:
        paths.append('specs/Lib.antt')
    for path in paths:
        rel = f'{slug}/{path}'
        target = tdir / path.replace('/', '_')
        target.write_bytes(files[rel])
        cmd.extend(['--proof-file', f'{rel}={target}'])


def freeze(cli: str, home: Path, package_dir: Path, unit_key: str, *, tree_path: Path | None = None,
           **opts) -> dict:
    require((home / 'draft').is_dir() and not (home / 'review').exists(),
            'freeze requires an existing draft/ and no prior review/')
    draft_tree = read_tree(home / 'draft')
    meta = json.loads(draft_tree['meta.json'])
    _check_draft_options_match(meta, unit_key, opts)
    cli_sha = _cli_sha256(cli)
    require(meta['cli_sha256'] == cli_sha, 'CLI binary changed since draft; redraft with current CLI')

    bundle = emit_bundle(cli, package_dir, unit_key, **opts)
    slug = bundle['unit_slug']
    require(home.name == slug, 'unit slug mismatch')
    require(json.loads(draft_tree['plan.json']) == bundle['plan'],
            'source package drifted since draft; inspect changes and redraft')
    require(json.loads(draft_tree['context.json']) == bundle['context'],
            'package files or Cargo.lock drifted since draft; redraft')

    gen_scaffold = _bundle_scaffold_bytes(bundle)
    gen_reference = _bundle_reference_bytes(bundle)
    draft_scaffold = _extract_sub(draft_tree, 'scaffold/')
    draft_reference = _extract_sub(draft_tree, 'reference/')

    require(draft_reference == gen_reference, 'draft/reference/ modified (must stay untouched)')
    for key in _protected_scaffold_keys(slug):
        require(draft_scaffold.get(key) == gen_scaffold[key],
                f'protected draft file modified: scaffold/{key}')

    # Allow optional human-authored refute proofs in draft/scaffold/<slug>_refute/proofs/Lib.antt
    refute_proof_rel = f'{slug}_refute/proofs/Lib.antt'
    allowed_draft_keys = set(gen_scaffold.keys()) | {refute_proof_rel}
    require(draft_scaffold.keys() <= allowed_draft_keys and gen_scaffold.keys() <= draft_scaffold.keys(),
            'unexpected or missing file in draft/scaffold/')

    # Run Rust validator & generate standalone protected <slug>_refute target.
    with TemporaryDirectory() as tmp:
        tdir = Path(tmp)
        unit_rt_path = tdir / 'unit.rt'
        contract_path = tdir / 'contract.json'
        specs_path = tdir / 'specs_Lib.antt'
        unit_rt_path.write_bytes(draft_scaffold[f'{slug}/src/unit.rt'])
        contract_path.write_bytes(draft_tree['contract.json'])
        specs_path.write_bytes(draft_scaffold[f'{slug}/specs/Lib.antt'])
        freeze_cmd = [
            cli, '__scaffold-freeze',
            *_scaffold_cli_flags(package_dir, unit_key, **opts),
            '--draft-unit', str(unit_rt_path),
            '--contract', str(contract_path),
            '--specs-antt', str(specs_path),
        ]
        if refute_proof_rel in draft_scaffold:
            rp = tdir / 'refute_lib.antt'
            rp.write_bytes(draft_scaffold[refute_proof_rel])
            freeze_cmd.extend(['--refute-proofs', str(rp)])
        _proof_flags(freeze_cmd, tdir, slug, draft_scaffold)
        frozen_info = _run_json(freeze_cmd)

    # Combine frozen scaffold (human specs + immutable generated files + protected refute library).
    frozen_scaffold = dict(gen_scaffold)
    frozen_scaffold[f'{slug}/src/unit.rt'] = draft_scaffold[f'{slug}/src/unit.rt']
    frozen_scaffold[f'{slug}/specs/Lib.antt'] = draft_scaffold[f'{slug}/specs/Lib.antt']
    frozen_scaffold[f'{slug}/proofs/Lib.antt'] = draft_scaffold[f'{slug}/proofs/Lib.antt']
    frozen_scaffold[f'{slug}/proofs/Invariants.antt'] = draft_scaffold[f'{slug}/proofs/Invariants.antt']
    for rk, rv in frozen_info['refute_files'].items():
        frozen_scaffold[rk] = rv.encode('utf-8')

    # Compute public corpus digest for task.json (zero target code execution).
    with TemporaryDirectory() as tmp:
        cpath = Path(tmp) / 'contract.json'
        cpath.write_bytes(encode(frozen_info['contract']))
        corpus_info = _run_json([
            cli, '__scaffold-corpus',
            '--contract', str(cpath),
            '--body-literals', json.dumps(bundle['context']['body_literals']),
        ])

    # Build unified diff showing human spec edits vs generated draft (S3).
    spec_diff = ''.join(
        line
        for rel in (f'{slug}/src/unit.rt', f'{slug}/specs/Lib.antt')
        for line in unified_diff(
            gen_scaffold[rel].decode().splitlines(True),
            frozen_scaffold[rel].decode().splitlines(True),
            fromfile='generated/' + rel,
            tofile='frozen/' + rel,
        )
    )

    # Optional early contract-only refutation check before soliciting proposals (C2).
    refute_check = 'not_run'
    if tree_path is not None:
        tree = check_tree(tree_path)
        ext = home.parent / 'external'
        require(not os.path.lexists(ext),
                'reserved external directory is not empty, move it aside before freeze --tree')
        with TemporaryDirectory() as log_tmp:
            dummy = dict(builds=[], compiler_sha256=digest(tree / 'rattle/build/rattle'))
            refute_inputs = {
                k: v for k, v in frozen_scaffold.items()
                if k in ('.bazelversion', 'MODULE.bazel') or k.startswith(f'{slug}_refute/')
            }
            refute_pkg = f'{slug}_refute'
            ok = _build_refute_library(ext, Path(log_tmp), tree, refute_inputs, dummy,
                                       'freeze-refute', 1e18, refute_pkg)
            require(ok, 'contract refutation proof failed: ensures does not contradict all contract.json refutations')
            refute_check = 'pass'

    symbol = bundle['plan']['units'][unit_key]
    regions = editable_regions(slug)
    witnesses = [ex for clause in frozen_info['contract']['clauses'] for ex in clause['examples']]
    # Task envelope intentionally omits package_root (S1 privacy boundary).
    task = dict(
        schema=2,
        mode='scaffold',
        unit=slug,
        unit_key=unit_key,
        fn_name=bundle['fn_name'],
        upstream=PIN,
        cli_sha256=cli_sha,
        target=f'//{slug}:{slug}',
        rust=dict(
            key=unit_key,
            signature=symbol['signature'],
            digest=symbol['digest'],
            revision=bundle['plan']['revision'],
            features=bundle['plan']['feature_id'],
            lockfile_sha256=bundle['context']['lockfile_sha256'],
        ),
        rattle=f'{slug}::unit::{bundle["fn_name"]}',
        template=hashes(frozen_scaffold),
        editable=regions,
        request='Return only the changed files under candidate/. No contract changes.',
        review='External acknowledgement of this entire review tree required before porting.',
        policy=dict(
            attempts_per_goal=3,
            max_seconds=7200,
            comparator='wire-exact-v1',
            level='L5 pure computation',
            exceptions=[],
            promotion='blocked',
        ),
        cases=witnesses,
        diagnostics=[],
        public_corpus=sha256(encode(corpus_info['batches_hex'])).hexdigest(),
        private_cases=0 if corpus_info['exhaustive'] else 32,
        comparator=hashes({'scaffold.py': Path(__file__).read_bytes()}),
        wire_schema=bundle['wire_schema'],
        max_slice_len=bundle['max_slice_len'],
        standalone_copy=bundle['standalone_copy'],
    )
    review_files = {
        'meta.json': encode(meta),
        'plan.json': encode(bundle['plan']),
        'context.json': encode(bundle['context']),
        'contract.json': encode(frozen_info['contract']),
        'task.json': encode(task),
        'witness_wire.json': encode(frozen_info['witness_wire']),
        **{f'scaffold/{k}': v for k, v in frozen_scaffold.items()},
        **{f'reference/{k}': v for k, v in gen_reference.items()},
    }
    token = identity(review_files)
    materialize(home / 'review', review_files)
    return dict(
        status='frozen',
        mode='scaffold',
        unit=slug,
        unit_key=unit_key,
        fn_name=bundle['fn_name'],
        review=token,
        refute_check=refute_check,
        spec_diff=spec_diff,
        promotion='blocked',
        proof='not_run',
    )


def verify_review(cli: str, review_tree: dict[str, bytes], expected_review: str | None = None,
                  package_dir: Path | None = None, cli_opts: dict | None = None) -> tuple[str, dict]:
    token = identity(review_tree)
    if expected_review is not None:
        require(token == expected_review, 'review digest mismatch (possible rewrite of review/)')
    meta = json.loads(review_tree['meta.json'])
    task = json.loads(review_tree['task.json'])
    require(meta.get('mode') == 'scaffold' and task.get('mode') == 'scaffold', 'not a scaffold review')
    require('package_root' not in task, 'private package_root leaked into task.json')
    cli_sha = _cli_sha256(cli)
    require(meta['cli_sha256'] == cli_sha and task['cli_sha256'] == cli_sha,
            'CLI binary digest differs from frozen review')
    if cli_opts is not None:
        if cli_opts.get('package_name') is not None:
            require(cli_opts['package_name'] == meta.get('package_name'),
                    '--package does not match frozen review')
        if cli_opts.get('explicit_features'):
            require(cli_opts['default_features'] == meta['default_features'] and
                    sorted(cli_opts['features']) == meta['features'],
                    '--features/--no-default-features does not match frozen review')

    if package_dir is not None:
        opts = dict(
            package_name=meta.get('package_name'),
            default_features=meta['default_features'],
            features=meta['features'],
            max_slice_len=meta['max_slice_len'],
            standalone_copy=meta['standalone_copy'],
            allow_target_build_hooks=meta['allow_target_build_hooks'],
        )
        bundle = emit_bundle(cli, package_dir, meta['unit_key'], **opts)
        require(json.loads(review_tree['plan.json']) == bundle['plan'],
                'stale review: source package changed')
        require(json.loads(review_tree['context.json']) == bundle['context'],
                'stale review: package files or Cargo.lock changed')
        slug = meta['unit_slug']
        gen_scaffold = _bundle_scaffold_bytes(bundle)
        gen_reference = _bundle_reference_bytes(bundle)
        rev_scaffold = _extract_sub(review_tree, 'scaffold/')
        rev_reference = _extract_sub(review_tree, 'reference/')
        require(rev_reference == gen_reference, 'review/reference/ tampered')
        for key in _protected_scaffold_keys(slug):
            require(rev_scaffold.get(key) == gen_scaffold[key],
                    f'protected review file tampered: scaffold/{key}')
        # Re-verify frozen spec & generated refute library against regenerated baseline.
        with TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            u = tdir / 'unit.rt'
            c = tdir / 'contract.json'
            s = tdir / 'specs_Lib.antt'
            u.write_bytes(rev_scaffold[f'{slug}/src/unit.rt'])
            c.write_bytes(review_tree['contract.json'])
            s.write_bytes(rev_scaffold[f'{slug}/specs/Lib.antt'])
            cmd = [
                cli, '__scaffold-freeze',
                *_scaffold_cli_flags(package_dir, meta['unit_key'], **opts),
                '--draft-unit', str(u),
                '--contract', str(c),
                '--specs-antt', str(s),
            ]
            rp_rel = f'{slug}_refute/proofs/Lib.antt'
            if rp_rel in rev_scaffold:
                rp = tdir / 'refute_lib.antt'
                rp.write_bytes(rev_scaffold[rp_rel])
                cmd.extend(['--refute-proofs', str(rp)])
            _proof_flags(cmd, tdir, slug, rev_scaffold)
            info = _run_json(cmd)
        for rk, rv in info['refute_files'].items():
            require(rev_scaffold.get(rk) == rv.encode('utf-8'),
                    f'protected refutation file tampered: scaffold/{rk}')
        require(json.loads(review_tree['witness_wire.json']) == info['witness_wire'],
                'witness_wire.json mismatch')
    return token, task


def scaffold_template(review_tree: dict[str, bytes]) -> dict[str, bytes]:
    return _extract_sub(review_tree, 'scaffold/')


def validate_candidate(cli: str, review_tree: dict[str, bytes], candidate_files: dict[str, bytes], home_slug: str):
    task = json.loads(review_tree['task.json'])
    slug = json.loads(review_tree['meta.json'])['unit_slug']
    require(task['unit'] == slug == home_slug, 'unit mismatch')
    approved = scaffold_template(review_tree)
    require(candidate_files.keys() == approved.keys(), 'unexpected or missing project file')
    editable = editable_regions(slug)
    for path, data in candidate_files.items():
        if path not in editable:
            require(data == approved[path], f'protected file modified: {path}')
    with TemporaryDirectory() as tmp:
        tdir = Path(tmp)
        frozen_u = tdir / 'frozen_unit.rt'
        cand_u = tdir / 'cand_unit.rt'
        frozen_u.write_bytes(approved[f'{slug}/src/unit.rt'])
        cand_u.write_bytes(candidate_files[f'{slug}/src/unit.rt'])
        cmd = [cli, '__scaffold-validate', '--frozen-unit', str(frozen_u), '--candidate-unit', str(cand_u)]
        _proof_flags(cmd, tdir, slug, candidate_files, specs=True)
        _run_json(cmd)


def contract_preview(review_tree: dict[str, bytes]) -> dict:
    task = json.loads(review_tree['task.json'])
    slug = task['unit']
    return {
        f'{slug}/src/unit.rt': review_tree[f'scaffold/{slug}/src/unit.rt'].decode('utf-8'),
        f'{slug}/specs/Lib.antt': review_tree[f'scaffold/{slug}/specs/Lib.antt'].decode('utf-8'),
    }


def _check_no_ancestor_cargo_config(path: Path):
    cur = path.resolve()
    while True:
        for name in ('config', 'config.toml'):
            cfg = cur / '.cargo' / name
            if cfg.exists() or cfg.is_symlink():
                raise ValueError(
                    f'ancestor Cargo config {cfg} found; set TMPDIR to a path without '
                    f'ancestor .cargo/config* (e.g. under /tmp)'
                )
        if cur.parent == cur:
            break
        cur = cur.parent


def _resolve_real_toolchain() -> tuple[Path, dict]:
    sysroot = Path(subprocess.check_output(['rustc', '--print', 'sysroot'], text=True, timeout=15).strip())
    bin_dir = sysroot / 'bin'
    rustc_bin = bin_dir / 'rustc'
    cargo_bin = bin_dir / 'cargo'
    require(rustc_bin.is_file() and cargo_bin.is_file(), f'missing real toolchain binaries in {bin_dir}')
    meta = dict(
        rustc_version=subprocess.check_output([str(rustc_bin), '-vV'], text=True, timeout=15).strip(),
        cargo_version=subprocess.check_output([str(cargo_bin), '-V'], text=True, timeout=15).strip(),
        rustc_sha256=digest(rustc_bin),
        cargo_sha256=digest(cargo_bin),
    )
    return bin_dir, meta


def _find_registry_cache() -> Path | None:
    candidates = []
    if env_ch := os.environ.get('CARGO_HOME'):
        candidates.append(Path(env_ch))
    candidates.append(Path.home() / '.cargo')
    for cand in candidates:
        reg = cand / 'registry'
        if reg.is_dir():
            return reg
    return None


def _parse_lock_packages(lock_path: Path) -> set[tuple[str, str, str, str]]:
    doc = tomllib.loads(lock_path.read_text(encoding='utf-8'))
    pkgs = set()
    for pkg in doc.get('package', []):
        pkgs.add((
            pkg.get('name', ''),
            pkg.get('version', ''),
            pkg.get('source', ''),
            pkg.get('checksum', ''),
        ))
    return pkgs


def build_reference_hermetic(cli: str, package_dir: Path, review_tree: dict[str, bytes],
                             run_folder: Path) -> tuple[Path, dict]:
    """Hermetic snapshot reference build (R1 + C1):
    - Copies every hashed package file into a private temporary snapshot
    - Resolves real toolchain sysroot/bin (bypassing rustup proxies)
    - Uses config-free CARGO_HOME exposing only registry cache
    - Refuses any ancestor .cargo/config*
    - Seed-resolve-verify-lock before `cargo build --offline --locked`.
    """
    # Cargo walks cwd ancestors. Keep its working directory independent of
    # the verifier journal and Bazel cache, which may live under a user config.
    with TemporaryDirectory(prefix='rattle-reference-') as tmp:
        build_root = Path(tmp).resolve()
        _check_no_ancestor_cargo_config(build_root)
        return _build_reference_snapshot(package_dir, review_tree, run_folder, build_root)


def _build_reference_snapshot(package_dir, review_tree, run_folder, build_root):
    meta = json.loads(review_tree['meta.json'])
    ctx = json.loads(review_tree['context.json'])
    ref_files = _extract_sub(review_tree, 'reference/')

    # Resolve package directory (in case package_dir is a workspace root).
    opts = dict(
        package_name=meta.get('package_name'),
        default_features=meta['default_features'],
        features=meta['features'],
        max_slice_len=meta['max_slice_len'],
        standalone_copy=meta['standalone_copy'],
        allow_target_build_hooks=meta['allow_target_build_hooks'],
    )
    # Resolve actual member dir cleanly via Cargo.toml check.
    member_dir = package_dir.resolve()
    if ctx['workspace_rel'] is not None:
        ws_candidate = member_dir / ctx['workspace_rel']
        if (ws_candidate / 'Cargo.toml').is_file():
            ws_root = member_dir
            member_dir = ws_candidate
        else:
            ws_root = member_dir
            for _ in Path(ctx['workspace_rel']).parts:
                ws_root = ws_root.parent
    else:
        ws_root = None

    # Copy verified snapshot files (for primary mode; standalone-copy builds zero target deps).
    snap_root = build_root / 'src-snapshot'
    if not meta['standalone_copy']:
        snap_member = snap_root / ctx['workspace_rel'] if ctx['workspace_rel'] else snap_root
        for rel, expected_sha in ctx['package_files'].items():
            src = member_dir / rel
            data = regular(src)
            require(sha256(data).hexdigest() == expected_sha, f'package file drifted during snapshot: {rel}')
            dest = snap_member / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            with dest.open('xb') as f:
                f.write(data)
        if ws_root is not None and ctx['workspace_manifest_sha256'] is not None:
            ws_data = regular(ws_root / 'Cargo.toml')
            require(sha256(ws_data).hexdigest() == ctx['workspace_manifest_sha256'],
                    'workspace Cargo.toml drifted during snapshot')
            if snap_member != snap_root:
                # Project workspace manifest to only the snapshotted member so uncopied siblings do not fail load.
                ws_doc = tomllib.loads(ws_data.decode('utf-8'))
                ws_tbl = ws_doc.get('workspace', {})
                lines = ['[workspace]', f'members = [{json.dumps(ctx["workspace_rel"])}]', 'resolver = "2"']
                if 'package' in ws_tbl:
                    lines.append('\n[workspace.package]')
                    for k, v in ws_tbl['package'].items():
                        if isinstance(v, (str, bool, int)):
                            lines.append(f'{k} = {json.dumps(v)}')
                (snap_root / 'Cargo.toml').write_text('\n'.join(lines) + '\n', encoding='utf-8')

    ref_dir = build_root / 'reference'
    materialize(ref_dir, ref_files)

    # Prepare clean config-free CARGO_HOME exposing ONLY read-only links to registry/{cache,src,index}.
    empty_home = build_root / 'empty-home'
    empty_home.mkdir(mode=0o700)
    clean_cargo = build_root / 'cargo-home'
    clean_cargo.mkdir(mode=0o700)
    reg_cache = _find_registry_cache()
    if reg_cache is not None:
        clean_reg = clean_cargo / 'registry'
        clean_reg.mkdir(mode=0o700)
        for sub in ('cache', 'src', 'index'):
            target = reg_cache / sub
            if target.is_dir():
                (clean_reg / sub).symlink_to(target)
    for forbidden in ('config', 'config.toml'):
        require(not (clean_cargo / forbidden).exists() and not (clean_cargo / forbidden).is_symlink(),
                f'unexpected config in clean CARGO_HOME: {forbidden}')

    toolchain_bin, tc_meta = _resolve_real_toolchain()
    target_dir = build_root / 'target'
    clean_env = {
        'PATH': f'{toolchain_bin}:/usr/bin:/bin',
        'HOME': str(empty_home),
        'CARGO_HOME': str(clean_cargo),
        'CARGO_TARGET_DIR': str(target_dir),
        'RUSTFLAGS': '-C overflow-checks=yes -C panic=unwind',
    }
    cargo_exe = str(toolchain_bin / 'cargo')

    # Seed-resolve-verify-lock (R1)
    source_lock_pkgs = None
    if not meta['standalone_copy'] and ctx['lockfile_sha256'] is not None:
        if ctx['lockfile_rel'] == 'package/Cargo.lock':
            src_lock = member_dir / 'Cargo.lock'
        else:
            require(ws_root is not None, 'missing workspace root for workspace/Cargo.lock')
            src_lock = ws_root / 'Cargo.lock'
        lock_bytes = regular(src_lock)
        require(sha256(lock_bytes).hexdigest() == ctx['lockfile_sha256'],
                'Cargo.lock drifted during snapshot build')
        (ref_dir / 'Cargo.lock').write_bytes(lock_bytes)
        source_lock_pkgs = _parse_lock_packages(ref_dir / 'Cargo.lock')

    # Single offline resolve to add the local `rattle-anything-reference` entry.
    res = subprocess.run(
        [cargo_exe, 'metadata', '--offline', '--format-version', '1'],
        cwd=ref_dir, env=clean_env, capture_output=True, text=True, timeout=60,
    )
    if res.returncode != 0:
        raise ValueError(f'offline reference resolve failed: {res.stderr.strip()[:400]}')

    lock_path = ref_dir / 'Cargo.lock'
    require(lock_path.is_file(), 'offline resolve did not produce reference/Cargo.lock')
    resolved_pkgs = _parse_lock_packages(lock_path)
    allowed_local = {'rattle-anything-reference', ctx['package_name']}
    for pkg in resolved_pkgs:
        name, version, source, checksum = pkg
        if not source and name in allowed_local:
            continue
        if source_lock_pkgs is None:
            raise ValueError(f'unexpected external dependency resolved without Cargo.lock: {name} {version}')
        if pkg not in source_lock_pkgs:
            raise ValueError(
                f'resolved dependency not pinned in source Cargo.lock: {name} {version} ({source})'
            )

    build = subprocess.run(
        [cargo_exe, 'build', '--offline', '--locked'],
        cwd=ref_dir, env=clean_env, capture_output=True, text=True, timeout=180,
    )
    if build.returncode != 0:
        raise ValueError(f'reference build failed: {build.stderr.strip()[:600]}')

    exe = target_dir / 'debug' / 'rattle-anything-reference'
    require(exe.is_file(), 'missing compiled reference binary')
    ref_copy = run_folder / 'reference'
    shutil.copy2(exe, ref_copy)
    ref_copy.chmod(0o500)
    return ref_copy, tc_meta


def _build_refute_library(root: Path, folder: Path, tree: Path, inputs: dict[str, bytes],
                          result: dict, stage: str, deadline: float, refute_pkg: str) -> bool:
    """Build standalone protected `<crate>_refute` library and verify non-empty theorem + zero axioms."""
    from build_gate import invocation, snapshot
    from time import monotonic

    target = f'//{refute_pkg}:{refute_pkg}'
    cmd = invocation(target)
    cmd.insert(1, '--ignore_all_rc_files')
    cmd.insert(-1, f'--override_module=rattle={tree / "rattle"}')
    log = folder / f'{stage}.log'
    action = dict(stage=stage, target=target, candidate=identity(inputs),
                  argv=[arg.replace(str(tree), '$TREE') for arg in cmd])
    result['builds'].append(action)
    materialize(root, inputs)
    try:
        require(snapshot(root) == inputs, 'unexpected refute build inputs')
        start = monotonic()
        with log.open('xb') as stream:
            status = subprocess.run(cmd, cwd=root, stdin=subprocess.DEVNULL, stdout=stream,
                                    stderr=subprocess.STDOUT, timeout=max(1, deadline - start)).returncode
        action.update(exit=status, seconds=round(monotonic() - start, 3), log_sha256=digest(log))
        require(snapshot(root) == inputs, 'refute inputs changed during proof')
        if status != 0:
            action['category'] = 'contract'
            return False
        out = root / 'bazel-bin' / refute_pkg / refute_pkg
        require(digest(root / 'bazel-bin/external/rattle+/rattle') == result['compiler_sha256'],
                'different compiler in refute proof')
        for ext in ('.contracts', '.theorem', '.typing'):
            p = out.with_suffix(ext)
            require(p.is_file() and p.stat().st_size > 0, f'empty refute artifact: {ext}')
        axioms = out.with_suffix('.verdict.axioms')
        require(not axioms.exists() and not axioms.is_symlink(), 'unexpected axioms in refute proof')
        action['theorem_sha256'] = digest(out.with_suffix('.theorem'))
        return True
    finally:
        shutil.rmtree(root)


def _run_wire(binary: Path, data: bytes, expected_exit: int, label: str, *,
              expected_stdout: bytes | None = None, allow_stderr_on_panic: bool = False) -> bytes:
    proc = subprocess.run([str(binary)], input=data, capture_output=True, timeout=15, env={})
    if proc.returncode != expected_exit:
        if proc.returncode == 3 and allow_stderr_on_panic:
            raise ValueError(f'{label}: reference panicked ({proc.stderr.decode(errors="replace").strip()})')
        raise ValueError(
            f'{label}: expected exit {expected_exit}, got {proc.returncode} '
            f'(stderr={proc.stderr.decode(errors="replace")[:160]!r})'
        )
    if proc.stderr:
        raise ValueError(f'{label}: unexpected stderr ({len(proc.stderr)} bytes)')
    if expected_stdout is not None and proc.stdout != expected_stdout:
        raise ValueError(
            f'{label}: stdout mismatch ({len(proc.stdout)} bytes vs expected {len(expected_stdout)} bytes)'
        )
    return proc.stdout


def record_scaffold(cli: str, review_tree: dict[str, bytes], ref_bin: Path, run_folder: Path) -> dict:
    """Verify contract.json witnesses against reference binary and record public corpus (`cases-v2`)."""
    ctx = json.loads(review_tree['context.json'])
    witness_wire = json.loads(review_tree['witness_wire.json'])
    task = json.loads(review_tree['task.json'])

    # 1. Witness check against Rust reference (B11).
    for w in witness_wire:
        inp = bytes.fromhex(w['input_hex'])
        exp = bytes.fromhex(w['expected_hex'])
        _run_wire(ref_bin, inp, 0, f"contract witness[{w['index']}]",
                  expected_stdout=exp, allow_stderr_on_panic=True)

    # 2. Generate chunked deterministic public corpus + conditional negative probes.
    with TemporaryDirectory() as tmp:
        cpath = Path(tmp) / 'contract.json'
        cpath.write_bytes(review_tree['contract.json'])
        corpus = _run_json([
            cli, '__scaffold-corpus',
            '--contract', str(cpath),
            '--body-literals', json.dumps(ctx['body_literals']),
        ])

    cases = []
    for i, batch_hex in enumerate(corpus['batches_hex']):
        data = bytes.fromhex(batch_hex)
        stdout = _run_wire(ref_bin, data, 0, f'reference public batch[{i}]', allow_stderr_on_panic=True)
        cases.append(dict(
            stdin_sha256=sha256(data).hexdigest(),
            stdin_len=len(data),
            stdout_sha256=sha256(stdout).hexdigest(),
            stdout_len=len(stdout),
            stdout_hex=stdout.hex() if len(stdout) <= 4096 else None,
            status=0,
            stderr='',
        ))

    recording = dict(
        schema='rattle-anything/cases-v2',
        unit=task['unit'],
        unit_key=task['unit_key'],
        wire_schema=task['wire_schema'],
        reference_sha256=digest(ref_bin),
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
    evidence = run_folder / 'public.json'
    raw = encode(recording)
    with evidence.open('xb') as f:
        f.write(raw)
    return dict(
        unit=task['unit'],
        schema='rattle-anything/cases-v2',
        exhaustive=corpus['exhaustive'],
        public_cases=corpus['total_records'],
        boundary_cases=corpus['boundary_cases'],
        witness_cases=corpus['witness_cases'],
        literal_neighbor_cases=corpus['literal_neighbor_cases'],
        seeded_cases=corpus['seeded_cases'],
        reference_sha256=recording['reference_sha256'],
        recording_sha256=sha256(raw).hexdigest(),
    )


def compare_scaffold(cli: str, review_tree: dict[str, bytes], ref_bin: Path, candidate_bin: Path,
                     verified_sha256: str, run_folder: Path, retired_dir: Path) -> dict:
    """Replay public corpus, fresh retired holdout batch, conditional wire probes, and /dev/full."""
    ctx = json.loads(review_tree['context.json'])
    evidence = run_folder / 'public.json'
    raw = regular(evidence)
    recording = json.loads(raw)
    require(recording.get('schema') == 'rattle-anything/cases-v2', 'invalid cases-v2 recording')
    require(digest(ref_bin) == recording['reference_sha256'], 'reference binary changed')
    frozen = digest(candidate_bin)
    require(frozen == verified_sha256, 'candidate differs from verdict')

    with TemporaryDirectory() as tmp:
        cpath = Path(tmp) / 'contract.json'
        cpath.write_bytes(review_tree['contract.json'])
        corpus = _run_json([
            cli, '__scaffold-corpus',
            '--contract', str(cpath),
            '--body-literals', json.dumps(ctx['body_literals']),
        ])

    # Replay all public batches.
    require(len(corpus['batches_hex']) == len(recording['cases']), 'public batch count mismatch')
    for i, (batch_hex, rec) in enumerate(zip(corpus['batches_hex'], recording['cases'], strict=True)):
        data = bytes.fromhex(batch_hex)
        require(sha256(data).hexdigest() == rec['stdin_sha256'], 'public batch digest mismatch')
        out = _run_wire(candidate_bin, data, 0, f'candidate public batch[{i}]')
        require(len(out) == rec['stdout_len'] and sha256(out).hexdigest() == rec['stdout_sha256'],
                f'public batch[{i}]: candidate output mismatch vs Rust reference')

    # Fresh retired holdout batch (for sampled domains).
    private_cases = 0
    private_sha256 = None
    if not corpus['exhaustive']:
        with TemporaryDirectory() as tmp:
            cpath = Path(tmp) / 'contract.json'
            cpath.write_bytes(review_tree['contract.json'])
            holdout = _run_json([cli, '__scaffold-corpus', '--contract', str(cpath), '--holdout'])
        private_cases = holdout['private_cases']
        private_sha256 = holdout['private_sha256']
        require(private_cases == 32 and len(private_sha256) == 64, 'incomplete holdout batch')
        # Retire BEFORE executing; never persist raw inputs or seed.
        try:
            (retired_dir / f'used-{private_sha256}').touch(exist_ok=False)
        except FileExistsError as exc:
            raise ValueError('reused holdout batch') from exc
        require(digest(candidate_bin) == frozen, 'candidate changed during holdout sampling')
        for i, batch_hex in enumerate(holdout['batches_hex']):
            data = bytes.fromhex(batch_hex)
            expected = _run_wire(ref_bin, data, 0, f'reference holdout[{i}]', allow_stderr_on_panic=True)
            _run_wire(candidate_bin, data, 0, f'candidate holdout[{i}]', expected_stdout=expected)

    # Conditional negative wire probes.
    for probe in corpus['negative_probes']:
        data = bytes.fromhex(probe['stdin_hex'])
        _run_wire(candidate_bin, data, probe['expected_exit'], f"wire probe {probe['label']}",
                  expected_stdout=b'')

    # /dev/full write-error probe with a valid non-empty input record (I9).
    dev_full = Path('/dev/full')
    require(dev_full.exists(), '/dev/full required for write-error check')
    valid_rec = bytes.fromhex(corpus['valid_record_hex'])
    with dev_full.open('wb') as sink:
        err = subprocess.run([str(candidate_bin)], input=valid_rec, stdout=sink,
                             stderr=subprocess.PIPE, timeout=15, env={})
    require(err.returncode == 1 and not err.stderr,
            f'/dev/full write-error check failed: exit {err.returncode}, stderr={err.stderr[:160]!r}')

    require(digest(candidate_bin) == frozen, 'candidate changed during replay')
    require(regular(evidence) == raw, 'recording changed during replay')

    summary = dict(
        unit=recording['unit'],
        schema='rattle-anything/cases-v2',
        exhaustive=recording['exhaustive'],
        public_cases=recording['total_records'],
        boundary_cases=recording['boundary_cases'],
        witness_cases=recording['witness_cases'],
        literal_neighbor_cases=recording['literal_neighbor_cases'],
        seeded_cases=recording['seeded_cases'],
        private_cases=private_cases,
        negative_probes=len(corpus['negative_probes']) + 1,
        truncation_applicable=corpus['truncation_applicable'],
        reference_sha256=recording['reference_sha256'],
        recording_sha256=sha256(raw).hexdigest(),
        binary_sha256=frozen,
    )
    if private_sha256:
        summary['private_sha256'] = private_sha256
    return summary
