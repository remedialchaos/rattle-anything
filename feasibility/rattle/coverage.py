"""M22 orthogonal symbol coverage (`rattle-anything/coverage-v1`) evaluator and fail-closed policy gate."""
import argparse
import ast
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

SCHEMA = "rattle-anything/coverage-v1"
VALID_PROOF_STATUS = {
    "proved",
    "excluded_unproved",
    "proof_skipped",
    "unsupported",
    "missing",
    "unknown",
}
VALID_IO_EXIT = {"pure", "unconfined", "unknown"}
VALID_TERMINATION = {"total", "partial", "not_claimed"}
VALID_NO_PANIC = {"proved", "not_claimed"}
VALID_REPLAY = {"pass", "fail", "tested_shell", "not_run", "not_applicable"}


def canonical_json(obj) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def strict_json_loads(text: str):
    def unique(pairs):
        obj = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"duplicate JSON key: {k}")
            obj[k] = v
        return obj

    def bad_const(c):
        raise ValueError(f"non-finite JSON constant: {c}")

    return json.loads(text, object_pairs_hook=unique, parse_constant=bad_const)


def digest_bytes(data: bytes) -> str:
    return sha256(data).hexdigest()


def digest_file(path: Path) -> str:
    return digest_bytes(path.read_bytes())


def safe_regular(root: Path, rel: str) -> Path:
    """Resolve `root / rel` rejecting absolute paths, `..`, and symlinks at root or any intermediate component."""
    if root.is_symlink() or not root.is_dir():
        raise ValueError(f"root must be a real directory: {root}")
    rel_path = Path(rel)
    if rel_path.is_absolute() or ".." in rel_path.parts or not rel_path.parts:
        raise ValueError(f"unsafe relative path: {rel}")
    cur = root
    for part in rel_path.parts:
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"symlink refused in path: {cur}")
    if not cur.is_file():
        raise ValueError(f"missing or non-regular file: {cur}")
    return cur


def _parse_build_bazel_ast(text: str, rel: str) -> tuple[bool, list[str]]:
    """Parse BUILD.bazel Starlark subset with Python AST and fail closed on non-literal proved/unproved."""
    try:
        tree = ast.parse(text, filename=f"{rel}/BUILD.bazel")
    except SyntaxError as exc:
        raise ValueError(f"{rel}/BUILD.bazel parse failed: {exc}") from exc

    all_proved = True
    unproved: list[str] = []
    saw_rattle_rule = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id in ("rattle_library", "rattle_binary"):
                saw_rattle_rule = True
                for kw in node.keywords:
                    if kw.arg == "proved":
                        if not isinstance(kw.value, ast.Constant) or not isinstance(kw.value.value, bool):
                            raise ValueError(f"{rel}/BUILD.bazel: non-literal `proved` argument refused")
                        if kw.value.value is False:
                            all_proved = False
                    elif kw.arg == "unproved":
                        if not isinstance(kw.value, (ast.List, ast.Tuple)):
                            raise ValueError(f"{rel}/BUILD.bazel: non-literal `unproved` argument refused")
                        for elt in kw.value.elts:
                            if not isinstance(elt, ast.Constant) or not isinstance(elt.value, str):
                                raise ValueError(f"{rel}/BUILD.bazel: non-string entry in `unproved` refused")
                            unproved.append(elt.value)
    if not saw_rattle_rule:
        raise ValueError(f"{rel}/BUILD.bazel: no rattle_library or rattle_binary rule found")
    return all_proved, unproved


def inspect_bazel_targets(ws_dir: Path, target_dirs: list[str]) -> dict[str, dict]:
    """Read-only inspection of BUILD.bazel files for `proved = False` and `unproved = [...]`."""
    results = {}
    for rel in target_dirs:
        bfile = safe_regular(ws_dir, f"{rel}/BUILD.bazel")
        text = bfile.read_text(encoding="utf-8")
        proved, unproved = _parse_build_bazel_ast(text, rel)
        results[rel] = {
            "proved": proved,
            "unproved_modules": unproved,
            "build_sha256": digest_bytes(text.encode("utf-8")),
        }
    return results


def compute_protected_approval(
    *,
    planned_symbols: list[str],
    target_builds: dict[str, str],
    required_direct_calls: dict[str, list[str]],
    compiler_sha256: str,
) -> dict:
    """Compute an external protected approval record (stored outside candidate write scope)."""
    payload = {
        "schema": SCHEMA,
        "planned_symbols": sorted(planned_symbols),
        "target_builds": dict(sorted(target_builds.items())),
        "required_direct_calls": {
            k: sorted(v) for k, v in sorted(required_direct_calls.items())
        },
        "compiler_sha256": compiler_sha256,
    }
    return {
        **payload,
        "approval_sha256": digest_bytes(canonical_json(payload)),
    }


def _strip_line_comments(code: str) -> str:
    return re.sub(r"//[^\n]*", "", code)


def evaluate_coverage(
    manifest: dict,
    protected_approval: dict,
    *,
    retired_batches: set[str] | None = None,
    ws_dir: Path | None = None,
    exe_path: Path | None = None,
) -> dict:
    """Fail-closed evaluation of a `rattle-anything/coverage-v1` manifest against external protected approval."""
    refusals: list[str] = []

    if not isinstance(manifest, dict) or not isinstance(protected_approval, dict):
        return {
            "schema": SCHEMA,
            "status": "fail",
            "promotion": "blocked",
            "scope": "exploratory",
            "refusal_reasons": ["manifest and approval must be JSON objects"],
        }

    if manifest.get("schema") != SCHEMA:
        refusals.append(f"invalid schema: expected {SCHEMA}")

    # 1. Verify external protected approval binding (prevents forged local-hash manifests!)
    expected_approval_sha = protected_approval.get("approval_sha256")
    approved_targets = protected_approval.get("target_builds", {})
    if not isinstance(approved_targets, dict) or not approved_targets:
        refusals.append("invalid protected approval: missing target_builds")
    else:
        recomputed_approval = compute_protected_approval(
            planned_symbols=protected_approval.get("planned_symbols", []),
            target_builds=approved_targets,
            required_direct_calls=protected_approval.get("required_direct_calls", {}),
            compiler_sha256=protected_approval.get("compiler_sha256", ""),
        )["approval_sha256"]
        if not expected_approval_sha or expected_approval_sha != recomputed_approval:
            refusals.append("invalid protected approval record")
    if manifest.get("approval_sha256") != expected_approval_sha:
        refusals.append("forged or drifted manifest: approval_sha256 does not match protected approval")
    if manifest.get("compiler_sha256") != protected_approval.get("compiler_sha256"):
        refusals.append("compiler_sha256 does not match protected approval")

    # 2. Verify BUILD.bazel targets (exact target set, proved is True, zero unproved exclusions)
    targets = manifest.get("targets")
    if not isinstance(targets, dict) or not targets:
        refusals.append("missing targets inventory")
    else:
        if isinstance(approved_targets, dict) and set(targets.keys()) != set(approved_targets.keys()):
            refusals.append("manifest targets set does not match protected approval targets")
        for tname, tinfo in targets.items():
            if not isinstance(tinfo, dict):
                refusals.append(f"target `{tname}` entry must be an object")
                continue
            if tinfo.get("proved") is not True:
                refusals.append(f"target `{tname}` has proved = False (proof-skipped build refused)")
            unproved = tinfo.get("unproved_modules")
            if not isinstance(unproved, list) or len(unproved) > 0:
                refusals.append(f"target `{tname}` has unproved exclusions: {unproved}")
            if isinstance(approved_targets, dict):
                expected_bsha = approved_targets.get(tname)
                if expected_bsha is None or tinfo.get("build_sha256") != expected_bsha:
                    refusals.append(f"target `{tname}` BUILD.bazel digest drifted from protected approval")

    if ws_dir is not None and isinstance(approved_targets, dict):
        try:
            live_targets = inspect_bazel_targets(ws_dir, list(approved_targets.keys()))
            for tname, lt in live_targets.items():
                if lt["proved"] is not True:
                    refusals.append(f"live target `{tname}` has proved = False")
                if lt["unproved_modules"]:
                    refusals.append(f"live target `{tname}` has unproved = {lt['unproved_modules']}")
                if lt["build_sha256"] != approved_targets[tname]:
                    refusals.append(f"live target `{tname}` BUILD.bazel does not match protected approval")
            # Check required direct calls on comment-stripped source (prevents twin redirection!)
            for rel_src, required_tokens in protected_approval.get("required_direct_calls", {}).items():
                spath = safe_regular(ws_dir, rel_src)
                stext = _strip_line_comments(spath.read_text(encoding="utf-8"))
                for tok in required_tokens:
                    if tok not in stext:
                        refusals.append(
                            f"equal-output twin redirection or missing call: `{tok}` absent from {rel_src}"
                        )
        except Exception as exc:
            refusals.append(f"workspace inspection failed: {exc}")

    # 3. Verify executable, verdict, theorem, and zero axioms
    exe_sha = manifest.get("executable_sha256")
    verdict_sha = manifest.get("verdict_sha256")
    theorem_sha = manifest.get("theorem_sha256")
    if not isinstance(exe_sha, str) or not isinstance(verdict_sha, str) or not exe_sha or exe_sha != verdict_sha:
        refusals.append("executable_sha256 does not match verdict_sha256 (swapped or unverified binary)")
    if not isinstance(theorem_sha, str) or not theorem_sha:
        refusals.append("missing theorem_sha256")
    if manifest.get("axioms_present") is not False:
        refusals.append("unexpected or unconfirmed axioms_present in verdict")

    if exe_path is not None:
        if exe_path.is_symlink() or not exe_path.is_file():
            refusals.append(f"missing executable: {exe_path}")
        else:
            actual_exe_sha = digest_file(exe_path)
            if actual_exe_sha != exe_sha:
                refusals.append(
                    f"swapped binary detected: on-disk SHA-256 {actual_exe_sha} != manifest {exe_sha}"
                )
            vpath = Path(f"{exe_path}.verdict")
            tpath = Path(f"{exe_path}.theorem")
            apath = Path(f"{exe_path}.verdict.axioms")
            if vpath.is_symlink() or not vpath.is_file() or digest_file(vpath) != actual_exe_sha:
                refusals.append("missing, symlinked, or mismatched .verdict for executable")
            if (
                tpath.is_symlink()
                or not tpath.is_file()
                or tpath.stat().st_size == 0
                or digest_file(tpath) != theorem_sha
            ):
                refusals.append("missing, symlinked, empty, or mismatched .theorem for executable")
            if apath.exists() or apath.is_symlink():
                refusals.append("unexpected .verdict.axioms sidecar")

    # 4. Verify retired batch freshness (reject reused retired holdout batches)
    batch_id = manifest.get("holdout_batch_id")
    if not isinstance(batch_id, str) or not batch_id:
        refusals.append("missing or invalid holdout_batch_id")
    elif retired_batches and batch_id in retired_batches:
        refusals.append(f"reused retired holdout batch `{batch_id}` refused")

    # 5. Verify orthogonal per-symbol coverage across ALL planned units
    symbols = manifest.get("symbols")
    if not isinstance(symbols, list) or not symbols:
        refusals.append("empty symbol coverage list")
        symbols = []
    seen_syms = set()
    for entry in symbols:
        if not isinstance(entry, dict):
            refusals.append("symbol entry must be an object")
            continue
        sym = entry.get("symbol", "")
        if not isinstance(sym, str) or not sym or sym in seen_syms:
            refusals.append(f"missing or duplicate symbol entry: `{sym}`")
            continue
        seen_syms.add(sym)
        if not isinstance(entry.get("included_in_build"), bool):
            refusals.append(f"{sym}: included_in_build must be boolean")
        if entry.get("proof_status") not in VALID_PROOF_STATUS:
            refusals.append(f"{sym}: invalid proof_status")
        if entry.get("io_and_exit") not in VALID_IO_EXIT:
            refusals.append(f"{sym}: invalid io_and_exit")
        if entry.get("termination") not in VALID_TERMINATION:
            refusals.append(f"{sym}: invalid termination")
        if entry.get("no_panic") not in VALID_NO_PANIC:
            refusals.append(f"{sym}: invalid no_panic")
        if entry.get("replay_status") not in VALID_REPLAY:
            refusals.append(f"{sym}: invalid replay_status")
        if entry.get("replay_status") == "fail":
            refusals.append(f"{sym}: replay_status is fail")
        if entry.get("proof_status") in ("excluded_unproved", "proof_skipped"):
            refusals.append(f"{sym}: proof_status is {entry.get('proof_status')}")
        if entry.get("included_in_build") is True and entry.get("proof_status") != "proved":
            refusals.append(f"{sym}: included in build without positive proof")
        # Unconfined main cannot claim functional postcondition
        if (sym == "main" or sym.endswith("::main")) and entry.get("io_and_exit") == "unconfined":
            if entry.get("functional_postcondition"):
                refusals.append(f"{sym}: unconfined main cannot promise functional_postcondition")

    planned = set(protected_approval.get("planned_symbols", []))
    missing_planned = sorted(planned - seen_syms)
    if missing_planned:
        refusals.append(f"planned symbols missing from coverage manifest: {missing_planned}")

    verdict = "pass" if not refusals else "fail"
    return {
        "schema": SCHEMA,
        "status": verdict,
        "promotion": "blocked",
        "scope": "exploratory",
        "approval_sha256": expected_approval_sha,
        "executable_sha256": exe_sha,
        "planned_count": len(planned),
        "proved_count": sum(1 for e in symbols if isinstance(e, dict) and e.get("proof_status") == "proved"),
        "refusal_reasons": refusals,
    }


def _read_regular_json(path: Path, label: str):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"{label} must be an existing regular file (not symlink): {path}")
    return strict_json_loads(path.read_text(encoding="utf-8"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    ev = sub.add_parser("evaluate")
    ev.add_argument("manifest", type=Path)
    ev.add_argument("--approval", type=Path, required=True)
    ev.add_argument("--retired", type=Path)
    ev.add_argument("--workspace", type=Path)
    ev.add_argument("--executable", type=Path)
    ev.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    try:
        manifest = _read_regular_json(args.manifest, "manifest")
        approval = _read_regular_json(args.approval, "approval")
        retired = set()
        if args.retired is not None:
            ret_doc = _read_regular_json(args.retired, "retired")
            if not isinstance(ret_doc, dict) or not isinstance(ret_doc.get("retired"), list):
                raise ValueError("retired file must be JSON object with `retired` list")
            retired = set(ret_doc["retired"])
    except Exception as exc:
        print(json.dumps({
            "schema": SCHEMA,
            "status": "fail",
            "promotion": "blocked",
            "scope": "exploratory",
            "refusal_reasons": [str(exc)],
        }, sort_keys=True))
        return 1

    res = evaluate_coverage(
        manifest,
        approval,
        retired_batches=retired,
        ws_dir=args.workspace,
        exe_path=args.executable,
    )
    print(json.dumps(res, sort_keys=True))
    return 0 if res["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
