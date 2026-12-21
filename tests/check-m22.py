"""M22 acceptance suite: proof-enabled core + #[unconfined] shell + orthogonal coverage-v1.

Offline mode: python3 -B tests/check-m22.py CLI
Live Rattle mode: python3 -B tests/check-m22.py CLI --tree TREE [--work WORK]
"""
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "feasibility/rattle"))
import coverage  # noqa: E402


def run_cli(args, *, expect_ok=True):
    proc = subprocess.run([str(CLI), *args], capture_output=True, text=True, timeout=30)
    if expect_ok and proc.returncode != 0:
        raise AssertionError(f"CLI failed ({proc.returncode}): {args}\n{proc.stderr}\n{proc.stdout}")
    if not expect_ok and proc.returncode == 0:
        raise AssertionError(f"CLI unexpectedly succeeded: {args}\n{proc.stdout}")
    return json.loads(proc.stdout)


class M22Tests(unittest.TestCase):
    def test_interfaces_and_offline_coverage_controls(self):
        reg = run_cli(["interfaces", "--json"])
        self.assertEqual(reg["coverage"], "rattle-anything/coverage-v1")

        with TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            ws = tdir / "ws"
            (ws / "m22_core/src").mkdir(parents=True)
            (ws / "m22_shell/src").mkdir(parents=True)
            core_build = 'load("@rattle//bazel:rules.bzl", "rattle_library")\nrattle_library(name = "m22_core", proved = True)\n'
            shell_build = 'load("@rattle//bazel:rules.bzl", "rattle_binary")\nrattle_binary(name = "m22_shell", proved = True, deps = ["//m22_core", "@rattle//library/std"])\n'
            (ws / "m22_core/BUILD.bazel").write_text(core_build)
            (ws / "m22_shell/BUILD.bazel").write_text(shell_build)
            (ws / "m22_shell/src/main.rt").write_text("fn main() { m22_core::clamp_core(x); }\n")

            exe = tdir / "m22_shell"
            exe.write_bytes(b"ELF_VERIFIED_IMAGE")
            exe.with_suffix(".verdict").write_bytes(b"ELF_VERIFIED_IMAGE")
            exe.with_suffix(".theorem").write_bytes(b"THEOREM_BYTES")
            exe_sha = sha256(b"ELF_VERIFIED_IMAGE").hexdigest()
            thm_sha = sha256(b"THEOREM_BYTES").hexdigest()
            comp_sha = "358439cdcbcdf397b0e18b3fbd721932bcc2cd98c2d18a902a64bf4b604cd654"

            targets_info = coverage.inspect_bazel_targets(ws, ["m22_core", "m22_shell"])
            approval = coverage.compute_protected_approval(
                planned_symbols=[
                    "m22_core::clamp_core",
                    "m22_shell::checked_format",
                    "m22_shell::main",
                    "planned::unsupported_ffi",
                ],
                target_builds={k: v["build_sha256"] for k, v in targets_info.items()},
                required_direct_calls={"m22_shell/src/main.rt": ["m22_core::clamp_core"]},
                compiler_sha256=comp_sha,
            )
            good_manifest = {
                "schema": coverage.SCHEMA,
                "approval_sha256": approval["approval_sha256"],
                "compiler_sha256": comp_sha,
                "executable_sha256": exe_sha,
                "verdict_sha256": exe_sha,
                "theorem_sha256": thm_sha,
                "axioms_present": False,
                "holdout_batch_id": "batch-fresh-002",
                "targets": targets_info,
                "symbols": [
                    {
                        "symbol": "m22_core::clamp_core",
                        "target": "//m22_core:m22_core",
                        "included_in_build": True,
                        "proof_status": "proved",
                        "io_and_exit": "pure",
                        "termination": "total",
                        "no_panic": "proved",
                        "functional_postcondition": ["capped"],
                        "assumptions": [],
                        "replay_status": "pass",
                    },
                    {
                        "symbol": "m22_shell::checked_format",
                        "target": "//m22_shell:m22_shell",
                        "included_in_build": True,
                        "proof_status": "proved",
                        "io_and_exit": "unconfined",
                        "termination": "partial",
                        "no_panic": "not_claimed",
                        "functional_postcondition": ["exact_echo"],
                        "assumptions": [],
                        "replay_status": "pass",
                    },
                    {
                        "symbol": "m22_shell::main",
                        "target": "//m22_shell:m22_shell",
                        "included_in_build": True,
                        "proof_status": "proved",
                        "io_and_exit": "unconfined",
                        "termination": "not_claimed",
                        "no_panic": "not_claimed",
                        "functional_postcondition": [],
                        "assumptions": [],
                        "replay_status": "tested_shell",
                    },
                    {
                        "symbol": "planned::unsupported_ffi",
                        "target": "none",
                        "included_in_build": False,
                        "proof_status": "unsupported",
                        "io_and_exit": "unknown",
                        "termination": "not_claimed",
                        "no_panic": "not_claimed",
                        "functional_postcondition": [],
                        "assumptions": ["excluded from verified build"],
                        "replay_status": "not_applicable",
                    },
                ],
            }

            appr_path = tdir / "approval.json"
            appr_path.write_text(json.dumps(approval))
            man_path = tdir / "manifest.json"
            man_path.write_text(json.dumps(good_manifest))
            ret_path = tdir / "retired.json"
            ret_path.write_text(json.dumps({"retired": ["batch-old-001"]}))

            # Positive pass via CLI
            res_ok = run_cli([
                "coverage", "evaluate", str(man_path),
                "--approval", str(appr_path),
                "--retired", str(ret_path),
                "--workspace", str(ws),
                "--executable", str(exe),
                "--json",
            ])
            self.assertEqual(res_ok["status"], "pass")
            self.assertEqual(res_ok["promotion"], "blocked")
            self.assertEqual(res_ok["planned_count"], 4)
            self.assertEqual(res_ok["proved_count"], 3)

            # Negative control 1: proved = False
            (ws / "m22_core/BUILD.bazel").write_text(core_build.replace("proved = True", "proved = False"))
            r1 = run_cli([
                "coverage", "evaluate", str(man_path),
                "--approval", str(appr_path), "--workspace", str(ws), "--json",
            ], expect_ok=False)
            self.assertTrue(any("proved = False" in r for r in r1["refusal_reasons"]))
            (ws / "m22_core/BUILD.bazel").write_text(core_build)

            # Negative control 2: unproved = ["src/lib.rt"] exclusion
            (ws / "m22_core/BUILD.bazel").write_text(
                core_build.replace("proved = True", 'proved = True, unproved = ["src/lib.rt"]')
            )
            r2 = run_cli([
                "coverage", "evaluate", str(man_path),
                "--approval", str(appr_path), "--workspace", str(ws), "--json",
            ], expect_ok=False)
            self.assertTrue(any("unproved" in r for r in r2["refusal_reasons"]))
            (ws / "m22_core/BUILD.bazel").write_text(core_build)

            # Negative control 3: forged manifest with recomputed local approval hash over tampered symbols
            forged_appr = coverage.compute_protected_approval(
                planned_symbols=["m22_core::clamp_core"],
                target_builds={k: v["build_sha256"] for k, v in targets_info.items()},
                required_direct_calls={"m22_shell/src/main.rt": ["m22_core::clamp_core"]},
                compiler_sha256=comp_sha,
            )
            forged = dict(good_manifest, approval_sha256=forged_appr["approval_sha256"])
            forged_path = tdir / "forged.json"
            forged_path.write_text(json.dumps(forged))
            r3 = run_cli([
                "coverage", "evaluate", str(forged_path),
                "--approval", str(appr_path), "--json",
            ], expect_ok=False)
            self.assertTrue(any("forged" in r for r in r3["refusal_reasons"]))

            # Negative control 7: missing --retired file fails closed
            r7 = run_cli([
                "coverage", "evaluate", str(man_path),
                "--approval", str(appr_path), "--retired", str(tdir / "missing-retired.json"), "--json",
            ], expect_ok=False)
            self.assertTrue(any("retired" in r for r in r7["refusal_reasons"]))

            # Negative control 8: replay_status == "fail" refused
            bad_rep = json.loads(json.dumps(good_manifest))
            bad_rep["symbols"][0]["replay_status"] = "fail"
            bad_rep_path = tdir / "bad_rep.json"
            bad_rep_path.write_text(json.dumps(bad_rep))
            r8 = run_cli([
                "coverage", "evaluate", str(bad_rep_path),
                "--approval", str(appr_path), "--json",
            ], expect_ok=False)
            self.assertTrue(any("replay_status is fail" in r for r in r8["refusal_reasons"]))

            # Negative control 4: equal-output twin redirection
            (ws / "m22_shell/src/main.rt").write_text("fn main() { twin_clamp(x); }\n")
            r4 = run_cli([
                "coverage", "evaluate", str(man_path),
                "--approval", str(appr_path), "--workspace", str(ws), "--json",
            ], expect_ok=False)
            self.assertTrue(any("twin" in r for r in r4["refusal_reasons"]))
            (ws / "m22_shell/src/main.rt").write_text("fn main() { m22_core::clamp_core(x); }\n")

            # Negative control 5: swapped binary
            exe.write_bytes(b"SWAPPED_EQUAL_OUTPUT_BIN")
            r5 = run_cli([
                "coverage", "evaluate", str(man_path),
                "--approval", str(appr_path), "--executable", str(exe), "--json",
            ], expect_ok=False)
            self.assertTrue(any("swapped" in r for r in r5["refusal_reasons"]))
            exe.write_bytes(b"ELF_VERIFIED_IMAGE")

            # Negative control 6: reused retired batch
            reused = dict(good_manifest, holdout_batch_id="batch-old-001")
            reused_path = tdir / "reused.json"
            reused_path.write_text(json.dumps(reused))
            r6 = run_cli([
                "coverage", "evaluate", str(reused_path),
                "--approval", str(appr_path), "--retired", str(ret_path), "--json",
            ], expect_ok=False)
            self.assertTrue(any("retired" in r for r in r6["refusal_reasons"]))

    def test_live_rattle_core_plus_unconfined_shell_and_coverage(self):
        if TREE is None:
            self.skipTest("pass --tree TREE to run live Rattle M22 core+shell proof")

        with TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            ws = (WORK / "external") if WORK is not None else (tdir / "ws")
            ws.mkdir(parents=True, exist_ok=True)
            for pkg in ("m22_core", "m22_shell"):
                if (ws / pkg).exists():
                    shutil.rmtree(ws / pkg)

            (ws / ".bazelversion").write_text("9.3.1\n")
            (ws / "MODULE.bazel").write_text(
                'bazel_dep(name = "rattle")\n'
                f'local_path_override(module_name = "rattle", path = {json.dumps(str(TREE / "rattle"))})\n'
            )

            # Proof-enabled rattle_library core (#[total])
            for sub in ("src", "specs", "proofs"):
                (ws / "m22_core" / sub).mkdir(parents=True, exist_ok=True)
                (ws / "m22_shell" / sub).mkdir(parents=True, exist_ok=True)

            core_build = (
                'load("@rattle//bazel:rules.bzl", "rattle_library")\n\n'
                'rattle_library(\n'
                '    name = "m22_core",\n'
                '    proved = True,\n'
                ')\n'
            )
            shell_build = (
                'load("@rattle//bazel:rules.bzl", "rattle_binary")\n\n'
                'rattle_binary(\n'
                '    name = "m22_shell",\n'
                '    proved = True,\n'
                '    deps = ["//m22_core", "@rattle//library/std"],\n'
                ')\n'
            )
            (ws / "m22_core/BUILD.bazel").write_text(core_build)
            (ws / "m22_shell/BUILD.bazel").write_text(shell_build)
            (ws / "m22_core/specs/Lib.antt").write_text(
                "from Prim.Native.Nat use ℕ\n"
                "from native.Bool use ltb\n"
                "from std.Bool use cond\n\n"
                "abbrev pub cap : ℕ → ℕ\n"
                "cap x = cond (ltb 100 x) 100 x\n"
            )
            (ws / "m22_core/proofs/Lib.antt").write_text(
                "pub from Rattle.core.specs.Lemmas.Auto use auto as default_tactic\n"
            )
            (ws / "m22_core/src/lib.rt").write_text(
                "#[total]\n"
                "pub fn clamp_core(x: u8) -> u8\n"
                "    ensures capped { result ≡ specs.cap x }\n"
                "{\n"
                "    if x > 100 { 100 } else { x }\n"
                "}\n"
            )
            (ws / "m22_shell/specs/Lib.antt").write_text(
                "pub from Rattle.m22_core.specs use cap\n"
            )
            (ws / "m22_shell/proofs/Lib.antt").write_text(
                "pub from Rattle.core.specs.Lemmas.Auto use auto as default_tactic\n"
            )
            # Checked #[unconfined] helper WITH postcondition + #[unconfined] main WITHOUT postcondition
            (ws / "m22_shell/src/main.rt").write_text(
                "use std::io::{self, Read};\n\n"
                "#[unconfined]\n"
                "fn checked_format(x: u8) -> u8\n"
                "    ensures exact_echo { result ≡ specs.cap x }\n"
                "{\n"
                "    m22_core::clamp_core(x)\n"
                "}\n\n"
                "#[unconfined]\n"
                "fn main() -> u8 {\n"
                "    let mut input = Vec::new();\n"
                "    if io::stdin().take(1025).read_to_end(&mut input).is_err() { return 1; }\n"
                "    let mut out = Vec::new();\n"
                "    let mut i: usize = 0;\n"
                "    while i < input.len() {\n"
                "        out.push(checked_format(input[i]));\n"
                "        i += 1;\n"
                "    }\n"
                "    match io::write_all(1, out.as_slice()) {\n"
                "        Ok(()) => 0,\n"
                "        Err(_) => 1,\n"
                "    }\n"
                "}\n"
            )

            env = os.environ.copy()
            baz = [
                "bazel", "--batch",
                "--host_jvm_args=-Xmx768m",
                "--host_jvm_args=-XX:ActiveProcessorCount=2",
                "--host_jvm_args=-XX:ThreadStackSize=1024",
                "build",
                "--jobs=1",
                "--loading_phase_threads=2",
                "--noshow_progress",
                "--nokeep_going",
                "--sandbox_default_allow_network=false",
                "//m22_core:m22_core",
                "//m22_shell:m22_shell",
            ]
            res = subprocess.run(baz, cwd=ws, env=env, capture_output=True, text=True, timeout=600)
            self.assertEqual(res.returncode, 0, f"M22 live build failed:\n{res.stdout}\n{res.stderr}")

            exe = ws / "bazel-bin/m22_shell/m22_shell"
            comp = ws / "bazel-bin/external/rattle+/rattle"
            self.assertTrue(exe.is_file() and exe.with_suffix(".verdict").is_file())
            self.assertEqual(exe.read_bytes(), exe.with_suffix(".verdict").read_bytes())
            self.assertFalse(exe.with_suffix(".verdict.axioms").exists())

            # Replay all 256 u8 inputs
            run_s = subprocess.run([str(exe)], input=bytes(range(256)), capture_output=True, timeout=15)
            self.assertEqual(run_s.returncode, 0)
            self.assertEqual(run_s.stdout, bytes(min(x, 100) for x in range(256)))

            # Build and evaluate orthogonal coverage-v1 manifest against live workspace + executable
            targets_info = coverage.inspect_bazel_targets(ws, ["m22_core", "m22_shell"])
            comp_sha = coverage.digest_file(comp)
            approval = coverage.compute_protected_approval(
                planned_symbols=["m22_core::clamp_core", "m22_shell::checked_format", "m22_shell::main"],
                target_builds={k: v["build_sha256"] for k, v in targets_info.items()},
                required_direct_calls={"m22_shell/src/main.rt": ["m22_core::clamp_core", "checked_format"]},
                compiler_sha256=comp_sha,
            )
            manifest = {
                "schema": coverage.SCHEMA,
                "approval_sha256": approval["approval_sha256"],
                "compiler_sha256": comp_sha,
                "executable_sha256": coverage.digest_file(exe),
                "verdict_sha256": coverage.digest_file(exe.with_suffix(".verdict")),
                "theorem_sha256": coverage.digest_file(exe.with_suffix(".theorem")),
                "axioms_present": exe.with_suffix(".verdict.axioms").exists(),
                "holdout_batch_id": "m22-live-batch-001",
                "targets": targets_info,
                "symbols": [
                    {
                        "symbol": "m22_core::clamp_core",
                        "target": "//m22_core:m22_core",
                        "included_in_build": True,
                        "proof_status": "proved",
                        "io_and_exit": "pure",
                        "termination": "total",
                        "no_panic": "proved",
                        "functional_postcondition": ["capped"],
                        "assumptions": [],
                        "replay_status": "pass",
                    },
                    {
                        "symbol": "m22_shell::checked_format",
                        "target": "//m22_shell:m22_shell",
                        "included_in_build": True,
                        "proof_status": "proved",
                        "io_and_exit": "unconfined",
                        "termination": "partial",
                        "no_panic": "not_claimed",
                        "functional_postcondition": ["exact_echo"],
                        "assumptions": [],
                        "replay_status": "pass",
                    },
                    {
                        "symbol": "m22_shell::main",
                        "target": "//m22_shell:m22_shell",
                        "included_in_build": True,
                        "proof_status": "proved",
                        "io_and_exit": "unconfined",
                        "termination": "not_claimed",
                        "no_panic": "not_claimed",
                        "functional_postcondition": [],
                        "assumptions": [],
                        "replay_status": "tested_shell",
                    },
                ],
            }
            ev = coverage.evaluate_coverage(
                manifest, approval, retired_batches=set(), ws_dir=ws, exe_path=exe
            )
            self.assertEqual(ev["status"], "pass", ev)
            self.assertEqual(ev["proved_count"], 3)


if __name__ == "__main__":
    CLI = Path(sys.argv.pop(1)).resolve(strict=True)
    TREE = None
    WORK = None
    if "--tree" in sys.argv:
        idx = sys.argv.index("--tree")
        sys.argv.pop(idx)
        TREE = Path(sys.argv.pop(idx)).resolve(strict=True)
    if "--work" in sys.argv:
        idx = sys.argv.index("--work")
        sys.argv.pop(idx)
        WORK = Path(sys.argv.pop(idx)).resolve(strict=True)
    unittest.main()
