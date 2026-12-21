"""M27 acceptance suite: incremental whole-app verification and clean release reproduction (`rattle-anything/verify-app-v1`)."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


def run_cli(args, *, expect_ok=True, timeout=60):
    proc = subprocess.run([str(CLI), *args], capture_output=True, text=True, timeout=timeout)
    if expect_ok and proc.returncode != 0:
        raise AssertionError(f"CLI failed ({proc.returncode}): {args}\n{proc.stderr}\n{proc.stdout}")
    if not expect_ok and proc.returncode == 0:
        raise AssertionError(f"CLI unexpectedly succeeded: {args}\n{proc.stdout}")
    return json.loads(proc.stdout) if proc.stdout.strip().startswith("{") else proc.stderr


def sample_map() -> dict:
    return {
        "schema": "rattle-anything/verify-app-v1",
        "packages": {
            "//m27_core": {
                "units": ["core::clamp_core"],
                "deps": [],
                "contract_files": ["m27_core/src/spec.antt"],
                "body_files": ["m27_core/src/lib.rt"],
                "proof_files": ["m27_core/src/proof.antt"],
                "lemma_files": ["m27_core/src/lemma.antt"],
                "is_binary": False,
            },
            "//m27_sib": {
                "units": ["sib::sib_double"],
                "deps": [],
                "contract_files": ["m27_sib/src/spec.antt"],
                "body_files": ["m27_sib/src/lib.rt"],
                "proof_files": [],
                "lemma_files": [],
                "is_binary": False,
            },
            "//m27_app": {
                "units": ["app::main"],
                "deps": ["//m27_core", "//m27_sib"],
                "contract_files": [],
                "body_files": ["m27_app/src/main.rt"],
                "proof_files": [],
                "lemma_files": [],
                "is_binary": True,
            },
        },
        "config_files": ["MODULE.bazel", "policy.json"],
    }


class M27Tests(unittest.TestCase):
    def test_m27_impact_exec_parse_and_reproduce_offline(self):
        reg = run_cli(["interfaces", "--json"])
        self.assertEqual(reg["verify_app"], "rattle-anything/verify-app-v1")

        with TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            map_p = tdir / "map.json"
            map_p.write_text(json.dumps(sample_map()))

            def check_impact(changes: dict, expect_ok=True):
                cp = tdir / "changes.json"
                cp.write_text(json.dumps({"schema": "rattle-anything/verify-app-v1", **changes}))
                return run_cli(["verify-app", "impact", "--map", str(map_p), "--changes", str(cp), "--json"], expect_ok=expect_ok)

            # 1. Private body edit: impacts edited crate + binary verdict only, NOT unrelated sibling
            r_body = check_impact({"changed_files": ["m27_core/src/lib.rt"]})
            self.assertEqual(r_body["edit_kind"], "private_body")
            self.assertFalse(r_body["widened"])
            self.assertEqual(set(r_body["impacted_packages"]), {"//m27_core", "//m27_app"})
            self.assertEqual(r_body["unrelated_packages"], ["//m27_sib"])

            # 2. Exported contract edit: propagates to dependents, NOT unrelated sibling
            r_con = check_impact({"changed_files": ["m27_core/src/spec.antt"]})
            self.assertEqual(r_con["edit_kind"], "exported_contract")
            self.assertFalse(r_con["widened"])
            self.assertEqual(set(r_con["impacted_packages"]), {"//m27_core", "//m27_app"})
            self.assertEqual(r_con["unrelated_packages"], ["//m27_sib"])

            # 3. Rattle-only lemma edit
            r_lem = check_impact({"changed_files": ["m27_core/src/lemma.antt"]})
            self.assertEqual(r_lem["edit_kind"], "rattle_lemma")
            self.assertFalse(r_lem["widened"])
            self.assertEqual(r_lem["unrelated_packages"], ["//m27_sib"])

            # 3b. Mixed multi-file edit (contract in core + body in sibling) MUST union both impacted sets
            r_mix = check_impact({"changed_files": ["m27_core/src/spec.antt", "m27_sib/src/lib.rt"]})
            self.assertEqual(r_mix["edit_kind"], "exported_contract")
            self.assertEqual(set(r_mix["impacted_packages"]), {"//m27_core", "//m27_sib", "//m27_app"})
            self.assertEqual(r_mix["unrelated_packages"], [])

            # 4. Unknown / config edit widens conservatively to all packages
            r_cfg = check_impact({"changed_files": ["MODULE.bazel"]})
            self.assertEqual(r_cfg["edit_kind"], "unknown_or_config")
            self.assertTrue(r_cfg["widened"])
            self.assertEqual(set(r_cfg["impacted_packages"]), {"//m27_core", "//m27_sib", "//m27_app"})
            self.assertEqual(r_cfg["unrelated_packages"], [])

            # 5. Deletion, rename, and omitted dependency fail closed (cannot retain coverage)
            for field in ("deleted_units", "renamed_units", "omitted_deps"):
                r_bad = check_impact({field: ["core::clamp_core"]}, expect_ok=False)
                self.assertFalse(r_bad["coverage_retained"])
                self.assertEqual(r_bad["status"], "fail")

            # 6. Bazel execution log parsing vs aquery + stale-output failure refusal
            exec_log = tdir / "exec.json"
            exec_log.write_text(
                json.dumps({"targetLabel": "//m27_core:m27_core", "mnemonic": "RattleCompile", "runner": "linux-sandbox", "listedOutputs": ["m27_core.tests.theorem"]}) + "\n" +
                json.dumps({"targetLabel": "//m27_app:m27_app", "mnemonic": "RattleVerdict", "runner": "linux-sandbox", "listedOutputs": ["m27_app.verdict"]}) + "\n"
            )
            aq = tdir / "aquery.txt"
            aq.write_text("action 'RattleCompile //m27_core'\naction 'RattleCompile //m27_sib'\n")
            exe = tdir / "app"
            ver = tdir / "app.verdict"
            exe.write_bytes(b"\x7fELF-m27-dummy")
            ver.write_bytes(b"\x7fELF-m27-dummy")

            r_ok = run_cli([
                "verify-app", "parse-exec",
                "--exec-log", str(exec_log),
                "--target-pkg", "//m27_core",
                "--unrelated-pkg", "//m27_sib",
                "--aquery", str(aq),
                "--build-exit", "0",
                "--prev-proved", "2", "--curr-proved", "2",
                "--curr-exe", str(exe), "--curr-verdict", str(ver),
                "--assert-target-executed", "--assert-zero-unrelated", "--json",
            ])
            self.assertEqual(r_ok["status"], "pass")
            self.assertFalse(r_ok["aquery_is_authoritative"])
            self.assertEqual(r_ok["aquery_planned_actions"], 2)
            self.assertEqual(r_ok["target_theorem_executions"], 1)
            self.assertEqual(r_ok["unrelated_theorem_executions"], 0)
            self.assertEqual(r_ok["verdict_executions"], 1)

            # Stale outputs on failed build (build_exit=1) and coverage regression cannot retain coverage
            r_stale = run_cli([
                "verify-app", "parse-exec",
                "--exec-log", str(exec_log),
                "--target-pkg", "//m27_core",
                "--unrelated-pkg", "//m27_sib",
                "--build-exit", "1",
                "--curr-exe", str(exe), "--curr-verdict", str(ver), "--json",
            ], expect_ok=False)
            self.assertFalse(r_stale["coverage_retained"])

            r_reg = run_cli([
                "verify-app", "parse-exec",
                "--exec-log", str(exec_log),
                "--target-pkg", "//m27_core",
                "--unrelated-pkg", "//m27_sib",
                "--build-exit", "0",
                "--prev-proved", "3", "--curr-proved", "2", "--json",
            ], expect_ok=False)
            self.assertFalse(r_reg["coverage_retained"])

            # Symlinked artifact refused
            sym_exe = tdir / "sym_app"
            sym_exe.symlink_to(exe)
            run_cli([
                "verify-app", "reproduce",
                "--warm-exe", str(sym_exe), "--warm-verdict", str(ver),
                "--clean-exe", str(exe), "--clean-verdict", str(ver),
                "--warm-attempt", "a1", "--clean-attempt", "a2",
                "--warm-batch", "b1", "--clean-batch", "b2", "--json",
            ], expect_ok=False)

            # 7. Clean-root reproduction: matching bytes + distinct attempts + fresh batches pass
            clean_exe = tdir / "clean_app"
            clean_ver = tdir / "clean_app.verdict"
            shutil.copyfile(exe, clean_exe)
            shutil.copyfile(ver, clean_ver)
            ret = tdir / "retired.json"
            ret.write_text(json.dumps({"retired": ["batch-old-001"]}))

            r_rep = run_cli([
                "verify-app", "reproduce",
                "--warm-exe", str(exe), "--warm-verdict", str(ver),
                "--clean-exe", str(clean_exe), "--clean-verdict", str(clean_ver),
                "--warm-attempt", "att-warm-1", "--clean-attempt", "att-clean-2",
                "--warm-batch", "batch-warm-1", "--clean-batch", "batch-clean-2",
                "--retired", str(ret), "--json",
            ])
            self.assertTrue(r_rep["reproduced"])

            # Reused attempt ID refused
            run_cli([
                "verify-app", "reproduce",
                "--warm-exe", str(exe), "--warm-verdict", str(ver),
                "--clean-exe", str(clean_exe), "--clean-verdict", str(clean_ver),
                "--warm-attempt", "same-att", "--clean-attempt", "same-att",
                "--warm-batch", "b1", "--clean-batch", "b2", "--json",
            ], expect_ok=False)

            # Retired batch ID (including whitespace-padded) and 0-byte artifact refused
            run_cli([
                "verify-app", "reproduce",
                "--warm-exe", str(exe), "--warm-verdict", str(ver),
                "--clean-exe", str(clean_exe), "--clean-verdict", str(clean_ver),
                "--warm-attempt", "a1", "--clean-attempt", "a2",
                "--warm-batch", "b1", "--clean-batch", "batch-old-001 ",
                "--retired", str(ret), "--json",
            ], expect_ok=False)

            zero_f = tdir / "zero_app"
            zero_f.write_bytes(b"")
            run_cli([
                "verify-app", "reproduce",
                "--warm-exe", str(zero_f), "--warm-verdict", str(zero_f),
                "--clean-exe", str(zero_f), "--clean-verdict", str(zero_f),
                "--warm-attempt", "a1", "--clean-attempt", "a2",
                "--warm-batch", "b1", "--clean-batch", "b2", "--json",
            ], expect_ok=False)

            # Mismatched clean executable bytes refused
            clean_exe.write_bytes(b"\x7fELF-different")
            clean_ver.write_bytes(b"\x7fELF-different")
            run_cli([
                "verify-app", "reproduce",
                "--warm-exe", str(exe), "--warm-verdict", str(ver),
                "--clean-exe", str(clean_exe), "--clean-verdict", str(clean_ver),
                "--warm-attempt", "a1", "--clean-attempt", "a2",
                "--warm-batch", "b1", "--clean-batch", "b2", "--json",
            ], expect_ok=False)

    def test_m27_live_incremental_and_clean_reproduction(self):
        if TREE is None or WORK is None:
            self.skipTest("pass --tree and --work for live Rattle M27 proof")
        ext = WORK / "external"
        core_dir = ext / "m27_core"
        sib_dir = ext / "m27_sib"
        app_dir = ext / "m27_app"
        for d in (core_dir, sib_dir, app_dir):
            if d.exists():
                shutil.rmtree(d)
            (d / "src").mkdir(parents=True)
            (d / "proofs").mkdir(parents=True)
            (d / "proofs/Lib.antt").write_text(
                "from RattleGenerated.Prelude use ThisTarget\n"
                "mod proofs ⦃this_target : ThisTarget⦄ where\n"
                "pub from Rattle.core.specs.Lemmas.Auto use auto as default_tactic\n"
            )

        (core_dir / "BUILD.bazel").write_text(
            'load("@rattle//bazel:rules.bzl", "rattle_library")\n\n'
            'rattle_library(\n'
            '    name = "m27_core",\n'
            '    proved = True,\n'
            '    visibility = ["//visibility:public"],\n'
            ')\n'
        )
        core_v1 = (
            "#[total]\n"
            "pub fn clamp_core(x: u8) -> u8\n"
            "    ensures bounded { result ≤ 100 }\n"
            "{\n"
            "    if x > 100u8 { 100u8 } else { x }\n"
            "}\n"
        )
        (core_dir / "src/lib.rt").write_text(core_v1)

        (sib_dir / "BUILD.bazel").write_text(
            'load("@rattle//bazel:rules.bzl", "rattle_library")\n\n'
            'rattle_library(\n'
            '    name = "m27_sib",\n'
            '    proved = True,\n'
            '    visibility = ["//visibility:public"],\n'
            ')\n'
        )
        (sib_dir / "src/lib.rt").write_text(
            "#[total]\n"
            "pub fn sib_id(x: u8) -> u8\n"
            "    ensures exact { result ≡ x }\n"
            "{\n"
            "    x\n"
            "}\n"
        )

        (app_dir / "BUILD.bazel").write_text(
            'load("@rattle//bazel:rules.bzl", "rattle_binary")\n\n'
            'rattle_binary(\n'
            '    name = "m27_app",\n'
            '    proved = True,\n'
            '    deps = ["//m27_core", "//m27_sib", "@rattle//library/std"],\n'
            ')\n'
        )
        (app_dir / "src/main.rt").write_text(
            "#[unconfined]\n"
            "fn main() {\n"
            "    let a = m27_core::clamp_core(150u8);\n"
            "    let b = m27_sib::sib_id(a);\n"
            "    let out: [u8; 1] = [b];\n"
            "    let _ = std::io::write_all(1u32, out.as_slice());\n"
            "}\n"
        )

        def run_bazel(bargs, check=True):
            proc = subprocess.run(
                ["bazel", *bargs],
                cwd=ext, capture_output=True, text=True, timeout=600,
            )
            if check and proc.returncode != 0:
                raise AssertionError(f"bazel {bargs} failed ({proc.returncode}):\n{proc.stderr}\n{proc.stdout}")
            return proc

        with TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            # 1. Warm baseline build
            run_bazel(["build", "//m27_app:m27_app"])
            exe_p = ext / "bazel-bin/m27_app/m27_app"
            ver_p = ext / "bazel-bin/m27_app/m27_app.verdict"
            baseline_exe = tdir / "baseline_exe"
            baseline_ver = tdir / "baseline_ver"
            shutil.copyfile(exe_p, baseline_exe)
            shutil.copyfile(ver_p, baseline_ver)
            self.assertEqual(baseline_exe.read_bytes(), baseline_ver.read_bytes())

            # 2. Private body edit to m27_core (same contract): m27_core executes, m27_sib executes 0!
            (core_dir / "src/lib.rt").write_text(
                "#[total]\n"
                "pub fn clamp_core(x: u8) -> u8\n"
                "    ensures bounded { result ≤ 100 }\n"
                "{\n"
                "    if x >= 100u8 { 100u8 } else { x }\n"
                "}\n"
            )
            exec_log = tdir / "priv_exec.json"
            aq_out = run_bazel(["aquery", "//m27_app:m27_app"]).stdout
            aq_p = tdir / "aquery.txt"
            aq_p.write_text(aq_out)
            run_bazel(["build", f"--execution_log_json_file={exec_log}", "//m27_app:m27_app"])

            rep = run_cli([
                "verify-app", "parse-exec",
                "--exec-log", str(exec_log),
                "--target-pkg", "//m27_core",
                "--unrelated-pkg", "//m27_sib",
                "--aquery", str(aq_p),
                "--build-exit", "0",
                "--prev-proved", "2", "--curr-proved", "2",
                "--curr-exe", str(exe_p), "--curr-verdict", str(ver_p),
                "--assert-target-executed", "--assert-zero-unrelated", "--json",
            ])
            self.assertEqual(rep["status"], "pass")
            self.assertGreater(rep["target_theorem_executions"], 0)
            self.assertEqual(rep["unrelated_theorem_executions"], 0)
            self.assertGreater(rep["verdict_executions"], 0)

            # 3. Stale-output failed build cannot retain coverage
            (core_dir / "src/lib.rt").write_text(
                "#[total]\n"
                "pub fn clamp_core(x: u8) -> u8\n"
                "    ensures bounded { result ≤ 100 }\n"
                "{\n"
                "    x\n"
                "}\n"
            )
            fail_log = tdir / "fail_exec.json"
            fail_proc = run_bazel(
                ["build", f"--execution_log_json_file={fail_log}", "//m27_app:m27_app"],
                check=False,
            )
            self.assertNotEqual(fail_proc.returncode, 0)
            # Even though stale exe_p/ver_p still exist in bazel-bin, parse-exec MUST fail closed!
            self.assertTrue(exe_p.is_file() and ver_p.is_file())
            rep_fail = run_cli([
                "verify-app", "parse-exec",
                "--exec-log", str(fail_log),
                "--target-pkg", "//m27_core",
                "--unrelated-pkg", "//m27_sib",
                "--build-exit", str(fail_proc.returncode),
                "--curr-exe", str(exe_p), "--curr-verdict", str(ver_p), "--json",
            ], expect_ok=False)
            self.assertFalse(rep_fail["coverage_retained"])

            # 4. Restore frozen core_v1, rebuild cleanly, and verify byte-identical reproduction
            (core_dir / "src/lib.rt").write_text(core_v1)
            run_bazel(["build", "//m27_app:m27_app"])
            repro_exe = tdir / "repro_exe"
            repro_ver = tdir / "repro_ver"
            shutil.copyfile(exe_p, repro_exe)
            shutil.copyfile(ver_p, repro_ver)

            r_repro = run_cli([
                "verify-app", "reproduce",
                "--warm-exe", str(baseline_exe), "--warm-verdict", str(baseline_ver),
                "--clean-exe", str(repro_exe), "--clean-verdict", str(repro_ver),
                "--warm-attempt", "m27-warm-001", "--clean-attempt", "m27-clean-002",
                "--warm-batch", "m27-batch-001", "--clean-batch", "m27-batch-002", "--json",
            ])
            self.assertTrue(r_repro["reproduced"])
            self.assertEqual(r_repro["exe_sha256"], r_repro["verdict_sha256"])


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("cli", type=Path)
    p.add_argument("--tree", type=Path, default=None)
    p.add_argument("--work", type=Path, default=None)
    ns, rest = p.parse_known_args()
    CLI = ns.cli.resolve()
    TREE = ns.tree.resolve() if ns.tree else None
    WORK = ns.work.resolve() if ns.work else None
    unittest.main(argv=[sys.argv[0], *rest])
