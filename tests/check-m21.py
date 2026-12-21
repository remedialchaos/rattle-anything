"""M21 acceptance suite: multi-unit rattle_library workspaces, composable contracts, and transitive refutation.

Offline mode: python3 -B tests/check-m21.py CLI
Live Rattle mode: python3 -B tests/check-m21.py CLI --tree TREE [--work WORK]
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

CHAIN_LIB_RS = """\
pub fn step_a(x: u8) -> u8 {
    if x > 100 { 100 } else { x }
}

pub fn step_b(x: u8) -> u8 {
    step_a(x) + 1
}

pub fn step_c(x: u8) -> u8 {
    step_b(x)
}
"""

CYCLE_LIB_RS = """\
pub fn a(x: u8) -> u8 {
    if x == 0 { 0 } else { b(x - 1) }
}

pub fn b(x: u8) -> u8 {
    a(x)
}
"""

UNRESOLVED_LIB_RS = """\
pub fn leaf(x: u8) -> u8 {
    x
}

pub fn root(x: u8) -> u8 {
    println!("{}", x);
    leaf(x)
}
"""


def run_json(cmd, *, cwd=None, timeout=60):
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        raise AssertionError(f"command failed ({proc.returncode}): {cmd}\n{proc.stderr}\n{proc.stdout}")
    return json.loads(proc.stdout)


def write_pkg(root: Path, lib_rs: str):
    (root / "src").mkdir(parents=True, exist_ok=True)
    (root / "Cargo.toml").write_text(
        '[package]\nname = "chain"\nversion = "0.1.0"\nedition = "2024"\n'
    )
    (root / "src/lib.rs").write_text(lib_rs)


class M21Tests(unittest.TestCase):
    def test_interfaces_and_offline_module_emit_and_rejections(self):
        reg = run_json([str(CLI), "interfaces", "--json"])
        self.assertEqual(reg["module_workspace"], "rattle-anything/module-ws-v1")

        with TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            good = tdir / "good"
            write_pkg(good, CHAIN_LIB_RS)

            emitted = run_json([
                str(CLI), "__scaffold-module-emit", str(good),
                "--root", "chain::step_c", "--prefix", "m21_",
            ])
            self.assertEqual(emitted["schema"], "rattle-anything/module-ws-v1")
            self.assertEqual(
                emitted["build_order"],
                ["//m21_step_a:m21_step_a", "//m21_step_b:m21_step_b", "//m21_step_c:m21_step_c"],
            )
            files = emitted["files"]
            self.assertIn("m21_step_a/BUILD.bazel", files)
            self.assertIn("m21_step_b/BUILD.bazel", files)
            self.assertIn("m21_step_c/BUILD.bazel", files)
            self.assertIn("m21_step_c_refute/BUILD.bazel", files)
            self.assertIn('"//m21_step_a"', files["m21_step_b/BUILD.bazel"])
            self.assertIn('"//m21_step_b"', files["m21_step_c/BUILD.bazel"])
            self.assertNotIn('"//m21_step_a"', files["m21_step_c/BUILD.bazel"])

            # Materialize and verify approval digest, then mutate an import and verify refusal
            ws = tdir / "ws"
            for rel, content in files.items():
                p = ws / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content)
            ok_appr = run_json([
                str(CLI), "__scaffold-module-verify-approval", str(ws),
                "--approval", emitted["approval_sha256"],
            ])
            self.assertEqual(ok_appr["status"], "ok")

            # Mutate an import in B's specs -> old approval MUST fail
            (ws / "m21_step_b/specs/Lib.antt").write_text(
                files["m21_step_b/specs/Lib.antt"] + "-- changed import\n"
            )
            bad_appr = subprocess.run(
                [
                    str(CLI), "__scaffold-module-verify-approval", str(ws),
                    "--approval", emitted["approval_sha256"],
                ],
                capture_output=True, text=True, timeout=15,
            )
            self.assertNotEqual(bad_appr.returncode, 0)
            self.assertIn("approval invalidated", bad_appr.stderr)

            # Restore and verify extra file / symlink refusal
            (ws / "m21_step_b/specs/Lib.antt").write_text(files["m21_step_b/specs/Lib.antt"])
            (ws / "extra.bzl").write_text("# injected\n")
            bad_extra = subprocess.run(
                [
                    str(CLI), "__scaffold-module-verify-approval", str(ws),
                    "--approval", emitted["approval_sha256"],
                ],
                capture_output=True, text=True, timeout=15,
            )
            self.assertNotEqual(bad_extra.returncode, 0)
            (ws / "extra.bzl").unlink()
            os.symlink(ws / "MODULE.bazel", ws / "evil_link")
            bad_link = subprocess.run(
                [
                    str(CLI), "__scaffold-module-verify-approval", str(ws),
                    "--approval", emitted["approval_sha256"],
                ],
                capture_output=True, text=True, timeout=15,
            )
            self.assertNotEqual(bad_link.returncode, 0)
            self.assertIn("symlink", bad_link.stderr)
            (ws / "evil_link").unlink()

            # Reject cross-target cycles
            cyc = tdir / "cyc"
            write_pkg(cyc, CYCLE_LIB_RS)
            res_c = subprocess.run(
                [str(CLI), "__scaffold-module-emit", str(cyc), "--root", "chain::a"],
                capture_output=True, text=True, timeout=15,
            )
            self.assertNotEqual(res_c.returncode, 0)
            self.assertIn("cycle", res_c.stderr)

            # Reject unresolved edges
            unres = tdir / "unres"
            write_pkg(unres, UNRESOLVED_LIB_RS)
            res_u = subprocess.run(
                [str(CLI), "__scaffold-module-emit", str(unres), "--root", "chain::root"],
                capture_output=True, text=True, timeout=15,
            )
            self.assertNotEqual(res_u.returncode, 0)

    def test_live_rattle_chain_modular_weakening_and_replay(self):
        if TREE is None:
            self.skipTest("pass --tree TREE to run live Rattle M21 modular proof checks")

        with TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            good = tdir / "good"
            write_pkg(good, CHAIN_LIB_RS)
            emitted = run_json([
                str(CLI), "__scaffold-module-emit", str(good),
                "--root", "chain::step_c", "--prefix", "m21_",
            ])

            ws = (WORK / "external") if WORK is not None else (tdir / "ws")
            ws.mkdir(parents=True, exist_ok=True)
            for pkg in ("m21_step_a", "m21_step_b", "m21_step_c", "m21_step_c_refute"):
                if (ws / pkg).exists():
                    shutil.rmtree(ws / pkg)

            for rel, content in emitted["files"].items():
                p = ws / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                if rel == "MODULE.bazel":
                    content += f'local_path_override(module_name = "rattle", path = {json.dumps(str(TREE / "rattle"))})\n'
                p.write_text(content)

            # Fill in modular specs, bodies, and multi-package transitive refuter
            (ws / "m21_step_a/specs/Lib.antt").write_text(
                "from Prim.Native.Nat use ℕ\n"
                "from native.Bool use ltb\n"
                "from std.Bool use cond\n\n"
                "abbrev pub cap : ℕ → ℕ\n"
                "cap x = cond (ltb 100 x) 100 x\n"
            )
            (ws / "m21_step_a/src/lib.rt").write_text(
                "#[total]\n"
                "pub fn step_a(x: u8) -> u8\n"
                "    ensures capped { result ≡ specs.cap x }\n"
                "{\n"
                "    if x > 100 { 100 } else { x }\n"
                "}\n"
            )
            (ws / "m21_step_b/specs/Lib.antt").write_text(
                "pub from Rattle.m21_step_a.specs use cap\n"
            )
            (ws / "m21_step_b/src/lib.rt").write_text(
                "#[total]\n"
                "pub fn step_b(x: u8) -> u8\n"
                "    ensures shifted { result ≡ specs.cap x + 1 }\n"
                "{\n"
                "    m21_step_a::step_a(x) + 1\n"
                "}\n"
            )
            (ws / "m21_step_c/specs/Lib.antt").write_text(
                "pub from Rattle.m21_step_b.specs use cap\n"
            )
            (ws / "m21_step_c/src/main.rt").write_text(
                "use std::io::{self, Read};\n\n"
                "#[total]\n"
                "pub fn step_c(x: u8) -> u8\n"
                "    ensures consumer { result ≡ specs.cap x + 1 }\n"
                "{\n"
                "    m21_step_b::step_b(x)\n"
                "}\n\n"
                "#[unconfined]\n"
                "fn main() -> u8 {\n"
                "    let mut input = Vec::new();\n"
                "    if io::stdin().take(1025).read_to_end(&mut input).is_err() { return 1; }\n"
                "    let mut out = Vec::new();\n"
                "    let mut i: usize = 0;\n"
                "    while i < input.len() {\n"
                "        out.push(step_c(input[i]));\n"
                "        i += 1;\n"
                "    }\n"
                "    match io::write_all(1, out.as_slice()) {\n"
                "        Ok(()) => 0,\n"
                "        Err(_) => 1,\n"
                "    }\n"
                "}\n"
            )
            (ws / "m21_step_c_refute/specs/Lib.antt").write_text(
                "pub from Rattle.m21_step_b.specs use cap\n"
            )
            (ws / "m21_step_c_refute/src/lib.rt").write_text(
                "#[total]\n"
                "pub fn refute_wrong_output(x: u8) -> u8\n"
                "    requires arg_0 { x ≡ 200 }\n"
                "    ensures contradiction { (result ≡ specs.cap x + 1) → ⊥ }\n"
                "{\n"
                "    102\n"
                "}\n"
            )

            env = os.environ.copy()

            def bazel_build(*targets):
                cmd = [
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
                    *targets,
                ]
                return subprocess.run(cmd, cwd=ws, env=env, capture_output=True, text=True, timeout=600)

            # 1. Good C -> B -> A chain + transitive refuter all prove cleanly
            r_good = bazel_build(
                "//m21_step_a:m21_step_a",
                "//m21_step_b:m21_step_b",
                "//m21_step_c:m21_step_c",
                "//m21_step_c_refute:m21_step_c_refute",
            )
            self.assertEqual(r_good.returncode, 0, f"good chain failed:\n{r_good.stdout}\n{r_good.stderr}")
            exe = ws / "bazel-bin/m21_step_c/m21_step_c"
            self.assertEqual(exe.read_bytes(), exe.with_suffix(".verdict").read_bytes())
            self.assertFalse(exe.with_suffix(".verdict.axioms").exists())

            # Replay all 256 u8 inputs
            all_inputs = bytes(range(256))
            expected_out = bytes(min(x, 100) + 1 for x in range(256))
            run_c = subprocess.run([str(exe)], input=all_inputs, capture_output=True, timeout=15)
            self.assertEqual(run_c.returncode, 0)
            self.assertEqual(run_c.stdout, expected_out)

            # 2. Isolated diagnostic build #1: weaken ONLY A's ensures -> A still proves, B fails at returns-clause-shifted!
            a_lib = ws / "m21_step_a/src/lib.rt"
            orig_a = a_lib.read_text()
            try:
                a_lib.write_text(
                    "#[total]\n"
                    "pub fn step_a(x: u8) -> u8\n"
                    "    ensures capped { result ≤ 100 }\n"
                    "{\n"
                    "    if x > 100 { 100 } else { x }\n"
                    "}\n"
                )
                r_a_ok = bazel_build("//m21_step_a:m21_step_a")
                self.assertEqual(r_a_ok.returncode, 0, f"weakened A must still prove:\n{r_a_ok.stderr}")
                r_b_fail = bazel_build("//m21_step_b:m21_step_b")
                self.assertNotEqual(r_b_fail.returncode, 0, "B must fail when A's ensures is weakened")
                self.assertIn("returns-clause-shifted", r_b_fail.stdout + "\n" + r_b_fail.stderr)
            finally:
                a_lib.write_text(orig_a)

            # 3. Isolated diagnostic build #2: weaken ONLY B's ensures -> B still proves, C fails at returns-clause-consumer!
            b_lib = ws / "m21_step_b/src/lib.rt"
            orig_b = b_lib.read_text()
            try:
                b_lib.write_text(
                    "#[total]\n"
                    "pub fn step_b(x: u8) -> u8\n"
                    "    ensures shifted { result ≤ 101 }\n"
                    "{\n"
                    "    m21_step_a::step_a(x) + 1\n"
                    "}\n"
                )
                r_b_ok = bazel_build("//m21_step_b:m21_step_b")
                self.assertEqual(r_b_ok.returncode, 0, f"weakened B must still prove:\n{r_b_ok.stderr}")
                r_c_fail = bazel_build("//m21_step_c:m21_step_c")
                self.assertNotEqual(r_c_fail.returncode, 0, "C must fail when B's ensures is weakened")
                self.assertIn("returns-clause-consumer", r_c_fail.stdout + "\n" + r_c_fail.stderr)
            finally:
                b_lib.write_text(orig_b)

            # 4. Restore and replay cleanly
            r_restored = bazel_build("//m21_step_c:m21_step_c")
            self.assertEqual(r_restored.returncode, 0, f"restored C failed:\n{r_restored.stderr}")
            run_c2 = subprocess.run([str(exe)], input=all_inputs, capture_output=True, timeout=15)
            self.assertEqual(run_c2.returncode, 0)
            self.assertEqual(run_c2.stdout, expected_out)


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
