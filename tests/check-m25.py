"""M25 acceptance suite: std-only Rust-to-Rattle dialect porter (`port --app` / `port-app`).

Offline mode: python3 -B tests/check-m25.py CLI
Live Rattle mode: python3 -B tests/check-m25.py CLI --tree TREE [--work WORK]
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

FIXTURE_WITH_SPANS = """\
use std::process::Command;

extern "C" {
    fn foreign_hook();
}

fn helper(x: u8) -> u8 {
    let y = unsafe { x };
    if y > 100 { 100 } else { y }
}

fn spawn_child() {
    let _ = Command::new("true");
}

fn main() {
    let v = helper(150);
    if v != 100 {
        spawn_child();
    }
}
"""


def run_json(cmd, *, expect_ok=True, timeout=60):
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if expect_ok and proc.returncode != 0:
        raise AssertionError(f"command failed ({proc.returncode}): {cmd}\n{proc.stderr}\n{proc.stdout}")
    if not expect_ok and proc.returncode == 0:
        raise AssertionError(f"command unexpectedly succeeded: {cmd}\n{proc.stdout}")
    return json.loads(proc.stdout) if proc.stdout.strip().startswith("{") else proc.stderr


class M25Tests(unittest.TestCase):
    def test_interfaces_exact_span_diagnostics_and_profile_rejections(self):
        reg = run_json([str(CLI), "interfaces", "--json"])
        self.assertEqual(reg["app_port"], "rattle-anything/app-port-v1")

        with TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            # 1. Fixed fixture with known unsupported spans -> exact set match, read-only preserved
            pkg = tdir / "span_pkg"
            (pkg / "src").mkdir(parents=True)
            (pkg / "Cargo.toml").write_text(
                '[package]\nname = "span-pkg"\nversion = "0.1.0"\nedition = "2024"\n'
            )
            (pkg / "src/main.rs").write_text(FIXTURE_WITH_SPANS)
            out_ws = tdir / "out_ws"

            rep = run_json([
                str(CLI), "port", "--app", str(pkg), "--out", str(out_ws), "--crate", "m25_span", "--json",
            ])
            self.assertEqual(rep["schema"], "rattle-anything/app-port-v1")
            self.assertEqual(rep["profile"], "std-only-2024")
            self.assertTrue(rep["read_only_verified"])
            got_spans = {(s["file"], s["line"], s["kind"]) for s in rep["unsupported_spans"]}
            expected_spans = {
                ("src/main.rs", 3, "foreign_ffi"),
                ("src/main.rs", 8, "unsafe"),
                ("src/main.rs", 13, "process_spawn"),
            }
            self.assertEqual(got_spans, expected_spans)
            # Every flagged span has an explicit UNSUPPORTED marker in emitted source
            emitted_main = (out_ws / "m25_span/src/main.rs").read_text()
            self.assertIn("UNSUPPORTED[foreign_ffi@src/main.rs:3]", emitted_main)
            self.assertIn("UNSUPPORTED[unsafe@src/main.rs:8]", emitted_main)
            self.assertIn("UNSUPPORTED[process_spawn@src/main.rs:13]", emitted_main)
            # Original source untouched
            self.assertEqual((pkg / "src/main.rs").read_text(), FIXTURE_WITH_SPANS)

            # 2. Reject external crates.io dependency and build.rs
            ext_pkg = tdir / "ext_pkg"
            (ext_pkg / "src").mkdir(parents=True)
            (ext_pkg / "Cargo.toml").write_text(
                '[package]\nname = "ext"\nversion = "0.1.0"\nedition = "2024"\n[dependencies]\nserde = "1"\n'
            )
            (ext_pkg / "src/main.rs").write_text("fn main() {}\n")
            run_json([str(CLI), "port", "--app", str(ext_pkg), "--out", str(tdir / "o1")], expect_ok=False)

            hook_pkg = tdir / "hook_pkg"
            (hook_pkg / "src").mkdir(parents=True)
            (hook_pkg / "Cargo.toml").write_text(
                '[package]\nname = "hook"\nversion = "0.1.0"\nedition = "2024"\n'
            )
            (hook_pkg / "build.rs").write_text("fn main() {}\n")
            (hook_pkg / "src/main.rs").write_text("fn main() {}\n")
            run_json([str(CLI), "port", "--app", str(hook_pkg), "--out", str(tdir / "o2")], expect_ok=False)

            # Reject target-specific dependencies and custom package.build
            tdep_pkg = tdir / "tdep_pkg"
            (tdep_pkg / "src").mkdir(parents=True)
            (tdep_pkg / "Cargo.toml").write_text(
                '[package]\nname = "td"\nversion = "0.1.0"\nedition = "2024"\n'
                '[target.\'cfg(unix)\'.dependencies]\nlibc = "0.2"\n'
            )
            (tdep_pkg / "src/main.rs").write_text("fn main() {}\n")
            run_json([str(CLI), "port", "--app", str(tdep_pkg), "--out", str(tdir / "o3")], expect_ok=False)

            cbuild_pkg = tdir / "cbuild_pkg"
            (cbuild_pkg / "src").mkdir(parents=True)
            (cbuild_pkg / "Cargo.toml").write_text(
                '[package]\nname = "cb"\nversion = "0.1.0"\nedition = "2024"\nbuild = "custom.rs"\n'
            )
            (cbuild_pkg / "src/main.rs").write_text("fn main() {}\n")
            run_json([str(CLI), "port", "--app", str(cbuild_pkg), "--out", str(tdir / "o4")], expect_ok=False)

            # Reject --out inside source_pkg
            run_json([str(CLI), "port", "--app", str(pkg), "--out", str(pkg / "inside")], expect_ok=False)

            # 3. Frozen M28 target std_cli ports cleanly with 0 unsupported spans
            std_cli = Path(__file__).resolve().parent / "fixtures/std_cli"
            std_out = tdir / "std_out"
            rep_cli = run_json([
                str(CLI), "port", "--app", str(std_cli), "--out", str(std_out), "--crate", "m25_std_cli", "--json",
            ])
            self.assertEqual(rep_cli["unsupported_spans"], [])
            self.assertTrue((std_out / "m25_std_cli/src/core_algo.rs").is_file())
            self.assertTrue((std_out / "m25_std_cli/src/main.rs").is_file())

    def test_live_rattle_completing_flagged_regions_builds_proved_binary(self):
        if TREE is None:
            self.skipTest("pass --tree TREE to run live Rattle M25 dialect port build")

        with TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            pkg = tdir / "span_pkg"
            (pkg / "src").mkdir(parents=True)
            (pkg / "Cargo.toml").write_text(
                '[package]\nname = "span-pkg"\nversion = "0.1.0"\nedition = "2024"\n'
            )
            (pkg / "src/main.rs").write_text(FIXTURE_WITH_SPANS)

            ws = (WORK / "external") if WORK is not None else (tdir / "ws")
            ws.mkdir(parents=True, exist_ok=True)
            if (ws / "m25_span").exists():
                shutil.rmtree(ws / "m25_span")

            rep = run_json([
                str(CLI), "port", "--app", str(pkg), "--out", str(ws), "--crate", "m25_span", "--json",
            ])
            mod = ws / "MODULE.bazel"
            mod.write_text(
                mod.read_text()
                + f'local_path_override(module_name = "rattle", path = {json.dumps(str(TREE / "rattle"))})\n'
            )

            # Complete ONLY the 3 flagged regions (removing extern C, unsafe wrapper, Command::new)
            (ws / "m25_span/src/main.rs").write_text(
                "fn helper(x: u8) -> u8 {\n"
                "    let y = x;\n"
                "    if y > 100 { 100 } else { y }\n"
                "}\n\n"
                "fn main() -> u8 {\n"
                "    let v = helper(150);\n"
                "    if v == 100 { 0 } else { 1 }\n"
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
                "//m25_span:m25_span",
            ]
            b = subprocess.run(baz, cwd=ws, env=env, capture_output=True, text=True, timeout=600)
            self.assertEqual(b.returncode, 0, f"M25 live build failed:\n{b.stdout}\n{b.stderr}")
            exe = ws / "bazel-bin/m25_span/m25_span"
            self.assertEqual(exe.read_bytes(), exe.with_suffix(".verdict").read_bytes())
            self.assertFalse(exe.with_suffix(".verdict.axioms").exists())
            r = subprocess.run([str(exe)], capture_output=True, timeout=15)
            self.assertEqual(r.returncode, 0)
            # Original Rust source remained byte-identical
            self.assertEqual((pkg / "src/main.rs").read_text(), FIXTURE_WITH_SPANS)
            self.assertEqual(len(rep["unsupported_spans"]), 3)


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
