"""M28 acceptance suite: end-to-end std-only Rust CLI rebuild pilot (`tests/fixtures/std_cli` -> standalone native Rattle binary)."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import unittest


def run_cli(args, *, expect_ok=True, timeout=60):
    proc = subprocess.run([str(CLI), *args], capture_output=True, text=True, timeout=timeout)
    if expect_ok and proc.returncode != 0:
        raise AssertionError(f"CLI failed ({proc.returncode}): {args}\n{proc.stderr}\n{proc.stdout}")
    if not expect_ok and proc.returncode == 0:
        raise AssertionError(f"CLI unexpectedly succeeded: {args}\n{proc.stdout}")
    return json.loads(proc.stdout) if proc.stdout.strip().startswith("{") else proc.stderr


def build_rust_std_cli(src_dir: Path, target_dir: Path) -> Path:
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    subprocess.run(
        ["cargo", "build", "--offline", "--quiet"],
        cwd=src_dir, env=env, check=True, timeout=120,
    )
    exe = target_dir / "debug/std-cli-pilot"
    assert exe.is_file()
    return exe


def make_m28_cases(batch_id: str, extra: bool = False) -> dict:
    cases = [
        {"id": "clamp_empty", "class": "default_clamp_empty", "argv": [], "stdin_hex": ""},
        {"id": "clamp_mixed", "class": "default_clamp_mixed_bytes", "argv": [], "stdin_hex": bytes([0, 50, 100, 101, 255]).hex()},
        {"id": "custom_cap_0", "class": "custom_cap_zero_and_255", "argv": ["--cap", "0"], "stdin_hex": bytes([0, 1, 200]).hex()},
        {"id": "custom_cap_255", "class": "custom_cap_zero_and_255", "argv": ["--cap", "255"], "stdin_hex": bytes([0, 128, 255]).hex()},
        {"id": "count_mode", "class": "count_mode_above_cap", "argv": ["--count", "--cap", "50"], "stdin_hex": bytes([10, 50, 51, 255]).hex()},
        {"id": "file_out", "class": "file_output_and_retained_state", "argv": ["--out", "state.bin", "--cap", "80"], "stdin_hex": bytes([10, 90, 200]).hex()},
        {"id": "invalid_flag", "class": "invalid_flag_exit_2", "argv": ["--bogus"], "stdin_hex": ""},
        {"id": "invalid_cap", "class": "invalid_cap_exit_2", "argv": ["--cap", "999"], "stdin_hex": ""},
        {"id": "missing_arg", "class": "missing_arg_exit_2", "argv": ["--cap"], "stdin_hex": ""},
    ]
    if extra:
        cases.extend([
            {"id": "holdout_all_256", "class": "default_clamp_mixed_bytes", "argv": ["--cap", "127"], "stdin_hex": bytes(range(256)).hex()},
            {"id": "holdout_count_0", "class": "count_mode_above_cap", "argv": ["--count", "--cap", "0"], "stdin_hex": bytes([0, 0, 1, 2, 0]).hex()},
            {"id": "holdout_out_count", "class": "file_output_and_retained_state", "argv": ["--count", "--cap", "10", "--out", "cnt.txt"], "stdin_hex": bytes([5, 10, 11, 250]).hex()},
        ])
    return {
        "schema": "rattle-anything/app-replay-v1",
        "batch_id": batch_id,
        "cases": cases,
    }


M28_CORE_RT = """\
#[total]
pub fn clamp_byte(b: u8, cap: u8) -> u8
    ensures bounded { result ≤ cap }
{
    if b > cap { cap } else { b }
}

#[partial]
pub fn clamp_bytes(input: &[u8], cap: u8) -> Vec<u8>
{
    let mut out: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    while i < input.len() {
        out.push(clamp_byte(input[i], cap));
        i = i + 1;
    }
    out
}

#[partial]
pub fn count_above(input: &[u8], cap: u8) -> usize
{
    let mut count: usize = 0;
    let mut i: usize = 0;
    while i < input.len() {
        if input[i] > cap && count < input.len() {
            count = count + 1;
        }
        i = i + 1;
    }
    count
}
"""

M28_CLI_RT = """\
#[partial]
fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i: usize = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i = i + 1;
    }
    true
}

#[partial]
fn parse_u8_bytes(bytes: &[u8]) -> Option<u8> {
    if bytes.len() == 0 || bytes.len() > 3 {
        return None;
    }
    let mut val: u16 = 0;
    let mut i: usize = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b < 48u8 || b > 57u8 {
            return None;
        }
        if val > 255u16 {
            return None;
        }
        val = val * 10u16 + ((b - 48u8) as u16);
        i = i + 1;
    }
    if val > 255u16 { None } else { Some(val as u8) }
}

#[partial]
fn format_usize_line(mut n: usize) -> Vec<u8> {
    let mut digits: Vec<u8> = Vec::new();
    if n == 0 {
        digits.push(48u8);
    } else {
        while n > 0 {
            let d = (n % 10usize) as u8;
            digits.push(48u8 + d);
            n = n / 10usize;
        }
    }
    let mut out: Vec<u8> = Vec::new();
    let mut k: usize = 0;
    while k < digits.len() {
        let idx = digits.len() - 1 - k;
        out.push(digits[idx]);
        k = k + 1;
    }
    out.push(10u8);
    out
}

#[unconfined]
fn main() {
    let mut args = std::env::args();
    let _ = args.next_bytes();
    let mut mode_count: bool = false;
    let mut cap: u8 = 100u8;
    let mut out_path: Option<&'static [u8]> = None;

    loop {
        match args.next_bytes() {
            None => break,
            Some(arg) => {
                if bytes_eq(arg, b"--count") {
                    mode_count = true;
                } else if bytes_eq(arg, b"--cap") {
                    match args.next_bytes() {
                        None => {
                            let _ = std::io::write_all(2u32, b"error: missing value for --cap\\n");
                            std::process::exit(2i32);
                        }
                        Some(vbytes) => match parse_u8_bytes(vbytes) {
                            Some(v) => cap = v,
                            None => {
                                let _ = std::io::write_all(2u32, b"error: invalid --cap value\\n");
                                std::process::exit(2i32);
                            }
                        },
                    }
                } else if bytes_eq(arg, b"--out") {
                    match args.next_bytes() {
                        None => {
                            let _ = std::io::write_all(2u32, b"error: missing value for --out\\n");
                            std::process::exit(2i32);
                        }
                        Some(pbytes) => out_path = Some(pbytes),
                    }
                } else {
                    let _ = std::io::write_all(2u32, b"error: unknown argument\\n");
                    std::process::exit(2i32);
                }
            }
        }
    }

    let mut input: Vec<u8> = Vec::new();
    let mut chunk: [u8; 4096] = [0u8; 4096];
    loop {
        match std::io::read(0u32, chunk.as_mut_slice()) {
            Ok(0) => break,
            Ok(n) => {
                let mut i: usize = 0;
                while i < n {
                    if input.len() < 65537usize {
                        input.push(chunk[i]);
                    }
                    i = i + 1;
                }
                if input.len() > 65536usize {
                    break;
                }
            }
            Err(_) => {
                let _ = std::io::write_all(2u32, b"error: stdin read failed\\n");
                std::process::exit(1i32);
            }
        }
    }
    if input.len() > 65536usize {
        let _ = std::io::write_all(2u32, b"error: input exceeds 65536 bytes\\n");
        std::process::exit(2i32);
    }

    let payload: Vec<u8> = if mode_count {
        let n = m28_core::count_above(input.as_slice(), cap);
        format_usize_line(n)
    } else {
        m28_core::clamp_bytes(input.as_slice(), cap)
    };

    match out_path {
        Some(pbytes) => match std::str::from_utf8(pbytes) {
            Ok(pstr) => {
                if std::fs::write(pstr, payload.as_slice()).is_err() {
                    let _ = std::io::write_all(2u32, b"error: failed to write output file\\n");
                    std::process::exit(1i32);
                }
            }
            Err(_) => {
                let _ = std::io::write_all(2u32, b"error: failed to write output file\\n");
                std::process::exit(1i32);
            }
        },
        None => {
            if std::io::write_all(1u32, payload.as_slice()).is_err() {
                std::process::exit(1i32);
            }
        }
    }
}
"""


class M28Tests(unittest.TestCase):
    def test_m28_freeze_matrix_and_rollback_drill_offline(self):
        fixture = Path(__file__).resolve().parent / "fixtures/std_cli"
        matrix = json.loads((fixture / "BEHAVIOR_MATRIX.json").read_text())
        self.assertEqual(matrix["schema"], "rattle-anything/m28-freeze-v1")
        self.assertEqual(matrix["profile"], "std-only-2024")
        self.assertEqual(matrix["core_module"], "core_algo")
        self.assertEqual(matrix["core_theorem"], "clamp_bytes_bounded")
        self.assertEqual(len(matrix["behavior_classes"]), 8)

        with TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            # Verify M25 port-app cleanly ports frozen target with 0 unsupported spans
            port_rep = run_cli([
                "port", "--app", str(fixture), "--out", str(tdir / "ported"),
                "--crate", "m28_ported", "--json",
            ])
            self.assertEqual(port_rep["schema"], "rattle-anything/app-port-v1")
            self.assertEqual(port_rep["unsupported_spans"], [])

            # Build original Rust binary in isolated copy & verify rollback state compatibility
            ref_src = tdir / "ref_src"
            shutil.copytree(fixture, ref_src)
            orig_bin = build_rust_std_cli(ref_src, tdir / "ref-target")
            state_file = tdir / "state.bin"
            subprocess.run(
                [str(orig_bin), "--cap", "80", "--out", str(state_file)],
                input=bytes([10, 90, 200]), check=True, timeout=30,
            )
            self.assertEqual(state_file.read_bytes(), bytes([10, 80, 80]))
            # Original reads retained state cleanly
            rb = subprocess.run(
                [str(orig_bin), "--count", "--cap", "50"],
                input=state_file.read_bytes(), capture_output=True, check=True, timeout=30,
            )
            self.assertEqual(rb.stdout, b"2\n")

    def test_m28_live_standalone_rattle_cli_rebuild(self):
        if TREE is None or WORK is None:
            self.skipTest("pass --tree and --work for live Rattle M28 rebuild pilot")

        ext = WORK / "external"
        core_dir = ext / "m28_core"
        cli_dir = ext / "m28_cli"
        for d in (core_dir, cli_dir):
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
            '    name = "m28_core",\n'
            '    proved = True,\n'
            '    deps = ["@rattle//library/std"],\n'
            '    visibility = ["//visibility:public"],\n'
            ')\n'
        )
        (core_dir / "src/lib.rt").write_text(M28_CORE_RT)

        (cli_dir / "BUILD.bazel").write_text(
            'load("@rattle//bazel:rules.bzl", "rattle_binary")\n\n'
            'rattle_binary(\n'
            '    name = "m28_cli",\n'
            '    proved = True,\n'
            '    deps = ["//m28_core", "@rattle//library/std"],\n'
            ')\n'
        )
        (cli_dir / "src/main.rt").write_text(M28_CLI_RT)

        def run_bazel(bargs, check=True):
            proc = subprocess.run(
                ["bazel", *bargs],
                cwd=ext, capture_output=True, text=True, timeout=600,
            )
            if check and proc.returncode != 0:
                raise AssertionError(f"bazel {bargs} failed ({proc.returncode}):\n{proc.stderr}\n{proc.stdout}")
            return proc

        t0 = time.monotonic()
        run_bazel(["build", "//m28_cli:m28_cli"])
        build_secs = time.monotonic() - t0

        rattle_exe = ext / "bazel-bin/m28_cli/m28_cli"
        rattle_ver = ext / "bazel-bin/m28_cli/m28_cli.verdict"
        self.assertEqual(rattle_exe.read_bytes(), rattle_ver.read_bytes())

        # Dependency inspection: standalone native ELF with zero original Rust binary/runtime dependency
        readelf = subprocess.run(["readelf", "-d", str(rattle_exe)], capture_output=True, text=True, check=True)
        self.assertNotIn("std-cli-pilot", readelf.stdout)
        self.assertNotIn("librust", readelf.stdout)

        with TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            # Copy standalone Rattle binary into clean isolated dir
            standalone_bin = tdir / "m28_cli_standalone"
            shutil.copyfile(rattle_exe, standalone_bin)
            standalone_bin.chmod(0o755)

            # Build original Rust reference in separate isolated dir
            fixture = Path(__file__).resolve().parent / "fixtures/std_cli"
            ref_src = tdir / "ref_src"
            shutil.copytree(fixture, ref_src)
            orig_bin = build_rust_std_cli(ref_src, tdir / "ref-target")

            # 1. Public + fresh holdout app-replay-v1 in Bubblewrap: 100% match, 0 fallbacks
            pub_path = tdir / "pub.json"
            pub_path.write_text(json.dumps(make_m28_cases("m28-public-001", extra=False)))
            ret_path = tdir / "retired.json"
            rep_pub = run_cli([
                "app-replay", "--ref", str(orig_bin), "--cand", str(standalone_bin),
                "--cases", str(pub_path), "--retire-out", str(ret_path), "--json",
            ])
            self.assertEqual(rep_pub["status"], "pass")
            self.assertEqual(rep_pub["sandbox"], "bubblewrap")
            self.assertEqual(rep_pub["matched_cases"], 9)
            self.assertEqual(rep_pub["mismatches"], [])

            holdout_path = tdir / "holdout.json"
            holdout_path.write_text(json.dumps(make_m28_cases("m28-holdout-002", extra=True)))
            rep_h = run_cli([
                "app-replay", "--ref", str(orig_bin), "--cand", str(standalone_bin),
                "--cases", str(holdout_path), "--retired", str(ret_path), "--json",
            ])
            self.assertEqual(rep_h["status"], "pass")
            self.assertEqual(rep_h["matched_cases"], 12)
            self.assertEqual(rep_h["mismatches"], [])

            # 2. Private switch -> rollback reading/updating candidate-written state -> reapply + incompatible-state refusal
            state_file = tdir / "retained_state.bin"
            # Switch: candidate writes retained state
            subprocess.run(
                [str(standalone_bin), "--cap", "80", "--out", str(state_file)],
                input=bytes([5, 80, 99, 255]), check=True, timeout=30,
            )
            self.assertEqual(state_file.read_bytes(), bytes([5, 80, 80, 80]))
            # Rollback: original binary reads and updates candidate-written state cleanly
            rb_count = subprocess.run(
                [str(orig_bin), "--count", "--cap", "79"],
                input=state_file.read_bytes(), capture_output=True, check=True, timeout=30,
            )
            self.assertEqual(rb_count.stdout, b"3\n")
            subprocess.run(
                [str(orig_bin), "--cap", "79", "--out", str(state_file)],
                input=state_file.read_bytes(), check=True, timeout=30,
            )
            self.assertEqual(state_file.read_bytes(), bytes([5, 79, 79, 79]))
            # Reapply: candidate reads rollback-updated state and updates cleanly
            reapply_count = subprocess.run(
                [str(standalone_bin), "--count", "--cap", "50"],
                input=state_file.read_bytes(), capture_output=True, check=True, timeout=30,
            )
            self.assertEqual(reapply_count.stdout, b"3\n")
            subprocess.run(
                [str(standalone_bin), "--cap", "60", "--out", str(state_file)],
                input=state_file.read_bytes(), check=True, timeout=30,
            )
            self.assertEqual(state_file.read_bytes(), bytes([5, 60, 60, 60]))
            # Incompatible state refusal: oversized state (>65536 bytes) refused with exit 2 by both binaries
            bad_state = b"\x01" * 65537
            for bin_p in (orig_bin, standalone_bin):
                bad_run = subprocess.run(
                    [str(bin_p), "--count", "--cap", "80"],
                    input=bad_state, capture_output=True, timeout=30,
                )
                self.assertEqual(bad_run.returncode, 2)
                self.assertIn(b"error: input exceeds 65536 bytes", bad_run.stderr)

            # 3. Negative control 1: proof-failing core mutation fails at named theorem `returns-clause-bounded`
            (core_dir / "src/lib.rt").write_text(
                M28_CORE_RT.replace("if b > cap { cap } else { b }", "b")
            )
            fail_core = run_bazel(["build", "//m28_cli:m28_cli"], check=False)
            self.assertNotEqual(fail_core.returncode, 0)
            self.assertIn("returns-clause-bounded", fail_core.stderr + fail_core.stdout)
            # Restore core
            (core_dir / "src/lib.rt").write_text(M28_CORE_RT)

            # 4. Negative control 2: separate proof-enabled shell mutant caught on app-replay-v1
            (cli_dir / "src/main.rt").write_text(
                M28_CLI_RT.replace(
                    'let _ = std::io::write_all(2u32, b"error: unknown argument\\n");\n                    std::process::exit(2i32);',
                    'let _ = std::io::write_all(2u32, b"error: unknown argument\\n");\n                    std::process::exit(0i32);',
                )
            )
            run_bazel(["build", "//m28_cli:m28_cli"])
            self.assertEqual(rattle_exe.read_bytes(), rattle_ver.read_bytes())
            mut_bin = tdir / "m28_cli_shell_mut"
            shutil.copyfile(rattle_exe, mut_bin)
            mut_bin.chmod(0o755)
            r_mut = run_cli([
                "app-replay", "--ref", str(orig_bin), "--cand", str(mut_bin),
                "--cases", str(holdout_path), "--retired", str(ret_path), "--json",
            ], expect_ok=False)
            self.assertTrue(any(m["assertion"] == "exit_status_or_signal" for m in r_mut["mismatches"]), r_mut)

            # Restore clean shell and rebuild
            (cli_dir / "src/main.rt").write_text(M28_CLI_RT)
            run_bazel(["build", "//m28_cli:m28_cli"])
            self.assertEqual(rattle_exe.read_bytes(), rattle_ver.read_bytes())

            # 5. Coverage-v1 manifest evaluation (proved core + tested unconfined shell != whole-app equivalence)
            sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "feasibility/rattle"))
            import coverage as cov_mod

            exe_sha = hashlib.sha256(rattle_exe.read_bytes()).hexdigest()
            thm_sha = hashlib.sha256((ext / "bazel-bin/m28_cli/m28_cli.theorem").read_bytes()).hexdigest()
            comp_sha = cov_mod.digest_file(ext / "bazel-bin/external/rattle+/rattle")
            targets_info = cov_mod.inspect_bazel_targets(ext, ["m28_core", "m28_cli"])
            approval = cov_mod.compute_protected_approval(
                planned_symbols=[
                    "m28_core::clamp_byte",
                    "m28_core::clamp_bytes",
                    "m28_core::count_above",
                    "m28_cli::main",
                ],
                target_builds={k: v["build_sha256"] for k, v in targets_info.items()},
                required_direct_calls={"m28_cli/src/main.rt": ["m28_core::clamp_bytes", "m28_core::count_above"]},
                compiler_sha256=comp_sha,
            )
            manifest_path = tdir / "m28_coverage_manifest.json"
            approval_path = tdir / "m28_approval.json"
            plan_doc = {
                "schema": cov_mod.SCHEMA,
                "approval_sha256": approval["approval_sha256"],
                "compiler_sha256": comp_sha,
                "executable_sha256": exe_sha,
                "verdict_sha256": exe_sha,
                "theorem_sha256": thm_sha,
                "axioms_present": False,
                "holdout_batch_id": "m28-holdout-002",
                "whole_app_equivalence_claimed": False,
                "note": "Proved #[total] core (m28_core) + tested #[unconfined] CLI shell (m28_cli) is not whole-app equivalence.",
                "build_seconds": round(build_secs, 3),
                "targets": targets_info,
                "symbols": [
                    {
                        "symbol": "m28_core::clamp_byte",
                        "target": "//m28_core:m28_core",
                        "included_in_build": True,
                        "proof_status": "proved",
                        "io_and_exit": "pure",
                        "termination": "total",
                        "no_panic": "proved",
                        "functional_postcondition": ["bounded"],
                        "assumptions": [],
                        "replay_status": "pass",
                    },
                    {
                        "symbol": "m28_core::clamp_bytes",
                        "target": "//m28_core:m28_core",
                        "included_in_build": True,
                        "proof_status": "proved",
                        "io_and_exit": "pure",
                        "termination": "partial",
                        "no_panic": "proved",
                        "functional_postcondition": [],
                        "assumptions": [],
                        "replay_status": "pass",
                    },
                    {
                        "symbol": "m28_core::count_above",
                        "target": "//m28_core:m28_core",
                        "included_in_build": True,
                        "proof_status": "proved",
                        "io_and_exit": "pure",
                        "termination": "partial",
                        "no_panic": "proved",
                        "functional_postcondition": [],
                        "assumptions": [],
                        "replay_status": "pass",
                    },
                    {
                        "symbol": "m28_cli::main",
                        "target": "//m28_cli:m28_cli",
                        "included_in_build": True,
                        "proof_status": "proved",
                        "io_and_exit": "unconfined",
                        "termination": "not_claimed",
                        "no_panic": "not_claimed",
                        "functional_postcondition": [],
                        "assumptions": ["proved core + tested shell is not whole-app equivalence"],
                        "replay_status": "tested_shell",
                    },
                ],
            }
            manifest_path.write_text(json.dumps(plan_doc, indent=2))
            approval_path.write_text(json.dumps(approval, indent=2))
            cov_rep = run_cli([
                "coverage", "evaluate", str(manifest_path),
                "--approval", str(approval_path),
                "--retired", str(ret_path),
                "--workspace", str(ext),
                "--executable", str(rattle_exe),
                "--json",
            ])
            self.assertEqual(cov_rep["status"], "pass")
            self.assertEqual(cov_rep["promotion"], "blocked")
            self.assertEqual(cov_rep["planned_count"], 4)
            self.assertEqual(cov_rep["proved_count"], 4)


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
