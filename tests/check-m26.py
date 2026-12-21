"""M26 acceptance suite: whole-application black-box CLI differential harness (`rattle-anything/app-replay-v1`)."""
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


def build_std_cli(src_dir: Path, target_dir: Path) -> Path:
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    subprocess.run(
        ["cargo", "build", "--offline", "--quiet"],
        cwd=src_dir, env=env, check=True, timeout=120,
    )
    exe = target_dir / "debug/std-cli-pilot"
    assert exe.is_file()
    return exe


def make_cases(batch_id: str) -> dict:
    return {
        "schema": "rattle-anything/app-replay-v1",
        "batch_id": batch_id,
        "cases": [
            {"id": "clamp_empty", "class": "default_clamp_empty", "argv": [], "stdin_hex": ""},
            {"id": "clamp_mixed", "class": "default_clamp_mixed_bytes", "argv": [], "stdin_hex": bytes([0, 50, 100, 101, 255]).hex()},
            {"id": "custom_cap_0", "class": "custom_cap_zero_and_255", "argv": ["--cap", "0"], "stdin_hex": bytes([0, 1, 200]).hex()},
            {"id": "count_mode", "class": "count_mode_above_cap", "argv": ["--count", "--cap", "50"], "stdin_hex": bytes([10, 50, 51, 255]).hex()},
            {"id": "file_out", "class": "file_output_and_retained_state", "argv": ["--out", "state.bin", "--cap", "80"], "stdin_hex": bytes([10, 90, 200]).hex()},
            {"id": "invalid_flag", "class": "invalid_flag_exit_2", "argv": ["--bogus"], "stdin_hex": ""},
            {"id": "invalid_cap", "class": "invalid_cap_exit_2", "argv": ["--cap", "999"], "stdin_hex": ""},
            {"id": "missing_arg", "class": "missing_arg_exit_2", "argv": ["--cap"], "stdin_hex": ""},
        ],
    }


class M26Tests(unittest.TestCase):
    def test_app_replay_bwrap_mutants_retirement_and_nondeterminism(self):
        reg = run_cli(["interfaces", "--json"])
        self.assertEqual(reg["app_replay"], "rattle-anything/app-replay-v1")

        with TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            fixture = Path(__file__).resolve().parent / "fixtures/std_cli"
            ref_src = tdir / "ref_src"
            shutil.copytree(fixture, ref_src)
            ref_bin = build_std_cli(ref_src, tdir / "ref-target")
            cand_bin = tdir / "cand_match"
            shutil.copyfile(ref_bin, cand_bin)
            cand_bin.chmod(0o755)

            pub_path = tdir / "pub.json"
            pub_path.write_text(json.dumps(make_cases("m26-public-001")))
            ret_path = tdir / "retired.json"

            # 1. Matching binaries pass inside Bubblewrap and retire batch_id
            rep = run_cli([
                "app-replay", "--ref", str(ref_bin), "--cand", str(cand_bin),
                "--cases", str(pub_path), "--retire-out", str(ret_path), "--json",
            ])
            self.assertEqual(rep["status"], "pass")
            self.assertEqual(rep["sandbox"], "bubblewrap")
            self.assertEqual(rep["matched_cases"], 8)
            self.assertEqual(rep["mismatches"], [])

            # 2. Reusing retired batch fails closed
            err_stale = run_cli([
                "app-replay", "--ref", str(ref_bin), "--cand", str(cand_bin),
                "--cases", str(pub_path), "--retired", str(ret_path), "--json",
            ], expect_ok=False)
            self.assertIn("retired", err_stale)

            # 3. Fresh holdout batch passes with retired ledger loaded
            holdout_path = tdir / "holdout.json"
            holdout_path.write_text(json.dumps(make_cases("m26-holdout-002")))
            rep_h = run_cli([
                "app-replay", "--ref", str(ref_bin), "--cand", str(cand_bin),
                "--cases", str(holdout_path), "--retired", str(ret_path), "--json",
            ])
            self.assertEqual(rep_h["status"], "pass")

            # 4. Missing/empty cases, malformed retired ledger, overwrite without --retired, and path traversal rejected fail-closed
            empty_path = tdir / "empty.json"
            empty_path.write_text(json.dumps({"schema": "rattle-anything/app-replay-v1", "batch_id": "b0", "cases": []}))
            run_cli([
                "app-replay", "--ref", str(ref_bin), "--cand", str(cand_bin),
                "--cases", str(empty_path), "--json",
            ], expect_ok=False)

            bad_ret = tdir / "bad_ret.json"
            bad_ret.write_text(json.dumps({"retired": [123]}))
            run_cli([
                "app-replay", "--ref", str(ref_bin), "--cand", str(cand_bin),
                "--cases", str(holdout_path), "--retired", str(bad_ret), "--json",
            ], expect_ok=False)

            run_cli([
                "app-replay", "--ref", str(ref_bin), "--cand", str(cand_bin),
                "--cases", str(holdout_path), "--retire-out", str(ret_path), "--json",
            ], expect_ok=False)

            trav_path = tdir / "trav.json"
            trav_path.write_text(json.dumps({
                "schema": "rattle-anything/app-replay-v1",
                "batch_id": "b-trav",
                "cases": [{"id": "t1", "class": "x", "argv": [], "stdin_hex": "", "files": {"../escape": "00"}}],
            }))
            run_cli([
                "app-replay", "--ref", str(ref_bin), "--cand", str(cand_bin),
                "--cases", str(trav_path), "--json",
            ], expect_ok=False)

            # 5. Four independent injected mutants fail at their exact matching assertion
            def compile_mutant(name: str, mutate_main, mutate_algo=None) -> Path:
                mdir = tdir / f"mut_{name}"
                shutil.copytree(fixture, mdir)
                if mutate_main:
                    mp = mdir / "src/main.rs"
                    orig = mp.read_text()
                    mutated = mutate_main(orig)
                    self.assertNotEqual(mutated, orig, f"mutant {name} did not change src/main.rs")
                    mp.write_text(mutated)
                if mutate_algo:
                    ap = mdir / "src/core_algo.rs"
                    orig = ap.read_text()
                    mutated = mutate_algo(orig)
                    self.assertNotEqual(mutated, orig, f"mutant {name} did not change src/core_algo.rs")
                    ap.write_text(mutated)
                return build_std_cli(mdir, tdir / f"target_{name}")

            exit_mut = compile_mutant(
                "exit",
                lambda s: s.replace(
                    'let _ = io::stderr().write_all(b"error: unknown argument\\n");\n            std::process::exit(2);',
                    'let _ = io::stderr().write_all(b"error: unknown argument\\n");\n            std::process::exit(0);',
                ),
            )
            r_exit = run_cli([
                "app-replay", "--ref", str(ref_bin), "--cand", str(exit_mut),
                "--cases", str(holdout_path), "--json",
            ], expect_ok=False)
            self.assertTrue(any(m["assertion"] == "exit_status_or_signal" for m in r_exit["mismatches"]), r_exit)

            stdout_mut = compile_mutant(
                "stdout",
                None,
                lambda s: s.replace("out.push(cap);", "out.push(cap.saturating_sub(1));"),
            )
            r_out = run_cli([
                "app-replay", "--ref", str(ref_bin), "--cand", str(stdout_mut),
                "--cases", str(holdout_path), "--json",
            ], expect_ok=False)
            self.assertTrue(any(m["assertion"] == "stdout" for m in r_out["mismatches"]), r_out)

            stderr_mut = compile_mutant(
                "stderr",
                lambda s: s.replace("error: unknown argument", "error: bad arg"),
            )
            r_err = run_cli([
                "app-replay", "--ref", str(ref_bin), "--cand", str(stderr_mut),
                "--cases", str(holdout_path), "--json",
            ], expect_ok=False)
            self.assertTrue(any(m["assertion"] == "stderr" for m in r_err["mismatches"]), r_err)

            fs_mut = compile_mutant(
                "fs",
                lambda s: s.replace("fs::write(&path, payload.as_slice())", 'fs::write(&path, b"corrupt")'),
            )
            r_fs = run_cli([
                "app-replay", "--ref", str(ref_bin), "--cand", str(fs_mut),
                "--cases", str(holdout_path), "--json",
            ], expect_ok=False)
            self.assertTrue(any(m["assertion"] == "filesystem" for m in r_fs["mismatches"]), r_fs)

            # 6. Nondeterministic reference caught fail-closed
            nondet_src = tdir / "nondet.rs"
            nondet_bin = tdir / "nondet_bin"
            nondet_src.write_text(
                "use std::time::{SystemTime, UNIX_EPOCH};\n"
                "fn main() { println!(\"{}\", SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()); }\n"
            )
            subprocess.run(["rustc", "--edition=2024", str(nondet_src), "-o", str(nondet_bin)], check=True, timeout=30)
            one_case = tdir / "one.json"
            one_case.write_text(json.dumps({
                "schema": "rattle-anything/app-replay-v1",
                "batch_id": "nondet-001",
                "cases": [{"id": "c1", "class": "nondet", "argv": []}],
            }))
            r_nd = run_cli([
                "app-replay", "--ref", str(nondet_bin), "--cand", str(nondet_bin),
                "--cases", str(one_case), "--json",
            ], expect_ok=False)
            self.assertTrue(any(m["assertion"] == "nondeterministic_reference" for m in r_nd["mismatches"]), r_nd)


if __name__ == "__main__":
    CLI = Path(sys.argv.pop(1)).resolve(strict=True)
    unittest.main()
