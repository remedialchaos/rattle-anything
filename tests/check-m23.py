"""M23 acceptance suite: persistent stdio framed `rattle-anything/rpc-v1` worker, parity, benchmarks, and negative controls.

Offline mode: python3 -B tests/check-m23.py CLI
Live Rattle mode: python3 -B tests/check-m23.py CLI --tree TREE [--work WORK]
"""
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

RUST_REF_WORKER = """\
use std::io::{self, Read, Write};

fn main() {
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    let mut len_buf = [0u8; 4];
    loop {
        if let Err(e) = stdin.read_exact(&mut len_buf) {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                std::process::exit(0);
            }
            std::process::exit(2);
        }
        let flen = u32::from_le_bytes(len_buf) as usize;
        if !(13..=4096).contains(&flen) {
            std::process::exit(2);
        }
        let mut frame = vec![0u8; flen];
        if stdin.read_exact(&mut frame).is_err() {
            std::process::exit(2);
        }
        if &frame[0..4] != b"RPC1" {
            std::process::exit(2);
        }
        let ep = frame[12];
        let mut out = Vec::new();
        if ep == 0 {
            if flen != 14 { std::process::exit(2); }
            let ans = frame[13].min(100);
            out.extend_from_slice(&14u32.to_le_bytes());
            out.extend_from_slice(&frame[0..12]);
            out.push(0);
            out.push(ans);
        } else if ep == 1 {
            if flen != 19 { std::process::exit(2); }
            let st = u32::from_le_bytes(frame[13..17].try_into().unwrap());
            let delta = u16::from_le_bytes(frame[17..19].try_into().unwrap());
            let next = if st <= 1_000_000_000 { st + u32::from(delta) } else { st };
            out.extend_from_slice(&21u32.to_le_bytes());
            out.extend_from_slice(&frame[0..12]);
            out.push(0);
            out.extend_from_slice(&next.to_le_bytes());
            out.extend_from_slice(&st.to_le_bytes());
        } else {
            std::process::exit(2);
        }
        if stdout.write_all(&out).is_err() || stdout.flush().is_err() {
            std::process::exit(1);
        }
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


def build_rust_ref_worker(work: Path) -> tuple[Path, str]:
    src = work / "ref_worker.rs"
    exe = work / "ref_worker"
    src.write_text(RUST_REF_WORKER)
    subprocess.run(["rustc", "--edition=2024", "-O", str(src), "-o", str(exe)], check=True, timeout=60)
    return exe, sha256(exe.read_bytes()).hexdigest()


def make_script_worker(path: Path, body: str) -> tuple[Path, str]:
    path.write_text(body)
    path.chmod(0o755)
    return path, sha256(path.read_bytes()).hexdigest()


class M23Tests(unittest.TestCase):
    def _exercise_worker(self, worker: Path, digest: str, work: Path):
        # 1. Serve 10,000 identified replies on ONE persistent worker PID with 100% --engine shadow parity
        rep = run_json([
            str(CLI), "rpc", "run",
            "--worker", str(worker),
            "--sha256", digest,
            "--engine", "shadow",
            "--requests", "10000",
            "--json",
        ], timeout=60)
        self.assertEqual(rep["schema"], "rattle-anything/rpc-v1")
        self.assertEqual(rep["status"], "pass")
        self.assertIsInstance(rep["worker_pid"], int)
        self.assertEqual(rep["replies_served"], 10000)
        self.assertEqual(rep["mismatches"], 0)
        self.assertEqual(rep["fallbacks"], 0)

        # 2. Explicit --engine rust rollback needs no worker
        rb = run_json([
            str(CLI), "rpc", "run",
            "--engine", "rust",
            "--requests", "500",
            "--json",
        ])
        self.assertEqual(rb["status"], "pass")
        self.assertIsNone(rb["worker_pid"])
        self.assertEqual(rb["replies_served"], 500)

        # 3. Fair paired benchmark: same binary 1-req-per-launch vs persistent many-reqs-per-launch
        bench = run_json([
            str(CLI), "rpc", "bench",
            "--worker", str(worker),
            "--sha256", digest,
            "--requests", "30",
            "--samples", "5",
            "--json",
        ], timeout=60)
        self.assertEqual(bench["status"], "pass", bench)
        self.assertGreaterEqual(bench["speedup_median"], 2.0)

        # 4. Negative framing controls directly against worker (short, oversized, bad magic)
        for label, bad_bytes in [
            ("short_frame", b"\x05\x00\x00\x00RPC1"),
            ("oversized_frame", struct.pack("<I", 5000) + b"RPC1" + b"\x00" * 16),
            ("bad_magic", struct.pack("<I", 14) + b"BAD!" + struct.pack("<QBB", 1, 0, 50)),
            ("unknown_ep", struct.pack("<I", 14) + b"RPC1" + struct.pack("<QBB", 1, 9, 50)),
        ]:
            p = subprocess.run([str(worker)], input=bad_bytes, capture_output=True, timeout=15)
            self.assertEqual(p.returncode, 2, f"{label} expected exit 2, got {p.returncode}")

        # 5. Image tamper on restart refused fail-closed
        tampered = work / "tampered_worker"
        shutil.copyfile(worker, tampered)
        tampered.chmod(0o755)
        with tampered.open("ab") as f:
            f.write(b"\x00")
        err_t = run_json([
            str(CLI), "rpc", "run",
            "--worker", str(tampered),
            "--sha256", digest,
            "--engine", "rattle",
            "--requests", "5",
        ], expect_ok=False)
        self.assertIn("SHA-256 mismatch", err_t)

    def test_interfaces_offline_persistent_worker_and_negative_controls(self):
        reg = run_json([str(CLI), "interfaces", "--json"])
        self.assertEqual(reg["rpc"], "rattle-anything/rpc-v1")

        with TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            worker, digest = build_rust_ref_worker(tdir)
            self._exercise_worker(worker, digest, tdir)

            # Offline emit-worker + --crate path traversal refusal + symlink worker refusal + --requests 0 refusal
            emit_dir = tdir / "emitted"
            em = run_json([str(CLI), "rpc", "emit-worker", str(emit_dir), "--crate", "m23_offline"])
            self.assertEqual(em["status"], "ok")
            self.assertTrue((emit_dir / "m23_offline/src/main.rt").is_file())
            run_json([str(CLI), "rpc", "emit-worker", str(emit_dir), "--crate", "../evil"], expect_ok=False)
            sym_w = tdir / "sym_worker"
            os.symlink(worker, sym_w)
            run_json([
                str(CLI), "rpc", "run", "--worker", str(sym_w), "--sha256", digest,
                "--engine", "rattle", "--requests", "1",
            ], expect_ok=False)
            run_json([
                str(CLI), "rpc", "bench", "--worker", str(worker), "--sha256", digest,
                "--requests", "0", "--samples", "1",
            ], expect_ok=False)

            # Negative controls for client shim: wrong request ID, timeout, mid-frame kill
            wrong_id, wrong_sha = make_script_worker(
                tdir / "wrong_id.py",
                "#!/usr/bin/env python3\n"
                "import struct, sys\n"
                "sys.stdin.buffer.read(18)\n"
                "sys.stdout.buffer.write(struct.pack('<I4sQBB', 14, b'RPC1', 99999, 0, 0))\n"
                "sys.stdout.buffer.flush()\n",
            )
            err_id = run_json([
                str(CLI), "rpc", "run", "--worker", str(wrong_id), "--sha256", wrong_sha,
                "--engine", "rattle", "--requests", "1",
            ], expect_ok=False)
            self.assertIn("request ID mismatch", err_id)

            slow_w, slow_sha = make_script_worker(
                tdir / "slow.py",
                "#!/usr/bin/env python3\nimport time\ntime.sleep(10)\n",
            )
            err_to = run_json([
                str(CLI), "rpc", "run", "--worker", str(slow_w), "--sha256", slow_sha,
                "--engine", "rattle", "--requests", "1", "--timeout-ms", "150",
            ], expect_ok=False)
            self.assertIn("timed out", err_to)

            mid_kill, mid_sha = make_script_worker(
                tdir / "mid_kill.py",
                "#!/usr/bin/env python3\nimport sys\nsys.stdout.buffer.write(b'\\x0e\\x00\\x00\\x00RPC')\nsys.stdout.buffer.flush()\nsys.exit(1)\n",
            )
            err_mk = run_json([
                str(CLI), "rpc", "run", "--worker", str(mid_kill), "--sha256", mid_sha,
                "--engine", "rattle", "--requests", "1",
            ], expect_ok=False)
            self.assertIn("truncated", err_mk)

    def test_live_rattle_persistent_stdio_worker(self):
        if TREE is None:
            self.skipTest("pass --tree TREE to run live Rattle M23 persistent worker proof")

        with TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            ws = (WORK / "external") if WORK is not None else (tdir / "ws")
            ws.mkdir(parents=True, exist_ok=True)
            if (ws / "m23_worker").exists():
                shutil.rmtree(ws / "m23_worker")

            run_json([str(CLI), "rpc", "emit-worker", str(ws), "--crate", "m23_worker"])
            mod = ws / "MODULE.bazel"
            mod.write_text(
                mod.read_text()
                + f'local_path_override(module_name = "rattle", path = {json.dumps(str(TREE / "rattle"))})\n'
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
                "//m23_worker:m23_worker",
            ]
            b = subprocess.run(baz, cwd=ws, env=env, capture_output=True, text=True, timeout=600)
            self.assertEqual(b.returncode, 0, f"M23 live worker build failed:\n{b.stdout}\n{b.stderr}")

            exe = ws / "bazel-bin/m23_worker/m23_worker"
            self.assertEqual(exe.read_bytes(), exe.with_suffix(".verdict").read_bytes())
            self.assertFalse(exe.with_suffix(".verdict.axioms").exists())

            # Copy out of bazel-bin (bazel-bin is a symlink) to a regular file for image-digest check
            real_worker = tdir / "m23_worker"
            shutil.copyfile(exe, real_worker)
            real_worker.chmod(0o755)
            digest = sha256(real_worker.read_bytes()).hexdigest()

            self._exercise_worker(real_worker, digest, tdir)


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
