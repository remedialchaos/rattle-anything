"""M20 acceptance suite: structured types, inherent methods, wire-v2 codecs, cases-v3 corpora.

Offline mode: python3 -B tests/check-m20.py CLI
Live Rattle mode: python3 -B tests/check-m20.py CLI --tree TREE
"""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

MATRIX_SRC = """\
pub struct Point {
    pub x: i32,
    pub y: i32,
}

pub struct Pair(pub u16, pub u16);

pub enum Action {
    Noop,
    Shift(i32),
    Label { text: String, tags: Vec<u8> },
}

pub struct State {
    pub pos: Point,
    pub name: String,
    pub history: Vec<u32>,
}

impl State {
    pub fn step(
        &mut self,
        act: Action,
        extra: &mut Pair,
        note: &str,
    ) -> Result<(Option<Point>, String), u8> {
        let note_len = note.as_bytes().len();
        if note_len > 2000 {
            return Err(2);
        }
        match act {
            Action::Noop => Ok((None, String::new())),
            Action::Shift(dx) => {
                if dx >= -1000 && dx <= 1000 && self.pos.x >= -100000 && self.pos.x <= 100000 {
                    self.pos.x = self.pos.x + dx;
                    if extra.0 < 60000 {
                        extra.0 = extra.0 + 1;
                    }
                    let p = Point { x: self.pos.x, y: self.pos.y };
                    Ok((Some(p), String::new()))
                } else {
                    Err(1)
                }
            }
            Action::Label { text, tags } => {
                let tlen = tags.len();
                if tlen <= 256 {
                    self.name = text;
                    if self.history.len() < 128 {
                        self.history.push(tlen as u32);
                    }
                    Ok((Some(Point { x: self.pos.x, y: self.pos.y }), String::from("ok")))
                } else {
                    Err(3)
                }
            }
        }
    }
}
"""

EXTERNAL_UNIT_1_SRC = """\
pub struct Bounds {
    pub lo: i32,
    pub hi: i32,
    pub clamped_count: u32,
}

impl Bounds {
    pub fn clamp_and_count(&mut self, x: i32) -> Result<i32, u8> {
        if self.lo > self.hi {
            return Err(1);
        }
        if x < self.lo {
            if self.clamped_count < 1000000 {
                self.clamped_count = self.clamped_count + 1;
            }
            Ok(self.lo)
        } else if x > self.hi {
            if self.clamped_count < 1000000 {
                self.clamped_count = self.clamped_count + 1;
            }
            Ok(self.hi)
        } else {
            Ok(x)
        }
    }
}
"""

EXTERNAL_UNIT_2_SRC = """\
pub enum BiasClass {
    Low,
    Mid,
    High,
}

pub struct BiasResult {
    pub class: BiasClass,
    pub bias: u16,
}

pub fn classify_bias(count: u32) -> BiasResult {
    if count < 1240 {
        BiasResult { class: BiasClass::Low, bias: 107 }
    } else if count < 33900 {
        BiasResult { class: BiasClass::Mid, bias: 1131 }
    } else {
        BiasResult { class: BiasClass::High, bias: 32768 }
    }
}
"""


def run_json(cmd, *, cwd=None, timeout=60):
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        raise AssertionError(f"command failed ({proc.returncode}): {cmd}\n{proc.stderr}\n{proc.stdout}")
    return json.loads(proc.stdout)


def build_rust_harness(ref_files: dict[str, str], work: Path) -> Path:
    ref_dir = work / "ref"
    for rel, text in ref_files.items():
        p = ref_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    env = os.environ.copy()
    env["RUSTFLAGS"] = "-C overflow-checks=yes -C panic=unwind"
    env["CARGO_TARGET_DIR"] = str(work / "ref-target")
    proc = subprocess.run(
        ["cargo", "build", "--offline", "--quiet"],
        cwd=ref_dir,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    if proc.returncode != 0:
        raise AssertionError(f"reference harness build failed:\n{proc.stderr}")
    exe = work / "ref-target/debug/rattle-anything-ref-v2"
    assert exe.is_file(), f"missing reference exe {exe}"
    return exe


def make_raw2_stream(records: list[bytes]) -> bytes:
    out = bytearray(b"RAW2")
    out.extend(struct.pack("<HHI", 2, 0, len(records)))
    for r in records:
        out.extend(struct.pack("<I", len(r)))
        out.extend(r)
    return bytes(out)


class M20Tests(unittest.TestCase):
    def test_interfaces_registers_wire_v2_and_cases_v3(self):
        reg = run_json([str(CLI), "interfaces", "--json"])
        self.assertEqual(reg["wire"], "rattle-anything/wire-v1")
        self.assertEqual(reg["wire_v2"], "rattle-anything/wire-v2")
        self.assertEqual(reg["cases"], "rattle-anything/cases-v1")
        self.assertEqual(reg["cases_binary"], "rattle-anything/cases-v2")
        self.assertEqual(reg["cases_v3"], "rattle-anything/cases-v3")

    def test_feature_matrix_rust_harness_codec_and_negative_probes(self):
        with TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            src_path = tdir / "matrix.rs"
            src_path.write_text(MATRIX_SRC)

            emitted = run_json([str(CLI), "__scaffold-v2-emit", str(src_path), "--unit", "State::step"])
            self.assertEqual(emitted["wire_schema"], "rattle-anything/wire-v2")
            self.assertEqual(emitted["cases_schema"], "rattle-anything/cases-v3")

            pub = run_json([
                str(CLI), "__scaffold-v2-corpus", str(src_path),
                "--unit", "State::step", "--seed", "101", "--random-count", "24",
            ])
            self.assertEqual(pub["schema"], "rattle-anything/cases-v3")
            self.assertEqual(pub["wire_schema"], "rattle-anything/wire-v2")
            self.assertGreaterEqual(pub["total_cases"], 24)

            # Verify independent canonical codec round-trip on public input stream
            v_in = run_json([
                str(CLI), "__scaffold-v2-verify-codec", str(src_path),
                "--unit", "State::step", "--stream-hex", pub["stream_hex"],
            ])
            self.assertEqual(v_in["records"], pub["total_cases"])

            # Fresh disjoint holdout stream
            holdout = run_json([
                str(CLI), "__scaffold-v2-corpus", str(src_path),
                "--unit", "State::step", "--seed", "202", "--random-count", "32",
                "--exclude-stream-hex", pub["stream_hex"],
            ])
            self.assertGreaterEqual(holdout["total_cases"], 32)
            self.assertNotEqual(pub["stream_sha256"], holdout["stream_sha256"])

            # Cross-version trust refusal: non-RAW2 wire-v1 bytes rejected in --exclude-stream-hex
            bad_excl = subprocess.run(
                [
                    str(CLI), "__scaffold-v2-corpus", str(src_path),
                    "--unit", "State::step", "--exclude-stream-hex", "01020304",
                ],
                capture_output=True, text=True, timeout=30,
            )
            self.assertNotEqual(bad_excl.returncode, 0)
            self.assertIn("cross-version", bad_excl.stderr)

            # Compile and run Rust differential reference harness
            ref_exe = build_rust_harness(emitted["reference_files"], tdir)
            pub_bytes = bytes.fromhex(pub["stream_hex"])
            run_pub = subprocess.run([str(ref_exe)], input=pub_bytes, capture_output=True, timeout=30)
            self.assertEqual(run_pub.returncode, 0, run_pub.stderr.decode(errors="replace"))

            # Verify output RAW2 stream decodes cleanly (return + self_post + extra_post)
            v_out = run_json([
                str(CLI), "__scaffold-v2-verify-codec", str(src_path),
                "--unit", "State::step", "--output", "--stream-hex", run_pub.stdout.hex(),
            ])
            self.assertEqual(v_out["records"], pub["total_cases"])

            # All generated negative probes exit 2
            for probe in pub["negative_probes"]:
                p = subprocess.run(
                    [str(ref_exe)],
                    input=bytes.fromhex(probe["stdin_hex"]),
                    capture_output=True,
                    timeout=15,
                )
                self.assertEqual(
                    p.returncode, probe["expected_exit"],
                    f"probe {probe['label']} expected exit {probe['expected_exit']}, got {p.returncode}",
                )

            # Explicit invalid UTF-8, overlong UTF-8, invalid enum tag, oversized string len
            # State { pos: Point{0,0}, name: <bad utf8>, history: [] }
            bad_utf8_rec = struct.pack("<ii", 0, 0) + struct.pack("<I", 2) + b"\xff\xfe" + struct.pack("<I", 0)
            overlong_rec = struct.pack("<ii", 0, 0) + struct.pack("<I", 2) + b"\xc0\xaf" + struct.pack("<I", 0)
            bad_enum_rec = (
                struct.pack("<iiII", 0, 0, 0, 0)  # valid State
                + struct.pack("<I", 99)           # invalid Action enum tag
                + struct.pack("<HHI", 0, 0, 0)    # Pair + empty note
            )
            oversized_str_rec = struct.pack("<iiI", 0, 0, 99999)
            for label, rec in [
                ("invalid_utf8_ff", bad_utf8_rec),
                ("invalid_utf8_overlong", overlong_rec),
                ("invalid_enum_tag", bad_enum_rec),
                ("oversized_str_len", oversized_str_rec),
            ]:
                p = subprocess.run(
                    [str(ref_exe)],
                    input=make_raw2_stream([rec]),
                    capture_output=True,
                    timeout=15,
                )
                self.assertEqual(p.returncode, 2, f"{label} expected exit 2, got {p.returncode}")

    def test_state_only_defect_and_eligibility_rejections(self):
        with TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            src_path = tdir / "bounds.rs"
            src_path.write_text(EXTERNAL_UNIT_1_SRC)

            # Mutated state-only defect: same return value, wrong clamped_count post-state
            bad_state_src = EXTERNAL_UNIT_1_SRC.replace("self.clamped_count + 1", "self.clamped_count + 2")
            bad_path = tdir / "bounds_bad.rs"
            bad_path.write_text(bad_state_src)

            e_good = run_json([str(CLI), "__scaffold-v2-emit", str(src_path), "--unit", "Bounds::clamp_and_count"])
            e_bad = run_json([str(CLI), "__scaffold-v2-emit", str(bad_path), "--unit", "Bounds::clamp_and_count"])
            corpus = run_json([
                str(CLI), "__scaffold-v2-corpus", str(src_path),
                "--unit", "Bounds::clamp_and_count", "--seed", "7", "--random-count", "16",
            ])
            exe_good = build_rust_harness(e_good["reference_files"], tdir / "g")
            exe_bad = build_rust_harness(e_bad["reference_files"], tdir / "b")
            raw_in = bytes.fromhex(corpus["stream_hex"])
            out_good = subprocess.run([str(exe_good)], input=raw_in, capture_output=True, timeout=30)
            out_bad = subprocess.run([str(exe_bad)], input=raw_in, capture_output=True, timeout=30)
            self.assertEqual(out_good.returncode, 0)
            self.assertEqual(out_bad.returncode, 0)
            self.assertNotEqual(out_good.stdout, out_bad.stdout, "state-only defect must change RAW2 output")

            # Eligibility rejections & security controls
            for bad_src, target in [
                ("pub fn f(s: &str) -> &str { s }", "f"),
                ("pub fn f(x: *const u8) -> u8 { 0 }", "f"),
                ("pub fn f(x: &dyn std::fmt::Display) -> u8 { 0 }", "f"),
                ("pub struct Cyc { pub next: Option<Cyc> } pub fn f(c: Cyc) -> u8 { 0 }", "f"),
            ]:
                p = tdir / "bad.rs"
                p.write_text(bad_src)
                res = subprocess.run(
                    [str(CLI), "__scaffold-v2-emit", str(p), "--unit", target],
                    capture_output=True, text=True, timeout=15,
                )
                self.assertNotEqual(res.returncode, 0, f"must reject: {bad_src}")

            # Path traversal / Starlark injection in --crate rejected
            for bad_crate in ["../evil", "a/b", 'a",\n', "UPPER"]:
                res = subprocess.run(
                    [str(CLI), "__scaffold-v2-emit", str(src_path), "--unit", "Bounds::clamp_and_count", "--crate", bad_crate],
                    capture_output=True, text=True, timeout=15,
                )
                self.assertNotEqual(res.returncode, 0, f"must reject --crate {bad_crate!r}")

            # Nested tuples, 1-tuples, Option<u8> in struct, and unit struct compile and round-trip
            nested_src = """\
pub struct Marker;
pub struct Holder {
    pub flag: Option<u8>,
    pub nested: ((i32, i32), (u16,)),
    pub marker: Marker,
}
pub fn touch(h: Holder) -> Holder { h }
"""
            np = tdir / "nested.rs"
            np.write_text(nested_src)
            en = run_json([str(CLI), "__scaffold-v2-emit", str(np), "--unit", "touch"])
            cn = run_json([str(CLI), "__scaffold-v2-corpus", str(np), "--unit", "touch", "--seed", "9", "--random-count", "8"])
            n_exe = build_rust_harness(en["reference_files"], tdir / "nested")
            n_run = subprocess.run([str(n_exe)], input=bytes.fromhex(cn["stream_hex"]), capture_output=True, timeout=30)
            self.assertEqual(n_run.returncode, 0, n_run.stderr.decode(errors="replace"))
            self.assertEqual(n_run.stdout, bytes.fromhex(cn["stream_hex"]))

    def test_live_rattle_proof_and_differential_replay(self):
        if TREE is None:
            self.skipTest("pass --tree TREE to run live Rattle M20 proof and differential replay")

        with TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            # Test both pinned external units + full feature matrix on live Rattle 3237c149!
            cases = [
                (
                    "ext1_bounds",
                    EXTERNAL_UNIT_1_SRC,
                    "Bounds::clamp_and_count",
                    "    ensures valid_or_err { result ≡ result }\n",
                    """\
    if self.lo > self.hi {
        return Err(1);
    }
    if x < self.lo {
        if self.clamped_count < 1000000 {
            self.clamped_count = self.clamped_count + 1;
        }
        Ok(self.lo)
    } else if x > self.hi {
        if self.clamped_count < 1000000 {
            self.clamped_count = self.clamped_count + 1;
        }
        Ok(self.hi)
    } else {
        Ok(x)
    }
""",
                    "    ensures low_clamped { (self.old.lo ≤ℤ self.old.hi × x <ℤ self.old.lo) → result ≡ Ok self.old.lo }\n",
                    "    Ok(x)\n",  # mutation violating low_clamped
                ),
                (
                    "ext2_bias",
                    EXTERNAL_UNIT_2_SRC,
                    "classify_bias",
                    "    ensures low_bias { count < 1240 → result.bias ≡ 107 }\n",
                    """\
    if count < 1240 {
        BiasResult { class: BiasClass::Low, bias: 107 }
    } else if count < 33900 {
        BiasResult { class: BiasClass::Mid, bias: 1131 }
    } else {
        BiasResult { class: BiasClass::High, bias: 32768 }
    }
""",
                    "    ensures low_bias { count < 1240 → result.bias ≡ 107 }\n",
                    "    BiasResult { class: BiasClass::Low, bias: 99 }\n",
                ),
                (
                    "matrix_step",
                    MATRIX_SRC,
                    "State::step",
                    "    ensures step_total { result ≡ result }\n",
                    """\
    let note_len = note.as_bytes().len();
    if note_len > 2000 {
        return Err(2);
    }
    match act {
        Action::Noop => Ok((None, String::new())),
        Action::Shift(dx) => {
            if dx >= -1000 && dx <= 1000 && self.pos.x >= -100000 && self.pos.x <= 100000 {
                self.pos.x = self.pos.x + dx;
                if extra.0 < 60000 {
                    extra.0 = extra.0 + 1;
                }
                let p = Point { x: self.pos.x, y: self.pos.y };
                Ok((Some(p), String::new()))
            } else {
                Err(1)
            }
        }
        Action::Label { text, tags } => {
            let tlen = tags.len();
            if tlen <= 256 {
                self.name = text;
                if self.history.len() < 128 {
                    self.history.push(tlen as u32);
                }
                Ok((Some(Point { x: self.pos.x, y: self.pos.y }), String::from("ok")))
            } else {
                Err(3)
            }
        }
    }
""",
                    None,
                    None,
                ),
            ]

            env = os.environ.copy()

            for cname, src_text, target, spec_block, impl_block, neg_spec, neg_impl in cases:
                cdir = tdir / cname
                cdir.mkdir()
                src_path = cdir / "src.rs"
                src_path.write_text(src_text)
                emitted = run_json([
                    str(CLI), "__scaffold-v2-emit", str(src_path),
                    "--unit", target, "--crate", cname,
                ])
                pub = run_json([
                    str(CLI), "__scaffold-v2-corpus", str(src_path),
                    "--unit", target, "--seed", "101", "--random-count", "24",
                ])
                holdout = run_json([
                    str(CLI), "__scaffold-v2-corpus", str(src_path),
                    "--unit", target, "--seed", "202", "--random-count", "32",
                    "--exclude-stream-hex", pub["stream_hex"],
                ])
                ref_exe = build_rust_harness(emitted["reference_files"], cdir)

                ws = (WORK / "external") if WORK is not None else (cdir / "rattle_ws")
                ws.mkdir(parents=True, exist_ok=True)
                pkg_dir = ws / cname
                if pkg_dir.exists():
                    shutil.rmtree(pkg_dir)
                for rel, content in emitted["scaffold_files"].items():
                    p = ws / rel
                    p.parent.mkdir(parents=True, exist_ok=True)
                    if rel == "MODULE.bazel":
                        content += f'local_path_override(module_name = "rattle", path = {json.dumps(str(TREE / "rattle"))})\n'
                    if rel == f"{cname}/src/unit.rt":
                        content = re.sub(
                            r"(?s)// BEGIN spec\n.*?// END spec\n",
                            f"// BEGIN spec\n{spec_block}// END spec\n",
                            content,
                        )
                        content = re.sub(
                            r"(?s)    // BEGIN implementation\n.*?    // END implementation\n",
                            f"    // BEGIN implementation\n{impl_block}    // END implementation\n",
                            content,
                        )
                    p.write_text(content)

                baz_cmd = [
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
                    f"//{cname}:{cname}",
                ]
                b = subprocess.run(baz_cmd, cwd=ws, env=env, capture_output=True, text=True, timeout=600)
                self.assertEqual(b.returncode, 0, f"{cname} Rattle build failed:\n{b.stdout}\n{b.stderr}")
                rt_exe = ws / f"bazel-bin/{cname}/{cname}"
                verdict = rt_exe.with_suffix(".verdict")
                theorem = rt_exe.with_suffix(".theorem")
                axioms = rt_exe.with_suffix(".verdict.axioms")
                self.assertTrue(rt_exe.is_file() and verdict.is_file())
                self.assertEqual(rt_exe.read_bytes(), verdict.read_bytes())
                self.assertGreater(theorem.stat().st_size, 0)
                self.assertFalse(axioms.exists())

                # Exact byte-for-byte differential replay on public + fresh holdouts!
                for label, stream_hex in [("public", pub["stream_hex"]), ("holdout", holdout["stream_hex"])]:
                    raw_in = bytes.fromhex(stream_hex)
                    r_rust = subprocess.run([str(ref_exe)], input=raw_in, capture_output=True, timeout=30)
                    r_rt = subprocess.run([str(rt_exe)], input=raw_in, capture_output=True, timeout=30)
                    self.assertEqual(r_rust.returncode, 0, f"{cname} {label} rust failed")
                    self.assertEqual(r_rt.returncode, 0, f"{cname} {label} rattle failed")
                    self.assertEqual(r_rust.stdout, r_rt.stdout, f"{cname} {label} RAW2 mismatch")

                # Negative wire probes on Rattle binary
                for probe in pub["negative_probes"]:
                    p = subprocess.run(
                        [str(rt_exe)],
                        input=bytes.fromhex(probe["stdin_hex"]),
                        capture_output=True,
                        timeout=15,
                    )
                    self.assertEqual(p.returncode, probe["expected_exit"], f"{cname} probe {probe['label']}")

                # Negative proof obligation test (if configured)
                if neg_spec and neg_impl:
                    unit_rt = ws / f"{cname}/src/unit.rt"
                    orig = unit_rt.read_text()
                    mutated = re.sub(
                        r"(?s)// BEGIN spec\n.*?// END spec\n",
                        f"// BEGIN spec\n{neg_spec}// END spec\n",
                        orig,
                    )
                    mutated = re.sub(
                        r"(?s)    // BEGIN implementation\n.*?    // END implementation\n",
                        f"    // BEGIN implementation\n{neg_impl}    // END implementation\n",
                        mutated,
                    )
                    unit_rt.write_text(mutated)
                    bn = subprocess.run(baz_cmd, cwd=ws, env=env, capture_output=True, text=True, timeout=300)
                    self.assertNotEqual(bn.returncode, 0, f"{cname} negative mutant must fail proof")
                    combined = bn.stdout + "\n" + bn.stderr
                    self.assertIn("returns-clause-", combined, f"{cname} expected named returns-clause goal:\n{combined[-1000:]}")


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
