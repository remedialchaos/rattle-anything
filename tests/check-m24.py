"""M24 acceptance suite: expanded digest-pinned proof_lib packs and multi-file module-aware repair loop.

Offline mode: python3 -B tests/check-m24.py CLI
Live Rattle mode: python3 -B tests/check-m24.py CLI --tree TREE [--work WORK]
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

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "feasibility/rattle"))
import proof_lib  # noqa: E402


def base_digest(files: dict[str, str]) -> str:
    h = sha256()
    for rel in sorted(files):
        rb = rel.encode("utf-8")
        cb = files[rel].encode("utf-8")
        h.update(struct.pack("<Q", len(rb)))
        h.update(rb)
        h.update(struct.pack("<Q", len(cb)))
        h.update(cb)
    return h.hexdigest()


def run_cli(args, *, expect_ok=True, timeout=30):
    proc = subprocess.run([str(CLI), *args], capture_output=True, text=True, timeout=timeout)
    if expect_ok and proc.returncode != 0:
        raise AssertionError(f"CLI failed ({proc.returncode}): {args}\n{proc.stderr}\n{proc.stdout}")
    if not expect_ok and proc.returncode == 0:
        raise AssertionError(f"CLI unexpectedly succeeded: {args}\n{proc.stdout}")
    return proc


class M24Tests(unittest.TestCase):
    def test_offline_proof_lib_catalog_and_module_repair_controls(self):
        cat = proof_lib.load_catalog()
        by_id = {m["id"]: m for m in cat["modules"]}
        for mod_id in ("vec_invariants", "string_utf8", "struct_fields", "option_result"):
            self.assertIn(mod_id, by_id)
        self.assertIn("result_map_ok_nat", by_id["option_result"]["exports"])
        self.assertIn("result_and_then_ok_nat", by_id["option_result"]["exports"])

        # Compose all 4 new/extended packs together
        composed, prov = proof_lib.compose_specs(
            ["vec_invariants", "string_utf8", "struct_fields", "option_result"]
        )
        self.assertEqual(len(prov["modules"]), 4)
        self.assertIn(b"vec_push_len", composed)
        self.assertIn(b"utf8_char_width", composed)
        self.assertIn(b"pair_fst_preserved", composed)
        self.assertIn(b"result_map_ok_nat", composed)

        # Multi-file module-scoped repair validator + pre-export packet checks
        with TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            frozen_base = {
                "m24_lib/BUILD.bazel": 'load("@rattle//bazel:rules.bzl", "rattle_library")\nrattle_library(name = "m24_lib", proved = True)\n',
                "m24_lib/specs/Lib.antt": "mod specs where\n",
                "m24_lib/proofs/Lib.antt": "pub from Rattle.core.specs.Lemmas.Auto use auto as default_tactic\n",
                "m24_lib/src/lib.rt": (
                    "#[total]\n"
                    "pub fn clamp_u8(x: u8) -> u8\n"
                    "// BEGIN spec\n"
                    "    ensures capped { result ≤ 100 }\n"
                    "// END spec\n"
                    "{\n"
                    "    // BEGIN implementation\n"
                    "    x\n"
                    "    // END implementation\n"
                    "}\n"
                ),
                "m24_app/src/main.rt": (
                    "#[total]\n"
                    "pub fn run(x: u8) -> u8\n"
                    "// BEGIN spec\n"
                    "    ensures ok { result ≤ 100 }\n"
                    "// END spec\n"
                    "{\n"
                    "    // BEGIN implementation\n"
                    "    m24_lib::clamp_u8(x)\n"
                    "    // END implementation\n"
                    "}\n"
                ),
                "m24_app_refute/src/lib.rt": "// frozen refuter\n",
            }
            bd = base_digest(frozen_base)
            base_path = tdir / "base.json"
            base_path.write_text(json.dumps(frozen_base))

            # 1. Valid multi-file repair patch (impl region + proof file) accepted
            good_patch = {
                "m24_lib/src/lib.rt": frozen_base["m24_lib/src/lib.rt"].replace(
                    "    // BEGIN implementation\n    x\n    // END implementation\n",
                    "    // BEGIN implementation\n    if x > 100 { 100 } else { x }\n    // END implementation\n",
                ),
                "m24_lib/proofs/Lib.antt": "pub from Rattle.core.specs.Lemmas.Auto use auto as default_tactic\n-- tuned\n",
            }
            p_good = tdir / "good.json"
            p_good.write_text(json.dumps(good_patch))
            res_ok = run_cli([
                "__scaffold-validate-module-repair",
                "--base", str(base_path), "--base-digest", bd, "--patch", str(p_good),
            ])
            self.assertEqual(json.loads(res_ok.stdout)["status"], "ok")

            # 2. Pre-build negative controls: contract edit, spec edit, BUILD edit, refute edit, axiom edit, stale base
            bad_patches = [
                ("contract_edit", {"m24_lib/src/lib.rt": frozen_base["m24_lib/src/lib.rt"].replace("result ≤ 100", "result ≤ 255")}),
                ("spec_edit", {"m24_lib/specs/Lib.antt": "mod specs where\n-- tampered\n"}),
                ("build_edit", {"m24_lib/BUILD.bazel": "rattle_library(name = 'm24_lib', proved = False)\n"}),
                ("refute_edit", {"m24_app_refute/src/lib.rt": "// tampered\n"}),
                ("axiom_edit", {"m24_lib/proofs/Lib.antt": "axiom cheat : ⊥\n"}),
            ]
            for label, patch_obj in bad_patches:
                pp = tdir / f"bad_{label}.json"
                pp.write_text(json.dumps(patch_obj))
                run_cli(
                    [
                        "__scaffold-validate-module-repair",
                        "--base", str(base_path), "--base-digest", bd, "--patch", str(pp),
                    ],
                    expect_ok=False,
                )

            # Stale base digest rejected
            run_cli(
                [
                    "__scaffold-validate-module-repair",
                    "--base", str(base_path), "--base-digest", "0" * 64, "--patch", str(p_good),
                ],
                expect_ok=False,
            )

            # 3. Pre-export packet checks: clean packet passes; path leakage & oversized packet rejected
            clean_pkt = tdir / "pkt_clean.json"
            clean_pkt.write_text(json.dumps({"target": "//m24_lib:m24_lib", "goal": "returns-clause-capped"}))
            run_cli(["__scaffold-check-packet", str(clean_pkt)])

            leak_pkt = tdir / "pkt_leak.json"
            leak_pkt.write_text(json.dumps({"target": "//m24_lib:m24_lib", "path": "/home/user/secret"}))
            run_cli(["__scaffold-check-packet", str(leak_pkt)], expect_ok=False)

            esc_leak = tdir / "pkt_esc_leak.json"
            esc_leak.write_text('{"target":"//m24_lib:m24_lib","path":"\\u002fhome\\u002fuser\\u002fsecret"}')
            run_cli(["__scaffold-check-packet", str(esc_leak)], expect_ok=False)

            huge_pkt = tdir / "pkt_huge.json"
            huge_pkt.write_text('{"pad":"' + ("a" * 40000) + '"}')
            run_cli(["__scaffold-check-packet", str(huge_pkt)], expect_ok=False)

    def test_live_rattle_new_proof_packs_and_multifile_repair(self):
        if TREE is None:
            self.skipTest("pass --tree TREE to run live Rattle M24 proof_lib and repair acceptance")

        with TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            ws = (WORK / "external") if WORK is not None else (tdir / "ws")
            ws.mkdir(parents=True, exist_ok=True)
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

            (ws / ".bazelversion").write_text("9.3.1\n")
            (ws / "MODULE.bazel").write_text(
                'bazel_dep(name = "rattle")\n'
                f'local_path_override(module_name = "rattle", path = {json.dumps(str(TREE / "rattle"))})\n'
            )

            # 1. Prove all 4 new/extended proof_lib packs in one library + verify each near-miss fails at returns-clause-*
            pack_pkg = "m24_packs"
            if (ws / pack_pkg).exists():
                shutil.rmtree(ws / pack_pkg)
            for sub in ("src", "specs", "proofs"):
                (ws / pack_pkg / sub).mkdir(parents=True)
            (ws / pack_pkg / "BUILD.bazel").write_text(
                'load("@rattle//bazel:rules.bzl", "rattle_library")\n'
                f'rattle_library(name = "{pack_pkg}", proved = True)\n'
            )
            composed, _ = proof_lib.compose_specs(
                ["vec_invariants", "string_utf8", "struct_fields", "option_result"]
            )
            (ws / pack_pkg / "specs/Lib.antt").write_bytes(composed)
            (ws / pack_pkg / "proofs/Lib.antt").write_text(
                "pub from Rattle.core.specs.Lemmas.Auto use auto as default_tactic\n"
            )
            good_packs_rt = (
                "#[total]\n"
                "pub fn check_vec() -> u8 ensures vec_ok { result ≡ specs.vec_push_len [] 7 } { 1 }\n\n"
                "#[total]\n"
                "pub fn check_utf8() -> u8 ensures utf8_ok { result ≡ specs.utf8_char_width 65 } { 1 }\n\n"
                "#[total]\n"
                "pub fn check_struct() -> bool ensures struct_ok { result ≡ specs.pair_fst_preserved 4 9 4 } { true }\n\n"
                "#[total]\n"
                "pub fn check_res_map() -> Result<u8, u8>\n"
                "    ensures res_map_ok { result ≡ specs.result_map_ok_nat (λ n. n) (Err 3) }\n"
                "{ Err(3) }\n"
            )
            (ws / pack_pkg / "src/lib.rt").write_text(good_packs_rt)
            r_packs = bazel_build(f"//{pack_pkg}:{pack_pkg}")
            self.assertEqual(r_packs.returncode, 0, f"m24_packs failed:\n{r_packs.stdout}\n{r_packs.stderr}")

            # Near-miss failure on vec_push_len (returns 0 instead of 1)
            (ws / pack_pkg / "src/lib.rt").write_text(good_packs_rt.replace("{ 1 }\n\n#[total]\npub fn check_utf8", "{ 0 }\n\n#[total]\npub fn check_utf8"))
            r_nm = bazel_build(f"//{pack_pkg}:{pack_pkg}")
            self.assertNotEqual(r_nm.returncode, 0)
            self.assertIn("returns-clause-vec_ok", r_nm.stdout + "\n" + r_nm.stderr)
            (ws / pack_pkg / "src/lib.rt").write_text(good_packs_rt)

            # 2. Multi-file bounded repair loop (m24_lib + m24_app) with broken impl -> repair -> clean build -> 256/256 replay
            for pkg in ("m24_lib", "m24_app"):
                if (ws / pkg).exists():
                    shutil.rmtree(ws / pkg)
                for sub in ("src", "specs", "proofs"):
                    (ws / pkg / sub).mkdir(parents=True)

            (ws / "m24_lib/BUILD.bazel").write_text(
                'load("@rattle//bazel:rules.bzl", "rattle_library")\n'
                'rattle_library(name = "m24_lib", proved = True)\n'
            )
            (ws / "m24_app/BUILD.bazel").write_text(
                'load("@rattle//bazel:rules.bzl", "rattle_binary")\n'
                'rattle_binary(name = "m24_app", proved = True, deps = ["//m24_lib", "@rattle//library/std"])\n'
            )
            (ws / "m24_lib/specs/Lib.antt").write_text("mod specs where\n")
            (ws / "m24_lib/proofs/Lib.antt").write_text(
                "pub from Rattle.core.specs.Lemmas.Auto use auto as default_tactic\n"
            )
            broken_lib = (
                "#[total]\n"
                "pub fn clamp_u8(x: u8) -> u8\n"
                "// BEGIN spec\n"
                "    ensures capped { result ≤ 100 }\n"
                "// END spec\n"
                "{\n"
                "    // BEGIN implementation\n"
                "    x\n"
                "    // END implementation\n"
                "}\n"
            )
            (ws / "m24_lib/src/lib.rt").write_text(broken_lib)
            (ws / "m24_app/specs/Lib.antt").write_text("mod specs where\n")
            (ws / "m24_app/proofs/Lib.antt").write_text(
                "pub from Rattle.core.specs.Lemmas.Auto use auto as default_tactic\n"
            )
            (ws / "m24_app/src/main.rt").write_text(
                "use std::io::{self, Read};\n\n"
                "#[unconfined]\n"
                "fn main() -> u8 {\n"
                "    let mut input = Vec::new();\n"
                "    if io::stdin().take(1025).read_to_end(&mut input).is_err() { return 1; }\n"
                "    let mut out = Vec::new();\n"
                "    let mut i: usize = 0;\n"
                "    while i < input.len() {\n"
                "        out.push(m24_lib::clamp_u8(input[i]));\n"
                "        i += 1;\n"
                "    }\n"
                "    match io::write_all(1, out.as_slice()) {\n"
                "        Ok(()) => 0,\n"
                "        Err(_) => 1,\n"
                "    }\n"
                "}\n"
            )

            # Attempt 1: diagnose broken goal in m24_lib
            r_broken = bazel_build("//m24_app:m24_app")
            self.assertNotEqual(r_broken.returncode, 0)
            goals = re.findall(r"goal ([^,\n]+), line ", r_broken.stdout + "\n" + r_broken.stderr)
            self.assertIn("returns-clause-capped", goals)

            # Emit redacted packet and verify pre-export check passes
            pkt_path = tdir / "goal_pkt.json"
            pkt_path.write_text(json.dumps({"target": "//m24_lib:m24_lib", "goals": goals}))
            run_cli(["__scaffold-check-packet", str(pkt_path)])

            # Attempt 2: validate multi-file repair patch through __scaffold-validate-module-repair, apply, rebuild
            frozen_base = {"m24_lib/src/lib.rt": broken_lib}
            bd = base_digest(frozen_base)
            fixed_lib = broken_lib.replace(
                "    // BEGIN implementation\n    x\n    // END implementation\n",
                "    // BEGIN implementation\n    if x > 100 { 100 } else { x }\n    // END implementation\n",
            )
            bp = tdir / "base_live.json"
            bp.write_text(json.dumps(frozen_base))
            pp = tdir / "patch_live.json"
            pp.write_text(json.dumps({"m24_lib/src/lib.rt": fixed_lib}))
            run_cli(["__scaffold-validate-module-repair", "--base", str(bp), "--base-digest", bd, "--patch", str(pp)])

            (ws / "m24_lib/src/lib.rt").write_text(fixed_lib)
            r_fixed = bazel_build("//m24_app:m24_app")
            self.assertEqual(r_fixed.returncode, 0, f"repaired m24_app failed:\n{r_fixed.stdout}\n{r_fixed.stderr}")
            exe = ws / "bazel-bin/m24_app/m24_app"
            self.assertEqual(exe.read_bytes(), exe.with_suffix(".verdict").read_bytes())
            self.assertFalse(exe.with_suffix(".verdict.axioms").exists())

            # Fresh final 256/256 replay
            rep = subprocess.run([str(exe)], input=bytes(range(256)), capture_output=True, timeout=15)
            self.assertEqual(rep.returncode, 0)
            self.assertEqual(rep.stdout, bytes(min(x, 100) for x in range(256)))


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
