#!/usr/bin/env python3
"""M17 verification suite for the generalized `python-pure` source adapter.

Runs comprehensive offline checks by default (and prints explicit NOT RUN for live
Rattle proofs). Pass `--tree PATH` pointing to pinned Rattle `3237c149` to execute the
full live qualification acceptance lane for `clamp_i32`, `count_byte`, and live negative controls.
"""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / 'feasibility/adapters'))
sys.path.insert(0, str(REPO_ROOT / 'feasibility/rattle'))

import kit  # noqa: E402
import python_pure  # noqa: E402


CLAMP_PY = """\
\"\"\"Clamp signed 32-bit integer into [lo, hi], returning lo if lo > hi.\"\"\"

def clamp_i32(x: int, lo: int, hi: int) -> int:
    if lo > hi:
        return lo
    if x < lo:
        return lo
    if x > hi:
        return hi
    return x
"""

COUNT_BYTE_PY = """\
def count_byte(haystack: bytes, target: 'u8') -> 'u32':
    total = 0
    for b in haystack:
        if b == target and total < 4294967295:
            total += 1
    return total
"""

COUNT_BYTE_SPECS = """\
mod specs where

from Prim.Native.Nat use ℕ, ◌+◌
from native.Bool use eqb
from std.Bool use cond
from std.List use List, [], ◌∷◌

abbrev pub occurrences : ℕ → List ℕ → ℕ
occurrences _ [] = 0
occurrences target (b ∷ tail) = cond (eqb b target) 1 0 + occurrences target tail
"""

COUNT_BYTE_INVARIANTS = """\
from RattleGenerated.Prelude use ThisTarget
mod invariants ⦃this_target : ThisTarget⦄ where

from Prim.Native.Nat use min, ◌+◌
from Rattle.python_count_byte_f15535af.crate.given use unit-count_byte-given
from Rattle.python_count_byte_f15535af.specs use occurrences
from native.List use length
from std.Path use ◌≡◌

abbrev pub unit-count_byte {𝓁} : unit-count_byte-given {𝓁, _}
unit-count_byte = record {
  loop-bytes = λ now. min (now.total + occurrences now.target now.bytes.now) 4294967295 ≡ min (occurrences now.target now.haystack.now) 4294967295;
  loop-bytes-measure = λ now. length now.bytes;
}
"""

EXPECTED_CASES_V2_KEYS = {
    'schema', 'unit', 'unit_key', 'wire_schema', 'reference_sha256',
    'exhaustive', 'total_records', 'boundary_cases', 'boundary_truncated',
    'boundary_dropped', 'witness_cases', 'literal_neighbor_cases',
    'seeded_cases', 'truncation_applicable', 'cases',
}
EXPECTED_CASES_V2_ROW_KEYS = {
    'stdin_sha256', 'stdin_len', 'stdout_sha256', 'stdout_len',
    'stdout_hex', 'status', 'stderr',
}


def fail(msg: str) -> None:
    print(f'FAIL: {msg}', file=sys.stderr)
    raise SystemExit(1)


def run_cli(cli: Path, args: list[str | Path], *, expect: int | None = 0, timeout: int = 120):
    proc = subprocess.run(
        [str(cli), *(str(a) for a in args)],
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if expect is not None and proc.returncode != expect:
        fail(
            f'command exited {proc.returncode} (expected {expect}): {[str(cli), *(str(a) for a in args)]}\n'
            f'stdout:\n{proc.stdout[:4000]}\nstderr:\n{proc.stderr[:2000]}'
        )
    return proc


def patch_unit_rt(template_text: str, spec_lines: str, impl_lines: str) -> str:
    b_spec = '// BEGIN spec\n'
    e_spec = '// END spec\n'
    b_impl = '    // BEGIN implementation\n'
    e_impl = '    // END implementation\n'
    pre, rest = template_text.split(b_spec, 1)
    _, after_spec = rest.split(e_spec, 1)
    mid, rest2 = after_spec.split(b_impl, 1)
    _, post = rest2.split(e_impl, 1)
    return f'{pre}{b_spec}{spec_lines}{e_spec}{mid}{b_impl}{impl_lines}{e_impl}{post}'


def check_cases_v2_schema(doc: dict, label: str) -> None:
    if set(doc.keys()) != EXPECTED_CASES_V2_KEYS:
        fail(f'{label}: cases-v2 keys mismatch: {sorted(doc.keys())}')
    if doc['schema'] != 'rattle-anything/cases-v2' or doc['wire_schema'] != 'rattle-anything/wire-v1':
        fail(f'{label}: unexpected schema fields: {doc["schema"]}, {doc["wire_schema"]}')
    if not isinstance(doc['cases'], list) or not doc['cases']:
        fail(f'{label}: empty cases list')
    for idx, row in enumerate(doc['cases']):
        if set(row.keys()) != EXPECTED_CASES_V2_ROW_KEYS:
            fail(f'{label} row[{idx}]: row keys mismatch: {sorted(row.keys())}')
        if row['status'] != 0 or row['stderr'] != '':
            fail(f'{label} row[{idx}]: unexpected status/stderr: {row}')
        if row['stdout_len'] > 4096 and row['stdout_hex'] is not None:
            fail(f'{label} row[{idx}]: expected stdout_hex=None for >4096 B')
        if row['stdout_len'] <= 4096 and row['stdout_hex'] is None:
            fail(f'{label} row[{idx}]: expected non-None stdout_hex for <=4096 B')


def prepare_clamp_candidate(scaffold_dir: Path, dest: Path) -> tuple[Path, Path, Path]:
    shutil.copytree(scaffold_dir, dest)
    unit_rt = dest / 'src/unit.rt'
    tmpl = unit_rt.read_text()
    spec = (
        '    ensures inverted { hi <ℤ lo → result ≡ lo }\n'
        '    ensures below { lo ≤ℤ hi → x <ℤ lo → result ≡ lo }\n'
        '    ensures above { lo ≤ℤ hi → hi <ℤ x → result ≡ hi }\n'
        '    ensures inside { lo ≤ℤ x → x ≤ℤ hi → result ≡ x }\n'
    )
    impl = (
        '    if lo > hi {\n'
        '        lo\n'
        '    } else if x < lo {\n'
        '        lo\n'
        '    } else if x > hi {\n'
        '        hi\n'
        '    } else {\n'
        '        x\n'
        '    }\n'
    )
    unit_rt.write_text(patch_unit_rt(tmpl, spec, impl))

    contract = json.loads((dest / 'contract.json').read_text())
    contract['clauses'] = [
        {
            'origin': ['my clamp.v1.py:clamp_i32'],
            'domain': 'Total over all (x, lo, hi) in i32^3.',
            'failure': 'Total pure function without panic or side effects.',
            'postcondition': 'Returns lo if lo > hi, else clamps x to [lo, hi].',
            'examples': [
                {'input': [2, 5, 3], 'expected': 5, 'refutation': 3},
                {'input': [9, 2, 5], 'expected': 5, 'refutation': 2},
            ],
        }
    ]
    (dest / 'contract.json').write_text(json.dumps(contract, indent=2) + '\n')

    false_impl = (
        '    if lo > hi {\n'
        '        lo\n'
        '    } else if x < lo {\n'
        '        lo\n'
        '    } else if x > hi {\n'
        '        lo\n'
        '    } else {\n'
        '        x\n'
        '    }\n'
    )
    false_path = dest.parent / 'clamp_false.rt'
    false_path.write_text(patch_unit_rt(tmpl, spec, false_impl))

    wrong_spec = (
        '    ensures inverted { hi <ℤ lo → result ≡ lo }\n'
        '    ensures below { lo ≤ℤ hi → x <ℤ lo → result ≡ lo }\n'
        '    ensures above { lo ≤ℤ hi → hi <ℤ x → result ≡ lo }\n'
        '    ensures inside { lo ≤ℤ x → x ≤ℤ hi → result ≡ x }\n'
    )
    wrong_path = dest.parent / 'clamp_wrong.rt'
    wrong_path.write_text(patch_unit_rt(tmpl, wrong_spec, false_impl))
    return dest, false_path, wrong_path


def prepare_count_byte_candidate(scaffold_dir: Path, dest: Path) -> tuple[Path, Path, Path]:
    shutil.copytree(scaffold_dir, dest)
    unit_rt = dest / 'src/unit.rt'
    tmpl = unit_rt.read_text()
    spec = '    ensures counted { result ≡ min (specs.occurrences target haystack.now) 4294967295 }\n'
    impl = (
        '    let mut bytes = haystack;\n'
        '    let mut total: u32 = 0;\n'
        '    while let [first, rest @ ..] = bytes {\n'
        '        if *first == target && total < 4294967295 {\n'
        '            total += 1;\n'
        '        }\n'
        '        bytes = rest;\n'
        '    }\n'
        '    total\n'
    )
    unit_rt.write_text(patch_unit_rt(tmpl, spec, impl))
    (dest / 'specs/Lib.antt').write_text(COUNT_BYTE_SPECS)
    (dest / 'proofs/Invariants.antt').write_text(COUNT_BYTE_INVARIANTS)

    contract = json.loads((dest / 'contract.json').read_text())
    contract['clauses'] = [
        {
            'origin': ['count_byte.py:count_byte'],
            'domain': 'Total over haystack: &[u8] (replay up to 4098 B) and target: u8.',
            'failure': 'Total pure loop saturating at u32::MAX without panic or overflow.',
            'postcondition': 'Returns min(occurrences(target, haystack), 4294967295).',
            'examples': [
                {'input': [[], 42], 'expected': 0, 'refutation': 1},
                {'input': [[42, 9, 42], 42], 'expected': 2, 'refutation': 0},
            ],
        }
    ]
    (dest / 'contract.json').write_text(json.dumps(contract, indent=2) + '\n')

    # Must keep the loop because candidate proofs/Invariants.antt specifies loop-bytes (E1).
    zero_impl = (
        '    let mut bytes = haystack;\n'
        '    let mut total: u32 = 0;\n'
        '    while let [first, rest @ ..] = bytes {\n'
        '        if *first == target && total < 4294967295 {\n'
        '            total += 1;\n'
        '        }\n'
        '        bytes = rest;\n'
        '    }\n'
        '    0\n'
    )
    false_path = dest.parent / 'count_false.rt'
    false_path.write_text(patch_unit_rt(tmpl, spec, zero_impl))

    wrong_spec = '    ensures zero { result ≡ 0 }\n'
    wrong_path = dest.parent / 'count_wrong.rt'
    wrong_path.write_text(patch_unit_rt(tmpl, wrong_spec, zero_impl))
    return dest, false_path, wrong_path


def test_offline_positive(cli: Path, tmp: Path) -> tuple[Path, Path, Path, Path]:
    src_dir = tmp / 'src'
    src_dir.mkdir()
    work_dir = tmp / 'work'
    work_dir.mkdir()

    # 1. clamp_i32 with spaces and dot in filename; determinism across two record runs
    clamp_src = src_dir / 'my clamp.v1.py'
    clamp_src.write_text(CLAMP_PY)
    an = json.loads(run_cli(cli, [
        'adapter', 'analyze', 'python-pure', clamp_src,
        '--unit', 'clamp_i32', '--sig', '(i32, i32, i32) -> i32', '--json',
    ]).stdout)
    if an['status'] != 'pass' or an['analysis']['unit'] != 'python::clamp_i32':
        fail(f'clamp_i32 analyze failed: {an}')

    rec1 = json.loads(run_cli(cli, [
        'adapter', 'record', 'python-pure', clamp_src,
        '--unit', 'clamp_i32', '--sig', '(i32, i32, i32) -> i32',
        '--work', work_dir / 'w-clamp-1', '--json',
    ]).stdout)
    rec2 = json.loads(run_cli(cli, [
        'adapter', 'record', 'python-pure', clamp_src,
        '--unit', 'clamp_i32', '--sig', '(i32, i32, i32) -> i32',
        '--work', work_dir / 'w-clamp-2', '--json',
    ]).stdout)
    if rec1['status'] != 'pass' or rec1['unit_slug'] != 'python_clamp_i32_8968bac8' or rec1['recorded'] != 384:
        fail(f'clamp_i32 record1 unexpected: {rec1}')
    if rec1['recording_sha256'] != rec2['recording_sha256'] or rec1['draft_scaffold_sha256'] != rec2['draft_scaffold_sha256']:
        fail('two independent clamp_i32 record runs were not byte-identical')
    pub1 = json.loads((work_dir / 'w-clamp-1' / ('adapter-' + rec1['run']) / 'public.json').read_text())
    check_cases_v2_schema(pub1, 'clamp_i32')

    # 2. count_byte (no --sig, large slice corpus > 256 KiB JSON)
    count_src = src_dir / 'count_byte.py'
    count_src.write_text(COUNT_BYTE_PY)
    rec_cb = json.loads(run_cli(cli, [
        'adapter', 'record', 'python-pure', count_src,
        '--unit', 'count_byte', '--work', work_dir / 'w-count', '--json',
    ]).stdout)
    if rec_cb['status'] != 'pass' or rec_cb['unit_slug'] != 'python_count_byte_f15535af' or rec_cb['recorded'] != 198:
        fail(f'count_byte record unexpected: {rec_cb}')
    pub_cb = json.loads((work_dir / 'w-count' / ('adapter-' + rec_cb['run']) / 'public.json').read_text())
    check_cases_v2_schema(pub_cb, 'count_byte')

    # 3. find_byte (Option[u32]), xor_sum_4 (bytes[4]), toggle_flag (bool->bool), const_42 (()->u8),
    #    u16->u64 exhaustive (65536 records, 524288 B stdout, stdout_hex is None), multi-def selection, unseen clip_u16
    extras = [
        (
            'find_byte.py',
            "def find_byte(haystack: bytes, target: 'u8') -> 'Option[u32]':\n"
            "    idx = 0\n"
            "    for b in haystack:\n"
            "        if b == target:\n"
            "            return idx\n"
            "        idx += 1\n"
            "    return None\n",
            'find_byte', None, None,
        ),
        (
            'xor_sum_4.py',
            "def xor_sum_4(buf: 'bytes[4]') -> 'u8':\n"
            "    return buf[0] ^ buf[1] ^ buf[2] ^ buf[3]\n",
            'xor_sum_4', None, None,
        ),
        (
            'toggle_flag.py',
            "def toggle_flag(flag: bool) -> bool:\n    return not flag\n",
            'toggle_flag', None, 2,
        ),
        (
            'const_42.py',
            "def const_42() -> 'u8':\n    return 42\n",
            'const_42', None, 1,
        ),
        (
            'widen_u16.py',
            "def widen_u16(x: 'u16') -> 'u64':\n    return x * 1000\n",
            'widen_u16', None, 65536,
        ),
        (
            'multi_def.py',
            "def helper(a: int) -> int:\n    return a + 1\n\n"
            "def clip_u16(x: int, limit: int) -> int:\n"
            "    return limit if x > limit else x\n",
            'clip_u16', '(u16, u16) -> u16', None,
        ),
        (
            'neg_divmod.py',
            "def floor_div(a: 'i32', b: 'i32') -> 'i32':\n"
            "    if b == 0 or (a == -2147483648 and b == -1):\n"
            "        return 0\n"
            "    return a // b\n",
            'floor_div', None, None,
        ),
    ]
    for fname, code, fn, sig, expect_count in extras:
        p = src_dir / fname
        p.write_text(code)
        cmd = ['adapter', 'record', 'python-pure', p, '--unit', fn, '--work', work_dir / f'w-{fn}', '--json']
        if sig:
            cmd.extend(['--sig', sig])
        rep = json.loads(run_cli(cli, cmd).stdout)
        if rep['status'] != 'pass':
            fail(f'{fn} record failed: {rep}')
        if expect_count is not None and rep['recorded'] != expect_count:
            fail(f'{fn}: expected {expect_count} records, got {rep["recorded"]}')
        pub = json.loads((work_dir / f'w-{fn}' / ('adapter-' + rep['run']) / 'public.json').read_text())
        check_cases_v2_schema(pub, fn)
        if fn == 'widen_u16':
            if not pub['exhaustive'] or pub['cases'][0]['stdout_len'] != 524288 or pub['cases'][0]['stdout_hex'] is not None:
                fail(f'widen_u16 exhaustive cases-v2 mismatch: {pub}')

    # Verify Python floor-division negative semantics directly on (-7, 2) -> (-4, 1)
    divmod_src = src_dir / 'exact_divmod.py'
    divmod_src.write_text("def neg_mod(a: 'i32', b: 'i32') -> 'i32':\n    if b == 0:\n        return 0\n    return a % b\n")
    ci, ci_sha, ci_ver = python_pure.resolve_canonical_interpreter()
    dm_bytes = divmod_src.read_bytes()
    dm_an = python_pure.analyze_bytes(
        divmod_src, dm_bytes, 'neg_mod', None, 4098,
        canonical_interpreter=ci, interpreter_sha256=ci_sha, interpreter_version=ci_ver,
    )
    import struct
    out_dm = python_pure.observe_wire_batches(
        ci, ci_ver, dm_bytes, dm_an, [struct.pack('<ii', -7, 2)], None
    )[0]
    if struct.unpack('<i', out_dm)[0] != 1:
        fail(f'expected Python -7 % 2 == 1, got {struct.unpack("<i", out_dm)[0]}')

    # 4. Canonical interpreter resolution (symlink -> real, direct real, broken symlink -> fail)
    sym_py = tmp / 'py-symlink'
    sym_py.symlink_to(ci)
    c1, d1, v1 = python_pure.resolve_canonical_interpreter(str(sym_py))
    c2, d2, v2 = python_pure.resolve_canonical_interpreter(str(ci))
    if (c1, d1, v1) != (c2, d2, v2) or c1 != ci:
        fail(f'canonical interpreter resolution diverged: {(c1, d1, v1)} vs {(c2, d2, v2)}')
    broken_py = tmp / 'py-broken'
    broken_py.symlink_to(tmp / 'does-not-exist-python')
    try:
        python_pure.resolve_canonical_interpreter(str(broken_py))
        fail('broken interpreter symlink was not rejected')
    except ValueError:
        pass

    print('PASS offline positive discovery, recording, schema parity, and interpreter resolution')
    return clamp_src, Path(rec1['scaffold_dir']), count_src, Path(rec_cb['scaffold_dir'])


def test_offline_negative_ast(cli: Path, tmp: Path) -> None:
    bad_cases: list[tuple[str, bytes, str, str | None]] = [
        ('import', b"import os\ndef f(x: 'u8') -> 'u8':\n    return x\n", 'f', None),
        ('future_import', b"from __future__ import annotations\ndef f(x: 'u8') -> 'u8':\n    return x\n", 'f', None),
        ('coding_cookie', b"# -*- coding: latin-1 -*-\ndef f(x: 'u8') -> 'u8':\n    return x\n", 'f', None),
        ('utf8_bom', b"\xef\xbb\xbfdef f(x: 'u8') -> 'u8':\n    return x\n", 'f', None),
        ('non_ascii_nfkc', "def f(ｘ: 'u8') -> 'u8':\n    return ｘ\n".encode('utf-8'), 'f', None),
        ('dup_param', b"def f(x: 'u8', x: 'u8') -> 'u8':\n    return x\n", 'f', None),
        ('sibling_builtin_shadow', b"def abs(x: int) -> int:\n    return 0\ndef f(x: 'i32') -> 'i32':\n    return abs(x)\n", 'f', None),
        ('sibling_effect_call', b"def bad(x: int) -> int:\n    return print(x)\ndef f(x: 'u8') -> 'u8':\n    return x\n", 'f', None),
        ('sibling_ann_call', b"def bad(x: print(1)) -> int:\n    return 0\ndef f(x: 'u8') -> 'u8':\n    return x\n", 'f', None),
        ('top_level_assign', b"X = 1\ndef f(x: 'u8') -> 'u8':\n    return x\n", 'f', None),
        ('decorator', b"@dec\ndef f(x: 'u8') -> 'u8':\n    return x\n", 'f', None),
        ('type_params', b"def f[T](x: 'u8') -> 'u8':\n    return x\n", 'f', None),
        ('global_stmt', b"def f(x: 'u8') -> 'u8':\n    global g\n    return x\n", 'f', None),
        ('attribute', b"def f(x: 'u8') -> 'u8':\n    return x.bit_length()\n", 'f', None),
        ('reserved_data', b"def f(data: bytes) -> 'u8':\n    return 0\n", 'f', None),
        ('reserved_fn', b"def fn(x: 'u8') -> 'u8':\n    return x\n", 'fn', None),
        ('reserved_match', b"def match(x: 'u8') -> 'u8':\n    return x\n", 'match', None),
        ('reserved_main', b"def main(x: 'u8') -> 'u8':\n    return x\n", 'main', None),
        ('coerce_if_int', b"def f(x: 'u8') -> 'u8':\n    if x:\n        return 1\n    return 0\n", 'f', None),
        ('coerce_if_bytes', b"def f(haystack: bytes) -> 'u8':\n    if haystack:\n        return 1\n    return 0\n", 'f', None),
        ('coerce_while_int', b"def f(x: 'u8') -> 'u8':\n    while x:\n        break\n    return 0\n", 'f', None),
        ('coerce_while_bytes', b"def f(haystack: bytes) -> 'u8':\n    while haystack:\n        break\n    return 0\n", 'f', None),
        ('coerce_not_int', b"def f(x: 'u8') -> bool:\n    return not x\n", 'f', None),
        ('coerce_or_int', b"def f(x: 'u8') -> 'u8':\n    return x or 0\n", 'f', None),
        ('coerce_bool_add', b"def f(flag: bool) -> 'u8':\n    return flag + 1\n", 'f', None),
        ('coerce_true_eq_1', b"def f(x: 'u8') -> bool:\n    return True == 1\n", 'f', None),
        ('coerce_neg_bool', b"def f(flag: bool) -> 'i8':\n    return -flag\n", 'f', None),
        ('true_div', b"def f(x: 'u8') -> 'u8':\n    return x / 2\n", 'f', None),
        ('float_lit', b"def f(x: 'u8') -> 'u8':\n    y = 1.0\n    return x\n", 'f', None),
        ('pow_op', b"def f(x: 'u8') -> 'u8':\n    return x ** 2\n", 'f', None),
        ('uninit_annassign', b"def f(x: 'u8') -> 'u8':\n    y: int\n    return x\n", 'f', None),
        ('mismatch_annassign', b"def f(x: 'u8') -> 'u8':\n    y: bool = 1\n    return x\n", 'f', None),
        ('local_u8_ann', b"def f(x: 'u8') -> 'u8':\n    y: 'u8' = 0\n    return y\n", 'f', None),
        ('augassign_bool', b"def f(flag: bool) -> bool:\n    flag += 1\n    return flag\n", 'f', None),
        ('augassign_unbound', b"def f(x: 'u8') -> 'u8':\n    z += 1\n    return x\n", 'f', None),
        ('branch_retype', b"def f(flag: bool) -> 'u8':\n    if flag:\n        y = 1\n    y = True\n    return 0\n", 'f', None),
        ('unassigned_after_if', b"def f(flag: bool) -> 'u8':\n    if flag:\n        y = 1\n    return y\n", 'f', None),
        ('unassigned_after_for', b"def f(n: 'u8') -> 'u8':\n    for i in range(n):\n        y = i\n    return y\n", 'f', None),
        ('loop_only_return_while', b"def f(x: 'u8') -> 'u8':\n    while True:\n        return x\n", 'f', None),
        ('loop_only_return_for', b"def f(x: 'u8') -> 'u8':\n    for i in range(1):\n        return x\n", 'f', None),
        ('bare_return', b"def f(x: 'u8') -> 'Option[u8]':\n    return\n", 'f', None),
        ('unreachable_stmt', b"def f(x: 'u8') -> 'u8':\n    return x\n    y = 1\n", 'f', None),
        ('syntax_error', b"def f(x: 'u8') -> 'u8':\n    return (\n", 'f', None),
        ('deep_ast_depth', (b"def f(x: 'u8') -> 'u8':\n    return " + b'0 + (' * 70 + b'x' + b')' * 70 + b'\n'), 'f', None),
        ('deep_parse_recursion', (b"def f(x: 'u8') -> 'u8':\n    return " + b'(' * 250 + b'x' + b')' * 250 + b'\n'), 'f', None),
        ('invalid_escape', b'def f(x: \'u8\') -> \'u8\':\n    "\\d"\n    return x\n', 'f', None),
        ('ambiguous_int_no_sig', b"def f(x: int) -> int:\n    return x\n", 'f', None),
        ('recursion', b"def f(x: 'u8') -> 'u8':\n    return f(x)\n", 'f', None),
    ]

    neg_dir = tmp / 'neg-ast'
    neg_dir.mkdir()
    for label, raw, fn, sig in bad_cases:
        p = neg_dir / f'{label}.py'
        p.write_bytes(raw)
        cmd = ['adapter', 'analyze', 'python-pure', p, '--unit', fn, '--json']
        if sig:
            cmd.extend(['--sig', sig])
        proc = run_cli(cli, cmd, expect=1)
        rep = json.loads(proc.stdout)
        if rep['status'] != 'blocked':
            fail(f'negative AST case {label} was not blocked: {rep}')

    # Symlink, hardlink, and >64 KiB source checks
    good_src = neg_dir / 'good.py'
    good_src.write_text("def id_u8(x: 'u8') -> 'u8':\n    return x\n")
    sym_src = neg_dir / 'sym.py'
    sym_src.symlink_to(good_src)
    if json.loads(run_cli(cli, ['adapter', 'analyze', 'python-pure', sym_src, '--unit', 'id_u8', '--json'], expect=1).stdout)['status'] != 'blocked':
        fail('symlink source was not blocked')

    hl_base = neg_dir / 'hl_base.py'
    hl_base.write_text("def id_u8(x: 'u8') -> 'u8':\n    return x\n")
    hl_alias = neg_dir / 'hl_alias.py'
    os.link(hl_base, hl_alias)
    if json.loads(run_cli(cli, ['adapter', 'analyze', 'python-pure', hl_alias, '--unit', 'id_u8', '--json'], expect=1).stdout)['status'] != 'blocked':
        fail('hardlinked source was not blocked')

    big_src = neg_dir / 'big.py'
    big_src.write_bytes(b"def id_u8(x: 'u8') -> 'u8':\n    return x\n" + b'#' * 70000 + b'\n')
    if json.loads(run_cli(cli, ['adapter', 'analyze', 'python-pure', big_src, '--unit', 'id_u8', '--json'], expect=1).stdout)['status'] != 'blocked':
        fail('>64 KiB source was not blocked')

    print(f'PASS offline negative AST/file controls ({len(bad_cases) + 3} cases)')


def test_offline_negative_runtime_and_transport(cli: Path, tmp: Path) -> None:
    rt_src_dir = tmp / 'neg-rt-src'
    rt_src_dir.mkdir()
    rt_work_dir = tmp / 'neg-rt-work'
    rt_work_dir.mkdir()
    runtime_cases = [
        ('overflow_ret_hi', "def f(x: 'u8') -> 'u8':\n    return x + 1\n"),
        ('overflow_ret_lo', "def f(x: 'u8') -> 'u8':\n    return x - 1\n"),
        ('zero_div', "def f(x: 'u8') -> 'u8':\n    return x // 0\n"),
        ('index_err', "def f(haystack: bytes) -> 'u8':\n    return haystack[0]\n"),
        ('rlimit_as_shift', "def f(x: 'u32') -> 'u32':\n    return (1 << x) & 1\n"),
        ('rlimit_cpu_loop', "def f(x: 'u8') -> 'u8':\n    while True:\n        pass\n    return x\n"),
    ]
    for label, code in runtime_cases:
        p = rt_src_dir / f'{label}.py'
        p.write_text(code)
        proc = run_cli(
            cli,
            ['adapter', 'record', 'python-pure', p, '--unit', 'f', '--work', rt_work_dir / f'w-{label}', '--json'],
            expect=1,
            timeout=30,
        )
        rep = json.loads(proc.stdout)
        if rep['status'] != 'blocked':
            fail(f'runtime negative {label} was not blocked: {rep}')

    # Exact-type bool vs int rejection in wire encoder
    for ret_dict, bad_val in [
        ({'kind': 'scalar', 'ty': 'u8'}, True),
        ({'kind': 'scalar', 'ty': 'bool'}, 1),
        ({'kind': 'option', 'inner': 'u8'}, False),
    ]:
        try:
            python_pure.encode_wire_ret(ret_dict, bad_val)
            fail(f'encode_wire_ret accepted {bad_val!r} for {ret_dict}')
        except ValueError:
            pass

    # Double-observation mismatch rejection
    ci, ci_sha, ci_ver = python_pure.resolve_canonical_interpreter()
    id_src = rt_src_dir / 'id_u8.py'
    id_src.write_text("def id_u8(x: 'u8') -> 'u8':\n    return x\n")
    id_bytes = id_src.read_bytes()
    id_an = python_pure.analyze_bytes(
        id_src, id_bytes, 'id_u8', None, 4098,
        canonical_interpreter=ci, interpreter_sha256=ci_sha, interpreter_version=ci_ver,
    )
    orig_obs = python_pure._observe_one_batch
    calls = {'n': 0}

    def flaky_obs(*a, **kw):
        calls['n'] += 1
        return b'\x01' if calls['n'] == 1 else b'\x02'

    python_pure._observe_one_batch = flaky_obs
    try:
        try:
            python_pure.observe_wire_batches(ci, ci_ver, id_bytes, id_an, [b'\x01'], None)
            fail('double-observation mismatch was not rejected')
        except ValueError as exc:
            if 'non-deterministic' not in str(exc):
                fail(f'unexpected error for mismatch: {exc}')
    finally:
        python_pure._observe_one_batch = orig_obs

    # Over-limit transport refusal
    try:
        python_pure.run_bounded_subprocess(
            [str(ci), '-I', '-S', '-B', '-c', 'import sys; sys.stdout.buffer.write(b"x" * 4096)'],
            env={}, timeout=5.0, max_stdout=1024, max_stderr=1024,
        )
        fail('over-limit stdout was not rejected')
    except ValueError as exc:
        if 'exceeded' not in str(exc):
            fail(f'unexpected transport limit error: {exc}')

    print('PASS offline negative runtime, rlimit, double-observation, and transport controls')


def test_offline_negative_qualify_and_cli_guards(cli: Path, tmp: Path, clamp_src: Path, clamp_scaffold: Path) -> None:
    qdir = tmp / 'neg-qualify'
    qdir.mkdir()
    base_cand, base_false, base_wrong = prepare_clamp_candidate(clamp_scaffold, qdir / 'base-cand')
    dummy_tree = qdir / 'dummy-tree'
    dummy_tree.mkdir()

    def run_q(label: str, cand: Path, false_rt: Path, *, wrong_rt: Path | None = None, expected_goal: str | None = None):
        cmd = [
            'adapter', 'qualify', 'python-pure', clamp_src,
            '--unit', 'clamp_i32', '--sig', '(i32, i32, i32) -> i32',
            '--work', qdir / f'w-{label}', '--tree', dummy_tree,
            '--candidate', cand, '--false-contract', false_rt, '--json',
        ]
        if wrong_rt is not None:
            cmd.extend(['--wrong-port', wrong_rt])
        if expected_goal is not None:
            cmd.extend(['--expected-goal', expected_goal])
        rep = json.loads(run_cli(cli, cmd, expect=1).stdout)
        if rep['status'] != 'blocked':
            fail(f'qualify negative {label} was not blocked: {rep}')
        return rep.get('error', '')

    # 1. Tampered BUILD.bazel
    c1 = qdir / 'c-tamper-build'
    shutil.copytree(base_cand, c1)
    (c1 / 'BUILD.bazel').write_text('# tampered\n')
    if 'BUILD.bazel' not in run_q('tamper-build', c1, base_false):
        fail('tampered BUILD.bazel did not fail at expected check')

    # 2. Tampered src/main.rt
    c2 = qdir / 'c-tamper-main'
    shutil.copytree(base_cand, c2)
    (c2 / 'src/main.rt').write_text('// tampered\n')
    if 'main.rt' not in run_q('tamper-main', c2, base_false):
        fail('tampered src/main.rt did not fail at expected check')

    # 3. Modified signature in src/unit.rt
    c3 = qdir / 'c-bad-sig'
    shutil.copytree(base_cand, c3)
    (c3 / 'src/unit.rt').write_text((c3 / 'src/unit.rt').read_text().replace('i32', 'i64'))
    run_q('bad-sig', c3, base_false)

    # 4. TODO in spec
    c4 = qdir / 'c-todo'
    shutil.copytree(base_cand, c4)
    (c4 / 'src/unit.rt').write_text((c4 / 'src/unit.rt').read_text().replace('ensures inverted', 'ensures todo_inv'))
    run_q('todo', c4, base_false)

    # 5. requires clause
    c5 = qdir / 'c-requires'
    shutil.copytree(base_cand, c5)
    (c5 / 'src/unit.rt').write_text((c5 / 'src/unit.rt').read_text().replace('// BEGIN spec\n', '// BEGIN spec\n    requires r { x ≡ x }\n'))
    run_q('requires', c5, base_false)

    # 6. Unnamed ensures
    c6 = qdir / 'c-unnamed'
    shutil.copytree(base_cand, c6)
    (c6 / 'src/unit.rt').write_text((c6 / 'src/unit.rt').read_text().replace('ensures inverted {', 'ensures {'))
    run_q('unnamed', c6, base_false)

    # 7. Duplicate ensures name
    c7 = qdir / 'c-dup-ensures'
    shutil.copytree(base_cand, c7)
    (c7 / 'src/unit.rt').write_text((c7 / 'src/unit.rt').read_text().replace('ensures below {', 'ensures inverted {'))
    run_q('dup-ensures', c7, base_false)

    # 8. Missing contract.json
    c8 = qdir / 'c-no-contract'
    shutil.copytree(base_cand, c8)
    (c8 / 'contract.json').unlink()
    run_q('no-contract', c8, base_false)

    # 9. Corrupt contract.json
    c9 = qdir / 'c-bad-contract'
    shutil.copytree(base_cand, c9)
    (c9 / 'contract.json').write_text('{not json')
    run_q('bad-contract', c9, base_false)

    # 10. < 2 witnesses
    c10 = qdir / 'c-one-witness'
    shutil.copytree(base_cand, c10)
    doc10 = json.loads((c10 / 'contract.json').read_text())
    doc10['clauses'][0]['examples'] = doc10['clauses'][0]['examples'][:1]
    (c10 / 'contract.json').write_text(json.dumps(doc10))
    run_q('one-witness', c10, base_false)

    # 11. Witness disagreeing with Python
    c11 = qdir / 'c-wrong-witness'
    shutil.copytree(base_cand, c11)
    doc11 = json.loads((c11 / 'contract.json').read_text())
    doc11['clauses'][0]['examples'][0]['expected'] = 4
    (c11 / 'contract.json').write_text(json.dumps(doc11))
    err11 = run_q('wrong-witness', c11, base_false)
    if 'disagrees with Python' not in err11:
        fail(f'wrong witness error mismatch: {err11}')

    # 12. --false-contract editing ensures
    run_q('false-edits-spec', base_cand, base_wrong)

    # 13. --wrong-port editing spec only
    spec_only = qdir / 'spec_only.rt'
    spec_only.write_text((base_cand / 'src/unit.rt').read_text().replace('ensures inside', 'ensures inside2'))
    run_q('wrong-spec-only', base_cand, base_false, wrong_rt=spec_only)

    # 14. Arbitrary auxiliary --expected-goal
    err14 = run_q('bad-expected-goal', base_cand, base_false, expected_goal='overflow_add-unused')
    if 'expected-goal' not in err14:
        fail(f'arbitrary expected-goal error mismatch: {err14}')

    # 15. Direct unit tests for kit.validate_false_contract_action
    allowed = ['returns-clause-above', 'returns-clause-below']
    ok_goal = kit.validate_false_contract_action(
        {
            'exit': 1,
            'category': 'obligation',
            'goals': [{'file': 'adapter/r1/false_contract/slug1/src/unit.rt', 'name': 'returns-clause-above'}],
        },
        run_id='r1', slug='slug1', allowed_return_goals=allowed, expected_goal='returns-clause-above',
    )
    if ok_goal != 'returns-clause-above':
        fail(f'validate_false_contract_action failed on valid goal: {ok_goal}')

    for label, bad_action in [
        ('wrong_file', {'exit': 1, 'category': 'obligation', 'goals': [{'file': 'src/main.rt', 'name': 'returns-clause-above'}]}),
        ('wrong_goal', {'exit': 1, 'category': 'obligation', 'goals': [{'file': 'src/unit.rt', 'name': 'overflow_add-x'}]}),
        ('no_goals', {'exit': 1, 'category': 'obligation', 'goals': []}),
        ('resource', {'exit': 1, 'category': 'resource', 'goals': [{'file': 'src/unit.rt', 'name': 'returns-clause-above'}]}),
        ('unsupported', {'exit': 1, 'category': 'unsupported', 'goals': [{'file': 'src/unit.rt', 'name': 'returns-clause-above'}]}),
        ('tool', {'exit': 1, 'category': 'tool', 'goals': [{'file': 'src/unit.rt', 'name': 'returns-clause-above'}]}),
    ]:
        try:
            kit.validate_false_contract_action(bad_action, run_id='r1', slug='slug1', allowed_return_goals=allowed)
            fail(f'validate_false_contract_action accepted {label}')
        except ValueError:
            pass

    # 16. CLI guards on pinned M7 adapters (flag presence tracked even at default value 4098)
    for pinned in ('python-calendar', 'js-leap', 'go-leap', 'c-leap'):
        for bad_flags in (['--unit', 'f'], ['--sig', '(u8) -> u8'], ['--max-slice-len', '4098']):
            run_cli(cli, ['adapter', 'analyze', pinned, *bad_flags], expect=2)
    # Pinned adapter argument-order parity preserved
    js_rec = json.loads(run_cli(cli, ['adapter', 'record', 'js-leap', '--work', qdir / 'w-js-parity', '--json']).stdout)
    if js_rec['status'] != 'pass':
        fail(f'pinned js-leap parity broken: {js_rec}')

    print('PASS offline negative qualify controls, dynamic-stage guards, and pinned CLI guards')


def test_live_acceptance(cli: Path, tree: Path, tmp: Path,
                         clamp_src: Path, clamp_scaffold: Path,
                         count_src: Path, count_scaffold: Path,
                         work_override: Path | None = None) -> None:
    live_dir = tmp / 'live'
    live_dir.mkdir()
    w_live = work_override if work_override is not None else (live_dir / 'work-live')
    w_live.mkdir(parents=True, exist_ok=True)

    # 1. Unit 1: clamp_i32 full qualification (reuses w_live/external Bazel output_base across all stages)
    c_cand, c_false, c_wrong = prepare_clamp_candidate(clamp_scaffold, live_dir / 'clamp-cand')
    rep_clamp = json.loads(run_cli(
        cli,
        [
            'adapter', 'qualify', 'python-pure', clamp_src,
            '--unit', 'clamp_i32', '--sig', '(i32, i32, i32) -> i32',
            '--work', w_live, '--tree', tree,
            '--candidate', c_cand, '--false-contract', c_false,
            '--expected-goal', 'returns-clause-above', '--wrong-port', c_wrong, '--json',
        ],
        timeout=1800,
    ).stdout)
    if (
        rep_clamp['status'] != 'pass'
        or rep_clamp['refute'] != 'pass'
        or rep_clamp['proof'] != 'pass'
        or rep_clamp['replay'] != 'pass'
        or rep_clamp['recorded'] != 386
        or rep_clamp['holdouts'] != 32
        or rep_clamp['controls']['proof_rejected'] != 'returns-clause-above'
    ):
        fail(f'clamp_i32 live qualification unexpected: {rep_clamp}')
    rr_c = rep_clamp['controls']['replay_rejected']
    if rr_c['first_mismatch']['index'] != 243:
        fail(f'clamp_i32 wrong_port first_mismatch expected index 243, got {rr_c}')
    if not any(w['index'] == 257 and w['expected_hex'] == '05000000' and w['actual_hex'] == '02000000' for w in rr_c['witness_mismatches']):
        fail(f'clamp_i32 wrong_port missing witness [9, 2, 5] mismatch at 257: {rr_c}')
    clamp_folder = w_live / ('adapter-' + rep_clamp['run'])
    check_cases_v2_schema(json.loads((clamp_folder / 'public.json').read_text()), 'live clamp public')
    check_cases_v2_schema(json.loads((clamp_folder / 'private.json').read_text()), 'live clamp private')
    if 'private_records_sha256' not in rep_clamp or 'private_file_sha256' not in rep_clamp:
        fail(f'missing distinct private hashes in clamp_i32 report: {rep_clamp}')
    seed_hex = sha256((clamp_folder / 'seed').read_bytes()).hexdigest()
    if not (w_live / 'adapter-seeds' / seed_hex).is_file():
        fail('missing retired seed marker for clamp_i32')
    print(
        f"PASS live Unit 1 clamp_i32: recorded={rep_clamp['recorded']} holdouts={rep_clamp['holdouts']} "
        f"first_mismatch={rr_c['first_mismatch']['index']} witness_mismatches={len(rr_c['witness_mismatches'])}",
        flush=True,
    )

    # 2. Unit 2: count_byte full qualification (reuses warm w_live/external Bazel output_base)
    b_cand, b_false, b_wrong = prepare_count_byte_candidate(count_scaffold, live_dir / 'count-cand')
    rep_count = json.loads(run_cli(
        cli,
        [
            'adapter', 'qualify', 'python-pure', count_src,
            '--unit', 'count_byte',
            '--work', w_live, '--tree', tree,
            '--candidate', b_cand, '--false-contract', b_false,
            '--expected-goal', 'returns-clause-counted', '--wrong-port', b_wrong, '--json',
        ],
        timeout=900,
    ).stdout)
    if (
        rep_count['status'] != 'pass'
        or rep_count['refute'] != 'pass'
        or rep_count['proof'] != 'pass'
        or rep_count['replay'] != 'pass'
        or rep_count['recorded'] != 200
        or rep_count['holdouts'] != 32
        or rep_count['controls']['proof_rejected'] != 'returns-clause-counted'
    ):
        fail(f'count_byte live qualification unexpected: {rep_count}')
    rr_b = rep_count['controls']['replay_rejected']
    if rr_b['first_mismatch']['index'] != 7:
        fail(f'count_byte wrong_port first_mismatch expected index 7, got {rr_b}')
    if not any(w['index'] == 71 and w['expected_hex'] == '02000000' and w['actual_hex'] == '00000000' for w in rr_b['witness_mismatches']):
        fail(f'count_byte wrong_port missing witness [[42, 9, 42], 42] mismatch at 71: {rr_b}')
    count_folder = w_live / ('adapter-' + rep_count['run'])
    check_cases_v2_schema(json.loads((count_folder / 'public.json').read_text()), 'live count public')
    check_cases_v2_schema(json.loads((count_folder / 'private.json').read_text()), 'live count private')
    print(
        f"PASS live Unit 2 count_byte: recorded={rep_count['recorded']} holdouts={rep_count['holdouts']} "
        f"first_mismatch={rr_b['first_mismatch']['index']} witness_mismatches={len(rr_b['witness_mismatches'])}",
        flush=True,
    )

    # 3. Live negative control 1: vacuous ensures `x ≡ x` fails refute with returns-clause-contradiction
    vac_cand = live_dir / 'vac-cand'
    shutil.copytree(c_cand, vac_cand)
    tmpl = (clamp_scaffold / 'src/unit.rt').read_text()
    vac_unit = patch_unit_rt(
        tmpl,
        '    ensures vac { x ≡ x }\n',
        '    if lo > hi { lo } else if x < lo { lo } else if x > hi { hi } else { x }\n',
    )
    (vac_cand / 'src/unit.rt').write_text(vac_unit)
    vac_false = live_dir / 'vac_false.rt'
    vac_false.write_text(patch_unit_rt(tmpl, '    ensures vac { x ≡ x }\n', '    0\n'))
    rep_vac = json.loads(run_cli(
        cli,
        [
            'adapter', 'qualify', 'python-pure', clamp_src,
            '--unit', 'clamp_i32', '--sig', '(i32, i32, i32) -> i32',
            '--work', w_live, '--tree', tree,
            '--candidate', vac_cand, '--false-contract', vac_false, '--json',
        ],
        expect=1,
        timeout=600,
    ).stdout)
    if rep_vac['status'] != 'blocked' or rep_vac['refute'] != 'blocked':
        fail(f'vacuous contract was not blocked at refute: {rep_vac}')
    refute_log = (w_live / ('adapter-' + rep_vac['run']) / 'refute.log').read_text(errors='replace')
    if 'returns-clause-contradiction' not in refute_log:
        fail(f'vacuous refute log missing returns-clause-contradiction:\n{refute_log[:1200]}')
    print('PASS live negative 1: vacuous x ≡ x rejected at refute (returns-clause-contradiction)', flush=True)

    # 4. Live negative control 2: unrelated overflow in --false-contract refused (no returns-clause-* goal)
    ovf_false = live_dir / 'ovf_false.rt'
    c_unit_text = (c_cand / 'src/unit.rt').read_text()
    ovf_impl = (
        '    let _unused: i32 = x + 1;\n'
        '    if lo > hi {\n'
        '        lo\n'
        '    } else if x < lo {\n'
        '        lo\n'
        '    } else if x > hi {\n'
        '        hi\n'
        '    } else {\n'
        '        x\n'
        '    }\n'
    )
    ovf_false.write_text(patch_unit_rt(tmpl, c_unit_text.split('// BEGIN spec\n', 1)[1].split('// END spec\n', 1)[0], ovf_impl))
    rep_ovf = json.loads(run_cli(
        cli,
        [
            'adapter', 'qualify', 'python-pure', clamp_src,
            '--unit', 'clamp_i32', '--sig', '(i32, i32, i32) -> i32',
            '--work', w_live, '--tree', tree,
            '--candidate', c_cand, '--false-contract', ovf_false, '--json',
        ],
        expect=1,
        timeout=600,
    ).stdout)
    if rep_ovf['status'] != 'blocked' or 'non-return goals' not in rep_ovf.get('error', ''):
        fail(f'unrelated overflow false-contract not rejected properly: {rep_ovf}')
    print('PASS live negative 2: unrelated overflow --false-contract refused (no returns-clause-* goal)', flush=True)

    # 5. Live negative control 3: impl-only undefined ident fails as category == "tool" and is refused
    tool_false = live_dir / 'tool_false.rt'
    tool_false.write_text(patch_unit_rt(tmpl, c_unit_text.split('// BEGIN spec\n', 1)[1].split('// END spec\n', 1)[0], '    nonexistent_var\n'))
    rep_tool = json.loads(run_cli(
        cli,
        [
            'adapter', 'qualify', 'python-pure', clamp_src,
            '--unit', 'clamp_i32', '--sig', '(i32, i32, i32) -> i32',
            '--work', w_live, '--tree', tree,
            '--candidate', c_cand, '--false-contract', tool_false, '--json',
        ],
        expect=1,
        timeout=600,
    ).stdout)
    if rep_tool['status'] != 'blocked' or rep_tool['builds'][-1].get('category') != 'tool':
        fail(f'impl-only tool error false-contract not classified/refused properly: {rep_tool}')
    print('PASS live negative 3: impl-only undefined ident classified as tool error and refused', flush=True)

    # 6. Symlinked adapter-seeds refused fail-closed (temporarily swap adapter-seeds on warm w_live)
    seeds_dir = w_live / 'adapter-seeds'
    seeds_bak = w_live / 'adapter-seeds-bak'
    decoy = live_dir / 'seed-decoy'
    decoy.mkdir()
    seeds_dir.rename(seeds_bak)
    try:
        seeds_dir.symlink_to(decoy)
        rep_sym = json.loads(run_cli(
            cli,
            [
                'adapter', 'qualify', 'python-pure', clamp_src,
                '--unit', 'clamp_i32', '--sig', '(i32, i32, i32) -> i32',
                '--work', w_live, '--tree', tree,
                '--candidate', c_cand, '--false-contract', c_false,
                '--expected-goal', 'returns-clause-above', '--json',
            ],
            expect=1,
            timeout=600,
        ).stdout)
        if rep_sym['status'] != 'blocked' or 'linked seed registry' not in rep_sym.get('error', ''):
            fail(f'symlinked adapter-seeds was not refused: {rep_sym}')
    finally:
        if seeds_dir.is_symlink():
            seeds_dir.unlink()
        if seeds_bak.exists():
            seeds_bak.rename(seeds_dir)
    print('PASS live negative 4: symlinked adapter-seeds refused fail-closed', flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('cli', type=Path)
    parser.add_argument('--tree', type=Path, default=None)
    parser.add_argument('--work', type=Path, default=None)
    args = parser.parse_args()
    cli = args.cli.resolve(strict=True)

    with TemporaryDirectory(prefix='rattle-m17-') as td:
        tmp = Path(td).resolve()
        clamp_src, clamp_scaffold, count_src, count_scaffold = test_offline_positive(cli, tmp)
        test_offline_negative_ast(cli, tmp)
        test_offline_negative_runtime_and_transport(cli, tmp)
        test_offline_negative_qualify_and_cli_guards(cli, tmp, clamp_src, clamp_scaffold)
        if args.tree is not None:
            work_override = args.work.resolve(strict=False) if args.work is not None else None
            test_live_acceptance(cli, args.tree.resolve(strict=True), tmp,
                                 clamp_src, clamp_scaffold, count_src, count_scaffold,
                                 work_override=work_override)
        else:
            print('NOT RUN: live Rattle proofs require --tree PATH')


if __name__ == '__main__':
    main()
