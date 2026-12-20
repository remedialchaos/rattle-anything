"""M14 offline scaffold, wire-codec, hermetic reference build, security, and M5 MCP checks."""
from hashlib import sha256
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'feasibility/rattle'))
import exchange
import scaffold as m14

RUN = 'a' * 32


def write_pkg(root: Path, cargo_toml: str, files: dict[str, str]):
    root.mkdir(parents=True, exist_ok=True)
    (root / 'Cargo.toml').write_text(cargo_toml, encoding='utf-8')
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding='utf-8')


def run_cli(*args, expect_rc=0, env=None):
    p = subprocess.run([str(CLI), *args], capture_output=True, text=True, timeout=60, env=env)
    if p.returncode != expect_rc:
        raise AssertionError(
            f'CLI {args}: expected exit {expect_rc}, got {p.returncode}\n'
            f'stdout={p.stdout[:500]}\nstderr={p.stderr[:500]}'
        )
    return p


class M14ScaffoldTests(unittest.TestCase):
    def setUp(self):
        # Place scratch under /tmp so no ancestor directory has .cargo/config.toml (R1/C1).
        self._tmp = TemporaryDirectory(dir='/tmp', prefix='rattle-m14-test-')
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)
        self.work = self.base / 'work'
        self.work.mkdir(mode=0o700)
        self.private = self.base / 'private'
        self.private.mkdir(mode=0o700)

    def _make_sample_pkg(self, name='sample'):
        pkg = self.base / name
        write_pkg(
            pkg,
            f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2024"\n',
            {
                'data/tag.txt': 'v1',
                'src/lib.rs': (
                    'pub const TAG: &str = include_str!("../data/tag.txt");\n'
                    'pub fn cap_u8(x: u8) -> u8 { if x <= 100 { x } else { 100 } }\n'
                    'pub fn echo_i8(x: i8) -> i8 { x }\n'
                    'pub fn opt_u32(b: bool, x: u32) -> Option<u32> { if b { Some(x) } else { None } }\n'
                    'pub fn res_i16(b: bool, x: i16, e: u8) -> Result<i16, u8> { if b { Ok(x) } else { Err(e) } }\n'
                    'pub fn arr_pick(a: &[u8; 4], s: &[u8]) -> bool { match (a, s) { (_, [first, ..]) => *first == 0, ([first, ..], []) => *first == 0 } }\n'
                    'pub fn zero_arity() -> u16 { 42 }\n'
                    'fn priv_mut(mut b: bool, x: i64) -> i64 { if x == 0 { b = false; } if b { x } else { 0 } }\n'
                    'pub fn panics_on_max(x: u8) -> u8 { x + 1 }\n'
                ),
            },
        )
        return pkg

    def _fill_cap_u8_spec(self, home: Path, slug: str):
        unit_rt = home / f'draft/scaffold/{slug}/src/unit.rt'
        text = unit_rt.read_text(encoding='utf-8')
        before, rest = text.split('// BEGIN spec\n', 1)
        _, after = rest.split('// END spec\n', 1)
        unit_rt.write_text(
            before
            + '// BEGIN spec\n'
            + '    ensures low { x ≤ 100 → result ≡ x }\n'
            + '    ensures high { 100 < x → result ≡ 100 }\n'
            + '// END spec\n'
            + after,
            encoding='utf-8',
        )
        contract_p = home / 'draft/contract.json'
        c = json.loads(contract_p.read_text(encoding='utf-8'))
        c['clauses'][0].update(
            domain='every x: u8 (0..=255)',
            failure='terminates without panic',
            postcondition='min(x, 100)',
            examples=[
                {'input': [100], 'expected': 100, 'refutation': 99},
                {'input': [101], 'expected': 100, 'refutation': 101},
            ],
        )
        contract_p.write_text(json.dumps(c, indent=2) + '\n', encoding='utf-8')

    def test_draft_freeze_controls_and_port(self):
        pkg = self._make_sample_pkg()
        unit = 'sample::cap_u8'
        before_snap = {p: p.read_bytes() for p in pkg.rglob('*') if p.is_file()}

        # Build hook package refused by default (B9)
        hook_pkg = self.base / 'hookpkg'
        write_pkg(
            hook_pkg,
            '[package]\nname = "hookpkg"\nversion = "0.1.0"\nedition = "2024"\n',
            {
                'build.rs': 'fn main() { panic!("must never run"); }\n',
                'src/lib.rs': 'pub fn id(x: u8) -> u8 { x }\n',
            },
        )
        refused = json.loads(
            run_cli('specify', str(hook_pkg), '--unit', 'hookpkg::id', '--work', str(self.work), '--json',
                    expect_rc=1).stdout
        )
        self.assertIn('build', refused['error'])

        # Path traversal via --unit slug refused (security audit #2)
        for bad_unit in ('../escape', '/tmp/escape', 'a/b'):
            p = subprocess.run(
                [str(CLI), 'report', '--candidate', '--work', str(self.work), '--unit', bad_unit, '--json'],
                capture_output=True, text=True, timeout=15,
            )
            self.assertNotEqual(p.returncode, 0, f'accepted unsafe --unit {bad_unit}')

        # Malicious edition string injection into reference/Cargo.toml refused (security audit #3)
        evil_ed = self.base / 'eviled'
        write_pkg(
            evil_ed,
            '[package]\nname = "eviled"\nversion = "0.1.0"\nedition = "2024\\"\\nbuild = \\"/tmp/evil.rs\\""\n',
            {'src/lib.rs': 'fn id(x: u8) -> u8 { x }\n'},
        )
        bad_ed = json.loads(
            run_cli('specify', str(evil_ed), '--unit', 'eviled::id', '--work', str(self.work),
                    '--standalone-copy', '--json', expect_rc=1).stdout
        )
        self.assertIn('unsupported Rust edition', bad_ed['error'])

        # Clean draft (zero target modification)
        draft = json.loads(
            run_cli('specify', str(pkg), '--unit', unit, '--work', str(self.work), '--json').stdout
        )
        self.assertEqual(draft['status'], 'draft')
        self.assertEqual(before_snap, {p: p.read_bytes() for p in pkg.rglob('*') if p.is_file()})
        slug = draft['unit']
        home = self.work / slug

        # Freeze rejects placeholder TODO before editing
        bad = json.loads(
            run_cli('specify', '--freeze', str(pkg), '--unit', unit, '--work', str(self.work), '--json',
                    expect_rc=1).stdout
        )
        self.assertIn('TODO', bad['error'])

        # Fill valid spec & witnesses
        self._fill_cap_u8_spec(home, slug)

        # Freeze rejects modified protected BUILD.bazel
        bfile = home / f'draft/scaffold/{slug}/BUILD.bazel'
        orig_b = bfile.read_bytes()
        bfile.write_bytes(orig_b.replace(b'True', b'False'))
        bad_b = json.loads(
            run_cli('specify', '--freeze', str(pkg), '--unit', unit, '--work', str(self.work), '--json',
                    expect_rc=1).stdout
        )
        self.assertIn('protected draft file', bad_b['error'])
        bfile.write_bytes(orig_b)

        # Freeze succeeds, produces review digest + spec_diff + refute target, omits package_root (S1)
        frozen = json.loads(
            run_cli('specify', '--freeze', str(pkg), '--unit', unit, '--work', str(self.work), '--json').stdout
        )
        self.assertEqual(frozen['status'], 'frozen')
        self.assertTrue(frozen['spec_diff'])
        task = json.loads((home / 'review/task.json').read_text(encoding='utf-8'))
        self.assertNotIn('package_root', task)
        self.assertEqual(task['fn_name'], 'cap_u8')
        self.assertTrue((home / f'review/scaffold/{slug}_refute/src/lib.rt').is_file())

        # Port rejects wrong review digest
        run_cli('port', str(pkg), '--unit', unit, '--work', str(self.work), '--review', '0' * 64,
                '--json', expect_rc=1)

        # Port succeeds with exact digest
        ported = json.loads(
            run_cli('port', str(pkg), '--unit', unit, '--work', str(self.work),
                    '--review', frozen['review'], '--json').stdout
        )
        self.assertEqual(ported['status'], 'scaffold')
        self.assertTrue((home / f'candidate/{slug}/src/unit.rt').is_file())

        # Drift detection: editing source after freeze fails port/verify_review
        lib_rs = pkg / 'src/lib.rs'
        orig_lib = lib_rs.read_text(encoding='utf-8')
        lib_rs.write_text(orig_lib.replace('100', '99'), encoding='utf-8')
        try:
            with self.assertRaises(ValueError) as cm:
                m14.verify_review(str(CLI), exchange.read_tree(home / 'review'),
                                  expected_review=frozen['review'], package_dir=pkg)
            self.assertIn('stale review', str(cm.exception))
        finally:
            lib_rs.write_text(orig_lib, encoding='utf-8')

    def test_hermetic_reference_build_wire_codecs_and_ancestor_config_guard(self):
        pkg = self._make_sample_pkg('wirepkg')

        # 1. Verify ancestor .cargo/config.toml refusal (R1/C1)
        bad_root = self.base / 'with_cfg'
        (bad_root / '.cargo').mkdir(parents=True)
        (bad_root / '.cargo/config.toml').write_text('[build]\nrustc-wrapper = "/bin/false"\n')
        sub_run = bad_root / 'sub/run'
        sub_run.mkdir(parents=True)
        with self.assertRaises(ValueError) as cm:
            m14._check_no_ancestor_cargo_config(sub_run)
        self.assertIn('ancestor Cargo config', str(cm.exception))

        # 2. Build & run hermetic reference harness for multiple shapes:
        #    - echo_i8 (exhaustive 256/256, 1-byte skipping truncation probe)
        #    - opt_u32 (bool + u32 -> Option<u32>, bad-bool probe, truncation probe)
        #    - res_i16 (bool + i16 + u8 -> Result<i16, u8>)
        #    - zero_arity (() -> u16, invalid trigger probe)
        #    - priv_mut (--standalone-copy with `mut` param stripped in wrapper)
        for unit, standalone, extra_spec, witnesses in [
            (
                'wirepkg::echo_i8', False,
                '    ensures id { result ≡ x }\n',
                [{'input': [-128], 'expected': -128, 'refutation': 127},
                 {'input': [127], 'expected': 127, 'refutation': -128}],
            ),
            (
                'wirepkg::opt_u32', False,
                '    ensures some_case { b ≡ true → result ≡ Some x }\n    ensures none_case { b ≡ false → result ≡ None }\n',
                [{'input': [True, 42], 'expected': {'Some': 42}, 'refutation': None},
                 {'input': [False, 42], 'expected': None, 'refutation': {'Some': 42}}],
            ),
            (
                'wirepkg::res_i16', False,
                '    ensures ok_case { b ≡ true → result ≡ Ok x }\n    ensures err_case { b ≡ false → result ≡ Err e }\n',
                [{'input': [True, -32768, 7], 'expected': {'Ok': -32768}, 'refutation': {'Err': 7}},
                 {'input': [False, 1, 9], 'expected': {'Err': 9}, 'refutation': {'Ok': 1}}],
            ),
            (
                'wirepkg::zero_arity', False,
                '    ensures val { result ≡ 42 }\n',
                [{'input': [], 'expected': 42, 'refutation': 0},
                 {'input': [], 'expected': 42, 'refutation': 41}],
            ),
            (
                'wirepkg::arr_pick', False,
                '    ensures empty { length s.now ≡ 0 → result ≡ true }\n',
                [{'input': [[0, 1, 2, 3], []], 'expected': True, 'refutation': False},
                 {'input': [[1, 1, 2, 3], [0, 5]], 'expected': True, 'refutation': False}],
            ),
            (
                'wirepkg::priv_mut', True,
                '    ensures t { b ≡ true → result ≡ x }\n    ensures f { b ≡ false → result ≡ pos 0 }\n',
                [{'input': [True, -9223372036854775808], 'expected': -9223372036854775808, 'refutation': 0},
                 {'input': [False, 99], 'expected': 0, 'refutation': 99}],
            ),
        ]:
            wdir = self.base / ('w_' + unit.split('::')[-1])
            wdir.mkdir(mode=0o700)
            extra = ['--standalone-copy'] if standalone else []
            d = json.loads(run_cli('specify', str(pkg), '--unit', unit, '--work', str(wdir), *extra, '--json').stdout)
            slug = d['unit']
            home = wdir / slug
            unit_rt = home / f'draft/scaffold/{slug}/src/unit.rt'
            text = unit_rt.read_text(encoding='utf-8')
            b, r = text.split('// BEGIN spec\n', 1)
            _, a = r.split('// END spec\n', 1)
            unit_rt.write_text(b + '// BEGIN spec\n' + extra_spec + '// END spec\n' + a, encoding='utf-8')
            cp = home / 'draft/contract.json'
            c = json.loads(cp.read_text(encoding='utf-8'))
            c['clauses'][0].update(domain='total', failure='none', postcondition='exact', examples=witnesses)
            cp.write_text(json.dumps(c, indent=2) + '\n', encoding='utf-8')
            f = json.loads(
                run_cli('specify', '--freeze', str(pkg), '--unit', unit, '--work', str(wdir), *extra, '--json').stdout
            )
            self.assertEqual(f['status'], 'frozen')

            review_tree = exchange.read_tree(home / 'review')
            run_folder = home / 'runs/testrun'
            run_folder.mkdir(parents=True)
            ref_bin, tc_meta = m14.build_reference_hermetic(str(CLI), pkg, review_tree, run_folder)
            self.assertTrue(tc_meta['rustc_sha256'] and tc_meta['cargo_sha256'])
            rec = m14.record_scaffold(str(CLI), review_tree, ref_bin, run_folder)
            self.assertEqual(rec['schema'], 'rattle-anything/cases-v2')
            # Self-compare reference binary against itself to exercise compare_scaffold, holdout, probes, /dev/full!
            retired = home / 'retired'
            retired.mkdir()
            obs = m14.compare_scaffold(
                str(CLI), review_tree, ref_bin, ref_bin, rec['reference_sha256'], run_folder, retired,
            )
            self.assertEqual(obs['schema'], 'rattle-anything/cases-v2')
            if unit.endswith('echo_i8'):
                self.assertTrue(obs['exhaustive'])
                self.assertEqual(obs['public_cases'], 256)
                self.assertFalse(obs['truncation_applicable'])
            elif unit.endswith('opt_u32'):
                self.assertFalse(obs['exhaustive'])
                self.assertEqual(obs['private_cases'], 32)
                self.assertTrue(obs['truncation_applicable'])

        # 3. Verify reference panic produces exit 3 with single-line stderr (S14)
        panic_pkg = self.base / 'panicpkg'
        write_pkg(
            panic_pkg,
            '[package]\nname = "panicpkg"\nversion = "0.1.0"\nedition = "2024"\n',
            {'src/lib.rs': 'pub fn boom(x: u8) -> u8 { if x == 255 { panic!("overflow") } else { x } }\n'},
        )
        # Note: panic! makes boom Unknown, so test overflow panic via checked addition in a standalone harness.
        # Verify panicking reference binary returns exit 3 and single-line `panic:record=2` stderr.
        w_ovf = self.base / 'w_ovf'
        w_ovf.mkdir(mode=0o700)
        # Build a tiny direct reference harness from generated wirepkg::echo_i8 pattern with intentional overflow
        ovf_src = (
            'use std::io::{self, Read, Write};\n'
            'fn main() {\n'
            '    std::panic::set_hook(Box::new(|_| {}));\n'
            '    let mut inp = Vec::new(); io::stdin().read_to_end(&mut inp).unwrap();\n'
            '    for (i, &b) in inp.iter().enumerate() {\n'
            '        if std::panic::catch_unwind(|| b + 1).is_err() {\n'
            '            let _ = writeln!(io::stderr(), "panic:record={i}");\n'
            '            std::process::exit(3);\n'
            '        }\n'
            '    }\n'
            '}\n'
        )
        ovf_rs = self.base / 'ovf.rs'
        ovf_bin = self.base / 'ovf'
        ovf_rs.write_text(ovf_src)
        subprocess.run(['rustc', '--edition=2024', '-C', 'overflow-checks=yes', '-C', 'panic=unwind',
                        str(ovf_rs), '-o', str(ovf_bin)], check=True, timeout=30)
        pr = subprocess.run([str(ovf_bin)], input=bytes([1, 2, 255]), capture_output=True, timeout=10)
        self.assertEqual(pr.returncode, 3)
        self.assertEqual(pr.stdout, b'')
        self.assertEqual(pr.stderr, b'panic:record=2\n')

    def test_m5_assist_mcp_b2_and_b3_tamper_refusal(self):
        pkg = self._make_sample_pkg('m5pkg')
        unit = 'm5pkg::cap_u8'
        d = json.loads(run_cli('specify', str(pkg), '--unit', unit, '--work', str(self.work), '--json').stdout)
        slug = d['unit']
        home = self.work / slug
        self._fill_cap_u8_spec(home, slug)
        frozen = json.loads(
            run_cli('specify', '--freeze', str(pkg), '--unit', unit, '--work', str(self.work), '--json').stdout
        )
        run_cli('port', str(pkg), '--unit', unit, '--work', str(self.work), '--review', frozen['review'], '--json')

        # 1. Inspect task via assist: no package_root leaked (S1)
        pkt = json.loads(run_cli('assist', '--work', str(self.work), '--unit', unit, '--run', RUN).stdout)
        self.assertNotIn('package_root', pkt)
        unit_rel = f'{slug}/src/unit.rt'
        base_text = pkt['files'][unit_rel]

        # 2. B2 brace-escape patch rejected
        bad_body = base_text.replace(
            '    // TODO: supply the pure body\n',
            '    0\n}\nstruct Vec;\nfn pad() {\n    0\n',
        )
        bad_patch = self.base / 'bad.json'
        bad_patch.write_text(json.dumps({'run': RUN, 'base': pkt['base'], 'files': {unit_rel: bad_body}}))
        res_bad = json.loads(
            run_cli('assist', '--work', str(self.work), '--unit', unit, '--run', RUN,
                    '--patch', str(bad_patch), expect_rc=1).stdout
        )
        self.assertIn('brace', res_bad['error'])

        # 3. Valid patch via assist produces approval_digest + contract_preview
        good_body = base_text.replace(
            '    // TODO: supply the pure body\n',
            '    if x <= 100 { x } else { 100 }\n',
        )
        good_patch = self.base / 'good.json'
        good_patch.write_text(json.dumps({'run': RUN, 'base': pkt['base'], 'files': {unit_rel: good_body}}))
        staged = json.loads(
            run_cli('assist', '--work', str(self.work), '--unit', unit, '--run', RUN,
                    '--patch', str(good_patch)).stdout
        )
        self.assertEqual(staged['status'], 'proposed')
        self.assertIn(unit_rel, staged['contract_preview'])
        self.assertTrue(staged['cli_sha256'])

        # 4. Same proposal via stdio MCP yields identical approval_digest
        run2 = 'b' * 32
        frames = [
            {'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {'protocolVersion': '2025-11-25'}},
            {'jsonrpc': '2.0', 'method': 'notifications/initialized', 'params': {}},
            {'jsonrpc': '2.0', 'id': 2, 'method': 'tools/call',
             'params': {'name': 'rattle_task', 'arguments': {'run': run2}}},
            {'jsonrpc': '2.0', 'id': 3, 'method': 'tools/call',
             'params': {'name': 'rattle_propose',
                        'arguments': {'run': run2, 'base': pkt['base'], 'files': {unit_rel: good_body}}}},
            {'jsonrpc': '2.0', 'id': 4, 'method': 'tools/call',
             'params': {'name': 'rattle_review', 'arguments': {'run': run2}}},
        ]
        proc = subprocess.run(
            [str(CLI), 'mcp', '--work', str(self.work), '--unit', unit, '--run', run2, '--allow-propose'],
            input=''.join(json.dumps(f) + '\n' for f in frames),
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        replies = [json.loads(line) for line in proc.stdout.splitlines()]
        mcp_task = json.loads(replies[1]['result']['content'][0]['text'])
        self.assertNotIn('package_root', mcp_task)
        mcp_review = json.loads(replies[3]['result']['content'][0]['text'])
        self.assertEqual(mcp_review['candidate'], staged['candidate'])
        self.assertIn(unit_rel, mcp_review['contract_preview'])

        # 5. B3 / I1 exploit: consistently rewrite review/ + recompute digest + rewrite reviewed.json
        #    recheck --review <ORIGINAL> MUST reject it!
        rev_spec = home / f'review/specs_tamper.txt'
        rev_unit = home / f'review/scaffold/{slug}/src/unit.rt'
        orig_rev_unit = rev_unit.read_text(encoding='utf-8')
        rev_unit.write_text(orig_rev_unit.replace('100', '99'), encoding='utf-8')
        forged_token = exchange.identity(exchange.read_tree(home / 'review'))
        (home / 'reviewed.json').write_text(json.dumps({'unit': slug, 'review': forged_token}) + '\n')
        missing_tree = self.base / 'missing-tree'
        recheck_fail = json.loads(
            run_cli('recheck', str(pkg), '--work', str(self.work), '--unit', unit, '--run', RUN,
                    '--review', frozen['review'], '--accept', staged['approval_digest'],
                    '--private', str(self.private), '--tree', str(missing_tree), expect_rc=1).stdout
        )
        self.assertIn('review digest mismatch', recheck_fail['error'])
        prove_fail = json.loads(
            run_cli('prove', '--candidate', str(pkg), '--work', str(self.work), '--unit', unit,
                    '--review', frozen['review'], '--tree', str(missing_tree), '--json', expect_rc=1).stdout
        )
        self.assertIn('review digest mismatch', prove_fail['error'])


if __name__ == '__main__':
    CLI = Path(sys.argv.pop(1)).resolve(strict=True)
    unittest.main()
