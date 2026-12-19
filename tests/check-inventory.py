"""Static inventory contract. No compiler, project imports, or Bazel required."""
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

RATTLE = Path(__file__).resolve().parents[1] / 'feasibility/rattle'
sys.path.insert(0, str(RATTLE))
from callers import impact
from inventory import inventory


class Inventory(unittest.TestCase):
    def test_sequence(self):
        root = RATTLE / 'sequence'
        paths = ['BUILD.bazel', 'proofs/Lib.antt', 'specs/Lib.antt', 'src/main.rt']
        report = inventory({p: (root / p).read_bytes() for p in paths})
        self.assertEqual(report['targets'][0]['rule'], 'rattle_binary')
        self.assertEqual(report['external_dependencies'], ['@rattle//library/std'])
        self.assertEqual(report['assumptions'], [])
        self.assertIn('auto as default_tactic', str(report['imports']))
        self.assertIn('nonzeros', str(report['public_apis']))
        self.assertIn('main: no visible ensures', str(report['proof_gaps']))
        self.assertNotIn('count_nonzero', str(report['proof_gaps']))

    def test_literals(self):
        files = {
            'MODULE.bazel': b'bazel_dep(name="vendor", version="1")',
            'pkg/BUILD.bazel': b'''# rattle_test(name="fake")
"""rattle_binary(name='fake')"""
rattle_library(name='core', proved=False, deps=[':local', '@vendor//:api'],
    unproved=['math'], axioms=['trusted'], foreign_objects=[':native'])
rattle_test(name='test', proved=True, code_only=True, flags=['--skip-proofs'])''',
            'src/lib.rt': br'''/* /* nested */ pub fn fake() {} */
use crate::number;
let s = r#" " extern fn fake() {} "#;
let t = "\" pub fn fake() {}"; // #[unproved]
pub extern "C" fn native();
pub fn convert() requires { True } ensures { True } {} pub struct Box {}''',
            'proofs/Lib.antt': b'''-- axiom fake : ?
{- pub fake : ? -}
s = "axiom fake ?"
axiom valid : P
pub lemma : P
lemma = ?''',
            '.bazelrc': b'build --@rattle//:skip_proofs # --unproved=fake',
        }
        report = inventory(files)
        self.assertEqual(report, json.loads(json.dumps(inventory(dict(reversed(files.items()))))))
        self.assertNotIn('fake', str(report))
        self.assertEqual(report['unknowns'], [])
        self.assertEqual([t['name'] for t in report['targets']], ['core', 'test'])
        self.assertEqual(report['external_dependencies'], ['@vendor//:api', 'vendor'])
        self.assertEqual(report['assumptions'], sorted([
            'pkg/BUILD.bazel:core: axioms=trusted', 'pkg/BUILD.bazel:core: foreign_objects=:native',
            'proofs/Lib.antt:4: axiom valid : P', 'src/lib.rt:5: pub extern fn native();']))
        self.assertIn('use crate::number', str(report['imports']))
        self.assertIn('pub fn convert', str(report['public_apis']))
        self.assertIn('pub struct Box', str(report['public_apis']))
        self.assertNotIn('convert', str(report['proof_gaps']))
        for gap in ['proved=False', 'code_only=True', 'unproved=math', '--skip-proofs', '--@rattle//:skip_proofs', '6: ?']:
            self.assertIn(gap, str(report['proof_gaps']))

    def test_named_callers_are_hints_not_proof_of_reachability(self):
        files = {
            'BUILD': b'rattle_library(name="vendor", proved=True)',
            'src/lib.rt': b'''pub fn cap(x: u8) -> u8 ensures bound { True } { x }
fn wrapper() { cap(0); }
fn decoy() { /* cap() */ log("wrapper()"); }''',
            'src/other.rs': b'fn start() { vendor::wrapper(); cycle(); } fn cycle() { start(); }',
        }
        report = inventory(files)
        self.assertIn('start: no visible ensures', str(report['proof_gaps']))
        self.assertNotIn('cap: no visible ensures', str(report['proof_gaps']))
        callers = impact(files, report, 'vendor::cap')
        self.assertTrue(callers['incomplete'])
        self.assertEqual(callers['direct'], ['vendor::wrapper'])
        self.assertEqual(callers['transitive'], ['vendor::cycle', 'vendor::start'])

    def test_unknowns(self):
        with TemporaryDirectory() as scratch:
            marker = Path(scratch) / 'must-not-exist'
            report = inventory({
                'BUILD.bazel': f'''open({str(marker)!r}, 'w')
rattle_library(name=var, proved=flag, axioms=glob(['*']))
wrapper(rattle_test(name='nested'))'''.encode(),
                'bad/BUILD.bazel': b'rattle_test(', 'bad.rt': b'\xff', 'bad.antt': b'"',
            })
            self.assertFalse(marker.exists())
        self.assertEqual([t['name'] for t in report['targets']], [None])
        for issue in ['dynamic axioms', 'dynamic proved', 'wrapper', 'bad/BUILD', 'bad.rt', 'bad.antt']:
            self.assertIn(issue, str(report['unknowns']))
        self.assertTrue(report['limitations'])
        self.assertTrue(inventory({})['unknowns'])


if __name__ == '__main__':
    unittest.main()
