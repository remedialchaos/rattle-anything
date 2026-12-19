"""Black-box native planning checks. No compiler, verifier or legacy replay."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

CLI = Path(sys.argv.pop(1)).resolve(strict=True)
SPEC = dict(kind='byte-clamp-v1', library='ceiling', limit=137, errors='none for u8',
            non_goals=['No signed inputs'], examples=[[0, 0], [137, 137], [138, 137], [255, 137]],
            counterexample=[138, 138])
EXACT = '    ensures exact { result ≡ specs.clip x }\n'
CALLERS = dict(symbol='ceiling::clamp', direct=['ceiling::maximum', 'observer::reading'],
               transitive=['observer::main'], incomplete=False, scope='recognized project')


def snapshot(root):
    return {p.relative_to(root): p.read_bytes() if p.is_file() else None for p in root.rglob('*')}


class Native(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.root = self.base / 'project'
        self.lib = self.root / 'ceiling/src/lib.rt'
        self.proof = self.root / 'ceiling/proofs/Lib.antt'
        # Allow the Python CLI backend, but no rustc, cargo or build tools.
        (self.base / 'python3').symlink_to(sys.executable)

    def invoke(self, command, status, *args):
        before = snapshot(self.root)
        proc = subprocess.run([CLI, command, self.root, '--json', *args], timeout=15,
                              capture_output=True, text=True, env={'PATH': str(self.base)})
        self.assertEqual(proc.returncode, int(status == 'fail'), (proc.stdout, proc.stderr))
        result = json.loads(proc.stdout)
        self.assertEqual(result['command'], command)
        self.assertEqual(result['status'], status, result)
        self.assertEqual(result['original'], dict(proof='not_run', examples='not_run'))
        self.assertEqual(result['legacy_comparison']['status'], 'not_applicable')
        self.assertEqual(result['promotion'], 'blocked')
        self.assertFalse({'replay', 'builds', 'revised', 'run'} & result.keys())
        if status != 'generated':
            self.assertEqual(snapshot(self.root), before)
        return result

    def generate(self, spec=SPEC, status='generated'):
        path = self.base / 'input.json'
        path.write_text(json.dumps(spec))
        return self.invoke('new', status, '--requirements', path)

    def test_contradictions(self):
        for change, reason in [({'examples': SPEC['examples'][:-1] + [[255, 255]]}, 'contradictory'),
                               ({'counterexample': [138, 137]}, 'counterexample')]:
            with self.subTest(change=change):
                result = self.generate(SPEC | change, 'fail')
                self.assertIn(reason, result['error'])
                self.assertFalse(self.root.exists())

    def test_library_and_callers(self):
        generated = self.generate()
        self.assertEqual(json.loads((self.root / 'requirements.json').read_text()), SPEC)
        self.assertIn('if x > 137 { 137 } else { x }', self.lib.read_text())
        self.assertIn('limit = 137\n', (self.root / 'ceiling/specs/Lib.antt').read_text())
        self.assertIn('ceiling::clamp(x)', (self.root / 'observer/src/main.rt').read_text())
        audit = self.invoke('audit', 'inspected')
        self.assertTrue(audit['recognized'])
        self.assertEqual(audit['source'], generated['source'])
        self.assertEqual(audit['exact_property'], 'present')
        self.assertEqual(audit['callers'], CALLERS)
        targets = {t['name']: t['attributes'] for t in audit['inventory']['targets']}
        self.assertTrue(targets['ceiling']['proved'])
        self.assertIn('//ceiling:ceiling', targets['observer']['deps'])
        self.assertIn('already present', self.invoke('strengthen', 'fail')['error'])
        rejected = self.invoke('strengthen', 'fail', '--max-input', '254')
        self.assertEqual(rejected['counterexample'],
                         dict(input=255, proposed_maximum=254, caller='ceiling::maximum'))
        self.assertNotIn('proposal', rejected)

    def test_missing_property(self):
        self.generate()
        self.lib.write_text(self.lib.read_text().replace(EXACT, ''))
        self.assertIn('strengthen', self.invoke('repair', 'fail')['error'])
        plan = self.invoke('strengthen', 'proposed')
        self.assertEqual(plan['exact_property'], 'missing')
        self.assertEqual(plan['callers'], CALLERS)
        self.assertEqual(plan['counterexample'], dict(input=1, permitted_by_bound=0, required=1))
        edits = [line for line in plan['proposal'].splitlines() if line.startswith(('+', '-'))]
        self.assertEqual(edits, ['--- a/ceiling/src/lib.rt', '+++ b/ceiling/src/lib.rt',
                                 '+' + EXACT.rstrip()])

    def test_missing_proof(self):
        self.generate()
        self.proof.write_text('')
        plan = self.invoke('repair', 'proposed')
        self.assertEqual(plan['exact_property'], 'present')
        self.assertIn('Diagnose', plan['proposal'])
        self.assertNotIn('patch', plan)
        self.assertIn('repair', self.invoke('strengthen', 'fail')['error'])

    def test_extra_files_prevent_build_authority(self):
        self.generate()
        (self.root / 'extra.txt').write_text('not an input')
        result = self.invoke('audit', 'inspected')
        self.assertFalse(result['recognized'])
        self.assertNotIn('source', result)
        self.assertEqual(result['inventory']['excluded_paths'], ['extra.txt'])
        refused = self.invoke('audit', 'fail', '--tree', self.base / 'tree', '--work', self.base / 'work')
        self.assertIn('static audit only', refused['error'])
        self.assertFalse((self.base / 'work').exists())

    def test_unrecognized_edit(self):
        self.generate()
        self.proof.write_text('axiom bypass : False\n')
        audit = self.invoke('audit', 'inspected')
        self.assertFalse(audit['recognized'])
        self.assertIn('static audit only', audit['limitation'])
        self.assertEqual(audit['inventory']['assumptions'], ['ceiling/proofs/Lib.antt:1: axiom bypass : False'])
        self.assertNotIn('callers', audit)
        hints = self.invoke('audit', 'inspected', '--symbol', 'ceiling::clamp')['callers']
        self.assertTrue(hints['incomplete'])
        self.assertEqual(hints['direct'], CALLERS['direct'])
        for command in ('strengthen', 'repair'):
            self.assertIn('static audit only', self.invoke(command, 'fail')['error'])


if __name__ == '__main__':
    unittest.main()
