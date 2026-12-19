"""Private process migration controls. No Rattle installation required."""
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

APP = Path(__file__).resolve().parents[1] / 'feasibility/app'
sys.path.insert(0, str(APP))
from cases import Case, compare, replay
from switch import Caller, compatible
from trial import ORIGINAL, controls


class Migration(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).absolute()
        old = os.umask(0o077)
        self.addCleanup(os.umask, old)

    def test_original_matches_frozen_file_and_error_behavior(self):
        names = replay(ORIGINAL, self.root / 'before')
        self.assertIn('replace', names)
        self.assertIn('write-error', names)
        self.assertIn('bytes-4', names)

    def test_reject_exit_state_and_edit_before_switch(self):
        runner = self.root / 'runner'
        subprocess.run(['rustc', '--edition=2024', '-Dwarnings', APP / 'runner.rs', '-o', runner],
                       check=True, timeout=60)
        controls(self.root, runner, ORIGINAL)
        # The exit-seven child has no output. Exercise independent mismatches too.
        for label, case in [('stdout', Case('stdout', stdin=b'a')),
                            ('stderr', Case('stderr', ('-x',)))]:
            with self.assertRaisesRegex(ValueError, 'mismatch: ' + label):
                compare(runner, ORIGINAL, self.root / 'exit-seven', self.root, case)

    def test_regression_noise_and_midflight_changes_block_application(self):
        image = self.root / 'image'
        image.write_bytes(b'original bytes')
        caller = Caller(self.root / 'caller', ORIGINAL, image)
        for status in ('regression', 'inconclusive'):
            with self.assertRaisesRegex(ValueError, 'performance policy'):
                caller.apply(lambda: {'benchmark': {'status': status}})
        for path, reason in [(caller.state, 'state edit'), (image, 'changed executable')]:
            def edit():
                path.write_bytes(b'changed\n')
                return {'benchmark': {'status': 'pass'}}
            with self.assertRaisesRegex(ValueError, reason):
                caller.apply(edit)
            self.assertEqual(path.read_bytes(), b'changed\n')
        self.assertEqual(caller.selected('original'), ORIGINAL)
        self.assertEqual(caller.history, ['original'])

    def test_rollback_refuses_edited_route_and_preserves_state(self):
        caller = Caller(self.root / 'caller', ORIGINAL, ORIGINAL)
        caller.apply(lambda: {'benchmark': {'status': 'pass'}})
        caller.route.write_bytes(b'changed')
        caller.state.write_bytes(b'new state\n')
        with self.assertRaisesRegex(ValueError, 'concurrent caller edit'):
            caller.change('candidate', 'original')
        self.assertEqual(caller.route.read_bytes(), b'changed')
        self.assertEqual(caller.state.read_bytes(), b'new state\n')

    def test_state_is_terminated_printable_and_run_normalized(self):
        compatible(b'x\nX\nx\n')
        for data in (b'', b'a', b'\n', b'a\na\n', b'\xff\n', b'a\n\nb\n'):
            with self.assertRaisesRegex(ValueError, 'incompatible state'):
                compatible(data)


if __name__ == '__main__':
    unittest.main()
