"""Shared adapter policy and public CLI, without the native proof prerequisite."""
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import sysconfig
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'feasibility/adapters'))
from calendar_port import CALENDAR, WIDE
from kit import record, replay

SOURCE = Path(sysconfig.get_path('stdlib')) / 'calendar.py'


class Adapters(unittest.TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.work = Path(work.name)

    def cli(self, *args, status=0):
        child = subprocess.run([CLI, 'adapter', *args, '--json'], capture_output=True, timeout=15)
        self.assertEqual(child.returncode, status, child.stdout + child.stderr)
        return json.loads(child.stdout)

    def test_record_preserves_wide_int_without_claiming_a_proof(self):
        call = ('record', 'python-calendar', SOURCE, '--work', self.work)
        info = self.cli(*call)
        self.assertEqual((info['proof'], info['replay'], info['promotion']),
                         ('not_run', 'not_run', 'blocked'))
        data = self.work / ('adapter-' + info['run']) / 'public.json'
        self.assertEqual(sha256(data.read_bytes()).hexdigest(), info['recording_sha256'])
        rows = {bytes.fromhex(r['stdin']): bytes.fromhex(r['stdout'])
                for r in json.loads(data.read_bytes())}
        self.assertEqual(len(rows), 480)
        self.assertEqual(rows[str(WIDE).encode()], b'true\n')
        self.assertEqual(rows[b'100'], b'false\n')
        self.assertEqual(rows[b'-100'], b'false\n')
        data.write_bytes(b'[]')
        second = self.cli(*call)
        self.assertNotEqual(second['run'], info['run'])
        self.assertEqual(second['recording_sha256'], info['recording_sha256'])
        self.assertEqual(data.read_bytes(), b'[]')
        reordered = self.cli('record', 'python-calendar', '--work', self.work, SOURCE)
        self.assertEqual(reordered['recording_sha256'], info['recording_sha256'])
        self.assertEqual(self.cli('analyze', 'python-calendar', status=1)['status'], 'blocked')

    def test_refuse_unreviewed_source_before_creating_work(self):
        directory = self.work / 'source'
        directory.mkdir()
        path = directory / 'calendar.py'
        path.write_bytes(SOURCE.read_bytes())
        info = self.cli('record', 'python-calendar', path, '--work', self.work / 'run', status=1)
        self.assertEqual(info['status'], 'blocked')
        self.assertFalse((self.work / 'run').exists())

    def test_indeterminate_short_and_duplicate_cases_stop_recording(self):
        for answers, cases, reason in [([[True], [False]], [4], 'indeterminate'),
                                       ([[False], [False]], [4], 'unexpected'),
                                       ([[1], [1]], [4], 'indeterminate'),
                                       ([[], []], [4], 'incomplete'),
                                       ([[True, True]] * 2, [4, 4], 'duplicate')]:
            it = iter(answers)
            port = replace(CALENDAR, observe=lambda *_: next(it))
            with self.assertRaisesRegex(ValueError, reason):
                record(port, SOURCE, cases, len(cases), self.work, 'rows')
        self.assertFalse((self.work / 'rows.json').exists())

    def test_fresh_cases_are_large_disjoint_and_cover_both_signs(self):
        public = set(CALENDAR.public())
        a, b = [set(CALENDAR.fresh(seed)) for seed in (b'first', b'second')]
        self.assertFalse((a & b) | ((a | b) & public))
        for rows in (a, b):
            self.assertEqual(len(rows), 32)
            self.assertTrue(all(2**64 < abs(x) < 10**128 for x in rows))
            self.assertEqual({(x < 0, abs(x) % 400) for x in rows},
                             {(sign, mod) for sign in (False, True) for mod in (0, 100, 4, 3)})

    def test_exact_output_and_rejection_protocol(self):
        rows = [dict(stdin=b'2000'.hex(), stdout=b'true\n'.hex())]
        child = self.work / 'candidate'
        for body, error in [("print('true ')", 'difference'),
                            ("print('true'); print('warning', file=sys.stderr)", 'stderr'),
                            ("print('true')", 'exit'),
                            ("print('true'); sys.exit(0 if sys.stdin.read() else 2)", 'malformed')]:
            child.write_text(f'#!{sys.executable} -I\nimport sys\n{body}\n')
            child.chmod(0o500)
            with self.assertRaisesRegex(ValueError, error):
                replay(child, rows, [b''])
            child.unlink()


if __name__ == '__main__':
    CLI = Path(sys.argv.pop(1)).resolve(strict=True)
    unittest.main()
