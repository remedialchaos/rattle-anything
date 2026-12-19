"""Contract checks against the installed CPython source, not a fixture."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import sysconfig
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from feasibility.adapters import python_calendar as adapter

SOURCE = Path(sysconfig.get_path('stdlib')) / 'calendar.py'


class CalendarTests(unittest.TestCase):
    def test_analysis(self):
        info = adapter.analyze(SOURCE)
        self.assertEqual(info, adapter.analyze(Path(os.path.relpath(SOURCE))))
        self.assertEqual(info['source'], 'calendar.py')
        self.assertEqual(info['source_version'], 'CPython 3.12.3')
        self.assertEqual(info['unit'], 'calendar.isleap')
        self.assertEqual(info['sha256'], hashlib.sha256(SOURCE.read_bytes()).hexdigest())
        self.assertTrue(info['contract']['pure'])
        self.assertNotIn('/', json.dumps(info))

    def test_only_installed_source(self):
        with tempfile.TemporaryDirectory() as directory:
            copy = Path(directory) / SOURCE.name
            copy.write_bytes(SOURCE.read_bytes())
            link = Path(directory) / 'link.py'
            link.symlink_to(SOURCE)
            for path in (copy, link, SOURCE.parent / 'os' / '..' / SOURCE.name):
                with self.assertRaises(ValueError):
                    adapter.analyze(path)
        with patch.object(Path, 'read_bytes', return_value=SOURCE.read_bytes() + b'\n'):
            with self.assertRaisesRegex(ValueError, 'digest'):
                adapter.observe(SOURCE, [2000])

    def test_ast_even_if_repinned(self):
        for old, new in [(b'year % 100 !=', b'year % 100 =='),
                         (b'def isleap(', b'@staticmethod\ndef isleap('),
                         (b'def isleap(year)', b'def isleap(year=0)')]:
            changed = SOURCE.read_bytes().replace(old, new, 1)
            with patch.object(Path, 'read_bytes', return_value=changed), \
                    patch.object(adapter, '_SHA256', hashlib.sha256(changed).hexdigest()):
                with self.assertRaisesRegex(ValueError, 'AST'):
                    adapter.analyze(SOURCE)

    def test_real_child(self):
        years = [-10**127, -400, -100, 0, 1900, 1996, 2000, 2023, 10**128 - 1]
        result = adapter.observe(SOURCE, years)
        self.assertEqual(result, [True, True, False, True, False, True, True, False, False])
        self.assertTrue(all(type(value) is bool for value in result))
        self.assertEqual(adapter.observe(SOURCE, []), [])

    def test_invalid_years_never_run_child(self):
        class Year(int):
            pass

        with patch.object(subprocess, 'run') as run:
            for years in ((1,), [True], [Year(4)], ['04'], [4.0], [10**128], [-10**128]):
                with self.assertRaises(ValueError):
                    adapter.observe(SOURCE, years)
            run.assert_not_called()

    def test_child_protocol(self):
        with patch.object(subprocess, 'run') as run:
            run.return_value.stdout = '[true, false]'
            run.return_value.stderr = 'unexpected diagnostic'
            with self.assertRaisesRegex(ValueError, 'observation failed'):
                adapter.observe(SOURCE, [-4, 0])
            run.return_value.stderr = ''
            for output in ('[1, 0]', '[true]', '{}', 'bad'):
                run.return_value.stdout = output
                with self.assertRaises(ValueError):
                    adapter.observe(SOURCE, [-4, 0])
            self.assertEqual(json.loads(run.call_args.kwargs['input']), ['-4', '0'])
            self.assertEqual(run.call_args.args[0][1:4], ['-I', '-S', '-B'])
            run.side_effect = subprocess.TimeoutExpired('python3', 5)
            with self.assertRaises(ValueError):
                adapter.observe(SOURCE, [1])


if __name__ == '__main__':
    unittest.main()
