"""Contract checks against the pinned Go math/big adapter."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from feasibility.adapters import go_leap as adapter

SOURCE = ROOT / 'feasibility/adapters/go_leap.go'


class GoLeapTests(unittest.TestCase):
    def test_analysis(self):
        info = adapter.analyze(SOURCE)
        self.assertEqual(info, adapter.analyze(Path(os.path.relpath(SOURCE))))
        self.assertEqual(info['source'], 'go_leap.go')
        self.assertTrue(info['source_version'].startswith('Go go'))
        self.assertEqual(info['unit'], 'leap.IsLeap')
        self.assertEqual(info['sha256'], hashlib.sha256(SOURCE.read_bytes()).hexdigest())
        self.assertTrue(info['contract']['pure'])
        self.assertNotIn('/', json.dumps(info))

    def test_only_canonical_source(self):
        with tempfile.TemporaryDirectory() as directory:
            copy = Path(directory) / SOURCE.name
            copy.write_bytes(SOURCE.read_bytes())
            link = Path(directory) / 'link.go'
            link.symlink_to(SOURCE)
            for path in (copy, link, SOURCE.parent / '..' / 'adapters' / SOURCE.name):
                with self.assertRaises(ValueError):
                    adapter.analyze(path)
        with patch.object(Path, 'read_bytes', return_value=SOURCE.read_bytes() + b'\n'):
            with self.assertRaisesRegex(ValueError, 'digest'):
                adapter.observe(SOURCE, [2000])

    def test_real_go_binary_and_int32_int64_boundaries(self):
        years = [-10**127, -2**63, -400, -100, 0, 1900, 2000, 2**31 + 100, 2**63, 10**128 - 1]
        result = adapter.observe(SOURCE, years)
        self.assertEqual(result, [True, True, True, False, True, False, True, True, True, False])
        self.assertTrue(all(type(value) is bool for value in result))
        self.assertEqual(adapter.observe(SOURCE, []), [])

    def test_invalid_years_never_run_go(self):
        class Year(int):
            pass

        with patch.object(adapter, '_go', return_value=('go', 'go1.25.14')), \
                patch.object(subprocess, 'run') as run:
            for years in ((1,), [True], [Year(4)], ['04'], [4.0], [10**128], [-10**128]):
                with self.assertRaises(ValueError):
                    adapter.observe(SOURCE, years)
            run.assert_not_called()

    def test_child_protocol_errors(self):
        with patch.object(adapter, '_go', return_value=('go', 'go1.25.14')), \
                patch.object(subprocess, 'run') as run:
            run.return_value.stdout = '[true, false]\n'
            run.return_value.stderr = 'unexpected warning'
            with self.assertRaisesRegex(ValueError, 'observation failed'):
                adapter.observe(SOURCE, [-4, 0])
            run.return_value.stderr = ''
            for output in ('[1, 0]', '[true]', '{}', 'bad'):
                run.return_value.stdout = output
                with self.assertRaises(ValueError):
                    adapter.observe(SOURCE, [-4, 0])
            run.side_effect = subprocess.TimeoutExpired('go', 5)
            with self.assertRaises(ValueError):
                adapter.observe(SOURCE, [1])


if __name__ == '__main__':
    unittest.main()
