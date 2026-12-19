"""Exercise the versioned CLI and reject trust carried across recording upgrades."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


class Compatibility(unittest.TestCase):
    def call(self, *args, reject=False):
        result = subprocess.run([CLI, *args, '--json'], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 1 if reject else 0, result.stderr or result.stdout[:300])
        obj = json.loads(result.stdout)
        if reject:
            self.assertEqual((obj['status'], obj['promotion']), ('fail', 'blocked'))
        return obj

    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name) / 'work'
        self.registry = self.call('interfaces')
        self.decision = self.call('record', '--unit', 'all', '--work', self.work)
        self.folder = self.work / 'runs' / self.decision['run']

    def test_registry_matches_outputs_and_report_rejects_policy_drift(self):
        r = self.registry
        self.assertEqual(r['schema'], 'rattle-anything/interfaces-v1')
        self.assertEqual(subprocess.check_output([CLI, '--version'], text=True).strip(),
                         'rattle-anything ' + r['release'])
        doctor = self.call('doctor')
        self.assertEqual((doctor['schema'], doctor['pin']), (r['doctor'], r['policy']['upstream']))
        fixture = Path(__file__).parent / 'fixtures/branches'
        self.assertEqual(self.call('plan', fixture)['schema'], r['inventory'])
        d = self.decision
        self.assertEqual((d['schema'], d['format'], d['policy']), (2, r['evidence'], r['policy']))
        self.assertEqual(self.call('report', '--work', self.work), d)
        for patch in [dict(schema=1), dict(format='unknown'), dict(promotion='allowed'),
                      dict(policy=dict(r['policy'], proof='skipped'))]:
            raw = json.dumps(d | patch).encode()
            (self.folder / 'decision.json').write_bytes(raw)
            pointer = dict(run=d['run'], digest=sha256(raw).hexdigest())
            (self.work / 'latest.json').write_text(json.dumps(pointer))
            failure = self.call('report', '--work', self.work, reject=True)
            self.assertIn('incompatible evidence or policy', failure['error'])

    def test_only_exact_legacy_cases_migrate_without_authority(self):
        path = self.work.parent / 'old.json'
        for unit in ('clamp_percent', 'count_nonzero'):
            current = json.loads((self.folder / unit / 'public.json').read_bytes())
            legacy = current.copy()
            self.assertEqual(legacy.pop('schema'), self.registry['cases'])
            raw = (json.dumps(legacy, sort_keys=True) + '\n').encode()
            path.write_bytes(raw)
            self.assertEqual(self.call('migrate-recording', path), dict(
                schema=self.registry['migration'], status='historical', recording=current,
                proof='not_run', replay='not_run', promotion='blocked',
                reference_verified=False, legacy_sha256=sha256(raw).hexdigest()))
            self.assertEqual(path.read_bytes(), raw)
            duplicate = b'{"unit": "' + unit.encode() + b'", ' + raw[1:]
            path.write_bytes(duplicate)
            self.call('migrate-recording', path, reject=True)
            for invalid in (current, self.decision, legacy | {'proof': 'pass'},
                            legacy | {'cases': legacy['cases'][:-1]}):
                path.write_text(json.dumps(invalid, sort_keys=True) + '\n')
                self.call('migrate-recording', path, reject=True)


if __name__ == '__main__':
    CLI = Path(sys.argv.pop(1)).resolve(strict=True)
    unittest.main()
