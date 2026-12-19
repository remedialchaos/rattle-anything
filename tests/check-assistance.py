"""CLI boundaries for proposals. Real proof/replay qualification is separate."""
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

CLI = Path(sys.argv.pop(1)).resolve(strict=True)
UNIT = 'clamp_percent'
KEY = 'percent/src/main.rt'
RUN = 'a' * 32


class Assistance(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.exchange = self.root / 'exchange'
        self.home = self.exchange / UNIT
        self.patch = self.root / 'patch.json'
        draft = self.cli('specify', '--json')
        self.cli('port', '--review', draft['review'], '--json')
        self.preview = self.cli('assist', '--run', RUN)
        self.code = (self.home / 'review/example' / KEY).read_text()
        self.proposal = dict(run=RUN, base=self.preview['base'], files={KEY: self.code})

    def cli(self, command, *args, status=0):
        p = subprocess.run([CLI, command, '--work', self.exchange, '--unit', UNIT, *args],
                           timeout=20, capture_output=True, text=True)
        self.assertEqual(p.returncode, status, (p.stdout[:400], p.stderr[:400]))
        return json.loads(p.stdout) if p.stdout else None

    def stage(self, proposal, status=0):
        self.patch.write_text(proposal if isinstance(proposal, str) else json.dumps(proposal))
        return self.cli('assist', '--run', RUN, '--patch', self.patch, status=status)

    def test_only_editable_text_for_this_frozen_task(self):
        bad = [dict(run='b'*32), dict(base='0'*64), dict(accepted=True), dict(files={}),
               dict(files={KEY: self.code.replace('ensures', 'requires')}),
               dict(files={KEY: self.code.replace('if x', 'extra(); if x')}),
               dict(files={KEY: ['text']})]
        for key in ('../review/contract.json', '/absolute', 'percent/BUILD.bazel', 'baseline/src/main.rs'):
            bad.append(dict(files={KEY: self.code, key: 'changed'}))
        for update in bad:
            with self.subTest(update=list(update)):
                self.stage(self.proposal | update, status=1)
        raw = json.dumps(self.proposal)
        for data in ('{', '{"run":"wrong",' + raw[1:], raw + ' '*65536):
            self.stage(data, status=1)
        self.assertFalse((self.home / 'proposals').exists())
        self.assertEqual(self.preview, self.cli('assist', '--run', RUN))

    def test_acceptance_bound_to_exact_patch_and_separate_root(self):
        proposed = self.stage(self.proposal)
        self.assertEqual(proposed, self.cli('assist', '--run', RUN))
        self.assertEqual(proposed['proof'], 'not_run')
        self.assertEqual(proposed['promotion'], 'blocked')
        self.stage(self.proposal, status=1)
        self.assertIn('TODO', (self.home / 'candidate' / KEY).read_text())
        flags = ['--run', RUN, '--tree', self.root / 'tree', '--accept', proposed['approval_digest']]
        fail = self.cli('recheck', *flags, '--private', self.exchange / 'child', status=1)
        self.assertIn('outside', fail['error'])
        path = self.home / 'proposals' / (RUN + '.json')
        path.write_text(path.read_text().replace('> 100', '> 99'))
        private = self.root / 'private'
        fail = self.cli('recheck', *flags, '--private', private, status=1)
        self.assertIn('exact proposal', fail['error'])
        self.assertFalse(private.exists())

    def test_cancelled_command_preserves_files_and_manual_path(self):
        old = self.home / 'latest.json'
        old.write_text('previous evidence')
        marker = self.root / 'started'
        program = '''import json, os, signal, sys
from pathlib import Path
Path(sys.argv[1]).touch()
packet = json.load(sys.stdin)
assert 'previous evidence' not in str(packet)
os.kill(os.getppid(), signal.SIGTERM)
'''
        argv = ['--exec', sys.executable, '-B', '-c', program, marker]
        self.cli('assist', '--run', RUN, *argv, status=2)
        self.assertFalse(marker.exists())
        self.cli('assist', '--run', RUN, '--send', *argv, status=1)
        self.assertTrue(marker.exists())
        self.assertEqual(old.read_text(), 'previous evidence')
        self.assertEqual(self.stage(self.proposal)['status'], 'proposed')

    def test_explicit_command_receives_preview_not_evidence(self):
        (self.home / 'latest.json').write_text('not a trusted result')
        seen = self.root / 'seen'
        program = '''import json,sys
from pathlib import Path
p=json.load(sys.stdin)
Path(sys.argv[1]).write_text(json.dumps(p))
key='percent/src/main.rt'
text=p['files'][key].replace('// TODO: supply the pure body', 'if x > 100 { 100 } else { x }')
print(json.dumps(dict(run=p['run'],base=p['base'],files={key:text})))'''
        result = self.cli('assist', '--run', RUN, '--send', '--exec', sys.executable, '-B', '-c', program, seen)
        self.assertEqual(json.loads(seen.read_bytes()), self.preview)
        self.assertEqual(set(self.preview['files']), {KEY})
        self.assertEqual(result['status'], 'proposed')
        self.assertEqual(self.cli('assist', '--run', RUN), result)
        seen.write_text('no second export')
        self.cli('assist', '--run', RUN, '--send', '--exec', sys.executable, '-B', '-c', program, seen, status=1)
        self.assertEqual(seen.read_text(), 'no second export')
        self.assertFalse((self.home / 'runs').exists())


if __name__ == '__main__':
    unittest.main()
