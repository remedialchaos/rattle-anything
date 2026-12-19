"""Run with python3 -B tests/check-mcp.py CLI_PATH. No build or provider needed."""
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


UNIT = 'clamp_percent'
RUN = 'a' * 32
SOURCE = 'percent/src/main.rt'
VERSION = '2025-06-18'


def request(method, *, notify=False, **params):
    frame = dict(jsonrpc='2.0', method=method, params=params)
    return frame if notify else dict(frame, id=None)


def call(name, *, notify=False, **arguments):
    return request('tools/call', notify=notify, name='rattle_' + name, arguments={'run': RUN, **arguments})


class MCP(unittest.TestCase):
    def setUp(self):
        self.registry = json.loads(subprocess.check_output([CLI, 'interfaces', '--json']))
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        work = self.root / 'work'
        home = work / UNIT
        self.scope = ['--work', work, '--unit', UNIT]
        draft = json.loads(self.cli('specify', '--json'))
        self.cli('port', '--review', draft['review'], '--json')
        self.source = home / 'candidate' / SOURCE
        self.original = self.source.read_bytes()
        self.proposals = home / 'proposals'
        task = self.value(self.session(call('task'))[0])
        self.assertEqual(task['run'], RUN)
        self.assertEqual(task['files'][SOURCE], self.original.decode())
        example = (home / 'review/example' / SOURCE).read_text()
        self.patch = dict(run=RUN, base=task['base'], files={SOURCE: example})

    def cli(self, command, *args, stdin=''):
        proc = subprocess.run([CLI, command, *self.scope, *args], cwd=self.root,
                              text=True, input=stdin, capture_output=True, timeout=15)
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        return proc.stdout

    def session(self, *messages, write=False):
        frames = [request('tools/list'),
                  request('initialize', protocolVersion=VERSION, capabilities={},
                          clientInfo=dict(name='check-mcp', version='1')),
                  request('tools/list'), request('notifications/initialized', notify=True), *messages]
        ids = []
        for i, frame in enumerate(frames, 1):
            if 'id' in frame:
                frames[i - 1] = dict(frame, id=i)
                ids.append(i)
        stdin = ''.join(json.dumps(f) + '\n' for f in frames)
        flags = ['--allow-propose'] if write else []
        output = self.cli('mcp', '--run', RUN, *flags, stdin=stdin)
        replies = [json.loads(line) for line in output.splitlines()]
        self.assertEqual([r['id'] for r in replies], ids)
        for reply in replies:
            self.assertEqual(reply['jsonrpc'], '2.0')
        self.assertEqual(replies[0]['error']['code'], -32600)
        init = replies[1]['result']
        self.assertEqual(init['protocolVersion'], VERSION)
        self.assertIn('tools', init['capabilities'])
        mcp = self.registry['mcp']
        self.assertIn(VERSION, mcp['protocols'])
        self.assertEqual(init['serverInfo']['version'], self.registry['release'])
        self.assertEqual(init['capabilities']['experimental']['rattle-anything']['schema'], mcp['schema'])
        self.assertEqual(replies[2]['error']['code'], -32600)
        return replies[3:]

    def value(self, reply):
        result = reply['result']
        self.assertIs(result['isError'], False)
        return json.loads(result['content'][0]['text'])

    def test_read_only(self):
        listing, denied = self.session(request('tools/list'), call('propose', **self.patch))
        tools = listing['result']['tools']
        operations = self.registry['mcp']['operations']
        self.assertEqual(operations, dict(rattle_task='read', rattle_review='read',
                                         rattle_propose='opt-in-stage', rattle_report='private-read'))
        self.assertCountEqual([t['name'] for t in tools],
                              [name for name, scope in operations.items() if scope == 'read'])
        for tool in tools:
            self.assertIs(tool['annotations']['readOnlyHint'], True)
            self.assertEqual(tool['inputSchema']['properties']['run']['enum'], [RUN])
        self.assertEqual(denied['error']['code'], -32602)
        self.assertFalse(self.proposals.exists())

    def test_scope_and_notifications(self):
        wrong, extra, stale, outside, review = self.session(
            call('propose', **dict(self.patch, run='b' * 32)),
            call('task', unit='count_nonzero'),
            call('propose', **dict(self.patch, base='0' * 64)),
            call('propose', **dict(self.patch, files={'../escape': 'bad'})),
            call('propose', notify=True, **self.patch), call('review'), write=True)
        for reply in (wrong, extra):
            self.assertIn('error', reply)
            self.assertEqual(reply['error']['code'], -32602)
        for reply in (stale, outside, review):
            self.assertIs(reply['result']['isError'], True)
        self.assertFalse(self.proposals.exists())
        self.assertEqual(self.source.read_bytes(), self.original)

    def test_stage_once_and_review(self):
        submit = call('propose', **self.patch)
        listing, staged, duplicate = self.session(request('tools/list'), submit, submit, write=True)
        tools = {t['name']: t for t in listing['result']['tools']}
        self.assertIs(tools['rattle_propose']['annotations']['readOnlyHint'], False)
        self.assertIs(duplicate['result']['isError'], True)
        proposal = self.value(staged)
        self.assertEqual(proposal['status'], 'proposed')
        self.assertEqual(proposal['proof'], 'not_run')
        self.assertEqual(proposal['promotion'], 'blocked')
        self.assertIn(SOURCE, proposal['diff'])
        self.assertRegex(proposal['approval_digest'], r'^[0-9a-f]{64}$')
        self.assertEqual(self.value(self.session(call('review'))[0]), proposal)
        self.assertEqual(json.loads((self.proposals / (RUN + '.json')).read_text()), self.patch)
        self.assertEqual(self.source.read_bytes(), self.original)


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('usage: python3 -B tests/check-mcp.py CLI_PATH')
    CLI = Path(sys.argv.pop()).resolve(strict=True)
    unittest.main()
