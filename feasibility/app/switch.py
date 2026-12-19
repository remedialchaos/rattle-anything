"""One private caller. The enclosing workspace holds the exclusive writer lock."""
from difflib import unified_diff
from hashlib import sha256
import os
from pathlib import Path
import subprocess
from time import perf_counter_ns
from uuid import uuid4

from build import digest, require, save
from exchange import regular
from cases import replay


RAW = b'alpha\nalpha\nALPHA\nbeta\nbeta\ngamma\n'
WRITTEN = b'alpha\nALPHA\nbeta\ngamma\n'
UPDATED = b'alpha\nbeta\ngamma\n'


def compatible(data):
    rows = data.split(b'\n')
    require(len(rows) >= 2 and not rows[-1] and all(
        row and all(32 <= x <= 126 for x in row) and row != rows[i+1]
        for i, row in enumerate(rows[:-1])), 'incompatible state')


class Caller:
    def __init__(self, folder: Path, original: Path, candidate: Path):
        self.folder = folder
        folder.mkdir()
        self.route = folder / 'caller'
        self.data = folder / 'data'
        self.data.mkdir()
        self.state = self.data / 'state'
        self.state.write_bytes(UPDATED)
        self.binaries = {'original': original, 'candidate': candidate}
        self.ids = {name: digest(image) for name, image in self.binaries.items()}
        self.route.write_bytes(self.line('original'))
        self.history = ['original']
        patch = unified_diff(*[self.line(k).decode().splitlines(True) for k in self.binaries],
                             fromfile='a/caller', tofile='b/caller')
        (folder / 'switch.patch').write_text(''.join(patch))
        save(folder / 'rollback.json', dict(scope='private-process', sha256=self.ids,
             expected=self.line('candidate').decode(), restore=self.line('original').decode(),
             state='data/state', policy='retain candidate output, original must read and update'))

    def line(self, role):
        return f'process {role} {self.ids[role]}\n'.encode()

    def current(self):
        line = regular(self.route)
        for role in self.binaries:
            if line == self.line(role):
                return role
        raise ValueError('concurrent caller edit')

    def selected(self, role):
        require(self.current() == role, 'concurrent caller edit')
        binary = self.binaries[role]
        require(digest(binary) == self.ids[role], 'changed executable')
        return binary

    def change(self, old, new):
        # No command-line route input. Only a cooperating writer under the work lock.
        temp = self.folder / uuid4().hex
        temp.write_bytes(self.line(new))
        try:
            self.selected(old)
            require(digest(self.binaries[new]) == self.ids[new], 'changed executable')
            os.replace(temp, self.route)
        finally:
            temp.unlink(missing_ok=True)
        self.history.append(new)

    def apply(self, qualify):
        self.selected('original')
        before = regular(self.state)
        compatible(before)
        result = qualify()
        require(result['benchmark']['status'] == 'pass', 'performance policy blocked')
        require(regular(self.state) == before, 'concurrent state edit')
        self.change('original', 'candidate')
        return result

    def invoke(self, args, data=b''):
        role = self.current()
        path = self.selected(role)
        if role == 'candidate':
            cmd = ['/usr/bin/bwrap', '--unshare-all', '--new-session', '--die-with-parent',
                   '--ro-bind', path, '/uniq', '--bind', self.data, '/data', '--chdir', '/data',
                   '--argv0', 'uniq', '/uniq', *args]
            executable = None
        else:
            cmd, executable = ['uniq', *args], path
        proc = subprocess.run(cmd, executable=executable, input=data, cwd=self.data,
                              env={'LC_ALL': 'C'}, capture_output=True, timeout=5)
        require((proc.returncode, proc.stdout, proc.stderr) == (0, b'', b''), 'state command failed')

    def cycle(self, qualify, name):
        result = self.apply(qualify)
        try:
            require(self.current() == 'candidate', 'candidate not selected')
            self.invoke(['-', 'state'], RAW)
            written = regular(self.state)
            compatible(written)
            require(written == WRITTEN, 'unexpected candidate state')
            (self.folder / (name + '-retained')).write_bytes(written)
        finally:
            started = perf_counter_ns()
            self.change('candidate', 'original')
            result['restore_route_ns'] = perf_counter_ns() - started
        require(regular(self.state) == written, 'rollback lost candidate state')
        self.selected('original')
        self.invoke(['-i', 'state', 'next'])
        updated = self.data / 'next'
        require(regular(updated) == UPDATED and regular(self.state) == written,
                'original could not update state')
        updated.replace(self.state)
        result['restore_and_update_ns'] = perf_counter_ns() - started
        result['rollback_cases'] = replay(self.selected('original'), self.folder / (name + '-rollback'),
                                          result['seed'])
        result['rollback_with_replay_ns'] = perf_counter_ns() - started
        result['written_sha256'] = sha256(written).hexdigest()
        result['updated_sha256'] = digest(self.state)
        return result
