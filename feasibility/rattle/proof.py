"""Full-target proofs on an exclusive, disposable external module."""
from contextlib import contextmanager
from hashlib import sha256
import re
import subprocess
from time import monotonic

from build_gate import digest, executable, invocation, require, snapshot

CRATES = {'clamp_percent': 'percent', 'count_nonzero': 'sequence'}


def hashes(files):
    return {key: sha256(data).hexdigest() for key, data in files.items()}


class Proof:
    def __init__(self, root, approved, compiler, unit, folder, facts):
        self.root = root
        self.approved = approved
        self.compiler = compiler
        self.unit = unit
        self.folder = folder
        self.facts = facts
        self.crate = CRATES[unit]
        self.artifact = f'{self.crate}/{self.crate}'
        facts['builds'] = []
        facts['contract'] = 'total pure function only'
        facts['target'] = f'//{self.crate}:{self.crate}'

    def check(self):
        require(snapshot(self.root) == self.approved, 'unapproved project')

    @contextmanager
    def change(self, files):
        """Derive one control from the baseline. Never inherit another control's edits."""
        self.check()
        paths = {f'{self.crate}/{key}': data.encode() for key, data in files.items()}
        try:
            for key, data in paths.items():
                require(self.approved[key] != data, f'ineffective mutation: {key}')
                (self.root / key).write_bytes(data)
            yield self.approved | paths
        finally:
            for key in paths:
                (self.root / key).write_bytes(self.approved[key])
            self.check()

    def build(self, name, *, changed=None, reject=None):
        inputs = self.approved if changed is None else changed
        require(snapshot(self.root) == inputs, 'unexpected build inputs')
        cmd = invocation(self.facts['target'])
        log = self.folder / f'{name}.log'
        action = dict(name=name, argv=cmd, changed=hashes({k: v for k, v in inputs.items()
                                                          if self.approved[k] != v}))
        self.facts['builds'].append(action)
        start = monotonic()
        with log.open('xb') as stream:
            status = subprocess.run(cmd, cwd=self.root, stdin=subprocess.DEVNULL, stdout=stream,
                                    stderr=subprocess.STDOUT, timeout=2700).returncode
        action.update(exit=status, seconds=round(monotonic()-start, 3), log_sha256=digest(log))
        require(snapshot(self.root) == inputs, 'inputs changed during build')
        output = self.root / 'bazel-bin'
        if status:
            text = log.read_text(errors='replace')
            goals = re.findall(r'^    goal ([^,\n]+), line ', text, re.MULTILINE)
            if status != 1 or f'error: `{self.unit}` has goals' not in text or not goals:
                raise ValueError(f'build tool failure: {self.unit}/{name}.log (exit {status})')
            action['goals'] = goals
            if name == 'baseline':
                self.facts['proof'] = 'fail'
            require(reject in goals, f'{self.unit}: unexpected proof failure: {goals}')
            # A matching stale executable and verdict can both survive exit 1.
            try:
                executable(status, output, self.artifact, self.compiler)
            except ValueError as err:
                require(str(err) == 'failed build', 'wrong rejection of stale artifact')
                return
            raise ValueError('accepted stale proof output')
        require(reject is None, f'{name}: verifier did not reject {reject}')
        image = executable(status, output, self.artifact, self.compiler)
        action.update(verdict_sha256=sha256(image).hexdigest(),
                      theorem_sha256=digest((output / self.artifact).with_suffix('.theorem')))
        return image
