"""Check Bazel's planned actions only. No compilation or proof is implied."""
from collections import Counter
from pathlib import Path
import re
import subprocess
import sys

TARGETS = ('//:sentinel', '//percent:percent')
ACTIONS = ('Theorem', 'Verdict', 'Publish')


def planned(text):
    pairs = re.findall(r'^  Mnemonic: Rattle(Theorem|Verdict|Publish)\n  Target: (\S+)$',
                       text, re.MULTILINE)
    return Counter(pairs) == Counter((action, target) for action in ACTIONS for target in TARGETS)


def query(root, targets):
    cmd = ['bazel', '--batch', '--host_jvm_args=-Xmx768m', '--host_jvm_args=-XX:ActiveProcessorCount=2',
           'aquery', '--jobs=2', '--noshow_progress', '--output=text', ' + '.join(targets)]
    return subprocess.check_output(cmd, cwd=root, text=True, timeout=600)


if __name__ == '__main__':
    root = Path(sys.argv[1]).resolve(strict=True) / 'external'
    if not planned(query(root, TARGETS)):
        sys.exit('Missing, duplicate or unexpected planned actions')
    if planned(query(root, TARGETS[:1])):
        sys.exit('Accepted omitted percent target')
    print('PASS planned actions for both targets, rejected missing target (no proof executed)')
