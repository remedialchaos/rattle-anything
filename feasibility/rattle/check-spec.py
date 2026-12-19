"""Test the mathematical model in disposable projects, not the Rattle code."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


def check(root, mutation=None, diagnostics=()):
    with tempfile.TemporaryDirectory() as tmp:
        project = Path(tmp) / 'spec'
        shutil.copytree(root / 'spec', project)
        source = project / 'src/Lib.antt'
        text = source.read_text()
        if (root / 'external/percent/specs/Lib.antt').read_text() != text:
            sys.exit('Different standalone and external models')
        if mutation:
            old, new = mutation
            if text.count(old) != 1:
                sys.exit('Mutation no longer unique')
            source.write_text(text.replace(old, new))
        cache = Path(tmp) / 'cache'
        cache.mkdir()
        env = dict(os.environ, ANTT_CACHE_DIR=str(cache))
        p = subprocess.run(['antt', 'check', '-j', '1', 'src'], env=env, cwd=project,
                           text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=90)
        if mutation:
            if p.returncode != 1 or not all(msg in p.stdout for msg in diagnostics):
                sys.exit('Unexpected mutation result:\n' + p.stdout)
            print('REJECT', mutation[1], diagnostics)
            return
        if p.returncode or '3 declaration(s) admitted, 0 rejected, 0 with holes' not in p.stdout:
            sys.exit('Model check failed:\n' + p.stdout)
        subprocess.run(['antt-core', '--kernel', 'both', '--allow-native-ext', 'nat',
                        '--show', 'Percent.capped', '--show', 'Percent.unchanged', cache],
                       cwd=project, env=env, timeout=90, check=True)
        print('PASS both kernels, fresh cache')


if __name__ == '__main__':
    root = Path(sys.argv[1]).resolve(strict=True)
    check(root)
    check(root, ('min n 100', 'min n 99'), ('TacticRefused: in `unchanged`',
          'TacticRefused: in `capped`', '`n` = 100, `percent n` = 99'))
    check(root, ('capped n h = omega', 'capped n h = ?'), ('1 with holes (1 hole)',))
    check(root)
