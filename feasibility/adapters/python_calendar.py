"""Recognize and observe only the pinned CPython calendar.isleap."""

import ast
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import sysconfig


_SHA256 = 'fb3fbcc0a0c8f33941153c425e5c39aedae687c86fcb001bf3a9526a9584459c'
_EXPECTED = ast.parse('''
def isleap(year):
    return year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
''').body[0]


def analyze(path: Path) -> dict:
    if sys.implementation.name != 'cpython' or sys.version_info[:3] != (3, 12, 3):
        raise ValueError('requires CPython 3.12.3')
    installed = Path(sysconfig.get_path('stdlib')) / 'calendar.py'
    try:
        if (not isinstance(path, Path) or installed.resolve(strict=True) != installed
                or path not in (installed, Path(os.path.relpath(installed)))):
            raise ValueError('requires canonical stdlib calendar.py')
        source = installed.read_bytes()
    except (OSError, RuntimeError) as error:
        raise ValueError('cannot read installed calendar.py') from error
    digest = hashlib.sha256(source).hexdigest()
    if digest != _SHA256:
        raise ValueError('unsupported calendar.py digest')
    definitions = [node for node in ast.parse(source, type_comments=True).body
                   if getattr(node, 'name', None) == 'isleap']
    if len(definitions) != 1 or not isinstance(definitions[0], ast.FunctionDef):
        raise ValueError('unsupported calendar.isleap definition')
    fn = definitions[0]
    if ast.get_docstring(fn) is not None:
        fn.body.pop(0)
    if ast.dump(fn) != ast.dump(_EXPECTED):
        raise ValueError('unsupported calendar.isleap AST')
    return {
        'source': installed.name,
        'source_version': 'CPython 3.12.3',
        'sha256': digest,
        'unit': 'calendar.isleap',
        'signature': 'isleap(year: int) -> bool',
        'contract': {'pure': True, 'year': 'exact int, at most 128 magnitude digits',
                     'result': 'Gregorian leap year, including year zero and negative years'},
        'unsupported': ['alternate sources or versions', 'bool and other non-exact ints',
                        'years exceeding 128 magnitude digits'],
    }


# Load the checked bytes directly, never a cached .pyc or a second source read.
_CHILD = '''
import hashlib, json, pathlib, sys, sysconfig, types
path = pathlib.Path(sysconfig.get_path('stdlib')) / 'calendar.py'
if path != path.resolve(strict=True) or str(path) != sys.argv[1]:
    sys.exit(1)
source = path.read_bytes()
if hashlib.sha256(source).hexdigest() != sys.argv[2]:
    sys.exit(1)
calendar = types.ModuleType('calendar')
calendar.__file__ = str(path)
sys.modules['calendar'] = calendar
exec(compile(source, str(path), 'exec'), calendar.__dict__)
print(json.dumps([calendar.isleap(int(year)) for year in json.load(sys.stdin)]))
'''


def observe(path: Path, years: list[int]) -> list[bool]:
    metadata = analyze(path)
    if type(years) is not list:
        raise ValueError('expected a list of years')
    decimals = []
    for year in years:
        if type(year) is not int or abs(year) >= 10**128:
            raise ValueError('expected exact int with at most 128 magnitude digits')
        decimals.append(str(year))
    try:
        child = subprocess.run(
            [sys.executable, '-I', '-S', '-B', '-c', _CHILD,
             str(path.resolve()), metadata['sha256']],
            input=json.dumps(decimals), capture_output=True, text=True,
            timeout=5, check=True, env={},
        )
        if child.stderr:
            raise ValueError('unexpected source diagnostics')
        result = json.loads(child.stdout)
    except (OSError, subprocess.SubprocessError, ValueError, RecursionError) as error:
        raise ValueError('calendar observation failed') from error
    if (type(result) is not list or len(result) != len(decimals)
            or any(type(value) is not bool for value in result)):
        raise ValueError('invalid calendar observation')
    return result
