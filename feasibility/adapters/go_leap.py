"""Recognize and observe only the pinned Go math/big leap.IsLeap."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

_SHA256 = 'af6705d735474b0e023e419e304ddad2ae1da46d477a209beb5396ca8222e4b9'
_CANONICAL = Path(__file__).resolve().parent / 'go_leap.go'
_EXPECTED_SOURCE = (
    'package leap\n\n'
    'import "math/big"\n\n'
    'func IsLeap(year *big.Int) bool {\n'
    '\tif year == nil {\n'
    '\t\tpanic("nil year")\n'
    '\t}\n'
    '\tvar rem big.Int\n'
    '\tif rem.Mod(year, big.NewInt(4)).Sign() != 0 {\n'
    '\t\treturn false\n'
    '\t}\n'
    '\tif rem.Mod(year, big.NewInt(100)).Sign() != 0 {\n'
    '\t\treturn true\n'
    '\t}\n'
    '\treturn rem.Mod(year, big.NewInt(400)).Sign() == 0\n'
    '}\n'
)

_RUNNER = '''package main

import (
\t"encoding/json"
\t"io"
\t"math/big"
\t"os"

\t"example.com/goleap/leap"
)

func main() {
\tpanicked := false
\tfunc() {
\t\tdefer func() {
\t\t\tif recover() != nil {
\t\t\t\tpanicked = true
\t\t\t}
\t\t}()
\t\tleap.IsLeap(nil)
\t}()
\tif !panicked {
\t\tos.Exit(1)
\t}
\traw, err := io.ReadAll(os.Stdin)
\tif err != nil {
\t\tos.Exit(1)
\t}
\tvar decimals []string
\tif err := json.Unmarshal(raw, &decimals); err != nil {
\t\tos.Exit(1)
\t}
\tout := make([]bool, len(decimals))
\tfor i, s := range decimals {
\t\ty, ok := new(big.Int).SetString(s, 10)
\t\tif !ok {
\t\t\tos.Exit(1)
\t\t}
\t\tout[i] = leap.IsLeap(y)
\t}
\tencoded, err := json.Marshal(out)
\tif err != nil {
\t\tos.Exit(1)
\t}
\tos.Stdout.Write(encoded)
\tos.Stdout.Write([]byte{'\\n'})
}
'''


def _go() -> tuple[str, str]:
    binary = shutil.which('go')
    if not binary:
        raise ValueError('requires Go toolchain')
    try:
        proc = subprocess.run([binary, 'version'], capture_output=True, text=True,
                              timeout=5, check=True, env={})
    except (OSError, subprocess.SubprocessError) as error:
        raise ValueError('cannot query Go version') from error
    parts = proc.stdout.strip().split()
    if len(parts) < 3 or parts[0] != 'go' or parts[1] != 'version' or proc.stderr:
        raise ValueError('unexpected Go version output')
    return binary, parts[2]


def analyze(path: Path) -> dict:
    _, version = _go()
    try:
        if (not isinstance(path, Path) or _CANONICAL.resolve(strict=True) != _CANONICAL
                or path.is_symlink() or path.resolve(strict=True) != _CANONICAL
                or path not in (_CANONICAL, Path(os.path.relpath(_CANONICAL)))):
            raise ValueError('requires canonical go_leap.go source')
        source = _CANONICAL.read_bytes()
    except (OSError, RuntimeError) as error:
        raise ValueError('cannot read go_leap.go') from error
    digest = hashlib.sha256(source).hexdigest()
    if digest != _SHA256:
        raise ValueError('unsupported go_leap.go digest')
    try:
        text = source.decode('utf-8')
    except UnicodeDecodeError as error:
        raise ValueError('unsupported go_leap.go encoding') from error
    if text != _EXPECTED_SOURCE:
        raise ValueError('unsupported go_leap.go source')
    return {
        'source': _CANONICAL.name,
        'source_version': f'Go {version}',
        'sha256': digest,
        'unit': 'leap.IsLeap',
        'signature': 'IsLeap(year *big.Int) bool',
        'contract': {
            'pure': True,
            'year': 'non-nil *big.Int with at most 128 decimal magnitude digits',
            'result': 'Gregorian leap year, including year zero and negative years',
        },
        'unsupported': [
            'nil *big.Int pointer (panics)',
            'fixed-width int32 or int64 overflow',
            'years exceeding 128 magnitude digits',
            'alternate sources, cgo, or concurrent shared mutable big.Int',
        ],
    }


def observe(path: Path, years: list[int]) -> list[bool]:
    metadata = analyze(path)
    binary, _ = _go()
    if type(years) is not list:
        raise ValueError('expected a list of years')
    decimals = []
    for year in years:
        if type(year) is not int or abs(year) >= 10**128:
            raise ValueError('expected exact int with at most 128 magnitude digits')
        decimals.append(str(year))
    source = _CANONICAL.read_bytes()
    if hashlib.sha256(source).hexdigest() != metadata['sha256']:
        raise ValueError('go_leap.go changed before observation')
    try:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'go.mod').write_text('module example.com/goleap\n\ngo 1.21\n')
            (root / 'leap').mkdir()
            (root / 'leap/go_leap.go').write_bytes(source)
            (root / 'cmd').mkdir()
            (root / 'cmd/main.go').write_text(_RUNNER)
            exe = root / 'runner'
            env = {
                'HOME': str(root),
                'GOCACHE': str(root / 'gocache'),
                'GOPATH': str(root / 'gopath'),
                'GOPROXY': 'off',
                'CGO_ENABLED': '0',
                'PATH': os.environ.get('PATH', '/usr/bin:/bin'),
            }
            subprocess.run([binary, 'build', '-o', str(exe), './cmd'],
                           cwd=root, capture_output=True, text=True,
                           timeout=30, check=True, env=env)
            child = subprocess.run([str(exe)], input=json.dumps(decimals),
                                   capture_output=True, text=True,
                                   timeout=5, check=True, env={})
        if child.stderr:
            raise ValueError('unexpected source diagnostics')
        result = json.loads(child.stdout)
    except (OSError, subprocess.SubprocessError, ValueError, RecursionError) as error:
        raise ValueError('go_leap observation failed') from error
    if (type(result) is not list or len(result) != len(decimals)
            or any(type(value) is not bool for value in result)):
        raise ValueError('invalid go_leap observation')
    return result
