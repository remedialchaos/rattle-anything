"""Recognize and observe only the pinned C11 c_leap.c c_is_leap."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

_SHA256 = 'bb7ac2fb00f5399e65d38c1a1c02ed86224b3fd272187ea4aa0ebb5944aab806'
_CANONICAL = Path(__file__).resolve().parent / 'c_leap.c'

_RUNNER = r'''#include <stddef.h>
#include <stdio.h>
#include <string.h>

int c_is_leap(const char *s, size_t len, int *out);

int main(void) {
    int out = -1;
    /* Verify C-specific safety guards: NULL, embedded NUL, -0, leading zero, overflow length. */
    if (c_is_leap(NULL, 1, &out) != -1) return 1;
    if (c_is_leap("2000", 4, NULL) != -1) return 1;
    if (c_is_leap("20\0" "0", 4, &out) != -1) return 1;
    if (c_is_leap("-0", 2, &out) != -1) return 1;
    if (c_is_leap("04", 2, &out) != -1) return 1;
    if (c_is_leap("", 0, &out) != -1) return 1;

    char line[256];
    int first = 1;
    putchar('[');
    while (fgets(line, sizeof(line), stdin) != NULL) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
            line[--len] = '\0';
        }
        if (len == 0) continue;
        if (c_is_leap(line, len, &out) != 0) return 1;
        if (!first) putchar(',');
        first = 0;
        fputs(out ? "true" : "false", stdout);
    }
    puts("]");
    return 0;
}
'''


def _gcc() -> tuple[str, str]:
    binary = shutil.which('gcc')
    if not binary:
        raise ValueError('requires GCC C11 compiler')
    try:
        proc = subprocess.run([binary, '--version'], capture_output=True, text=True,
                              timeout=5, check=True, env={})
    except (OSError, subprocess.SubprocessError) as error:
        raise ValueError('cannot query GCC version') from error
    line = proc.stdout.splitlines()[0].strip() if proc.stdout else ''
    if not line or proc.stderr:
        raise ValueError('unexpected GCC version output')
    return binary, line


def analyze(path: Path) -> dict:
    _, version = _gcc()
    try:
        if (not isinstance(path, Path) or _CANONICAL.resolve(strict=True) != _CANONICAL
                or path.is_symlink() or path.resolve(strict=True) != _CANONICAL
                or path not in (_CANONICAL, Path(os.path.relpath(_CANONICAL)))):
            raise ValueError('requires canonical c_leap.c source')
        source = _CANONICAL.read_bytes()
    except (OSError, RuntimeError) as error:
        raise ValueError('cannot read c_leap.c') from error
    digest = hashlib.sha256(source).hexdigest()
    if digest != _SHA256:
        raise ValueError('unsupported c_leap.c digest')
    return {
        'source': _CANONICAL.name,
        'source_version': version,
        'sha256': digest,
        'unit': 'c_leap.c_is_leap',
        'signature': 'int c_is_leap(const char *s, size_t len, int *out)',
        'contract': {
            'pure': True,
            'year': 'canonical ASCII decimal buffer (len 1..=128 digits, no NUL, no signed overflow UB)',
            'result': '0 with *out in {0, 1} for Gregorian leap year; -1 on malformed or NULL input',
        },
        'unsupported': [
            'NULL pointers, embedded NUL bytes, or non-canonical numeric strings',
            'signed integer overflow or strtoll saturation',
            'years exceeding 128 magnitude digits',
            'alternate sources, preprocessor macros, or dynamic allocation',
        ],
    }


def observe(path: Path, years: list[int]) -> list[bool]:
    metadata = analyze(path)
    binary, _ = _gcc()
    if type(years) is not list:
        raise ValueError('expected a list of years')
    lines = []
    for year in years:
        if type(year) is not int or abs(year) >= 10**128:
            raise ValueError('expected exact int with at most 128 magnitude digits')
        lines.append(str(year))
    source = _CANONICAL.read_bytes()
    if hashlib.sha256(source).hexdigest() != metadata['sha256']:
        raise ValueError('c_leap.c changed before observation')
    try:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / 'c_leap.c'
            drv = root / 'runner.c'
            exe = root / 'runner'
            src.write_bytes(source)
            drv.write_text(_RUNNER)
            subprocess.run(
                [binary, '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-pedantic',
                 str(src), str(drv), '-o', str(exe)],
                cwd=root, capture_output=True, text=True, timeout=20, check=True,
                env={'PATH': os.environ.get('PATH', '/usr/bin:/bin')},
            )
            payload = ('\n'.join(lines) + '\n') if lines else ''
            child = subprocess.run([str(exe)], input=payload,
                                   capture_output=True, text=True, timeout=5, check=True, env={})
        if child.stderr:
            raise ValueError('unexpected source diagnostics')
        result = json.loads(child.stdout)
    except (OSError, subprocess.SubprocessError, ValueError, RecursionError) as error:
        raise ValueError('c_leap observation failed') from error
    if (type(result) is not list or len(result) != len(lines)
            or any(type(value) is not bool for value in result)):
        raise ValueError('invalid c_leap observation')
    return result
