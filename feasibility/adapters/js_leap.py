"""Recognize and observe only the pinned JavaScript BigInt js_leap.isLeap."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

_SHA256 = '7adb1b7ca325132ecb7b2b216f0ad8937b4dd781a0f075a0f034aa3dc89b0dbe'
_CANONICAL = Path(__file__).resolve().parent / 'js_leap.mjs'
_EXPECTED_SOURCE = (
    "export function isLeap(year) {\n"
    "  if (typeof year !== 'bigint') {\n"
    "    throw new TypeError('expected exact BigInt year');\n"
    "  }\n"
    "  return year % 4n === 0n && (year % 100n !== 0n || year % 400n === 0n);\n"
    "}\n"
)


def _node() -> tuple[str, str]:
    binary = shutil.which('node')
    if not binary:
        raise ValueError('requires Node.js runtime')
    try:
        proc = subprocess.run([binary, '--version'], capture_output=True, text=True,
                              timeout=5, check=True, env={})
    except (OSError, subprocess.SubprocessError) as error:
        raise ValueError('cannot query Node.js version') from error
    version = proc.stdout.strip()
    if not version.startswith('v') or proc.stderr:
        raise ValueError('unexpected Node.js version output')
    return binary, version


def analyze(path: Path) -> dict:
    _, version = _node()
    try:
        if (not isinstance(path, Path) or _CANONICAL.resolve(strict=True) != _CANONICAL
                or path.is_symlink() or path.resolve(strict=True) != _CANONICAL
                or path not in (_CANONICAL, Path(os.path.relpath(_CANONICAL)))):
            raise ValueError('requires canonical js_leap.mjs source')
        source = _CANONICAL.read_bytes()
    except (OSError, RuntimeError) as error:
        raise ValueError('cannot read js_leap.mjs') from error
    digest = hashlib.sha256(source).hexdigest()
    if digest != _SHA256:
        raise ValueError('unsupported js_leap.mjs digest')
    try:
        text = source.decode('utf-8')
    except UnicodeDecodeError as error:
        raise ValueError('unsupported js_leap.mjs encoding') from error
    if text != _EXPECTED_SOURCE:
        raise ValueError('unsupported js_leap.mjs source')
    return {
        'source': _CANONICAL.name,
        'source_version': f'Node.js {version}',
        'sha256': digest,
        'unit': 'js_leap.isLeap',
        'signature': 'isLeap(year: bigint) -> boolean',
        'contract': {
            'pure': True,
            'year': 'exact JavaScript BigInt, at most 128 decimal magnitude digits',
            'result': 'Gregorian leap year, including year zero and negative years',
        },
        'unsupported': [
            'IEEE-754 Number (precision loss above 2^53 - 1 and -0)',
            'null, undefined, NaN, boolean, string, and implicit coercion',
            'years exceeding 128 magnitude digits',
            'alternate sources, imports, or async or stateful modules',
        ],
    }


# Verify file SHA-256 inside Node.js, import only the verified bytes via data URL,
# assert coercion inputs throw TypeError, then evaluate exact BigInt years.
_CHILD = '''
import crypto from 'node:crypto';
import fs from 'node:fs';

const [sourcePath, expectedSha] = process.argv.slice(1);
const real = fs.realpathSync(sourcePath);
if (real !== sourcePath) process.exit(1);
const raw = fs.readFileSync(sourcePath);
if (crypto.createHash('sha256').update(raw).digest('hex') !== expectedSha) process.exit(1);

const url = 'data:text/javascript;base64,' + raw.toString('base64');
const { isLeap } = await import(url);

for (const bad of [null, undefined, NaN, true, false, 0, 2000, -0, '2000', {}]) {
  let threw = false;
  try { isLeap(bad); } catch (e) { threw = e instanceof TypeError; }
  if (!threw) process.exit(1);
}

const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const out = input.map((s) => isLeap(BigInt(s)));
process.stdout.write(JSON.stringify(out) + '\\n');
'''


def observe(path: Path, years: list[int]) -> list[bool]:
    metadata = analyze(path)
    binary, _ = _node()
    if type(years) is not list:
        raise ValueError('expected a list of years')
    decimals = []
    for year in years:
        if type(year) is not int or abs(year) >= 10**128:
            raise ValueError('expected exact int with at most 128 magnitude digits')
        decimals.append(str(year))
    try:
        child = subprocess.run(
            [binary, '--no-warnings', '--input-type=module', '-e', _CHILD,
             str(path.resolve()), metadata['sha256']],
            input=json.dumps(decimals), capture_output=True, text=True,
            timeout=5, check=True, env={},
        )
        if child.stderr:
            raise ValueError('unexpected source diagnostics')
        result = json.loads(child.stdout)
    except (OSError, subprocess.SubprocessError, ValueError, RecursionError) as error:
        raise ValueError('js_leap observation failed') from error
    if (type(result) is not list or len(result) != len(decimals)
            or any(type(value) is not bool for value in result)):
        raise ValueError('invalid js_leap observation')
    return result
