"""Read M8 public case bytes, not its binaries, decisions, or private evidence."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from replay import _encode, _source, public_cases

LIMIT = 128 * 1024


def migrate(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError('expected a regular recording')
    with path.open('rb') as stream:
        raw = stream.read(LIMIT + 1)
    if len(raw) > LIMIT:
        raise ValueError('recording too large')
    obj = json.loads(raw.decode('utf-8'))
    unit = obj.get('unit') if isinstance(obj, dict) else None
    if unit not in ('clamp_percent', 'checked_percent', 'count_nonzero'):
        raise ValueError('unsupported recording')
    reference = obj.get('reference_sha256')
    if not isinstance(reference, str) or not re.fullmatch('[0-9a-f]{64}', reference):
        raise ValueError('expected reference digest')
    expected = dict(unit=unit, source_sha256=sha256(_source(unit)).hexdigest(),
                    reference_sha256=reference, cases=public_cases(unit))
    # Comparing the complete legacy encoding also rejects duplicate keys, bool/int
    # confusion, extra fields and stale or truncated rows. No process is started.
    if raw != _encode(expected):
        raise ValueError('expected an exact M8 public recording')
    return dict(schema='rattle-anything/historical-cases-v1', status='historical',
                promotion='blocked', proof='not_run', replay='not_run',
                legacy_sha256=sha256(raw).hexdigest(), reference_verified=False,
                recording=dict(schema='rattle-anything/cases-v1', **expected))


if __name__ == '__main__':
    try:
        result = migrate(Path(sys.argv[1]))
    except (OSError, ValueError, RecursionError, IndexError):
        print(json.dumps(dict(status='fail', promotion='blocked',
                              error='expected an unchanged M8 public.json recording')))
        sys.exit(1)
    print(json.dumps(result, sort_keys=True))
