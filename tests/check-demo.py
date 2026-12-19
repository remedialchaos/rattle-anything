"""Exercise the checkout's CLI without a target compiler or model."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def check(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def call(work, *command, success=True):
    result = subprocess.run([sys.argv[1], *command, '--work', work, '--json'],
                            capture_output=True, text=True, timeout=60)
    decision = json.loads(result.stdout)
    check(result.returncode == (0 if success else 1), f'{command}: {result.stdout[:400]}')
    check(decision['status'] == ('pass' if success else 'fail'), 'inconsistent decision')
    check(decision['promotion'] == 'blocked', 'local evidence must not authorize a switch')
    return decision


with tempfile.TemporaryDirectory() as tmp:
    work = Path(tmp) / 'work'
    first = call(work, 'record', '--unit', 'all')
    check(first == call(work, 'report'), 'report did not reproduce the original decision')
    for unit, count in [('clamp_percent', 256), ('count_nonzero', 86)]:
        facts = first['units'][unit]
        check(facts['record']['public_cases'] == count, 'wrong case coverage')
        check(facts['proof'] == facts['replay'] == 'not_run', 'record claimed a proof or replay')

    folder = work / 'runs' / first['run']
    public = folder / 'clamp_percent/public.json'
    original = public.read_bytes()
    public.write_bytes(original.replace(b'100,100', b'100,99'))
    stale = call(work, 'report', success=False)
    check('stale' in stale['error'], 'did not detect a changed observation')
    public.write_bytes(original)
    (folder / 'count_nonzero/reference').unlink()
    stale = call(work, 'report', success=False)
    check('missing' in stale['error'], 'did not reject a missing reference')

    fresh = call(work, 'record', '--unit', 'clamp_percent')
    check(fresh['run'] != first['run'] and fresh == call(work, 'report'), 'reused prior evidence')
    failed = call(work, 'prove', '--tree', Path(tmp) / 'no-tree', '--unit', 'clamp_percent', success=False)
    check(call(work, 'report', success=False) == failed, 'failed build fell back to prior success')
    pointer = work / 'latest.json'
    pointer.write_text(json.dumps({'run': first['run']}))
    interrupted = call(work, 'report', success=False)
    check('incomplete' in interrupted['error'], 'interrupted run used an older decision')
    pointer.write_text('{"unrelated":true}')
    call(work, 'record', '--unit', 'clamp_percent', success=False)
    check(pointer.read_text() == '{"unrelated":true}', 'overwrote unrelated work')
    print('PASS record scope, stale and missing evidence, fresh run, failure, interruption, unrelated work')
