"""Offline evidence checks only. No authority to promote or issue receipts."""
import hashlib
import json
import re
import subprocess
from statistics import median


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def authenticated(key, envelope, role, release, attempt, now, revoked):
    # The operator supplies pinned public keys and current state independently.
    require(type(now) is int, 'clock')
    raw, signature = envelope
    result = subprocess.run(['/usr/bin/openssl', 'dgst', '-sha256', '-verify', key,
                             '-signature', signature], input=raw, capture_output=True,
                            env={}, timeout=5)
    require(result.returncode == 0, 'signature')
    doc = json.loads(raw)
    require(isinstance(doc, dict), 'document')
    require(raw == json.dumps(doc, sort_keys=True, separators=(',', ':'),
                              allow_nan=False).encode(), 'noncanonical')
    require((doc.get('role'), doc.get('release'), doc.get('attempt')) == (role, release, attempt), 'scope')
    require(type(doc.get('issued')) is int and type(doc.get('expires')) is int and
            doc['issued'] <= now < doc['expires'], 'lifetime')
    require(digest(raw) not in revoked, 'revoked')
    return doc


def check_m1(manifest, attempt, now, revoked, reviewer, operator, approval, receipt):
    release = digest(manifest)
    keys = [subprocess.check_output(['/usr/bin/openssl', 'pkey', '-pubin', '-in', path,
                                     '-outform', 'DER'], env={}, timeout=5)
            for path in (reviewer, operator)]
    require(keys[0] != keys[1], 'shared key')
    auth = authenticated(reviewer, approval, 'approval', release, attempt, now, revoked)
    doc = authenticated(operator, receipt, 'receipt', release, attempt, now, revoked)
    require(doc.get('approval') == digest(approval[0]) and doc['issued'] >= auth['issued'], 'authorization')
    runs = doc.get('runs')
    require(type(runs) is list and len(runs) == 2, 'reproduction')
    for run in runs:
        require(isinstance(run, dict), 'run')
        for field in ('byte_image', 'sequence_image', 'retired_batch'):
            value = run.get(field)
            require(isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value), field)
        obs = run.get('observed')
        require(isinstance(obs, dict)
                and obs == dict(proofs=2, byte=256, public=86, fresh=32,
                                overlong_refused=True, controls=22)
                and obs['overlong_refused'] is True
                and all(type(v) is int for k, v in obs.items() if k != 'overlong_refused'),
                'observations')
    for image in ('byte_image', 'sequence_image'):
        require(auth.get(image) == runs[0][image] == runs[1][image], 'image drift')
    require(runs[0]['retired_batch'] != runs[1]['retired_batch'], 'batch reuse')


def budget(samples, deadline_ns, largest_warm=False):
    """One homogeneous class. Each row holds paired full-plan ns and group peaks in bytes."""
    require(type(deadline_ns) is int and deadline_ns > 0, 'deadline')
    require(isinstance(samples, (list, tuple)) and len(samples) >= 100, 'insufficient pairs')
    for row in samples:
        require(isinstance(row, (list, tuple)) and len(row) == 4
                and all(type(x) is int and x > 0 for x in row), 'sample')
    rust, candidate, baseline_peak, peak = zip(*samples)
    require(max(rust + candidate) <= deadline_ns, 'deadline')
    require(max(b - a for a, b in zip(baseline_peak, peak)) <= 64 * 1024**2, 'memory')
    for times in (rust, candidate):
        center = median(times)
        require(5 * median(abs(x - center) for x in times) <= center, 'inconclusive: MAD')
    index = (95 * len(samples) - 1) // 100
    delta = median(candidate) - median(rust)
    tail = sorted(candidate)[index] - sorted(rust)[index]
    require(delta <= 10_000_000 and tail <= 20_000_000, 'latency')
    if largest_warm:
        require(10 * sum(rust) >= 9 * sum(candidate), 'throughput')
    return dict(pairs=len(samples), median_delta_ns=delta, p95_delta_ns=tail)


LEVELS = (('build',), ('recorded', 'fresh', 'exact'), ('proof', 'coverage', 'trust'),
          ('no_panic',), ('complete_contract', 'domain', 'review'), ('termination',))


def evaluate(requested, facts):
    require(type(requested) is int and 0 <= requested <= 5, 'invalid level')
    missing = [name for level in LEVELS[:requested+1] for name in level if facts.get(name) is not True]
    return dict(requested=f'L{requested}', passed=not missing, missing=missing, promotion='blocked')
