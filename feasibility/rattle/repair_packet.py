"""One bounded diagnostic representation. Source and contract are operator-authorized."""
from hashlib import sha256
import json
import re

from build_gate import require, strict
from exchange import encode, identity
from proof_lib import load_catalog
from scaffold import editable_regions

LIMIT = 65536
MARK = '...[truncated]'


def _field(text, limit):
    text = re.sub(r'[\x00-\x08\x0b-\x1f\x7f]', '', text)
    if re.search(r'(?<! )/|/(?! )|\\', text):
        return '[redacted-path]'
    return text if len(text) <= limit else text[:limit-len(MARK)] + MARK


def sanitize_goals(raw_goals):
    goals = []
    for g in raw_goals[:16]:
        path = g['file']
        require(path and not path.startswith('/') and '\\' not in path and '..' not in path.split('/'),
                'invalid goal source')
        goal = dict(name=_field(g['name'], 128), file=path, line=g['line'],
                    statement=_field(g['statement'], 512), facts=[_field(f, 256) for f in g['facts'][-8:]])
        for key in ('function_line', 'function_column'):
            if key in g:
                goal[key] = g[key]
        goals.append(goal)
    return goals


def goal_fingerprint(goals):
    rows = [[g[k] for k in ('name', 'file', 'line', 'statement')] for g in goals]
    return sha256(json.dumps(rows, ensure_ascii=False, separators=(',', ':')).encode()).hexdigest()


def suggest_lemmas(unit_sig, goals, unit):
    terms = [unit, json.dumps(unit_sig.get('params')), json.dumps(unit_sig.get('ret'))]
    terms.extend(g[k] for g in goals for k in ('name', 'statement'))
    text = ' '.join(terms).lower()
    return [m['id'] for m in load_catalog()['modules'] if any(k in text for k in m['keywords'])]


def bounded(packet):
    raw = encode(packet)
    require(len(raw) <= LIMIT, 'oversize_payload')
    return raw


def packet(review, files, run, attempt, attempts_remaining, seconds_remaining, goals):
    meta = strict(review['meta.json'])
    unit = meta['unit_slug']
    contract = strict(review['contract.json'])
    editable = editable_regions(unit)
    require(goals and sanitize_goals(goals) == goals, 'noncanonical goals')
    obj = dict(schema='rattle-anything/repair-goal-v1', unit=unit, unit_key=meta['unit_key'],
               run=run, proof_run=run, review=identity(review), base=identity(files), attempt=attempt,
               attempts_remaining=attempts_remaining, seconds_remaining=seconds_remaining,
               category='obligation', goal_fingerprint=goal_fingerprint(goals), goals=goals,
               editable=editable, files={k: files[k].decode() for k in editable}, contract=contract,
               suggested_lemmas=suggest_lemmas(contract['signature'], goals, meta['unit_key']),
               forbidden=['contract_edit', 'spec_edit', 'axiom', 'proof_skip', 'protected_files'],
               request='Return JSON {run, base, files}. Repeat run and base. Supply full text only for '
                       'changed editable paths relative to candidate/. Do not edit contracts, specs, or add axioms.')
    bounded(obj)
    return obj
