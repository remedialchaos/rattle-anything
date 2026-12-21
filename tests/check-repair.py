"""M18 offline checks and pinned native proof controls."""
import argparse
from contextlib import ExitStack
from uuid import uuid4
import os
import re
from hashlib import sha256
from unittest.mock import patch
import json
import subprocess
import shutil
from pathlib import Path
import sys
import tempfile
from time import monotonic

R = Path(__file__).resolve().parents[1] / 'feasibility/rattle'
sys.path.insert(0, str(R))
import exchange
import migration
import repair
from build_gate import snapshot, digest
from exchange import identity, encode, read_tree
import proof_lib
import repair_packet as rp
import scaffold
from proof import hashes

CASES = {
    'range': ('in_closed_range (pos 0) (pos 2) (pos 2)', 'bool', 'true', 'false'),
    'checked_arith': ('sat_add_cap 5 4 2', 'u8', '5', '4'),
    'byte_predicates': ('is_utf8_lead 192', 'bool', 'false', 'true'),
    'option_result': ('result_unwrap_or_nat (Err 1) 7', 'u8', '7', '1'),
    'slice_invariants': ('count_matching (λ x. true) (1 ∷ [])', 'u8', '1', '0'),
    'string_utf8': ('utf8_char_width 65', 'u8', '1', '2'),
    'struct_fields': ('pair_fst_preserved 4 9 4', 'bool', 'true', 'false'),
    'vec_invariants': ('vec_push_len [] 7', 'u8', '1', '0'),
}


def consumers(tree, work):
    tree = repair.check_tree(tree)
    result = dict(builds=[], compiler_sha256=digest(tree / 'rattle/build/rattle'))
    common = {'MODULE.bazel': b'bazel_dep(name = "rattle")\n', '.bazelversion': b'9.3.1\n'}
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        folder = Path(tmp)

        def build(pkg, files, stage):
            inputs = {**common, **{pkg+'/'+k: v for k,v in files.items()}}
            image = repair.native_build((work or folder)/'external', folder, tree, inputs, result, stage,
                monotonic()+600, unit='check', package=pkg, candidate=identity(inputs))
            log = (folder/(stage+'.log')).read_text(errors='replace')
            print(stage, result['builds'][-1].get('category','pass'), flush=True)
            return image, log

        image, log = build('pi_schema_range', snapshot(R/'pi_schema_range'), 'compat')
        assert image, log[-3000:]
        for name, (expr, ty, good, bad) in CASES.items():
            source = (R/'proof_lib'/(name+'.antt')).read_bytes()
            files = {'BUILD.bazel': (R/'pi_schema_range/BUILD.bazel').read_bytes().replace(b'pi_schema_range', b'consumer'),
                     'proofs/Lib.antt': (R/'sequence/proofs/Lib.antt').read_bytes()}
            symbol = expr.split()[0]
            for kind in ('positive','missing','near'):
                value = bad if kind == 'near' else good
                files['specs/Lib.antt'] = source.replace(symbol.encode(), b'removed') if kind == 'missing' else source
                files['src/main.rt'] = (f'#[total]\nfn check() -> {ty}\n    ensures bound {{ result ≡ specs.{expr} }}\n{{\n    {value}\n}}\n'
                                        '#[total]\nfn main() -> u8 { 0 }\n').encode()
                image, log = build('consumer', files, name+'-'+kind)
                if kind == 'positive':
                    assert image, log[-3000:]
                elif kind == 'missing':
                    assert not image and f"has no {chr(96)}{symbol}{chr(96)}" in log, log[-3000:]
                else:
                    goals = result['builds'][-1].get('goals', [])
                    assert not image and any(g['name'].startswith('returns-clause-') for g in goals), log[-3000:]


KEY = 'digits::all_ascii_digits'
SOURCE = '''pub fn all_ascii_digits(haystack: &[u8]) -> bool {
    let mut bytes = haystack;
    while let [first, rest @ ..] = bytes {
        if *first < 48 || *first > 57 {
            return false;
        }
        bytes = rest;
    }
    true
}
'''
MEASURE = 'loop-bytes-measure = λ now. length now.bytes;'
ZERO = 'loop-bytes-measure = λ now. 0;'


def invoke(*argv, success=True):
    proc = subprocess.run([args.cli, *argv], capture_output=True, text=True)
    assert (proc.returncode == 0) == success, (argv, proc.stdout[:800], proc.stderr[:800])
    return json.loads(proc.stdout) if proc.stdout.strip() else None


def replace_region(path, region, text):
    start, end = f'// BEGIN {region}\n', f'// END {region}\n'
    before, after = path.read_text().split(start)
    path.write_text(before + start + text + ('    ' if region == 'implementation' else '') +
                    end + after.split(end)[1])


def fixture(root, work, tree=None):
    pkg = root/'digits'
    (pkg/'src').mkdir(parents=True)
    (pkg/'Cargo.toml').write_text('[package]\nname="digits"\nversion="0.1.0"\nedition="2021"\n')
    (pkg/'src/lib.rs').write_text(SOURCE)
    plan = invoke('plan', pkg, '--json')
    assert plan['units'][KEY]['status'] == 'supported', plan['units'][KEY]
    scope = [pkg, '--work', work, '--unit', KEY, '--json']
    draft = invoke('specify', *scope)
    slug = draft['unit']
    home = work/slug
    src = home/'draft/scaffold'/slug
    spec, provenance = proof_lib.compose_specs(['byte_predicates', 'slice_invariants'])
    (src/'specs/Lib.antt').write_bytes(spec)
    replace_region(src/'src/unit.rt', 'spec',
                   '    ensures all_digits { result ≡ specs.all_matching specs.is_ascii_digit haystack.now }\n')
    path = home/'draft/contract.json'
    contract = json.loads(path.read_bytes())
    contract['clauses'][0].update(domain='total', failure='none', postcondition='Every byte is an ASCII digit',
        examples=[dict(input=[[48, 57]], expected=True, refutation=False),
                  dict(input=[[48, 65, 57]], expected=False, refutation=True)])
    path.write_bytes(encode(contract))
    if not tree:
        for rel in ('specs/Lib.antt', 'proofs/Lib.antt', 'proofs/Invariants.antt', '../'+slug+'_refute/proofs/Lib.antt'):
            path = src/rel
            path.parent.mkdir(parents=True, exist_ok=True)
            old = path.read_bytes() if path.exists() else None
            path.write_bytes((old or b'') + b'\naxiom{-c-}foo\n')
            failure = invoke('specify', '--freeze', *scope, success=False)
            assert 'forbidden' in failure['error'], failure
            if old is None:
                path.unlink()
            else:
                path.write_bytes(old)
    frozen = invoke('specify', '--freeze', *scope, *(['--tree', tree] if tree else []))
    if tree:
        assert frozen['refute_check'] == 'pass'
    for unit in (slug, slug+'_refute'):
        assert (home/'review/scaffold'/unit/'specs/Lib.antt').read_bytes() == spec
    scope.extend(['--review', frozen['review']])
    invoke('port', *scope)
    unit = home/'candidate'/slug
    replace_region(unit/'src/unit.rt', 'implementation', SOURCE.split('\n', 1)[1].rsplit('}', 1)[0])
    inv = unit/'proofs/Invariants.antt'
    inv.write_text('''from RattleGenerated.Prelude use ThisTarget
mod invariants ⦃this_target : ThisTarget⦄ where

from std.Bool use false
from Rattle.SLUG.crate.given use unit-all_ascii_digits-given
from Rattle.SLUG.specs use is_ascii_digit, all_matching
from native.List use length
from std.Path use ◌≡◌

abbrev pub unit-all_ascii_digits {𝓁} : unit-all_ascii_digits-given {𝓁, _}
unit-all_ascii_digits = record {
  loop-bytes = λ now. all_matching is_ascii_digit now.bytes.now ≡ all_matching is_ascii_digit now.args.haystack.now;
  loop-bytes-measure = λ now. length now.bytes;
}
'''.replace('SLUG', slug))
    return scope, home, inv


def refused(fn, *a, **kw):
    try:
        fn(*a, **kw)
    except ValueError:
        return
    raise AssertionError('unexpected acceptance')


def catalog_checks():
    modules = proof_lib.load_catalog()['modules']
    assert set(CASES) == {m['id'] for m in modules}
    ids = ['slice_invariants', 'byte_predicates']
    source, provenance = proof_lib.compose_specs(ids)
    assert (source, provenance) == proof_lib.compose_specs(ids[::-1])
    assert source.count(b'mod specs where') == 1 and sha256(source).hexdigest() == provenance['composed_sha256']
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp)/'proof_lib'
        shutil.copytree(proof_lib.ROOT, copy)
        with patch.object(proof_lib, 'ROOT', copy):
            p = copy/'byte_predicates.antt'
            data = p.read_text()
            for text in [data.replace('use Bool, ', 'use Bool,\n    '), data.replace('is_ascii_byte', 'all_matching')]:
                p.write_text(text)
                refused(proof_lib.load_catalog)
                index = proof_lib.strict((copy/'index.json').read_bytes())
                entry = index['modules'][0]
                entry.update(sha256=digest(p), exports=re.findall(r'^abbrev pub (\w+) :', text, re.M))
                (copy/'index.json').write_bytes(encode(index))
                refused(proof_lib.compose_specs, ids)


def goal_checks():
    paths = ['/private/stmt', '⟦/private/stmt⟧', '[/private/stmt]', '</private/stmt>', chr(96)+'/private/stmt'+chr(96),
             '/tmp', str(Path('/home')/'QA Team'/'secret.txt'), str(Path('/home')/'用户'/'test.txt'), 'x : /private/fact', 'C:\\private']
    for path in paths:
        raw = dict(name=path, statement='s'*600+path, facts=[path], file='src/unit.rt', line=1)
        goal = rp.sanitize_goals([raw])[0]
        assert goal['name'] == goal['statement'] == goal['facts'][0] == '[redacted-path]'
    raw.update(name='a'*150, facts=['b'*300]*10, statement='s'*600)
    many = rp.sanitize_goals([raw]*17)
    g = many[0]
    assert (len(many), len(g['name']), len(g['facts']), len(g['facts'][0]), len(g['statement'])) == (16,128,8,256,512)
    assert g['name'].endswith(rp.MARK)
    log = ('error: '+chr(96)+'unit'+chr(96)+' has goals\n --> src/unit.rt:1:1\n'
           '      x : /private/fact\n    goal loop-bytes-smaller, line 4 : ⟦/private/stmt⟧\n'
           '      y : '+('a'*300)+'\n      z : '+paths[4]+'\n    goal next, line 5 : a / b\x01\n')
    category, goals = repair.diagnose('unit', 1, log)
    assert category == 'obligation' and goals[0]['facts'] == ['[redacted-path]']
    assert goals[1]['statement'] == 'a / b' and len(goals[1]['facts']) == 2
    assert goals[1]['facts'][0].endswith(rp.MARK) and '/private' not in str(goals)
    assert rp.goal_fingerprint(goals) == rp.goal_fingerprint(rp.sanitize_goals(goals))
    for path in ('/tmp/x.rt', '../x.rt', 'a\\b.rt'):
        assert repair.diagnose('unit', 1, log.replace('src/unit.rt', path)) == ('tool', [])
    return goals


def handoff(root, home, inv, goals):
    review, files = read_tree(home/'review'), read_tree(home/'candidate')
    unit, run, reply = home.name, 'a'*32, 'b'*32
    packet = rp.packet(review, files, run, 1, 2, 10, goals)
    assert {'byte_predicates', 'slice_invariants'} <= set(packet['suggested_lemmas'])
    proof = root/'proof'
    proof.mkdir(mode=0o700)
    folder = proof/unit/'runs'/run
    folder.mkdir(parents=True)
    assets = root/'assets'
    rev = 'bundle:'+invoke('assets', 'install', assets, '--json')['bundle_digest']
    path = folder/'goal-packet-1.json'
    path.write_bytes(encode(packet))
    decision = dict(evidence=hashes(read_tree(folder)), run=run, unit=unit, review=identity(review), revision=rev,
                    status='fail', category='obligation', goals=goals, goal_packet=path.name,
                    goal_packet_sha256=digest(path), options=dict(attempts=3, seconds=100),
                    builds=[dict(stage='probe-1', category='obligation', candidate=identity(files), goals=goals)])
    (folder/'decision.json').write_bytes(encode(decision))
    base = ['assist', '--work', home.parent, '--unit', unit, '--run', reply]
    flags = ['--diagnostics-from', proof, '--proof-run', run]
    for pair in (flags[:2], flags[2:]):
        assert subprocess.run([args.cli, *base, *pair], capture_output=True).returncode == 2
    forged = home/'runs'/run
    shutil.copytree(folder, forged)
    (home/'latest.json').write_bytes(encode(dict(run=run, digest=digest(forged/'decision.json'))))
    assert invoke(*base)['diagnostics'] == []
    invoke(*base, '--diagnostics-from', home.parent, '--proof-run', run, success=False)
    task = invoke(*base, *flags)
    assert mcp([*base[1:5], *flags], reply, 'task') == task
    assert task['repair_goal'] == packet | dict(run=reply) and '/private' not in str(task)
    assert all(k in task for k in ('cases', 'upstream', 'template', 'policy'))
    for target, link in [(proof/unit, home), (proof/unit/'runs', home/'runs')]:
        saved = target.with_suffix('.saved')
        target.rename(saved)
        target.symlink_to(link)
        invoke(*base, *flags, success=False)
        target.unlink()
        saved.rename(target)
    for target in (inv, home/'review/task.json'):
        saved = target.read_bytes()
        target.write_bytes(saved+b' ')
        invoke(*base, *flags, success=False)
        target.write_bytes(saved)
    for name in ('specs/Lib.antt', 'proofs/Lib.antt', 'proofs/Invariants.antt', '../'+unit+'_refute/proofs/Lib.antt'):
        rel = 'scaffold/'+(name[3:] if name.startswith('../') else unit+'/'+name)
        refused(scaffold.verify_review, str(args.cli), review | {rel: review[rel]+b'\naxiom bad'}, package_dir=root/'digits')
    edited = json.loads(review['task.json'])
    edited.update(diagnostics=['fake'], repair_goal='fake', suggested_lemmas=['fake'])
    edited['editable'][unit+'/BUILD.bazel'] = 'fake'
    (home/'review/task.json').write_bytes(encode(edited))
    (home/'reviewed.json').write_bytes(encode(dict(unit=unit, review=identity(read_tree(home/'review')))))
    task = invoke(*base)
    assert task['diagnostics'] == [] and not {'repair_goal','suggested_lemmas'} & task.keys()
    assert unit+'/BUILD.bazel' not in task['editable']
    build = home/'candidate'/unit/'BUILD.bazel'
    build.write_bytes(build.read_bytes()+b'\n')
    proposal = root/'patch.json'
    proposal.write_bytes(encode(dict(run=reply, base=identity(read_tree(home/'candidate')),
                                    files={unit+'/proofs/Invariants.antt': inv.read_text()+'\n'})))
    assert 'protected' in invoke(*base, '--patch', proposal, success=False)['error']


def m3(root, tree=None, work=None):
    '''Exercise the original prove routine with a real prior decision, not a new edit.'''
    unit = 'count_nonzero'
    good = exchange.project(unit)
    broken = good | {exchange.INVARIANT: good[exchange.INVARIANT].replace(exchange.CONSERVATION, b'')}
    home = root/unit
    (home/'retired').mkdir(parents=True)
    options = argparse.Namespace(unit=unit, tree=tree, attempts=1, seconds=3600, repair=True)

    def fake_build(root, folder, tree, files, result, stage, deadline):
        action = dict(stage=stage)
        result['builds'].append(action)
        if files == broken:
            action.update(category='obligation', goals=[dict(name='returns')])
            return None
        assert files == good
        action.update(verdict_sha256='simulated')
        return b'simulated'

    with ExitStack() as stack:
        if not tree:
            stack.enter_context(patch.object(repair, 'check_tree', return_value=root))
            stack.enter_context(patch.object(repair, 'digest', return_value='simulated'))
            stack.enter_context(patch.object(repair, 'build', fake_build))
            for op in ('record', 'compare'):
                stack.enter_context(patch.object(repair.replay, op, return_value={}))
        previous = None
        for attempt in (1, 2):
            folder = home/str(attempt)
            folder.mkdir()
            result = dict(unit=unit, submitted=hashes(broken), revision='m3-control', review=identity(good),
                          run=uuid4().hex)
            repair.prove(options, home, folder, broken, result, monotonic()+3600, previous,
                         (work or root)/'external')
            if attempt == 1:
                assert result['category'] == 'budget' and result['goals'][0]['name'] == 'returns', result
                previous = result
                options.attempts = 3
            else:
                assert result['status'] == 'pass' and result['resumed_from'] == previous['run'], result
                assert result['frozen'] == hashes(good) and result['submitted'] == hashes(broken)
    print('M3 one-probe budget -> resume:', 'live' if tree else 'simulated')


def transport(root, home, scope, inv, goals):
    python = str(Path(sys.executable).resolve())
    link = root/'link'
    link.symlink_to(python)
    cmd = ['prove', '--candidate', *scope, '--tree', root]
    for flags in (['--exec', python], ['--repair', '--exec', link], ['--repair', '--exec', 'relative'],
                  ['--repair', '--repair-timeout', '601'], ['--repair', '--repair', '--exec', python]):
        assert subprocess.run([args.cli, *cmd, *flags], capture_output=True).returncode == 2
    m3_cmd = [args.cli, 'prove', '--candidate', '--work', root, '--unit', 'count_nonzero',
              '--tree', root, '--repair', '--exec', python]
    assert subprocess.run(m3_cmd, capture_output=True).returncode == 2
    with patch.object(sys, 'argv', ['migration', str(args.cli), *map(str, cmd), '--repair', '--exec', python, '-x', '-x', '--arg', '--arg']):
        opts = migration.parse()
        assert opts.repair_exec == [python, '-x', '-x', '--arg', '--arg']
    files, review = read_tree(home/'candidate'), read_tree(home/'review')
    key = inv.relative_to(home/'candidate').as_posix()
    run = uuid4().hex
    changed = files | {key: files[key]+b'\n'}
    packet = rp.packet(review, changed, run, 2, 1, 10, goals)
    payload = encode(packet)
    reply = dict(run=run, base=identity(changed), files={key: inv.read_text()})

    def check(code, category, seconds=3):
        result = {}
        opts.repair_exec = [python, '-c', code]
        assert repair._proposal(opts, home, files, review, changed, packet, payload,
                                monotonic()+seconds, result) is None
        assert result['category'] == category, result

    with patch.object(repair.adapter, 'invoke', side_effect=AssertionError('expired spawn')):
        check('', 'budget', -1)
    check('import time;time.sleep(3)', 'budget', 0.15)
    check('raise SystemExit(1)', 'tool')
    check('print("x"*65537)', 'tool')
    check('print("["*3000+"]"*3000)', 'rejected_patch')
    for bad in (dict(base=reply['base'], files=reply['files']), reply | dict(run='foreign'),
                reply | dict(base=identity(files)), reply | dict(extra=True), reply | dict(files={}),
                reply | dict(files={key: inv.read_text()+'\naxiom bad'})):
        check('print('+repr(json.dumps(bad))+')', 'rejected_patch')


def mcp(flags, run, name, *, error=False, **fields):
    frames = [dict(id=1, method='initialize', params=dict(protocolVersion='2025-06-18', capabilities={},
                                                         clientInfo=dict(name='m18', version='1'))),
              dict(method='notifications/initialized', params={}),
              dict(id=2, method='tools/call', params=dict(name='rattle_'+name, arguments=dict(run=run, **fields)))]
    raw = ''.join(json.dumps(dict(jsonrpc='2.0', **f))+'\n' for f in frames)
    proc = subprocess.run([args.cli, 'mcp', *flags, '--run', run, '--allow-propose'],
                          input=raw, text=True, capture_output=True, check=True)
    result = json.loads(proc.stdout.splitlines()[-1])['result']
    assert result['isError'] == error, result
    if not error:
        return json.loads(result['content'][0]['text'])


def verified(result):
    assert result['status'] == result['proof'] == result['replay'] == result['refute'] == 'pass', result
    assert result['scope'] == 'exploratory' and result['promotion'] == 'blocked'
    final = result['builds'][-1]
    assert final['stage'] == 'final' and final['target'].startswith('//frozen/'+result['run']+'/')
    assert final['verdict_sha256'] == result['observed']['binary_sha256']
    assert result['observed']['private_cases'] == 32 and result['observed']['public_cases'] > 0
    print('verified', result['run'], result['observed']['public_cases'], 'public + 32 retired', final['verdict_sha256'])


def path_a(root, home, scope, failed, key, good, tree):
    # Copy operator-owned evidence out of the warm build root before reusing it
    # as --private. The exchange has no authority over this snapshot.
    proof = root/'trusted'
    proof.mkdir(mode=0o700)
    run = failed['run']
    shutil.copytree(home/'runs'/run, proof/home.name/'runs'/run)
    exchange = root/'proposer'
    exchange.mkdir(mode=0o700)
    for name in ('review', 'candidate'):
        shutil.copytree(home/name, exchange/home.name/name)
    shutil.copy2(home/'reviewed.json', exchange/home.name/'reviewed.json')
    proposal = uuid4().hex
    common = ['--work', exchange, '--unit', home.name, '--private', home.parent]
    flags = [*common, '--diagnostics-from', proof, '--proof-run', run]
    task = mcp(flags, proposal, 'task')
    goal = task['repair_goal']
    assert goal['run'] == proposal != run and goal['proof_run'] == run
    assert goal['goals'] == failed['goals'] and {'byte_predicates', 'slice_invariants'} <= set(goal['suggested_lemmas'])
    unit = home.name+'/src/unit.rt'
    for edits in ({key: good+'\naxiom bad'}, {unit: task['files'][unit].replace('ensures', 'requires')},
                  {home.name+'/BUILD.bazel': ''}, {key: task['files'][key]}):
        mcp(flags, proposal, 'propose', base=task['base'], files=edits, error=True)
    staged = mcp(flags, proposal, 'propose', base=task['base'], files={key: good})
    assert staged['proof'] == 'not_run'
    accepted = invoke('recheck', scope[0], *common, '--run', proposal, '--review', failed['review'],
                      '--tree', tree, '--accept', staged['approval_digest'])
    verified(accepted)
    assert [b['stage'] for b in accepted['builds']] == ['refute', 'probe-1', 'final']
    assert mcp(flags, proposal, 'report')['status'] == 'pass'


CHILD = '''import json, sys
p = json.load(sys.stdin)
key = next(k for k in p['files'] if k.endswith('Invariants.antt'))
old = p['files'][key]
mode = sys.argv[1]
if mode == 'reject':
    new = old + 'axiom bad\\n'
elif mode == 'repeat':
    new = old + '-- same obligation\\n'
elif mode == 'cycle':
    a = '≡ all_matching is_ascii_digit now.args.haystack.now;'
    b = '≡ false;'
    new = old.replace(a, b) if p['attempt'] == 1 else old.replace(b, a)
else:
    new = old.replace('loop-bytes-measure = λ now. 0;', 'loop-bytes-measure = λ now. length now.bytes;')
print(json.dumps(dict(run=p['run'], base=p['base'], files={key: new})))
'''


def digits(root, work, tree):
    print('digits: freeze and prove green control')
    scope, home, inv = fixture(root, work, tree)
    prove = ['prove', '--candidate', *scope, '--tree', tree]
    good = inv.read_text()
    verified(invoke(*prove))
    inv.write_text(good.replace(MEASURE, ZERO))
    submitted = read_tree(home/'candidate')
    key = inv.relative_to(home/'candidate').as_posix()
    print('digits: direct failure and two-root MCP repair')
    failed = invoke(*prove, success=False)
    assert failed['category'] == 'obligation' and failed['goals'][0]['name'] == 'loop-bytes-smaller', failed
    assert [b['stage'] for b in failed['builds']] == ['refute', 'probe-1']
    path_a(root, home, scope, failed, key, good, tree)
    for mode, n, expected in [('reject', 1, 'rejected_patch'), ('repeat', 2, 'repeated'),
                              ('cycle', 3, 'repeated'), ('fix', 2, 'complete')]:
        print('digits: executable', mode)
        result = invoke(*prove, '--repair', '--exec', Path(sys.executable).resolve(), '-c', CHILD, mode,
                        success=mode == 'fix')
        print(mode, result['category'], [b['stage'] for b in result['builds']])
        assert result['category'] == expected, result
        assert read_tree(home/'candidate') == submitted and result['submitted'] == hashes(submitted)
        stages = ['refute']+[f'probe-{i+1}' for i in range(n)]
        folder = home/'runs'/result['run']
        assert len(list(folder.glob('repair-*.patch'))) == n-1
        if mode == 'fix':
            verified(result)
            stages.append('final')
            frozen = read_tree(folder/'frozen')
            assert frozen == submitted | {key: good.encode()} and result['frozen'] == hashes(frozen)
            assert result['submitted'] != result['frozen']
        assert [b['stage'] for b in result['builds']] == stages


def simulated_probes(root, home, inv, goals):
    good = inv.read_text()
    inv.write_text(good.replace(MEASURE, ZERO))
    original = read_tree(home/'candidate')
    key = inv.relative_to(home/'candidate').as_posix()
    review = read_tree(home/'review')
    for mode, budget, expected, count in [('reject', 3, 'rejected_patch', 1), ('repeat', 3, 'repeated', 2),
                                           ('cycle', 3, 'repeated', 3), ('fix', 1, 'budget', 1),
                                           ('fix', 3, 'pass', 2)]:
        folder = root/uuid4().hex
        folder.mkdir()
        opts = argparse.Namespace(cli=args.cli, attempts=budget, repair=True, repair_timeout=5,
                                  repair_exec=[str(Path(sys.executable).resolve()), '-c', CHILD, mode])
        result = dict(run=folder.name, builds=[])

        def build(root, folder, tree, inputs, result, stage, deadline, **kwargs):
            text = inputs[key].decode()
            action = dict(stage=stage, **kwargs)
            result['builds'].append(action)
            if text == good:
                return b'simulated'
            action.update(category='obligation', goals=goals[1:] if '≡ false;' in text else goals)
            return None

        with patch.object(repair, 'native_build', build):
            outcome = repair._probe(opts, home, review, original, result, folder, root, None,
                                    monotonic()+20, 'unit-all_ascii_digits')
        assert len(result['builds']) == count, result
        if expected == 'pass':
            assert outcome == original | {key: good.encode()}
        else:
            assert outcome is None and result['category'] == expected, result
        assert read_tree(home/'candidate') == original
    inv.write_text(good)


def reference_isolation(root):
    # The journal may have an ancestor config, but Cargo's actual cwd must not.
    journal = root/'configured'
    (journal/'.cargo').mkdir(parents=True)
    (journal/'.cargo/config.toml').write_text('[build]\njobs = 1\n')
    with patch.object(tempfile, 'tempdir', str(journal)):
        with patch.object(scaffold, '_build_reference_snapshot', side_effect=AssertionError('untrusted config')):
            refused(scaffold.build_reference_hermetic, args.cli, root, {}, journal)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('cli', type=Path)
    parser.add_argument('--tree', type=Path)
    parser.add_argument('--work', type=Path)
    args = parser.parse_args()
    args.cli = args.cli.resolve(strict=True)
    os.umask(0o077)
    catalog_checks()
    goals = goal_checks()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        scope, home, inv = fixture(root, root/'exchange')
        reference_isolation(root)
        m3(root)
        transport(root, home, scope, inv, goals)
        simulated_probes(root, home, inv, goals)
        handoff(root, home, inv, goals)
    print('Offline M18 checks passed')
    if args.tree:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work = args.work or root/'work'
            work.mkdir(mode=0o700, exist_ok=True)
            digits(root, work, args.tree)
            m3(root, args.tree, work)
            consumers(args.tree, work)
    else:
        print('NOT RUN: live Rattle proof_lib, M3 resume, and repair acceptance require --tree PATH')
