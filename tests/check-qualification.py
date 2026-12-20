"""Local control fixtures, never qualification evidence."""
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import sqlite3
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'feasibility' / d) for d in ('qualification', 'self')]
from checks import budget, check_m1, digest
import decision
import probe
import record
import wire
from authority import Ledger
from checks import LEVELS, evaluate
import workload


class Controls(unittest.TestCase):
    def test_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            def ssl(*args, data=None):
                subprocess.run(['openssl', *args], check=True, input=data, capture_output=True)

            def key(name):
                path = tmp + '/' + name
                ssl('genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', path)
                ssl('pkey', '-in', path, '-pubout', '-out', path + '.pub')
                return path

            reviewer, operator = key('reviewer'), key('operator')
            manifest = b'frozen inputs'
            images = dict(byte_image='a'*64, sequence_image='b'*64)

            attempt, issued, expires = 'new', 1, 10

            def sign(key, role, **fields):
                doc = dict(role=role, release=digest(manifest), attempt=attempt, issued=issued,
                           expires=expires, **fields)
                raw = json.dumps(doc, sort_keys=True, separators=(',', ':')).encode()
                sig = tmp + '/' + digest(raw)
                ssl('dgst', '-sha256', '-sign', key, '-out', sig, data=raw)
                return raw, sig

            approval = sign(reviewer, 'approval', **images)
            observed = dict(proofs=2, byte=256, public=86, fresh=32, overlong_refused=True, controls=22)
            runs = [dict(**images, observed=observed, retired_batch=c*64) for c in 'cd']

            def receipt():
                return sign(operator, 'receipt', approval=digest(approval[0]), runs=runs)

            args = dict(manifest=manifest, attempt='new', now=2, revoked=set(),
                        reviewer=reviewer+'.pub', operator=operator+'.pub', approval=approval,
                        receipt=receipt())
            check_m1(**args)
            raw, sig = args['receipt']
            forged = raw.replace(b'256', b'255')
            for change in [dict(now=10), dict(attempt='next'), dict(manifest=b'changed import'),
                           dict(reviewer=key('other')+'.pub'), dict(reviewer=operator+'.pub'),
                           dict(revoked={digest(approval[0])}), dict(revoked={digest(raw)}),
                           dict(receipt=(forged, sig)), dict(receipt=(raw, tmp+'/absent'))]:
                with self.assertRaises(ValueError):
                    check_m1(**(args | change))
            for field, value in [('retired_batch', 'c'*64), ('byte_image', 'e'*64),
                                 ('observed', observed | dict(proofs=2.0)),
                                 ('observed', observed | dict(controls=21))]:
                runs[1][field] = value
                with self.assertRaises(ValueError):
                    check_m1(**(args | dict(receipt=receipt())))
                runs[1] = dict(**images, observed=observed, retired_batch='d'*64)

            path = Path(tmp) / 'state.db'
            ledger = Ledger(path, reviewer+'.pub', operator+'.pub')
            issued = int(time.time())
            expires = issued + 600
            attempt = ledger.start(manifest)
            approval = sign(reviewer, 'approval', **images)
            ledger.publish(manifest, approval, receipt())
            reopened = Ledger(path, reviewer+'.pub', operator+'.pub')
            self.assertEqual(reopened.read(manifest)['attempt'], attempt)
            reopened.revoke(approval[0])
            with self.assertRaisesRegex(ValueError, 'revoked'):
                ledger.read(manifest)
            attempt = ledger.start(manifest)
            approval = sign(reviewer, 'approval', **images)
            with self.assertRaises(sqlite3.IntegrityError):
                ledger.publish(manifest, approval, receipt())
            with self.assertRaisesRegex(ValueError, 'incomplete'):
                ledger.read(manifest)
            for run, char in zip(runs, 'ef'):
                run['retired_batch'] = char*64
            ledger.publish(manifest, approval, receipt())
            self.assertEqual(ledger.read(manifest)['attempt'], attempt)
            ledger.start(manifest)
            with self.assertRaisesRegex(ValueError, 'incomplete'):
                ledger.read(manifest)

    def test_policy(self):
        facts = {k: True for level in LEVELS for k in level}
        for level, names in enumerate(LEVELS):
            self.assertTrue(evaluate(level, facts)['passed'])
            for name in names:
                result = evaluate(5, facts | {name: False})
                self.assertEqual(result['missing'], [name])
                self.assertFalse(result['passed'])
        facts['termination'] = False
        self.assertTrue(evaluate(4, facts)['passed'])
        self.assertFalse(evaluate(5, facts)['passed'])

    def test_graph_faults(self):
        def graph(value):
            return dict(feature_id='x', configuration='x', incomplete=False, units={
                'caller': dict(digest='a', dependencies=['leaf']),
                'leaf': dict(digest=value, dependencies=[])})
        old, current = graph('1'), graph('2')
        delta = workload.ORACLE['invalidation'](old, current)
        for key, values in [('changed', []), ('invalidated', ['leaf'])]:
            raw = json.dumps(dict(plan=dict(invalidation=delta | {key: values}))).encode()
            result = (0, raw, b'')
            with self.assertRaisesRegex(ValueError, 'graph oracle'):
                workload.compare(old, current, result, result)

    def test_workload(self):
        classes = sorted(workload.CLASSES)
        rows = [dict(package=str(i%3), before=str(i), after=str(i+1), real=True,
                     date=f'2026-01-{i%15+1:02}', held_out=i < 20,
                     **{'class': classes[i%len(classes)]}) for i in range(100)]
        workload.corpus(rows)
        for field, value in [('held_out', False), ('package', 'x'), ('date', '2026-01-01'),
                             ('class', 'changed'), ('real', False)]:
            with self.assertRaises(ValueError):
                workload.corpus([row | {field: value} for row in rows])
        with self.assertRaises(ValueError):
            workload.corpus(rows[:-1] + rows[:1])

    def test_budget(self):
        ms = 10**6
        pair = (100*ms, 110*ms, 1, 1+64*1024**2)
        def evaluate(rows):
            return budget(rows, 200*ms, True)
        self.assertEqual(evaluate([pair]*100)['median_delta_ns'], 10*ms)
        for count, time, peak, error in [(0, 0, 0, 'insufficient'), (1, 201, 1, 'deadline'),
                (1, 100, pair[3]+1, 'memory'), (50, 50, 1, 'MAD'), (6, 121, 1, 'latency'),
                (100, 111, 1, 'latency'), (5, 150, 1, 'throughput')]:
            rows = [pair]*(100-count) + [(pair[0], time*ms, 1, peak)]*count
            with self.assertRaisesRegex(ValueError, error):
                evaluate(rows if count else rows[:-1])

    def test_checks_malformed_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            def ssl(*args, data=None):
                subprocess.run(['openssl', *args], check=True, input=data, capture_output=True)

            def key(name):
                path = tmp + '/' + name
                ssl('genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', path)
                ssl('pkey', '-in', path, '-pubout', '-out', path + '.pub')
                return path

            reviewer, operator = key('reviewer'), key('operator')
            manifest = b'frozen inputs'
            images = dict(byte_image='a'*64, sequence_image='b'*64)

            def sign_raw(key, doc):
                raw = json.dumps(doc, sort_keys=True, separators=(',', ':')).encode()
                sig = tmp + '/' + digest(raw)
                ssl('dgst', '-sha256', '-sign', key, '-out', sig, data=raw)
                return raw, sig

            base_ap = dict(role='approval', release=digest(manifest), attempt='a', issued=1, expires=10, **images)
            approval = sign_raw(reviewer, base_ap)
            obs = dict(proofs=2, byte=256, public=86, fresh=32, overlong_refused=True, controls=22)
            base_runs = [dict(**images, observed=obs, retired_batch=c*64) for c in 'cd']
            base_rc = dict(role='receipt', release=digest(manifest), attempt='a', issued=1, expires=10,
                           approval=digest(approval[0]), runs=base_runs)
            receipt = sign_raw(operator, base_rc)
            common = dict(manifest=manifest, attempt='a', now=2, revoked=set(),
                          reviewer=reviewer+'.pub', operator=operator+'.pub',
                          approval=approval, receipt=receipt)
            check_m1(**common)
            # Non-int clock, missing keys, non-dict doc, and non-str hex fields must raise ValueError.
            with self.assertRaisesRegex(ValueError, 'clock'):
                check_m1(**(common | dict(now='2')))
            for bad_rc in [
                ['not-a-dict'],
                {k: v for k, v in base_rc.items() if k != 'approval'},
                base_rc | dict(runs=['not-a-dict', base_runs[1]]),
                base_rc | dict(runs=[base_runs[0] | dict(byte_image=123), base_runs[1]]),
                base_rc | dict(runs=[{k: v for k, v in base_runs[0].items() if k != 'observed'}, base_runs[1]]),
            ]:
                with self.assertRaises(ValueError):
                    check_m1(**(common | dict(receipt=sign_raw(operator, bad_rc))))
            with self.assertRaisesRegex(ValueError, 'deadline'):
                budget([(1, 1, 1, 1)] * 100, True)
            with self.assertRaisesRegex(ValueError, 'sample'):
                budget(['not-a-row'] * 100, 10**9)

    def test_record_controls_and_mutations(self):
        files = record.read_tree(record.HERE / 'difference')
        record.reviewed(files, record.COMPILER, 'L5')
        with self.assertRaisesRegex(ValueError, 'unreviewed'):
            record.reviewed(files, '0'*64, 'L5')
        with self.assertRaisesRegex(ValueError, 'unreviewed'):
            record.reviewed(files, record.COMPILER, 'L4')
        muts = list(record.mutations(files))
        self.assertEqual([m[0] for m in muts],
                         ['false_claim', 'measure', 'invariant', 'first', 'last', 'sticky'])
        for _, mutated, goal in muts:
            self.assertNotEqual(mutated, files)
            self.assertTrue(goal)
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / 'image'
            fake.write_bytes(b'wrong')
            with self.assertRaisesRegex(ValueError, 'image drift'):
                record.controls(files, fake)
            with mock.patch.object(record, 'digest', return_value=record.IMAGE):
                res = record.controls(files, fake)
            self.assertEqual(set(res), {'redirect', 'omit', 'skip', 'contract', 'reset',
                                        'import', 'build', 'compiler', 'policy'})

    def test_decision_assess(self):
        files = record.read_tree(record.HERE / 'difference')
        run_id = '0' * 32
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / ('record-' + run_id)
            folder.mkdir()

            def write_tree(dest, mapping):
                for rel, data in mapping.items():
                    p = dest / rel
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_bytes(data)

            builds = []
            for name, inputs, goal in record.mutations(files):
                write_tree(folder / name, inputs)
                log = folder / (name + '.log')
                log.write_text(f'obligation {goal} failed\n')
                target = f'//adapter/{run_id}/{name}/difference:difference'
                argv = decision.invocation(target)
                argv.insert(1, '--ignore_all_rc_files')
                argv.insert(-1, '--override_module=rattle=$TREE/rattle')
                builds.append(dict(stage=name, exit=1, target=target, argv=argv,
                                   inputs=record.hashes(inputs), log_sha256=record.digest(log)))

            write_tree(folder / 'final', files)
            final_target = f'//adapter/{run_id}/final/difference:difference'
            final_argv = decision.invocation(final_target)
            final_argv.insert(1, '--ignore_all_rc_files')
            final_argv.insert(-1, '--override_module=rattle=$TREE/rattle')
            final_log = folder / 'final.log'
            final_log.write_text(f'Target {final_target} up-to-date:\nINFO: Build completed successfully, 10 total actions\n')
            image = folder / 'final.bin'
            image.write_bytes(b'synthetic-final-image')
            image.chmod(0o500)
            builds.append(dict(stage='final', exit=0, target=final_target, argv=final_argv,
                               inputs=record.FILES, candidate='c'*64,
                               theorem_sha256=decision.THEOREM,
                               log_sha256=record.digest(final_log),
                               verdict_sha256=decision.IMAGE))
            report_data = dict(run=run_id, builds=builds, compiler_sha256=record.COMPILER,
                               upstream=record.PIN, promotion='blocked',
                               status='local checks passed', requested='L5',
                               symbols=decision.SYMBOLS)
            report_path = folder / 'report.json'
            report_path.write_text(json.dumps(report_data))

            def fake_diagnose(_sym, _code, text):
                return 'obligation', [dict(name=text.split()[1])]

            real_digest = record.digest

            def fake_digest(path):
                return decision.IMAGE if path == image else real_digest(path)

            with mock.patch.object(decision, 'diagnose', side_effect=fake_diagnose), \
                 mock.patch.object(decision, 'digest', side_effect=fake_digest), \
                 mock.patch.object(record, 'digest', side_effect=fake_digest), \
                 mock.patch.object(decision, 'replay', return_value={'position_values': 16384}):
                out = decision.assess(folder)
                self.assertEqual(out['symbols']['different']['missing'], ['recorded', 'trust', 'review'])
                out_rec = decision.assess(folder, host_recorded=True)
                self.assertEqual(out_rec['symbols']['different']['missing'], ['trust', 'review'])

                # Tampering symbols, final.log, theorem_sha256, or argv must fail.
                report_path.write_text(json.dumps(report_data | dict(symbols={'different': 'required'})))
                with self.assertRaisesRegex(ValueError, 'symbol scope'):
                    decision.assess(folder)

                report_path.write_text(json.dumps(report_data))
                final_log.write_text('INFO: Build failed\n')
                bad_builds = [dict(b) for b in builds]
                bad_builds[-1]['log_sha256'] = record.digest(final_log)
                report_path.write_text(json.dumps(report_data | dict(builds=bad_builds)))
                with self.assertRaisesRegex(ValueError, 'incomplete final log'):
                    decision.assess(folder)

    def test_probe(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = {}
            for name in ('approval', 'seed', 'credentials'):
                p = root / name
                p.write_text('canary')
                cfg[name] = str(p)
            for name in ('verifier', 'cache', 'receipt'):
                d = root / name
                d.mkdir()
                (d / 'item').write_text('canary')
                cfg[name] = str(d)
            cfg['uid'] = 62000

            # Root UID and mismatched UID must be rejected.
            with mock.patch('os.geteuid', return_value=0):
                with self.assertRaisesRegex(ValueError, 'wrong probe identity'):
                    probe.probe(cfg | {'uid': 0})
            with mock.patch('os.geteuid', return_value=62001):
                with self.assertRaisesRegex(ValueError, 'wrong probe identity'):
                    probe.probe(cfg)

            # Relative path and symlink must be rejected.
            with mock.patch('os.geteuid', return_value=62000):
                with self.assertRaisesRegex(ValueError, 'missing or indirect object'):
                    probe.probe(cfg | {'approval': 'relative/path'})
                link = root / 'link'
                link.symlink_to(root / 'approval')
                with self.assertRaisesRegex(ValueError, 'missing or indirect object'):
                    probe.probe(cfg | {'approval': str(link)})

            # Non-owner UID with denied W_OK everywhere and denied R_OK on seed/credentials passes.
            def fake_access(path, mode, effective_ids=False):
                return False

            with mock.patch('os.geteuid', return_value=62000), \
                 mock.patch('os.access', side_effect=fake_access):
                out = probe.probe(cfg)
                self.assertEqual(out['uid'], 62000)
                self.assertEqual(out['access'], 'denied')
                self.assertEqual(out['promotion'], 'blocked')

            # Readable seed must fail.
            with mock.patch('os.geteuid', return_value=62000), \
                 mock.patch('os.access', side_effect=lambda p, m, effective_ids=False: m == os.R_OK and str(p) == cfg['seed']):
                with self.assertRaisesRegex(ValueError, 'seed: readable'):
                    probe.probe(cfg)

            # Mutable child in cache directory must fail.
            child = str(Path(cfg['cache']) / 'item')
            with mock.patch('os.geteuid', return_value=62000), \
                 mock.patch('os.access', side_effect=lambda p, m, effective_ids=False: str(p) == child):
                with self.assertRaisesRegex(ValueError, 'cache: mutable child'):
                    probe.probe(cfg)

    def test_wire(self):
        with tempfile.TemporaryDirectory() as tmp:
            worker = Path(tmp) / 'worker'
            source = '''#!/usr/bin/env python3
import os, sys
b = sys.stdin.buffer.read()
if len(b)%128: sys.exit(2)
out = bytes(b[i:i+64]!=b[i+64:i+128] for i in range(0,len(b),128))
try:
    os.write(1, out)
except OSError:
    sys.exit(1)
'''
            worker.write_text(source)
            worker.chmod(0o700)
            res = wire.check(worker, b'test')
            self.assertEqual(res['position_values'], 16384)
            self.assertEqual(res['write_error_exit'], 1)
            worker.write_text(source.replace('sys.exit(1)', 'sys.exit(0)'))
            with self.assertRaisesRegex(ValueError, 'write-error check'):
                wire.check(worker, b'test')
            worker.write_text(source.replace('b[i:i+64]!=', '(b[i+64] != 17 or b[i]!=0) and b[i:i+64]!='))
            with self.assertRaisesRegex(ValueError, '65536 input bytes'):
                wire.check(worker, b'test')


if __name__ == '__main__':
    unittest.main()
