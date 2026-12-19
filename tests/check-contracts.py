"""Model-free M3 contract and evidence-policy controls. No build or replay."""
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'feasibility/rattle'))
import contracts


class Contracts(unittest.TestCase):
    def test_drafts(self):
        for unit in ('clamp_percent', 'count_nonzero', 'checked_percent'):
            with self.subTest(unit=unit):
                spec = json.loads(json.dumps(contracts.draft(unit), sort_keys=True))
                self.assertIsNone(contracts.validate(unit, spec))
                for field in ('domain', 'origin', 'failure', 'examples', 'postcondition'):
                    damaged = contracts.draft(unit)
                    del damaged['clauses'][0][field]
                    with self.assertRaises(ValueError):
                        contracts.validate(unit, damaged)
                self.assertEqual(spec, contracts.draft(unit))
        with self.assertRaises(ValueError):
            contracts.draft('unknown')
        with self.assertRaises(ValueError):
            contracts.validate('checked_percent', contracts.draft('clamp_percent'))

    def test_vacuity_and_assumptions(self):
        for field, value in [('domain', 'empty'), ('domain', 'x < 100'),
                             ('postcondition', 'result = result'),
                             ('postcondition', 'result = candidate(x)'),
                             ('assumption', 'x != 101'), ('failure', 'TODO')]:
            spec = contracts.draft('clamp_percent')
            spec['clauses'][0][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                contracts.validate('clamp_percent', spec)
        spec = contracts.draft('clamp_percent')
        spec['clauses'][0]['examples'][0]['expected'] = False  # False == 0 in Python
        with self.assertRaises(ValueError):
            contracts.validate('clamp_percent', spec)

    def test_weak_count(self):
        spec = contracts.draft('count_nonzero')
        clause = spec['clauses'][0]
        detected = []
        for example in clause['examples']:
            data = bytes(b for b, n in example['input'] for _ in range(n))
            mutant = 0 if len(data) > 4096 else sum(b != 0 for b in data)
            self.assertTrue(0 <= mutant <= len(data))  # weak contract passes
            if mutant != example['expected']:
                self.assertEqual(mutant, example['refutation'])
                detected.append(len(data))
        self.assertEqual(detected, [4097, 4098])
        clause['postcondition'] = '0 <= result <= len(bytes)'
        with self.assertRaises(ValueError):
            contracts.validate('count_nonzero', spec)

    def test_partial_sort(self):
        source = [2, 1, 2, 1, 1]
        contracts.check_sort(source, sorted(source))
        for mutant in (sorted(set(source)), [1, 1, 2, 2, 2]):
            self.assertEqual(mutant, sorted(mutant))  # ordered but not a permutation
            with self.assertRaisesRegex(ValueError, 'multiplicities'):
                contracts.check_sort(source, mutant)
        with self.assertRaisesRegex(ValueError, 'unordered'):
            contracts.check_sort(source, source)

    def test_unchecked_parser(self):
        safe = [(1023, None), (2000, 1023)]
        contracts.check_paths(1023, safe)
        for paths in ([], [(None, None)], safe + [(2000, None)], [(2000, 1024)],
                      [(2000, 1022)]):
            with self.subTest(paths=paths), self.assertRaises(ValueError):
                contracts.check_paths(1023, paths)
        spec = contracts.draft('count_nonzero')
        spec['clauses'][0]['driver']['reject_above'] = None
        with self.assertRaises(ValueError):
            contracts.validate('count_nonzero', spec)

    def test_panic_to_error(self):
        panic = {'panic': 'out of range'}
        error = {'Err': 101}
        contracts.check_outcome(panic, panic)  # exact replay, not no-panic evidence
        contracts.check_outcome(error, error)
        for expected, actual in [(panic, error), (error, panic), (error, {'Ok': 101}),
                                 (error, {'Err': 100})]:
            with self.subTest(actual=actual), self.assertRaisesRegex(ValueError, 'no approved'):
                contracts.check_outcome(expected, actual)
        spec = contracts.draft('checked_percent')
        spec['clauses'][0]['failure'] = 'map panic to Err(x)'
        with self.assertRaises(ValueError):
            contracts.validate('checked_percent', spec)


if __name__ == '__main__':
    unittest.main(verbosity=2)
