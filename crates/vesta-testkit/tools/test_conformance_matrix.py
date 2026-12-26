"""Independent enumeration checks for functional parameter coverage."""

import json
import unittest

from conformance.matrix import coverage, plan_matrix


def enumerate_legal(factors, constraints=()):
    rows = [{}]
    for name, values in factors.items():
        rows = [dict(row, **{name: value}) for row in rows for value in values]
    return [row for row in rows
            if not any(all(row[name] == value for name, value in rule.items())
                       for rule in constraints)]


def project(rows, strength):
    result = set()
    for row in rows:
        items = sorted(row.items())
        # Deliberately use bit masks, independent of the planner's combinations.
        for mask in range(1, 1 << len(items)):
            if bin(mask).count('1') == strength:
                result.add(tuple(item for index, item in enumerate(items) if mask & (1 << index)))
    return result


class MatrixPlanner(unittest.TestCase):
    def assert_complete(self, factors, strength=2, constraints=None):
        expected_rows = enumerate_legal(factors, constraints or [])
        rows = plan_matrix(factors, strength, constraints)
        self.assertTrue(all(row in expected_rows for row in rows))
        self.assertEqual(len(rows), len({tuple(sorted(row.items())) for row in rows}))
        expected = project(expected_rows, strength)
        self.assertEqual(project(rows, strength), expected)
        self.assertEqual(project(rows, 1), project(expected_rows, 1))
        report = coverage(factors, rows, strength, constraints)
        self.assertEqual(report['feasible'], len(expected))
        self.assertEqual(report['covered'], len(expected))
        self.assertEqual(report['missing'], 0)
        self.assertEqual(report['missing_interactions'], [])
        return rows

    def test_pairs_of_mixed_domains_are_complete_and_reduced(self):
        factors = {'descriptor': ['full', 'stripped'], 'transport': ['t0', 't1'],
                   'program': ['counter', 'statics', 'helpers'], 'instances': ['one', 'two']}
        rows = self.assert_complete(factors)
        self.assertLess(len(rows), len(enumerate_legal(factors)))

    def test_triples_cover_every_feasible_interaction(self):
        factors = {name: ['off', 'on'] for name in ('a', 'b', 'c', 'd', 'e')}
        self.assert_complete(factors, 3, [{'a': 'on', 'b': 'on', 'c': 'off'}])

    def test_constraint_feasibility_accounts_for_other_factors(self):
        factors = {name: ['0', '1'] for name in ('a', 'b', 'c')}
        constraints = [{'a': '1', 'c': '0'}, {'b': '1', 'c': '1'}]
        rows = self.assert_complete(factors, 2, constraints)
        report = coverage(factors, rows, 2, constraints)
        # a=1,b=1 has no legal extension, despite not being a declared constraint.
        self.assertEqual(report['excluded'], 3)
        self.assertEqual(report['feasible'], 9)
        self.assertEqual(report['excluded_values'], {})

    def test_constraints_may_exclude_an_entire_domain_value(self):
        factors = {'descriptor': ['full', 'stripped'], 'transport': ['t0', 't1']}
        constraints = [{'descriptor': 'stripped'}]
        rows = self.assert_complete(factors, 2, constraints)
        report = coverage(factors, rows, 2, constraints)
        self.assertEqual(report['excluded'], 2)
        self.assertEqual(report['excluded_values'], {'descriptor': ['stripped']})

    def test_plan_is_deterministic_and_independent_of_factor_key_order(self):
        factors = {'z': ['first', 'second'], 'a': ['2', '1'], 'm': ['yes', 'no']}
        expected = plan_matrix(factors)
        self.assertEqual(expected[0], {'a': '2', 'm': 'yes', 'z': 'first'})
        for _ in range(3):
            self.assertEqual(plan_matrix(dict(reversed(list(factors.items())))), expected)

    def test_constraint_order_does_not_change_the_plan(self):
        factors = {name: ['0', '1'] for name in ('a', 'b', 'c', 'd')}
        rules = [{'a': '1', 'c': '0'}, {'b': '1', 'd': '1'}]
        self.assertEqual(plan_matrix(factors, constraints=rules),
                         plan_matrix(factors, constraints=list(reversed(rules))))

    def test_strength_one_covers_values_and_full_strength_covers_rows(self):
        factors = {'a': ['0', '1', '2'], 'b': ['0', '1'], 'c': ['0', '1']}
        self.assert_complete(factors, 1)
        rows = self.assert_complete(factors, 3)
        self.assertEqual(len(rows), 12)
        self.assertEqual(plan_matrix({'a': ['x', 'y']}, 1), [{'a': 'x'}, {'a': 'y'}])

    def test_empty_model_is_one_unparameterized_case(self):
        self.assertEqual(plan_matrix({}), [{}])
        self.assertEqual(coverage({}, [{}])['feasible'], 0)
        self.assertEqual(coverage({}, [])['covered'], 0)
        self.assertEqual(plan_matrix({}, strength=1_000_000), [{}])

    def test_missing_and_duplicate_execution_rows_are_not_extra_coverage(self):
        factors = {'a': ['0', '1'], 'b': ['0', '1'], 'c': ['0', '1']}
        rows = [{'a': '0', 'b': '0', 'c': '0'}]
        report = coverage(factors, rows * 3)
        self.assertEqual(report['covered'], 3)
        self.assertEqual(report['missing'], 9)
        all_expected = project(enumerate_legal(factors), 2)
        actual_missing = {tuple(sorted(row.items())) for row in report['missing_interactions']}
        self.assertEqual(actual_missing, all_expected - project(rows, 2))
        self.assertEqual(json.loads(json.dumps(report)), report)
        empty = coverage(factors, [])
        self.assertEqual((empty['covered'], empty['missing']), (0, 12))

    def test_coverage_rejects_incomplete_unknown_and_forbidden_rows(self):
        factors = {'a': ['0', '1'], 'b': ['0', '1']}
        for rows in ([{'a': '0'}], [{'a': '0', 'b': '0', 'x': '0'}],
                     [{'a': '2', 'b': '0'}], [{'a': [], 'b': '0'}],
                     [{'a': '1', 'b': '1'}], [None], None):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                coverage(factors, rows, constraints=[{'a': '1', 'b': '1'}])

    def test_invalid_models_fail_with_actionable_errors(self):
        invalid = [None, [], {'a': []}, {'a': ['x', 'x']}, {'a': ['']},
                   {'a': [1]}, {'a': 'xy'}, {'': ['x']}, {1: ['x']}]
        for factors in invalid:
            with self.subTest(factors=factors), self.assertRaises(ValueError):
                plan_matrix(factors, 1)
        for strength in (0, -1, True, 1.5, '2', 3):
            with self.subTest(strength=strength), self.assertRaises(ValueError):
                plan_matrix({'a': ['0'], 'b': ['0']}, strength)

    def test_invalid_constraints_are_not_silently_ignored(self):
        factors = {'a': ['0', '1'], 'b': ['0', '1']}
        for constraints in ({}, [None], [{}], [{'x': '0'}], [{'a': '2'}], [{'a': 0}]):
            with self.subTest(constraints=constraints), self.assertRaises(ValueError):
                plan_matrix(factors, constraints=constraints)
        with self.assertRaisesRegex(ValueError, 'exclude every complete row'):
            plan_matrix(factors, constraints=[{'a': '0'}, {'a': '1'}])

    def test_cartesian_bound_is_checked_before_constraints_and_expansion(self):
        factors = {f'f{i}': ['0', '1'] for i in range(17)}
        with self.assertRaisesRegex(ValueError, 'Cartesian space'):
            plan_matrix(factors, constraints=[{'f0': '0'}])

    def test_many_singleton_factors_cannot_expand_unbounded_subsets(self):
        factors = {f'f{i}': ['0'] for i in range(100)}
        with self.assertRaisesRegex(ValueError, 'factor subsets'):
            plan_matrix(factors, 50)

    def test_incidence_bound_precedes_interaction_materialization(self):
        factors = {f'f{i}': ['0', '1'] for i in range(14)}
        with self.assertRaisesRegex(ValueError, 'incidences'):
            plan_matrix(factors, 3)

    def test_wide_interactions_are_bounded_even_with_few_rows_and_subsets(self):
        # One full row and 5,000 subsets still need almost 25 million stored
        # assignments at strength 4,999. Both entry points must reject this
        # before allocating the factor subsets or interaction tuples.
        factors = {f'f{i}': ['0'] for i in range(5_000)}
        with self.assertRaisesRegex(ValueError, 'interaction assignments'):
            plan_matrix(factors, 4_999)
        with self.assertRaisesRegex(ValueError, 'interaction assignments'):
            coverage(factors, [], 4_999)


if __name__ == '__main__':
    unittest.main()
