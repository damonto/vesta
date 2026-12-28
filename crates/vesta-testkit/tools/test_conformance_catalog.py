"""Ensure the shipped executable catalog retains its declared coverage."""
import re
import unittest

from conformance import runner


class CatalogTests(unittest.TestCase):
    def setUp(self):
        self.catalog = runner.read_manifest(runner.DEFAULT_MANIFEST)

    def test_tiers_expand_and_do_not_include_private_inputs(self):
        plans = [runner.plan(self.catalog, tier, [2, 3]) for tier in runner.TIERS]
        identifiers = [{case['id'] for case in plan} for plan in plans]
        self.assertLess(identifiers[0], identifiers[1])
        self.assertLess(identifiers[1], identifiers[2])
        self.assertFalse(any(case['suite'] == 'operator-replay' for case in plans[2]))
        selected = runner.plan(self.catalog, 'quick', [2, 3], ['operator-replay'])
        self.assertEqual(len(selected), 1)

    def test_all_command_and_environment_placeholders_are_bound(self):
        for spec in self.catalog['suites']:
            known = {'root', 'python', 'edition', 'report_dir', 'lab'}
            known.update(spec.get('matrix', {}))
            known.update(spec.get('requires_env', []))
            values = (spec['command'] + list(spec.get('env', {}).values())
                      + spec.get('inputs', []) + spec.get('requires_commands', []))
            for value in values:
                self.assertLessEqual(set(re.findall(r'\{([A-Za-z_][A-Za-z0-9_]*)\}', value)), known)

    def test_generated_matrix_keeps_known_gaps_in_the_denominator(self):
        cases = runner.plan(self.catalog, 'quick', [2, 3], ['generated-cap-lifecycle'])
        self.assertEqual(len(cases), 64)
        for edition in (2, 3):
            rows = [c['factors'] for c in cases if c['edition'] == edition]
            self.assertEqual(len(rows), 32)
            for program in ('helper', 'static-arrays'):
                self.assertEqual(sum(r['program'] == program and r['descriptor'] == 'stripped'
                                     for r in rows), 4)
        source = (runner.ROOT / 'crates/vesta-testkit/tests/conformance_matrix.rs').read_text()
        env = cases[0]['spec']['env']
        for name in re.findall(r'"(VESTA_CASE_[A-Z_]+)"', source):
            self.assertIn(name, env)

    def test_profile_only_suites_do_not_invent_rsp_features(self):
        for spec in self.catalog['suites']:
            if spec['id'] in ('profile-corpus', 'applet-semantics'):
                self.assertEqual(spec['editions'], [0])
                self.assertNotIn('rsp-v{edition}', spec['command'])

    def test_external_sequence_runner_requires_completion_evidence(self):
        spec = next(s for s in self.catalog['suites'] if s['id'] == 'sgp23-usbip')
        self.assertIn('--require-mandatory', spec['command'])
        options = spec['command'][spec['command'].index('--options') + 1]
        self.assertIn(options, spec['inputs'])
        pending = '0 mandatory sequences pending across selected modes\n'
        unresolved = '0 unresolved executable conditions across selected modes\n'
        self.assertNotIn('--strict-sgp23', spec['command'])
        conflicts = 'SGP.22 v3.1 conflict checks passed 12/12\n'
        output = pending + unresolved + conflicts
        for marker in (pending, unresolved, conflicts):
            self.assertEqual(runner.evaluate(output.replace(marker, ''), 0, spec)[0], 'FAIL')
        self.assertEqual(runner.evaluate(output.replace('12/12', '11/12'), 0, spec)[0], 'FAIL')
        self.assertEqual(runner.evaluate(output, 0, spec)[0], 'PASS')
        self.assertEqual(runner.evaluate(output, 1, spec)[0], 'FAIL')


if __name__ == '__main__':
    unittest.main()
