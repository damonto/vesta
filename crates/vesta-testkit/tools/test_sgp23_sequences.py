"""Inventory and result isolation checks that run without a reader."""
from collections import Counter
from contextlib import ExitStack, redirect_stderr, redirect_stdout
import csv
import io
import json
from pathlib import Path
import runpy
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from sgp22_rpm import CHECKS
from sgp23_applicability import MODES, load_tables, read_options, resolve_options

TOOLS = Path(__file__).resolve().parent
runner = runpy.run_path(str(TOOLS / 'check-sgp23-sequences.py'))


class SequenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        rows, cls.expressions = load_tables()
        cls.inventory = runner['plan'](rows)
        cls.options = TOOLS / 'conformance/sgp23-vesta-v3.json'

    def test_applies_sequence_scopes_before_selecting_port(self):
        self.assertEqual(self.inventory['4.2.1.2.1/02'], (['M'] * 4, None))
        self.assertEqual(self.inventory['4.2.1.2.1/08'], (['N/A', 'N/A', 'M', 'N/A'], None))
        self.assertEqual(self.inventory['4.2.5.2.1/02'], (['M'] * 4, None))
        self.assertEqual(self.inventory['4.2.5.2.1/11'], (['C356'] * 4, None))

    def test_excludes_void_and_future_study_procedures(self):
        self.assertEqual(len(self.inventory), 678)
        self.assertEqual(Counter(exclusion for _, exclusion in self.inventory.values()),
                         {None: 653, 'VOID': 21, 'FFS': 4})
        self.assertEqual(self.inventory['4.2.13.2.3'], (['M'] * 4, 'VOID'))
        self.assertEqual(self.inventory['4.2.21.2.11/10'][1], 'VOID')
        self.assertEqual(self.inventory['4.2.18.2.14/02'][1], 'FFS')
        self.assertEqual(self.inventory['4.2.10.2.3'], (['Unresolved'] * 4, 'FFS'))

    def test_does_not_credit_other_ports_or_infer_pass_from_applicability(self):
        output = io.StringIO()
        results = {('SEP', '4.2.25.2.1/01'): 'PASS', ('MEP-B', '4.2.25.2.1/02'): 'FAIL'}
        with redirect_stderr(io.StringIO()):
            pending, unresolved = runner['report'](output, 'sha', MODES, results, self.inventory)
        self.assertEqual((pending, unresolved), (789, 0))
        rows = list(csv.DictReader(io.StringIO(output.getvalue()), delimiter='\t'))
        self.assertEqual(len(rows), 678 * 4)
        self.assertEqual([r['result'] for r in rows if r['sequence'] == '4.2.25.2.1/01'],
                         ['PASS', 'NOT_RUN', 'NOT_RUN', 'NOT_RUN'])
        self.assertEqual([r['result'] for r in rows if r['sequence'] == '4.2.25.2.1/02'],
                         ['NOT_RUN', 'NOT_RUN', 'NOT_RUN', 'FAIL'])

    def test_option_validation(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / 'options.json'
            for invalid in ('[]', '{"O_E_RPM": 1}', '{"O_E_RPM": "false"}', '{"O_E_UNKNOWN": true}',
                            '{"O_E_MEP": true}', '{"O_E_MEP_A2": false}', '{"O_E_RPM": true, "O_E_RPM": false}'):
                with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                    path.write_text(invalid)
                    read_options(path, self.expressions)

    def test_release_options_resolve_only_executable_conditions(self):
        with tempfile.TemporaryDirectory() as work:
            report = Path(work) / 'plan.tsv'
            argv = ['check', '--report', str(report), '--options', str(self.options)]
            with patch.object(sys, 'argv', argv), redirect_stderr(io.StringIO()):
                self.assertEqual(runner['main'](), 0)
            with report.open(encoding='utf-8', newline='') as source:
                rows = list(csv.DictReader(source, delimiter='\t'))
        annotated = {(r['mode'], r['sequence']) for r in rows if r['sgp22_clauses']}
        self.assertEqual(annotated, set(CHECKS))
        self.assertEqual(Counter(mode for mode, _ in annotated), {'SEP': 4, 'MEP-A1': 3, 'MEP-A2': 3, 'MEP-B': 2})
        self.assertTrue(all(r['effective_applicability'] == 'M' for r in rows if r['sgp22_clauses']))
        self.assertEqual(Counter(r['effective_result'] for r in rows),
                         {'NOT_RUN': 1480, 'N/A': 1132, 'VOID': 84, 'FFS': 16})
        excluded = Counter(r['applicability'] for r in rows if r['result'] != r['effective_result'])
        self.assertEqual(excluded, {'C325': 4, 'C356': 4, 'C019': 12, 'C033': 10, 'C037': 8,
                                    'C039': 2, 'C333': 10, 'C329': 2, 'C326': 4, 'C331': 1,
                                    'C340': 4, 'C335': 8, 'C337': 2, 'C342': 4})
        self.assertEqual({r['effective_applicability'] for r in rows if r['applicability'] == 'C304'}, {'M'})

    def test_partial_options_preserve_unknowns_and_decisive_values(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / 'options.json'
            path.write_text('{"O_E_RPM": true, "O_E_CATBUSY": false, "O_VAR_B": true}')
            resolved = resolve_options(path, self.expressions)
        self.assertEqual(resolved['SEP', 'C304'], 'N/A')  # Table 6 spells CATBUSY differently.
        self.assertEqual(resolved['SEP', 'C317'], 'M')  # B alone satisfies the OR.
        self.assertEqual(resolved['SEP', 'C351'], 'C351')  # Enterprise support is unknown.
        self.assertEqual(resolved['MEP-A1', 'C351'], 'N/A')

    def test_options_preserve_mode_restrictions_and_observed_failures(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / 'options.json'
            path.write_text('{"O_E_MEP_B_NO_REFRESH": true, "O_E_REUSE_OTPK": false}')
            effective = resolve_options(path, self.expressions)
        self.assertEqual([effective[mode, 'C345'] for mode in MODES], ['N/A', 'N/A', 'N/A', 'M'])
        sequence = '5.2.1.2.1/01'
        results = {('SEP', sequence): 'FAIL', ('SEP', '5.2.1.2.1/02'): 'ERROR'}
        output = io.StringIO()
        with redirect_stderr(io.StringIO()):
            missing, unresolved = runner['report'](output, 'sha', ['SEP'], results, self.inventory, effective=effective)
        self.assertGreater(unresolved, 0)
        self.assertEqual(missing, 229)  # C020 requires fresh keys on retry.
        rows = csv.DictReader(io.StringIO(output.getvalue()), delimiter='\t')
        observed = [(r['effective_applicability'], r['effective_result']) for r in rows
                    if r['applicability'] == 'C019']
        self.assertEqual(observed, [('N/A', 'FAIL'), ('N/A', 'ERROR'), ('N/A', 'N/A')])

    def test_incomplete_declaration_and_unrun_applicable_case_block_release(self):
        def download(args, mode, curve, work, passed):
            for sequence, (ports, exclusion) in self.inventory.items():
                if not exclusion and ports[0] not in ('N/A', 'C019'):
                    passed(sequence)

        fake = SimpleNamespace(checks=lambda mode: (), execute=None, download_suite=download)
        with tempfile.TemporaryDirectory() as work:
            options = Path(work) / 'options.json'
            for reuse in (None, True, False):
                declaration = json.loads(self.options.read_text())
                if reuse is None:
                    del declaration['O_E_REUSE_OTPK']
                else:
                    declaration['O_E_REUSE_OTPK'] = reuse
                options.write_text(json.dumps(declaration))
                argv = ['check', '--report', str(Path(work) / str(reuse)), '--options', str(options),
                        '--vesta', __file__, '--lab', work, '--mode', 'SEP', '--require-mandatory', '--strict-sgp23']
                with patch.dict(sys.modules, sgp23_sequences=fake), patch.object(sys, 'argv', argv), \
                        redirect_stderr(io.StringIO()):
                    self.assertEqual(runner['main'](), 0 if reuse is False else 1)

    def test_conflict_checks_are_selected_before_execution_and_cannot_fall_back(self):
        sequence = '4.2.28.2.4/08'
        control = '4.2.28.2.4/07'
        fake = SimpleNamespace(checks=lambda mode: [sequence, control], execute=Mock(), download_suite=Mock())
        with tempfile.TemporaryDirectory() as work:
            for strict, problem, expected in ((False, None, 'PASS'), (False, AssertionError(), 'FAIL'),
                                              (False, OSError(), 'ERROR'), (True, AssertionError(), 'PASS')):
                check = Mock(side_effect=problem)
                fake.execute.reset_mock()
                path = Path(work) / f'{strict}-{expected}.tsv'
                argv = ['check', '--report', str(path), '--vesta', __file__, '--lab', work, '--mode', 'SEP']
                if strict:
                    argv.append('--strict-sgp23')
                with self.subTest(strict=strict, expected=expected), ExitStack() as stack:
                    stack.enter_context(patch.object(sys, 'argv', argv))
                    stack.enter_context(patch.dict(sys.modules, sgp23_sequences=fake))
                    stack.enter_context(redirect_stderr(io.StringIO()))
                    stack.enter_context(redirect_stdout(io.StringIO()))
                    stack.enter_context(patch.dict(CHECKS, {('SEP', sequence): ('5.7.15', check)}, clear=True))
                    self.assertEqual(runner['main'](), int(expected != 'PASS'))
                self.assertEqual(check.call_count, int(not strict))
                self.assertEqual([call.args[2] for call in fake.execute.call_args_list],
                                 [sequence, control] if strict else [control])
                with path.open(encoding='utf-8', newline='') as source:
                    rows = {r['sequence']: r for r in csv.DictReader(source, delimiter='\t')}
                self.assertEqual(rows[sequence]['result'], expected)
                self.assertEqual(rows[sequence].get('sgp22_clauses'), None if strict else '5.7.15')

    def test_failed_download_batches_do_not_discard_other_curves_or_modes(self):
        common = '4.2.10.2.4/02'
        nist = '4.2.10.2.1/01'
        brp = '4.2.10.2.2/01'

        def download(args, mode, curve, work, passed):
            passed(common)
            passed(nist if curve == 'NIST' else brp)
            if mode == 'SEP' and curve == 'BRP':
                raise AssertionError('later assertion')
            if mode == 'MEP-A1' and curve == 'NIST':
                raise OSError('reader stopped')

        fake = SimpleNamespace(checks=lambda mode: (), download_suite=download, execute=None)
        stderr = io.StringIO()
        with tempfile.TemporaryDirectory() as lab:
            output = Path(lab) / 'results.tsv'
            argv = ['check', '--report', str(output), '--vesta', __file__, '--lab', lab]
            with patch.dict(sys.modules, sgp23_sequences=fake), patch.object(sys, 'argv', argv), redirect_stderr(stderr):
                self.assertEqual(runner['main'](), 1)
            with output.open(encoding='utf-8', newline='') as source:
                rows = {(r['mode'], r['sequence']): (r['result'], r['download_curves'])
                        for r in csv.DictReader(source, delimiter='\t')}
        self.assertEqual(len(rows), 678 * 4)
        self.assertEqual(rows['SEP', common], ('PASS', 'NIST'))
        self.assertEqual(rows['SEP', brp], ('NOT_RUN', ''))
        self.assertEqual(rows['MEP-A1', common], ('PASS', 'BRP'))
        self.assertEqual(rows['MEP-A1', nist], ('NOT_RUN', ''))
        self.assertEqual(rows['MEP-B', common], ('PASS', 'NIST,BRP'))
        self.assertIn('SEP download BRP FAIL', stderr.getvalue())
        self.assertIn('MEP-A1 download NIST ERROR', stderr.getvalue())


if __name__ == '__main__':
    unittest.main()
