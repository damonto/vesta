"""Inventory and result isolation checks that run without a reader."""
from collections import Counter
from contextlib import redirect_stderr
import csv
import io
from pathlib import Path
import runpy
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

runner = runpy.run_path(str(Path(__file__).with_name('check-sgp23-sequences.py')))


class SequenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inventory = runner['plan']()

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
            pending = runner['report'](output, 'sha', runner['MODES'], results, self.inventory)
        self.assertEqual(pending, 789)
        rows = list(csv.DictReader(io.StringIO(output.getvalue()), delimiter='\t'))
        self.assertEqual(len(rows), 678 * 4)
        self.assertEqual([r['result'] for r in rows if r['sequence'] == '4.2.25.2.1/01'],
                         ['PASS', 'NOT_RUN', 'NOT_RUN', 'NOT_RUN'])
        self.assertEqual([r['result'] for r in rows if r['sequence'] == '4.2.25.2.1/02'],
                         ['NOT_RUN', 'NOT_RUN', 'NOT_RUN', 'FAIL'])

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
