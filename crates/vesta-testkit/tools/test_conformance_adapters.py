import hashlib
from pathlib import Path
import tempfile
import unittest

from conformance.adapters import procedure_gaps, verify_fixtures


class EvidenceTests(unittest.TestCase):
    def test_digest_is_checked_against_contents(self):
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            (directory / 'fixture').write_bytes(b'original')
            digest = hashlib.sha256(b'original').hexdigest()
            (directory / 'SHA256SUMS').write_text(f'{digest}  fixture\n')
            self.assertEqual(verify_fixtures(directory), 1)
            (directory / 'fixture').write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError, 'mismatch'):
                verify_fixtures(directory)

    def test_local_expectation_cannot_hide_procedure_difference(self):
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / 'cases.tsv'
            path.write_text('case\texpected_installation\tprocedure_installation\n'
                            'one\taccept\taccept\ntwo\treject\taccept\n')
            self.assertEqual(procedure_gaps(path), ['two'])
            path.write_text('case\texpected_installation\n')
            with self.assertRaisesRegex(ValueError, 'columns'):
                procedure_gaps(path)

    def test_malformed_checksums_are_not_evidence(self):
        digest = hashlib.sha256(b'original').hexdigest()
        inventories = [
            '', 'fixture\n', 'not-a-digest  fixture\n',
            f'{digest}  fixture\n{digest}  fixture\n',
            f'{digest}  ../fixture\n', f'{digest}  ..\n',
        ]
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            (directory / 'fixture').write_bytes(b'original')
            for inventory in inventories:
                with self.subTest(inventory=inventory):
                    (directory / 'SHA256SUMS').write_text(inventory)
                    with self.assertRaises(ValueError):
                        verify_fixtures(directory)

    def test_missing_fixture_cannot_pass(self):
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            digest = hashlib.sha256(b'original').hexdigest()
            (directory / 'SHA256SUMS').write_text(f'{digest}  fixture\n')
            with self.assertRaises(FileNotFoundError):
                verify_fixtures(directory)

    def test_duplicate_columns_cannot_overwrite_a_procedure_difference(self):
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / 'cases.tsv'
            path.write_text('case\texpected_installation\tprocedure_installation'
                            '\tprocedure_installation\n'
                            'one\treject\taccept\treject\n')
            with self.assertRaisesRegex(ValueError, 'duplicate.*columns'):
                procedure_gaps(path)

    def test_procedure_inventory_requires_identifiable_complete_rows(self):
        header = 'case\texpected_installation\tprocedure_installation\n'
        rows = [
            '', '\taccept\taccept\n', '  \taccept\taccept\n',
            'one\taccept\taccept\none\taccept\taccept\n',
            'one\taccept\n', 'one\taccept\taccept\textra\n',
            'one\tunknown\taccept\n', 'one\taccept\t\n',
        ]
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / 'cases.tsv'
            for row in rows:
                with self.subTest(row=row):
                    path.write_text(header + row)
                    with self.assertRaises(ValueError):
                        procedure_gaps(path)


if __name__ == '__main__':
    unittest.main()
