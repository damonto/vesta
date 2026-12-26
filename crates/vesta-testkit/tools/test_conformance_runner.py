"""Runner acceptance tests using bounded, local synthetic subprocesses."""
import json
import os
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

from conformance import runner


def manifest(command=None, kind='rust', **options):
    suite = {'id': 'sample', 'tiers': ['quick'], 'editions': [2, 3],
             'requirements': ['behavior'], 'command': command or [sys.executable, '-c',
             "print('test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;')"],
             'kind': kind, 'min_tests': 2, 'timeout_seconds': 5, **options}
    return {'schema_version': 1, 'requirements': [{'id': 'behavior', 'description': 'Expected behavior'},
            {'id': 'other', 'description': 'Unselected behavior'}], 'suites': [suite]}


class EvidenceTests(unittest.TestCase):
    def test_zero_test_exit_success_is_failure(self):
        spec = manifest()['suites'][0]
        for output in ('', 'test result: ok. 0 passed; 0 failed; 0 ignored;'):
            self.assertEqual(runner.evaluate(output, 0, spec)[0], 'FAIL')

    def test_all_test_binaries_contribute_and_failures_win(self):
        spec = manifest()['suites'][0]
        output = ('test result: ok. 1 passed; 0 failed; 0 ignored;\n' * 2)
        state, _, counts = runner.evaluate(output, 0, spec)
        self.assertEqual((state, counts['passed']), ('PASS', 2))
        self.assertEqual(runner.evaluate(output, 1, spec)[0], 'FAIL')
        failed = runner.evaluate('test result: FAILED. 3 passed; 1 failed; 2 ignored;', 101, spec)
        self.assertEqual(failed[2], {'passed': 3, 'failed': 1, 'ignored': 2})
        self.assertEqual(runner.evaluate(output + 'test result: FAILED. 0 passed; 1 failed; 0 ignored;', 0, spec)[0], 'FAIL')

    def test_ignored_tests_require_explicit_allowance(self):
        spec = manifest()['suites'][0]
        output = 'test result: ok. 2 passed; 0 failed; 3 ignored;'
        self.assertEqual(runner.evaluate(output, 0, spec)[0], 'FAIL')
        self.assertEqual(runner.evaluate(output, 0, {**spec, 'allow_ignored': True})[0], 'PASS')

    def test_command_output_evidence_is_required(self):
        spec = manifest(kind='command', required_output=['^FIXTURES verified=[1-9][0-9]*$'])['suites'][0]
        self.assertEqual(runner.evaluate('FIXTURES verified=0', 0, spec)[0], 'FAIL')
        self.assertEqual(runner.evaluate('FIXTURES verified=14', 0, spec)[0], 'PASS')

    def test_unknown_suite_or_empty_selection_rejected(self):
        for names, tier in ((['absent'], 'quick'), ([], 'release')):
            with self.assertRaises(ValueError):
                runner.plan(manifest(), tier, [2], names)

    def test_unselected_requirements_are_not_passed(self):
        data = manifest()
        cases = runner.plan(data, 'quick', [2])
        cases[0]['status'] = 'PASS'
        self.assertEqual([r['status'] for r in runner.coverage(data, cases)], ['INCOMPLETE', 'NOT_RUN'])
        self.assertEqual(runner.coverage(data, cases)[0]['selected_status'], 'PASS')

    def test_matrix_cases_cover_legal_combinations(self):
        data = manifest(matrix={'descriptor': ['full', 'stripped'], 'instances': ['one', 'two']}, strength=2)
        cases = runner.plan(data, 'quick', [2])
        self.assertEqual(len(cases), 4)
        self.assertEqual(len({c['id'] for c in cases}), 4)

    def test_explicit_suite_can_select_optional_tierless_suite(self):
        data = manifest(tiers=[])
        cases = runner.plan(data, 'quick', [2], ['sample'])
        self.assertEqual(len(cases), 1)
        with self.assertRaises(ValueError):
            runner.plan(data, 'quick', [2])


class ExecutionTests(unittest.TestCase):
    def test_invalid_catalogs_fail_before_execution(self):
        invalid = [
            manifest(editions='23'), manifest(editions=[False]),
            manifest(editions=[2, 2]), manifest(editions=[0, 2]),
            manifest(requirements=[{}]), manifest(tiers=[['quick']]),
            manifest(matrix=None), manifest(matrix=[], strength=1),
            manifest(strength=2), manifest(constraints=[]),
            manifest(matrix={'root': ['x']}, strength=1),
            manifest(matrix={'unbound': ['x']}, strength=1),
            manifest(matrix={'bad-name': ['x']}, strength=1),
            manifest(requires_env=['root']), manifest(env={'BAD=NAME': 'x'}),
            manifest(matrix={'variant': ['a', 'b']}, strength=1,
                     env={'VESTA_TEST_LAB': '{variant}'}),
            manifest(env={'VESTA_TS48_DER': 'fixture.der'}),
            manifest(matrix={'VESTA_TEST_LAB': ['a', 'b']}, strength=1,
                     command=['{VESTA_TEST_LAB}']),
            manifest(command=['{unknown}']),
            manifest(requires_commands=['{unknown}']),
            {**manifest(), 'schema_version': True},
            {**manifest(), 'typo': True},
        ]
        for data in invalid:
            with self.subTest(data=data):
                source = self.root / 'invalid.json'
                source.write_text(json.dumps(data))
                with self.assertRaises(ValueError):
                    runner.read_manifest(source)

    def test_valid_matrix_binds_factors_to_execution(self):
        source = self.root / 'valid.json'
        source.write_text(json.dumps(manifest(
            matrix={'variant': ['a', 'b']}, strength=1, env={'VARIANT': '{variant}'})))
        cases = runner.plan(runner.read_manifest(source), 'quick', [2])
        self.assertEqual([case['factors']['variant'] for case in cases], ['a', 'b'])

    def test_partial_requirement_lists_omitted_suites_and_editions(self):
        data = manifest()
        data['suites'].append({**data['suites'][0], 'id': 'additional', 'editions': [0]})
        cases = runner.plan(data, 'quick', [2], ['sample'])
        cases[0]['status'] = 'PASS'
        row = runner.coverage(data, cases)[0]
        self.assertEqual(row['status'], 'INCOMPLETE')
        self.assertEqual(row['selected_status'], 'PASS')
        self.assertEqual(row['unselected'], [
            {'suite': 'additional', 'edition': 0}, {'suite': 'sample', 'edition': 3}])
        cases = runner.plan(data, 'quick', [2, 3])
        for case in cases:
            case['status'] = 'PASS'
        self.assertEqual(runner.coverage(data, cases)[0]['status'], 'PASS')

    def test_relative_executable_uses_execution_directory(self):
        executable = self.root / 'python'
        executable.symlink_to(sys.executable)
        case = self.execute(manifest(command=['./python', '-c', "print('OK')"],
                                     kind='command', required_output=['^OK$']))
        self.assertEqual(case['status'], 'PASS')

    def test_timeout_preserves_completed_test_evidence(self):
        command = [sys.executable, '-c',
                   "import time; print('test result: ok. 2 passed; 0 failed; 0 ignored;', flush=True); time.sleep(10)"]
        case = self.execute(manifest(command=command, timeout_seconds=.3))
        self.assertEqual(case['status'], 'TIMEOUT')
        self.assertEqual(case['tests']['passed'], 2)

    def run_main(self, execute, final_provenance=None):
        source = self.root / 'manifest.json'
        source.write_text(json.dumps(manifest()))
        output = self.root / 'cli-report'
        initial = {'source_sha256': 'source', 'manifest_sha256': 'manifest'}
        with patch.object(runner, 'provenance', side_effect=[initial, final_provenance or initial]), \
                patch.object(runner, 'execute', side_effect=execute), redirect_stdout(StringIO()):
            code = runner.main(['--manifest', str(source), '--output', str(output)])
        return code, json.loads((output / 'report.json').read_text()), ET.parse(output / 'junit.xml').getroot()

    def test_runner_exception_is_preserved_in_final_report(self):
        code, report, junit = self.run_main(ValueError('fixture disappeared'))
        self.assertEqual(code, 1)
        self.assertEqual(report['status'], 'FAIL')
        self.assertEqual([c['status'] for c in report['cases']], ['FAIL', 'NOT_RUN'])
        self.assertIn('fixture disappeared', report['runner_error'])
        self.assertEqual(junit.get('errors'), '1')

    def test_interruption_retains_finished_case(self):
        def execute(case, *_):
            if case['edition'] == 3:
                raise KeyboardInterrupt
            case.update(status='PASS', reason='passed')
        code, report, _ = self.run_main(execute)
        self.assertEqual(code, 130)
        self.assertEqual(report['status'], 'INCOMPLETE')
        self.assertEqual([c['status'] for c in report['cases']], ['PASS', 'NOT_RUN'])

    def test_final_provenance_failure_cannot_erase_results(self):
        def execute(case, *_):
            case.update(status='PASS', reason='passed')
        code, report, junit = self.run_main(execute, {'error': 'source unavailable'})
        self.assertEqual(code, 1)
        self.assertEqual(report['status'], 'FAIL')
        self.assertTrue(report['source_changed'])
        self.assertEqual(report['final_provenance']['error'], 'source unavailable')
        self.assertEqual(junit.get('failures'), '1')

    def test_final_provenance_interruption_cannot_leave_a_pass(self):
        def execute(case, *_):
            case.update(status='PASS', reason='passed')
        code, report, junit = self.run_main(execute, KeyboardInterrupt())
        self.assertEqual(code, 130)
        self.assertNotEqual(report['status'], 'PASS')
        self.assertTrue(report['interrupted'])
        self.assertTrue(all(c['status'] == 'PASS' for c in report['cases']))
        self.assertGreater(int(junit.get('failures')), 0)

    def test_final_provenance_exception_cannot_erase_results(self):
        def execute(case, *_):
            case.update(status='PASS', reason='passed')
        code, report, _ = self.run_main(execute, RuntimeError('unavailable'))
        self.assertEqual(code, 1)
        self.assertEqual(report['status'], 'FAIL')
        self.assertIn('unavailable', report['final_provenance']['error'])

    def test_all_passed_cases_wait_for_final_validation(self):
        data = manifest()
        cases = runner.plan(data, 'quick', [2, 3])
        for case in cases:
            case.update(status='PASS', reason='passed')
        report = {'tier': 'quick'}
        runner.write_reports(self.output, report, data, cases)
        self.assertEqual(report['status'], 'INCOMPLETE')
        junit = ET.parse(self.output / 'junit.xml').getroot()
        self.assertIsNotNone(junit.find("testcase[@name='finalization']/skipped"))
        report.update(completed=True, source_changed=False)
        runner.write_reports(self.output, report, data, cases)
        self.assertEqual(report['status'], 'PASS')
        self.assertEqual(ET.parse(self.output / 'junit.xml').getroot().get('skipped'), '0')

    def test_ambient_case_filters_cannot_narrow_an_unrelated_suite(self):
        command = [sys.executable, '-c',
                   "import os; assert not any(k.startswith('VESTA_CASE_') for k in os.environ); "
                   "assert 'QUEUE_MOCK_SCRATCH' not in os.environ; print('CLEAN')"]
        with patch.dict(os.environ, {'VESTA_CASE_PROGRAM': 'helper', 'QUEUE_MOCK_SCRATCH': '1'}):
            result = self.execute(manifest(command, kind='command', required_output=['^CLEAN$']))
        self.assertEqual(result['status'], 'PASS')

    def test_unknown_manifest_fields_are_rejected(self):
        path = self.root / 'bad.json'
        path.write_text(json.dumps(manifest(allow_ignore=True)))
        with self.assertRaisesRegex(ValueError, 'unknown suite fields'):
            runner.read_manifest(path)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.output = self.root / 'out'
        self.output.mkdir()
        (self.output / 'logs').mkdir()

    def execute(self, data):
        case = runner.plan(data, 'quick', [2])[0]
        runner.execute(case, self.root, self.output)
        return case

    def test_real_subprocess_and_input_digest(self):
        (self.root / 'fixture').write_bytes(b'fixture')
        case = self.execute(manifest(inputs=['fixture']))
        self.assertEqual(case['status'], 'PASS')
        self.assertEqual(case['tests']['passed'], 2)
        self.assertEqual(case['inputs']['fixture'], runner.digest(self.root / 'fixture'))
        self.assertTrue((self.output / case['log']).is_file())

    def test_missing_environment_executable_and_input_are_blocked(self):
        with patch.dict('os.environ', {}, clear=True):
            case = self.execute(manifest(command=['/does/not/exist'], requires_env=['VESTA_TEST_LAB'], inputs=['absent']))
        self.assertEqual(case['status'], 'BLOCKED')
        for detail in ('environment VESTA_TEST_LAB', 'executable /does/not/exist', 'input absent'):
            self.assertIn(detail, case['reason'])

    def test_timeout_is_not_a_skip(self):
        case = self.execute(manifest(command=[sys.executable, '-c', 'import time; time.sleep(10)'], timeout_seconds=0.05))
        self.assertEqual(case['status'], 'TIMEOUT')
        self.assertLess(case['elapsed_seconds'], 3)

    @unittest.skipUnless(os.name == 'posix', 'process groups require POSIX')
    def test_timeout_cleans_up_descendants(self):
        child = "import time; from pathlib import Path; time.sleep(.3); Path('escaped').write_text('bad')"
        parent = f"import subprocess,sys,time; subprocess.Popen([sys.executable, '-c', {child!r}]); time.sleep(10)"
        case = self.execute(manifest(command=[sys.executable, '-c', parent], timeout_seconds=.1))
        self.assertEqual(case['status'], 'TIMEOUT')
        time.sleep(.35)
        self.assertFalse((self.root / 'escaped').exists())

    def test_changed_input_fails(self):
        (self.root / 'fixture').write_text('original')
        case = self.execute(manifest(kind='command', inputs=['fixture'], command=[sys.executable, '-c',
                            "from pathlib import Path; Path('fixture').write_text('changed')"]))
        self.assertEqual(case['status'], 'FAIL')
        self.assertIn('input changed', case['reason'])

    def test_reports_preserve_failure_and_xml_escaping(self):
        data = manifest()
        cases = runner.plan(data, 'quick', [2])
        cases[0].update(status='BLOCKED', reason='missing <item> & configuration')
        report = {'tier': 'quick'}
        runner.write_reports(self.output, report, data, cases)
        self.assertEqual(json.loads((self.output / 'report.json').read_text())['status'], 'INCOMPLETE')
        node = ET.parse(self.output / 'junit.xml').getroot()
        self.assertEqual(node.get('errors'), '1')
        self.assertEqual(node.find('testcase/error').get('message'), cases[0]['reason'])

    def test_existing_report_directory_is_never_overwritten(self):
        source = self.root / 'manifest.json'
        source.write_text(json.dumps(manifest()))
        marker = self.output / 'keep'
        marker.write_text('unchanged')
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as error:
            runner.main(['--manifest', str(source), '--output', str(self.output)])
        self.assertEqual(error.exception.code, 2)
        self.assertEqual(marker.read_text(), 'unchanged')

    def test_manifest_requires_nonzero_rust_test_count(self):
        source = self.root / 'manifest.json'
        data = manifest(min_tests=0)
        source.write_text(json.dumps(data))
        with self.assertRaises(ValueError):
            runner.read_manifest(source)

    def test_declared_env_placeholder_missing_is_blocked(self):
        with patch.dict('os.environ', {}, clear=True):
            case = self.execute(manifest(command=[sys.executable, '{CORPUS_PATH}'], requires_env=['CORPUS_PATH']))
        self.assertEqual(case['status'], 'BLOCKED')

    def test_passing_matrix_coverage_excludes_unrun_rows(self):
        data = manifest(matrix={'a': ['0', '1'], 'b': ['0', '1']})
        cases = runner.plan(data, 'quick', [2])
        cases[0]['status'] = 'PASS'
        report = {'tier': 'quick'}
        runner.write_reports(self.output, report, data, cases)
        self.assertEqual(report['matrices'][0]['planned']['covered'], 4)
        self.assertEqual(report['matrices'][0]['passed']['covered'], 1)
        self.assertEqual(report['status'], 'INCOMPLETE')

    def test_source_change_is_a_junit_failure(self):
        data = manifest()
        cases = runner.plan(data, 'quick', [2])
        cases[0]['status'] = 'PASS'
        report = {'tier': 'quick', 'source_changed': True, 'completed': True}
        runner.write_reports(self.output, report, data, cases)
        node = ET.parse(self.output / 'junit.xml').getroot()
        self.assertEqual(report['status'], 'FAIL')
        self.assertEqual(node.get('failures'), '1')
        self.assertEqual(node.get('tests'), '2')


if __name__ == '__main__':
    unittest.main()
