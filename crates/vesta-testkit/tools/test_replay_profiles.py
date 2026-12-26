"""Synthetic installer traces and queue rescans for offline profile replay."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import replay_profiles as profiles
from replay_report import Result


class ReplaySummary(unittest.TestCase):
    first = "QUEUE_CALL 0 true true None\n"
    second = "QUEUE_CALL 1 true true None\n"
    done = "QUEUE_DONE 12 1 2\n"

    def test_installer_indices_must_cover_every_instance_once(self):
        trace = self.first + self.second + self.done
        result = profiles.summarize(trace, 0)
        self.assertEqual((result.state, result.inventory), ("PASS", (12, 1, 2)))
        for calls in (self.first, self.first * 2, self.second * 2, self.first * 2 + self.second):
            with self.subTest(calls=calls):
                self.assertEqual(profiles.summarize(calls + self.done, 0).state, "FAILED")
        self.assertEqual(profiles.summarize("QUEUE_DONE 12 0 0", 0).state, "PASS")

    def test_registration_and_normal_return_are_distinct(self):
        trace = self.first + "QUEUE_CALL 1 true false Some(Security)\n" + self.done
        result = profiles.summarize(trace, 0)
        self.assertEqual((result.state, result.inventory), ("REGISTERED_EXCEPTION", (12, 1, 2)))
        self.assertIn("index=1 registered=true exception=Some(Security)", result.detail)
        self.assertTrue(result.installation_verified)
        self.assertEqual(profiles.summarize(trace.replace("1 true", "1 false"), 0).state, "FAILED")
        self.assertEqual(profiles.summarize(trace, 101).state, "FAILED")

    def test_bad_trace_or_failed_process_never_verifies_installation(self):
        registered = self.first + "QUEUE_CALL 1 true false Some(Security)\n"
        for trace, code in (
            (registered, 0),
            (registered + self.done, 101),
            (registered + self.done * 2, 0),
            (registered + "QUEUE_PE 3 Some(20)\n" + self.done, 0),
            (registered + "QUEUE_SCRATCH 1\n" + self.done, 0),
            (registered + "QUEUE_CALL broken\n" + self.done, 0),
        ):
            with self.subTest(trace=trace, code=code):
                result = profiles.summarize(trace, code)
                self.assertFalse(result.installation_verified)
                self.assertFalse(result.to_dict()["installation_verified"])

    def test_inconsistent_or_malformed_records_fail_closed(self):
        for first in (
            "QUEUE_CALL 0 false true None\n",
            "QUEUE_CALL 0 true true Some(Security)\n",
            "QUEUE_CALL broken\n" + self.first,
            "QUEUE_SCRATCH 0\n" + self.first,
            self.first + "QUEUE_PE broken\n",
            self.first + "QUEUE_REJECT broken\n",
        ):
            with self.subTest(first=first):
                self.assertEqual(profiles.summarize(first + self.second + self.done, 0).state, "FAILED")

    def test_comparison_requires_scratch_for_a_real_installer(self):
        trace = self.first + self.second + self.done
        self.assertEqual(profiles.summarize(trace, 0, scratch=True).state, "MOCK_UNUSED")
        for index, expected in [(0, "PASS"), (2, "FAILED")]:
            output = f"QUEUE_SCRATCH {index}\n" + trace
            self.assertEqual(profiles.summarize(output, 0, scratch=True).state, expected)

    def test_cap_verification_failure_cannot_be_reported_as_success(self):
        mismatch = "QUEUE_CAP helper_type_mismatch\n"
        rejected = mismatch + "QUEUE_PE 5 Some(20)\n"
        result = profiles.summarize(rejected, 101)
        self.assertEqual((result.state, result.inventory), ("FAILED", None))
        self.assertIn("CAP=helper_type_mismatch", result.detail)
        self.assertIn("PE=Some(20) status=5", result.detail)
        self.assertEqual(profiles.summarize(mismatch + "QUEUE_DONE 10 0 0", 0).state, "FAILED")

    def test_signed_rejection_is_a_failure_even_when_rollback_passes(self):
        trace = "QUEUE_PE 6 Some(20)\nQUEUE_REJECT 5 12\n"
        result = profiles.summarize(trace, 0)
        self.assertEqual((result.state, result.inventory), ("FAILED", None))
        self.assertIn("signed command=5 reason=12 empty_after_reopen", result.detail)
        self.assertEqual(profiles.summarize("QUEUE_REJECT 5 12\nQUEUE_DONE 10 0 0", 0).state, "FAILED")

    def test_admission_failure_and_incomplete_run(self):
        error = "QUEUE_PE 6 Some(20)\n"
        self.assertEqual(profiles.summarize(error, 101),
                         Result("FAILED", None, "PE=Some(20) status=6", "installation_rejection"))
        trace = self.first + self.second
        for output in (trace, error + trace + self.done, trace + self.done * 2):
            self.assertEqual(profiles.summarize(output, 0).state, "FAILED")

    def test_observations_come_from_records_not_display_text(self):
        for trace, observation in (
            ("QUEUE_CAP helper_type_mismatch\n", "cap_type_rejection"),
            ("QUEUE_PE 6 Some(20)\n", "installation_rejection"),
            ("QUEUE_REJECT 5 12\n", "installation_rejection"),
            ("QUEUE_CALL broken\n", "invalid_replay_trace"),
            ("panic text: CAP=helper_type_mismatch PE=Some(20)", "failure_unresolved"),
        ):
            with self.subTest(trace=trace):
                result = profiles.summarize(trace, 101).to_dict()
                self.assertEqual(result["observation"], observation)
                self.assertEqual(result["root_cause"], "undetermined")


class ReplayQueue(unittest.TestCase):
    def test_installation_verification_requires_all_targets_and_matching_inventories(self):
        targets = profiles.reporting.TARGET_NAMES
        runs = {target: Result("REGISTERED_EXCEPTION", (12, 1, 2)) for target in targets}
        self.assertTrue(profiles.all_installations_verified(runs))
        self.assertFalse(profiles.all_passed(runs))
        for replacement in (Result("REGISTERED_EXCEPTION", (13, 1, 2)),
                            Result("PASS", (13, 1, 2)), Result("FAILED", (12, 1, 2)),
                            Result("MISSING_INPUT"), Result("REGISTERED_EXCEPTION")):
            with self.subTest(replacement=replacement):
                self.assertFalse(profiles.all_installations_verified({**runs, targets[0]: replacement}))
        runs.pop(targets[0])
        self.assertFalse(profiles.all_installations_verified(runs))
        runs["unknown"] = Result("PASS", (12, 1, 2))
        self.assertFalse(profiles.all_installations_verified(runs))

    def test_pass_requires_each_named_target(self):
        runs = {target: Result("PASS", (12, 0, 0)) for target in profiles.reporting.TARGET_NAMES}
        self.assertTrue(profiles.all_passed(runs))
        runs["unknown-target"] = runs.pop("v3-host")
        self.assertFalse(profiles.all_passed(runs))

    def test_timeout_is_a_reportable_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(profiles.subprocess, "run",
                              side_effect=profiles.subprocess.TimeoutExpired("replay", 120)):
                result = profiles.replay("binary", Path(directory), Path("lab"),
                                         (b"upp", None, None))
            self.assertEqual(result.state, "TIMEOUT")
            self.assertEqual(result.to_dict()["observation"], "execution_timeout")
            self.assertEqual(list(Path(directory).iterdir()), [])

    def run_cases(self, cases, latest, responses, compare=False):
        with (patch.object(profiles, "build", side_effect=lambda _, v, side: (v, side)),
              patch.object(profiles, "replay", side_effect=responses) as replay,
              patch.object(profiles, "discover", side_effect=[latest, latest]),
              redirect_stdout(StringIO()) as output):
            code = profiles.run_queue(Path("project"), Path("lab"), Path("base"), cases, compare)
        return code, output.getvalue(), [(c.args[0], c.args[3]) for c in replay.call_args_list]

    def test_rescan_replays_only_changed_and_new_paths(self):
        a, b, c = map(Path, ("same-a", "same-b", "same-c"))
        old, stable, new, extra = [
            (upp, b"metadata", b"config") for upp in (b"old", b"stable", b"new", b"extra")
        ]
        cases = {a: old, b: stable}
        latest = {a: new, b: stable, c: extra}

        def result(binary, project, lab, data, *args, **kwargs):
            return Result("FAILED" if data == old else "PASS", (12, 1, 2))

        code, output, calls = self.run_cases(cases, latest, result)
        self.assertEqual(code, 0)
        self.assertIn("strict pass 3/3", output)
        self.assertCountEqual(calls, [((v, side), data) for v in (2, 3) for side in ("card", "host")
                                      for data in (old, stable, new, extra)])

    def test_isolated_pass_keeps_strict_failure(self):
        cases = {Path("sample"): (b"upp", b"metadata", b"config")}

        def result(binary, project, lab, data, *, scratch=False):
            return Result("PASS" if scratch else "REGISTERED_EXCEPTION", (12, 1, 2))

        code, output, calls = self.run_cases(cases, cases, result, compare=True)
        self.assertNotEqual(code, 0)
        self.assertEqual(len(calls), 8)
        self.assertIn("strict pass 0/1", output)
        self.assertIn("installation verified 1/1", output)
        self.assertIn("isolated scratch reruns passed 1/1", output)

    def test_disappearing_input_cannot_hide_a_failure(self):
        data = (b"upp", b"metadata", b"config")
        latest = {Path("stable"): data}
        cases = {**latest, Path("gone"): data}
        responses = [Result("PASS", (12, 1, 2)), Result("FAILED", None)] * 4
        code, output, calls = self.run_cases(cases, latest, responses)
        self.assertNotEqual(code, 0)
        self.assertEqual(len(calls), 8)
        self.assertIn("strict pass 1/2", output)

    def test_inconsistent_inventory_fails_the_queue(self):
        cases = {Path("sample"): (b"upp", b"metadata", b"config")}
        responses = [Result("PASS", (12, 1, 2))] * 3 + [Result("PASS", (13, 1, 2))]
        code, output, _ = self.run_cases(cases, cases, responses)
        self.assertNotEqual(code, 0)
        self.assertIn("COUNT_MISMATCH", output)
        self.assertIn("installation verified 0/1", output)

    def test_comparison_cannot_change_the_installed_inventory(self):
        cases = {Path("sample"): (b"upp", b"metadata", b"config")}
        responses = [Result("REGISTERED_EXCEPTION", (12, 1, 2)), Result("PASS", (12, 1, 1))] * 4
        code, output, _ = self.run_cases(cases, cases, responses, compare=True)
        self.assertNotEqual(code, 0)
        self.assertEqual(output.count("COUNT_MISMATCH"), 4)
        self.assertIn("isolated scratch reruns passed 0/1", output)

    def report_cases(self, cases, rescans, response, *, baseline=None, compare=False):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            binary = project / "binary"
            binary.write_bytes(b"test binary")
            report = project / "report.json"
            with (patch.object(profiles, "build", return_value=binary),
                  patch.object(profiles, "replay", side_effect=response),
                  patch.object(profiles, "discover", side_effect=rescans),
                  redirect_stdout(StringIO())):
                code = profiles.run_queue(project, Path("lab"), project / "inputs", cases,
                                          compare, report=report, baseline=baseline)
            return code, json.loads(report.read_text())

    def test_report_records_missing_targets_without_running_them(self):
        cases = {Path("private-source"): (b"upp", None, None)}
        code, report = self.report_cases(cases, [cases], [Result("PASS", (12, 0, 0))] * 2)
        self.assertEqual(code, 1)
        case, = report["cases"]
        for target in profiles.reporting.TARGET_NAMES:
            self.assertEqual(case["strict"][target]["state"],
                             "PASS" if target.endswith("card") else "MISSING_INPUT")
        serialized = json.dumps(report)
        self.assertNotIn("private-source", serialized)
        self.assertNotIn('"upp"', serialized)
        self.assertEqual(set(report["binaries"]), {"v2-card", "v3-card"})

    def test_rescan_keeps_ids_unique_and_marks_disappeared_cases(self):
        data = (b"upp", b"metadata", b"config")
        initial = {Path("b"): data, Path("c"): data}
        latest = {Path("a"): data, Path("b"): data}
        code, report = self.report_cases(initial, [latest, latest],
                                         [Result("PASS", (12, 0, 0))] * 12)
        self.assertEqual(code, 1)
        self.assertEqual([case["index"] for case in report["cases"]], [0, 1, 2])
        missing = report["cases"][1]
        self.assertFalse(missing["present"])
        self.assertEqual(set(run["state"] for run in missing["strict"].values()), {"MISSING_INPUT"})
        self.assertEqual(len({case["case_id"] for case in report["cases"]}), 3)

    def test_reappearing_case_is_replayed_with_its_original_index(self):
        data = (b"upp", b"metadata", b"config")
        cases = {Path("sample"): data}
        code, report = self.report_cases(cases, [{}, cases, cases],
                                         [Result("PASS", (12, 0, 0))] * 8)
        self.assertEqual(code, 0)
        case, = report["cases"]
        self.assertEqual(case["index"], 0)
        self.assertTrue(case["present"])
        self.assertEqual({run["state"] for run in case["strict"].values()}, {"PASS"})

    def test_report_keeps_comparison_success_separate(self):
        cases = {Path("sample"): (b"upp", b"metadata", b"config")}
        responses = [Result("REGISTERED_EXCEPTION", (12, 1, 2)), Result("PASS", (12, 1, 2))] * 4
        code, report = self.report_cases(cases, [cases], responses, compare=True)
        self.assertEqual(code, 1)
        case, = report["cases"]
        self.assertEqual({run["state"] for run in case["strict"].values()}, {"REGISTERED_EXCEPTION"})
        self.assertEqual({run["state"] for run in case["comparisons"].values()}, {"PASS"})
        self.assertTrue(all(run["installation_verified"] for run in case["strict"].values()))
        self.assertFalse(any(run["installation_verified"] for run in case["comparisons"].values()))

    def test_diagnostic_results_cannot_supply_missing_installation_evidence(self):
        data = (b"upp", b"metadata", b"config")
        case = profiles.Case(0, data)
        case.strict = {target: Result("FAILED") for target in profiles.reporting.TARGET_NAMES}
        case.comparisons = {target: Result("PASS", (12, 1, 2))
                            for target in profiles.reporting.TARGET_NAMES}
        report = case.report(Path("sample"))
        self.assertFalse(profiles.all_installations_verified(case.strict))
        self.assertFalse(any(run["installation_verified"] for run in report["comparisons"].values()))

    def test_baseline_detects_inventory_change_and_missing_case(self):
        data = (b"upp", b"metadata", b"config")
        cases = {Path("sample"): data, Path("gone"): data}
        code, baseline = self.report_cases(cases, [cases], [Result("PASS", (12, 0, 0))] * 8)
        self.assertEqual(code, 0)
        latest = {Path("sample"): data}
        code, report = self.report_cases(latest, [latest], [Result("PASS", (11, 0, 0))] * 4,
                                         baseline=baseline)
        self.assertEqual(code, 1)
        self.assertEqual({item["change"] for item in report["baseline_changes"]},
                         {"MISSING_CASE", "INVENTORY_CHANGED"})

    def test_report_cannot_be_written_inside_inputs(self):
        with self.assertRaisesRegex(ValueError, "outside"):
            profiles.run_queue(Path("project"), Path("lab"), Path("inputs"), {},
                               report=Path("inputs/report.json"))

    def test_unchanged_failure_baseline_still_exits_nonzero(self):
        cases = {Path("sample"): (b"upp", b"metadata", b"config")}
        failures = [Result("REGISTERED_EXCEPTION", (12, 1, 2))] * 4
        _, baseline = self.report_cases(cases, [cases], failures)
        code, report = self.report_cases(cases, [cases], failures, baseline=baseline)
        self.assertEqual(code, 1)
        self.assertEqual(report["baseline_changes"], [])


class ReplayCommand(unittest.TestCase):
    def test_invalid_report_options_fail_before_discovery(self):
        for options in (["--dry-run", "--report", "report.json"],
                        ["inputs", "--report", "inputs/report.json"]):
            with (self.subTest(options=options),
                  patch("sys.argv", ["replay_profiles.py", *options]),
                  patch.object(profiles, "discover") as discover,
                  redirect_stderr(StringIO()), self.assertRaises(SystemExit) as raised):
                profiles.main()
            self.assertEqual(raised.exception.code, 2)
            discover.assert_not_called()

    def test_cli_passes_report_and_loaded_baseline_to_queue(self):
        baseline = {"schema_version": 1}
        cases = {Path("sample"): (b"upp", b"metadata", b"config")}
        with tempfile.TemporaryDirectory() as directory:
            lab = Path(directory) / "lab"
            (lab / "identity").mkdir(parents=True)
            args = ["replay_profiles.py", "inputs", "--baseline", "before.json",
                    "--report", "after.json"]
            with (patch("sys.argv", args),
                  patch.dict(profiles.os.environ, VESTA_TEST_LAB=str(lab)),
                  patch.object(profiles.os, "umask"),
                  patch.object(profiles.reporting, "load_baseline", return_value=baseline),
                  patch.object(profiles, "discover", return_value=cases),
                  patch.object(profiles, "run_queue", return_value=1) as queue,
                  redirect_stdout(StringIO())):
                self.assertEqual(profiles.main(), 1)
            self.assertEqual(queue.call_args.kwargs,
                             {"report": Path("after.json"), "baseline": baseline})


if __name__ == "__main__":
    unittest.main()
