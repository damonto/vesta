"""Synthetic installer traces and queue rescans for offline profile replay."""

from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import unittest
from unittest.mock import patch

import replay_profiles as profiles


class ReplaySummary(unittest.TestCase):
    first = "QUEUE_CALL 0 true true None\n"
    second = "QUEUE_CALL 1 true true None\n"
    done = "QUEUE_DONE 12 1 2\n"

    def test_installer_indices_must_cover_every_instance_once(self):
        trace = self.first + self.second + self.done
        self.assertEqual(profiles.summarize(trace, 0)[:2], ("PASS", (12, 1, 2)))
        for calls in (self.first, self.first * 2, self.second * 2, self.first * 2 + self.second):
            with self.subTest(calls=calls):
                self.assertEqual(profiles.summarize(calls + self.done, 0)[0], "FAILED")
        self.assertEqual(profiles.summarize("QUEUE_DONE 12 0 0", 0)[0], "PASS")

    def test_registration_and_normal_return_are_distinct(self):
        trace = self.first + "QUEUE_CALL 1 true false Some(Security)\n" + self.done
        state, counts, note = profiles.summarize(trace, 0)
        self.assertEqual((state, counts), ("REGISTERED_EXCEPTION", (12, 1, 2)))
        self.assertIn("index=1 registered=true exception=Some(Security)", note)
        self.assertEqual(profiles.summarize(trace.replace("1 true", "1 false"), 0)[0], "FAILED")
        self.assertEqual(profiles.summarize(trace, 101)[0], "FAILED")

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
                self.assertEqual(profiles.summarize(first + self.second + self.done, 0)[0], "FAILED")

    def test_comparison_requires_scratch_for_a_real_installer(self):
        trace = self.first + self.second + self.done
        self.assertEqual(profiles.summarize(trace, 0, scratch=True)[0], "MOCK_UNUSED")
        for index, expected in [(0, "PASS"), (2, "FAILED")]:
            output = f"QUEUE_SCRATCH {index}\n" + trace
            self.assertEqual(profiles.summarize(output, 0, scratch=True)[0], expected)

    def test_cap_verification_failure_cannot_be_reported_as_success(self):
        mismatch = "QUEUE_CAP helper_type_mismatch\n"
        rejected = mismatch + "QUEUE_PE 5 Some(20)\n"
        state, counts, note = profiles.summarize(rejected, 101)
        self.assertEqual((state, counts), ("FAILED", None))
        self.assertIn("CAP=helper_type_mismatch", note)
        self.assertIn("PE=Some(20) status=5", note)
        self.assertEqual(profiles.summarize(mismatch + "QUEUE_DONE 10 0 0", 0)[0], "FAILED")

    def test_signed_rejection_is_a_failure_even_when_rollback_passes(self):
        trace = "QUEUE_PE 6 Some(20)\nQUEUE_REJECT 5 12\n"
        state, counts, note = profiles.summarize(trace, 0)
        self.assertEqual((state, counts), ("FAILED", None))
        self.assertIn("signed command=5 reason=12 empty_after_reopen", note)
        self.assertEqual(profiles.summarize("QUEUE_REJECT 5 12\nQUEUE_DONE 10 0 0", 0)[0], "FAILED")

    def test_admission_failure_and_incomplete_run(self):
        error = "QUEUE_PE 6 Some(20)\n"
        self.assertEqual(profiles.summarize(error, 101), ("FAILED", None, "PE=Some(20) status=6"))
        trace = self.first + self.second
        for output in (trace, error + trace + self.done, trace + self.done * 2):
            self.assertEqual(profiles.summarize(output, 0)[0], "FAILED")


class ReplayQueue(unittest.TestCase):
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
            return ("FAILED" if data == old else "PASS", (12, 1, 2), "")

        code, output, calls = self.run_cases(cases, latest, result)
        self.assertEqual(code, 0)
        self.assertIn("strict pass 3/3", output)
        self.assertCountEqual(calls, [((v, side), data) for v in (2, 3) for side in ("card", "host")
                                      for data in (old, stable, new, extra)])

    def test_isolated_pass_keeps_strict_failure(self):
        cases = {Path("sample"): (b"upp", b"metadata", b"config")}

        def result(binary, project, lab, data, *, scratch=False):
            return ("PASS" if scratch else "REGISTERED_EXCEPTION", (12, 1, 2), "")

        code, output, calls = self.run_cases(cases, cases, result, compare=True)
        self.assertNotEqual(code, 0)
        self.assertEqual(len(calls), 8)
        self.assertIn("strict pass 0/1", output)
        self.assertIn("isolated scratch reruns passed 1/1", output)

    def test_disappearing_input_cannot_hide_a_failure(self):
        data = (b"upp", b"metadata", b"config")
        latest = {Path("stable"): data}
        cases = {**latest, Path("gone"): data}
        responses = [("PASS", (12, 1, 2), ""), ("FAILED", None, "")] * 4
        code, output, calls = self.run_cases(cases, latest, responses)
        self.assertNotEqual(code, 0)
        self.assertEqual(len(calls), 8)
        self.assertIn("strict pass 1/2", output)

    def test_inconsistent_inventory_fails_the_queue(self):
        cases = {Path("sample"): (b"upp", b"metadata", b"config")}
        responses = [("PASS", (12, 1, 2), "")] * 3 + [("PASS", (13, 1, 2), "")]
        code, output, _ = self.run_cases(cases, cases, responses)
        self.assertNotEqual(code, 0)
        self.assertIn("COUNT_MISMATCH", output)

    def test_comparison_cannot_change_the_installed_inventory(self):
        cases = {Path("sample"): (b"upp", b"metadata", b"config")}
        responses = [("REGISTERED_EXCEPTION", (12, 1, 2), ""), ("PASS", (12, 1, 1), "")] * 4
        code, output, _ = self.run_cases(cases, cases, responses, compare=True)
        self.assertNotEqual(code, 0)
        self.assertEqual(output.count("COUNT_MISMATCH"), 4)
        self.assertIn("isolated scratch reruns passed 0/1", output)


if __name__ == "__main__":
    unittest.main()
