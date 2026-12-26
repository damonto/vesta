"""Report identity, strict comparison, validation and atomic-write regressions."""

from copy import deepcopy
import json
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

import replay_report as reports


def case(path="sample", inputs=(b"upp", b"metadata", b"config"), state="PASS"):
    inventory = None if state in {"MISSING_INPUT", "TIMEOUT"} else (12, 1, 2)
    return {
        **reports.identity(Path(path), inputs),
        "index": 0,
        "strict": {target: reports.Result(state, inventory).to_dict()
                   for target in reports.TARGET_NAMES},
        "comparisons": {},
    }


def document(*cases):
    return reports.document(list(cases), {"commit": "fixture", "dirty": False}, {})


class ReportIdentity(unittest.TestCase):
    def test_path_identity_is_stable_and_distinguishes_independent_sources(self):
        original = case("private/operator-a", state="FAILED")
        reordered = case("private/operator-a", inputs=(b"changed", b"metadata", b"config"))
        reordered["index"] = 8
        other = case("private/operator-b")
        self.assertEqual(original["case_id"], reordered["case_id"])
        self.assertNotEqual(original["input_revision"], reordered["input_revision"])
        self.assertNotEqual(original["case_id"], other["case_id"])
        self.assertEqual(original["input_revision"], other["input_revision"])

    def test_input_framing_separates_partitions_absence_and_empty_bytes(self):
        variants = [
            (b"a", b"bc", b"d"),
            (b"ab", b"c", b"d"),
            (b"a", None, b"d"),
            (b"a", b"", b"d"),
            (None, b"a", b"d"),
        ]
        identities = [reports.identity(Path("case"), inputs) for inputs in variants]
        self.assertEqual(len({item["input_revision"] for item in identities}), len(variants))
        self.assertIsNone(identities[2]["inputs"]["metadata.der"])
        self.assertEqual(identities[3]["inputs"]["metadata.der"]["bytes"], 0)

    def test_identity_records_only_digests_and_sizes(self):
        identity = reports.identity(Path("private-subscriber-folder"),
                                    (b"secret-profile-content", None, b"config"))
        serialized = json.dumps(identity)
        self.assertNotIn("private-subscriber-folder", serialized)
        self.assertNotIn("secret-profile-content", serialized)
        self.assertEqual(identity["inputs"]["upp.der"]["bytes"], 22)
        self.assertRegex(identity["inputs"]["upp.der"]["sha256"], r"^[0-9a-f]{64}$")


class ReportComparison(unittest.TestCase):
    def test_installation_evidence_requires_completion_and_stays_out_of_diagnostics(self):
        for state in reports.STATES:
            for inventory in (None, (12, 1, 2)):
                with self.subTest(state=state, inventory=inventory):
                    result = reports.Result(state, inventory)
                    expected = state in {"PASS", "REGISTERED_EXCEPTION"} and inventory is not None
                    self.assertEqual(result.installation_verified, expected)
                    self.assertEqual(result.to_dict()["installation_verified"], expected)
                    self.assertFalse(result.to_dict(diagnostic=True)["installation_verified"])

    def test_registered_installation_loss_is_a_regression_even_with_forged_flags(self):
        baseline = document(case(state="REGISTERED_EXCEPTION"))
        for state in ("FAILED", "TIMEOUT", "MISSING_INPUT", "COUNT_MISMATCH"):
            with self.subTest(state=state):
                current = document(case(state=state))
                for run in current["cases"][0]["strict"].values():
                    run["installation_verified"] = True
                for run in baseline["cases"][0]["strict"].values():
                    run["installation_verified"] = False
                changes = reports.compare_reports(baseline, current)
                self.assertEqual(len(changes), 4)
                self.assertTrue(all(change["change"] == "REGRESSION" for change in changes))
                self.assertTrue(reports.comparison_failed(changes))

    def test_registered_inventory_change_is_not_hidden_by_clean_returns(self):
        baseline = document(case(state="REGISTERED_EXCEPTION"))
        for state in ("PASS", "REGISTERED_EXCEPTION"):
            with self.subTest(state=state):
                current = document(case(state=state))
                for run in current["cases"][0]["strict"].values():
                    run["inventory"][0] += 1
                changes = reports.compare_reports(baseline, current)
                self.assertEqual(len(changes), 4)
                self.assertTrue(all(change["change"] == "INVENTORY_CHANGED" for change in changes))
                self.assertTrue(reports.comparison_failed(changes))

    def test_result_serialization_does_not_classify_display_text(self):
        detail = "CAP=helper_type_mismatch PE=Some(20) status=5"
        result = reports.Result("FAILED", detail=detail).to_dict()
        self.assertEqual(result["detail"], detail)
        self.assertEqual(result["observation"], "failure_unresolved")
        self.assertEqual(result["root_cause"], "undetermined")

    def test_disappearance_during_replay_is_reported_as_missing(self):
        baseline = document(case())
        current = deepcopy(baseline)
        current["cases"][0]["present"] = False
        self.assertEqual(reports.compare_reports(baseline, current), [
            {"case_id": baseline["cases"][0]["case_id"], "change": "MISSING_CASE"}
        ])

    def test_restored_input_is_not_mislabeled_as_a_code_fix(self):
        baseline = document(case(state="MISSING_INPUT"))
        baseline["cases"][0]["present"] = False
        current = document(case())
        changes = reports.compare_reports(baseline, current)
        self.assertEqual(changes, [{"case_id": case()["case_id"],
                                    "change": "RESTORED_CASE"}])
        self.assertFalse(reports.comparison_failed(changes))
        current["cases"][0]["input_revision"] = "0" * 64
        self.assertEqual(reports.compare_reports(baseline, current)[0]["change"],
                         "INPUT_CHANGED")

    def test_new_case_that_disappears_is_missing_not_added(self):
        current = document(case())
        current["cases"][0]["present"] = False
        changes = reports.compare_reports(document(), current)
        self.assertEqual(changes[0]["change"], "MISSING_CASE")
        self.assertTrue(reports.comparison_failed(changes))

    def test_reordering_or_renumbering_cases_does_not_change_results(self):
        first, second = case("a"), case("b")
        baseline = document(first, second)
        current = document(deepcopy(second), deepcopy(first))
        current["cases"][0]["index"] = 9
        self.assertEqual(reports.compare_reports(baseline, current), [])

    def test_each_target_compares_strict_outcomes(self):
        for target in reports.TARGET_NAMES:
            with self.subTest(target=target):
                baseline = document(case())
                current = deepcopy(baseline)
                current["cases"][0]["strict"][target]["state"] = "REGISTERED_EXCEPTION"
                changes = reports.compare_reports(baseline, current)
                self.assertEqual(changes, [{
                    "case_id": baseline["cases"][0]["case_id"], "target": target,
                    "change": "REGRESSION", "before": "PASS", "after": "REGISTERED_EXCEPTION",
                }])
                self.assertTrue(reports.comparison_failed(changes))
                reverse = reports.compare_reports(current, baseline)
                self.assertEqual(reverse[0]["change"], "IMPROVED")
                self.assertFalse(reports.comparison_failed(reverse))

    def test_diagnostic_success_cannot_change_a_strict_failure(self):
        baseline = document(case(state="REGISTERED_EXCEPTION"))
        current = deepcopy(baseline)
        current["cases"][0]["comparisons"] = {
            target: reports.Result("PASS", (12, 1, 2), "scratch=0").to_dict()
            for target in reports.TARGET_NAMES
        }
        self.assertEqual(reports.compare_reports(baseline, current), [])
        self.assertTrue(all(run["state"] == "REGISTERED_EXCEPTION"
                            for run in current["cases"][0]["strict"].values()))

    def test_changed_input_cannot_be_claimed_as_a_fix(self):
        baseline = document(case(state="FAILED"))
        current = document(case(inputs=(b"replacement", b"metadata", b"config")))
        changes = reports.compare_reports(baseline, current)
        self.assertEqual(changes, [{"case_id": baseline["cases"][0]["case_id"],
                                    "change": "INPUT_CHANGED"}])
        self.assertTrue(reports.comparison_failed(changes))

    def test_missing_failure_is_not_hidden_by_a_new_passing_case(self):
        baseline = document(case("gone", state="FAILED"), case("stable"))
        current = document(case("stable"), case("added"))
        changes = reports.compare_reports(baseline, current)
        self.assertCountEqual(changes, [
            {"case_id": case("gone")["case_id"], "change": "MISSING_CASE"},
            {"case_id": case("added")["case_id"], "change": "ADDED"},
        ])
        self.assertTrue(reports.comparison_failed(changes))
        self.assertFalse(reports.comparison_failed([changes_item for changes_item in changes
                                                   if changes_item["change"] == "ADDED"]))

    def test_pass_to_pass_inventory_changes_are_failures(self):
        for index in range(3):
            with self.subTest(inventory_field=index):
                baseline = document(case())
                current = deepcopy(baseline)
                current["cases"][0]["strict"]["v3-host"]["inventory"][index] += 1
                changes = reports.compare_reports(baseline, current)
                self.assertEqual(len(changes), 1)
                self.assertEqual(changes[0]["change"], "INVENTORY_CHANGED")
                self.assertEqual(changes[0]["target"], "v3-host")
                self.assertTrue(reports.comparison_failed(changes))

    def test_change_between_failures_does_not_claim_improvement(self):
        baseline = document(case(state="FAILED"))
        current = document(case(state="TIMEOUT"))
        changes = reports.compare_reports(baseline, current)
        self.assertEqual(len(changes), 4)
        self.assertTrue(all(change["change"] == "OUTCOME_CHANGED" for change in changes))


class ReportStorage(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "report.json"

    def test_valid_baseline_round_trips_in_owner_only_file(self):
        expected = document(case())
        self.path.write_text("old report")
        self.path.chmod(0o644)
        reports.write_report(self.path, expected)
        self.assertEqual(reports.load_baseline(self.path), expected)
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_serialization_failure_preserves_original_and_cleans_temporary(self):
        self.path.write_bytes(b"original report\n")
        with self.assertRaises(TypeError):
            reports.write_report(self.path, {"partial": [1, 2], "unsupported": object()})
        self.assertEqual(self.path.read_bytes(), b"original report\n")
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_replace_failure_preserves_original_and_cleans_temporary(self):
        self.path.write_bytes(b"original report\n")
        with patch.object(reports.os, "replace", side_effect=OSError("replace failed")):
            with self.assertRaisesRegex(OSError, "replace failed"):
                reports.write_report(self.path, document(case()))
        self.assertEqual(self.path.read_bytes(), b"original report\n")
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_rejects_duplicate_json_keys_including_nested_keys(self):
        for raw in ('{"schema_version": 1, "schema_version": 1, "cases": []}',
                    '{"schema_version": 1, "cases": [{"case_id": "x", "case_id": "x"}]}'):
            with self.subTest(raw=raw):
                self.path.write_text(raw)
                with self.assertRaisesRegex(ValueError, "invalid replay baseline"):
                    reports.load_baseline(self.path)

    def test_rejects_invalid_schema_identity_and_target_coverage(self):
        valid = document(case())
        malformed = [None, [], {}, {**valid, "schema_version": True},
                     {**valid, "schema_version": 2}, {**valid, "cases": []},
                     {**valid, "cases": [case(), case()]}]
        for field, value in (("case_id", "bad"), ("input_revision", None),
                             ("strict", {}), ("strict", [])):
            altered = deepcopy(valid)
            altered["cases"][0][field] = value
            malformed.append(altered)
        for target in reports.TARGET_NAMES:
            altered = deepcopy(valid)
            del altered["cases"][0]["strict"][target]
            malformed.append(altered)
        altered = deepcopy(valid)
        altered["cases"][0]["strict"]["unknown"] = reports.Result("PASS", (1, 0, 0)).to_dict()
        malformed.append(altered)
        for index, value in enumerate(malformed):
            with self.subTest(malformed=index):
                self.path.write_text(json.dumps(value))
                with self.assertRaisesRegex(ValueError, "invalid replay baseline"):
                    reports.load_baseline(self.path)

    def test_rejects_unknown_states_and_invalid_pass_inventories(self):
        for field, value in (("state", "SUCCESS"), ("state", []),
                             ("inventory", None), ("inventory", [1, 2]),
                             ("inventory", [1, 2, 3, 4]), ("inventory", [True, 0, 0]),
                             ("inventory", [1, -1, 0]), ("inventory", [1, 0.5, 0]),
                             ("inventory", "123")):
            with self.subTest(field=field, value=value):
                invalid = document(case())
                invalid["cases"][0]["strict"]["v2-card"][field] = value
                self.path.write_text(json.dumps(invalid))
                with self.assertRaisesRegex(ValueError, "invalid replay baseline"):
                    reports.load_baseline(self.path)

    def test_rejects_semantically_inconsistent_strict_results(self):
        malformed = []
        for state, inventory in (("MOCK_UNUSED", [12, 1, 2]),
                                 ("REGISTERED_EXCEPTION", None),
                                 ("COUNT_MISMATCH", None),
                                 ("MISSING_INPUT", [12, 1, 2]),
                                 ("TIMEOUT", [12, 1, 2]),
                                 ("PASS", [13, 1, 2]),
                                 ("REGISTERED_EXCEPTION", [13, 1, 2])):
            invalid = document(case())
            invalid["cases"][0]["strict"]["v2-card"] = reports.Result(state, inventory).to_dict()
            malformed.append(invalid)
        absent = document(case())
        absent["cases"][0]["present"] = False
        malformed.append(absent)
        for invalid in malformed:
            with self.subTest(case=invalid["cases"][0]):
                self.path.write_text(json.dumps(invalid))
                with self.assertRaisesRegex(ValueError, "invalid replay baseline"):
                    reports.load_baseline(self.path)

    def test_valid_failure_and_absent_baselines_remain_readable(self):
        absent = case(state="MISSING_INPUT")
        absent["present"] = False
        failed = case("failed", state="FAILED")
        failed["strict"]["v3-host"] = reports.Result("TIMEOUT").to_dict()
        expected = document(absent, failed)
        reports.write_report(self.path, expected)
        self.assertEqual(reports.load_baseline(self.path), expected)


if __name__ == "__main__":
    unittest.main()
