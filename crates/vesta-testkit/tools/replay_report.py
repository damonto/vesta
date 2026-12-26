"""Private offline replay reports, without capture contents or source paths."""

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from replay_inputs import PARTS

TARGETS = tuple((edition, side) for edition in (2, 3) for side in ("card", "host"))
TARGET_NAMES = tuple(f"v{edition}-{side}" for edition, side in TARGETS)
STATES = {"PASS", "FAILED", "REGISTERED_EXCEPTION", "COUNT_MISMATCH", "TIMEOUT",
          "MOCK_UNUSED", "MISSING_INPUT"}
DIGEST = re.compile(r"[0-9a-f]{64}")


def installation_verified(state, inventory):
    """Completion evidence from an ordinary replay, independent of clean returns."""
    return state in {"PASS", "REGISTERED_EXCEPTION"} and inventory is not None


def identity(path, inputs):
    # Framing distinguishes missing parts and different byte partitions.
    revision = hashlib.sha256()
    parts = {}
    for name, data in zip(PARTS, inputs):
        if data is None:
            revision.update(b"\x00")
            parts[name] = None
        else:
            revision.update(b"\x01" + len(data).to_bytes(8, "big") + data)
            parts[name] = {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}
    return {"case_id": hashlib.sha256(path.as_posix().encode()).hexdigest(),
            "input_revision": revision.hexdigest(), "inputs": parts}


@dataclass(frozen=True)
class Result:
    """One target's result, shared by console summaries and JSON reports."""

    state: str
    inventory: tuple[int, int, int] | None = None
    detail: str = ""
    observation: str | None = None

    @property
    def installation_verified(self):
        return installation_verified(self.state, self.inventory)

    def to_dict(self, *, diagnostic=False):
        observation = self.observation or {
            "PASS": "verified_offline",
            "REGISTERED_EXCEPTION": "installer_exception",
            "COUNT_MISMATCH": "inventory_inconsistency",
            "MISSING_INPUT": "insufficient_input",
            "TIMEOUT": "execution_timeout",
            "MOCK_UNUSED": "comparison_not_exercised",
        }.get(self.state, "failure_unresolved")
        return {
            "state": self.state,
            "inventory": list(self.inventory) if self.inventory is not None else None,
            "detail": self.detail,
            "observation": observation,
            "root_cause": "undetermined" if self.state != "PASS" else None,
            # A diagnostic rerun cannot establish ordinary installation success.
            "installation_verified": not diagnostic and self.installation_verified,
        }


def source_revision(root):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=root, stderr=subprocess.DEVNULL,
                                       text=True).strip()
    try:
        return {"commit": git("rev-parse", "HEAD"),
                "dirty": bool(git("status", "--porcelain"))}
    except (OSError, subprocess.CalledProcessError):
        return {"commit": None, "dirty": None}


def document(cases, source, binaries):
    return {"schema_version": 1, "created_utc": datetime.now(timezone.utc).isoformat(),
            "source": source, "binaries": binaries, "cases": cases}


def write_report(path, report):
    """Atomically replace a report with a complete, owner-only file."""
    path = Path(path)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                         prefix=".replay-", suffix=".tmp", delete=False) as stream:
            temporary = Path(stream.name)
            json.dump(report, stream, indent=2, sort_keys=True, allow_nan=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _validate_run(run):
    if not isinstance(run, dict) or not {"state", "inventory"} <= run.keys():
        raise ValueError("expected a strict result with state and inventory")
    state, counts = run["state"], run["inventory"]
    if not isinstance(state, str) or state not in STATES - {"MOCK_UNUSED"}:
        raise ValueError("invalid strict state")
    if counts is not None and (not isinstance(counts, list) or len(counts) != 3
            or any(type(n) is not int or n < 0 for n in counts)):
        raise ValueError("invalid inventory")
    if state in {"PASS", "REGISTERED_EXCEPTION", "COUNT_MISMATCH"} and counts is None:
        raise ValueError("completed result requires an inventory")
    if state in {"TIMEOUT", "MISSING_INPUT"} and counts is not None:
        raise ValueError("unexecuted or timed-out result cannot have an inventory")


def _validate_case(case):
    if not isinstance(case, dict):
        raise ValueError("expected a case object")
    for key in ("case_id", "input_revision"):
        value = case.get(key)
        if not isinstance(value, str) or not DIGEST.fullmatch(value):
            raise ValueError("invalid case identity")
    if type(case.get("present", True)) is not bool:
        raise ValueError("invalid case presence")
    runs = case.get("strict")
    if not isinstance(runs, dict) or set(runs) != set(TARGET_NAMES):
        raise ValueError("strict results must cover exactly four targets")
    for run in runs.values():
        _validate_run(run)
    if not case.get("present", True) and any(
            run["state"] != "MISSING_INPUT" for run in runs.values()):
        raise ValueError("absent case must have missing-input results")
    passing_counts = {tuple(run["inventory"]) for run in runs.values()
                      if installation_verified(run["state"], run["inventory"])}
    if len(passing_counts) > 1:
        raise ValueError("passing targets disagree on inventory")


def load_baseline(path):
    """Validate comparison fields before replay; unrelated metadata is not trusted."""
    try:
        report = json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=_unique_object)
        if not isinstance(report, dict):
            raise ValueError("expected a report object")
        version = report.get("schema_version")
        if type(version) is not int or version != 1:
            raise ValueError("unsupported schema version")
        cases = report.get("cases")
        if not isinstance(cases, list) or not cases:
            raise ValueError("expected a nonempty case list")
        seen = set()
        for case in cases:
            _validate_case(case)
            if case["case_id"] in seen:
                raise ValueError("duplicate case identity")
            seen.add(case["case_id"])
        return report
    except ValueError as error:
        raise ValueError(f"invalid replay baseline: {error}") from error


def compare_reports(baseline, current):
    """Only unchanged inputs can establish improvement or regression."""
    old = {case["case_id"]: case for case in baseline["cases"]}
    new = {case["case_id"]: case for case in current["cases"]}
    changes = []
    for key in sorted(old.keys() | new.keys()):
        before, after = old.get(key), new.get(key)
        if after is None or not after.get("present", True):
            changes.append({"case_id": key, "change": "MISSING_CASE"})
            continue
        if before is None:
            changes.append({"case_id": key, "change": "ADDED"})
            continue
        if before["input_revision"] != after["input_revision"]:
            changes.append({"case_id": key, "change": "INPUT_CHANGED"})
            continue
        if not before.get("present", True):
            changes.append({"case_id": key, "change": "RESTORED_CASE"})
            continue
        for target in TARGET_NAMES:
            a, b = before["strict"][target], after["strict"][target]
            # Ignore serialized derived flags; old reports may not have them,
            # and edited flags cannot override the underlying replay outcome.
            a_installed = installation_verified(a["state"], a["inventory"])
            b_installed = installation_verified(b["state"], b["inventory"])
            change = None
            if ((a["state"] == "PASS" and b["state"] != "PASS")
                    or (a_installed and not b_installed)):
                change = "REGRESSION"
            elif (a_installed and b_installed
                  and list(a["inventory"]) != list(b["inventory"])):
                change = "INVENTORY_CHANGED"
            elif a["state"] != "PASS" and b["state"] == "PASS":
                change = "IMPROVED"
            elif a["state"] != b["state"]:
                change = "OUTCOME_CHANGED"
            if change:
                changes.append({"case_id": key, "target": target, "change": change,
                                "before": a["state"], "after": b["state"]})
    return changes


def comparison_failed(changes):
    return any(item["change"] in {"MISSING_CASE", "INPUT_CHANGED", "REGRESSION",
                                  "INVENTORY_CHANGED"} for item in changes)
