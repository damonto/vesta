#!/usr/bin/env python3
"""Replay local UPPs on both card and host, using the public VESTA_TEST_LAB identity."""

import argparse
from dataclasses import dataclass, field, replace
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from replay_inputs import PARTS, discover
import replay_report as reporting
from replay_report import Result, TARGETS

TOOLS = Path(__file__).resolve().parent
ROOT = TOOLS.parents[2]


def build(project, edition, side):
    target = "queue_card_replay" if side == "card" else "vesta"
    command = ["cargo", "test", "--locked", "--offline", "--no-run", "--message-format=json",
               "-p", "vesta-" + side, "--no-default-features", "--features",
               f"rsp-v{edition},local-replay", "--test" if side == "card" else "--bin", target]
    env = dict(os.environ, CARGO_PROFILE_TEST_DEBUG="0", CARGO_TARGET_DIR=str(project / "target"))
    result = subprocess.run(command, cwd=ROOT, env=env, stdout=subprocess.PIPE)
    binary = None
    for line in result.stdout.splitlines():
        obj = json.loads(line)
        if obj.get("executable") and obj["profile"]["test"] and obj["target"]["name"] == target:
            binary = obj["executable"]
        if obj["reason"] == "compiler-message" and obj["message"]["level"] == "error":
            print(obj["message"]["rendered"])
    result.check_returncode()
    if not binary or subprocess.check_output(
            [binary, "replay_queue_case", "--list"], cwd=ROOT
    ).count(b"replay_queue_case: test") != 1:
        raise RuntimeError(f"v{edition} {side} replay test missing or ambiguous")
    return binary


# Only the dedicated test process writes these records to stderr. Never
# discard an unknown or truncated record when deciding whether a run passed.
RECORDS = {
    "QUEUE_CAP": re.compile(r"(helper_type_mismatch)"),
    "QUEUE_CALL": re.compile(r"(\d+) (true|false) (true|false) (None|Some\([A-Za-z]+\))"),
    "QUEUE_PE": re.compile(r"(\d+) (None|Some\(\d+\))"),
    "QUEUE_REJECT": re.compile(r"(\d+) (\d+)"),
    "QUEUE_SCRATCH": re.compile(r"(\d+)"),
    "QUEUE_DONE": re.compile(r"(\d+) (\d+) (\d+)"),
}


def summarize(output, code, *, scratch=False) -> Result:
    records = {name: [] for name in RECORDS}
    for line in output.splitlines():
        if not line.startswith("QUEUE_"):
            continue
        name, _, fields = line.partition(" ")
        pattern = RECORDS.get(name)
        match = pattern and pattern.fullmatch(fields)
        if not match or records["QUEUE_DONE"]:
            return Result("FAILED", detail="invalid or out-of-order replay record",
                          observation="invalid_replay_trace")
        records[name].append(match.groups())

    calls = records["QUEUE_CALL"]
    bad = [(i, r, e) for i, r, ok, e in calls if ok != "true"]
    notes = [f"index={i} registered={r} exception={e}" for i, r, e in bad]
    notes.extend(f"CAP={reason}" for reason, in records["QUEUE_CAP"])
    notes.extend(f"PE={pe} status={s}" for s, pe in records["QUEUE_PE"])
    notes.extend(f"signed command={c} reason={r} empty_after_reopen"
                 for c, r in records["QUEUE_REJECT"])
    used = [i for i, in records["QUEUE_SCRATCH"]]
    if used:
        notes.append("scratch=" + ",".join(used))
    state = "FAILED"
    counts = None
    if records["QUEUE_DONE"]:
        counts = files, packages, apps = tuple(map(int, records["QUEUE_DONE"][0]))
        notes.append(f"files={files} packages={packages} applets={apps} calls={len(calls)}")
        indices = {int(i) for i, _, _, _ in calls}
        complete = len(indices) == len(calls) == apps and all(i < apps for i in indices)
        valid = all(r == "true" and (ok != "true" or e == "None") for _, r, ok, e in calls)
        if used and (not scratch or not indices.issuperset(map(int, used))):
            notes.append("unexpected scratch allocation")
        elif (not code and complete and valid
              and not any(records[key] for key in ("QUEUE_CAP", "QUEUE_PE", "QUEUE_REJECT"))):
            if scratch and not used:
                state = "MOCK_UNUSED"
            else:
                state = "REGISTERED_EXCEPTION" if bad else "PASS"
    if not notes:
        panic = re.search(r"panicked at (crates/[A-Za-z0-9_/.-]+\.rs:\d+:\d+)", output)
        notes.append(f"exit={code}")
        if panic:
            notes.append(f"location={panic[1]}")
    observation = None
    if state == "FAILED":
        if records["QUEUE_CAP"]:
            observation = "cap_type_rejection"
        elif records["QUEUE_PE"] or records["QUEUE_REJECT"]:
            observation = "installation_rejection"
    return Result(state, counts, " ".join(notes), observation)


def replay(binary, project, lab, inputs, *, scratch=False):
    with tempfile.TemporaryDirectory(dir=project) as directory:
        for name, data in zip(PARTS, inputs):
            if data:
                (Path(directory) / name).write_bytes(data)
        env = dict(os.environ, TMPDIR=directory, QUEUE_DIR=directory, VESTA_TEST_LAB=str(lab))
        env.pop("QUEUE_MOCK_SCRATCH", None)
        if scratch:
            env["QUEUE_MOCK_SCRATCH"] = "1"
        try:
            run = subprocess.run([binary, "replay_queue_case", "--ignored", "--nocapture", "--test-threads=1"],
                                 cwd=ROOT, env=env, timeout=120,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        except subprocess.TimeoutExpired:
            return Result("TIMEOUT")
        return summarize(run.stderr.decode(errors="replace"), run.returncode, scratch=scratch)


def show(cases):
    for i, (path, inputs) in enumerate(cases.items()):
        missing = [part for part, data in zip(PARTS, inputs) if not data]
        label = re.sub(r"\d{7,}|[0-9a-fA-F]{16,}|[\w+=-]{28,}", "[redacted]", path.as_posix())
        print(f"#{i}", json.dumps(label), "MISSING " + ",".join(missing) if missing else "READY",
              flush=True)


@dataclass
class Case:
    """Keep the strict results and diagnostic comparisons for one input revision."""

    index: int
    inputs: tuple[bytes | None, ...]
    strict: dict[str, Result] = field(default_factory=dict)
    comparisons: dict[str, Result] = field(default_factory=dict)
    present: bool = True

    def missing(self, target):
        edition, side = target
        detail = "missing=" + ",".join(
            part for part, data in zip(PARTS, self.inputs)
            if not data and (side == "host" or part == PARTS[0])
        )
        if not self.present:
            detail = "input disappeared during replay"
        self.strict[f"v{edition}-{side}"] = Result("MISSING_INPUT", detail=detail)
        print(f"v{edition} {side} #{self.index} MISSING_INPUT {detail}", flush=True)

    def report(self, path):
        return {**reporting.identity(path, self.inputs), "index": self.index,
                "present": self.present,
                "strict": {target: result.to_dict() for target, result in self.strict.items()},
                "comparisons": {target: result.to_dict(diagnostic=True)
                                for target, result in self.comparisons.items()}}

    def run(self, binary, project, lab, target, compare):
        edition, side = target
        label = f"v{edition} {side} #{self.index}"
        result = replay(binary, project, lab, self.inputs)
        inventories = [run.inventory for run in self.strict.values() if run.inventory is not None]
        if result.inventory is not None and inventories and result.inventory != inventories[0]:
            result = replace(result, state="COUNT_MISMATCH", observation=None)
        self.strict[f"v{edition}-{side}"] = result
        print(f"{label} {result.state} {result.detail}", flush=True)

        if compare and result.state == "REGISTERED_EXCEPTION":
            trial = replay(binary, project, lab, self.inputs, scratch=True)
            if trial.state == "PASS" and trial.inventory != result.inventory:
                trial = replace(trial, state="COUNT_MISMATCH", observation=None)
            self.comparisons[f"v{edition}-{side}"] = trial
            print(f"  isolated scratch {label} {trial.state} {trial.detail}", flush=True)


def all_passed(runs):
    return (set(runs) == set(reporting.TARGET_NAMES)
            and all(result.state == "PASS" for result in runs.values()))


def all_installations_verified(runs):
    return (set(runs) == set(reporting.TARGET_NAMES)
            and all(result.installation_verified for result in runs.values())
            and len({result.inventory for result in runs.values()}) == 1)


def run_queue(project, lab, base, cases, compare=False, *, report=None, baseline=None):
    if report is not None and report.resolve().is_relative_to(base.resolve()):
        raise ValueError("keep the report outside the replay input directory")
    binaries = {}
    binary_hashes = {}
    source = reporting.source_revision(ROOT) if report is not None else None
    results = {}
    while True:
        pending = []
        for path, inputs in cases.items():
            if (path not in results or results[path].inputs != inputs
                    or not results[path].present):
                index = results[path].index if path in results else len(results)
                results[path] = Case(index, inputs)
                pending.append(results[path])

        for target in TARGETS:
            _, side = target
            for case in pending:
                if not case.inputs[0] or (side == "host" and not all(case.inputs)):
                    case.missing(target)
                    continue
                if target not in binaries:
                    binaries[target] = build(project, *target)
                    if report is not None:
                        binary_hashes[f"v{target[0]}-{side}"] = hashlib.sha256(
                            Path(binaries[target]).read_bytes()).hexdigest()
                case.run(binaries[target], project, lab, target, compare)

        latest = discover(base)
        if latest == cases:
            break
        for path in cases:
            if path not in latest:
                i = results[path].index
                print(f"#{i} MISSING input disappeared during replay")
                results[path] = Case(i, results[path].inputs, present=False)
                for target in TARGETS:
                    results[path].missing(target)
        cases = latest
        print("Inputs changed, replaying new and updated cases")
        # Case indices remain stable even when newly discovered paths sort earlier.
        for path in cases:
            if path in results:
                print(f"#{results[path].index} input present after rescan", flush=True)

    passed = sum(all_passed(case.strict) for case in results.values())
    print(f"strict pass {passed}/{len(results)}")
    installed = sum(case.present and all_installations_verified(case.strict)
                    for case in results.values())
    print(f"installation verified {installed}/{len(results)}")
    if compare:
        trials = [case.comparisons for case in results.values() if case.comparisons]
        resolved = sum(map(all_passed, trials))
        print(f"isolated scratch reruns passed {resolved}/{len(trials)} cases on all four targets")
    changes = []
    if report is not None or baseline is not None:
        current = reporting.document([case.report(path) for path, case in results.items()],
                                     source, binary_hashes)
        if baseline is not None:
            changes = reporting.compare_reports(baseline, current)
            current["baseline_changes"] = changes
            for change in changes:
                print(f"baseline {change['change']} case={change['case_id']} "
                      f"target={change.get('target', 'all')}", flush=True)
            if not changes:
                print("baseline unchanged", flush=True)
        if report is not None:
            reporting.write_report(report, current)
    return int(not results or passed != len(results) or reporting.comparison_failed(changes))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", type=Path, nargs="?", default=ROOT / ".vesta-repro")
    parser.add_argument("--dry-run", action="store_true", help="only inventory local inputs")
    parser.add_argument("--report", type=Path, help="write a private JSON compatibility report")
    parser.add_argument("--baseline", type=Path, help="compare with a previous JSON report")
    parser.add_argument("--compare-toolkit-scratch", action="store_true",
                        help="rerun registered exceptions with a mock scratch array in the test process")
    args = parser.parse_args()
    if args.dry_run and (args.report or args.baseline):
        parser.error("--report and --baseline require an actual replay")
    if args.report and args.report.resolve().is_relative_to(args.base.resolve()):
        parser.error("keep the report outside the replay input directory")
    try:
        baseline = reporting.load_baseline(args.baseline) if args.baseline else None
    except ValueError as error:
        parser.error(str(error))
    os.umask(0o077)
    cases = discover(args.base)
    show(cases)
    if args.dry_run:
        return int(not cases or not all(map(all, cases.values())))
    if not os.environ.get("VESTA_TEST_LAB"):
        parser.error("set VESTA_TEST_LAB to the output of prepare-lab.py")
    lab = Path(os.environ["VESTA_TEST_LAB"]).resolve()
    if not (lab / "identity").is_dir():
        parser.error("missing test lab identity")
    with tempfile.TemporaryDirectory(prefix="vesta-replay-") as directory:
        project = Path(directory).resolve()
        return run_queue(project, lab, args.base, cases, args.compare_toolkit_scratch,
                         report=args.report, baseline=baseline)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except OSError as error:
        raise SystemExit(f"replay I/O error: {error.strerror}") from None
