#!/usr/bin/env python3
"""Replay local UPPs on both card and host, using the public VESTA_TEST_LAB identity."""

import argparse
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from replay_inputs import EMPTY, PARTS, discover

TOOLS = Path(__file__).resolve().parent
ROOT = TOOLS.parents[2]
TARGETS = tuple((edition, side) for edition in (2, 3) for side in ("card", "host"))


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


def summarize(output, code, *, scratch=False):
    records = {name: [] for name in RECORDS}
    for line in output.splitlines():
        if not line.startswith("QUEUE_"):
            continue
        name, _, fields = line.partition(" ")
        pattern = RECORDS.get(name)
        match = pattern and pattern.fullmatch(fields)
        if not match or records["QUEUE_DONE"]:
            return "FAILED", None, "invalid or out-of-order replay record"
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
    return state, counts, " ".join(notes)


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
            return "TIMEOUT", None, ""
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
    inventory: tuple[int, int, int] | None = None
    strict: list[str] = field(default_factory=list)
    comparisons: list[str] = field(default_factory=list)

    def run(self, binary, project, lab, target, compare):
        edition, side = target
        label = f"v{edition} {side} #{self.index}"
        state, counts, detail = replay(binary, project, lab, self.inputs)
        if self.inventory is None:
            self.inventory = counts
        if counts is not None and counts != self.inventory:
            state = "COUNT_MISMATCH"
        self.strict.append(state)
        print(f"{label} {state} {detail}", flush=True)

        if compare and state == "REGISTERED_EXCEPTION":
            trial, inventory, note = replay(binary, project, lab, self.inputs, scratch=True)
            if trial == "PASS" and inventory != counts:
                trial = "COUNT_MISMATCH"
            self.comparisons.append(trial)
            print(f"  isolated scratch {label} {trial} {note}", flush=True)


def all_passed(states):
    return len(states) == len(TARGETS) and all(state == "PASS" for state in states)


def run_queue(project, lab, base, cases, compare=False):
    binaries = {}
    results = {}
    while True:
        pending = []
        for index, (path, inputs) in enumerate(cases.items()):
            if path not in results or results[path].inputs != inputs:
                results[path] = Case(index, inputs)
                pending.append(results[path])

        for target in TARGETS:
            _, side = target
            for case in pending:
                if not case.inputs[0] or (side == "host" and not all(case.inputs)):
                    continue
                if target not in binaries:
                    binaries[target] = build(project, *target)
                case.run(binaries[target], project, lab, target, compare)

        latest = discover(base)
        if latest == cases:
            break
        for i, path in enumerate(cases):
            if path not in latest:
                print(f"#{i} MISSING input disappeared during replay")
                results[path] = Case(i, EMPTY)
        cases = latest
        print("Inputs changed, replaying new and updated cases")
        show(cases)

    passed = sum(all_passed(case.strict) for case in results.values())
    print(f"strict pass {passed}/{len(results)}")
    if compare:
        trials = [case.comparisons for case in results.values() if case.comparisons]
        resolved = sum(map(all_passed, trials))
        print(f"isolated scratch reruns passed {resolved}/{len(trials)} cases on all four targets")
    return int(not results or passed != len(results))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", type=Path, nargs="?", default=ROOT / ".vesta-repro")
    parser.add_argument("--dry-run", action="store_true", help="only inventory local inputs")
    parser.add_argument("--compare-toolkit-scratch", action="store_true",
                        help="rerun registered exceptions with a mock scratch array in the test process")
    args = parser.parse_args()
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
        return run_queue(project, lab, args.base, cases, args.compare_toolkit_scratch)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except OSError as error:
        raise SystemExit(f"replay I/O error: {error.strerror}") from None
