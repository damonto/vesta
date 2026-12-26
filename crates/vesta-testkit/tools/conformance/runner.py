"""Execute trusted repository test manifests without conflating missing tests with passes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import time

from .manifest import TIERS, PLACEHOLDER, read_manifest
from .matrix import plan_matrix
from .reports import coverage, write_reports

ROOT = Path(__file__).resolve().parents[4]
DEFAULT_MANIFEST = Path(__file__).with_name("suites.json")
SUMMARY = re.compile(r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;", re.M)


def digest(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def plan(manifest, tier, editions, selected=()):
    chosen = set(selected)
    unknown = chosen - {s["id"] for s in manifest["suites"]}
    if unknown:
        raise ValueError("unknown suites: " + ", ".join(sorted(unknown)))
    cases = []
    for suite in manifest["suites"]:
        if (chosen and suite["id"] not in chosen) or (not chosen and tier not in suite["tiers"]):
            continue
        rows = [{}]
        if suite.get("matrix"):
            rows = plan_matrix(suite["matrix"], strength=suite.get("strength", 2),
                                  constraints=suite.get("constraints", []))
        for edition in suite["editions"]:
            if edition and edition not in editions:
                continue
            for index, factors in enumerate(rows):
                suffix = f"-v{edition}" if edition else ""
                if suite.get("matrix"):
                    suffix += f"-{index:04d}"
                cases.append({"id": suite["id"] + suffix, "suite": suite["id"],
                              "edition": edition, "factors": factors,
                              "requirements": suite["requirements"], "spec": suite,
                              "status": "NOT_RUN", "reason": "not executed"})
    if len({case["id"] for case in cases}) != len(cases):
        raise ValueError("expanded case identifiers collide")
    if not cases:
        raise ValueError("selection contains no executable cases")
    return cases


def render(value, context):
    # Replace only named placeholders, leaving regex and Python braces intact.
    def replace(match):
        key = match.group(1)
        if key not in context:
            raise ValueError(f"unknown placeholder: {key}")
        return str(context[key])
    return PLACEHOLDER.sub(replace, value)


def provenance(root, manifest_path, output=None):
    root = Path(root).resolve()
    def git(*args):
        result = subprocess.run(["git", *args], cwd=root, capture_output=True, check=True, timeout=30)
        return result.stdout
    result = {"python": sys.version.split()[0]}
    result["tool_versions"] = {}
    for tool in ("git", "cargo", "rustc"):
        try:
            version = subprocess.run([tool, "--version"], cwd=root, capture_output=True, timeout=10, check=True)
            result["tool_versions"][tool] = version.stdout.decode(errors="replace").strip()
        except (OSError, subprocess.SubprocessError):
            result["tool_versions"][tool] = "unavailable"
    try:
        result["manifest_sha256"] = digest(manifest_path)
        result["git_head"] = git("rev-parse", "HEAD").decode().strip()
        diff = git("diff", "--binary", "HEAD")
        result["tracked_diff_sha256"] = hashlib.sha256(diff).hexdigest()
        names = git("ls-files", "--others", "--exclude-standard", "-z").decode().split("\0")
        untracked = {}
        for name in sorted(filter(None, names)):
            path = root / name
            if set(path.relative_to(root).parts) & {"target", ".tmp", ".vesta-repro", "__pycache__"}:
                continue
            if output and path.resolve().is_relative_to(Path(output).resolve()):
                continue
            if path.is_file():
                untracked[name] = digest(path)
        result["untracked_files"] = untracked
        result["source_sha256"] = hashlib.sha256(
            result["git_head"].encode() + diff + json.dumps(untracked, sort_keys=True).encode()
        ).hexdigest()
        result["dirty"] = bool(diff or untracked)
    except (OSError, subprocess.SubprocessError) as error:
        result["error"] = f"unable to capture Git provenance: {type(error).__name__}"
    return result


def evaluate(text, returncode, spec):
    counts = {"passed": 0, "failed": 0, "ignored": 0}
    if spec["kind"] == "rust":
        summaries = SUMMARY.findall(text)
        for state, passed, failed, ignored in summaries:
            counts["passed"] += int(passed)
            counts["failed"] += int(failed)
            counts["ignored"] += int(ignored)
    if returncode != 0:
        return "FAIL", f"process exited {returncode}", counts
    if spec["kind"] == "rust":
        if not summaries or counts["passed"] < spec["min_tests"]:
            return "FAIL", f"expected at least {spec['min_tests']} executed Rust tests; saw {counts['passed']}", counts
        if counts["failed"] or any(s[0] != "ok" for s in summaries):
            return "FAIL", "Rust summary contains failures", counts
        if counts["ignored"] and not spec.get("allow_ignored", False):
            return "FAIL", "Rust tests were ignored without manifest allowance", counts
    for pattern in spec.get("required_output", []):
        if not re.search(pattern, text, re.M):
            return "FAIL", f"required output not found: {pattern}", counts
    return "PASS", "all declared checks passed", counts


def terminate(process):
    try:
        if os.name == "posix":
            os.killpg(process.pid, signal.SIGKILL)
        else:
            process.kill()
    except ProcessLookupError:
        pass
    process.wait()


def execute(case, root, output, lab=None):
    spec = case["spec"]
    required_env = spec.get("requires_env", [])
    inherited = {name: os.environ.get(name, "") for name in required_env}
    if lab:
        inherited.update(VESTA_TEST_LAB=str(lab), VESTA_TS48_DER=str(Path(lab) / "smdpp-data/upp/VESTA.der"))
    context = {"root": str(root), "python": sys.executable, "edition": case["edition"],
               "report_dir": str(output), "lab": str(lab or os.environ.get("VESTA_TEST_LAB", "")),
               **inherited, **case["factors"]}
    command = [render(arg, context) for arg in spec["command"]]
    # Ambient selectors must not narrow unrelated suites or enable comparison mode.
    env = {key: value for key, value in os.environ.items()
           if not key.startswith("VESTA_CASE_") and key != "QUEUE_MOCK_SCRATCH"}
    env.update({k: render(v, context) for k, v in spec.get("env", {}).items()})
    if lab:
        env["VESTA_TEST_LAB"] = str(lab)
        env["VESTA_TS48_DER"] = str(Path(lab) / "smdpp-data/upp/VESTA.der")
    case.update(command=command, elapsed_seconds=0, inputs={})
    configuration = {"CARGO_TARGET_DIR", "CARGO_PROFILE_TEST_DEBUG", "CARGO_PROFILE_DEV_DEBUG", "RUSTFLAGS", "RUSTDOCFLAGS"}
    case["configuration"] = {key: env[key] for key in sorted(configuration) if key in env}
    missing = [f"environment {name}" for name in spec.get("requires_env", []) if not env.get(name)]
    programs = [command[0], *(render(p, context) for p in spec.get("requires_commands", []))]
    for program in programs:
        # Resolve relative executable paths against the subprocess working directory.
        if os.path.dirname(program) and not os.path.isabs(program):
            program = str(root / program)
        if shutil.which(program, path=env.get("PATH")) is None:
            missing.append(f"executable {program}")
    for name in spec.get("inputs", []):
        path = Path(render(name, context))
        if not path.is_absolute():
            path = root / path
        if not path.is_file():
            missing.append(f"input {name}")
        else:
            case["inputs"][name] = digest(path)
    if missing:
        case.update(status="BLOCKED", reason="missing " + ", ".join(missing))
        return
    log = output / "logs" / (case["id"] + ".log")
    case["log"] = str(log.relative_to(output))
    started = time.monotonic()
    timed_out = False
    with log.open("wb") as stream:
        try:
            process = subprocess.Popen(command, cwd=root, env=env, stdin=subprocess.DEVNULL,
                                       stdout=stream, stderr=subprocess.STDOUT,
                                       start_new_session=(os.name == "posix"))
            try:
                code = process.wait(timeout=spec["timeout_seconds"])
            except subprocess.TimeoutExpired:
                terminate(process)
                code = process.returncode
                timed_out = True
                case.update(status="TIMEOUT", reason=f"exceeded {spec['timeout_seconds']} seconds")
            except BaseException:
                terminate(process)
                raise
        except OSError as error:
            case.update(status="BLOCKED", reason=str(error))
            return
        finally:
            case["elapsed_seconds"] = round(time.monotonic() - started, 3)
    text = log.read_text(errors="replace")
    status, reason, counts = evaluate(text, code, spec)
    case.update(returncode=code, tests=counts)
    if not timed_out:
        case.update(status=status, reason=reason)
    for name, before in case["inputs"].items():
        path = Path(render(name, context))
        path = path if path.is_absolute() else root / path
        if not path.is_file() or digest(path) != before:
            case.update(status="FAIL", reason=f"input changed during execution: {name}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tier", choices=TIERS, default="quick")
    parser.add_argument("--edition", nargs="+", type=int, choices=(2, 3), default=[2, 3])
    parser.add_argument("--suite", action="append", default=[])
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--lab", type=Path)
    parser.add_argument("--plan", action="store_true")
    args = parser.parse_args(argv)
    try:
        manifest = read_manifest(args.manifest)
        cases = plan(manifest, args.tier, args.edition, args.suite)
        if args.plan:
            print(json.dumps({"tier": args.tier, "cases": [{**{k: v for k, v in c.items() if k != "spec"}, "command_template": c["spec"]["command"]} for c in cases],
                              "requirements": coverage(manifest, cases)}, indent=2))
            return 0
        if not args.output:
            parser.error("--output NEW_DIRECTORY is required unless --plan is used")
        output = args.output.resolve()
        if args.lab and not args.lab.is_dir():
            parser.error("--lab must name an existing directory")
        output.mkdir(parents=True, exist_ok=False, mode=0o700)
        (output / "logs").mkdir(mode=0o700)
        initial = provenance(ROOT, args.manifest, output)
        if "error" in initial:
            raise ValueError(initial["error"])
        report = {"schema_version": 1, "tier": args.tier, "editions": args.edition,
                  "provenance": initial, "selection": args.suite, "started_unix": time.time()}
        write_reports(output, report, manifest, cases)
        interrupted = False
        active_case = None
        try:
            for case in cases:
                print(f"RUN {case['id']}", flush=True)
                active_case = case
                execute(case, ROOT, output, args.lab.resolve() if args.lab else None)
                active_case = None
                print(f"{case['status']} {case['id']}: {case['reason']}", flush=True)
                write_reports(output, report, manifest, cases)
        except KeyboardInterrupt:
            if active_case is not None:
                active_case.update(status="NOT_RUN", reason="interrupted during execution")
            interrupted = True
            report["interrupted"] = True
        except Exception as error:
            report["runner_error"] = f"{type(error).__name__}: {error}"
            if active_case is not None:
                active_case.update(status="FAIL", reason=f"runner error: {report['runner_error']}")
        finally:
            try:
                final = provenance(ROOT, args.manifest, output)
            except KeyboardInterrupt:
                interrupted = True
                report["interrupted"] = True
                final = {"error": "final provenance capture interrupted"}
            except Exception as error:
                final = {"error": f"final provenance capture failed: {type(error).__name__}: {error}"}
            report["final_provenance"] = final
            report["source_changed"] = ("error" in final
                or initial.get("source_sha256") != final.get("source_sha256")
                or initial.get("manifest_sha256") != final.get("manifest_sha256"))
            report["finished_unix"] = time.time()
            report["completed"] = not interrupted
            write_reports(output, report, manifest, cases)
        print(f"Report: {output / 'summary.md'}")
        return 130 if interrupted else (0 if report["status"] == "PASS" else 1)
    except (ValueError, OSError, KeyError, TypeError, re.error) as error:
        parser.error(str(error))


if __name__ == "__main__":
    raise SystemExit(main())
