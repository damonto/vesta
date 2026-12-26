"""Report selected execution evidence separately from catalog coverage."""
import json
import xml.etree.ElementTree as ET

from .matrix import coverage as matrix_coverage


def coverage(manifest, cases):
    rows = []
    for requirement in manifest["requirements"]:
        relevant = [c for c in cases if requirement["id"] in c["requirements"]]
        states = {c["status"] for c in relevant}
        if not relevant or states == {"NOT_RUN"}:
            status = "NOT_RUN"
        elif states == {"PASS"}:
            status = "PASS"
        elif states & {"FAIL", "TIMEOUT"}:
            status = "FAIL"
        elif "BLOCKED" in states:
            status = "BLOCKED"
        else:
            status = "INCOMPLETE"
        declared = {(suite["id"], edition) for suite in manifest["suites"]
                    if requirement["id"] in suite["requirements"]
                    for edition in suite["editions"]}
        selected = {(case["suite"], case["edition"]) for case in relevant}
        omitted = [{"suite": suite, "edition": edition}
                   for suite, edition in sorted(declared - selected)]
        rows.append({**requirement, "selected_status": status,
                     "status": "INCOMPLETE" if status == "PASS" and omitted else status,
                     "unselected": omitted, "cases": [c["id"] for c in relevant]})
    return rows


def write_reports(output, report, manifest, cases):
    clean = [{k: v for k, v in c.items() if k != "spec"} for c in cases]
    report.update(cases=clean, requirements=coverage(manifest, cases))
    report["matrices"] = []
    for spec in manifest["suites"]:
        if not spec.get("matrix"):
            continue
        for edition in sorted({c["edition"] for c in cases if c["suite"] == spec["id"]}):
            planned = [c for c in cases if c["suite"] == spec["id"] and c["edition"] == edition]
            options = {"strength": spec.get("strength", 2), "constraints": spec.get("constraints", [])}
            report["matrices"].append({"suite": spec["id"], "edition": edition,
                "planned": matrix_coverage(spec["matrix"], [c["factors"] for c in planned], **options),
                "passed": matrix_coverage(spec["matrix"], [c["factors"] for c in planned if c["status"] == "PASS"], **options)})
    passed = (bool(cases) and all(c["status"] == "PASS" for c in cases)
              and report.get("completed") and report.get("source_changed") is False
              and not report.get("interrupted"))
    report["status"] = "PASS" if passed else "INCOMPLETE"
    if (any(c["status"] in ("FAIL", "TIMEOUT") for c in cases)
            or report.get("source_changed") or report.get("runner_error")):
        report["status"] = "FAIL"
    document = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    temporary = output / "report.json.tmp"
    temporary.write_text(document)
    temporary.replace(output / "report.json")
    suite = ET.Element("testsuite", name="vesta-conformance", tests=str(len(cases)),
                       failures=str(sum(c["status"] in ("FAIL", "TIMEOUT") for c in cases)),
                       errors=str(sum(c["status"] == "BLOCKED" for c in cases)),
                       skipped=str(sum(c["status"] == "NOT_RUN" for c in cases)))
    for case in cases:
        node = ET.SubElement(suite, "testcase", name=case["id"], classname=case["suite"],
                             time=str(case.get("elapsed_seconds", 0)))
        state = case["status"]
        tag = {"FAIL": "failure", "TIMEOUT": "failure", "BLOCKED": "error", "NOT_RUN": "skipped"}.get(state)
        if tag:
            ET.SubElement(node, tag, message=case["reason"], type=state)
        ET.SubElement(node, "system-out").text = case.get("log", "")
    if report.get("source_changed"):
        node = ET.SubElement(suite, "testcase", name="source-stability", classname="provenance")
        ET.SubElement(node, "failure", message="source changed during the run")
        suite.set("tests", str(len(cases) + 1))
        suite.set("failures", str(int(suite.get("failures")) + 1))
    for name, message, tag, counter in (
            ("runner-error", report.get("runner_error"), "error", "errors"),
            ("interrupted", "run interrupted" if report.get("interrupted") else None,
             "skipped", "skipped"),
            ("finalization", "final validation pending" if not report.get("completed") else None,
             "skipped", "skipped")):
        if message:
            node = ET.SubElement(suite, "testcase", name=name, classname="execution")
            ET.SubElement(node, tag, message=message)
            suite.set("tests", str(int(suite.get("tests")) + 1))
            suite.set(counter, str(int(suite.get(counter)) + 1))
    temporary = output / "junit.xml.tmp"
    ET.ElementTree(suite).write(temporary, encoding="utf-8", xml_declaration=True)
    temporary.replace(output / "junit.xml")
    def cell(value):
        return str(value).replace("|", "\\|").replace("\n", " ")
    lines = ["# Vesta test report", "", f"Status: **{report['status']}**. Tier: {report['tier']}.",
             "", "Results apply only to the selected cases and captured source. This is not certification.",
             "", "| Case | Status | Evidence |", "| --- | --- | --- |"]
    lines += [f"| {cell(c['id'])} | {c['status']} | {cell(c['reason'])} |" for c in cases]
    lines += ["", "## Declared requirement coverage", "", "| Requirement | Status |", "| --- | --- |"]
    lines += [f"| {cell(r['id'])} | {r['status']} |" for r in report["requirements"]]
    if report["matrices"]:
        lines += ["", "## Passing input interaction coverage", "", "| Suite | Edition | Passed / feasible |", "| --- | --- | --- |"]
        lines += [f"| {cell(m['suite'])} | {m['edition']} | {m['passed']['covered']} / {m['passed']['feasible']} |" for m in report["matrices"]]
    if report.get("source_changed"):
        lines += ["", "Source changed during execution; results do not describe one stable revision."]
    if report.get("runner_error"):
        lines += ["", f"Runner error: {cell(report['runner_error'])}"]
    if report.get("interrupted"):
        lines += ["", "Run interrupted; acceptance was not completed."]
    temporary = output / "summary.md.tmp"
    temporary.write_text("\n".join(lines) + "\n")
    temporary.replace(output / "summary.md")
