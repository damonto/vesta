"""Check the SGP.23 card case index and single-mode matrix against the archived tables."""

import ast
import csv
from itertools import zip_longest
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[3]
DESIGN = ROOT / "docs/design"
MODES = ("SEP", "MEP-A1", "MEP-A2", "MEP-B")


def port_result(condition, expressions, mode):
    if condition in {"M", "N/A"}:
        return condition
    if condition == "C003" and condition not in expressions:
        return "Unresolved"
    ports = {f"O_E_{m.replace('-', '_')}": mode == m for m in MODES[1:]}
    ports["O_E_MEP"] = mode != "SEP"
    if mode != "MEP-B":
        ports["O_E_MEP_B_NO_REFRESH"] = False

    def evaluate(node):
        if isinstance(node, ast.Name) and node.id.startswith("O_"):
            return ports.get(node.id)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            value = evaluate(node.operand)
            return None if value is None else not value
        if isinstance(node, ast.BoolOp) and isinstance(node.op, (ast.And, ast.Or)):
            values = [evaluate(child) for child in node.values]
            decisive = isinstance(node.op, ast.Or)
            if decisive in values:
                return decisive
            return None if None in values else not decisive
        raise ValueError(f"Unsupported expression in {condition}")

    result = evaluate(expressions[condition])
    return condition if result is None else ("M" if result else "N/A")


def expected_rows(spec):
    table5, tail = spec.split("|Test case|Name|V3.1|Test Env.|", 1)[1].split("**Table 5:", 1)
    table6 = tail.split("**Table 6:", 1)[0]
    expressions = {}
    for code, expression in re.findall(r"(C\d{3})(?: Conditions[^|\n]*)?[ |]+IF (.*?) THEN M ELSE N/A", table6):
        if code == "C351":
            expression = expression.replace("NOT_O_E_MEP", "NOT O_E_MEP")
        expression = re.sub(r"\b(AND|OR|NOT)\b", lambda m: m[0].lower(), expression)
        tree = ast.parse(expression, mode="eval").body
        # Table 6 uses each option at most once per expression. This makes the
        # three-valued evaluation exact for independently unspecified options.
        names = [node.id for node in ast.walk(tree) if isinstance(node, ast.Name)]
        if code in expressions or len(set(names)) != len(names):
            raise ValueError(f"Ambiguous definition for {code}")
        expressions[code] = tree

    entries = []
    for line in table5.splitlines():
        if line.startswith(("|4.", "|5.")):
            case, name, condition, env = line.strip("|").split("|")
            if env != "TE_eUICC":
                raise ValueError(f"{case} uses {env}")
            entries.append((case, name, condition))
        elif line.startswith("||||"):
            # The two page breaks inside Name cells split the sequence qualifier.
            case, name, condition = entries[-1]
            entries[-1] = (case, name + " " + line.strip("|"), condition)

    for case, name, condition in entries:
        numbers = re.findall(r"#(\d+)", name)
        scope = "all"
        if numbers:
            if "except" in name.lower():
                scope = "except "
            elif "only" in name.lower():
                scope = "only "
            else:
                raise ValueError(f"{case} has unrecognized sequence scope {name}")
            scope += ",".join(numbers)
        yield [case, scope, condition, *(port_result(condition, expressions, m) for m in MODES)]


def index_cases(index):
    cases = set()
    for clause, ranges, links in re.findall(r"^\| ([45]\.2\.\d+) \| ([\d, –]+) \| [^|]+ \| (.+?) \|$", index, re.M):
        targets = re.findall(r"\]\(([^)]+)\)", links)
        if not targets or any(not (DESIGN / target).is_file() for target in targets):
            raise ValueError(f"Missing source for {clause}")
        for span in ranges.split(", "):
            ends = list(map(int, span.split("–")))
            for n in range(ends[0], ends[-1] + 1):
                case = f"{clause}.2.{n}"
                if case in cases:
                    raise ValueError(f"Duplicate index entry {case}")
                cases.add(case)
    return cases


def main():
    spec = (ROOT / "crates/vesta-testkit/fixtures/standards/SGP.23-1-v3.1.3.md").read_text(encoding="utf-8")
    expected = list(expected_rows(spec))
    matrix = DESIGN / "sgp23-port-applicability.tsv"
    with matrix.open(encoding="utf-8", newline="") as source:
        reader = csv.reader(source, delimiter="\t")
        if next(reader) != ["clause", "sequences", "table5", *MODES]:
            raise ValueError(f"Unexpected header in {matrix.name}")
        for line, (want, got) in enumerate(zip_longest(expected, reader), 2):
            if want != got:
                raise ValueError(f"{matrix.name}:{line} expected {want}, found {got}")
    cases = {row[0] for row in expected}
    index = index_cases((DESIGN / "sgp23-card-cases.md").read_text(encoding="utf-8"))
    if cases != index:
        raise ValueError(f"Index mismatch: missing {cases-index}, extra {index-cases}")
    print(f"{len(expected)} rows, {len(cases)} indexed cases, {len(MODES)*len(expected)} mode cells verified")


if __name__ == "__main__":
    main()
