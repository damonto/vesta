"""SGP.23-1 v3.1.3 Tables 5 and 6, shared by the matrix check and sequence runner."""
import ast
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[3]
DESIGN = ROOT / "docs/design"
SPEC = ROOT / "crates/vesta-testkit/fixtures/standards/SGP.23-1-v3.1.3.md"
MODES = ("SEP", "MEP-A1", "MEP-A2", "MEP-B")
MODE_OPTIONS = {f"O_E_{mode.replace('-', '_')}": mode for mode in MODES[1:]}


def read_options(path, expressions):
    names = {node.id for tree in expressions.values() for node in ast.walk(tree) if isinstance(node, ast.Name)}
    names.difference_update(MODE_OPTIONS)
    names.discard("O_E_MEP")

    def validate(pairs):
        options = {}
        for key, value in pairs:
            if key not in names or key in options or type(value) is not bool:
                raise ValueError(f"Unknown, repeated or non-boolean option: {key}")
            options[key] = value
        return options

    options = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=validate)
    if not isinstance(options, dict):
        raise ValueError("Expected an object of Table 6 options")
    return options


def port_result(condition, expressions, mode, options=None):
    if condition in {"M", "N/A"}:
        return condition
    if condition == "C003" and condition not in expressions:
        return "Unresolved"
    flags = dict(options or {})
    flags.update({key: mode == target for key, target in MODE_OPTIONS.items()})
    flags["O_E_MEP"] = mode != "SEP"
    if mode != "MEP-B":
        flags["O_E_MEP_B_NO_REFRESH"] = False

    def evaluate(node):
        if isinstance(node, ast.Name) and node.id.startswith("O_"):
            return flags.get(node.id)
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


def resolve_options(path, expressions):
    options = read_options(path, expressions)
    return {(mode, code): port_result(code, expressions, mode, options)
            for mode in MODES for code in expressions}


def condition_expressions(table6):
    expressions = {}
    for code, expression in re.findall(r"(C\d{3})(?: Conditions[^|\n]*)?[ |]+IF (.*?) THEN M ELSE N/A", table6):
        if code == "C304":
            expression = expression.replace("O_E_CAT_BUSY", "O_E_CATBUSY")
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

    return expressions


def load_tables():
    spec = SPEC.read_text(encoding="utf-8")
    table5, tail = spec.split("|Test case|Name|V3.1|Test Env.|", 1)[1].split("**Table 5:", 1)
    expressions = condition_expressions(tail.split("**Table 6:", 1)[0])
    return list(expected_rows(table5, expressions)), expressions


def expected_rows(table5, expressions):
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
