"""Validate trusted suite catalogs before planning or launching any commands."""
import json
import math
from pathlib import Path
import re

TIERS = ("quick", "full", "release")
IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
PLACEHOLDER = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
CONTEXT_NAMES = {"root", "python", "edition", "report_dir", "lab"}
LAB_ENV_NAMES = {"VESTA_TEST_LAB", "VESTA_TS48_DER"}


def _choices(suite, field, allowed, item_type=str, nonempty=True):
    values = suite.get(field)
    if (not isinstance(values, list) or (nonempty and not values)
            or any(type(value) is not item_type for value in values)
            or len(set(values)) != len(values) or not set(values) <= allowed):
        raise ValueError(f"{suite['id']}: invalid {field}")


def read_manifest(path):
    data = json.loads(Path(path).read_text())
    if (not isinstance(data, dict) or type(data.get("schema_version")) is not int
            or data["schema_version"] != 1):
        raise ValueError("manifest schema_version must be 1")
    if set(data) - {"schema_version", "requirements", "suites"}:
        raise ValueError("unknown manifest fields")
    requirements = data.get("requirements")
    suites = data.get("suites")
    if not isinstance(requirements, list) or not isinstance(suites, list) or not suites:
        raise ValueError("requirements and nonempty suites lists are required")
    for label, rows in (("requirement", requirements), ("suite", suites)):
        seen = set()
        for row in rows:
            if not isinstance(row, dict):
                raise ValueError(f"{label} must be an object")
            key = row.get("id", "")
            if not isinstance(key, str) or not IDENTIFIER.fullmatch(key) or key in seen:
                raise ValueError(f"invalid or duplicate {label} id: {key}")
            seen.add(key)
            if label == "requirement":
                if (set(row) != {"id", "description"}
                        or not isinstance(row["description"], str) or not row["description"].strip()):
                    raise ValueError(f"{key}: requirement needs a nonempty description")
    known = {r["id"] for r in requirements}
    for suite in suites:
        key = suite["id"]
        allowed = {"id", "tiers", "editions", "requirements", "kind", "command",
                   "timeout_seconds", "min_tests", "allow_ignored", "env", "inputs",
                   "requires_env", "requires_commands", "required_output", "success_on_exit",
                   "matrix", "strength", "constraints"}
        if set(suite) - allowed:
            raise ValueError(f"{key}: unknown suite fields: {sorted(set(suite) - allowed)}")
        _choices(suite, "tiers", set(TIERS), nonempty=False)
        _choices(suite, "editions", {0, 2, 3}, item_type=int)
        _choices(suite, "requirements", known)
        if 0 in suite["editions"] and len(suite["editions"]) != 1:
            raise ValueError(f"{key}: edition 0 cannot be mixed with protocol editions")
        if suite.get("kind") not in ("rust", "command"):
            raise ValueError(f"{key}: kind must be rust or command")
        argv = suite.get("command")
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) and a for a in argv):
            raise ValueError(f"{key}: command must be a nonempty argv list")
        if type(suite.get("timeout_seconds")) not in (int, float) or not math.isfinite(suite["timeout_seconds"]) or suite["timeout_seconds"] <= 0:
            raise ValueError(f"{key}: positive timeout_seconds required")
        if suite["kind"] == "rust" and (type(suite.get("min_tests")) is not int or suite["min_tests"] < 1):
            raise ValueError(f"{key}: positive min_tests required for Rust tests")
        for field in ("requires_env", "requires_commands", "inputs", "required_output"):
            values = suite.get(field, [])
            if not isinstance(values, list) or not all(isinstance(v, str) and v for v in values):
                raise ValueError(f"{key}: {field} must be a list of nonempty strings")
        if type(suite.get("allow_ignored", False)) is not bool:
            raise ValueError(f"{key}: allow_ignored must be boolean")
        env = suite.get("env", {})
        if not isinstance(env, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in env.items()):
            raise ValueError(f"{key}: env must map strings to strings")
        if set(env) & LAB_ENV_NAMES:
            raise ValueError(f"{key}: lab environment must come from --lab or inherited environment")
        for name in [*env, *suite.get("requires_env", [])]:
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
                raise ValueError(f"{key}: invalid environment name: {name}")
        if type(suite.get("success_on_exit", False)) is not bool:
            raise ValueError(f"{key}: success_on_exit must be boolean")
        if suite["kind"] == "command" and not suite.get("required_output") and not suite.get("success_on_exit"):
            raise ValueError(f"{key}: command requires output evidence or explicit success_on_exit")
        for pattern in suite.get("required_output", []):
            re.compile(pattern)
        factors = suite.get("matrix", {})
        if "matrix" not in suite and ("strength" in suite or "constraints" in suite):
            raise ValueError(f"{key}: strength and constraints require a matrix")
        if "matrix" in suite:
            from .matrix import plan_matrix
            plan_matrix(factors, suite.get("strength", 2), suite.get("constraints", []))
        required_env = set(suite.get("requires_env", []))
        if (set(factors) & (CONTEXT_NAMES | required_env | LAB_ENV_NAMES)) or required_env & CONTEXT_NAMES:
            raise ValueError(f"{key}: placeholder names collide")
        if any(not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name) for name in factors):
            raise ValueError(f"{key}: factor names must be valid placeholders")
        bindings = argv + list(env.values())
        used = set().union(*(set(PLACEHOLDER.findall(value)) for value in bindings))
        if set(factors) - used:
            raise ValueError(f"{key}: matrix factors must be bound in command or env")
        for value in bindings + suite.get("inputs", []) + suite.get("requires_commands", []):
            unknown = set(PLACEHOLDER.findall(value)) - CONTEXT_NAMES - required_env - set(factors)
            if unknown:
                raise ValueError(f"{key}: unknown placeholders: {sorted(unknown)}")
    return data
