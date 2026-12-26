"""Deterministic covering arrays for finite, constrained functional test models.

A constraint forbids the conjunction of its factor/value assignments. Coverage
counts only interactions extendable to a complete legal row. This is input
combination coverage, not a claim about code coverage or standards acceptance.
The greedy planner covers every feasible t-way interaction; it does not promise
the smallest possible test set. Model limits keep planning finite and explicit.
"""

from heapq import heapify, heappop, heappush
from itertools import combinations, product

MAX_CANDIDATES = 100_000
MAX_SUBSETS = 10_000
MAX_INCIDENCES = 2_000_000
MAX_ASSIGNMENTS = 10_000_000


def _model(factors, strength, constraints):
    if not isinstance(factors, dict):
        raise ValueError("matrix factors must be an object")
    if type(strength) is not int or strength < 1:
        raise ValueError("matrix strength must be a positive integer")
    if any(not isinstance(name, str) or not name for name in factors):
        raise ValueError("factor names must be nonempty strings")
    names = tuple(sorted(factors))
    size = 1
    for name in names:
        values = factors[name]
        if not isinstance(values, list) or not values:
            raise ValueError(f"factor {name} must contain a nonempty list")
        if any(not isinstance(value, str) or not value for value in values):
            raise ValueError(f"factor {name} values must be nonempty strings")
        if len(set(values)) != len(values):
            raise ValueError(f"factor {name} contains duplicate values")
        size *= len(values)
        if size > MAX_CANDIDATES:
            raise ValueError(f"matrix Cartesian space exceeds {MAX_CANDIDATES} rows")
    if names and strength > len(names):
        raise ValueError("matrix strength exceeds its factor count")
    constraints = [] if constraints is None else constraints
    if not isinstance(constraints, list):
        raise ValueError("matrix constraints must be a list")
    forbidden = []
    for constraint in constraints:
        if not isinstance(constraint, dict) or not constraint:
            raise ValueError("each constraint must be a nonempty object")
        for name, value in constraint.items():
            if name not in factors or not isinstance(value, str) or value not in factors[name]:
                raise ValueError(f"unknown constraint assignment: {name}={value!r}")
        forbidden.append(tuple((names.index(name), value) for name, value in constraint.items()))
    # Check C(n, t) before materializing factor subsets, including singleton domains.
    subset_count = 1 if names else 0
    if names:
        for k in range(1, min(strength, len(names) - strength) + 1):
            subset_count = subset_count * (len(names) - k + 1) // k
            if subset_count > MAX_SUBSETS:
                raise ValueError(f"matrix exceeds {MAX_SUBSETS} factor subsets")
    if size * subset_count > MAX_INCIDENCES:
        raise ValueError(f"matrix exceeds {MAX_INCIDENCES} row/interaction incidences")
    # An interaction stores one assignment per participating factor. Singleton
    # domains can keep the row and subset counts small while making each tuple
    # arbitrarily wide, so bound their total storage before building groups.
    if size * subset_count * strength > MAX_ASSIGNMENTS:
        raise ValueError(f"matrix exceeds {MAX_ASSIGNMENTS} interaction assignments")
    groups = tuple(combinations(range(len(names)), strength)) if names else ()
    candidates = [
        row for row in product(*(factors[name] for name in names))
        if not any(all(row[index] == value for index, value in rule) for rule in forbidden)
    ]
    if not candidates:
        raise ValueError("matrix constraints exclude every complete row")
    return names, candidates, groups


def _interactions(row, groups):
    return {tuple((index, row[index]) for index in group) for group in groups}


def plan_matrix(factors: dict[str, list[str]], strength: int = 2,
                constraints: list[dict[str, str]] | None = None) -> list[dict[str, str]]:
    """Cover feasible t-way tuples, with stable ties and no duplicate rows.

    Factor names are sorted; value order is the order declared in the model.
    All feasible individual values are consequently covered as well. Empty
    factors describe one unparameterized case, returned as [{}].
    """
    names, candidates, groups = _model(factors, strength, constraints)
    if not names or strength == len(names):
        return [dict(zip(names, row)) for row in candidates]
    interactions = [_interactions(row, groups) for row in candidates]
    uncovered = set().union(*interactions)
    heap = [(-len(tuples), index) for index, tuples in enumerate(interactions)]
    heapify(heap)
    selected = []
    # Lazy scores remain upper bounds as coverage grows. Re-score the current
    # best candidate until the heap head is exact, then select it.
    while uncovered:
        previous, index = heappop(heap)
        remaining = interactions[index] & uncovered
        if -previous != len(remaining):
            if remaining:
                heappush(heap, (-len(remaining), index))
            continue
        selected.append(dict(zip(names, candidates[index])))
        uncovered.difference_update(remaining)
    return selected


def coverage(factors: dict[str, list[str]], rows: list[dict[str, str]],
             strength: int = 2, constraints: list[dict[str, str]] | None = None) -> dict:
    """Measure actual rows against all feasible interactions, independently of plan.

    Incomplete, unknown and forbidden rows are errors. A subset (including an
    empty list) is allowed so execution reports can measure only passing cases.
    Infeasible interactions and individual values are explicitly excluded.
    """
    names, candidates, groups = _model(factors, strength, constraints)
    if not isinstance(rows, list):
        raise ValueError("coverage rows must be a list")
    legal = set(candidates)
    # Consume one row at a time; splatting into set.union retains every row's
    # temporary interaction set until the call begins.
    feasible = {interaction for row in candidates for interaction in _interactions(row, groups)}
    observed = set()
    for number, row in enumerate(rows):
        if not isinstance(row, dict) or set(row) != set(names):
            raise ValueError(f"coverage row {number} must assign every factor exactly once")
        if any(not isinstance(row[name], str) or row[name] not in factors[name] for name in names):
            raise ValueError(f"coverage row {number} contains an unknown value")
        values = tuple(row[name] for name in names)
        if values not in legal:
            raise ValueError(f"coverage row {number} violates a constraint")
        observed.update(_interactions(values, groups))
    total = 0
    for group in groups:
        count = 1
        for index in group:
            count *= len(factors[names[index]])
        total += count
    missing = feasible - observed
    present_values = {name: {row[index] for row in candidates}
                      for index, name in enumerate(names)}
    return {
        "strength": strength,
        "legal_rows": len(candidates),
        "feasible": len(feasible),
        "covered": len(observed),
        "missing": len(missing),
        "excluded": total - len(feasible),
        "missing_interactions": [
            {names[index]: value for index, value in interaction}
            for interaction in sorted(missing)
        ],
        "excluded_values": {
            name: [value for value in factors[name] if value not in present_values[name]]
            for name in names
            if any(value not in present_values[name] for value in factors[name])
        },
    }
