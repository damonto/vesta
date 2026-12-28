"""Check the SGP.23 card case index and single-mode matrix against the archived tables."""

import csv
from itertools import zip_longest
import re

from sgp23_applicability import DESIGN, MODES, load_tables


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
    expected, _ = load_tables()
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
