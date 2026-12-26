"""Evidence checks for pinned fixtures and published procedure expectations."""
import argparse
import csv
import hashlib
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[4]


def verify_fixtures(directory):
    entries = (directory / 'SHA256SUMS').read_text(encoding='utf-8').splitlines()
    if not entries:
        raise ValueError('empty fixture checksum inventory')
    seen = set()
    for number, line in enumerate(entries, 1):
        fields = line.split(maxsplit=1)
        if len(fields) != 2 or not re.fullmatch(r'[0-9a-fA-F]{64}', fields[0]):
            raise ValueError(f'invalid fixture checksum entry on line {number}')
        digest, name = fields
        if name in seen or name in ('.', '..') or Path(name).name != name:
            raise ValueError(f'duplicate or invalid fixture name: {name}')
        seen.add(name)
        actual = hashlib.sha256()
        with (directory / name).open('rb') as source:
            for chunk in iter(lambda: source.read(1024 * 1024), b''):
                actual.update(chunk)
        if digest.lower() != actual.hexdigest():
            raise ValueError(f'fixture digest mismatch: {name}')
    print(f'FIXTURES verified={len(seen)}')
    return len(seen)


def procedure_gaps(path):
    with path.open(encoding='utf-8', newline='') as source:
        reader = csv.DictReader(source, delimiter='\t')
        required = {'case', 'expected_installation', 'procedure_installation'}
        columns = reader.fieldnames or []
        if not required.issubset(columns) or len(set(columns)) != len(columns):
            raise ValueError('missing or duplicate published procedure columns')
        rows = list(reader)
    if not rows or len({row['case'] for row in rows}) != len(rows):
        raise ValueError('empty or duplicate procedure inventory')
    gaps = []
    for row in rows:
        if None in row or any(value is None for value in row.values()):
            raise ValueError('procedure row does not match columns')
        if not row['case'].strip():
            raise ValueError('empty procedure case')
        if any(row[key] not in ('accept', 'reject') for key in required - {'case'}):
            raise ValueError('invalid outcome: ' + row['case'])
        if row['expected_installation'] != row['procedure_installation']:
            gaps.append(row['case'])
    return gaps


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('check', choices=['fixtures', 'published-procedures'])
    args = parser.parse_args()
    if args.check == 'fixtures':
        verify_fixtures(ROOT / 'crates/vesta-testkit/fixtures/standards')
        return 0
    gaps = procedure_gaps(ROOT / 'docs/design/annex-k-v3.tsv')
    for case in gaps:
        print(f'PROCEDURE-MISMATCH {case}: expectation differs from published procedure')
    print(f'Published procedure discrepancies: {len(gaps)}')
    return int(bool(gaps))


if __name__ == '__main__':
    raise SystemExit(main())
