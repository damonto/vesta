#!/usr/bin/env python3
"""Plan SGP.23-1 sequences by port, optionally exercising a frozen Vesta binary over USB/IP."""
import argparse
from collections import Counter, defaultdict
import csv
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import traceback

from sgp22_rpm import CHECKS as SGP22_CHECKS
from sgp23_applicability import DESIGN, MODES, load_tables, resolve_options


def numbers(value, last):
    if value == '-':
        return set()
    items = list(map(int, value.split(',')))
    if len(set(items)) != len(items) or not all(1 <= n <= last for n in items):
        raise ValueError(f'Invalid sequence list {value} for 1..{last}')
    return set(items)


def plan(rows):
    """Expand Table 5, retaining unknown conditions and non-executable procedures."""
    rules = defaultdict(list)
    for case, scope, _, *ports in rows:
        rules[case].append((scope, ports))

    result = {}
    with (DESIGN / 'sgp23-sequences.tsv').open(encoding='utf-8', newline='') as source:
        reader = csv.reader(source, delimiter='\t')
        if next(reader) != ['clause', 'last', 'void', 'ffs']:
            raise ValueError('Unexpected sequence index header')
        for case, count, void, ffs in reader:
            last = int(count)
            scopes = rules.pop(case)
            if last == 0:
                if len(scopes) != 1 or scopes[0][0] != 'all' or (void, ffs) not in [('all', '-'), ('-', 'all')]:
                    raise ValueError(f'Invalid whole-case exclusion for {case}')
                # Keep the contradictory Table 5 conditions visible in the report.
                result[case] = (scopes[0][1], 'VOID' if void == 'all' else 'FFS')
                continue
            excluded = numbers(void, last)
            pending = numbers(ffs, last)
            if excluded & pending:
                raise ValueError(f'Overlapping exclusions for {case}')
            selected = {}
            for scope, ports in scopes:
                ids = set(range(1, last + 1))
                if scope != 'all':
                    kind, listed = scope.split()
                    group = numbers(listed, last)
                    ids = group if kind == 'only' else ids - group
                if selected.keys() & ids:
                    raise ValueError(f'Overlapping Table 5 rows for {case}')
                selected.update(dict.fromkeys(ids, ports))
            for n in range(1, last + 1):
                status = 'VOID' if n in excluded else 'FFS' if n in pending else None
                result[f'{case}/{n:02}'] = (selected[n], status)
    if rules or sum('/' in key for key in result) != 672:
        raise ValueError(f'Incomplete SGP.23-1 v3.1.3 sequence index, missing cases {list(rules)}')
    return result


def report(output, build, modes, results, inventory, curves=None, effective=None, *, sgp22=None):
    writer = csv.writer(output, delimiter='\t', lineterminator='\n')
    header = ['sha256', 'mode', 'sequence', 'applicability', 'result', 'download_curves']
    if effective is not None:
        header.extend(['effective_applicability', 'effective_result'])
    if sgp22:
        header.append('sgp22_clauses')
    writer.writerow(header)
    curves = curves or {}
    unresolved = 0
    missing = 0
    for mode in modes:
        counts = Counter()
        index = MODES.index(mode)
        for sequence, (ports, exclusion) in inventory.items():
            key = mode, sequence
            original = ports[index]
            observed = exclusion or ('N/A' if original == 'N/A' else results.get(key, 'NOT_RUN'))
            row = [build, mode, sequence, original, observed, ','.join(curves.get(key, ()))]
            condition, status = original, observed
            if effective is not None:
                condition = effective.get((mode, original), original)
                if not exclusion and condition not in ('M', 'N/A'):
                    unresolved += 1
                # An option may excuse an unrun case, never an observed failure.
                if observed == 'NOT_RUN' and condition == 'N/A':
                    status = 'N/A'
                row.extend([condition, status])
            if sgp22:
                row.append(sgp22[key][0] if key in sgp22 else '')
            counts[status] += 1
            if status == 'NOT_RUN' and condition == 'M':
                missing += 1
            writer.writerow(row)
        print(mode, dict(counts), file=sys.stderr)
    print(f'{missing} mandatory sequences pending across selected modes', file=sys.stderr)
    if effective is not None:
        print(f'{unresolved} unresolved executable conditions across selected modes', file=sys.stderr)
    return missing, unresolved


def exercise(args, inventory, sgp22):
    from sgp23_sequences import checks, download_suite, execute
    results = {}
    curves = defaultdict(list)
    batch_failed = False
    for mode in args.mode:
        for sequence in checks(mode):
            ports, exclusion = inventory[sequence]
            if exclusion or ports[MODES.index(mode)] == 'N/A' or (mode, sequence) in results:
                raise ValueError(f'Invalid test assignment {mode} {sequence}')
            rule = sgp22.get((mode, sequence))
            try:
                with tempfile.TemporaryDirectory(prefix='vesta-sgp23-') as work:
                    if rule is None:
                        execute(args, mode, sequence, Path(work))
                    else:
                        clauses, check = rule
                        print(mode, sequence, 'SGP.22 v3.1', clauses, flush=True)
                        check(args, Path(work), mode)
            except (OSError, subprocess.CalledProcessError):
                results[mode, sequence] = 'ERROR'
                traceback.print_exc()
            except Exception:
                results[mode, sequence] = 'FAIL'
                traceback.print_exc()
            else:
                results[mode, sequence] = 'PASS'
            print(mode, sequence, results[mode, sequence], flush=True)

        # A batch shares card state. Only publish its results after the
        # entire curve finishes, so a later assertion cannot be lost.
        for curve in ('NIST', 'BRP'):
            completed = set()

            def passed(sequence):
                ports, exclusion = inventory[sequence]
                key = mode, sequence
                if (key in sgp22 or exclusion or ports[MODES.index(mode)] == 'N/A' or sequence in completed
                        or key in results and key not in curves):
                    raise ValueError(f'Invalid download assignment {mode} {curve} {sequence}')
                completed.add(sequence)

            try:
                with tempfile.TemporaryDirectory(prefix='vesta-download-') as work:
                    download_suite(args, mode, curve, Path(work), passed)
            except Exception as exc:
                # No individual sequence can be blamed for a failed batch.
                # Keep other curves and modes and fail the run independently.
                batch_failed = True
                status = 'ERROR' if isinstance(exc, (OSError, subprocess.CalledProcessError)) else 'FAIL'
                print(mode, 'download', curve, status, file=sys.stderr)
                traceback.print_exc()
                continue
            for sequence in completed:
                curves[mode, sequence].append(curve)
                results[mode, sequence] = 'PASS'
    return results, curves, batch_failed


def fingerprint(path):
    with path.open('rb') as binary:
        return hashlib.file_digest(binary, 'sha256').hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mode', choices=MODES, nargs='+', default=MODES)
    parser.add_argument('--report', type=Path, required=True, help='write a new sequence TSV')
    parser.add_argument('--vesta', type=Path, help='execute the automated subset using this binary')
    parser.add_argument('--lab', type=Path, help='isolated prepare-lab.py output directory')
    parser.add_argument('--options', type=Path, help='JSON boolean options for Table 6')
    parser.add_argument('--icons', type=Path, help='Annex H directory, defaults to generated icons')
    parser.add_argument('--strict-sgp23', action='store_true',
                        help='use literal SGP.23-1 expectations even where SGP.22 takes precedence')
    parser.add_argument('--require-mandatory', action='store_true', help='fail for pending M sequences')
    args = parser.parse_args()
    if bool(args.vesta) != bool(args.lab) or args.icons and not args.lab:
        parser.error('supply --vesta and --lab together for execution')
    if len(set(args.mode)) != len(args.mode):
        parser.error('duplicate port mode')
    if not __debug__:
        parser.error('Python assertions must be enabled')
    if args.report.exists():
        parser.error('choose a new report path')
    sgp22 = {} if args.strict_sgp23 else SGP22_CHECKS
    rows, expressions = load_tables()
    inventory = plan(rows)
    effective = None
    if args.options:
        try:
            effective = resolve_options(args.options, expressions)
        except (ValueError, OSError) as exc:
            parser.error(str(exc))
    build, results, curves, batch_failed = '-', {}, {}, False
    if args.vesta:
        args.vesta = args.vesta.resolve(strict=True)
        args.lab = args.lab.resolve(strict=True)
        build = fingerprint(args.vesta)
        results, curves, batch_failed = exercise(args, inventory, sgp22)
        if fingerprint(args.vesta) != build:
            raise RuntimeError('Vesta binary changed during execution')
    with args.report.open('x', encoding='utf-8', newline='') as output:
        missing, unresolved = report(output, build, args.mode, results, inventory, curves, effective, sgp22=sgp22)
    if sgp22 and args.vesta:
        selected = [key for key in sgp22 if key[0] in args.mode]
        verified = sum(results.get(key) == 'PASS' for key in selected)
        print(f'SGP.22 v3.1 conflict checks passed {verified}/{len(selected)}', file=sys.stderr)
        if verified != len(selected):
            return 1
    failed = batch_failed or any(status != 'PASS' for status in results.values())
    return int(failed or unresolved > 0 or (args.require_mandatory and missing > 0))


if __name__ == '__main__':
    sys.exit(main())
