#!/usr/bin/env python3
"""Plan SGP.23-1 sequences by port, optionally exercising a frozen Vesta binary over USB/IP."""
import argparse
from collections import Counter, defaultdict
import csv
import hashlib
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import traceback

TOOLS = Path(__file__).resolve().parent
TABLES = runpy.run_path(str(TOOLS / 'check-sgp23-applicability.py'))
MODES = TABLES['MODES']
DESIGN = TABLES['DESIGN']


def numbers(value, last):
    if value == '-':
        return set()
    items = list(map(int, value.split(',')))
    if len(set(items)) != len(items) or not all(1 <= n <= last for n in items):
        raise ValueError(f'Invalid sequence list {value} for 1..{last}')
    return set(items)


def plan():
    """Expand Table 5, retaining unknown conditions and non-executable procedures."""
    spec = (TOOLS.parent / 'fixtures/standards/SGP.23-1-v3.1.3.md').read_text(encoding='utf-8')
    rules = defaultdict(list)
    for case, scope, _, *ports in TABLES['expected_rows'](spec):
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


def report(output, build, modes, results, inventory, curves=None):
    writer = csv.writer(output, delimiter='\t', lineterminator='\n')
    writer.writerow(['sha256', 'mode', 'sequence', 'applicability', 'result', 'download_curves'])
    missing = 0
    for mode in modes:
        counts = Counter()
        for sequence, (ports, exclusion) in inventory.items():
            condition = ports[MODES.index(mode)]
            status = exclusion or ('N/A' if condition == 'N/A' else results.get((mode, sequence), 'NOT_RUN'))
            counts[status] += 1
            missing += status == 'NOT_RUN' and condition == 'M'
            tested = (curves or {}).get((mode, sequence), [])
            writer.writerow([build, mode, sequence, condition, status, ','.join(tested)])
        print(mode, dict(counts), file=sys.stderr)
    print(f'{missing} mandatory sequences pending across selected modes', file=sys.stderr)
    return missing


def exercise(args, inventory):
    from sgp23_sequences import checks, download_suite, execute
    results = {}
    curves = defaultdict(list)
    batch_failed = False
    for mode in args.mode:
        for sequence in checks(mode):
            ports, exclusion = inventory[sequence]
            if exclusion or ports[MODES.index(mode)] == 'N/A' or (mode, sequence) in results:
                raise ValueError(f'Invalid test assignment {mode} {sequence}')
            try:
                with tempfile.TemporaryDirectory(prefix='vesta-sgp23-') as work:
                    execute(args, mode, sequence, Path(work))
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
                if (exclusion or ports[MODES.index(mode)] == 'N/A' or sequence in completed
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
    parser.add_argument('--icons', type=Path, help='Annex H directory, defaults to generated icons')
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
    inventory = plan()
    build, results, curves, batch_failed = '-', {}, {}, False
    if args.vesta:
        args.vesta = args.vesta.resolve(strict=True)
        args.lab = args.lab.resolve(strict=True)
        build = fingerprint(args.vesta)
        results, curves, batch_failed = exercise(args, inventory)
        if fingerprint(args.vesta) != build:
            raise RuntimeError('Vesta binary changed during execution')
    with args.report.open('x', encoding='utf-8', newline='') as output:
        missing = report(output, build, args.mode, results, inventory, curves)
    failed = batch_failed or any(status != 'PASS' for status in results.values())
    return int(failed or (args.require_mandatory and missing > 0))


if __name__ == '__main__':
    sys.exit(main())
