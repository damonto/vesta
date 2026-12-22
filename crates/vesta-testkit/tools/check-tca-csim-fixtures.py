#!/usr/bin/env python3
"""Rebuild published Consumer profile orders from TCA test specification 3.3.1.2."""
import argparse
import csv
import hashlib
from functools import cache
from io import BytesIO
from pathlib import Path
import re
import runpy
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[3]
REFERENCES = ROOT / 'crates/vesta-testkit/fixtures/standards'
FIXTURES = ROOT / 'crates/vesta-testkit/fixtures/tca'

# TCA §§8.2.4.13–15, 8.2.4.20, v3 test execution tables, in transmission order.
ELEMENTS = (
    'Consumer/Profile-Header-8-v3', 'PE-MF-by-Template-3', 'PE-PUKCodes-1', 'PE-PINCodes-1',
    'PE-CSIM-by-Template-2-v2', 'PE-PINCodes-Local-PIN-1', 'PE-OPT-CSIM-by-Template-2-v2',
    'PE-CDMAParameters-{}', 'PE-SecurityDomain-MNO-SD-1', 'PE-SecurityDomain-SSD-1',
    'PE-RFM-CSIM', 'PE-RFM-2', 'PE-END-1',
)


def encode_element(elements, codec, name):
    member, = [p for p in elements.namelist() if p.endswith('/' + name + '.asn1')]
    value = elements.read(member).decode('utf-8-sig').split('::=', 1)[1].strip()
    # pycrate 0.7.11 requires uppercase hex digits and spaces at these token boundaries.
    value = re.sub(r"'([0-9a-fA-F\s]+)'H", lambda m: "'" + ''.join(m[1].split()).upper() + "'H", value)
    value = re.sub(r'(?m)^(\s*ef-[\w-]+)\{', r'\1 {', value)
    value = re.sub(r'(uiccToolkitApplicationSpecificParametersField)\s*', r'\1 ', value)
    codec.from_asn1(value)
    return codec.to_der()


def rebuild(elements, codec, case, lab, version):
    package = bytearray()
    companion = bytearray()
    ids = []
    for entry in ELEMENTS:
        name = entry.format(2 if case == 20 else 1)
        if version == 2:
            name = name.removesuffix('-v3').removesuffix('-v2')
        raw = encode_element(elements, codec, name)
        package.extend(raw)
        kind, fields = codec.get_val()
        if kind != 'header':
            header, = [v for k, v in fields.items() if k.lower().endswith('-header')]
            ids.append((name, header['identification']))
        if version == 3 and name == 'PE-RFM-2':
            fields['rfm-header']['identification'] = 133
            companion.extend(codec.to_der((kind, fields)))
        else:
            companion.extend(raw)
    stem = f'8.2.4.{case}-v{version}'
    if package != (FIXTURES / (stem + '.der')).read_bytes():
        raise ValueError(f'published elements differ from {stem}')
    orders = lab / 'smdpp-data/upp' if lab else None
    if orders and package != (orders / f'TCA-{stem}.der').read_bytes():
        raise ValueError(f'prepared original differs from {stem}')
    unique_ids = {ident for _, ident in ids}
    changed = companion_hash = '-'
    if version == 2:
        if len(unique_ids) != len(ids):
            raise ValueError(f'unexpected duplicate identifier in {stem}')
    else:
        collisions = [name for name, ident in ids if ident == 132]
        if collisions != ['PE-OPT-CSIM-by-Template-2-v2', 'PE-RFM-2']:
            raise ValueError(f'unexpected PE identifiers in {stem}')
        if len(unique_ids) != len(ids) - 1 or 133 in unique_ids:
            raise ValueError(f'unexpected additional PE identifier collision in {stem}')
        changed, = [i for i, (a, b) in enumerate(zip(package, companion, strict=True)) if a != b]
        companion_hash = hashlib.sha256(companion).hexdigest()
        if orders and companion != (orders / f'TCA-{stem}-unique-id.der').read_bytes():
            raise ValueError(f'prepared companion differs from {stem}')
    print(stem, len(package), hashlib.sha256(package).hexdigest(), changed, companion_hash)


def rebuild_ota(elements, codec, lab, version):
    manifest = 'annex-k-installation.tsv' if version == 2 else 'annex-k-v3.tsv'
    with (ROOT / 'docs/design' / manifest).open() as source:
        rows = {r['case']: r for r in csv.DictReader(source, delimiter=chr(9))}
    cases = (5,) if version == 2 else (5, 14)
    for case in cases:
        # Use the element names in §§8.2.6.5.1 and 8.2.6.14.1. The latter
        # has incorrect section numbers for Header-30-v3 and MNO-SD-8.
        header = 'Consumer/Profile-Header-' + ('1' if case == 5 else '30')
        names = (
            header + ('-v3' if version == 3 else ''), 'MF-by-Generic-File-Management-1',
            'PE-PUKCodes-1', 'PE-PINCodes-1', 'USIM-by-Generic-File-Management-1',
            'PE-PINCodes-Local-PIN-1', 'PE-AKAParameters-1',
            'PE-SecurityDomain-MNO-SD-' + ('5' if case == 5 else '8'),
            'PE-SecurityDomain-SSD-1', 'PE-RFM-1', 'PE-END-1',
        )
        package = b''.join(encode_element(elements, codec, name) for name in names)
        stem = f'8.2.6.{case}-v{version}'
        row = rows[f'8.2.6.{case}']
        digest = hashlib.sha256(package).hexdigest()
        if package != (FIXTURES / (stem + '.der')).read_bytes() or digest != row['upp_sha256']:
            raise ValueError(f'published elements differ from {stem} or its manifest digest')
        if lab and package != (lab / 'smdpp-data/upp' / row['fixture']).read_bytes():
            raise ValueError(f'prepared order differs from {stem}')
        print(stem, len(package), digest)


def compile_schema(source, output):
    subprocess.run(['pycrate_asn1compile.py', '-i', source, '-o', output],
                   check=True, stdout=subprocess.DEVNULL)
    return runpy.run_path(str(output.with_suffix('.py')))['PEDefinitions'].ProfileElement


def check_matrix_cases(tables, version, rows):
    # Use Table 2 for the version column, and the audited Linux configuration for Table 3.
    report = (ROOT / 'docs/design/tca-annex-k.md').read_text()
    conditions = {}
    for condition, excluded in re.findall(r'\| (C\d{3})(×?) (?=\|)', report):
        applies = not excluded
        if conditions.setdefault(condition, applies) != applies:
            raise ValueError(f'inconsistent applicability for {condition}')
    table = tables.split('Table 2 specifies the applicability of each test case to the IUT.', 1)[1]
    table = table.split('Table 2: Applicability of tests', 1)[0]
    entries = re.split(r'^(8\.2\.\d+\.\d+) ', table, flags=re.M)
    expected = set()
    for case, cells in zip(entries[1::2], entries[2::2], strict=True):
        if cells.strip() == 'VOID.':
            continue
        columns = re.findall(r'\b(?:C\d{3}|NA)\b', cells)
        if len(columns) != 7:
            raise ValueError(f'expected seven version columns for {case}')
        condition = columns[2 if version == 2 else 6]
        if condition == 'NA':
            continue
        # The v2 matrix also records both C004 capacity controls.
        if conditions[condition] or (version == 2 and condition == 'C004'):
            expected.add(case)
    actual = {row['case'] for row in rows}
    if len(actual) != len(rows) or actual != expected:
        raise ValueError(f'duplicate or unexpected matrix coverage: missing {sorted(expected - actual)}, '
                         f'extra {sorted(actual - expected)}')


def rebuild_matrix(archive, elements, codec, version, tmp, lab):
    """Read the PE names in transmission order from the published test execution tables."""
    pdf, = [p for p in archive.namelist() if p.endswith('.pdf')]
    source = tmp / 'spec.pdf'
    source.write_bytes(archive.read(pdf))
    text = subprocess.check_output(['gs', '-q', '-dSAFER', '-dBATCH', '-dNOPAUSE',
                                    '-sDEVICE=txtwrite', '-dTextFormat=3', '-sOutputFile=-', source])
    tables = '\n'.join(' '.join(line.split()) for line in text.decode().splitlines())
    member, = [p for p in archive.namelist() if '/Specific_ASN1_definition' in p and p.endswith('.zip')]
    with ZipFile(BytesIO(archive.read(member))) as schemas:
        revision = '2.100' if version == 2 else '3.3.100'
        member, = [p for p in schemas.namelist() if p.endswith(f' V{revision}_with_unknownTag.asn')]
        source = tmp / 'specific.asn'
        source.write_text(schemas.read(member).decode('cp1252' if version == 2 else 'utf-8-sig'),
                          encoding='utf-8')
    specific = compile_schema(source, tmp / 'specific')

    # Section 6.14 requires this PE to use the 2.3.1 module in either package series.
    legacy_source = tmp / 'v2.asn'
    legacy_source.write_text((REFERENCES / 'profile-package-v2.3.1.asn').read_text(encoding='cp1252'),
                             encoding='utf-8')
    legacy = compile_schema(legacy_source, tmp / 'legacy')

    @cache
    def encoded(name):
        if name.startswith('Profile-Header'):
            name = 'Consumer/' + name
        if name == 'DF-CUSTOM-by-Generic-File-Management-4':
            return encode_element(elements, specific, name)
        if name == 'PE-5GS-by-Template-1':
            return encode_element(elements, legacy, name)
        return encode_element(elements, codec, name)

    manifest = 'annex-k-installation.tsv' if version == 2 else 'annex-k-v3.tsv'
    with (ROOT / 'docs/design' / manifest).open() as source:
        rows = list(csv.DictReader(source, delimiter='\t'))
    check_matrix_cases(tables, version, rows)
    for row in rows:
        case = re.escape(row['case'])
        # Two cases repeat subsection number 1 for Initial Conditions.
        section = re.search(rf'^{case}\.1\.? Test execution$(.*?)^{case}\.[12]\.? Initial',
                            tables, re.I | re.M | re.S)
        if section is None:
            raise ValueError(f"missing test execution table for {row['case']}")
        parts = re.split(r'^(?:IoT Minimal )?Profile Package v([23]):$', section[1], flags=re.M)
        table = parts[parts.index(str(version)) + 1]
        # Unknown references appear as "0" in two cases. The explicit PE names remain usable.
        names = []
        for line in table.splitlines():
            if line.startswith('Note:'):
                break
            if not line or line.isdecimal() or line.lower() == 'test pe name reference':
                continue
            entry = re.fullmatch(r'(\S+) (?:\(See Note\) )?(?:6\.14\.[\d.]+|0)', line)
            if entry is None:
                raise ValueError(f"unrecognized table row in {row['case']}: {line}")
            names.append(entry[1])
        package = b''.join(encoded(name) for name in names)
        digest = hashlib.sha256(package).hexdigest()
        if digest != row['upp_sha256']:
            raise ValueError(f"published elements differ from manifest for {row['case']} v{version}")
        if lab and package != (lab / 'smdpp-data/upp' / row['fixture']).read_bytes():
            raise ValueError(f"prepared order differs from {row['fixture']}")
        print(row['case'], len(names), len(package), digest)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lab', type=Path, help='also compare the prepared original and companion orders')
    parser.add_argument('--v2', action='store_true', help='rebuild the original v2 orders')
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--matrix', action='store_true', help='verify all orders in the version manifest (requires Ghostscript)')
    modes.add_argument('--ota', action='store_true', help='verify the OTA administration orders instead of CSIM')
    args = parser.parse_args()
    archive = REFERENCES / 'tca-profile-tests-v3.3.1.2.zip'
    with TemporaryDirectory() as tmp, ZipFile(archive) as outer:
        schema = Path(tmp) / 'saip'
        source = REFERENCES / 'profile-package-v3.3.1.asn'
        codec = compile_schema(source, schema)
        member, = [p for p in outer.namelist() if p.endswith('/ProfileElements_v_3_3_1_2_final.zip')]
        with ZipFile(BytesIO(outer.read(member))) as elements:
            if args.matrix:
                print('case elements bytes original_sha256')
                rebuild_matrix(outer, elements, codec, 2 if args.v2 else 3, Path(tmp), args.lab)
                return
            if args.ota:
                print('case bytes original_sha256')
                rebuild_ota(elements, codec, args.lab, 2 if args.v2 else 3)
                return
            print('case bytes original_sha256 differing_byte_offset companion_sha256')
            for case in (13, 14, 15, 20):
                rebuild(elements, codec, case, args.lab, 2 if args.v2 else 3)


if __name__ == '__main__':
    main()
