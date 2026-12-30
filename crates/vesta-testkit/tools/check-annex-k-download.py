#!/usr/bin/env python3
"""Run Annex K installation matrices through ES9+ HTTPS and the software USB/IP CCID reader."""
import argparse
import csv
import hashlib
import itertools
import json
import runpy
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import tempfile
from base64 import b64encode
from contextlib import contextmanager
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from tca_file_traces import FIXTURES, TCA_FILE_TRACES, sequences, trace_steps

from lab_card import init_command

TOOLS = Path(__file__).resolve().parent
CASES = TOOLS.parents[2] / 'docs/design/annex-k-installation.tsv'
EID = '89049032123451234512345678901235'
ICCID = bytes.fromhex('98109909002143658739')
ISDP = bytes.fromhex('a0000005591010ffffffff8900001000')
LOOPBACK = '127.0.0.1'
REGISTRY_CASES = {f'8.2.7.{n}': n for n in (1, 2, 3, 5, 6, 8, 9, 10, 11, 14, 16, 17)}
REGISTRY_CASES['8.2.2.4'] = 1
DOMAIN_CASES = {f'8.2.6.{n}': n for n in (1, 2, 4, 5, 8, 12, 13, 14, 17, 18, 22)}
PIN_TRACES = {f'8.2.5.{n}': f'pin-{n}.apdus' for n in (3, 5, 6, 8, 10, 11, 12, 13, 14, 15)}


def read_exact(conn, length):
    value = bytearray()
    while len(value) < length:
        chunk = conn.recv(length - len(value))
        if not chunk:
            raise EOFError('USB/IP exporter disconnected')
        value.extend(chunk)
    return bytes(value)


def open_usbip(conn):
    conn.settimeout(20)
    conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    conn.sendall(struct.pack('!HHI32s', 0x111, 0x8003, 0, b'1-1'))
    assert read_exact(conn, 8) == struct.pack('!HHI', 0x111, 3, 0)
    device = read_exact(conn, 312)
    bus, number = struct.unpack_from('!II', device, 288)
    device_id = (bus << 16) | number
    transfers = itertools.count(1)
    commands = itertools.count()

    def submit(direction, endpoint, length, setup=bytes(8), data=b''):
        seq = next(transfers)
        conn.sendall(struct.pack('!10I8s', 1, seq, device_id, direction, endpoint, 0, length,
                                 0, 0, 0, setup) + data)
        fields = struct.unpack('!12I', read_exact(conn, 48))
        assert (fields[0], fields[1], fields[5]) == (3, seq, 0)
        assert fields[6] <= length
        return read_exact(conn, fields[6]) if direction else b''

    submit(0, 0, 0, bytes.fromhex('0009010000000000'))

    def ccid(operation, payload, *, status_error=(0, 0)):
        seq = next(commands) % 256
        frame = struct.pack('<BIBB3x', operation, len(payload), 0, seq) + payload
        submit(0, 1, len(frame), data=frame)
        while True:
            packet = submit(1, 2, 4096)
            tag, length, slot, response_seq, status, error, _ = struct.unpack('<BIBBBBB', packet[:10])
            expected_tag = 0x83 if operation == 0x6b else 0x80
            assert (tag, slot, response_seq, length) == (expected_tag, 0, seq, len(packet) - 10)
            if status & 0xC0 == 0x80:
                continue
            assert (status, error) == status_error, (status, error)
            return packet[10:]

    return submit, ccid


def open_reader(conn):
    _, ccid = open_usbip(conn)
    return apdu_reader(ccid)


def apdu_reader(ccid):
    assert ccid(0x62, b'')

    def send(apdu, expected=0x9000):
        reply = ccid(0x6f, apdu)
        data = bytearray(reply[:-2])
        while reply[-2] == 0x61:
            channel = apdu[0] & (0x4f if apdu[0] & 0x40 else 3)
            reply = ccid(0x6f, bytes([channel, 0xc0, 0, 0, reply[-1]]))
            data.extend(reply[:-2])
        if expected is None:
            return bytes(data) + reply[-2:]
        accepted = (expected,) if isinstance(expected, int) else expected
        assert int.from_bytes(reply[-2:], 'big') in accepted, (apdu[:4].hex(), reply[-2:].hex())
        return bytes(data)

    send.power_on = lambda: ccid(0x62, b'')
    return send


def free_port():
    with socket.socket() as conn:
        conn.bind((LOOPBACK, 0))
        return conn.getsockname()[1]


@contextmanager
def card_reader(vesta, db, lab, linux, address='localhost'):
    port = free_port()
    trust = ['--trusted-ci'] if address is None else ['--smdp-address', address]
    with subprocess.Popen([vesta, 'serve', db, '--listen-address', f'{LOOPBACK}:{port}',
                           '--identity-dir', lab / 'identity', *trust],
                          stdout=subprocess.DEVNULL) as proc:
        try:
            linux['wait_for_listener'](proc, port, 15, 'software card')
            with socket.create_connection((LOOPBACK, port)) as conn:
                yield open_reader(conn)
        finally:
            proc.terminate()


def check_receipt(raw, row, rpm, signer, binding_oid):
    from pySim.esim import saip

    field, tlv = rpm['field'], rpm['tlv']
    body, extra = field(raw, 0xbf37)
    assert not extra
    data, tail = field(body, 0xbf27)
    signature, extra = field(tail, 0x5f37)
    assert len(signature) == 64 and not extra
    r = int.from_bytes(signature[:32], 'big')
    s = int.from_bytes(signature[32:], 'big')
    signer.verify(utils.encode_dss_signature(r, s), body[:-len(tail)], ec.ECDSA(hashes.SHA256()))
    transaction, data = field(data, 0x80)
    metadata, data = field(data, 0xbf2f)
    # Each fresh card receives the same Annex K ICCID. Every expected rejection
    # occurs in LoadProfileElements, after StoreMetadata supplied this identity.
    expected_metadata = b''.join((
        tlv(0x80, bytes([1])), tlv(0x81, bytes([7, 0x80])), tlv(0x0c, b'localhost'),
        tlv(0x5a, ICCID),
    ))
    assert metadata == expected_metadata
    oid, data = field(data, 6)
    assert oid == binding_oid
    outcome, extra = field(data, 0xa2)
    assert not extra and outcome == bytes.fromhex(row['verified_result_der'])
    result = rpm['asn1_v3'].decode('ProfileInstallationResult', raw)
    kind, details = result['profileInstallationResultData']['finalResult']
    expected_ppi = {'peStatus': json.loads(row['pe_statuses'])}
    statuses = saip.asn1.decode('EUICCResponse', details['ppiResponse'])['peStatus']
    # SAIP §8.11 reserves ok for the end of successful installation.
    assert statuses and all(status['status'] != 0 for status in statuses[:-1])
    if row['expected_installation'] == 'reject':
        assert kind == 'errorResult'
        final_status = statuses[-1]['status']
        assert final_status != 0
        # SGP.22 Table 4b maps interpreter errors during LoadProfileElements.
        assert details['bppCommandId'] == 5
        assert details['errorReason'] == (10 if final_status == 4 else 12)
        expected_ppi['profileInstallationAborted'] = None
    else:
        assert row['expected_installation'] == 'accept' and kind == 'successResult'
        assert statuses[-1]['status'] == 0 and 'identification' not in statuses[-1]
    assert details['ppiResponse'] == saip.asn1.encode('EUICCResponse', expected_ppi)
    return transaction.hex().upper(), tlv(0xbf2f, metadata)


def deliver(raw, port, tls, transaction, log, exchange):
    notification = json.dumps({'pendingNotification': b64encode(raw).decode('ascii')}).encode()
    request = dict(url='https://localhost/gsma/rsp2/es9plus/handleNotification',
                   headers=['Content-Type: application/json', 'X-Admin-Protocol: gsma/rsp/v2.2.0'],
                   tx=notification.hex())
    reply = exchange(request, 'localhost', tls, port, loopback=True)
    assert reply['rcode'] == 204 and not reply['rx']
    assert f'Closed SM-DP+ session {transaction}' in log.read_text()


def check_steps(send, case, steps):
    for number, (command, response) in enumerate(steps, 1):
        expected = bytes.fromhex(response)
        actual = send(bytes.fromhex(command), int.from_bytes(expected[-2:], 'big'))
        assert actual == expected[:-2], (case, number)
    return len(steps)


def check_case(row, args, work, port, log, linux, rpm, download, exchange):
    case = row['case']
    upp = (args.lab / 'smdpp-data/upp' / row['fixture']).read_bytes()
    assert hashlib.sha256(upp).hexdigest() == row['upp_sha256']
    ca = args.lab / 'smdpp-data/certs/DPtls/CERT_S_SM_DP_TLS_NIST.pem'
    signer = x509.load_der_x509_certificate((args.lab / 'identity/euicc.der').read_bytes()).public_key()
    db = work / (case + '.db')
    binding = x509.load_der_x509_certificate((args.lab / 'identity/dppb.der').read_bytes())
    san = binding.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    names, rest = rpm['field'](san.public_bytes(), 0x30)
    binding_oid, extra = rpm['field'](names, 0x88)
    assert not rest and not extra
    file_count = 0
    pin_count = 0
    registry_count = 0
    rfm_count = 0
    auth_count = 0
    domain_count = 0
    accepted = row['expected_installation'] == 'accept'
    subprocess.run(init_command(args.vesta, db, EID), check=True, stdout=subprocess.DEVNULL)
    with card_reader(args.vesta, db, args.lab, linux) as send:
        if case in ('8.2.7.16', '8.2.7.17'):
            send(bytes.fromhex('801000000408000020'))
        send(bytes.fromhex('80aa000005a903830187'))
        store = rpm['select_isdr'](send)
        raw = download(f'{LOOPBACK}:{port}', ca, matching_id=Path(row['fixture']).stem,
                       store=store, smdp_address='localhost')
        transaction, metadata = check_receipt(raw, row, rpm, signer, binding_oid)
        tlv = rpm['tlv']
        # The only pending event is the installation. Repeated reads preserve it.
        retrieve = tlv(0xbf2b, b'')
        queued = tlv(0xbf2b, tlv(0xa0, raw))
        assert store(retrieve) == queued
    # After a card process restart the LPA uses ListNotification and the sequence
    # number to recover the same signed result before forwarding it to the server.
    with card_reader(args.vesta, db, args.lab, linux) as send:
        store = rpm['select_isdr'](send)
        list_installs = tlv(0xbf28, tlv(0x81, bytes([7, 0x80])))
        assert store(list_installs) == tlv(0xbf28, tlv(0xa0, metadata))
        by_sequence = rpm['asn1_v3'].encode('RetrieveNotificationsListRequest',
                                            {'searchCriteria': ('seqNumber', 1)})
        recovered = store(by_sequence)
        assert recovered == queued
        entries, extra = rpm['field'](recovered, 0xbf2b)
        pending, tail = rpm['field'](entries, 0xa0)
        assert not extra and not tail
        deliver(pending, port, ssl.create_default_context(cafile=str(ca)), transaction, log, exchange)
        assert store(retrieve) == queued
        remove = tlv(0xbf30, tlv(0x80, bytes([1])))
        assert store(remove) == tlv(0xbf30, tlv(0x80, bytes([0])))
        assert store(retrieve) == tlv(0xbf2b, tlv(0xa0, b''))
        assert store(remove) == tlv(0xbf30, tlv(0x80, bytes([1])))
    # Reopen the existing card database in a new process before checking ES10c.
    with card_reader(args.vesta, db, args.lab, linux) as send:
        if case in ('8.2.7.16', '8.2.7.17'):
            send(bytes.fromhex('801000000408000020'))
        store = rpm['select_isdr'](send)
        assert store(list_installs) == tlv(0xbf28, tlv(0xa0, b''))
        directory = tlv(0xbf2d, tlv(0x5c, bytes.fromhex('5a4f9f7095')))

        def expect_directory(state):
            fields = tlv(0x5a, ICCID) + tlv(0x4f, ISDP)
            fields += tlv(0x9f70, bytes([state])) + tlv(0x95, bytes([2]))
            entry = tlv(0xe3, fields) if accepted else b''
            assert store(directory) == tlv(0xbf2d, tlv(0xa0, entry))

        expect_directory(0)
        enable = tlv(0xbf31, tlv(0xa0, tlv(0x5a, ICCID)) + tlv(0x81, bytes(1)))
        assert store(enable) == tlv(0xbf31, tlv(0x80, bytes([0 if accepted else 1])))
        expect_directory(1)
        key = f"{case}-v{3 if args.v3 or args.csim_controls else 2}"
        if accepted and key in TCA_FILE_TRACES:
            file_count = sum(check_steps(send, case, group) for group in sequences(key))
        auth_case = int(case.split('.')[-1]) if case.startswith('8.2.4.') else None
        if accepted and auth_case:
            auth_trace = FIXTURES / f'aka-{auth_case}.apdus'
            auth_count = check_steps(send, case, trace_steps(auth_trace))
        if case in PIN_TRACES:
            pin_count = check_steps(send, case, trace_steps(FIXTURES / PIN_TRACES[case]))
        elif (case in ('8.2.5.1', '8.2.5.2', '8.2.5.4', '8.2.5.7') or case in REGISTRY_CASES
              or case.startswith('8.2.8.') or case in DOMAIN_CASES):
            count = 0

            def exchange_commands(commands, protocol, *, reset=False):
                nonlocal count
                assert protocol == 'T=1' and not reset
                replies = [send(bytes.fromhex(command), expected=None) for command in commands]
                count += len(replies)
                return replies

            controlled = runpy.run_path(str(TOOLS / 'check-controlled.py'))
            if case in REGISTRY_CASES:
                controlled['check_tca_application'](REGISTRY_CASES[case], 'install', exchange_commands)
                registry_count = count
            elif case.startswith('8.2.8.'):
                controlled['check_tca_rfm'](int(case.split('.')[-1]), 'install', exchange_commands)
                rfm_count = count
            elif case == '8.2.6.12':
                controlled['check_tca_recognition']('T=1', exchange_commands)
                domain_count = count
            elif case in ('8.2.6.5', '8.2.6.14'):
                objects = controlled['tca_administration_objects'](key, upp)
                for counter, obj in enumerate(objects, 1):
                    controlled['check_tca_administration_object'](obj, counter, 'T=1', exchange_commands)
                domain_count = count
            elif case in DOMAIN_CASES:
                controlled['check_tca_domain'](DOMAIN_CASES[case], 'install', exchange_commands)
                domain_count = count
            else:
                controlled['check_tca_pin_rfm'](int(case.split('.')[-1]), exchange_commands)
                pin_count = count
    if accepted and auth_case in (5, 7, 8, 13, 14, 15, 20):
        with card_reader(args.vesta, db, args.lab, linux) as send:
            if auth_case in (5, 7, 8):
                auth_trace = FIXTURES / f'aka-{auth_case}-reopen.apdus'
            auth_count += check_steps(send, case, trace_steps(auth_trace))
            if auth_case == 8:
                store = rpm['select_isdr'](send)
                disable = tlv(0xbf32, tlv(0xa0, tlv(0x5a, ICCID)) + tlv(0x81, bytes(1)))
                assert store(disable) == tlv(0xbf32, tlv(0x80, bytes(1)))
                assert store(enable) == tlv(0xbf31, tlv(0x80, bytes(1)))
                auth_count += check_steps(send, case, trace_steps(FIXTURES / 'aka-8-reenable.apdus'))
    if case == '8.2.5.14':
        # TCA §8.2.5.14 step 9 reinitialises the eUICC after ENABLE PIN.
        with card_reader(args.vesta, db, args.lab, linux) as send:
            pin_count += check_steps(send, case, trace_steps(FIXTURES / 'pin-14-reopen.apdus'))
    with sqlite3.connect(db) as conn:
        rows = conn.execute('SELECT upp, class FROM profiles').fetchall()
        assert rows == ([(upp, 2)] if accepted else [])
    outcome = row['expected_installation']
    mismatch = row.get('procedure_installation', outcome) != outcome
    label = 'PROCEDURE-MISMATCH' if mismatch else 'PASS'
    print(label, case, outcome, row['upp_sha256'], file_count, pin_count, registry_count, rfm_count,
          auth_count, domain_count, flush=True)
    return mismatch


def read_cases(manifest, *, require_procedure):
    required = {'case', 'fixture', 'upp_sha256', 'expected_installation',
                'verified_result_der', 'pe_statuses'}
    if require_procedure:
        required.add('procedure_installation')
    with manifest.open() as source:
        reader = csv.DictReader(source, delimiter=chr(9))
        fields = reader.fieldnames or []
        if not required.issubset(fields) or len(fields) != len(set(fields)):
            raise ValueError(f'{manifest}: missing or duplicate column')
        rows = list(reader)
    if not rows:
        raise ValueError(f'{manifest}: empty matrix')
    cases = set()
    for line, row in enumerate(rows, 2):
        if None in row or any(not row[key] for key in required):
            raise ValueError(f'{manifest}:{line}: incomplete or oversized row')
        if row['case'] in cases:
            raise ValueError(f"{manifest}:{line}: duplicate case {row['case']}")
        cases.add(row['case'])
        for key in ('expected_installation', 'procedure_installation'):
            if key in row and row[key] not in ('accept', 'reject'):
                raise ValueError(f'{manifest}:{line}: invalid {key}')
    return rows


def main():
    if not __debug__:
        raise RuntimeError('enable Python assertions for conformance checks')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lab', type=Path, required=True, help='prepared laboratory directory')
    parser.add_argument('--vesta', type=Path, required=True, help='software card executable')
    parser.add_argument('--smdpp', type=Path, required=True, help='independent pySim osmo-smdpp.py')
    parser.add_argument('--case', action='append', help='limit the run to these Annex K numbers')
    parser.add_argument('--require-procedure', action='store_true',
                        help='exit nonzero if an installation outcome differs from the published procedure')
    matrix = parser.add_mutually_exclusive_group()
    matrix.add_argument('--v3', action='store_true', help='run the listed additional-version v3 orders')
    matrix.add_argument('--csim-controls', action='store_true', help='run the four v3 CSIM orders with distinct PE identifiers')
    matrix.add_argument('--services', action='store_true', help='run derived Profile Header service orders')
    matrix.add_argument('--derived', action='store_true', help='run the separately listed derived v2 orders')
    args = parser.parse_args()
    args.lab, args.vesta, args.smdpp = (p.resolve(strict=True) for p in (args.lab, args.vesta, args.smdpp))
    sys.path.insert(0, str(args.smdpp.parent))
    linux = runpy.run_path(str(TOOLS / 'check-linux.py'))
    rpm = runpy.run_path(str(TOOLS / 'check-rpm.py'))
    download = runpy.run_path(str(TOOLS / 'check-pcmp.py'))['download']
    exchange = runpy.run_path(str(TOOLS / 'lpac-https.py'))['exchange']
    manifest = CASES.with_name('annex-k-derived.tsv') if args.derived else CASES
    if args.services:
        manifest = CASES.with_name('tca-header-services.tsv')
    if args.v3:
        manifest = CASES.with_name('annex-k-v3.tsv')
    if args.csim_controls:
        manifest = CASES.with_name('annex-k-csim-controls.tsv')
    rows = read_cases(manifest, require_procedure=args.v3)
    if args.case:
        selected = set(args.case)
        rows = [row for row in rows if row['case'] in selected]
        if {row['case'] for row in rows} != selected:
            parser.error('unknown Annex K case')
    with args.vesta.open('rb') as binary:
        print('Host SHA256', hashlib.file_digest(binary, 'sha256').hexdigest(), flush=True)
    with tempfile.TemporaryDirectory(prefix='vesta-annex-k-download-') as directory:
        work = Path(directory)
        data = work / 'smdpp-data'
        data.mkdir()
        for name in ('certs', 'upp'):
            (data / name).symlink_to(args.lab / 'smdpp-data' / name)
        port = free_port()
        log = work / 'peer.log'
        mismatches = 0
        with linux['local_smdpp'](args.smdpp, work, port, log, address='localhost'):
            for row in rows:
                try:
                    mismatches += check_case(row, args, work, port, log, linux, rpm, download, exchange)
                except Exception as error:
                    raise RuntimeError(f"Annex K {row['case']} failed") from error
    description = 'Annex K inputs'
    if args.services:
        description = 'derived Profile Header inputs'
    elif args.csim_controls:
        description = 'derived v3 CSIM controls'
    summary = f'Verified {len(rows)} {description}'
    if 'procedure_installation' in rows[0]:
        summary += f' ({mismatches} procedure mismatches)'
    print(summary)
    return int(args.require_procedure and mismatches != 0)


if __name__ == '__main__':
    sys.exit(main())
