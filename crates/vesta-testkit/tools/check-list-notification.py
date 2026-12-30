#!/usr/bin/env python3
"""Verify ES10b notification list, retrieval and removal sequences of SGP.23-1 §§4.2.14–16 and multi-recipient lifecycle notifications (§5.2.8)."""
import argparse
from base64 import b64decode
from contextlib import ExitStack, redirect_stdout
from io import StringIO
import json
from operator import itemgetter
import os
from pathlib import Path
import runpy
import shutil
import ssl
import subprocess
import sys
import tempfile
from zipfile import ZipFile

from osmocom.tlv import bertlv_parse_one_rawtag
from pySim.esim.rsp import asn1_v3
from sgp23 import fetch_refresh, initialize
from sgp23_fixtures import prepare_notification_orders, profile_icon

from lab_card import init_command

TOOLS = Path(__file__).resolve().parent
ADDRESSES = ('testsmdpplus1.example.com', 'testsmdpplus2.example.com')
ICCIDS = ('8929901012345678905', '8929901023456789019')
WIRE_IDS = [bytes.fromhex(s) for s in ('989209012143658709f5', '989209013254769810f9')]
INSTALL, ENABLE, DISABLE, DELETE = 0x80, 0x40, 0x20, 0x10

# The step names describe real operations on a fresh eUICC. Clear acknowledges all
# pending notifications. Remove-PIR acknowledges only the download receipt.
LIST_STEPS = {
    '1': ('all',),
    '2': ('all', 'clear', 'enable'),
    '3': ('all', 'clear', 'enable', 'clear', 'disable'),
    '4': ('all', 'clear', 'enable', 'clear', 'disable', 'clear', 'delete'),
    '5': ('no-install', 'second'),
    '6': ('no-install', 'enable'),
    '7': ('all', 'clear', 'enable', 'clear', 'disable', 'delete'),
    '8': ('all', 'remove-pir', 'enable'),
    '9': ('all', 'clear', 'enable', 'second'),
    '10': (),
    '11': ('other',),
    'rpm1': ('rpm', 'clear', 'remote-enable', 'remove-rpr'),
    'rpm2': ('rpm-other', 'clear', 'remote-enable'),
}


# Retrieval by sequence number (1–10) shares its initial conditions with removal.
# Retrieval by event (11–20) shares them with the local list cases (1–10).
REMOVE_STEPS = {str(n): LIST_STEPS[str(n)] for n in range(1, 10)}
REMOVE_STEPS['10'] = ('no-install',)
RETRIEVE_STEPS = {
    **REMOVE_STEPS,
    **{str(n + 10): LIST_STEPS[str(n)] for n in range(1, 11)},
    '21': LIST_STEPS['11'], '22': LIST_STEPS['11'],
}
STEPS = {'list': LIST_STEPS, 'retrieve': RETRIEVE_STEPS, 'remove': REMOVE_STEPS}
LOCAL_MASKS = (0xf0, None, 0, INSTALL, ENABLE, DISABLE, DELETE, 0xc0, 0x30, 0x60)


def bit_string(mask):
    if not mask:
        return b'', 0
    return bytes([mask]), 9 - (mask & -mask).bit_length()


def exchange(store, name, fields, response):
    return asn1_v3.decode(response, store(asn1_v3.encode(name, fields)))


def lpac_result(command, status, output):
    rows = [msg['payload'] for line in output.splitlines() if (msg := json.loads(line))['type'] == 'lpa']
    if status or len(rows) != 1 or rows[0]['code']:
        raise RuntimeError(f'lpac {command[:2]} failed: {rows}')
    return rows[0]['data']


def lpac(args, *command):
    result = subprocess.run([args.lpac, *command], text=True, stdout=subprocess.PIPE,
                            env=dict(os.environ, LPAC_APDU='pcsc'))
    return lpac_result(command, result.returncode, result.stdout)


def download(args, address, matching_id):
    transport = runpy.run_path(str(TOOLS / 'lpac-https.py'))
    port = args.dp_port + ADDRESSES.index(address)
    context = ssl.create_default_context(cafile=args.ca)
    transactions = []

    def forward(packet):
        response = transport['exchange'](packet, address, context, port, loopback=True)
        if packet['url'].endswith('/getBoundProfilePackage'):
            request = json.loads(bytes.fromhex(packet['tx']))
            transactions.append(bytes.fromhex(request['transactionId']))
        return response

    command = ['profile', 'download', '-s', address, '-m', matching_id]
    with redirect_stdout(StringIO()) as output:
        status = transport['run_client']([args.lpac, *command], forward)
    receipt = lpac_result(command, status, output.getvalue())
    transaction, = transactions
    return receipt['seqNumber'], transaction


def initialize_card(open_card):
    check_empty_card(open_card(initialize=initialize))


def check_empty_card(store):
    assert exchange(store, 'ProfileInfoListRequest', {}, 'ProfileInfoListResponse') == ('profileInfoListOk', [])
    assert exchange(store, 'ListNotificationRequest', {}, 'ListNotificationResponse') == ('notificationMetadataList', [])


def signed_metadata(open_card, expected):
    store = open_card()
    choice, entries = exchange(store, 'RetrieveNotificationsListRequest', {}, 'RetrieveNotificationsListResponse')
    assert choice == 'notificationList' and len(entries) == len(expected), (choice, len(entries), expected)
    observed = []
    for choice, entry in entries:
        if choice == 'profileInstallationResult':
            pir = entry['profileInstallationResultData']
            assert pir['finalResult'][0] == 'successResult'
            observed.append(('pir', pir['notificationMetadata']))
        elif choice == 'loadRpmPackageResultSigned':
            observed.append(('rpr', entry['loadRpmPackageResultDataSigned']['notificationMetadata']))
        else:
            assert choice == 'otherSignedNotification'
            observed.append(('osn', entry['tbsOtherNotification']))
    # These setup steps generate notifications in a known chronological order.
    # An ES10b response can enumerate the resulting sequence numbers in any order.
    observed.sort(key=lambda pair: pair[1]['seqNumber'])
    result = []
    for (actual_kind, meta), (kind, operation, address, iccid) in zip(observed, expected, strict=True):
        assert actual_kind == kind, (actual_kind, kind)
        wanted = {'seqNumber': meta['seqNumber'], 'profileManagementOperation': bit_string(operation),
                  'notificationAddress': address}
        if iccid:
            wanted['iccid'] = iccid
        assert meta == wanted, (meta, expected)
        result.append(meta)
    numbers = [m['seqNumber'] for m in result]
    assert len(numbers) == len(set(numbers)), numbers
    return result


def remote_enable(open_card, args, address):
    from sgp23_rpm_package import signed_switch

    def start(connection, send):
        nonlocal terminal
        initialize(connection, send)
        terminal = send
    terminal = None
    store = open_card(initialize=start)
    receipt, le = signed_switch(store, args.lab, address, [('enable', WIRE_IDS[0])])
    fetch_refresh(terminal, le, 4)
    # Terminal executes REFRESH in UICC Reset mode. The next initialization
    # reconnects with SCARD_RESET_CARD while the switch is pending.
    del store, terminal
    open_card(initialize=initialize)
    return receipt


def setup_card(open_card, args, steps):
    def install(step, address):
        return download(args, address, 'VESTA-NOTIF-' + step.upper())

    def remove(number):
        lpac(args, 'notification', 'remove', str(number))

    def change(step):
        lpac(args, 'profile', step, ICCIDS[0], *([] if step == 'delete' else ['0']))

    initialize_card(open_card)
    return prepare_notifications(open_card, steps, install, remove, change,
                                 lambda: remote_enable(open_card, args, ADDRESSES[0]))


def prepare_notifications(open_card, steps, install, remove, change, remote=None):
    installs = {}
    expected = []
    for step in steps:
        if step in ('clear', 'remove-pir', 'remove-rpr'):
            metadata = signed_metadata(open_card, expected)
            for item, meta in zip(expected[:], metadata, strict=True):
                if step == 'clear' or step == 'remove-' + item[0]:
                    remove(meta['seqNumber'])
                    expected.remove(item)
        elif step in ('all', 'no-install', 'other', 'second', 'rpm', 'rpm-other'):
            index = int(step == 'second')
            address, iccid = ADDRESSES[index], WIRE_IDS[index]
            number, transaction = install(step, address)
            installs[number] = transaction
            expected.append(('pir', INSTALL, address, iccid))
            if step in ('all', 'other'):
                expected.append(('osn', INSTALL, ADDRESSES[int(step == 'other')], iccid))
            stored = signed_metadata(open_card, expected)
            assert any(m['seqNumber'] == number and m['iccid'] == iccid
                       and e[0] == 'pir' for e, m in zip(expected, stored, strict=True))
        elif step == 'remote-enable':
            receipt = remote()
            expected.extend([('rpr', 1, ADDRESSES[0], None),
                             ('osn', 8, ADDRESSES[int('rpm-other' in steps)], WIRE_IDS[0])])
            assert signed_metadata(open_card, expected)[0] == receipt
        else:
            event = {'enable': ENABLE, 'disable': DISABLE, 'delete': DELETE}[step]
            change(step)
            expected.append(('osn', event, ADDRESSES[0], WIRE_IDS[0]))
    return expected, signed_metadata(open_card, expected), installs


def check_list_response(response, expected):
    choice, entries = response
    assert choice == 'notificationMetadataList', response
    by_sequence = itemgetter('seqNumber')
    assert sorted(entries, key=by_sequence) == sorted(expected, key=by_sequence), (entries, expected)


def list_notifications(store, sequence, expected, metadata):
    # Annex D labels LIST_NOTIF_DISABLE as delete; step 6 of the Disable
    # sequence requires notificationLocalDisable. Exercise both individually.
    masks = (*LOCAL_MASKS, 0x70 if sequence == '4' else 0xe0)
    if sequence == 'rpm1':
        masks = (0x0f, None, 8, 4, 2, 6, 12, 10)
    elif sequence == 'rpm2':
        masks = (0x0f, None, 8, 9, 5, 3, 7, 13, 11, 6)
    for mask in masks:
        request = {} if mask is None else {'profileManagementOperation': bit_string(mask)}
        actual = exchange(store, 'ListNotificationRequest', request, 'ListNotificationResponse')
        selected = [m for e, m in zip(expected, metadata, strict=True) if mask is None or mask & e[1]]
        if mask == 0 and actual == ('listNotificationsResultError', 127):
            continue  # Explicitly empty ListNotification filter (§5.7.9).
        check_list_response(actual, selected)
    name = f'2/{sequence[-1].zfill(2)}' if sequence.startswith('rpm') else f'1/{sequence.zfill(2)}'
    print(f'4.2.14.2.{name}: {len(masks)} filters verified against {len(metadata)} signed entries', flush=True)


def list_local(store, expected):
    result = exchange(store, 'ListNotificationRequest', {'profileManagementOperation': bit_string(0xf0)},
                      'ListNotificationResponse')
    check_list_response(result, expected)


def check_installation_result(store, raw, data, meta, transaction):
    assert data['transactionId'] == transaction and data['notificationMetadata'] == meta
    result, success = data['finalResult']
    assert result == 'successResult'
    # Annex D SIMA_RESULT_OK, one PEStatus with status ok.
    assert success['ppiResponse'] == bytes.fromhex('3007a0053003800100')
    listing = exchange(store, 'ProfileInfoListRequest',
                       {'searchCriteria': ('iccid', meta['iccid']), 'tagList': b'\x4f'}, 'ProfileInfoListResponse')
    assert listing == ('profileInfoListOk', [{'isdpAid': success['aid']}]), listing
    # asn1tools renders OIDs with a multibyte first subidentifier as
    # 26.39.*. Verify the published DPpb OID 2.999.10 or 2.999.12 in DER.
    _, _, pir_fields, _ = bertlv_parse_one_rawtag(raw)
    _, _, fields, _ = bertlv_parse_one_rawtag(pir_fields)
    for tag in (0x80, 0xbf2f, 6):
        observed, _, value, fields = bertlv_parse_one_rawtag(fields)
        assert observed == tag
    assert value == bytes.fromhex('88370a' if meta['notificationAddress'] == ADDRESSES[0] else '88370c')


def retrieve_envelopes(store, criteria=None):
    request = {} if criteria is None else {'searchCriteria': criteria}
    response = store(asn1_v3.encode('RetrieveNotificationsListRequest', request))
    tag, _, body, rest = bertlv_parse_one_rawtag(response)
    assert tag == 0xbf2b and not rest
    tag, _, payload, rest = bertlv_parse_one_rawtag(body)
    assert tag == 0xa0 and not rest
    received = []
    while payload:
        _, _, _, remaining = bertlv_parse_one_rawtag(payload)
        size = len(payload) - len(remaining)
        assert size > 0
        received.append(payload[:size])
        payload = remaining
    return received


def retrieve_notifications(open_card, args, sequence, expected, metadata, installs):
    # Compare every complete signed envelope on the wire to its validated lpac
    # dump. This also catches a list that returns the correct metadata but an
    # incorrect signature, certificate, transaction, or installation outcome.
    output = subprocess.check_output([args.lpac, 'notification', 'dump', '-a'], text=True,
                                     env=dict(os.environ, LPAC_APDU='pcsc'))
    dumps = [obj for line in output.splitlines() if (obj := json.loads(line))['type'] == 'notification']
    dumps.sort(key=itemgetter('seqNumber'))
    envelopes = []
    for meta, dump in zip(metadata, dumps, strict=True):
        number = meta['seqNumber']
        assert dump['eid'] == '89049032123451234512345678901235'
        assert dump['seqNumber'] == number and dump['notificationAddress'] == meta['notificationAddress']
        envelopes.append(b64decode(dump['pendingNotification'], validate=True))
    verify_retrieval(open_card(), args.lab / 'identity', sequence, expected, metadata, installs, envelopes)


def verify_retrieval(store, identity, sequence, expected, metadata, installs, envelopes):
    verify = runpy.run_path(str(TOOLS / 'check-controlled.py'))['verify_signed_notification']
    for spec, meta, raw in zip(expected, metadata, envelopes, strict=True):
        pir = spec[0] == 'pir'
        verify(raw, identity, pir)
        choice, entry = asn1_v3.decode('PendingNotification', raw)
        if pir:
            assert choice == 'profileInstallationResult'
            check_installation_result(store, raw, entry['profileInstallationResultData'], meta, installs[meta['seqNumber']])
        else:
            assert choice == 'otherSignedNotification' and entry['tbsOtherNotification'] == meta

    def retrieve(criteria, selected):
        assert sorted(retrieve_envelopes(store, criteria)) == sorted(selected), (sequence, criteria)

    if sequence <= 10 or sequence == 21:
        list_local(store, metadata)
        indices = range(len(metadata))
        if sequence in (1, 9):
            indices = reversed(indices)
        for index in indices:
            retrieve(('seqNumber', metadata[index]['seqNumber']), [envelopes[index]])
        if sequence == 10:
            retrieve(('seqNumber', metadata[0]['seqNumber'] + 1), [])
    else:
        for mask in (*LOCAL_MASKS, 0xe0):
            criteria = None if mask is None else ('profileManagementOperation', bit_string(mask))
            selected = [raw for raw, spec in zip(envelopes, expected, strict=True) if mask is None or spec[1] & mask]
            retrieve(criteria, selected)
    print(f'4.2.15.2.1/{sequence:02d}: retrieval and {len(envelopes)} signed envelopes verified', flush=True)


def remove_notifications(store, sequence, metadata):
    pending = metadata.copy()

    def remove(number, status):
        result = exchange(store, 'NotificationSentRequest', {'seqNumber': number}, 'NotificationSentResponse')
        assert result == {'deleteNotificationStatus': status}, (number, result)

    list_local(store, pending)
    if sequence == 10:
        number = pending[0]['seqNumber']
        list_local(store, pending)
        remove(number + 1, 1)
        list_local(store, pending)
    for item in (reversed(metadata) if sequence in (1, 9) else metadata):
        remove(item['seqNumber'], 0)
        pending.remove(item)
        list_local(store, pending)
    if sequence == 10:
        for missing in (number, number + 1):
            remove(missing, 1)
            list_local(store, [])
    print(f'4.2.16.2.1/{sequence:02d}: removal status and remaining queue verified', flush=True)


def lifecycle_notifications(open_card, args):
    initialize_card(open_card)
    seq, transaction = download(args, ADDRESSES[0], 'VESTA-NOTIF-LIFECYCLE')
    expected = [('pir', INSTALL, ADDRESSES[0], WIRE_IDS[0])]
    receipt, = signed_metadata(open_card, expected)
    assert receipt['seqNumber'] == seq
    verify = runpy.run_path(str(TOOLS / 'check-controlled.py'))['verify_signed_notification']
    store = open_card()
    raw, = retrieve_envelopes(store, ('seqNumber', seq))
    verify(raw, args.lab / 'identity', True)
    kind, entry = asn1_v3.decode('PendingNotification', raw)
    assert kind == 'profileInstallationResult'
    check_installation_result(store, raw, entry['profileInstallationResultData'], receipt, transaction)
    del store
    lpac(args, 'notification', 'remove', str(seq))
    for operation, event in [('enable', ENABLE), ('disable', DISABLE), ('delete', DELETE)]:
        list_local(open_card(), [])
        lpac(args, 'profile', operation, ICCIDS[0], *([] if operation == 'delete' else ['0']))
        store = open_card(initialize=initialize)
        seq = check_recipients(store, args.lab / 'identity', verify, event, seq)
        del store
        print(f'5.2.8.2.1/01 {operation}: both recipients and signatures verified', flush=True)


def check_recipients(store, identity, verify, event, seq):
    entries = retrieve_envelopes(store)
    metadata = []
    pending_addresses = set(ADDRESSES)
    numbers = set()
    for raw in entries:
        kind, entry = asn1_v3.decode('PendingNotification', raw)
        assert kind == 'otherSignedNotification'
        meta = entry['tbsOtherNotification']
        number, address = meta['seqNumber'], meta['notificationAddress']
        assert number > seq and number not in numbers and address in pending_addresses
        numbers.add(number)
        pending_addresses.remove(address)
        assert meta == {'seqNumber': number, 'profileManagementOperation': bit_string(event),
                        'notificationAddress': address, 'iccid': WIRE_IDS[0]}
        verify(raw, identity, False)
        metadata.append(meta)
    assert not pending_addresses, pending_addresses
    seq = max(numbers)
    list_local(store, metadata)
    for item in metadata:
        result = exchange(store, 'NotificationSentRequest', {'seqNumber': item['seqNumber']},
                          'NotificationSentResponse')
        assert result == {'deleteNotificationStatus': 0}
    list_local(store, [])
    return seq


def client(args):
    sequence = args.client
    open_card = runpy.run_path(str(TOOLS / 'check-rpm.py'))['open_isdr']
    if args.operation == 'lifecycle':
        return lifecycle_notifications(open_card, args)
    expected, metadata, installs = setup_card(open_card, args, STEPS[args.operation][sequence])
    if args.operation == 'retrieve':
        retrieve_notifications(open_card, args, int(sequence), expected, metadata, installs)
    elif args.operation == 'remove':
        remove_notifications(open_card(), int(sequence), metadata)
    else:
        list_notifications(open_card(), sequence, expected, metadata)


def prepare_server(lab, dp, index, identity, archive, *, upp=None):
    data = dp / 'smdpp-data'
    data.mkdir(parents=True)
    (data / 'upp').symlink_to(upp or lab / 'smdpp-data/upp', target_is_directory=True)
    certs = data / 'certs'
    shutil.copytree(lab / 'smdpp-data/certs', certs)

    def fixture(role, name):
        suffix = f'/Valid Test Cases/Variant O/SM-DP+/SM_DP{role}/{name}'
        member, = [n for n in archive.namelist() if n.endswith(suffix)]
        return archive.read(member)

    prefix = 'DP2' if index else 'DP'
    tls = certs / 'DPtls'
    der = fixture('tls', f'CERT_S_SM_{prefix}_VARO_TLS_NIST.der')
    (tls / 'CERT_S_SM_DP_TLS_NIST.pem').write_text(ssl.DER_cert_to_PEM_cert(der))
    (tls / 'SK_S_SM_DP_TLS_NIST.pem').write_bytes(fixture('tls', f'SK_S_SM_{prefix}_TLS_NIST.pem'))
    if index:
        pinned = identity / 'smdp' / ADDRESSES[index]
        pinned.mkdir(parents=True)
        shutil.copyfile(identity / 'ci.der', pinned / 'server-ci.der')
        for role in ('auth', 'pb'):
            der = fixture(role, f'CERT_S_SM_DP2{role}_VARO_SIG_NIST.der')
            (certs / f'DP{role}/CERT_S_SM_DP{role}_ECDSA_NIST.der').write_bytes(der)
            (pinned / f'dp{role}.der').write_bytes(der)
            key = fixture(role, f'SK_S_SM_DP2{role}_SIG_NIST.pem')
            (certs / f'DP{role}/SK_S_SM_DP{role}_ECDSA_NIST.pem').write_bytes(key)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--vesta', default='vesta')
    parser.add_argument('--lpac', default='lpac')
    parser.add_argument('--smdpp', type=Path)
    parser.add_argument('--lab', required=True, type=Path)
    parser.add_argument('--state-dir', type=Path)
    parser.add_argument('--icons', type=Path, help='directory containing Annex H profile_O1.png and profile_O2.png')
    parser.add_argument('--port', type=int, default=3289, help='USB/IP port')
    parser.add_argument('--dp-port', type=int, default=18445, help='first of two consecutive SM-DP+ ports')
    parser.add_argument('--ca', type=Path, help=argparse.SUPPRESS)
    parser.add_argument('--operation', choices=(*STEPS, 'lifecycle'), default='list')
    parser.add_argument('--client', help=argparse.SUPPRESS)
    parser.add_argument('sequences', nargs='*')
    args = parser.parse_args()
    args.lab = args.lab.resolve(strict=True)
    if args.client:
        client(args)
        return
    available = ('1',) if args.operation == 'lifecycle' else STEPS[args.operation]
    if not args.smdpp or any(i not in available for i in args.sequences):
        parser.error(f'supply --smdpp and choose sequences from {list(available)}')
    linux = runpy.run_path(str(TOOLS / 'check-linux.py'))
    work = Path(tempfile.mkdtemp(prefix='vesta-list-notifications-', dir=args.state_dir)).resolve()
    print(f'Sequence evidence: {work}. Icons: {args.icons or "generated 64x64 RGB samples"}', flush=True)
    upp = work / 'upp'
    upp.mkdir()
    prepare_notification_orders(upp)
    identity = work / 'identity'
    shutil.copytree(args.lab / 'identity', identity)
    ca = work / 'ci.pem'
    ca.write_text(ssl.DER_cert_to_PEM_cert((identity / 'ci.der').read_bytes()))
    archive = TOOLS.parent / 'fixtures/standards/SGP.26_v3.0.2-2026_files_v2.zip'
    with ExitStack() as stack, ZipFile(archive) as z:
        for index, address in enumerate(ADDRESSES):
            dp = work / f'dp{index + 1}'
            prepare_server(args.lab, dp, index, identity, z, upp=upp)
            (dp / f'profile_O{index + 1}.png').write_bytes(profile_icon(args.icons, index + 1))
            stack.enter_context(linux['local_smdpp'](args.smdpp.resolve(), dp, args.dp_port + index,
                                                     dp / 'server.log', address=address))
        for sequence in args.sequences or available:
            db = work / f'{sequence}.redb'
            subprocess.run(init_command(args.vesta, db, linux['EID']), check=True)
            with linux['mounted'](args, db, identity, ADDRESSES[0]):
                subprocess.run([sys.executable, linux['PCSC'], sys.executable, __file__, '--client', str(sequence),
                                '--operation', args.operation, '--lpac', args.lpac, '--lab', args.lab,
                                '--ca', ca, '--dp-port', str(args.dp_port)], check=True)
            if args.operation in ('remove', 'lifecycle'):
                with linux['mounted'](args, db, identity, ADDRESSES[0]):
                    assert linux['checks']['lpac'](args, 'notification', 'list') == []
                case = '5.2.8.2.1' if args.operation == 'lifecycle' else '4.2.16.2.1'
                print(f'{case}/{int(sequence):02d}: empty queue after cold remount', flush=True)


if __name__ == '__main__':
    main()
