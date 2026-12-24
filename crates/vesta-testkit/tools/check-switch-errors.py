#!/usr/bin/env python3
"""SGP.23-1 §§4.2.21 and 4.2.22 single-port Case 3/4 nominal and error sequences."""
import argparse
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
from zipfile import ZipFile

from pySim.esim.rsp import asn1_v3
from pySim.ota import OtaDialectSms, OtaKeyset, SPI
from pySim.sms import SMS_SUBMIT
from pySim.utils import dec_iccid
from sgp23 import (PROFILE_STATE_CHANGE, TERMINAL_PROFILE, fetch_refresh, initialize,
                   make_operational_package, proactive_response, terminal_profile)

TOOLS = Path(__file__).resolve().parent
INFO = runpy.run_path(str(TOOLS / 'check-profiles-info.py'))
PEER = runpy.run_path(str(TOOLS / 'check-list-notification.py'))
RPM = runpy.run_path(str(TOOLS / 'check-rpm.py'))
POLICY = runpy.run_path(str(TOOLS / 'check-additional-rat.py'))
ICCIDS = {1: INFO['ICCIDS'][0], 2: INFO['ICCIDS'][1], 4: bytes.fromhex(POLICY['IDENTITIES'][4][0])}
UNKNOWN = {'isdpAid': bytes.fromhex('a0000005591010ffffffff8900ffff00'),
           'iccid': bytes.fromhex('9892090143658709ffff')}


def download(args, number):
    aid = INFO['install_profile'](args, number, ICCIDS[number], PEER, RPM)
    (args.lab / f'aid{number}').write_bytes(aid)


def expected(args, number, enabled):
    return dict(iccid=ICCIDS[number], isdpAid=(args.lab / f'aid{number}').read_bytes(),
                profileState=int(enabled), iconType=1, profileClass=2,
                icon=(args.lab.parent / 'dp' / f'profile_O{number}.png').read_bytes(),
                serviceProviderName=f'SP Name {number}', profileName=f'Operational Profile Name {number}')


def switch_nominal(args, case, sequence, enable):
    verify_switch(case, sequence, enable, expected(args, 1, enable), RPM['connect_card'])


def verify_switch(case, sequence, enable, target, connect_card):
    operation = 'Enable' if enable else 'Disable'
    kind = 'isdpAid' if sequence % 2 else 'iccid'
    selector = kind, target[kind]
    refresh = sequence <= 4
    changed = sequence in (3, 4)
    terminal = PROFILE_STATE_CHANGE if changed else TERMINAL_PROFILE
    connection, send = connect_card()
    try:
        initialize(connection, send, terminal)
        store = RPM['select_isdr'](send)
        request = asn1_v3.encode(operation + 'ProfileRequest', {'profileIdentifier': selector, 'refreshFlag': refresh})
        raw = store(request, None if refresh else 0x9000, case3=case == 3)
        if refresh:
            raw, le = proactive_response(raw)
        if case == 3:
            assert raw == b''
        else:
            assert asn1_v3.decode(operation + 'ProfileResponse', raw) == {operation.lower() + 'Result': 0}
        if refresh:
            details = fetch_refresh(send, le, 9 if changed else 4)
            if changed:
                response = details + bytes.fromhex('82028281830100')
                send(bytes([0x80, 0x14, 0, 0, len(response)]) + response)
            initialize(connection, send, terminal, reset=not changed)
            store = RPM['select_isdr'](send)
        elif enable:
            terminal_profile(send, terminal)
        listing = PEER['exchange'](store, 'ProfileInfoListRequest', {'searchCriteria': selector}, 'ProfileInfoListResponse')
        assert listing == ('profileInfoListOk', [target]), listing
        send(bytes.fromhex('00a4000c022fe2'), 0x9000 if enable else 0x6a82)
        if enable:
            assert send(bytes.fromhex('00b000000a')) == target['iccid']
    finally:
        connection.disconnect()
    print(f'4.2.{21 if enable else 22}.2.{1 if case == 3 else 3}/{sequence:02} passed', flush=True)


def reject(operation, error, profiles, target):
    section = 21 if operation == 'Enable' else 22
    for case in (3, 4):
        for i, kind in enumerate(('isdpAid', 'iccid')):
            verify_rejection(operation, error, profiles, target, case, kind, RPM['connect_card'])
            sequence = (error - 1) * 2 + i + 1
            print(f'4.2.{section}.2.{2 if case == 3 else 4}/{sequence:02} passed', flush=True)


def verify_rejection(operation, error, profiles, target, case, kind, connect_card):
    connection, send = connect_card()
    try:
        initialize(connection, send)
        store = RPM['select_isdr'](send)
        request = asn1_v3.encode(operation + 'ProfileRequest', {
            'profileIdentifier': (kind, (UNKNOWN if error == 1 else target)[kind]), 'refreshFlag': True})
        if case == 3:
            assert store(request, 0x6a82 if error == 1 else 0x6985, case3=True) == b''
        else:
            result = asn1_v3.decode(operation + 'ProfileResponse', store(request))
            assert result == {operation.lower() + 'Result': error}, result
        read_all = error == 3 and operation == 'Enable'
        criteria = {} if read_all else {'searchCriteria': (kind, target[kind])}
        observed = PEER['exchange'](store, 'ProfileInfoListRequest', criteria, 'ProfileInfoListResponse')
        choice, entries = observed
        assert choice == 'profileInfoListOk'
        assert sorted(entries, key=lambda p: p['iccid']) == sorted(
            profiles if read_all else [target], key=lambda p: p['iccid']), observed
    finally:
        connection.disconnect()


def queue_mno_status(connection, counter):
    # MTD_SEND_SMS_PP in SGP.23-1 Annex C. SPI 1221 requests an SMS-SUBMIT receipt.
    spi = SPI.parse(bytes.fromhex('1221'))
    tar = bytes.fromhex('b20100')
    keys = OtaKeyset('implicit', 0, b'', 'triple_des_cbc2', 1, bytes.fromhex('112233445566778899aabbccddeeff10'),
                     cntr=counter)
    codec = OtaDialectSms()
    packet = codec.encode_cmd(keys, tar, spi, bytes.fromhex('80f28002024f0000'), remote_format='expanded')
    # Some pySim releases return the unciphered packet without its two-byte length.
    if int.from_bytes(packet[:2], 'big') != len(packet) - 2:
        packet = len(packet).to_bytes(2, 'big') + packet
    ud = bytes.fromhex('027000') + packet
    tpdu = bytes.fromhex('4405850213f27ff671301241557440') + bytes([len(ud)]) + ud
    fields = bytes.fromhex('020283810607913386094000f0') + RPM['tlv'](0x0b, tpdu)
    data = RPM['tlv'](0xd1, fields)
    command = bytes.fromhex('80c20000') + bytes([len(data)]) + data
    reply, sw1, length = connection.transmit(list(command))
    assert not reply and sw1 == 0x91 and length, (reply, hex(sw1), hex(length))
    return length, keys, spi


def fetch_sms_receipt(send, length, keys, spi):
    fetched = send(bytes.fromhex('80120000') + bytes([length]))
    fields, rest = RPM['field'](fetched, 0xd0)
    assert not rest
    details, fields = RPM['field'](fields, 0x81)
    devices, fields = RPM['field'](fields, 0x82)
    assert details[1:] == bytes([0x13, 0]) and devices == bytes.fromhex('8183')
    if fields[0] == 0x86:
        _, fields = RPM['field'](fields, 0x86)
    tpdu, rest = RPM['field'](fields, 0x8b)
    assert not rest
    receipt, script = OtaDialectSms().decode_resp(keys, spi, SMS_SUBMIT.from_bytes(tpdu).tp_ud, remote_format='expanded')
    assert int(receipt.response_status) == 0 and receipt.tar == bytes.fromhex('b20100')
    assert int.from_bytes(receipt.cntr, 'big') == keys.cntr
    assert script.number_of_commands == 1 and script.last_status_word == '9000', script
    response = RPM['tlv'](0x81, details) + bytes.fromhex('82028281830100')
    return bytes.fromhex('80140000') + bytes([len(response)]) + response


def confirm_sms_receipt(send, length, keys, spi):
    send(fetch_sms_receipt(send, length, keys, spi))


def verify_busy(operation, profiles, target, case, kind, counter, connect_card):
    connection, send = connect_card()
    try:
        initialize(connection, send)
        store = RPM['select_isdr'](send)
        length, keys, spi = queue_mno_status(connection, counter)
        request = asn1_v3.encode(operation + 'ProfileRequest', {
            'profileIdentifier': (kind, target[kind]), 'refreshFlag': kind == 'iccid'})
        if case == 3:
            assert store(request, 0x9300, case3=True) == b''
        else:
            # §4.2.21.2.5 requires the FETCH indication for an enabled catBusy capability.
            pending = 0x9100 | length
            status = pending if operation == 'Enable' else (0x9000, pending)
            reply = asn1_v3.decode(operation + 'ProfileResponse', store(request, status))
            assert reply == {operation.lower() + 'Result': 5}, reply
        confirm_sms_receipt(send, length, keys, spi)
        criteria = {} if operation == 'Enable' else {'searchCriteria': (kind, target[kind])}
        observed = PEER['exchange'](store, 'ProfileInfoListRequest', criteria, 'ProfileInfoListResponse')
        assert observed == ('profileInfoListOk', profiles), observed
    finally:
        connection.disconnect()


def cat_busy(operation, profiles, target, first_counter):
    for case in (3, 4):
        for index, kind in enumerate(('isdpAid', 'iccid')):
            counter = first_counter + 2 * (case - 3) + index
            verify_busy(operation, profiles, target, case, kind, counter, RPM['connect_card'])
            section = 21 if operation == 'Enable' else 22
            print(f'4.2.{section}.2.{2 if case == 3 else 4}/{index + 7:02} passed', flush=True)
            if operation == 'Enable':
                print(f'4.2.21.2.{7 if case == 3 else 5}/{index + 1:02} covered by this trace', flush=True)


def client(args):
    if args.client == 'ordinary':
        download(args, 1)
        for case in (3, 4):
            for sequence in range(1, 7):
                switch_nominal(args, case, sequence, True)
                switch_nominal(args, case, sequence, False)
        target = expected(args, 1, False)
        reject('Enable', 1, [target], target)
        reject('Disable', 2, [target], target)
        PEER['lpac'](args, 'profile', 'enable', dec_iccid(ICCIDS[1].hex()), '0')
        target = expected(args, 1, True)
        reject('Enable', 2, [target], target)
        reject('Disable', 1, [target], target)
        cat_busy('Disable', [target], target, 1)
        download(args, 2)
        second = expected(args, 2, False)
        cat_busy('Enable', [target, second], second, 5)
    else:
        download(args, 4)
        if args.client == 'enable-policy':
            download(args, 1)
        PEER['lpac'](args, 'profile', 'enable', dec_iccid(ICCIDS[4].hex()), '0')
        protected = expected(args, 4, True)
        if args.client == 'enable-policy':
            target = expected(args, 1, False)
            reject('Enable', 3, [protected, target], target)
        else:
            reject('Disable', 3, [protected], protected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fixtures', type=Path, required=True, help='check-profiles-info.py evidence directory')
    parser.add_argument('--icons', type=Path, help='Annex H directory containing profile_O1.png, profile_O2.png and profile_O4.png')
    parser.add_argument('--vesta', type=Path)
    parser.add_argument('--smdpp', type=Path)
    parser.add_argument('--lpac', default='lpac')
    parser.add_argument('--state-dir', type=Path)
    parser.add_argument('--port', type=int, default=39228)
    parser.add_argument('--dp-port', type=int, default=29228)
    parser.add_argument('--lab', type=Path)
    parser.add_argument('--client', choices=('ordinary', 'enable-policy', 'disable-policy'))
    args = parser.parse_args()
    args.fixtures = args.fixtures.resolve(strict=True)
    args.ca = args.fixtures / 'ci.pem'
    if args.client:
        return client(args)
    if not args.vesta or not args.smdpp:
        parser.error('--vesta and --smdpp are required')
    linux = runpy.run_path(str(TOOLS / 'check-linux.py'))
    work = Path(tempfile.mkdtemp(prefix='switch-errors-', dir=args.state_dir)).resolve()
    print(f'Evidence: {work}. Icons: {args.icons or "local samples"}', flush=True)
    lab = work / 'lab'
    upp = lab / 'smdpp-data/upp'
    upp.mkdir(parents=True)
    base = args.fixtures / 'lab'
    (upp.parent / 'certs').symlink_to((base / 'smdpp-data/certs').resolve(strict=True))
    (lab / 'identity').symlink_to(base / 'identity', target_is_directory=True)
    for number in (1, 2):
        shutil.copy(base / f'smdpp-data/upp/VESTA-INFO-{number}.der', upp)
    (upp / 'VESTA-INFO-4.der').write_bytes(make_operational_package(
        4, ICCIDS[4], bytes.fromhex(POLICY['IDENTITIES'][4][1])))
    dp = work / 'dp'
    with ZipFile(TOOLS.parent / 'fixtures/standards/SGP.26_v3.0.2-2026_files_v2.zip') as archive:
        PEER['prepare_server'](lab, dp, 0, lab / 'identity', archive)
    for number in (1, 2, 4):
        name = f'profile_O{number}.png'
        if args.icons:
            shutil.copy(args.icons / name, dp)
        elif number != 4:
            shutil.copy(args.fixtures / 'dp' / name, dp)
        else:
            (dp / name).write_bytes(INFO['sample_png'](number))
    with linux['local_smdpp'](args.smdpp.resolve(), dp, args.dp_port, dp / 'server.log', address=INFO['ADDRESS']):
        for phase in ('ordinary', 'enable-policy', 'disable-policy'):
            db = work / f'{phase}.db'
            subprocess.run([args.vesta, 'init', db, linux['EID'], '--rat', args.fixtures / 'rat.der'], check=True)
            with linux['mounted'](args, db, lab / 'identity', INFO['ADDRESS']):
                subprocess.run([sys.executable, linux['PCSC'], sys.executable, __file__, '--client', phase,
                                '--lab', lab, '--fixtures', args.fixtures, '--lpac', args.lpac,
                                '--dp-port', str(args.dp_port)], check=True)


if __name__ == '__main__':
    main()
