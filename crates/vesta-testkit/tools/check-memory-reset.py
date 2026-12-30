#!/usr/bin/env python3
"""SGP.23-1 §4.2.24 single- and multi-port memory reset with Annex E Profiles over Linux PC/SC."""
import argparse
from contextlib import closing
from pathlib import Path
import runpy
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from zipfile import ZipFile

from pySim.esim.rsp import asn1_v3
from sgp23_lists import assert_profiles, profiles_by_iccid
from sgp23 import fetch_refresh, initialize, proactive_response

from lab_card import init_command

TOOLS = Path(__file__).resolve().parent
INFO = runpy.run_path(str(TOOLS / 'check-profiles-info.py'))
PEER = runpy.run_path(str(TOOLS / 'check-list-notification.py'))
RPM = runpy.run_path(str(TOOLS / 'check-rpm.py'))
ROOT_DS = 'testrootsmds.example.com'
ADDRESS = INFO['ADDRESS']


def free_memory(store):
    info = asn1_v3.decode('EUICCInfo2', store(bytes.fromhex('bf2200')))
    _, rest = RPM['field'](info['extCardResource'], 0x81)
    memory, _ = RPM['field'](rest, 0x82)
    return int.from_bytes(memory, 'big')


def client(args, *, connect_card=RPM['connect_card'], install=None):
    if args.mep:
        from sgp23_mep_reset import run_sequence
        return run_sequence(args, INFO, PEER, RPM, free_memory, ROOT_DS, connect_card=connect_card, install=install)
    if args.phase in ('first', 'second', 'third'):
        number = {'first': 1, 'second': 2, 'third': 3}[args.phase]
        INFO['install_profile'](args, number, INFO['ICCIDS'][number - 1], PEER, RPM)
        return
    if args.phase == 'enable':
        PEER['lpac'](args, 'profile', 'enable', PEER['ICCIDS'][0], '0')
        return

    connection, send = connect_card()
    try:
        initialize(connection, send)
        store = RPM['select_isdr'](send)

        def query(name, fields=None):
            return PEER['exchange'](store, name + 'Request', fields or {}, name + 'Response')

        def entries(name, choice):
            kind, items = query(name)
            assert kind == choice, kind
            return items

        def notices():
            return entries('ListNotification', 'notificationMetadataList')

        sequence = args.sequence
        if args.phase in ('busy', 'busy-reopen'):
            before = profiles_by_iccid(query('ProfileInfoList'), INFO['ICCIDS'][:2])
            assert [p['profileState'] for p in before] == [1, 0]
            if args.phase == 'busy':
                sms = runpy.run_path(str(TOOLS / 'check-switch-errors.py'))
                length, keys, spi = sms['queue_mno_status'](connection, 1)
                request = asn1_v3.encode('EuiccMemoryResetRequest', {'resetOptions': (b'\x80', 1)})
                raw = store(request, (0x9000, 0x9100 | length))
                assert asn1_v3.decode('EuiccMemoryResetResponse', raw) == {'resetResult': 5}
                sms['confirm_sms_receipt'](send, length, keys, spi)
                assert_profiles(query('ProfileInfoList'), before)
            return
        if args.phase == 'configure':
            assert query('SetDefaultDpAddress', {'defaultDpAddress': ADDRESS}) == {'setDefaultDpAddressResult': 0}
            if sequence in (1, 3):
                assert query('SetNickname', {'iccid': INFO['ICCIDS'][2], 'profileNickname': 'Nickname 3'}) == {'setNicknameResult': 0}
            for item in notices():
                assert query('NotificationSent', {'seqNumber': item['seqNumber']}) == {'deleteNotificationStatus': 0}
            assert not notices()
            return

        if args.phase == 'exercise':
            wanted = [] if sequence == 0 else [INFO['ICCIDS'][0]]
            if sequence in (1, 3, 4):
                wanted.append(INFO['ICCIDS'][2])
            before = profiles_by_iccid(query('ProfileInfoList'), wanted)
            assert all(item['profileState'] == int(sequence == 2) for item in before)
            if sequence in (1, 3):
                assert before[1]['profileNickname'] == 'Nickname 3'
            config = query('EuiccConfiguredData')
            assert (config['rootDsAddress'], config['defaultDpAddress']) == (ROOT_DS, ADDRESS)
            free_before = free_memory(store)
            mask = {3: 0x20, 4: 0xa0}.get(sequence, 0x80)
            request = asn1_v3.encode('EuiccMemoryResetRequest', {'resetOptions': PEER['bit_string'](mask)})
            response = store(request, None if sequence == 2 else 0x9000)
            if sequence == 2:
                response, le = proactive_response(response)
            result = asn1_v3.decode('EuiccMemoryResetResponse', response)['resetResult']
            assert result in ((0, 1) if sequence == 3 else (int(sequence == 0),)), result
            if sequence == 2:
                fetch_refresh(send, le, 4)
                initialize(connection, send)
                store = RPM['select_isdr'](send)
            assert_profiles(query('ProfileInfoList'), before if sequence == 3 else [])
            if sequence == 1:
                assert free_memory(store) > free_before

        wanted = [INFO['ICCIDS'][0], INFO['ICCIDS'][2]] if sequence == 3 else []
        remaining = profiles_by_iccid(query('ProfileInfoList'), wanted)
        if sequence == 3:
            assert all(item['profileState'] == 0 for item in remaining) and remaining[1]['profileNickname'] == 'Nickname 3'
        else:
            assert not remaining
        config = query('EuiccConfiguredData')
        assert config['rootDsAddress'] == ROOT_DS
        assert config.get('defaultDpAddress') == (None if sequence in (3, 4) else ADDRESS)
        events = []
        for item in notices():
            assert item['iccid'] == INFO['ICCIDS'][0] and item['notificationAddress'] == ADDRESS
            events.append(item['profileManagementOperation'])
        expected = [] if sequence in (0, 3) else [PEER['bit_string'](PEER['DELETE'])]
        assert events == expected or (sequence == 2 and events == [PEER['bit_string'](PEER['DISABLE']), *expected]), events
        if sequence == 2:
            assert store(asn1_v3.encode('GetRatRequest', {})) == (args.fixtures / 'rat.der').read_bytes()
    finally:
        connection.disconnect()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fixtures', type=Path, required=True, help='Annex E evidence generated by check-profiles-info.py')
    parser.add_argument('--vesta', type=Path)
    parser.add_argument('--smdpp', type=Path)
    parser.add_argument('--lpac', default='lpac')
    parser.add_argument('--state-dir', type=Path)
    parser.add_argument('--port', type=int, default=39218)
    parser.add_argument('--dp-port', type=int, default=29218)
    parser.add_argument('--phase', choices=('first', 'second', 'third', 'enable', 'configure', 'exercise', 'reopen',
                                            'busy', 'busy-reopen'))
    parser.add_argument('--mep', choices=('a1', 'a2', 'b'))
    parser.add_argument('--sequence', type=int, choices=range(6))
    args = parser.parse_args()
    if args.sequence == 5 and not args.mep:
        parser.error('sequence 5 requires --mep')
    args.fixtures = args.fixtures.resolve(strict=True)
    args.lab = args.fixtures / 'lab'
    args.ca = args.fixtures / 'ci.pem'
    if args.phase:
        if args.mep == 'a2' and args.sequence in (4, 5) and not args.state_dir:
            parser.error('MEP-A2 sequences 4 and 5 require --state-dir shared by all phases')
        return client(args)
    if not args.vesta or not args.smdpp:
        parser.error('--vesta and --smdpp are required')
    linux = runpy.run_path(str(TOOLS / 'check-linux.py'))
    work = Path(tempfile.mkdtemp(prefix='memory-reset-', dir=args.state_dir)).resolve()
    print(f'Evidence: {work}', flush=True)
    dp = work / 'dp'
    with ZipFile(TOOLS.parent / 'fixtures/standards/SGP.26_v3.0.2-2026_files_v2.zip') as archive:
        PEER['prepare_server'](args.lab, dp, 0, args.lab / 'identity', archive)
    for icon in (args.fixtures / 'dp').glob('profile_O*.png'):
        shutil.copy(icon, dp)
    master = work / 'master.db'
    rat = args.fixtures / 'rat.der'
    card_options = []
    client_options = []
    if args.mep:
        # SGP.22 §2.4.5.2 excludes PPR1 authorisation from MEP cards.
        rules = asn1_v3.decode('GetRatResponse', rat.read_bytes())
        rules['rat'][0]['pprIds'] = (bytes([0x20]), 3)
        rat = work / 'mep-rat.der'
        rat.write_bytes(asn1_v3.encode('GetRatResponse', rules))
        card_options = [f'--mep-{args.mep}-ports', '2' if args.mep == 'b' else '3']
        client_options = ['--mep', args.mep]
    subprocess.run(init_command(args.vesta, master, linux['EID'], '--rat', rat,
                    '--root-ds', ROOT_DS, *card_options), check=True)

    def invoke(db, sequence, *phases):
        with linux['mounted'](args, db, args.lab / 'identity', ADDRESS):
            for phase in phases:
                subprocess.run([sys.executable, linux['PCSC'], sys.executable, __file__, '--phase', phase,
                                '--sequence', str(sequence), '--state-dir', work,
                                '--fixtures', args.fixtures, '--lpac', args.lpac,
                                '--dp-port', str(args.dp_port), *client_options], check=True)

    with linux['local_smdpp'](args.smdpp.resolve(), dp, args.dp_port, dp / 'server.log', address=ADDRESS):
        if args.mep:
            from sgp23_mep import MODES
            for sequence in range(6):
                card = work / f'sequence-{sequence}.db'
                with closing(sqlite3.connect(master.as_uri() + '?mode=ro', uri=True)) as src, closing(sqlite3.connect(card)) as dst:
                    src.backup(dst)
                invoke(card, sequence, 'configure', 'exercise')
                invoke(card, sequence, 'reopen')
                section = 2 * MODES[args.mep] + (1 if sequence else 2)
                print(f'4.2.24.2.{section}/{sequence or 1:02} passed including cold readback', flush=True)
            return
        for sequence in (0, 2, 1, 3, 4):
            if sequence == 2:
                invoke(master, sequence, 'first')
            if sequence == 1:
                invoke(master, sequence, 'third')
            card = work / f'sequence-{sequence}.db'
            with closing(sqlite3.connect(master.as_uri() + '?mode=ro', uri=True)) as src, closing(sqlite3.connect(card)) as dst:
                src.backup(dst)
            if sequence == 2:
                invoke(card, sequence, 'enable')
            invoke(card, sequence, 'configure', 'exercise')
            invoke(card, sequence, 'reopen')
            case = f'1/{sequence:02d}' if sequence else '2/02'
            print(f'4.2.24.2.{case} passed including cold readback', flush=True)
            if sequence == 2:
                busy = work / 'cat-busy.db'
                with closing(sqlite3.connect(master.as_uri() + '?mode=ro', uri=True)) as src, closing(sqlite3.connect(busy)) as dst:
                    src.backup(dst)
                invoke(busy, sequence, 'second', 'enable', 'configure', 'busy')
                invoke(busy, sequence, 'busy-reopen')
                print('4.2.24.2.2/01 passed including SMS receipt and cold readback', flush=True)


if __name__ == '__main__':
    main()
