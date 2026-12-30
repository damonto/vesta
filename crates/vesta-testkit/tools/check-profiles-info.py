#!/usr/bin/env python3
"""Exercise SGP.23-1 §4.2.20 through Linux PC/SC using signed download orders."""
import argparse
from contextlib import contextmanager
from pathlib import Path
import runpy
import shutil
import ssl
import subprocess
import sys
import tempfile
from zipfile import ZipFile

from pySim.esim.rsp import asn1_v3
from sgp23_lists import assert_profiles
from sgp23 import fetch_refresh, initialize, proactive_response, make_operational_package, profile_icon, sample_png

from lab_card import init_command

TOOLS = Path(__file__).resolve().parent
ADDRESS = 'testsmdpplus1.example.com'
ICCIDS = tuple(map(bytes.fromhex, ('989209012143658709f5', '989209013254769810f9', '989209014365870921f5')))
IMSIS = tuple(map(bytes.fromhex, ('082999181132547698', '082999281132547697', '082999281132547696')))
TAGS = {'5a': 'iccid', '4f': 'isdpAid', '9f70': 'profileState', '90': 'profileNickname',
        '91': 'serviceProviderName', '92': 'profileName', '93': 'iconType', '94': 'icon',
        '95': 'profileClass', 'b6': 'notificationConfigurationInfo', 'b7': 'profileOwner',
        'b8': 'dpProprietaryData', '99': 'profilePolicyRules'}
DEFAULT = '5a 4f 9f70 90 91 92 93 94 95'
PAIRS = ('5a 9f70', '90 9f70', '94 93', '94 9f70')
FILTERS = (None,) * 4 + ('5a', '4f', '90', '91', '92', '94', 'b7', 'b8') + PAIRS * 2 + ('9f70', '93', '95', 'b6', '99')


def install_profile(args, number, iccid, peer, rpm):
    verify = runpy.run_path(str(TOOLS / 'check-controlled.py'))['verify_signed_notification']
    seq, tx = peer['download'](args, ADDRESS, f'VESTA-INFO-{number}')
    request = asn1_v3.encode('RetrieveNotificationsListRequest', {'searchCriteria': ('seqNumber', seq)})
    contents, tail = rpm['field'](rpm['open_isdr']()(request), 0xbf2b)
    envelope, extra = rpm['field'](contents, 0xa0)
    assert not tail and not extra
    verify(envelope, args.lab / 'identity', True)
    kind, receipt = asn1_v3.decode('PendingNotification', envelope)
    data = receipt['profileInstallationResultData']
    assert kind == 'profileInstallationResult' and data['transactionId'] == tx
    assert data['notificationMetadata']['iccid'] == iccid and data['finalResult'][0] == 'successResult'
    aid = data['finalResult'][1]['aid']
    assert len(aid) == 16 and aid[:13] == bytes.fromhex('a0000005591010ffffffff8900')
    assert int.from_bytes(aid[13:15], 'big') >= 0x10 and aid[-1] == 0
    return aid


def verify_refresh_cases(session, enable, aid, icons):
    profile = dict(iccid=ICCIDS[0], isdpAid=aid, profileState=0, iconType=1, profileClass=2,
                   icon=(icons / 'profile_O1.png').read_bytes(), serviceProviderName='SP Name 1',
                   profileName='Operational Profile Name 1')
    query = asn1_v3.encode('ProfileInfoListRequest', {})

    def expect_list(store, entries):
        actual = asn1_v3.decode('ProfileInfoListResponse', store(query))
        assert_profiles(actual, entries)

    for sequence, operation in enumerate(('EnableProfile', 'DisableProfile', 'EuiccMemoryReset'), start=1):
        if sequence == 3:
            enable()
        profile['profileState'] = int(sequence != 1)
        with session() as (store, terminal):
            expect_list(store, [profile])
            if sequence == 3:
                request = asn1_v3.encode('EuiccMemoryResetRequest', {'resetOptions': (bytes([0x80]), 1)})
                expected = bytes.fromhex('bf3403800100')
            else:
                fields = {'profileIdentifier': ('iccid', ICCIDS[0]), 'refreshFlag': True}
                request = asn1_v3.encode(operation + 'Request', fields)
                expected = b''
            payload, le = proactive_response(store(request, None, case3=sequence != 3))
            assert payload == expected, payload.hex()
            assert store(query, 0x6985) == b''
            fetch_refresh(terminal, le, 4)
        with session() as (store, terminal):
            profile['profileState'] = int(sequence == 1)
            expect_list(store, [] if sequence == 3 else [profile])
            select = bytes.fromhex('00a4000c022fe2')
            if sequence == 1:
                assert terminal(select) == b''
                assert terminal(bytes.fromhex('00b000000a')) == ICCIDS[0]
            elif sequence == 2:
                assert terminal(select, 0x6a82) == b''
        print(f'4.2.20.2.2/{sequence:02} passed {operation} pending, FETCH, reset and readback', flush=True)


def verify_operational_files(connect_card):
    connection, send = connect_card()
    try:
        initialize(connection, send)
        send(bytes.fromhex('00a4000c022f00'))
        directory = send(bytes.fromhex('00b2010426'))
        application = bytes.fromhex('61184f10a0000000871002ff33ff01890000010050045553494d')
        assert directory == application.ljust(38, b'\xff'), directory.hex()

        send(bytes.fromhex('00a4000c022f06'))
        record = send(bytes.fromhex('00b20f0425'))
        last_rule = bytes.fromhex('8001019000800102a010a406830101950108a406830102950108800158a40683010a950108')
        assert record == last_rule, record.hex()

        send(bytes.fromhex('00a4040c10a0000000871002ff33ff018900000100'))
        for fid, expected in [('6f07', IMSIS[0]), ('6f38', bytes.fromhex('0a2e148ce73204000000000000'))]:
            send(bytes.fromhex('00a4000c02' + fid))
            value = send(bytes.fromhex('00b00000') + bytes([len(expected)]))
            assert value == expected, (fid, value.hex())
    finally:
        connection.disconnect()
    print('Cold readback passed for EF.DIR, EF.ARR record 15, EF.IMSI and EF.UST', flush=True)


def client(args):
    rpm = runpy.run_path(str(TOOLS / 'check-rpm.py'))
    peer = runpy.run_path(str(TOOLS / 'check-list-notification.py'))
    if args.client == 'mep-full':
        from sgp23_mep_full import check
        return check(args, peer, rpm, ICCIDS)
    if args.mep:
        from sgp23_mep import perform
        return perform(args, peer, rpm, install_profile, ICCIDS)
    open_card = rpm['open_isdr']

    def listing(request):
        store = open_card(initialize=initialize)
        return store(asn1_v3.encode('ProfileInfoListRequest', request))

    if args.client in ('prepare', 'refresh'):
        assert asn1_v3.decode('ProfileInfoListResponse', listing({})) == ('profileInfoListOk', [])
        print('4.2.20.2.1/26 passed on the empty card', flush=True)
        if args.client == 'refresh':
            aid = install_profile(args, 1, ICCIDS[0], peer, rpm)

            @contextmanager
            def session():
                connection, send = rpm['connect_card']()
                try:
                    initialize(connection, send)
                    yield rpm['select_isdr'](send), send
                finally:
                    connection.disconnect()

            def enable():
                peer['lpac'](args, 'profile', 'enable', '8929901012345678905', '0')

            return verify_refresh_cases(session, enable, aid, args.icons)
        aids = [install_profile(args, number, iccid, peer, rpm).hex()
                for number, iccid in enumerate(ICCIDS, start=1)]
        assert len(set(aids)) == 3
        (args.lab / 'aids.txt').write_text('\n'.join(aids))
        peer['lpac'](args, 'profile', 'enable', '8929901012345678905', '0')
        renamed = peer['exchange'](open_card(), 'SetNicknameRequest', {'iccid': ICCIDS[2], 'profileNickname': 'Nickname 3'},
                                   'SetNicknameResponse')
        assert renamed == {'setNicknameResult': 0}
        return

    verify_operational_files(rpm['connect_card'])
    aids = [bytes.fromhex(s) for s in (args.lab / 'aids.txt').read_text().splitlines()]
    verify_queries(listing, aids, args.icons)


def verify_queries(listing, aids, icons, *, only=None):
    profiles = []
    for i, (iccid, aid) in enumerate(zip(ICCIDS, aids, strict=True), start=1):
        profile = dict(iccid=iccid, isdpAid=aid, profileState=int(i == 1), iconType=1,
                       icon=(icons / f'profile_O{i}.png').read_bytes(), profileClass=2,
                       serviceProviderName=f'SP Name {i}', profileName=f'Operational Profile Name {i}',
                       profileOwner={'mccMnc': bytes.fromhex('92f918' if i == 1 else '92f928')})
        if i < 3:
            profile['notificationConfigurationInfo'] = [{'profileManagementOperation': (b'\xf0', 4),
                                                        'notificationAddress': f'testsmdpplus{i}.example.com'}]
        else:
            profile.update(profileNickname='Nickname 3', profilePolicyRules=(b'\x20', 3))
        profiles.append(profile)
    for sequence, tags in enumerate(FILTERS, start=1):
        if only is not None and sequence != only:
            continue
        request = {}
        selected = profiles
        if sequence == 2 or sequence >= 21:
            index = 2 if sequence == 25 else 0
            request['searchCriteria'] = ('iccid', ICCIDS[index])
            selected = [profiles[index]]
        elif sequence == 3:
            request['searchCriteria'] = ('isdpAid', aids[0])
            selected = [profiles[0]]
        elif sequence == 4 or 17 <= sequence <= 20:
            request['searchCriteria'] = ('profileClass', 2)
        if tags:
            request['tagList'] = bytes.fromhex(tags)
        actual = listing(request)
        if sequence == 12:
            # Compare BER directly: older asn1tools decodes OID 2.999.10 incorrectly.
            prefix = bytes.fromhex('bf2d0fa00d')
            oid = bytes.fromhex('e307b805800388370a')
            empty = bytes.fromhex('e300')
            assert actual in (prefix + empty * i + oid + empty * (2 - i) for i in range(3)), actual.hex()
        else:
            names = [TAGS[tag] for tag in (tags or DEFAULT).split()]
            expected = [{name: profile[name] for name in names if name in profile} for profile in selected]
            observed = asn1_v3.decode('ProfileInfoListResponse', actual)
            assert_profiles(observed, expected)
        print(f'4.2.20.2.1/{sequence:02} passed', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lab', type=Path, required=True)
    parser.add_argument('--vesta', type=Path)
    parser.add_argument('--smdpp', type=Path)
    parser.add_argument('--lpac', default='lpac')
    parser.add_argument('--icons', type=Path, help='directory containing Annex H profile_O1.png through profile_O3.png')
    parser.add_argument('--state-dir', type=Path)
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--mep', choices=('a1', 'a2', 'b'), help='exercise multi-port listing, reset and profile switching')
    group.add_argument('--refresh-cases', action='store_true', help='exercise §4.2.20.2.2 pending REFRESH cases')
    parser.add_argument('--port', type=int, default=39121)
    parser.add_argument('--dp-port', type=int, default=29121)
    parser.add_argument('--ca', type=Path)
    parser.add_argument('--client', choices=('prepare', 'verify', 'refresh', 'mep-list', 'mep-reset', 'mep-switch', 'mep-busy', 'mep-full'))
    args = parser.parse_args()
    if args.client:
        return client(args)
    if not args.vesta or not args.smdpp:
        parser.error('--vesta and --smdpp are required')
    linux = runpy.run_path(str(TOOLS / 'check-linux.py'))
    peer = runpy.run_path(str(TOOLS / 'check-list-notification.py'))
    work = Path(tempfile.mkdtemp(prefix='get-profiles-info-', dir=args.state_dir)).resolve()
    print(f'Evidence: {work}. Icons: {args.icons or "generated RGB samples (Annex H files unavailable)"}', flush=True)
    lab = work / 'lab'
    upp = lab / 'smdpp-data/upp'
    upp.mkdir(parents=True)
    (lab / 'smdpp-data/certs').symlink_to((args.lab / 'smdpp-data/certs').resolve(strict=True))
    shutil.copytree(args.lab / 'identity', lab / 'identity')
    for i, (iccid, imsi) in enumerate(zip(ICCIDS, IMSIS, strict=True), start=1):
        (upp / f'VESTA-INFO-{i}.der').write_bytes(make_operational_package(i, iccid, imsi))
    dp = work / 'dp'
    with ZipFile(TOOLS.parent / 'fixtures/standards/SGP.26_v3.0.2-2026_files_v2.zip') as archive:
        peer['prepare_server'](lab, dp, 0, lab / 'identity', archive)
    for i in (1, 2, 3):
        name = f'profile_O{i}.png'
        (dp / name).write_bytes(profile_icon(args.icons, i))
    ca = work / 'ci.pem'
    ca.write_text(ssl.DER_cert_to_PEM_cert((lab / 'identity/ci.der').read_bytes()))
    rat = work / 'rat.der'
    rules = runpy.run_path(str(TOOLS / 'check-info-v3.py'))['default_rat']()
    if args.mep:
        # SGP.22 forbids a PPR1 authorisation rule on MEP cards.
        rules['rat'][0]['pprIds'] = (b'\x20', 3)
    rat.write_bytes(asn1_v3.encode('GetRatResponse', rules))
    phases = [('card', ('refresh',) if args.refresh_cases else ('prepare', 'verify'))]
    card_options, client_options = [], []
    if args.mep:
        phases = [('list', ('mep-list', 'mep-full')), ('reset', ('mep-reset',)), ('switch', ('mep-switch',)), ('busy', ('mep-busy',))]
        card_options = [f'--mep-{args.mep}-ports', '2' if args.mep == 'b' else '3']
        client_options = ['--mep', args.mep]
    with linux['local_smdpp'](args.smdpp.resolve(), dp, args.dp_port, dp / 'server.log', address=ADDRESS):
        for name, clients in phases:
            db = work / f'{name}.redb'
            subprocess.run(init_command(args.vesta, db, linux['EID'], '--rat', rat, *card_options), check=True)
            for phase in clients:
                with linux['mounted'](args, db, lab / 'identity', ADDRESS):
                    subprocess.run([sys.executable, linux['PCSC'], sys.executable, __file__, '--client', phase,
                                    '--lab', lab, '--lpac', args.lpac, '--dp-port', str(args.dp_port),
                                    '--ca', ca, '--icons', dp, *client_options], check=True)


if __name__ == '__main__':
    main()
