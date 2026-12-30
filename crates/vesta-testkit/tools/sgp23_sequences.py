"""Independent SGP.23-1 sequence runs over the software CCID reader."""
from contextlib import contextmanager
from pathlib import Path
import runpy
import shutil
import subprocess

from osmocom.tlv import bertlv_parse_one_rawtag
from pySim.esim.rsp import asn1_v3
import sgp23_enterprise
import sgp23_update
import sgp23_app_mgmt
import sgp23_ports
import sgp23_rpm
import sgp23_rpm_busy
import sgp23_rpm_contact
import sgp23_rpm_enterprise
import sgp23_rpm_list
import sgp23_rpm_metadata
import sgp23_rpm_multi
import sgp23_rpm_notifications
import sgp23_reset
import sgp23_sep
import sgp23_mep
from sgp23 import TERMINAL_PROFILE, fetch_refresh, proactive_response, terminal_profile

from lab_card import init_command


def tool(name):
    return runpy.run_path(str(Path(__file__).with_name(name)))


linux = tool('check-linux.py')
release = tool('check-profile-release.py')
switch = release['switch']
info = tool('check-info-v3.py')
addresses = tool('check-configured-addresses.py')
notifications = switch['notifications']
NOTIFICATIONS = {
    f'4.2.{section}.2.1/{int(index):02}': (operation, index, steps)
    for section, operation in ((14, 'list'), (15, 'retrieve'), (16, 'remove'))
    for index, steps in notifications['STEPS'][operation].items() if index.isdecimal()
}
auth = switch['auth']
rpm = switch['rpm']
delete = tool('check-delete-profile.py')
profiles = delete['INFO']
nickname = tool('check-nickname.py')
QUERIES = {f'4.2.20.2.1/{i:02}': i for i in range(1, len(profiles['FILTERS']) + 1)}
NICKNAMES = {f'4.2.26.2.1/{i:02}': i for i in range(1, 10)}
# Both APDU cases use one profile for success, two for unknown/active targets
# and a third, protected profile for PPR2 rejection.
DELETES = {
    f'4.2.23.2.{section}/{i:02}': (case, i, count)
    for case, nominal, negative in ((3, 1, 2), (4, 3, 4))
    for section, counts in ((nominal, (1, 1)), (negative, (2, 2, 2, 2, 3, 3)))
    for i, count in enumerate(counts, 1)
}
MODES = {'SEP': 'sep', 'MEP-A1': 'a1', 'MEP-A2': 'a2', 'MEP-B': 'b'}
DP1, DP2 = addresses['DP1'], addresses['DP2']
ADDRESSES = {
    '4.2.8.2.1/01': ('', None),
    '4.2.8.2.1/02': (DP1, None),
    '4.2.9.2.1/01': ('', DP1),
    '4.2.9.2.1/02': (DP1, DP2),
    '4.2.9.2.1/03': (DP1, ''),
    '4.2.9.2.1/04': ('', ''),
}
AUTHENTICATED = {sequence: variant for variant, cases in auth['CASES'].items() for sequence in cases}
# For §4.2.18.2.13–14 keep the Variant O eUICC credentials constant as
# the server certificate path changes. The other sequences use matching paths.
INDEPENDENT = {f'4.2.18.2.13/{n:02}': variant for n, variant in enumerate('OABC', 1)}
DISCOVERY = '4.2.18.2.14/01'
INDEPENDENT[DISCOVERY] = 'O'
SERVER_V3 = {f'4.2.18.2.9/{n:02}': variant for n, variant in enumerate('AAABBBCCCA', 1)}
SERVER_ERRORS = {f'4.2.18.2.{family}/{number:02}': variant
                 for family, variant in enumerate('ABC', 10) for number in range(1, 9)}
EMPTY_RESET = {'SEP': '4.2.24.2.2/02', 'MEP-A1': '4.2.24.2.4/01',
               'MEP-A2': '4.2.24.2.6/01', 'MEP-B': '4.2.24.2.8/01'}


SUITES = (sgp23_enterprise, sgp23_rpm, sgp23_rpm_busy, sgp23_rpm_contact, sgp23_rpm_list, sgp23_rpm_metadata, sgp23_rpm_multi,
          sgp23_rpm_notifications, sgp23_rpm_enterprise, sgp23_update, sgp23_app_mgmt, sgp23_ports, sgp23_reset, sgp23_sep)


def checks(mode):
    for suite in SUITES:
        yield from suite.checks(mode)
    yield from ADDRESSES
    yield from AUTHENTICATED
    yield from SERVER_ERRORS
    yield from SERVER_V3
    yield from INDEPENDENT
    for sequence in info['SEQUENCES']:
        if mode == 'SEP' or sequence != '4.2.27.2.1/01':
            yield sequence
    yield from NOTIFICATIONS
    yield from QUERIES
    yield '4.2.20.2.1/26'
    for sequence, (case, _, _) in DELETES.items():
        if case == 4 or mode == 'SEP':
            yield sequence
    yield from NICKNAMES
    yield EMPTY_RESET[mode]
    yield '5.2.4.2.1/01'
    yield '5.2.5.2.1/01'
    if mode != 'MEP-A2':
        yield '5.2.6.2.1/01'
    yield '5.2.8.2.1/01'


def authenticate(store, lab, server, sequence, variant):
    card_variant = 'O' if sequence in INDEPENDENT else variant
    before = store(bytes.fromhex('bf2000'))
    first = asn1_v3.decode('EUICCInfo1', before)
    signer = 'euiccCiPKIdListForSigning' if card_variant == 'O' else 'euiccCiPKIdListForSigningV3'
    chain = auth['CertificateSet'](rpm['certificate'](lab / 'identity', 'ci.der'))
    assert first[signer][0] == chain.root_cert_id
    assert rpm['ci_id'](server) in first['euiccCiPKIdListForVerification']
    build = auth['device_context']
    if sequence == DISCOVERY:
        context = build('07399-BGH7E-T8779', ('smdsOid', '2.999.15'))
    elif sequence in INDEPENDENT or (sequence in SERVER_V3 and sequence[-2:] in ('02', '05', '08')):
        context = build('04386-AGYFT-A74Y8-3F815')
    elif sequence == '4.2.18.2.9/10':
        context = build(rpm=True, iccid=switch['iccids'][0])
    else:
        context = build(imei=sequence in SERVER_V3 and sequence[-2:] in ('03', '06', '09'))
    fields, request = auth['server_request'](
        first['highestSvn'], chain.root_cert_id, auth['get_challenge'](store), context,
        auth['server_credentials'](server, variant, sequence == DISCOVERY),
        legacy=card_variant == 'O', discovery=sequence == DISCOVERY)
    reply = auth['verify_authentication'](store(request), fields, context, chain, lab / 'identity')
    if sequence == '4.2.13.2.4/01':
        current = asn1_v3.decode('EUICCInfo2', store(bytes.fromhex('bf2200')))
        expected = reply['euiccSigned1']['euiccInfo2']
        # The available memory may have changed during authentication.
        del current['extCardResource'], expected['extCardResource']
        assert current == expected
    elif sequence in AUTHENTICATED:
        assert store(bytes.fromhex('bf2000')) == before


def check_info(store, sequence):
    if sequence == '4.2.12.2.1/01':
        assert auth['get_challenge'](store) != auth['get_challenge'](store)
    elif sequence == '4.2.25.2.1/01':
        assert store(bytes.fromhex('bf3e035c015a')) == bytes.fromhex('bf3e125a10' + linux['EID'])
    elif sequence == '4.2.25.2.1/02':
        assert store(bytes.fromhex('bf3e035c016b'), 0x6a80) == b''
    elif sequence == '4.2.27.2.1/01':
        assert store(bytes.fromhex('bf4300')) == asn1_v3.encode('GetRatResponse', info['default_rat']())
    elif sequence == '4.2.13.2.9/01':
        second = asn1_v3.decode('EUICCInfo2', store(bytes.fromhex('bf2200')))
        assert info['bits'](second['treProperties']) == {1, 2}
        assert second['treProductReference'] == info['PLATFORM']
    else:
        if sequence == '4.2.13.2.1/02':
            auth['get_challenge'](store)
        first = asn1_v3.decode('EUICCInfo1', store(bytes.fromhex('bf2000')))
        assert first['lowestSvn'] == bytes.fromhex('020100') and first['highestSvn'] == bytes.fromhex('030100')
        assert first['euiccCiPKIdListForVerification'] and first['euiccCiPKIdListForSigning']
        assert info['bits'](first['euiccRspCapability'])
        if sequence in ('4.2.13.2.1/01', '4.2.13.2.1/02'):
            return
        assert sequence == '4.2.13.2.8/01'
        second = asn1_v3.decode('EUICCInfo2', store(bytes.fromhex('bf2200')))
        assert all(second[key] == value for key, value in first.items())
        assert second['baseProfilePackageVersion'] == bytes.fromhex('020301')
        assert second['additionalProfilePackageVersions'] == [bytes.fromhex('030301')]
        assert second['globalplatformVersion'] >= bytes.fromhex('020300')
        assert second['extCardResource'].startswith(bytes.fromhex('810100'))
        assert info['bits'](second['uiccCapability']) >= {4, 6, 7}
        assert info['bits'](second['euiccRspCapability']) == set(range(25)) - {1, 19}


def change_profile(send, store, port, operation, iccid, *, capability=7, occupied=()):
    """SGP.23-1 §2.2.3.2. Return the active ISD-R channel and newly enabled port."""
    identifier = ('iccid', iccid)
    if operation == 'delete':
        result = notifications['exchange'](store, 'DeleteProfileRequest', identifier, 'DeleteProfileResponse')
        assert result == {'deleteResult': 0}, result
        return store, None

    assert operation in ('enable', 'disable'), operation
    enabling = operation == 'enable'
    target = 1 if port == 'a1' else 0
    fields = {'profileIdentifier': identifier, 'refreshFlag': port != 'a2'}
    if enabling and port == 'a1':
        fields['targetEsimPort'] = target
    name = operation.capitalize() + 'Profile'
    expected = {operation + 'Result': 0}
    if port == 'a2':
        result = notifications['exchange'](store, name + 'Request', fields, name + 'Response')
        if enabling:
            target = sgp23_mep.assigned_a2_port(result, occupied)
        else:
            assert result == expected, result
    else:
        raw, le = proactive_response(store(asn1_v3.encode(name + 'Request', fields), None))
        result = asn1_v3.decode(name + 'Response', raw)
        assert result == expected, result
        if port == 'sep':
            fetch_refresh(send, le, 4)
        else:
            assert le == (14 if port == 'a1' else 11), le
            sgp23_mep.refresh_port(send, port, target, changed=False)

    # A switch clears terminal state. Reinitialize before further operations.
    assert send.power_on()
    switch['initialize_ports'](send, port, capability=capability)
    return rpm['select_isdr'](send), target if enabling else None


def check_notifications(args, port, sequence, lab, send, store):
    operation, index, steps = NOTIFICATIONS[sequence]
    identity = lab / 'identity'
    receipts = {}

    def install(step, address):
        number = 2 if step == 'second' else 1
        peer = lab / 'dp2' if number == 2 else args.lab
        events = {'all': 0xf0, 'no-install': 0x70, 'second': 0x70, 'other': 0x80}[step]
        metadata = switch['operational_metadata'](number, switch['iccids'][number - 1], args.icons,
                                                  events=events, recipient=DP2 if step == 'other' else address)
        receipt, _ = switch['install_order'](store, number, peer / 'smdpp-data/certs', identity,
                                             linux['EID'], address, metadata, bytes.fromhex('b805800388370a'))
        data = asn1_v3.decode('ProfileInstallationResult', receipt)['profileInstallationResultData']
        seq = data['notificationMetadata']['seqNumber']
        assert seq not in receipts
        receipts[seq] = receipt
        return seq, data['transactionId']

    def remove(number):
        result = notifications['exchange'](store, 'NotificationSentRequest', {'seqNumber': number},
                                           'NotificationSentResponse')
        assert result == {'deleteNotificationStatus': 0}

    def change(step):
        nonlocal store
        store, _ = change_profile(send, store, port, step, switch['iccids'][0])

    notifications['check_empty_card'](store)
    expected, metadata, installs = notifications['prepare_notifications'](
        lambda: store, steps, install, remove, change)
    if operation == 'list':
        return notifications['list_notifications'](store, index, expected, metadata)
    if operation == 'remove':
        return notifications['remove_notifications'](store, int(index), metadata)

    # Response order is unspecified. Match complete signed PIRs to the
    # downloads and compare every filtered reply to verified envelopes.
    by_number = {}
    for raw in notifications['retrieve_envelopes'](store):
        kind, entry = asn1_v3.decode('PendingNotification', raw)
        if kind == 'profileInstallationResult':
            seq = entry['profileInstallationResultData']['notificationMetadata']['seqNumber']
            assert raw == receipts[seq]
        else:
            assert kind == 'otherSignedNotification'
            seq = entry['tbsOtherNotification']['seqNumber']
        assert seq not in by_number
        by_number[seq] = raw
    envelopes = [by_number[n] for n in sorted(by_number)]
    notifications['verify_retrieval'](store, identity, int(index), expected, metadata, installs, envelopes)


def check_lifecycle(args, port, session):
    iccid = switch['iccids'][0]
    identity = args.lab / 'identity'
    metadata = asn1_v3.encode('StoreMetadataRequest', {
        'iccid': iccid, 'serviceProviderName': 'SP Name 1', 'profileName': 'Operational Profile Name 1',
        'notificationConfigurationInfo': [
            {'profileManagementOperation': notifications['bit_string'](0x70), 'notificationAddress': address}
            for address in (DP1, DP2)
        ],
    })
    with session() as (_, store):
        receipt, _ = switch['install_order'](store, 1, args.lab / 'smdpp-data/certs', identity,
                                             linux['EID'], DP1, metadata, bytes.fromhex('b805800388370a'))
        numbers = switch['check_queue'](store, identity, [('profileInstallationResult', 1, 128)], receipt)
        switch['acknowledge'](store, numbers)
        seq, = numbers
    for operation, event in [('enable', 64), ('disable', 32), ('delete', 16)]:
        with session() as (send, store):
            change_profile(send, store, port, operation, iccid)
        with session() as (_, store):
            seq = notifications['check_recipients'](store, identity, switch['verify_notification'], event, seq)


def check_profiles(args, port, sequence, work, session):
    if sequence in DELETES:
        case, index, count = DELETES[sequence]
        enabled = 2 if count >= 2 else None
    elif sequence in NICKNAMES:
        index, count = NICKNAMES[sequence], 1
        enabled = 1 if 5 <= index <= 8 else None
    else:
        index, count, enabled = QUERIES[sequence], 3, 1

    ids = profiles['ICCIDS']
    aids = []
    with session() as (send, store):
        for number in range(1, count + 1):
            icon = switch['profile_icon'](args.icons, number)
            (work / f'profile_O{number}.png').write_bytes(icon)
            metadata = switch['operational_metadata'](number, ids[number - 1], work)
            proprietary = bytes.fromhex('b805800388370a') if number == 1 else b''
            _, aid = switch['install_order'](store, number, args.lab / 'smdpp-data/certs', args.lab / 'identity',
                                             linux['EID'], DP1, metadata, proprietary)
            assert aid not in aids
            aids.append(aid)
        if count == 3:
            fields = {'iccid': ids[2], 'profileNickname': 'Nickname 3'}
            result = notifications['exchange'](store, 'SetNicknameRequest', fields, 'SetNicknameResponse')
            assert result == {'setNicknameResult': 0}
        if enabled:
            change_profile(send, store, port, 'enable', ids[enabled - 1])

    if sequence in QUERIES:
        with session() as (_, store):
            def listing(request):
                return store(asn1_v3.encode('ProfileInfoListRequest', request))
            return profiles['verify_queries'](listing, aids, work, only=index)
    if sequence in NICKNAMES:
        with session() as (_, store):
            nickname['verify'](index, 'prepare', store)
    for phase in ('exercise', 'reopen'):
        with session() as (_, store):
            if sequence in NICKNAMES:
                nickname['verify'](index, phase, store)
            else:
                delete['verify_delete'](store, aids, work, case, index, phase)


def execute(args, mode, sequence, work):
    port = MODES[mode]
    db = work / 'vesta.redb'
    for suite in SUITES:
        if sequence in suite.checks(mode):
            return suite.execute(args, mode, sequence, work)
    if sequence == '5.2.5.2.1/01':
        return release['exercise'](args, db, port)
    if sequence == '5.2.6.2.1/01':
        return switch['run'](args, work, port)
    init = init_command(args.vesta, db, linux['EID'])
    if mode != 'SEP':
        init.extend([f'--mep-{port}-ports', '2' if port == 'b' else '3'])
    lab = args.lab
    if sequence in NOTIFICATIONS and 'second' in NOTIFICATIONS[sequence][2]:
        switch['prepare_second_server'](lab, work)
        lab = work
    if sequence in AUTHENTICATED or sequence in SERVER_V3 or sequence in SERVER_ERRORS or sequence in INDEPENDENT:
        init.extend(['--root-ds', auth['DISCOVERY']])
    if sequence in ADDRESSES:
        initial, replacement = ADDRESSES[sequence]
        init.extend(['--root-ds', addresses['ROOT']])
        if initial:
            init.extend(['--default-dp', initial])
    elif sequence == '4.2.27.2.1/01' or sequence in QUERIES or sequence in DELETES:
        rat = work / 'rat.der'
        rules = info['default_rat']()
        if mode != 'SEP':
            rules['rat'][0]['pprIds'] = (bytes([0x20]), 3)
        rat.write_bytes(asn1_v3.encode('GetRatResponse', rules))
        init.extend(['--rat', rat])
    elif sequence == '4.2.13.2.9/01':
        init.extend(['--integrated-tre-remote-memory', info['PLATFORM']])
    elif sequence in SERVER_ERRORS:
        variant = SERVER_ERRORS[sequence]
        server = auth['variant_lab'](lab, variant)
        auth['trusted_identity'](lab, variant, work / 'identity', [variant])
        lab = work
    elif sequence in INDEPENDENT:
        variant = INDEPENDENT[sequence]
        server = auth['variant_lab'](lab, variant)
        identity = work / 'identity'
        identity.mkdir()
        for name in ['ci.der', 'euicc.der', 'euicc-key.pem', 'eum.der']:
            shutil.copy(lab / 'identity' / name, identity)
        shutil.copy(server / 'identity/ci.der', identity / 'server-ci.der')
        for name in ['dpauth.der', 'dppb.der', 'dp-subca.der', 'dp-ci-subca.der']:
            if (server / 'identity' / name).exists():
                shutil.copy(server / 'identity' / name, identity)
        if sequence == DISCOVERY:
            shutil.copy(server / 'identity/dsauth.der', identity)
            (identity / 'ds-address').write_text(auth['DISCOVERY'])
        lab = work
    elif sequence in AUTHENTICATED or sequence in SERVER_V3:
        variant = AUTHENTICATED.get(sequence) or SERVER_V3[sequence]
        lab = server = auth['variant_lab'](lab, variant)
    subprocess.run(init, check=True)

    @contextmanager
    def session():
        with release['reader'](args.vesta, db, lab, linux, address=None if sequence in SERVER_ERRORS else DP1) as send:
            switch['initialize_ports'](send, port)
            yield send, rpm['select_isdr'](send)

    if sequence == '5.2.8.2.1/01':
        return check_lifecycle(args, port, session)
    if sequence in QUERIES or sequence in NICKNAMES or sequence in DELETES:
        return check_profiles(args, port, sequence, work, session)

    def read_addresses(store, expected):
        data = asn1_v3.decode('EuiccConfiguredDataResponse', store(bytes.fromhex('bf3c00')))
        assert data['rootDsAddress'] == addresses['ROOT']
        assert data.get('defaultDpAddress') == (expected or None)

    if sequence == '5.2.4.2.1/01':
        with release['reader'](args.vesta, db, lab, linux, address=DP1) as send:
            fcp = send(bytes.fromhex('00a40004023f0000'))
            tag, _, fields, tail = bertlv_parse_one_rawtag(fcp)
            assert tag == 0x62 and not tail
            for expected in (0xa5, 0x87):
                while fields:
                    tag, _, value, fields = bertlv_parse_one_rawtag(fields)
                    if tag == expected:
                        fields = value
                        break
                else:
                    raise AssertionError(f'Missing MF field {expected:02x}')
            assert fields == b'\x01'
            assert send(bytes.fromhex('80aa000007a9058100830107')) == b''
            terminal_profile(send, TERMINAL_PROFILE)
        return

    with session() as (send, store):
        if sequence in SERVER_ERRORS:
            first = asn1_v3.decode('EUICCInfo1', store(bytes.fromhex('bf2000')))
            return auth['verify_v3_server_error'](store, first, server, variant, int(sequence[-2:]))
        if sequence in ADDRESSES:
            if replacement is None:
                return read_addresses(store, initial)
            request = asn1_v3.encode('SetDefaultDpAddressRequest', {'defaultDpAddress': replacement})
            assert store(request) == bytes.fromhex('bf3f03800100')
            read_addresses(store, replacement)
        elif sequence in AUTHENTICATED or sequence in INDEPENDENT or sequence in SERVER_V3:
            return authenticate(store, lab, server, sequence, variant)
        elif sequence in info['SEQUENCES']:
            return check_info(store, sequence)
        elif sequence in NOTIFICATIONS:
            return check_notifications(args, port, sequence, lab, send, store)
        elif sequence == '4.2.20.2.1/26':
            assert store(bytes.fromhex('bf2d00')) == bytes.fromhex('bf2d02a000')
            return
        elif sequence == EMPTY_RESET[mode]:
            assert store(bytes.fromhex('bf340482020780')) == bytes.fromhex('bf3403800101')
            return
        else:
            raise ValueError(sequence)
    with session() as (_, store):
        read_addresses(store, replacement)


def download_suite(args, mode, curve, work, passed):
    suite = tool('check-cancel-session.py')
    directory = work / 'identity'
    suite['identity'](directory, curve)
    port = MODES[mode]
    db = work / 'vesta.redb'
    rat = work / 'rat.der'
    rules = info['default_rat']()
    ports = []
    if mode != 'SEP':
        ports = [f'--mep-{port}-ports', '2' if port == 'b' else '3']
        rules['rat'][0]['pprIds'] = (bytes([0x20]), 3)
    rat.write_bytes(asn1_v3.encode('GetRatResponse', rules))
    subprocess.run(init_command(args.vesta, db, linux['EID'], '--rat', rat, *ports), check=True)
    with release['reader'](args.vesta, db, work, linux, address=suite['ADDRESS']) as send:
        def reset_card(capability):
            assert send.power_on()
            if mode == 'SEP':
                suite['initialize'](None, send, reset=False, terminal_capability=capability)
            else:
                switch['initialize_ports'](send, port, capability=capability)
            return rpm['select_isdr'](send)

        suite['run_cases'](directory, curve, args.icons, reset_card=reset_card, mep=port if mode != 'SEP' else None, on_pass=passed)
