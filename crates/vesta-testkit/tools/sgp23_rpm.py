"""SGP.23-1 §§4.2.28.2.1–3 and shared signed RPM procedures."""
from contextlib import contextmanager
import subprocess

import sgp23_mep as mep
from sgp23 import fetch_refresh
from pySim.esim.rsp import asn1_v3


OPERATIONS = {
    'enable': (0, 7, 7, 7, 10, 2, 3, None, None, None),
    'disable': (0, 7, 7, 7, 2, 3),
    'delete': (0, 7, 7, 7, 2, 3),
}
SEP_ONLY = {('enable', 5), ('enable', 7), ('disable', 6)}
CASES = {f'4.2.28.2.{section}/{number:02}': (op, number, code)
         for section, (op, codes) in enumerate(OPERATIONS.items(), 1)
         for number, code in enumerate(codes, 1)}


def checks(mode):
    for sequence, (op, number, _) in CASES.items():
        if mode == 'SEP' or (op, number) not in SEP_ONLY:
            yield sequence


@contextmanager
def reader(args, mode, work, rat=None, *, capability=7):
    from sgp23_sequences import DP1, MODES, linux, release, switch
    db = work / 'card.db'
    port = MODES[mode]
    init = [args.vesta, 'init', db, linux['EID']]
    if mode != 'SEP':
        init.extend([f'--mep-{port}-ports', '2' if port == 'b' else '3'])
    if rat is not None:
        init.extend(['--rat', rat])
    subprocess.run(init, check=True)
    with release['reader'](args.vesta, db, args.lab, linux, address=DP1) as send:
        send.power_on()
        switch['initialize_ports'](send, port, capability=capability)
        yield send


@contextmanager
def session(args, mode, work, rat=None):
    from sgp23_sequences import rpm
    with reader(args, mode, work, rat) as send:
        yield rpm['select_isdr'](send)


def signed_command(store, lab, operation, expected, *, proactive=False, fault=None, enterprise=False):
    command = {'continueOnFailure': None, 'rpmCommandDetails': operation}
    return signed_commands(store, lab, [command], [expected], proactive=proactive, fault=fault, enterprise=enterprise)


def signed_commands(store, lab, commands, expected, *, proactive=False, fault=None, enterprise=False):
    from sgp23_sequences import DP1, switch, tool
    signed = tool('check-rpm-switch.py')['signed_package']
    metadata, le = signed(store, lab, DP1, commands, expected,
                          context_iccid=switch['iccids'][0], proactive=proactive, fault=fault, enterprise=enterprise)
    assert metadata['seqNumber'] >= 0
    assert metadata == {'seqNumber': metadata['seqNumber'], 'notificationAddress': DP1,
                        'profileManagementOperation': (b'\x01', 8)}, metadata
    return le


def refresh(send, port, le, *, capability=7):
    from sgp23_sequences import rpm, switch
    if port in ('a1', 'a2'):
        request = send(bytes([0x80, 0x12, 0, 0, le]))
        assert request == bytes.fromhex('d00c810301790082028182920101'), request.hex()
        send(bytes.fromhex('801400000c810301790082028281830100'))
        mep.select_port(send, 1)
        le = 11
    fetch_refresh(send, le, 4)
    assert send.power_on()
    switch['initialize_ports'](send, port, capability=capability)
    return rpm['select_isdr'](send)


def execute(args, mode, sequence, work):
    from sgp23_sequences import DP1, MODES, change_profile, delete, info, linux, rpm, switch
    assert sequence in checks(mode)
    op, case, code = CASES[sequence]
    port = MODES[mode]
    iccid = switch['iccids'][0]
    target = delete['UNKNOWN_ICCID'] if case == 2 else iccid
    manager = '2.999.12' if case == 3 else rpm['manager_oid'](args.lab)
    permission = {'enable': (b'\x80', 1), 'disable': (b'\x40', 2), 'delete': (b'\x20', 3)}[op]
    policy = {('enable', 7): 2, ('disable', 6): 1, ('delete', 6): 1}.get((op, case))
    rat = None
    if policy:
        rules = info['default_rat']()
        if mode != 'SEP':
            rules['rat'][0]['pprIds'] = (b'\x20', 3)
        rat = work / 'rat.der'
        rat.write_bytes(asn1_v3.encode('GetRatResponse', rules))

    with reader(args, mode, work, rat) as send:
        store = rpm['select_isdr'](send)

        def install(number, enabled):
            wire = switch['iccids'][number - 1]
            raw = switch['operational_metadata'](number, wire, args.icons)
            metadata = asn1_v3.decode('StoreMetadataRequest', raw)
            del metadata['notificationConfigurationInfo']
            metadata['rpmConfiguration'] = {
                'managingDpList': [{'managingDpOid': manager, 'rpmType': permission}],
                'pollingAddress': DP1, 'profileOwnerOid': '2.888.9'}
            if case == 4:
                metadata['rpmConfiguration']['allowedCiPKId'] = bytes(20)
            if number == policy:
                metadata['profilePolicyRules'] = (b'\x20', 3) if op == 'delete' else (b'\x40', 2)
            _, aid = switch['install_order'](store, number, args.lab / 'smdpp-data/certs', args.lab / 'identity',
                                             linux['EID'], DP1, asn1_v3.encode('StoreMetadataRequest', metadata))
            if enabled:
                change_profile(store, port, 'enable', wire)
            fields = ('iccid', 'serviceProviderName', 'profileName', 'iconType', 'icon')
            return dict(isdpAid=aid, profileClass=2, profileState=int(enabled),
                        **{key: metadata[key] for key in fields})

        def listing(fields):
            return asn1_v3.decode('ProfileInfoListResponse', store(asn1_v3.encode('ProfileInfoListRequest', fields)))

        profiles = []
        if op == 'enable' and case == 7:
            profiles.append(install(2, True))
        enabled = {'enable': case == 6, 'disable': case != 5, 'delete': case == 5}[op]
        profile = install(1, enabled)
        profiles.append(profile)
        if op == 'enable' and case == 5:
            profiles.append(install(2, True))
        # A local switch clears the target port's TERMINAL PROFILE. Repeat
        # initialization before starting the common RPM procedure.
        if any(entry['profileState'] for entry in profiles):
            assert send.power_on()
            switch['initialize_ports'](send, port)
            store = rpm['select_isdr'](send)
        assert listing({}) == ('profileInfoListOk', profiles)
        operation = (op, {'iccid': target})
        if case == 10:
            tx = bytes(range(16))
            content = {'transactionId': tx, 'rpmPackage': [{'continueOnFailure': None, 'rpmCommandDetails': operation}]}
            request = asn1_v3.encode('LoadRpmPackageRequest', {'smdpSigned3': content, 'smdpSignature3': bytes(64)})
            assert asn1_v3.decode('LoadRpmPackageResult', store(request)) == (
                'loadRpmPackageResultNotSigned', {'transactionId': tx, 'loadRpmPackageErrorCodeNotSigned': 4})
        else:
            result = op + 'Result'
            expected = {'iccid': target, 'rpmCommandResultData': (result, {result: code})}
            le = signed_command(store, args.lab, operation, expected, proactive=case == 1 and op != 'delete',
                                fault={8: 'transaction', 9: 'signature'}.get(case))
            if le is not None:
                store = refresh(send, port, le)
                profile['profileState'] = int(op == 'enable')
            elif code == 0:
                profiles.remove(profile)
        query = {} if case == 2 or (op == 'enable' and case == 5) else {'searchCriteria': ('iccid', iccid)}
        assert listing(query) == ('profileInfoListOk', [profile] if query and profiles else profiles)
        if case == 1 and op != 'delete':
            if port in ('a1', 'a2'):
                mep.select_port(send, 1)
            assert send(bytes.fromhex('00a4000c022fe2'), 0x9000 if op == 'enable' else 0x6a82) == b''
            if op == 'enable':
                assert send(bytes.fromhex('00b000000a')) == iccid
