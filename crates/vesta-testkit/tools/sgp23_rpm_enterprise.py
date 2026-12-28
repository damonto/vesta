"""SGP.23-1 §4.2.28.2.9. Enterprise rules and signed RPM responses."""
from contextlib import contextmanager

from pySim.esim.rsp import asn1_v3
from sgp23_lists import assert_profiles

import sgp23_mep as mep
from sgp23_rpm import reader, refresh, signed_command
from sgp23_rpm_metadata import OWNER


def checks(mode):
    for case in range(1, 13):
        yield f'4.2.28.2.9/{case:02}'


def enterprise(bits=None):
    config = dict(enterpriseOid='2.888.99', enterpriseName='Enterprise Name 1')
    if bits is not None:
        flags = (bytes([bits]), 9 - (bits & -bits).bit_length()) if bits else (b'', 0)
        config['enterpriseRules'] = dict(enterpriseRuleBits=flags, numberOfNonEnterpriseProfiles=0)
    return config


def inspect(store, iccid, tags, **fields):
    query = dict(searchCriteria=('iccid', iccid), tagList=bytes.fromhex(tags))
    expected = ('profileInfoListOk', [dict(iccid=iccid, **fields)])
    assert store(asn1_v3.encode('ProfileInfoListRequest', query)) == asn1_v3.encode(
        'ProfileInfoListResponse', expected)


def update(store, lab, wire, code=0, **changes):
    operation = ('updateMetadata', dict(iccid=wire, updateMetadataRequest=changes))
    result = dict(iccid=wire, rpmCommandResultData=('updateMetadataResult', code))
    signed_command(store, lab, operation, result, enterprise=True)


@contextmanager
def prepared(args, mode, case, work):
    from sgp23_sequences import DP1, MODES, change_profile, linux, rpm, switch
    port = MODES[mode]
    capability = 7 if case == 9 else 0x27
    profiles = []

    with reader(args, mode, work, capability=capability) as send:
        store = rpm['select_isdr'](send)

        profile_port = None

        def local(profile, enable):
            nonlocal store, profile_port
            operation = 'enable' if enable else 'disable'
            store, profile_port = change_profile(send, store, port, operation, profile['iccid'],
                                                 capability=capability, occupied=(profile_port,))
            profile['profileState'] = int(enable)

        def install(number, config, *, reference=0, enabled=False, tags=None):
            wire = switch['iccids'][number - 1]
            raw = switch['operational_metadata'](number, wire, args.icons)
            metadata = asn1_v3.decode('StoreMetadataRequest', raw)
            del metadata['notificationConfigurationInfo']
            manager = dict(managingDpOid=rpm['manager_oid'](args.lab), rpmType=(b'\x80', 1))
            if tags:
                manager['tagList'] = bytes.fromhex(tags)
            permissions = dict(managingDpList=[manager], profileOwnerOid=OWNER)
            if case == 8:
                manager.update(rpmType=(b'\xf8', 5), tagList=bytes.fromhex('99ba9bbcbd9f1f'))
                metadata['serviceDescription'] = (b'\xc0', 2)
            elif case != 11 or number == 1:
                permissions['pollingAddress'] = DP1
            if config is not None:
                metadata['enterpriseConfiguration'] = config
            # SGP.22 §5.5.3 forbids installing the reference bit. Authorise
            # the setup update, then restore the Annex G permissions in it.
            metadata['rpmConfiguration'] = permissions
            if reference:
                setup = dict(manager, tagList=bytes.fromhex('babd'))
                metadata['rpmConfiguration'] = dict(permissions, managingDpList=[setup])
            _, aid = switch['install_order'](store, number, args.lab / 'smdpp-data/certs', args.lab / 'identity',
                                             linux['EID'], DP1, asn1_v3.encode('StoreMetadataRequest', metadata))
            keys = ('iccid', 'serviceProviderName', 'profileName', 'iconType', 'icon')
            profile = dict(isdpAid=aid, profileClass=2, profileState=0, **{k: metadata[k] for k in keys})
            profiles.append(profile)
            if enabled or reference:
                local(profile, True)
            if reference:
                config = enterprise(reference)
                update(store, args.lab, wire, rpmConfiguration=permissions, enterpriseConfiguration=config)
                if not enabled:
                    local(profile, False)
            if config is not None:
                inspect(store, wire, '5ababd', rpmConfiguration=permissions, enterpriseConfiguration=config)
            return profile

        if case in (1, 3):
            install(1, enterprise(0x60), reference=0xe0)
        elif case == 2:
            install(2, enterprise(0x60), reference=0xe0, enabled=True)
            install(1, enterprise(0), tags='bd')
        elif case in (4, 5):
            if case == 5:
                # Switch to Profile 1 while Profile 2 is still enabled.
                old = install(2, enterprise(0x60), reference=0xe0, enabled=True)
            install(1, enterprise(0), enabled=True, tags='bd')
            if case == 5 and port != 'a2':
                old['profileState'] = 0
        elif case in (6, 7):
            install(1, enterprise(0x20), reference=0xa0, enabled=True, tags='bd')
        elif case == 8:
            install(2, enterprise(0x60), reference=0xe0, enabled=True)
        elif case in (9, 10):
            install(1, enterprise(), enabled=case == 10, tags='99bd')
            if case == 9:
                install(2, None)
        else:
            mask = 0xc0 if case == 11 else 0xe0
            install(2, enterprise(mask & 0x7f), reference=mask)
            if case == 11:
                install(1, None)
            else:
                install(1, enterprise(0), tags='bd')

        yield send, store, profile_port, profiles, capability


def execute(args, mode, sequence, work):
    from sgp23_sequences import MODES, rpm, switch
    assert sequence in checks(mode)
    case = int(sequence[-2:])
    port = MODES[mode]
    first, second = switch['iccids'][:2]
    with prepared(args, mode, case, work) as (send, store, profile_port, profiles, capability):
        def directory():
            reply = asn1_v3.decode('ProfileInfoListResponse', store(bytes.fromhex('bf2d00')))
            assert_profiles(reply, profiles)

        directory()
        if case == 8:
            fields = dict(searchCriteria=('iccid', second), tagList=bytes.fromhex('5abd9f1f'))
            entry = dict(iccid=second, enterpriseConfiguration=enterprise(0xe0), serviceDescription=(b'\xc0', 2))
            expected = dict(rpmCommandResultData=('listProfileInfoResult', ('profileInfoListOk', [entry])))
            signed_command(store, args.lab, ('listProfileInfo', fields), expected, enterprise=True)
        elif case == 2:
            expected = dict(iccid=first, rpmCommandResultData=('enableResult', {'enableResult': 7}))
            signed_command(store, args.lab, ('enable', dict(iccid=first)), expected, enterprise=True, proactive=True)
            assert send.power_on()
            switch['initialize_ports'](send, port, capability=capability)
            store = rpm['select_isdr'](send)
            directory()
            if port != 'sep':
                mep.select_port(send, profile_port)
            send(bytes.fromhex('00a4000c022fe2'))
            assert send(bytes.fromhex('00b000000a')) == second
        elif case in (4, 5, 6, 7, 10):
            update(store, args.lab, first, 6 if case == 10 else 0, enterpriseConfiguration=enterprise(0xe0))
            inspect(store, first, '5abd', enterpriseConfiguration=enterprise(None if case == 10 else 0xe0))
            if case == 5:
                inspect(store, second, '5abd', enterpriseConfiguration=enterprise(0x60))
        else:
            success = case in (1, 3, 9)
            expected = dict(iccid=first, rpmCommandResultData=('enableResult', {'enableResult': 0 if success else 6}))
            le = signed_command(store, args.lab, ('enable', dict(iccid=first)), expected,
                                enterprise=case != 9, proactive=success)
            if success:
                store, profile_port = refresh(send, port, le, capability=capability)
                profiles[0]['profileState'] = 1
        directory()
        if case in (1, 3):
            request = asn1_v3.encode('ProfileInfoListRequest', dict(searchCriteria=('iccid', first)))
            assert_profiles(asn1_v3.decode('ProfileInfoListResponse', store(request)), profiles)
            if port in ('a1', 'a2'):
                mep.select_port(send, profile_port)
            assert not send(bytes.fromhex('00a4000c022fe2'))
            assert send(bytes.fromhex('00b000000a')) == first
