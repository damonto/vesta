"""Enterprise Profile download cases from SGP.23-1 §4.2.5.2.3."""
from pySim.esim import rsp, saip
from sgp23 import make_operational_package, profile_icon
from sgp23_mep import assigned_a2_port


def check_enterprise_downloads(store, enterprise_terminal, start_download, receipt, promote_reference, on_pass, icons, mep):
    encode, decode = rsp.asn1_v3.encode, rsp.asn1_v3.decode
    first = dict(iccid=bytes.fromhex('989209012143658709f5'), serviceProviderName='SP Name 1',
                 profileName='Operational Profile Name 1', profileOwner={'mccMnc': bytes.fromhex('92f918')})
    second = dict(iccid=bytes.fromhex('989209013254769810f9'), serviceProviderName='SP Name 2',
                  profileName='Operational Profile Name 2', profileOwner={'mccMnc': bytes.fromhex('92f928')})
    package2 = make_operational_package(2, second['iccid'], bytes.fromhex('082999281132547697'))
    enterprise = dict(enterpriseOid='2.888.99', enterpriseName='Enterprise Name 1')

    def standard(number):
        icon = profile_icon(icons, number)
        return dict(profileClass=2, iconType=1, icon=icon, notificationConfigurationInfo=[
            {'profileManagementOperation': (bytes([0xf0]), 4), 'notificationAddress': f'testsmdpplus{number}.example.com'}])

    def rules(bits):
        return dict(enterprise, enterpriseRules={'enterpriseRuleBits': (bytes([bits]), 3),
                                                 'numberOfNonEnterpriseProfiles': 0})

    def inspect(profile, expected):
        query = {'searchCriteria': ('iccid', profile['iccid']), 'tagList': bytes.fromhex('5abd')}
        # Compare the DER directly as asn1tools misdecodes the first two arcs of this OID.
        assert store(encode('ProfileInfoListRequest', query)) == encode(
            'ProfileInfoListResponse', ('profileInfoListOk', expected))

    def download(profile, error=None, **extra):
        metadata = dict(profile, **extra)
        encoded = encode('StoreMetadataRequest', metadata)
        tx, parts = start_download(store_metadata=encoded, package=package2 if profile is second else None)
        for segment in parts:
            raw = store(segment)
            if raw:
                outcome = receipt(tx, raw, profile['iccid'])
                break
        else:
            raise AssertionError('Missing installation receipt')
        if error is None:
            assert segment[0] == 0x86 and next(parts, None) is None
            assert outcome[0] == 'successResult', outcome
            assert saip.asn1.decode('EUICCResponse', outcome[1]['ppiResponse']) == {'peStatus': [{'status': 0}]}
            expected = {'iccid': profile['iccid']}
            if 'enterpriseConfiguration' in metadata:
                expected['enterpriseConfiguration'] = metadata['enterpriseConfiguration']
            inspect(profile, [expected])
        else:
            assert segment[0] == 0x88
            assert outcome == ('errorResult', {'bppCommandId': 2, 'errorReason': error}), outcome
            inspect(profile, [])

    def reset():
        raw = store(encode('EuiccMemoryResetRequest', {'resetOptions': (bytes([0x80]), 1)}))
        assert decode('EuiccMemoryResetResponse', raw)['resetResult'] == 0

    def passed(number):
        on_pass(f'4.2.5.2.3/{number:02}')

    download(first, enterpriseConfiguration=enterprise)
    passed(6)
    reset()
    download(first, error=18, enterpriseConfiguration=rules(0x60))
    passed(7)

    store = enterprise_terminal()
    download(first, enterpriseConfiguration=rules(0x60))
    passed(1)
    reset()
    download(first, **standard(1))
    download(second, enterpriseConfiguration=enterprise)
    passed(2)
    reset()
    download(first, error=21, enterpriseConfiguration=rules(0xe0))
    passed(3)
    if not mep:  # Sequence 4 requires PPR1.
        download(first, **standard(1), profilePolicyRules=(bytes([0x40]), 2))
        download(second, error=19, enterpriseConfiguration=enterprise)
        inspect(first, [{'iccid': first['iccid']}])
        passed(4)
        reset()

    rpm = {'managingDpList': [{'managingDpOid': '2.999.10', 'rpmType': (b'', 0),
                                'tagList': bytes([0xbd])}], 'profileOwnerOid': '2.999.12'}
    download(first, enterpriseConfiguration=rules(0x60), rpmConfiguration=rpm)
    enable = dict(profileIdentifier=('iccid', first['iccid']), refreshFlag=False)
    target = {'targetEsimPort': 1} if mep == 'a1' else {}
    raw = store(encode('EnableProfileRequest', dict(enable, **target)))
    reply = decode('EnableProfileResponse', raw)
    if mep == 'a2':
        assigned_a2_port(reply)
    else:
        assert reply == {'enableResult': 0}, reply
    reference = rules(0xe0)
    promote_reference(first['iccid'], reference)
    download(second, error=22, **standard(2))
    inspect(first, [{'iccid': first['iccid'], 'enterpriseConfiguration': reference}])
    passed(5)
    disable = encode('DisableProfileRequest', enable)
    assert decode('DisableProfileResponse', store(disable))['disableResult'] == 0
    reset()
    download(first, enterpriseConfiguration=enterprise)
    download(second, error=20, enterpriseConfiguration=dict(enterprise, enterpriseOid='2.888.999'))
    inspect(first, [{'iccid': first['iccid'], 'enterpriseConfiguration': enterprise}])
    passed(8)
    reset()


def checks(mode):
    for number in range(1, 5):
        yield f'4.2.2.2.2/{number:02}'


def execute(args, mode, sequence, work):
    """Exercise the four ES6 enterprise updates through the active MNO-SD."""
    from sgp23_mep import select_port
    from sgp23_rpm import reader
    from sgp23_rpm_enterprise import enterprise, inspect, update as update_reference
    from sgp23_rpm_metadata import OWNER
    from sgp23_sequences import DP1, MODES, change_profile, linux, rpm, switch
    from sgp23_update import update

    number = int(sequence[-2:])
    first, second = switch['iccids'][:2]
    port = MODES[mode]
    encode = rsp.asn1_v3.encode
    with reader(args, mode, work, capability=0x27) as send:
        store = rpm['select_isdr'](send)

        def install(index, config, *, allow_update=False):
            metadata = dict(iccid=switch['iccids'][index - 1], serviceProviderName=f'SP Name {index}',
                            profileName=f'Operational Profile Name {index}',
                            profileOwner=dict(mccMnc=bytes.fromhex('92f918' if index == 1 else '92f928')))
            if config is not None:
                metadata['enterpriseConfiguration'] = config
            if allow_update:
                manager = dict(managingDpOid=rpm['manager_oid'](args.lab), rpmType=(b'\x80', 1),
                               tagList=bytes.fromhex('bd'))
                metadata['rpmConfiguration'] = dict(managingDpList=[manager], profileOwnerOid=OWNER)
            switch['install_order'](store, index, args.lab / 'smdpp-data/certs', args.lab / 'identity',
                                    linux['EID'], DP1, encode('StoreMetadataRequest', metadata))

        def change(operation, iccid):
            nonlocal store
            store, assigned = change_profile(send, store, port, operation, iccid, capability=0x27)
            return assigned

        initial = enterprise(None if number == 4 else 0x60)
        install(1, initial)
        if number == 2:
            # SGP.22 §5.5.3 sets the reference bit only after installation.
            install(2, enterprise(0x20), allow_update=True)
            change('enable', second)
            update_reference(store, args.lab, second, enterpriseConfiguration=enterprise(0xa0))
            inspect(store, second, '5abd', enterpriseConfiguration=enterprise(0xa0))
            change('disable', second)
        elif number == 3:
            install(2, None)

        profile_port = change('enable', first)
        inspect(store, first, '5abd', enterpriseConfiguration=initial)
        if port in ('a1', 'a2'):
            select_port(send, profile_port)
        fields, tail = rpm['field'](encode('UpdateMetadataRequest', {'enterpriseConfiguration': enterprise(0xe0)}),
                                    0xbf2a)
        assert not tail
        update(send, fields, 0x6985 if number == 4 else 0x9000)
        if port in ('a1', 'a2'):
            select_port(send, 0)
        inspect(store, first, '5abd', enterpriseConfiguration=initial if number == 4 else enterprise(0xe0))
        if number == 2:
            inspect(store, second, '5abd', enterpriseConfiguration=enterprise(0x20))
