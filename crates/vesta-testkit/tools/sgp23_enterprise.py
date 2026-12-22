"""Enterprise Profile download cases from SGP.23-1 §4.2.5.2.3."""
from pySim.esim import rsp, saip
from sgp23 import make_operational_package, profile_icon


def check_enterprise_downloads(store, enterprise_terminal, start_download, receipt, promote_reference, curve, icons):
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
        print(f'4.2.5.2.3/{number:02} passed ({curve})', flush=True)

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
    download(first, **standard(1), profilePolicyRules=(bytes([0x40]), 2))
    download(second, error=19, enterpriseConfiguration=enterprise)
    inspect(first, [{'iccid': first['iccid']}])
    passed(4)
    reset()

    rpm = {'managingDpList': [{'managingDpOid': '2.999.10', 'rpmType': (b'', 0),
                                'tagList': bytes([0xbd])}], 'profileOwnerOid': '2.999.12'}
    download(first, enterpriseConfiguration=rules(0x60), rpmConfiguration=rpm)
    enable = dict(profileIdentifier=('iccid', first['iccid']), refreshFlag=False)
    raw = store(encode('EnableProfileRequest', enable))
    assert decode('EnableProfileResponse', raw)['enableResult'] == 0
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
