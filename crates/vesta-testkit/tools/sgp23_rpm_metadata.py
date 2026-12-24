"""SGP.23-1 §4.2.28.2.5. Signed UpdateMetadata and independent ES10c readback."""
from pySim.esim.rsp import asn1_v3

from sgp23_rpm import session, signed_command

TAGS = bytes.fromhex('99ba9bbc')
OWNER = '2.888.9'
LPR = {'pcmpAddress': 'testpcmp1.example.com'}
HRI = 'testhriserver3.example.com'


def checks(mode):
    for number in range(1, 13) if mode == 'SEP' else (9,):
        yield f'4.2.28.2.5/{number:02}'


def execute(args, mode, sequence, work):
    from sgp23_sequences import DP1, delete, info, linux, rpm, switch
    assert sequence in checks(mode)
    case = int(sequence[-2:])
    iccid = switch['iccids'][0]
    target = delete['UNKNOWN_ICCID'] if case == 6 else iccid
    oid = rpm['manager_oid'](args.lab)
    manager = dict(managingDpOid='2.999.12' if case == 7 else oid, tagList=TAGS)
    config = dict(managingDpList=[manager], profileOwnerOid=OWNER)
    raw = switch['operational_metadata'](1, iccid, args.icons)
    metadata = asn1_v3.decode('StoreMetadataRequest', raw)
    del metadata['notificationConfigurationInfo']
    metadata['rpmConfiguration'] = config
    rat = None
    if case == 9:
        config['allowedCiPKId'] = bytes(20)
    else:
        rat = work / 'rat.der'
        rat.write_bytes(asn1_v3.encode('GetRatResponse', info['default_rat']()))
        if case in (1, 10):
            manager['tagList'] = b'\x99'
            config['pollingAddress'] = DP1
            metadata['profilePolicyRules'] = (b'\x60' if case == 1 else b'\xe0', 3)
        else:
            manager['rpmType'] = (b'\xf8', 5)
            if case == 8:
                manager['tagList'] = TAGS[:-1]
            metadata.update(profilePolicyRules=(b'\x40', 2), hriServerAddress='testhriserver1.example.com')

    replacement = dict(managingDpList=[dict(managingDpOid=oid, rpmType=(b'\xf0', 4), tagList=TAGS)],
                       profileOwnerOid=OWNER)
    changes, tags, code = {
        1: (dict(profilePolicyRules=(b'\x20', 3)), '5a99', 0),
        2: (dict(rpmConfiguration=replacement), '5aba', 0),
        3: (dict(hriServerAddress=HRI), '5a9b', 0),
        4: (dict(lprConfiguration=LPR), '5abc', 0),
        5: (dict(rpmConfiguration=replacement, hriServerAddress=HRI, lprConfiguration=LPR), 'ba9bbc', 0),
        10: (dict(profilePolicyRules=(b'\xa0', 3)), '5a99', 12),
        # The encoder cannot represent an empty RpmConfiguration. Replace
        # the same-length placeholder with BA 00 before signing.
        11: (dict(hriServerAddress=''), '5aba', 14),
        12: (dict(rpmConfiguration=dict(replacement, profileOwnerOid='2.888.99')), '5aba', 14),
    }.get(case, (dict(lprConfiguration=LPR), '5abc', 7))
    with session(args, mode, work, rat) as store:
        switch['install_order'](store, 1, args.lab / 'smdpp-data/certs', args.lab / 'identity',
                                linux['EID'], DP1, asn1_v3.encode('StoreMetadataRequest', metadata))
        operation = ('updateMetadata', dict(iccid=target, updateMetadataRequest=changes))
        expected = dict(iccid=target, rpmCommandResultData=('updateMetadataResult', code))
        signed_command(store, args.lab, operation, expected, fault='empty_config' if case == 11 else None)
        query = dict(searchCriteria=('iccid', iccid), tagList=bytes.fromhex(tags))
        entry = {} if case == 5 else dict(iccid=iccid)
        if not code:
            entry.update(changes)
        elif case == 10:
            entry['profilePolicyRules'] = metadata['profilePolicyRules']
        elif case in (11, 12):
            entry['rpmConfiguration'] = config
        # Compare DER directly to preserve the multi-octet initial OID arcs.
        response = store(asn1_v3.encode('ProfileInfoListRequest', query))
        wanted = asn1_v3.encode('ProfileInfoListResponse', ('profileInfoListOk', [entry]))
        assert response == wanted, (response.hex(), wanted.hex())
