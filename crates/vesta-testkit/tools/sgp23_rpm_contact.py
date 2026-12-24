"""SGP.23-1 §4.2.28.2.6. Verify ContactPCMP address disclosure and errors."""
from pySim.esim.rsp import asn1_v3

from sgp23_rpm import reader, signed_command
from sgp23_rpm_metadata import LPR, OWNER, TAGS


def checks(mode):
    for number in range(1, 8):
        if number != 4 or mode == 'SEP':  # C350 requires PPR1.
            yield f'4.2.28.2.6/{number:02}'


def execute(args, mode, sequence, work):
    from sgp23_sequences import DP1, MODES, change_profile, delete, info, linux, rpm, switch
    assert sequence in checks(mode)
    case = int(sequence[-2:])
    port = MODES[mode]
    wire = switch['iccids'][0]
    target = delete['UNKNOWN_ICCID'] if case == 3 else wire
    raw = switch['operational_metadata'](1, wire, args.icons)
    metadata = asn1_v3.decode('StoreMetadataRequest', raw)
    del metadata['notificationConfigurationInfo']
    manager = dict(managingDpOid=rpm['manager_oid'](args.lab), rpmType=(b'\x08', 5))
    config = dict(managingDpList=[manager], profileOwnerOid=OWNER)
    metadata['rpmConfiguration'] = config
    rat = None
    if case == 4:
        rat = work / 'rat.der'
        rat.write_bytes(asn1_v3.encode('GetRatResponse', info['default_rat']()))
        metadata.update(profilePolicyRules=(b'\x40', 2), hriServerAddress='testhriserver1.example.com')
        manager.update(managingDpOid='2.999.12', rpmType=(b'\xf8', 5), tagList=TAGS)
    else:
        config['pollingAddress'] = DP1
        if case != 7:
            metadata['lprConfiguration'] = LPR
        if case == 5:
            config['allowedCiPKId'] = bytes(20)

    with reader(args, mode, work, rat) as send:
        send(bytes.fromhex('80aa000007a9058100830187'))
        store = rpm['select_isdr'](send)
        switch['install_order'](store, 1, args.lab / 'smdpp-data/certs', args.lab / 'identity',
                                linux['EID'], DP1, asn1_v3.encode('StoreMetadataRequest', metadata))
        enabled = case not in (5, 6)
        if enabled:
            change_profile(store, port, 'enable', wire)
            assert send.power_on()
            switch['initialize_ports'](send, port)
            store = rpm['select_isdr'](send)
        query = asn1_v3.encode('ProfileInfoListRequest', dict(tagList=bytes.fromhex('5a9f70bc')))
        profile = dict(iccid=wire, profileState=int(enabled))
        if case not in (4, 7):
            profile['lprConfiguration'] = LPR
        listing = asn1_v3.encode('ProfileInfoListResponse', ('profileInfoListOk', [profile]))
        assert store(query) == listing
        fields = dict(iccid=target)
        if case == 2:
            fields['dpiRpm'] = '/dpi_1'
        if case <= 2:
            result = ('contactPcmpResponseOk', LPR)
        else:
            result = ('contactPcmpResponseError', {3: 7, 4: 7, 5: 7, 6: 2, 7: 13}[case])
        signed_command(store, args.lab, ('contactPcmp', fields),
                       dict(iccid=target, rpmCommandResultData=('contactPcmpResult', result)))
        assert store(query) == listing
