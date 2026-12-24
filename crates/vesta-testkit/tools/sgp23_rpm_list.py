"""SGP.23-1 §4.2.28.2.4. Signed ListProfileInfo responses on SEP."""
from pySim.esim.rsp import asn1_v3

from sgp23 import fetch_refresh, proactive_response
from sgp23_rpm import reader, signed_command
from sgp23_rpm_metadata import OWNER, TAGS


def checks(mode):
    if mode == 'SEP':
        for number in range(1, 15):
            yield f'4.2.28.2.4/{number:02}'


def execute(args, mode, sequence, work):
    from sgp23_sequences import DP1, change_profile, delete, info, linux, notifications, profiles, rpm, switch
    case = int(sequence[-2:])
    ids = profiles['ICCIDS']
    rat = work / 'rat.der'
    rat.write_bytes(asn1_v3.encode('GetRatResponse', info['default_rat']()))
    oid = rpm['manager_oid'](args.lab)
    with reader(args, mode, work, rat) as send:
        send(bytes.fromhex('80aa000007a9058100830187'))
        store = rpm['select_isdr'](send)
        records = []
        for number in range(1, 4 if case <= 9 else 2):
            wire = ids[number - 1]
            raw = switch['operational_metadata'](number, wire, args.icons)
            data = asn1_v3.decode('StoreMetadataRequest', raw)
            data.pop('notificationConfigurationInfo', None)
            data.pop('profilePolicyRules', None)
            manager = dict(managingDpOid='2.999.12' if case in (10, 13) else oid,
                           rpmType=(b'\xf8', 5), tagList=TAGS)
            config = dict(managingDpList=[manager], profileOwnerOid='2.888.99' if number == 2 else OWNER)
            data['rpmConfiguration'] = config
            if case == 10:
                manager['rpmType'] = (b'\x80', 1)
                del manager['tagList']
                config['pollingAddress'] = DP1
            elif case in (11, 14):
                config.update(pollingAddress=DP1, allowedCiPKId=bytes(20))
            elif number == 1:
                data.update(profilePolicyRules=(b'\x40', 2), hriServerAddress='testhriserver1.example.com')
            elif number == 2:
                data['serviceDescription'] = (b'\xc0', 2)
                manager['tagList'] += bytes.fromhex('9f1f')
            else:
                manager.update(rpmType=(b'\xf0', 4), tagList=TAGS[1:])
                data.update(hriServerAddress='testhriserver3.example.com',
                            lprConfiguration=dict(pcmpAddress='testpcmp3.example.com'))
            _, aid = switch['install_order'](store, number, args.lab / 'smdpp-data/certs', args.lab / 'identity',
                                             linux['EID'], DP1, asn1_v3.encode('StoreMetadataRequest', data))
            records.append(dict(data, isdpAid=aid, profileClass=2, profileState=0))

        if case <= 9:
            nickname = dict(iccid=ids[2], profileNickname='Nickname 3')
            assert notifications['exchange'](store, 'SetNicknameRequest', nickname, 'SetNicknameResponse') == {
                'setNicknameResult': 0}
            records[2].update(nickname)
            change_profile(store, 'sep', 'enable', ids[0])
            records[0]['profileState'] = 1
            assert send.power_on()
            switch['initialize_ports'](send, 'sep')
            store = rpm['select_isdr'](send)

        if case in (2, 4, 5, 9, 13, 14):
            search = ('profileOwnerOid', '2.888.999' if case == 9 else OWNER)
        else:
            target = {6: ids[1], 7: delete['UNKNOWN_ICCID']}.get(case, ids[0])
            search = ('iccid', target)
        fields = dict(searchCriteria=search)
        # The original PDF (p. 548) gives BD9F1F for #08. Its result argument
        # is the same {} as the unknown-ICCID case, interpreted here as an empty list.
        tags = {3: '99', 4: 'ba5a', 5: 'ba9bbc5a', 6: '5aba9f1f', 8: 'bd9f1f'}.get(case, '5a')
        if case > 2:
            fields['tagList'] = bytes.fromhex(tags)

        if case == 12:
            enable = asn1_v3.encode('EnableProfileRequest', {
                'profileIdentifier': ('isdpAid', records[0]['isdpAid']), 'refreshFlag': True})
            pending = None

            def after_enable(raw, expected=0x9000):
                nonlocal pending
                if raw.startswith(bytes.fromhex('bf44')):
                    data, pending = proactive_response(store(enable, None, case3=True))
                    assert not data
                return store(raw, expected)

            expected = dict(rpmCommandResultData=('listProfileInfoResult', ('profileInfoListError', 11)))
            size = signed_command(after_enable, args.lab, ('listProfileInfo', fields), expected, proactive=True)
            assert size == pending
            fetch_refresh(send, size, 4)
            send.power_on()
            switch['initialize_ports'](send, 'sep')
            rpm['select_isdr'](send)
            return

        if case <= 2:
            keys = ('iccid', 'isdpAid', 'profileState', 'profileNickname', 'serviceProviderName',
                    'profileName', 'iconType', 'icon', 'profileClass')
        else:
            keys = {3: ('profilePolicyRules',), 4: ('iccid', 'rpmConfiguration'),
                    5: ('iccid', 'rpmConfiguration', 'hriServerAddress', 'lprConfiguration'),
                    6: ('iccid', 'rpmConfiguration', 'serviceDescription')}.get(case, ())
        selected = {1: [0], 2: [0, 2], 3: [0], 4: [0, 2], 5: [0, 2], 6: [1]}.get(case, [])
        entries = [{k: records[i][k] for k in keys if k in records[i]} for i in selected]
        result = dict(rpmCommandResultData=('listProfileInfoResult', ('profileInfoListOk', entries)))
        signed_command(store, args.lab, ('listProfileInfo', fields), result)
