"""SGP.23-1 §4.2.28.2.7. Multiple commands in one signed RPM package."""
from contextlib import contextmanager

from pySim.esim.rsp import asn1_v3
from sgp23_lists import assert_profiles

from sgp23_rpm import reader, refresh, signed_commands
from sgp23_rpm_metadata import LPR, OWNER, TAGS


def checks(mode):
    for number in range(1, 6 if mode == 'SEP' else 3):
        yield f'4.2.28.2.7/{number:02}'
    yield '4.2.28.2.7/07'


def package(case, first, second):
    commands, expected = [], []

    def add(op, profile, result, *, keep=True, **extra):
        wire = profile['iccid']
        fields = dict(iccid=wire, **extra)
        entry = dict(iccid=wire)
        if op == 'listProfileInfo':
            fields = dict(searchCriteria=('iccid', wire))
            entry = {}
        command = dict(rpmCommandDetails=(op, fields))
        if keep:
            command['continueOnFailure'] = None
        commands.append(command)
        name = op + 'Result'
        if op in ('enable', 'disable', 'delete'):
            result = {name: result}
        expected.append(dict(entry, rpmCommandResultData=(name, result)))

    if case == 7:
        add('enable', second, 7)
        add('listProfileInfo', second, ('profileInfoListOk', [second]))
        add('contactPcmp', first, ('contactPcmpResponseOk', LPR))
        commands.append(dict(rpmCommandDetails=('delete', dict(iccid=first['iccid'])), continueOnFailure=None))
        expected.append({'rpmCommandResultData': ('rpmProcessingTerminated', 5)})
    elif case <= 3:
        if case == 3:
            add('updateMetadata', first, 0, updateMetadataRequest=dict(profilePolicyRules=(b'', 0)))
        target = first if case == 1 else second
        add('disable' if case == 1 else 'enable', target, 0)
        add('listProfileInfo', target, ('profileInfoListError', 11))
        add('delete', first, 0)
        if case == 3:
            add('contactPcmp', first, ('contactPcmpResponseError', 7))
    else:
        add('listProfileInfo', first, ('profileInfoListOk', [first]))
        add('disable', first, 3, keep=case == 4)
        add('delete', second, 0)
        add('contactPcmp', first, ('contactPcmpResponseError', 13))
        if case == 5:
            expected = expected[:2]
    return commands, expected


@contextmanager
def prepared(args, mode, case, work):
    from sgp23_sequences import DP1, MODES, change_profile, info, linux, rpm, switch
    port = MODES[mode]
    rat = None
    if case in (3, 4, 5):
        rat = work / 'rat.der'
        rat.write_bytes(asn1_v3.encode('GetRatResponse', info['default_rat']()))
    with reader(args, mode, work, rat) as send:
        if case in (1, 2, 7):
            # Profile 1 contains LPR configuration. Advertise LPA Proxy before download.
            send(bytes.fromhex('80aa000007a9058100830187'))
        store = rpm['select_isdr'](send)

        def install(number):
            wire = switch['iccids'][number - 1]
            raw = switch['operational_metadata'](number, wire, args.icons)
            metadata = asn1_v3.decode('StoreMetadataRequest', raw)
            del metadata['notificationConfigurationInfo']
            tags = TAGS if number == 1 else TAGS + bytes.fromhex('9f1f')
            manager = dict(managingDpOid=rpm['manager_oid'](args.lab), rpmType=(b'\xf8', 5), tagList=tags)
            owner = OWNER if number == 1 or case == 1 else '2.888.99'
            metadata['rpmConfiguration'] = dict(managingDpList=[manager], profileOwnerOid=owner)
            if number == 2:
                metadata['serviceDescription'] = (b'\xc0', 2)
            elif case in (1, 2, 7):
                metadata['lprConfiguration'] = LPR
            else:
                metadata.update(profilePolicyRules=(b'\x40', 2), hriServerAddress='testhriserver1.example.com')
            _, aid = switch['install_order'](store, number, args.lab / 'smdpp-data/certs', args.lab / 'identity',
                                             linux['EID'], DP1, asn1_v3.encode('StoreMetadataRequest', metadata))
            keys = ('iccid', 'serviceProviderName', 'profileName', 'iconType', 'icon')
            return dict(isdpAid=aid, profileClass=2, profileState=0, **{k: metadata[k] for k in keys})

        first, second = install(1), install(2)
        profile_port = None
        if case in (1, 4, 5, 7):
            store, profile_port = change_profile(send, store, port, 'enable', first['iccid'])
            first['profileState'] = 1
        assert_profiles(asn1_v3.decode('ProfileInfoListResponse', store(bytes.fromhex('bf2d00'))), [first, second])
        yield send, store, profile_port, first, second


def execute(args, mode, sequence, work):
    from sgp23_sequences import MODES
    assert sequence in checks(mode)
    case = int(sequence[-2:])
    port = MODES[mode]
    with prepared(args, mode, case, work) as (send, store, profile_port, first, second):
        commands, expected = package(case, first, second)
        le = signed_commands(store, args.lab, commands, expected, proactive=case <= 3)
        if case <= 3:
            store, _ = refresh(send, port, le, expected_port=profile_port)
            second['profileState'] = int(case != 1)
            remaining = [second]
        else:
            remaining = [first] if case == 4 else [first, second]
        assert_profiles(asn1_v3.decode('ProfileInfoListResponse', store(bytes.fromhex('bf2d00'))), remaining)
