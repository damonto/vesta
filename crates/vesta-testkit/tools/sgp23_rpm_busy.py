"""SGP.23-1 §4.2.28.2.10. Keep a proactive SMS receipt pending during RPM Enable."""
from contextlib import contextmanager

from pySim.esim.rsp import asn1_v3
from sgp23_lists import assert_profiles

import sgp23_mep as mep
from sgp23_reset import Connection
from sgp23_rpm import prepare_command, reader, submit
from sgp23_rpm_metadata import OWNER
from sgp23_sep import switches


def checks(mode):
    yield '4.2.28.2.10/01'


@contextmanager
def prepared(args, mode, work):
    from sgp23_sequences import DP1, MODES, change_profile, linux, rpm, switch
    port = MODES[mode]
    first, second = switch['iccids']
    manager = dict(managingDpOid=rpm['manager_oid'](args.lab), rpmType=(b'\x80', 1))
    with reader(args, mode, work) as send:
        store = rpm['select_isdr'](send)
        profiles = []
        for number, wire in ((2, second), (1, first)):
            raw = switch['operational_metadata'](number, wire, args.icons)
            data = asn1_v3.decode('StoreMetadataRequest', raw)
            del data['notificationConfigurationInfo']
            data['rpmConfiguration'] = dict(managingDpList=[manager], pollingAddress=DP1, profileOwnerOid=OWNER)
            _, aid = switch['install_order'](store, number, args.lab / 'smdpp-data/certs', args.lab / 'identity',
                                             linux['EID'], DP1, asn1_v3.encode('StoreMetadataRequest', data))
            keys = ('iccid', 'serviceProviderName', 'profileName', 'iconType', 'icon')
            profiles.append(dict(isdpAid=aid, profileClass=2, profileState=int(number == 1),
                                 **{k: data[k] for k in keys}))
        store, profile_port = change_profile(send, store, port, 'enable', first)
        yield send, store, profile_port, profiles


def enable_with_sms(send, store, lab, profile_port, second, *, code=5):
    request = prepare_command(store, lab, ('enable', dict(iccid=second)))
    if profile_port:
        mep.select_port(send, profile_port)
    receipt = switches['queue_mno_status'](Connection(send), 1)
    if profile_port:
        mep.select_port(send, 0)

    result = dict(iccid=second, rpmCommandResultData=('enableResult', dict(enableResult=code)))
    intermediate = 0x9100 | receipt[0] if code == 5 else 0x9000
    size = submit(store, lab, request, [result], proactive=True, intermediate=intermediate)
    if code == 5:
        assert size == receipt[0]
    if profile_port:
        mep.select_port(send, profile_port)
    switches['confirm_sms_receipt'](send, *receipt)
    if profile_port:
        mep.select_port(send, 0)
    return size


def execute(args, mode, sequence, work):
    with prepared(args, mode, work) as (send, store, profile_port, profiles):
        second = profiles[0]['iccid']
        enable_with_sms(send, store, args.lab, profile_port, second)
        assert_profiles(asn1_v3.decode('ProfileInfoListResponse', store(bytes.fromhex('bf2d00'))), profiles)
