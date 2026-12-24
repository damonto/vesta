"""SGP.23-1 §4.2.28.2.10. Keep a proactive SMS receipt pending during RPM Enable."""
from pySim.esim.rsp import asn1_v3

import sgp23_mep as mep
from sgp23_reset import Connection
from sgp23_rpm import reader, signed_command
from sgp23_rpm_metadata import OWNER
from sgp23_sep import switches


def checks(mode):
    yield '4.2.28.2.10/01'


def execute(args, mode, sequence, work):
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
        change_profile(store, port, 'enable', first)
        assert send.power_on()
        switch['initialize_ports'](send, port)
        store = rpm['select_isdr'](send)
        profile_port = 1 if port in ('a1', 'a2') else 0
        receipt = None

        def with_pending_receipt(raw, expected=0x9000):
            nonlocal receipt
            if raw.startswith(bytes.fromhex('bf44')):
                # Arm the proactive command after authentication and before LoadRPMPackage.
                assert receipt is None and len(raw) <= 220
                if profile_port:
                    mep.select_port(send, profile_port)
                receipt = switches['queue_mno_status'](Connection(send), 1)
                if profile_port:
                    mep.select_port(send, 0)
            return store(raw, expected)

        result = dict(iccid=second, rpmCommandResultData=('enableResult', dict(enableResult=5)))
        size = signed_command(with_pending_receipt, args.lab, ('enable', dict(iccid=second)), result, proactive=True)
        assert size == receipt[0]
        if profile_port:
            mep.select_port(send, profile_port)
        switches['confirm_sms_receipt'](send, *receipt)
        if profile_port:
            mep.select_port(send, 0)
        assert asn1_v3.decode('ProfileInfoListResponse', store(bytes.fromhex('bf2d00'))) == (
            'profileInfoListOk', profiles)
