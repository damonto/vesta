"""SGP.23-1 §4.2.14.2.2. Filter RPM receipts and remote enable notifications."""
from pySim.esim.rsp import asn1_v3

from sgp23_rpm import reader, refresh
from sgp23_rpm_metadata import OWNER
from sgp23_rpm_package import signed_switch


def checks(mode):
    yield '4.2.14.2.2/01'
    yield '4.2.14.2.2/02'


def execute(args, mode, sequence, work):
    from sgp23_sequences import DP1, DP2, MODES, linux, notifications, rpm, switch
    index = 'rpm' + str(int(sequence[-2:]))
    steps = notifications['LIST_STEPS'][index]
    iccid = switch['iccids'][0]
    with reader(args, mode, work) as send:
        store = rpm['select_isdr'](send)

        def install(step, address):
            metadata = dict(
                iccid=iccid, serviceProviderName='SP Name 1', profileName='Operational Profile Name 1',
                profileOwner=dict(mccMnc=bytes.fromhex('92f918')),
                rpmConfiguration=dict(managingDpList=[dict(managingDpOid=rpm['manager_oid'](args.lab),
                                                           rpmType=(b'\xf8', 5))],
                                      pollingAddress=address, profileOwnerOid=OWNER),
                notificationConfigurationInfo=[dict(profileManagementOperation=(b'\x0e', 7),
                                                    notificationAddress=DP2 if step == 'rpm-other' else DP1)])
            encoded = asn1_v3.encode('StoreMetadataRequest', metadata)
            raw, _ = switch['install_order'](store, 1, args.lab / 'smdpp-data/certs', args.lab / 'identity',
                                             linux['EID'], address, encoded)
            data = asn1_v3.decode('ProfileInstallationResult', raw)['profileInstallationResultData']
            return data['notificationMetadata']['seqNumber'], data['transactionId']

        def remove(number):
            result = notifications['exchange'](store, 'NotificationSentRequest', dict(seqNumber=number),
                                               'NotificationSentResponse')
            assert result == {'deleteNotificationStatus': 0}, result

        def remote_enable():
            nonlocal store
            receipt, le = signed_switch(store, args.lab, DP1, [('enable', iccid)])
            store, _ = refresh(send, MODES[mode], le)
            return receipt

        notifications['check_empty_card'](store)
        expected, metadata, _ = notifications['prepare_notifications'](
            lambda: store, steps, install, remove, None, remote_enable)
        notifications['list_notifications'](store, index, expected, metadata)
