#!/usr/bin/env python3
"""Run SGP.23-1 §5.2.6.2.1 on SEP, MEP-A1 and MEP-B using two Variant O SM-DP+ identities."""
import argparse
from contextlib import contextmanager
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
from zipfile import ZipFile

from pySim.esim.rsp import asn1_v3
from pySim.esim.x509_cert import CertAndPrivkey, CertificateSet
from sgp23 import fetch_refresh, initialize, make_operational_package, proactive_response
from sgp23_fixtures import profile_icon
import sgp23_mep as mep

from lab_card import init_command

TOOLS = Path(__file__).resolve().parent
FIXTURES = TOOLS.parent / 'fixtures'


def tool(name):
    return runpy.run_path(str(TOOLS / name))


notifications = tool('check-list-notification.py')
auth = tool('check-authenticated-info.py')
packages = tool('check-cancel-session.py')
rpm = tool('check-rpm.py')
tlv, field = rpm['tlv'], rpm['field']
addresses, iccids = notifications['ADDRESSES'], notifications['WIRE_IDS']
verify_notification = tool('check-controlled.py')['verify_signed_notification']


def credential(certs, role):
    stem = f'S_SM_DP{role}_ECDSA_NIST'
    key = CertAndPrivkey()
    key.cert_from_der_file(certs / f'DP{role}/CERT_{stem}.der')
    key.privkey_from_pem_file(certs / f'DP{role}/SK_{stem}.pem')
    return key


def install(store, number, certs, identity, icons, eid):
    address, iccid = addresses[number - 1], iccids[number - 1]
    metadata = operational_metadata(number, iccid, icons)
    return install_order(store, number, certs, identity, eid, address, metadata)


def operational_metadata(number, iccid, icons, *, events=0xf0, recipient=None):
    metadata = {
        'iccid': iccid, 'serviceProviderName': f'SP Name {number}', 'profileName': f'Operational Profile Name {number}',
        'iconType': 1, 'icon': profile_icon(icons, number),
        'profileOwner': {'mccMnc': bytes.fromhex('92f918' if number == 1 else '92f928')},
    }
    if number == 4:
        metadata.update(profileOwner={'mccMnc': bytes.fromhex('92f948')},
                        profilePolicyRules=(bytes([0x40]), 2))
        recipient = 'testsmdpplus4.example.com'
    if number == 3:
        metadata['profilePolicyRules'] = (bytes([0x20]), 3)
    else:
        metadata['notificationConfigurationInfo'] = [
            {'profileManagementOperation': notifications['bit_string'](events),
             'notificationAddress': recipient or addresses[number - 1]}]
    return asn1_v3.encode('StoreMetadataRequest', metadata)


def prepare_order(store, certs, identity, address, *, during_auth=None):
    chain = CertificateSet(rpm['certificate'](identity, 'ci.der'))
    info = asn1_v3.decode('EUICCInfo1', store(tlv(0xbf20, b'')))
    assert 'euiccCiPKIdListForSigningV3' not in info
    assert info['euiccCiPKIdListForSigning'][0] == chain.root_cert_id
    assert chain.root_cert_id in info['euiccCiPKIdListForVerification']
    signer = credential(certs, 'auth')
    challenge = auth['get_challenge'](store)
    if 'highestSvn' in info:
        ctx = auth['device_context']('04386-AGYFT-A74Y8-3F815')
        credentials = signer, b'', (FIXTURES / 'crl/good.crl').read_bytes()
        fields, request = auth['server_request'](info['highestSvn'], chain.root_cert_id, challenge,
                                                ctx, credentials, address=address, legacy=True)
    else:
        fields = dict(transactionId=os.urandom(16), euiccChallenge=challenge, serverAddress=address,
                      serverChallenge=os.urandom(16))
        ctx = tlv(0xa0, tlv(0xa1, tlv(0x80, bytes(4)) + tlv(0xa1, b'')))
        signed = asn1_v3.encode('ServerSigned1', fields)
        request = tlv(0xbf38, signed + tlv(0x5f37, signer.ecdsa_sign(signed)) +
                      tlv(4, chain.root_cert_id) + signer.get_cert_as_der() + ctx)
    reply = auth['verify_authentication'](store(request), fields, ctx, chain, identity)
    if during_auth:
        during_auth()
    tx = fields['transactionId']
    binding = credential(certs, 'pb')
    signed = asn1_v3.encode('SmdpSigned2', {'transactionId': tx, 'ccRequiredFlag': False})
    proof = tlv(0x5f37, binding.ecdsa_sign(signed + tlv(0x5f37, reply['euiccSignature1'])))
    raw = store(tlv(0xbf21, signed + proof + binding.get_cert_as_der()))
    kind, ready = asn1_v3.decode('PrepareDownloadResponse', raw)
    assert kind == 'downloadResponseOk' and ready['euiccSigned2']['transactionId'] == tx
    signed2 = field(field(field(raw, 0xbf21)[0], 0xa0)[0], 0x30)[0]
    packages['verify_signature'](rpm['certificate'](identity, 'euicc.der').public_key(),
                                 ready['euiccSignature2'], tlv(0x30, signed2) + proof)
    return tx, ready['euiccSigned2']['euiccOtpk'], binding


def install_order(store, number, certs, identity, eid, address, metadata, proprietary=b'', *, reject_ppr=False):
    tx, point, binding = prepare_order(store, certs, identity, address)
    if number == 4:
        wire, imsi = map(bytes.fromhex, tool('check-additional-rat.py')['IDENTITIES'][4])
        package = make_operational_package(number, wire, imsi)
    else:
        package = (FIXTURES / f'rsp/sgp23-operational{number}.der').read_bytes()
    segments = packages['bpp_segments'](tx, point, bytes.fromhex(eid),
                                        binding, host_id=b'GSMA SM-XX', package=package,
                                        store_metadata=metadata, proprietary=proprietary)
    for segment in segments:
        if receipt := store(segment):
            break
    else:
        raise AssertionError('missing installation result')
    if reject_ppr:
        assert segment[0] == 0x88 and number == 4
        result = packages['installation_receipt'](rpm['certificate'](identity, 'euicc.der').public_key(),
                                                  tx, receipt, wire)
        assert result == ('errorResult', {'bppCommandId': 2, 'errorReason': 15}), result
        return
    assert next(segments, None) is None
    verify_notification(receipt, identity, True)
    data = asn1_v3.decode('ProfileInstallationResult', receipt)['profileInstallationResultData']
    assert data['transactionId'] == tx and data['finalResult'][0] == 'successResult'
    assert data['finalResult'][1]['ppiResponse'] == bytes.fromhex('3007a0053003800100')
    signed_data = field(field(receipt, 0xbf37)[0], 0xbf27)[0]
    _, tail = field(signed_data, 0x80)
    _, tail = field(tail, 0xbf2f)
    oid, _ = field(tail, 6)
    san, _ = field(binding.get_subject_alt_name().public_bytes(), 0x30)
    assert oid == field(san, 0x88)[0]
    aid = data['finalResult'][1]['aid']
    assert 5 <= len(aid) <= 16
    return receipt, aid


def check_queue(store, identity, expected, receipt=None):
    pending = {}
    by_event = {}
    for raw in notifications['retrieve_envelopes'](store):
        kind, entry = asn1_v3.decode('PendingNotification', raw)
        installation = kind == 'profileInstallationResult'
        if installation:
            assert receipt == raw
            meta = entry['profileInstallationResultData']['notificationMetadata']
        else:
            assert kind == 'otherSignedNotification'
            meta = entry['tbsOtherNotification']
        verify_notification(raw, identity, installation)
        seq = meta['seqNumber']
        index = iccids.index(meta['iccid'])
        operation = meta['profileManagementOperation'][0][0]
        key = (kind, index + 1, operation)
        assert seq not in pending and key not in by_event
        assert meta == dict(seqNumber=seq, iccid=iccids[index], notificationAddress=addresses[index],
                            profileManagementOperation=notifications['bit_string'](operation))
        pending[seq] = meta
        by_event[key] = seq
    assert set(by_event) == set(expected), by_event
    notifications['list_local'](store, list(pending.values()))
    return [by_event[event] for event in expected]


def acknowledge(store, numbers):
    for number in numbers:
        assert notifications['exchange'](store, 'NotificationSentRequest', {'seqNumber': number},
                                         'NotificationSentResponse') == {'deleteNotificationStatus': 0}
    notifications['list_local'](store, [])


def initialize_ports(send, mode, *, capability=7):
    if mode == 'sep':
        initialize(None, send, reset=False, terminal_capability=capability)
        return
    highest = 1 if mode == 'b' else 2
    # §2.2.3.2 proposes LSI 3 and the modes in A1/A2/B order.
    response = send(bytes.fromhex('807c04000e800103810100900301020391010200'))
    number = mep.MODES[mode]
    assert response == bytes([0x80, 1, highest, 0x90, 2, number, number, 0x91, 1, 2]), response.hex()
    for port in range(highest + 1):
        mep.select_port(send, port)
        initialize(None, send, mep.TERMINAL, reset=False, terminal_capability=capability)
    mep.select_port(send, 0)


def prepare_second_server(lab, work):
    identity = work / 'identity'
    shutil.copytree(lab / 'identity', identity)
    with ZipFile(TOOLS.parent / 'fixtures/standards/SGP.26_v3.0.2-2026_files_v2.zip') as archive:
        notifications['prepare_server'](lab, work / 'dp2', 1, identity, archive)
    return identity


def run(args, work, mode):
    identity = prepare_second_server(args.lab, work)
    reader = tool('check-annex-k-download.py')['card_reader']
    linux = tool('check-linux.py')
    db = work / 'vesta.redb'
    ports = [] if mode == 'sep' else [f'--mep-{mode}-ports', '3' if mode == 'a1' else '2']
    subprocess.run(init_command(args.vesta, db, linux['EID'], *ports), check=True)

    @contextmanager
    def session():
        with reader(args.vesta, db, work, linux, address=addresses[0]) as send:
            initialize_ports(send, mode)
            yield rpm['select_isdr'](send), send

    pir, osn = 'profileInstallationResult', 'otherSignedNotification'
    aids = set()
    for number, peer in enumerate([args.lab, work / 'dp2'], 1):
        with session() as (store, send):
            receipt, aid = install(store, number, peer / 'smdpp-data/certs', identity, args.icons, linux['EID'])
            assert aid not in aids
            aids.add(aid)
            numbers = check_queue(store, identity, [(pir, number, 128), (osn, number, 128)], receipt)
            assert numbers[0] < numbers[1]
            acknowledge(store, numbers)
            fields = {'profileIdentifier': ('iccid', iccids[number - 1]), 'refreshFlag': True}
            if mode == 'a1':
                fields['targetEsimPort'] = 1
            request = asn1_v3.encode('EnableProfileRequest', fields)
            payload, le = proactive_response(store(request, None))
            assert asn1_v3.decode('EnableProfileResponse', payload) == {'enableResult': 0}
            if mode == 'sep':
                fetch_refresh(send, le, 4)
            else:
                assert le == (14 if mode == 'a1' else 11)
                mep.refresh_port(send, mode, int(mode == 'a1'), changed=False)
        with session() as (store, send):
            expected = [(osn, 1, 64)] if number == 1 else [(osn, 1, 32), (osn, 2, 64)]
            switched = check_queue(store, identity, expected)
            assert all(n > numbers[1] for n in switched)
            if number == 1:
                acknowledge(store, switched)
            if mode == 'a1':
                mep.select_port(send, 1)
            send(bytes.fromhex('00a4000c022fe2'))
            assert send(bytes.fromhex('00b000000a')) == iccids[number - 1]
            print(f'{mode.upper()} OP{number} {aid.hex()} PIR/install OSN {numbers}; '
                  f'switch OSNs {switched}; proactive Le {le}; REFRESH qualifier 04; EF.ICCID verified', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lab', required=True, type=Path)
    parser.add_argument('--vesta', default='vesta')
    parser.add_argument('--icons', type=Path, help='directory containing the Annex H icons')
    parser.add_argument('--state-dir', type=Path)
    args = parser.parse_args()
    args.lab = args.lab.resolve(strict=True)
    for mode in ('sep', 'a1', 'b'):
        with tempfile.TemporaryDirectory(dir=args.state_dir) as directory:
            run(args, Path(directory), mode)
