#!/usr/bin/env python3
"""Exercise signed RPM queries through the Linux CCID interface with the SGP.26 lab."""
import argparse
from pathlib import Path
import runpy
import sqlite3
import subprocess
import sys
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from osmocom.tlv import bertlv_encode_len, bertlv_parse_one_rawtag
from pySim.esim.bsp import BspInstance
from pySim.esim.rsp import asn1_v3
from smartcard.System import readers

from lab_card import init_command


def tlv(tag, value):
    return tag.to_bytes((tag.bit_length() + 7) // 8, 'big') + bertlv_encode_len(len(value)) + value


def field(data, tag):
    actual, _, value, rest = bertlv_parse_one_rawtag(data)
    assert actual == tag, (hex(actual), hex(tag))
    return value, rest


def certificate(directory, name):
    return x509.load_der_x509_certificate((directory / name).read_bytes())


def ci_id(lab):
    name = 'ci.der' if not (lab / 'identity/server-ci.der').exists() else 'server-ci.der'
    return certificate(lab / 'identity', name).extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest


def manager_oid(lab):
    names = certificate(lab / 'identity', 'dpauth.der').extensions.get_extension_for_class(x509.SubjectAlternativeName)
    return names.value.get_values_for_type(x509.RegisteredID)[0].dotted_string


ICCID = bytes.fromhex('98001032547698103214')
LPR = {'pcmpAddress': 'pcmp.example', 'dpiEnable': '/operator', 'triggerLprOnEnableProfile': None}


def rpm_config(lab, contact=True):
    return {'managingDpList': [{'managingDpOid': manager_oid(lab),
                                'rpmType': (bytes([0x38]), 5) if contact else (bytes([0x30]), 4),
                                'tagList': bytes.fromhex('91929394999bb6babcbdbf20')}],
            'allowedCiPKId': ci_id(lab), 'profileOwnerOid': '1.2.3'}


def proxy_scenarios(store, lab, phase):
    def contact(target=ICCID, **options):
        return {'rpmCommandDetails': ('contactPcmp', {'iccid': target, **options})}

    def update(**fields):
        return {'rpmCommandDetails': ('updateMetadata', {'iccid': ICCID, 'updateMetadataRequest': fields})}

    def result(choice, value):
        return {'iccid': ICCID, 'rpmCommandResultData': (choice, value)}

    def error(code):
        return result('contactPcmpResult', ('contactPcmpResponseError', code))

    def set_enabled(enable):
        tag = 0xbf31 if enable else 0xbf32
        assert store(tlv(tag, tlv(0xa0, tlv(0x5a, ICCID)) + tlv(0x81, bytes([0])))) == tlv(tag, tlv(0x80, bytes([0])))

    def read_lpr():
        request = asn1_v3.encode('ProfileInfoListRequest', {'tagList': bytes([0xbc])})
        return asn1_v3.decode('ProfileInfoListResponse', store(request))

    ok = result('contactPcmpResult', ('contactPcmpResponseOk', {'pcmpAddress': LPR['pcmpAddress']}))
    updated = result('updateMetadataResult', 0)
    terminated = {'rpmCommandResultData': ('rpmProcessingTerminated', 5)}

    if phase == 'proxy-enterprise':
        config = dict(enterpriseOid='1.2.3', enterpriseName='Field service',
                      enterpriseRules={'enterpriseRuleBits': (bytes([0xa0]), 3), 'numberOfNonEnterpriseProfiles': 0})
        dc = ('requestToDp', {'smdpAddressForDc': 'dc.example', 'allowedCiPKId': ci_id(lab), 'tacRequired': None})
        yield [update(enterpriseConfiguration=config, deviceChangeConfiguration=dc)], [updated]
        yield [update(enterpriseConfiguration=dict(config, enterpriseOid='1.2.4'))], [
            result('updateMetadataResult', 6)]
    elif phase == 'proxy-enterprise-reopen':
        request = asn1_v3.encode('ProfileInfoListRequest', {'tagList': bytes.fromhex('bdbf20')})
        entry, = asn1_v3.decode('ProfileInfoListResponse', store(request))[1]
        assert entry['enterpriseConfiguration'] == dict(enterpriseOid='1.2.3', enterpriseName='Field service',
            enterpriseRules={'enterpriseRuleBits': (bytes([0xa0]), 3), 'numberOfNonEnterpriseProfiles': 0})
        assert entry['deviceChangeConfiguration'] == ('requestToDp', {
            'smdpAddressForDc': 'dc.example', 'allowedCiPKId': ci_id(lab), 'tacRequired': None})
        yield [update(tagsForDeletion=bytes.fromhex('bdbf20'))], [updated]
        assert asn1_v3.decode('ProfileInfoListResponse', store(request))[1] == [{}]
    elif phase == 'proxy-install':
        yield [contact()], [error(2)]
        set_enabled(True)
        yield [contact()], [error(13)]
        yield [update(lprConfiguration=LPR), contact(dpiRpm='/delegated'), update(tagsForDeletion=b'\xbc')], [
            updated, ok, terminated]
    elif phase == 'proxy-reopen':
        assert read_lpr() == ('profileInfoListOk', [{'lprConfiguration': LPR}])
        query = {'rpmCommandDetails': ('listProfileInfo', {'searchCriteria': ('iccid', ICCID),
                                                          'tagList': bytes([0xbc])})}
        yield [query, contact()], [
            {'rpmCommandResultData': ('listProfileInfoResult', ('profileInfoListOk', [{'lprConfiguration': LPR}]))}, ok]
        yield [update(rpmConfiguration=rpm_config(lab, False)), contact(), update(tagsForDeletion=b'\xbc')], [
            updated, error(7)]
        yield [update(rpmConfiguration=rpm_config(lab)), update(tagsForDeletion=b'\xbc'),
               dict(contact(), continueOnFailure=None), query], [updated, updated, error(13), terminated]
        missing = bytes(10)
        yield [contact(missing)], [dict(error(7), iccid=missing)]
    elif phase == 'proxy-cleared':
        assert read_lpr() == ('profileInfoListOk', [{}])
        yield [contact()], [error(13)]
        set_enabled(False)


def connect_card():
    reader, = readers()
    connection = reader.createConnection()
    connection.connect()

    def send(apdu, expected=0x9000):
        data, sw1, sw2 = connection.transmit(list(apdu))
        while sw1 == 0x61:
            channel_bits = apdu[0] & (0x4f if apdu[0] & 0x40 else 3)
            more, sw1, sw2 = connection.transmit([channel_bits, 0xc0, 0, 0, sw2])
            data.extend(more)
        if expected is None:
            return bytes(data) + bytes([sw1, sw2])
        status = sw1 * 256 + sw2
        accepted = (expected,) if isinstance(expected, int) else expected
        assert status in accepted, (apdu[:5].hex(), hex(status))
        return bytes(data)

    return connection, send


def open_isdr(terminal_capability=None, *, initialize=None):
    connection, send = connect_card()
    if initialize is not None:
        initialize(connection, send)
    if terminal_capability is not None:
        send(bytes.fromhex('80aa000005a9038301') + bytes([terminal_capability]))
    return select_isdr(send)


def store_data(send, channel_bits, raw, expected, case3, intermediate):
    # SGP.23-1 Annex C, MTD_STORE_DATA_SCRIPT. Case 4 includes Le in every block.
    if not raw:
        raise ValueError('STORE DATA requires a nonempty payload')
    for i, start in enumerate(range(0, len(raw), 255)):
        block = raw[start:start+255]
        last = start + len(block) == len(raw)
        p1 = (0x90 if last else 0x10) | int(not case3)
        header = bytes([0x80 | channel_bits, 0xe2, p1, i % 256, len(block)])
        command = header + block + (bytes(1) if not case3 else b'')
        response = send(command, expected if last else intermediate)
        if last:
            return response
        assert not response


def select_isdr(send, *, enabled=None, select_status=0x9000):
    def store(raw, expected=0x9000, *, case3=False, intermediate=0x9000):
        return store_data(send, channel_bits, raw, expected, case3, intermediate)

    channel, = send(bytes.fromhex('0070000001'), select_status)
    assert 1 <= channel <= 19, channel
    channel_bits = channel if channel <= 3 else 0x40 | (channel - 4)
    aid = bytes.fromhex('a0000005591010ffffffff8900000100')
    fci = send(bytes([channel_bits, 0xa4, 4, 0, len(aid)]) + aid + bytes(1), select_status)
    tag, _, fields, rest = bertlv_parse_one_rawtag(fci)
    assert tag == 0x6f and not rest
    selected, fields = field(fields, 0x84)
    assert selected == aid
    proprietary, rest = field(fields, 0xa5)
    assert proprietary
    info = asn1_v3.decode('ISDRProprietaryApplicationTemplate', rest)
    assert info['lowestSvn'] == bytes.fromhex('020100')
    if enabled is not None:
        assert info['euiccConfiguration'] == ((bytes([0x20]), 3) if enabled else (b'', 0)), info
    return store


def test_reader(lab, phase, signing_identity, dp_address, ds_address):
    store = open_isdr()
    if phase == 'reopen':
        request = asn1_v3.encode('RetrieveNotificationsListRequest', {})
        entries = asn1_v3.decode('RetrieveNotificationsListResponse', store(request))
        assert entries[0] == 'notificationList' and len(entries[1]) == 5
        for name, result in entries[1]:
            if name == 'otherSignedNotification':
                meta = result['tbsOtherNotification']
                assert meta['profileManagementOperation'] == (bytes([2]), 7)
                assert meta['notificationAddress'] == 'updated.example'
            else:
                assert name == 'loadRpmPackageResultSigned'
                meta = result['loadRpmPackageResultDataSigned']['notificationMetadata']
            number = meta['seqNumber']
            assert store(asn1_v3.encode('NotificationSentRequest', {'seqNumber': number})).hex() == 'bf3003800100'
        assert store(request).hex() == 'bf2b02a000'
        assert store(bytes.fromhex('bf2d00')).hex() == 'bf2d02a000'
        return

    key_path = lab / 'dp-auth-key.pem'
    if not key_path.exists():
        key_path = lab / 'smdpp-data/certs/DPauth/SK_S_SM_DPauth_ECDSA_NIST.pem'
    key = serialization.load_pem_private_key(key_path.read_bytes(), None)
    def sign(data, signer=key):
        der = signer.sign(data, ec.ECDSA(hashes.SHA256()))
        return b''.join(i.to_bytes(32, 'big') for i in utils.decode_dss_signature(der))

    if phase == 'query':
        listing = asn1_v3.encode('ProfileInfoListRequest', {'tagList': bytes.fromhex('91929394999b')})
        assert asn1_v3.decode('ProfileInfoListResponse', store(listing)) == (
            'profileInfoListOk', [{'serviceProviderName': 'Provider', 'profileName': '测试',
                                   'hriServerAddress': 'hri.example'}])
    info = asn1_v3.decode('EUICCInfo1', store(tlv(0xbf20, b'')))
    caps, count = info['euiccRspCapability']
    assert count > 17 and caps[2] & 0xc0 == 0xc0
    signing = certificate(signing_identity, 'ci.der').extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
    card_key = certificate(signing_identity, 'euicc.der').public_key()
    v3 = signing in info.get('euiccCiPKIdListForSigningV3', [])
    assert v3 or signing in info['euiccCiPKIdListForSigning']
    outer_key = b'' if v3 else tlv(4, signing)

    def issuer_list(service):
        directory = lab / 'identity'
        paths = [directory / (service + suffix) for suffix in ('-subca.der', '-ci-subca.der')]
        certs = b''.join(p.read_bytes() for p in paths if p.exists())
        return tlv(0xa1, certs) if certs else b''

    def stapled_crls(service):
        if not (lab / 'root.crl').exists():
            return b''
        identity = lab / 'identity'
        paths = [lab / filename for suffix, filename in (
            ('-subca.der', service + '.crl'), ('-ci-subca.der', 'ci-subca.crl'),
        ) if (identity / (service + suffix)).is_file()]
        paths.append(lab / 'root.crl')
        values = b''.join(path.read_bytes() for path in paths)
        return tlv(0xa2, values)

    def session_context(services=b''):
        fields = tlv(0x80, bytes([3, 1, 0])) + tlv(0x81, bytes([0xff if (lab / "root.crl").exists() else 0]))
        if v3:
            fields += tlv(0x82, signing)
        return tlv(0xa5, fields + services)

    tx = b'test-rpm'
    def authenticate(context=0xa0, target=ICCID, unknown=False):
        challenge = field(field(store(bytes.fromhex('bf2e00')), 0xbf2e)[0], 0x80)[0]
        signed = tlv(0x30, tlv(0x80, tx) + tlv(0x81, challenge) + tlv(0x83, dp_address.encode()) + tlv(0x84, bytes(16))
                     + (session_context() if v3 or issuer_list('dp') else b''))
        device_info = tlv(0xa1, tlv(0x80, bytes(4)) + tlv(0xa1, b''))
        if context != 0xa0:
            device_info = tlv(0x5a, target) + device_info
        auth = store(tlv(0xbf38, signed + tlv(0x5f37, sign(signed)) + outer_key
                         + (lab / 'identity/dpauth.der').read_bytes() + tlv(context, device_info) + issuer_list('dp') + stapled_crls('dp')))
        if unknown:
            name, failure = asn1_v3.decode('AuthenticateServerResponse', auth)
            assert name == 'authenticateResponseError' and failure['authenticateErrorCode'] == 14, failure
            return None
        body = field(field(auth, 0xbf38)[0], 0xa0)[0]
        signature, certs = field(field(body, 0x30)[1], 0x5f37)
        issuers = [signing_identity / name for name in ('eum-subca.der', 'eum.der', 'ci-subca.der')
                   if (signing_identity / name).exists()]
        expected = (signing_identity / 'euicc.der').read_bytes() + issuers[0].read_bytes()
        if len(issuers) > 1:
            expected += tlv(0xa0, b''.join(issuer.read_bytes() for issuer in issuers[1:]))
        assert certs == expected
        return signature

    if phase == 'device-change':
        eid = field(field(store(bytes.fromhex('bf3e035c015a')), 0xbf3e)[0], 0x5a)[0]
        data = {'iccid': ICCID, 'activationCodeForDc': 'test', 'deleteOldProfile': None,
                'deleteNotificationForDcSupport': None, 'notificationAddress': 'A.DC.TEST.'}
        def prepare_request(error=None):
            prior = authenticate(0xa1)
            signed4 = asn1_v3.encode('SmdpSigned4', {'transactionId': tx, 'ccRequiredFlag': True})
            proof4 = tlv(0x5f37, sign(signed4 + tlv(0x5f37, prior)))
            hashed_cc = bytes(range(32))
            prepared = store(tlv(0xbf4d, signed4 + proof4 + tlv(4, hashed_cc)))
            body = field(field(prepared, 0xbf4d)[0], 0xa0)[0]
            signed3, rest = field(body, 0x30)
            ident, fields = field(signed3, 0x80)
            card_public, fields = field(fields, 0x5f49)
            assert ident == tx and fields == tlv(4, hashed_cc)
            sig3, rest = field(rest, 0x5f37)
            assert not rest
            signature = utils.encode_dss_signature(int.from_bytes(sig3[:32], 'big'), int.from_bytes(sig3[32:], 'big'))
            card_key.verify(signature, tlv(0x30, signed3) + proof4,
                                                              ec.ECDSA(hashes.SHA256()))
            host_id = b'localhost'
            sender = ec.generate_private_key(key.curve)
            receiver = ec.EllipticCurvePublicKey.from_encoded_point(key.curve, card_public)
            bsp = BspInstance.from_kdf(sender.exchange(ec.ECDH(), receiver), 0x88, 16, host_id, eid)
            payload = asn1_v3.encode('DeviceChangeData', data)
            blocks = [field(bsp.encrypt_and_mac_one(0x87, segment), 0x87)[0]
                      for segment in (payload[:16], payload[16:])]
            encrypted = {
                'controlRefTemplate': {'keyType': bytes([0x88]), 'keyLen': bytes([16]), 'hostId': host_id},
                'eacSmdpOtpk': sender.public_key().public_bytes(serialization.Encoding.X962,
                                                               serialization.PublicFormat.UncompressedPoint),
                'sequenceOf87': blocks,
            }
            if error == 6:
                encrypted['controlRefTemplate']['keyType'] = bytes([0])
            if error == 7:
                blocks[-1] = blocks[-1][:-1] + bytes([blocks[-1][-1] ^ 1])
            signed5 = asn1_v3.encode('SmdpSigned5', {'transactionId': tx,
                                     'deviceChangeResponse': ('encryptedDeviceChangeData', encrypted)})
            return tlv(0xbf4b, signed5 + tlv(0x5f37, sign(signed5 + tlv(0x5f37, sig3))))

        for code in (6, 7):
            rejected = prepare_request(code)
            assert asn1_v3.decode('VerifyDeviceChangeResponse', store(rejected)) == ('verifyDeviceChangeError', code)
            assert asn1_v3.decode('VerifyDeviceChangeResponse', store(rejected)) == ('verifyDeviceChangeError', 4)
        request = prepare_request()
        assert asn1_v3.decode('VerifyDeviceChangeResponse', store(request)) == ('verifyDeviceChangeError', 8)
        disabled = store(tlv(0xbf32, tlv(0xa0, tlv(0x5a, ICCID)) + tlv(0x81, bytes([0]))))
        assert disabled == tlv(0xbf32, tlv(0x80, bytes([0])))
        assert asn1_v3.decode('VerifyDeviceChangeResponse', store(request)) == ('verifyDeviceChangeOk', data)
        assert asn1_v3.decode('VerifyDeviceChangeResponse', store(request)) == ('verifyDeviceChangeError', 4)
        return
    if phase == 'recovery':
        ds_key = serialization.load_pem_private_key((lab / 'ds-test-key.pem').read_bytes(), None)
        challenge = field(field(store(bytes.fromhex('bf2e00')), 0xbf2e)[0], 0x80)[0]
        address = (ds_address or (lab / 'identity/ds-address').read_text().strip()).encode()
        oid = bytes.fromhex('2a0304')
        negotiation = session_context(tlv(0xa3, tlv(6, oid)))
        signed = tlv(0x30, tlv(0x80, tx) + tlv(0x81, challenge) + tlv(0x83, address) + tlv(0x84, bytes(16))
                     + negotiation + tlv(0x86, bytes([5, 0x60])))
        ctx = tlv(0xa3, tlv(0x80, oid) + tlv(0x81, '测试-token'.encode()))
        auth = store(tlv(0xbf38, signed + tlv(0x5f37, sign(signed, ds_key)) + outer_key
                         + (lab / 'identity/dsauth.der').read_bytes() + ctx + issuer_list('ds') + stapled_crls('ds')))
        body = field(field(auth, 0xbf38)[0], 0xa0)[0]
        card_signed, fields = field(body, 0x30)
        assert card_signed.endswith(ctx)
        card_sig, _ = field(fields, 0x5f37)
        signature = utils.encode_dss_signature(int.from_bytes(card_sig[:32], 'big'), int.from_bytes(card_sig[32:], 'big'))
        card_key.verify(signature, tlv(0x30, card_signed), ec.ECDSA(hashes.SHA256()))
        signed2 = asn1_v3.encode('SmdsSigned2', {'transactionId': tx,
                                 'requestSpecificData': ('pushServiceRegistrationResult', {})})
        receipt = tlv(0xbf45, signed2 + tlv(0x5f37, sign(signed2 + tlv(0x5f37, card_sig), ds_key)))
        assert store(receipt) == tlv(0xbf45, tlv(0x80, b''))
        assert store(receipt) == tlv(0xbf45, tlv(0x81, bytes([4])))

        def cancel(transaction, reason):
            return store(asn1_v3.encode('CancelSessionRequest', {'transactionId': transaction, 'reason': reason}))

        auth_san = certificate(lab / 'identity', 'dpauth.der').extensions.get_extension_for_class(x509.SubjectAlternativeName)
        oid, _ = field(field(auth_san.value.public_bytes(), 0x30)[0], 0x88)
        failed = tlv(0xbf41, tlv(0x81, bytes([5])))
        for reason in (27, 28, 29):
            authenticate()
            assert cancel(b'other', reason) == failed
            response, rest = field(cancel(tx, reason), 0xbf41)
            assert not rest
            ok, rest = field(response, 0xa0)
            assert not rest
            signed, proof = field(ok, 0x30)
            signature, rest = field(proof, 0x5f37)
            assert not rest and len(signature) == 64
            assert signed == tlv(0x80, tx) + tlv(0x81, oid) + tlv(0x82, bytes([reason]))
            der = utils.encode_dss_signature(int.from_bytes(signature[:32], 'big'), int.from_bytes(signature[32:], 'big'))
            card_key.verify(der, tlv(0x30, signed), ec.ECDSA(hashes.SHA256()))
            assert cancel(tx, reason) == failed
        authenticate(0xa1, bytes(10), unknown=True)
        for tag, context in [(0xbf60, 0xa1), (0xbf62, 0xa2)]:
            for code in (0, 2, 5):
                signature = authenticate(context, ICCID if context == 0xa1 else bytes(10))
                ident = b'other' if code == 5 else tx
                if tag == 0xbf60:
                    value = asn1_v3.encode('SmdpSigned6', {'transactionId': ident, 'requestSpecificData':
                                           ('retryData', {'retryDelay': 5, 'dcSessionId': b'pending'})})
                else:
                    value = asn1_v3.encode('SmdpSigned4', {'transactionId': ident, 'ccRequiredFlag': False,
                                           'activationCodeForProfileRecovery': 'LPA:1$example.test$recovery'})
                proof = bytes(64) if code == 2 else sign(value + tlv(0x5f37, signature))
                request = tlv(tag, value + tlv(0x5f37, proof))
                assert store(request) == tlv(tag, tlv(0x81, bytes([code])) if code else tlv(0x80, b''))
                assert store(request) == tlv(tag, tlv(0x81, bytes([4])))
        return
    proxy = phase.startswith('proxy-')
    if proxy:
        scenarios = ((0, commands, results) for commands, results in proxy_scenarios(store, lab, phase))
    else:
        scenarios = ((code, None, None) for code in ((0,) if phase in ('metadata', 'rollback') else (2, 5, 0)))
    for expected, proxy_commands, proxy_results in scenarios:
        euicc_signature = authenticate()
        def query(owner):
            return {'rpmCommandDetails': ('listProfileInfo', {'searchCriteria': ('profileOwnerOid', owner),
                                                              'tagList': bytes.fromhex('5a9f24')})}
        contents = {'transactionId': b'other' if expected == 5 else tx,
                    'rpmPackage': [query('1.2.3'), query('1.2.4')]}
        iccid = ICCID
        delete = {'rpmCommandDetails': ('delete', {'iccid': iccid})}
        contents['rpmPackage'] += [delete, query('1.2.3'), delete, query('1.2.3')]
        def update(**fields):
            return {'continueOnFailure': None,
                    'rpmCommandDetails': ('updateMetadata', {'iccid': iccid, 'updateMetadataRequest': fields})}

        if phase in ('metadata', 'rollback'):
            restricted = {'managingDpList': [{'managingDpOid': manager_oid(lab),
                           'rpmType': (bytes([48]), 4), 'tagList': bytes.fromhex('92')}],
                          'profileOwnerOid': '1.2.3', 'allowedCiPKId': ci_id(lab)}
            contents['rpmPackage'] = [
                update(profileName='测试', serviceProviderName='Provider', iconType=1,
                       icon=b'png', hriServerAddress='hri.example',
                       notificationConfigurationInfo=[{'profileManagementOperation': (bytes([2]), 7),
                                                       'notificationAddress': 'updated.example'}],
                       profilePolicyRules=(bytes([64]), 2)),
                update(profileName='forbidden', serviceSpecificDataStoredInEuicc=[]),
                update(profileName='bad mask', profilePolicyRules=(bytes([128]), 1)),
                update(profileName='bad owner', rpmConfiguration=dict(restricted, profileOwnerOid='1.2.4')),
                update(tagsForDeletion=bytes.fromhex('92')),
                update(tagsForDeletion=bytes.fromhex('9394'), rpmConfiguration=restricted),
                update(profileName='partial', hriServerAddress='bad.example'),
            ]
            if phase == 'rollback':
                contents['rpmPackage'].append(delete)
        if proxy:
            contents['rpmPackage'] = proxy_commands
        if phase == 'query':
            contents['rpmPending'] = None
        proof = sign(bytes(asn1_v3.encode('SmdpSigned3', contents)) + tlv(0x5f37, euicc_signature))
        if expected == 2:
            proof = bytes(64)
        request = asn1_v3.encode('LoadRpmPackageRequest', {'smdpSigned3': contents, 'smdpSignature3': proof})
        if phase == 'rollback':
            assert not store(request, 0x6581)
            return
        raw = store(request)
        name, result = asn1_v3.decode('LoadRpmPackageResult', raw)
        assert name == 'loadRpmPackageResultSigned'
        fields = result['loadRpmPackageResultDataSigned']
        assert fields['transactionId'] == tx
        choice, execution = fields['finalResult']
        if expected:
            assert (choice, execution) == ('loadRpmPackageErrorCodeSigned', expected)
        elif proxy:
            assert choice == 'rpmPackageExecutionResult' and execution == proxy_results, (execution, proxy_results)
        elif phase == 'metadata':
            assert choice == 'rpmPackageExecutionResult'
            assert [entry['rpmCommandResultData'] for entry in execution] == [
                ('updateMetadataResult', code) for code in [0, 7, 12, 14, 15, 0, 7]]
        else:
            assert choice == 'rpmPackageExecutionResult'
            assert [entry['rpmCommandResultData'] for entry in execution] == [
                ('listProfileInfoResult', ('profileInfoListOk', [{'iccid': bytes.fromhex('98001032547698103214')}])),
                ('listProfileInfoResult', ('profileInfoListOk', [])),
                ('deleteResult', {'deleteResult': 0}),
                ('listProfileInfoResult', ('profileInfoListOk', [])),
                ('deleteResult', {'deleteResult': 7})]
        signed_fields = field(field(raw, 0xbf44)[0], 0xa0)[0]
        value, _ = field(signed_fields, 0xa0)
        # Compare DER directly: asn1tools decodes the lab's 2.999.10 as 26.39.10.
        signed_oid = field(field(field(value, 0x80)[1], 0xbf2f)[1], 6)[0]
        san = certificate(lab / 'identity', 'dpauth.der').extensions.get_extension_for_class(x509.SubjectAlternativeName)
        assert signed_oid == field(field(san.value.public_bytes(), 0x30)[0], 0x88)[0]
        sig = result['euiccSignRPR']
        der = utils.encode_dss_signature(int.from_bytes(sig[:32], 'big'), int.from_bytes(sig[32:], 'big'))
        card_key.verify(der, tlv(0xa0, value) + tlv(0x5f37, proof), ec.ECDSA(hashes.SHA256()))
        replay = asn1_v3.decode('LoadRpmPackageResult', store(request))
        assert replay == ('loadRpmPackageResultNotSigned', {'transactionId': contents['transactionId'], 'loadRpmPackageErrorCodeNotSigned': 4})
        if proxy:
            seq = fields['notificationMetadata']['seqNumber']
            assert store(asn1_v3.encode('NotificationSentRequest', {'seqNumber': seq})).hex() == 'bf3003800100'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lab', type=Path, required=True)
    parser.add_argument('--card-identity', type=Path, help='identity of the card under test (defaults to LAB/identity)')
    parser.add_argument('--signing-identity', type=Path, help='card certificate chain requested by the client')
    parser.add_argument('--primary-dp', default='localhost', help='primary SM-DP+ address provisioned on the card')
    parser.add_argument('--dp-address', default='localhost', help='address signed by the client SM-DP+')
    parser.add_argument('--ds-address', help='address signed by the client SM-DS (defaults to LAB/identity/ds-address)')
    parser.add_argument('--pkcs11', nargs=4, metavar=('MODULE', 'SERIAL', 'KEY_ID', 'PIN_FILE'),
                        help='use token-backed card signing credentials')
    parser.add_argument('--vesta', type=Path)
    parser.add_argument('--port', type=int, default=3268)
    phases = ('recovery', 'rollback', 'proxy-install', 'proxy-reopen', 'proxy-cleared', 'proxy-enterprise', 'proxy-enterprise-reopen', 'metadata', 'query', 'reopen')
    parser.add_argument('--client', choices=(*phases, 'device-change'))
    parser.add_argument('--device-change-only', action='store_true', help='exercise a signed old-Device deletion and retry')
    args = parser.parse_args()
    identity = args.card_identity or args.lab / 'identity'
    signer = args.signing_identity or identity
    if args.client:
        test_reader(args.lab, args.client, signer, args.dp_address, args.ds_address)
        return
    linux = runpy.run_path(str(Path(__file__).with_name('check-linux.py')))
    def client(phase):
        command = [sys.executable, linux['PCSC'], sys.executable, __file__, '--client', phase,
                   '--lab', args.lab, '--card-identity', identity, '--signing-identity', signer, '--dp-address', args.dp_address]
        if args.ds_address:
            command.extend(['--ds-address', args.ds_address])
        subprocess.run(command, check=True)

    with tempfile.TemporaryDirectory() as temp:
        db = Path(temp) / 'rpm.db'
        profile = args.lab / 'smdpp-data/upp/VESTA.der'
        subprocess.run(init_command(args.vesta, db, linux['EID'], '--rat', Path(__file__).resolve().parents[1] / 'fixtures/ts48-ppr2-rat.der', '--factory-test-profile', profile), check=True)
        if args.device_change_only:
            with sqlite3.connect(db) as con:
                con.execute('UPDATE profiles SET esim_port=0')
                for address in ('a.dc.test', 'b.dc.test'):
                    con.execute('INSERT INTO subscriptions SELECT iccid, 16, ? FROM profiles', [address])
            with linux['mounted'](args, db, identity, args.primary_dp):
                client('device-change')
            with sqlite3.connect(db) as con:
                assert con.execute('SELECT count(*) FROM profiles').fetchone() == (0,)
                entries = con.execute('SELECT result FROM notifications WHERE event=16 ORDER BY seq').fetchall()
                addresses = [asn1_v3.decode('OtherSignedNotification', value)['tbsOtherNotification']['notificationAddress']
                             for value, in entries]
                assert addresses == ['b.dc.test', 'a.dc.test'], addresses
            print('Device Change preparation, card signature, pySim BSP decryption, disable/retry, deletion, notifications and replay passed')
            return
        config = asn1_v3.encode('RpmConfiguration', rpm_config(args.lab))
        # Open the new card once so the host creates its optional metadata tables.
        with linux['mounted'](args, db, identity, args.primary_dp):
            linux['checks']['check_sequence']([('0070000001', '019000')])
        with sqlite3.connect(db) as con:
            con.execute('INSERT INTO profile_rpm_configuration SELECT iccid, ? FROM profiles', [field(config, 0x30)[0]])
            con.execute('INSERT INTO profile_owner SELECT iccid, ? FROM profiles', [bytes.fromhex('800300f1108102ffff8202ffff')])
            con.execute('UPDATE profiles SET policy=32')
            for event, address in [(2, 'rpm.example'), (16, 'local.example')]:
                con.execute('INSERT INTO subscriptions SELECT iccid, ?, ? FROM profiles', [event, address])
            con.execute("CREATE TRIGGER reject_rpr BEFORE INSERT ON notifications WHEN NEW.event=1 BEGIN SELECT RAISE(ABORT,'test RPR storage failure'); END")
        for phase in phases:
            with linux['mounted'](args, db, identity, args.primary_dp):
                client(phase)
            if phase == 'proxy-cleared':
                initial = asn1_v3.encode('EnterpriseConfiguration', dict(enterpriseOid='1.2.3', enterpriseName='Initial',
                    enterpriseRules={'enterpriseRuleBits': (b'', 0), 'numberOfNonEnterpriseProfiles': 0}))
                with sqlite3.connect(db) as con:
                    con.execute('DELETE FROM factory_test_profiles')
                    con.execute('UPDATE profiles SET class=2')
                    con.execute('INSERT INTO profile_enterprise_configuration SELECT iccid, ? FROM profiles',
                                [field(initial, 0x30)[0]])
            if phase == 'rollback':
                with sqlite3.connect(db) as con:
                    for table, count in [('profiles', 1), ('subscriptions', 2), ('notifications', 0)]:
                        assert con.execute(f'SELECT count(*) FROM {table}').fetchone() == (count,)
                    assert con.execute('SELECT policy FROM profiles').fetchone() == (32,)
                    assert con.execute('SELECT seq FROM card').fetchone() == (0,)
                    assert con.execute('SELECT configuration FROM profile_rpm_configuration').fetchone() == (field(config, 0x30)[0],)
                    assert con.execute('SELECT count(*) FROM profile_services').fetchone() == (0,)
                    con.execute('DROP TRIGGER reject_rpr')
        print('RPM authorized queries, signed errors, replay, persistent notification retrieval and deletion passed')


if __name__ == '__main__':
    main()
