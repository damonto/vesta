#!/usr/bin/env python3
"""Exercise SGP.23-1 download, metadata, authentication and cancellation over Linux PC/SC."""
import argparse
from functools import partial
from hashlib import sha256
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import patch
from zipfile import ZipFile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from pySim.esim import es8p, rsp, saip
from pySim.esim.bsp import BspInstance
from pySim.esim.es8p import BoundProfilePackage, ProfileMetadata, ProtectedProfilePackage, UnprotectedProfilePackage
from pySim.esim.x509_cert import CertAndPrivkey, CertificateSet
from sgp23_enterprise import check_enterprise_downloads
from sgp23 import initialize, make_operational_package, profile_icon

from lab_card import init_command

TOOLS = Path(__file__).resolve().parent
ADDRESS = 'testsmdpplus1.example.com'
DISCOVERY = 'testrootsmds.example.com'
ICCID = bytes.fromhex('989209012143658709f5')
RPM = runpy.run_path(str(TOOLS / 'check-rpm.py'))
tlv, field = RPM['tlv'], RPM['field']
encode, decode = rsp.asn1_v3.encode, rsp.asn1_v3.decode


def identity(directory, curve):
    directory.mkdir(mode=0o700)
    names = {'ci.der': 'CI/CERT_CI_SIG', 'eum.der': 'EUM/CERT_EUM_SIG',
             'euicc.der': 'eUICC/CERT_EUICC_SIG', 'euicc-key.pem': 'eUICC/SK_EUICC_SIG',
             'dsauth.der': 'SM-DS/SM_DSauth/CERT_S_SM_DSauth_VARO_SIG'}
    (directory / 'ds-address').write_text(DISCOVERY)
    names['ds-key.pem'] = 'SM-DS/SM_DSauth/SK_S_SM_DSauth_SIG'
    names['dp2pb.der'] = 'SM-DP+/SM_DPpb/CERT_S_SM_DP2pb_VARO_SIG'
    for role in ('auth', 'pb'):
        names[f'dp{role}.der'] = f'SM-DP+/SM_DP{role}/CERT_S_SM_DP{role}_VARO_SIG'
        names[f'dp-{role}-key.pem'] = f'SM-DP+/SM_DP{role}/SK_S_SM_DP{role}_SIG'
    with ZipFile(TOOLS.parent / 'fixtures/standards/SGP.26_v3.0.2-2026_files_v2.zip') as archive:
        for filename, prefix in names.items():
            dest = directory / filename
            suffix = f'/Valid Test Cases/Variant O/{prefix}_{curve}{dest.suffix}'
            member, = [path for path in archive.namelist() if path.endswith(suffix)]
            dest.write_bytes(archive.read(member))

        for filename, source in [
            ('invalid-pb.der', f'SM-DP+/SM_DPpb/Invalid Signature/CERT_S_SM_DPpb_INV_SIGN_{curve}_VARO'),
            ('invalid-auth.der', f'SM-DP+/SM_DPauth/Invalid Signature/CERT_S_SM_DPauth_INV_SIGN_{curve}_VARO'),
            ('unsupported-auth.der', f'SM-DP+/SM_DPauth/Invalid Curve/CERT_S_SM_DPauth_INV_CURVE_{curve}192_VARO'),
            ('invalid-ds.der', f'SM-DS/SM_DSauth/Invalid signature/CERT_S_SM_DSauth_INV_SIGN_{curve}_VARO'),
            ('unsupported-ds.der', f'SM-DS/SM_DSauth/Invalid curve/CERT_S_SM_DSauth_INV_CURVE_{curve}192_VARO'),
        ]:
            suffix = f'/Invalid Test Cases/Variant O/{source}.der'
            member, = [path for path in archive.namelist() if path.endswith(suffix)]
            (directory / filename).write_bytes(archive.read(member))

        if curve == 'BRP':
            prepare_brainpool_card(directory, archive)


def prepare_brainpool_card(directory, archive):
    """Issue an Ov3 lab card under the same SGP.26 Brainpool CI used by the peer."""
    def fixture(variant, name):
        member, = [n for n in archive.namelist() if n.endswith(f'/Valid Test Cases/Variant {variant}/{name}')]
        return archive.read(member)

    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        work = Path(tmp)
        ca_key = work / 'ci-key.pem'
        ca_key.write_bytes(fixture('O', 'CI/SK_CI_SIG_BRP.pem'))
        eum_key = work / 'eum-key.pem'
        eum_key.write_bytes(fixture('Ov3', 'EUM/SK_EUM_SIG_BRP.pem'))
        leaf_key = directory / 'euicc-key.pem'
        leaf_key.write_bytes(fixture('Ov3', 'eUICC/SK_EUICC_SIG_BRP.pem'))
        for role, key, issuer, signer, subject, name in [
            ('EUM', eum_key, 'ci.der', ca_key, '/O=RSP Test EUM/CN=Test EUM', 'eum.der'),
            ('eUICC', leaf_key, 'eum.der', eum_key,
             '/O=RSP Test EUM/C=ES/serialNumber=89049032123451234512345678901235/CN=Test eUICC', 'euicc.der'),
        ]:
            ext = work / 'ext.cnf'
            ext.write_bytes(fixture('Ov3', f'{role}/{role}-ext.cnf'))
            csr = subprocess.check_output(['openssl', 'req', '-new', '-key', key, '-subj', subject])
            subprocess.run(['openssl', 'x509', '-req', '-CA', directory / issuer, '-CAkey', signer,
                            '-extfile', ext, '-days', '7', '-sha256', '-outform', 'DER',
                            '-out', directory / name], input=csr, check=True)


def replacement_test_package(session, binding, upp, case):
    """Generate the replacement-key test inputs specified in §4.2.6 and §4.2.7."""
    bsp = BspInstance.from_kdf(session.shared_secret, 0x88, 16, session.host_id, bytes.fromhex(session.eid))
    init = es8p.gen_initialiseSecureChannel(session.transactionId, session.host_id, session.smdp_otpk,
                                            session.euicc_otpk, binding)
    if case == 'invalid-size':
        enc = bytes.fromhex('0102030405060708090a0b0c0d0e0f100d0e0f100d0e0f10')
        mac = bytes.fromhex('010e000f09010802050a040b030c020d030c020d030c020d')
        chain = bytes.fromhex('050a040b030c020d010e000f090108020901080209010802')
    else:
        enc, mac, chain = (os.urandom(16) for _ in range(3))
    replacement = es8p.gen_replace_session_keys(enc, mac, chain)
    parts = [encode('InitialiseSecureChannelRequest', init),
             tlv(0xa0, b''.join(bsp.encrypt_and_mac(0x87, rsp.asn1.encode('ConfigureISDPRequest', {})))),
             tlv(0xa1, b''.join(bsp.mac_only(0x88, upp.metadata.gen_store_metadata_request()))),
             tlv(0xa2, b''.join(bsp.encrypt_and_mac(0x87, replacement)))]
    if case == 'invalid-size':
        payload = bsp
    elif case == 'session-chain':
        payload = BspInstance(enc, mac, bsp.m_algo.mac_chain)
    elif case == 'session-mac':
        payload = BspInstance(enc, bsp.m_algo.s_mac, chain)
    elif case == 'session-enc':
        payload = BspInstance(bsp.c_algo.s_enc, mac, chain)
    else:
        raise ValueError(f'unknown replacement test case: {case}')
    parts.append(tlv(0xa3, b''.join(payload.encrypt_and_mac(0x86, upp.to_der()))))
    return tlv(0xbf36, b''.join(parts))


def bpp_segments(tx, card_point, eid, binding, *, header_iccid=None, replace_keys=False, proprietary=b'', estimate=None,
                 store_metadata=None, replacement_test=None, package=None, host_id=b'GSMA SM-XX'):
    private = ec.generate_private_key(binding.get_curve())
    peer = ec.EllipticCurvePublicKey.from_encoded_point(private.curve, card_point)
    public = private.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    session = SimpleNamespace(transactionId=tx.hex(), eid=eid.hex(), host_id=host_id, smdp_otpk=public,
                              euicc_otpk=card_point, shared_secret=private.exchange(ec.ECDH(), peer))
    metadata = ProfileMetadata(ICCID, 'SP Name 1', 'Operational Profile Name 1')
    if package is None:
        package = make_operational_package(1, ICCID, bytes.fromhex('082999181132547698'), header_iccid=header_iccid)
    upp = UnprotectedProfilePackage.from_der(package, metadata)
    split = runpy.run_path(str(TOOLS / 'check-pcmp.py'))['bpp_segments']
    if replace_keys:
        keys = BspInstance(os.urandom(16), os.urandom(16), os.urandom(16))
        bound = BoundProfilePackage.from_ppp(ProtectedProfilePackage.from_upp(upp, keys))
    else:
        bound = BoundProfilePackage.from_upp(upp)
    # Annex D adds an SM-DP+ OCTET STRING to the base ConfigureISDP type.
    standard_encode = rsp.asn1.encode

    def encode_request(kind, fields, *args, **kwargs):
        if kind == 'StoreMetadataRequest' and store_metadata is not None:
            return store_metadata
        if kind == 'StoreMetadataRequest' and estimate is not None:
            return encode(kind, dict(fields, estimatedProfileSize=estimate))
        if kind == 'ConfigureISDPRequest' and proprietary:
            return tlv(0xbf24, proprietary)
        return standard_encode(kind, fields, *args, **kwargs)

    with patch.object(rsp.asn1, 'encode', encode_request):
        if replacement_test:
            return split(replacement_test_package(session, binding, upp, replacement_test))
        return split(bound.encode(session, binding))


def verify_signature(public_key, signature, signed):
    assert len(signature) == 64
    der = utils.encode_dss_signature(int.from_bytes(signature[:32], 'big'), int.from_bytes(signature[32:], 'big'))
    public_key.verify(der, signed, ec.ECDSA(hashes.SHA256()))


def check_authentication_response(raw, directory, ca, card, tx, request, address, ctx):
    kind, response = decode('AuthenticateServerResponse', raw)
    assert kind == 'authenticateResponseOk', response
    payload = rsp.extract_euiccSigned1(raw)
    verify_signature(card, response['euiccSignature1'], payload)
    assert payload.endswith(ctx)
    signed = response['euiccSigned1']
    body, _ = field(request, 0xbf38)
    fields, _ = field(body, 0x30)
    nonce = decode('ServerSigned1', tlv(0x30, fields))['serverChallenge']
    assert (signed['transactionId'], signed['serverAddress'], signed['serverChallenge']) == (tx, address, nonce)
    assert signed['euiccInfo2']
    leaf = rsp.asn1.encode('Certificate', response['euiccCertificate'])
    issuer = rsp.asn1.encode('Certificate', response['nextCertInChain'])
    assert leaf == (directory / 'euicc.der').read_bytes()
    assert issuer == (directory / 'eum.der').read_bytes() and 'otherCertsInChain' not in response
    chain = CertificateSet(ca)
    chain.add_intermediate_cert(x509.load_der_x509_certificate(issuer))
    chain.verify_cert_chain(x509.load_der_x509_certificate(leaf))


def run_cases(directory, curve, icons, *, reset_card=None, mep=False, on_pass=None):
    if reset_card is None:
        connection, send = RPM['connect_card']()

        def reset_card(capability):
            initialize(connection, send, terminal_capability=capability)
            return RPM['select_isdr'](send)

    def passed(sequence, detail=''):
        print(f'{sequence} passed ({curve}{detail})', flush=True)
        if on_pass:
            on_pass(sequence)

    store = reset_card(7)
    card = x509.load_der_x509_certificate((directory / 'euicc.der').read_bytes()).public_key()
    ca = x509.load_der_x509_certificate((directory / 'ci.der').read_bytes())
    kid = ca.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
    auth, binding = CertAndPrivkey(), CertAndPrivkey()
    for signer, role in [(auth, 'auth'), (binding, 'pb')]:
        signer.cert_from_der_file(directory / f'dp{role}.der')
        signer.privkey_from_pem_file(directory / f'dp-{role}-key.pem')
    san, _ = field(auth.get_subject_alt_name().public_bytes(), 0x30)
    oid, _ = field(san, 0x88)
    eid = field(field(store(bytes.fromhex('bf3e035c015a')), 0xbf3e)[0], 0x5a)[0]
    context = runpy.run_path(str(TOOLS / 'check-authenticated-info.py'))['device_context']()

    def challenge():
        return decode('GetEuiccChallengeResponse', store(tlv(0xbf2e, b'')))['euiccChallenge']

    def authentication_request(echo, selected_key=kid, signer=auth, certificate=None, address=ADDRESS, ctx=context):
        tx = os.urandom(16)
        fields = dict(transactionId=tx, euiccChallenge=echo, serverAddress=address, serverChallenge=os.urandom(16))
        selected = tlv(4, selected_key)
        if curve == 'BRP':
            fields['sessionContext'] = dict(serverSvn=bytes([3, 1, 0]), crlStaplingV3Used=False,
                                            euiccCiPKIdToBeUsedV3=selected_key)
            selected = b''
        signed = encode('ServerSigned1', fields)
        proof = tlv(0x5f37, signer.ecdsa_sign(signed))
        return tx, tlv(0xbf38, signed + proof + selected + (certificate or signer.get_cert_as_der()) + ctx)

    def authenticate(ctx=None):
        tx, request = authentication_request(challenge(), ctx=context if ctx is None else ctx)
        kind, session = decode('AuthenticateServerResponse', store(request))
        assert kind == 'authenticateResponseOk' and session['euiccSigned1']['transactionId'] == tx
        return tx, request, session

    def prepare_request(tx, signature1, *, signer=binding, certificate=None):
        signed = encode('SmdpSigned2', dict(transactionId=tx, ccRequiredFlag=False))
        proof = signer.ecdsa_sign(signed + tlv(0x5f37, signature1))
        return tlv(0xbf21, signed + tlv(0x5f37, proof) + (certificate or binding.get_cert_as_der()))

    def expect_prepare_error(request, code, tx=None):
        kind, error = decode('PrepareDownloadResponse', store(request))
        assert kind == 'downloadResponseError' and error['downloadErrorCode'] == code, (kind, error)
        if tx is not None:
            assert error['transactionId'] == tx

    info = decode('EUICCInfo1', store(tlv(0xbf20, b'')))
    assert info['euiccCiPKIdListForVerification'][0] == kid
    signed = encode('SmdpSigned2', dict(transactionId=os.urandom(16), ccRequiredFlag=False))
    expect_prepare_error(tlv(0xbf21, signed + tlv(0x5f37, os.urandom(64)) + binding.get_cert_as_der()), 4)
    passed('4.2.10.2.4/06')

    tx, _, session = authenticate()
    other_tx = bytes([tx[0] ^ 1]) + tx[1:]
    expect_prepare_error(prepare_request(other_tx, session['euiccSignature1']), 5)
    expect_prepare_error(prepare_request(tx, session['euiccSignature1']), 4)
    passed('4.2.10.2.4/05')

    for sequence, certificate, signer, code in [
        (2, (directory / 'invalid-pb.der').read_bytes(), binding, 1),
        (3, (directory / 'dp2pb.der').read_bytes(), binding, 1),
        (4, binding.get_cert_as_der(), auth, 2),
        (8, auth.get_cert_as_der(), binding, 1),
    ]:
        tx, _, session = authenticate()
        request = prepare_request(tx, session['euiccSignature1'], signer=signer, certificate=certificate)
        expect_prepare_error(request, code, tx)
        passed(f'4.2.10.2.4/{sequence:02}')

    ds = CertAndPrivkey()
    ds.cert_from_der_file(directory / 'dsauth.der')
    ds.privkey_from_pem_file(directory / 'ds-key.pem')
    kind, ds_params = decode('CtxParams1', context)
    ds_params.update(matchingId='07399-BGH7E-T8779', matchingIdSource=('smdsOid', '2.999.15'))
    ds_context = encode('CtxParams1', (kind, ds_params))
    unknown_key = bytes([kid[0] ^ 1]) + kid[1:]
    for discovery, server, address, ctx in [(False, auth, ADDRESS, context), (True, ds, DISCOVERY, ds_context)]:
        role = 'ds' if discovery else 'auth'
        no_session = 6 if discovery else 7
        cases = [
            (no_session, {}, (4,)),
            (1, {'certificate': (directory / f'invalid-{role}.der').read_bytes()}, (1,)),
            (2, {'signer': binding, 'certificate': server.get_cert_as_der()}, (2,)),
            (3, {'certificate': (directory / f'unsupported-{role}.der').read_bytes()}, (3,)),
            (4, {}, (6,)),
            (5, {'selected_key': unknown_key}, (7,)),
        ]
        if not discovery:
            cases.append((6, {'certificate': binding.get_cert_as_der()}, (1, 5)))
        for sequence, overrides, codes in cases:
            echo = os.urandom(16) if sequence == no_session else challenge()
            if sequence == 4:
                echo = bytes([echo[0] ^ 1]) + echo[1:]
            options = {'signer': server, 'address': address, 'ctx': ctx, **overrides}
            tx, request = authentication_request(echo, **options)
            choice, error = decode('AuthenticateServerResponse', store(request))
            assert choice == 'authenticateResponseError' and error['authenticateErrorCode'] in codes, (choice, error)
            if sequence != no_session:
                assert error['transactionId'] == tx
            passed(f'4.2.18.2.{8 if discovery else 4}/{sequence:02}')

    for discovery, address, signer, base_context in [
        (False, ADDRESS, auth, context), (True, DISCOVERY, ds, ds_context),
    ]:
        family = (6 if curve == 'NIST' else 5) if discovery else (1 if curve == 'NIST' else 2)
        for sequence in range(1, 3 if discovery else 4):
            kind, params = decode('CtxParams1', base_context)
            if discovery:
                # asn1tools does not round-trip the first subidentifier of this OID.
                params['matchingIdSource'] = ('smdsOid', '2.999.15')
            if not discovery and sequence == 2:
                params['matchingId'] = '04386-AGYFT-A74Y8-3F815'
            if sequence == (2 if discovery else 3):
                device = params['deviceInfo']
                device['imei'] = bytes.fromhex('0000000011111111')
                device['deviceCapabilities'] = {
                    name: value for name, value in device['deviceCapabilities'].items()
                    if name in ('gsmSupportedRelease', 'utranSupportedRelease', 'cdma2000onexSupportedRelease',
                                'eutranEpcSupportedRelease', 'lpaSvn', 'catSupportedClasses', 'euiccFormFactorType')
                }
            ctx = encode('CtxParams1', (kind, params))
            tx, request = authentication_request(challenge(), signer=signer, address=address, ctx=ctx)
            check_authentication_response(store(request), directory, ca, card, tx, request, address, ctx)
            passed(f'4.2.18.2.{family}/{sequence:02}')

    unknown = encode('CancelSessionRequest', {'transactionId': bytes(16), 'reason': 0})
    invalid = ('cancelSessionResponseError', 5)
    assert decode('CancelSessionResponse', store(unknown)) == invalid
    passed('4.2.19.2.4/01')
    for sequence, reason in enumerate((0, 1, 2, 3, 4, 5, 5, 127), start=1):
        tx, request, session = authenticate()
        prepare = prepare_request(tx, session['euiccSignature1'])
        if sequence in (5, 6, 7):
            if sequence == 5:
                other_tx = bytes([tx[0] ^ 1]) + tx[1:]
                wrong = encode('CancelSessionRequest', {'transactionId': other_tx, 'reason': 0})
                assert decode('CancelSessionResponse', store(wrong)) == invalid
            kind, ready = decode('PrepareDownloadResponse', store(prepare))
            assert kind == 'downloadResponseOk' and ready['euiccSigned2']['transactionId'] == tx
            if sequence == 5:
                passed('4.2.19.2.4/02')
            segments = bpp_segments(tx, ready['euiccSigned2']['euiccOtpk'], eid, binding)
            init, configure = next(segments), next(segments)
            if sequence == 7:
                assert store(init) == b''
        cancel = encode('CancelSessionRequest', {'transactionId': tx, 'reason': reason})
        raw = store(cancel)
        kind, response = decode('CancelSessionResponse', raw)
        assert kind == 'cancelSessionResponseOk'
        # Compare the wire OID to the registered ID in CERT.DPauth.
        body, _ = field(raw, 0xbf41)
        ok, _ = field(body, 0xa0)
        signed, _ = field(ok, 0x30)
        assert signed == tlv(0x80, tx) + tlv(0x81, oid) + tlv(0x82, bytes([reason]))
        verify_signature(card, response['euiccCancelSessionSignature'], tlv(0x30, signed))
        if sequence in (5, 6, 7):
            assert store(configure if sequence == 7 else init, (0x6985, 0x6a88)) == b''
        for name, payload, choice, code in [('PrepareDownloadResponse', prepare, 'downloadResponseError', 'downloadErrorCode'),
                                            ('AuthenticateServerResponse', request, 'authenticateResponseError', 'authenticateErrorCode')]:
            kind, error = decode(name, store(payload))
            assert kind == choice and error[code] == 4, (kind, error)
        passed(f'4.2.19.2.{1 if curve == "NIST" else 2}/{sequence:02}')

    def prepare_with_cc(code, previous_key=None):
        tx, _, session = authenticate()
        fields = dict(transactionId=tx, ccRequiredFlag=code is not None)
        if previous_key is not None:
            fields['bppEuiccOtpk'] = previous_key
        signed = encode('SmdpSigned2', fields)
        sig = tlv(0x5f37, binding.ecdsa_sign(signed + tlv(0x5f37, session['euiccSignature1'])))
        hashed = sha256(sha256(code).digest() + tx).digest() if code is not None else None
        request = tlv(0xbf21, signed + sig + (tlv(4, hashed) if hashed else b'') + binding.get_cert_as_der())
        raw = store(request)
        kind, ready = decode('PrepareDownloadResponse', raw)
        assert kind == 'downloadResponseOk'
        result = ready['euiccSigned2']
        assert result['transactionId'] == tx and result.get('hashCc') == hashed
        ec.EllipticCurvePublicKey.from_encoded_point(binding.get_curve(), result['euiccOtpk'])
        assert result['euiccOtpk'] != fields.get('bppEuiccOtpk')
        envelope, _ = field(raw, 0xbf21)
        ok, _ = field(envelope, 0xa0)
        body, _ = field(ok, 0x30)
        verify_signature(card, ready['euiccSignature2'], tlv(0x30, body) + sig)
        return result['euiccOtpk']

    for sequence in (1, 2, 3):
        unknown_key = None
        if sequence == 3:
            peer = ec.generate_private_key(binding.get_curve()).public_key()
            unknown_key = peer.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        prepare_with_cc(b'0102030405' if sequence != 1 else None, unknown_key)
        passed(f'4.2.10.2.{1 if curve == "NIST" else 2}/{sequence:02}')

    first_key = prepare_with_cc(b'0102030405')
    prepare_with_cc(b'ABCDEFGHIJ', first_key)
    passed('5.2.1.2.2/01')

    def start_download(*, ctx=None, **package_options):
        package_options.setdefault('proprietary', tlv(0xb8, tlv(6, oid)))
        tx, _, session = authenticate(ctx)
        kind, ready = decode('PrepareDownloadResponse', store(prepare_request(tx, session['euiccSignature1'])))
        assert kind == 'downloadResponseOk'
        return tx, bpp_segments(tx, ready['euiccSigned2']['euiccOtpk'], eid, binding,
                                **package_options)

    common = dict(iccid=ICCID, serviceProviderName='SP Name 1', profileName='Operational Profile Name 1',
                  iconType=1, icon=profile_icon(icons, 1), profileClass=2, profileOwner={'mccMnc': bytes.fromhex('92f918')},
                  notificationConfigurationInfo=[{'profileManagementOperation': (bytes([0xf0]), 4),
                                                  'notificationAddress': ADDRESS}])
    # §4.2.7.2.1/06 starts with an empty notification list and resets before the final STORE DATA.
    listing = encode('ListNotificationRequest', {})
    assert decode('ListNotificationResponse', store(listing)) == ('notificationMetadataList', [])
    _, segments = start_download(store_metadata=encode('StoreMetadataRequest', common))
    *prefix, last = segments
    assert last[0] == 0x86
    for segment in prefix:
        assert store(segment) == b''
    store = reset_card(7)
    query = encode('ProfileInfoListRequest', {'searchCriteria': ('iccid', ICCID)})
    assert decode('ProfileInfoListResponse', store(query)) == ('profileInfoListOk', [])
    assert decode('ListNotificationResponse', store(listing)) == ('notificationMetadataList', [])
    passed('4.2.7.2.1/06')

    check_receipt = partial(installation_receipt, card)
    check_downloads(store, check_receipt, curve, start_download, common, icons, passed, mep)


    def enterprise_terminal():
        nonlocal store
        # §5.7.13: keep the same signed context across both terminal configurations.
        store = reset_card(0x27)
        return store

    def promote_reference(iccid, configuration):
        kind, params = decode('CtxParams1', context)
        params.update(operationType=(bytes([0x40]), 2))
        tx, _, session = authenticate(encode('CtxParams1', (kind, params)))
        command = ('updateMetadata', dict(iccid=iccid, updateMetadataRequest={'enterpriseConfiguration': configuration}))
        signed = dict(transactionId=tx, rpmPackage=[{'rpmCommandDetails': command}])
        proof = auth.ecdsa_sign(encode('SmdpSigned3', signed) + tlv(0x5f37, session['euiccSignature1']))
        raw = store(encode('LoadRpmPackageRequest', dict(smdpSigned3=signed, smdpSignature3=proof)))
        kind, result = decode('LoadRpmPackageResult', raw)
        assert kind == 'loadRpmPackageResultSigned', result
        details = result['loadRpmPackageResultDataSigned']
        assert details['transactionId'] == tx
        assert details['finalResult'] == ('rpmPackageExecutionResult', [
            {'iccid': iccid, 'rpmCommandResultData': ('updateMetadataResult', 0)}]), details
        signed, sig = field(field(field(raw, 0xbf44)[0], 0xa0)[0], 0xa0)
        signature, rest = field(sig, 0x81)
        assert not rest
        verify_signature(card, signature, tlv(0xa0, signed) + tlv(0x5f37, proof))

    check_enterprise_downloads(store, enterprise_terminal, start_download, check_receipt, promote_reference, passed, icons, mep)


def installation_receipt(card, tx, raw, expected_iccid):
    receipt = decode('ProfileInstallationResult', raw)
    data = receipt['profileInstallationResultData']
    assert data['transactionId'] == tx
    # Inspect the wire OID: asn1tools misdecodes a multi-byte first subidentifier.
    outer, tail = field(raw, 0xbf37)
    signed, signature = field(outer, 0xbf27)
    _, fields = field(signed, 0x80)
    _, fields = field(fields, 0xbf2f)
    oid, _ = field(fields, 6)
    proof, trailing = field(signature, 0x5f37)
    assert not tail and not trailing and oid == bytes.fromhex('88370a')
    meta = data['notificationMetadata']
    assert meta['notificationAddress'] == ADDRESS and meta['profileManagementOperation'] == (bytes([0x80]), 1)
    assert meta.get('iccid') == expected_iccid
    assert meta['seqNumber'] >= 0
    verify_signature(card, proof, outer[:-len(signature)])
    return data['finalResult']

def check_downloads(store, check_receipt, curve, start_download, common, icons, passed, mep):
    query = encode('ProfileInfoListRequest', {'searchCriteria': ('iccid', ICCID),
                                              'tagList': bytes.fromhex('5a4f9f70')})
    notifications = encode('ListNotificationRequest', {})

    config_query = encode('ProfileInfoListRequest', {'searchCriteria': ('iccid', ICCID),
                                                      'tagList': bytes.fromhex('4fb8')})

    def finish_download(tx, parts, proprietary=None, estimate=None, metadata_response=None):
        *prefix, last = parts
        for segment in prefix:
            assert store(segment) == b''
        kind, result = check_receipt(tx, store(last), ICCID)
        assert kind == 'successResult', result
        assert saip.asn1.decode('EUICCResponse', result['ppiResponse']) == {'peStatus': [{'status': 0}]}
        aid = result['aid']
        if metadata_response is not None:
            request = encode('ProfileInfoListRequest', {'searchCriteria': ('iccid', ICCID),
                                                        'tagList': bytes.fromhex('5a9192939495b6b799bf22')})
            assert store(request) == metadata_response
        if proprietary is not None:
            fields = tlv(0x4f, aid) + proprietary
            assert store(config_query) == tlv(0xbf2d, tlv(0xa0, tlv(0xe3, fields)))
        sizes = encode('ProfileInfoListRequest', {'searchCriteria': ('iccid', ICCID), 'tagList': bytes.fromhex('9f25')})
        kind, profiles = decode('ProfileInfoListResponse', store(sizes))
        assert kind == 'profileInfoListOk' and len(profiles) == 1
        size = profiles[0]['profileSize']
        assert size > 0 and (estimate is None or size < estimate)
        assert len(aid) == 16 and aid[:13] == bytes.fromhex('a0000005591010ffffffff8900')
        assert int.from_bytes(aid[13:15], 'big') >= 0x10 and aid[-1] == 0
        assert decode('ProfileInfoListResponse', store(query)) == (
            'profileInfoListOk', [dict(iccid=ICCID, isdpAid=aid, profileState=0)])
        remove = encode('DeleteProfileRequest', ('iccid', ICCID))
        assert decode('DeleteProfileResponse', store(remove)) == {'deleteResult': 0}
        return size

    # A new challenge abandons the transaction after metadata, before the profile elements.
    assert decode('ListNotificationResponse', store(notifications)) == ('notificationMetadataList', [])
    _, parts = start_download()
    for segment in parts:
        if segment[0] == 0xa3:
            break
        assert store(segment) == b''
    else:
        raise AssertionError('BPP has no profile elements')
    challenge = decode('GetEuiccChallengeResponse', store(tlv(0xbf2e, b'')))
    assert len(challenge['euiccChallenge']) == 16
    assert store(segment, (0x6985, 0x6a88)) == b''
    assert decode('ProfileInfoListResponse', store(query)) == ('profileInfoListOk', [])
    assert decode('ListNotificationResponse', store(notifications)) == ('notificationMetadataList', [])
    passed('4.2.11.2.4/02')

    # §4.2.3.2.1: change exactly one field and sign the modified request
    # with the lab binding key, except for the invalid signature case.
    generate = es8p.gen_initialiseSecureChannel

    def initial_request(transaction, host, public, card_point, signer):
        request = generate(transaction, host, public, card_point, signer)
        if sequence == 1:
            request['remoteOpId'] = 8
        elif sequence == 2:
            proof = request['smdpSign']
            request['smdpSign'] = bytes([proof[0] ^ 1]) + proof[1:]
            return request
        elif sequence == 3:
            original = request['transactionId']
            request['transactionId'] = bytes([original[0] ^ 1]) + original[1:]
        elif sequence == 4:
            request['controlRefTemplate']['keyType'] = bytes([0x80])
        signed = es8p.gen_init_sec_chan_signed_part(request) + tlv(0x5f49, card_point)
        request['smdpSign'] = signer.ecdsa_sign(signed)
        return request

    for sequence, reason in enumerate((5, 2, 3, 4), 1):
        with patch.object(es8p, 'gen_initialiseSecureChannel', initial_request):
            tx, parts = start_download(store_metadata=encode('StoreMetadataRequest', common))
        result = check_receipt(tx, store(next(parts)), None)
        assert result == ('errorResult', {'bppCommandId': 0, 'errorReason': reason}), result
        passed(f'4.2.3.2.1/{sequence:02}')

    _, parts = start_download(store_metadata=encode('StoreMetadataRequest', common))
    init = next(parts)
    assert store(init) == b'' and store(next(parts)) == b''
    assert store(init, (0x6985, 0x6a88)) == b''
    passed('4.2.3.2.1/05')

    # Annex G's unknown tag must leave the accepted configureISDP in effect.
    tx, parts = start_download()
    init, configure = next(parts), next(parts)
    assert configure[0] == 0xa0
    assert store(init) == b''
    assert store(configure) == b''
    assert store(bytes.fromhex('c9050102030405'), 0x6a88) == b''
    finish_download(tx, parts)
    passed('4.2.11.2.4/01')

    for sequence in (1, 2):
        tx, parts = start_download(replace_keys=sequence == 2)
        finish_download(tx, parts)
        passed(f'4.2.11.2.{1 if curve == "NIST" else 2}/{sequence:02}')

    # §4.2.6.2.1 #01 uses METADATA_OP_PROF1, including the icon, owner and notifications.
    tx, parts = start_download(replacement_test='invalid-size', store_metadata=encode('StoreMetadataRequest', common))
    for segment in parts:
        if segment[0] == 0xa2:
            kind, failure = check_receipt(tx, store(segment), ICCID)
            assert kind == 'errorResult' and failure['bppCommandId'] == 4
            assert failure['errorReason'] in (1, 7, 8), failure
            break
        assert store(segment) == b''
    else:
        raise AssertionError('BPP has no ReplaceSessionKeys segment')
    assert next(parts)[0] == 0xa3
    assert decode('ProfileInfoListResponse', store(query)) == ('profileInfoListOk', [])
    passed('4.2.6.2.1/01', f', reason {failure["errorReason"]}')

    for sequence, case in enumerate(('session-chain', 'session-mac', 'session-enc'), start=3):
        tx, parts = start_download(replacement_test=case, store_metadata=encode('StoreMetadataRequest', common))
        for segment in parts:
            reply = store(segment)
            if reply:
                assert segment[0] == 0x86
                kind, failure = check_receipt(tx, reply, ICCID)
                assert kind == 'errorResult' and failure['bppCommandId'] == 5
                assert failure['errorReason'] in (1, 7, 8), failure
                break
        else:
            raise AssertionError('Expected a signed loadProfileElements failure')
        assert decode('ProfileInfoListResponse', store(query)) == ('profileInfoListOk', [])
        passed(f'4.2.7.2.1/{sequence:02}', f', reason {failure["errorReason"]}')

    # SGP.23-1 §4.2.7.2.1/07 changes only the ProfileHeader ICCID.
    other_iccid = bytes.fromhex('989209013254769810f9')
    tx, parts = start_download(header_iccid=other_iccid)
    finish_download(tx, parts)
    passed('4.2.7.2.1/07')

    # SGP.26 Variant O uses OID 2.999.10. The limit includes the B8 header.
    oid = tlv(6, bytes.fromhex('88370a'))
    for sequence, size in enumerate((0, 128, 129), start=1):
        proprietary = b''
        if size:
            extra = bytes(range(1, size - 8))
            proprietary = tlv(0xb8, oid + tlv(4, extra))
            assert len(proprietary) == size
        tx, parts = start_download(proprietary=proprietary)
        if sequence == 3:
            assert store(next(parts)) == b''
            configure = next(parts)
            assert configure[0] == 0xa0
            assert check_receipt(tx, store(configure), None) == ('errorResult', {'bppCommandId': 1, 'errorReason': 1})
            assert decode('ProfileInfoListResponse', store(query)) == ('profileInfoListOk', [])
        else:
            finish_download(tx, parts, proprietary)
        passed(f'4.2.4.2.1/{sequence:02}')

    # The SM-DP+ estimate is advisory. GetProfilesInfo reports the card's own estimate.
    estimate = 1 << 32
    tx, parts = start_download(estimate=estimate)
    finish_download(tx, parts, estimate=estimate)
    print(f'Wide StoreMetadata estimate and local profileSize passed ({curve})', flush=True)

    # SGP.23-1 §4.2.5.2.2 uses distinct OIDs and open types for stored and discarded data.
    command_fields, _ = field(encode('StoreMetadataRequest', common), 0xbf25)
    response_fields, _ = field(encode('ProfileInfo', common), 0xe3)
    stored = bytes.fromhex('bf220d300b8003883710a104c1020304')
    discarded = bytes.fromhex('bf230d300b8003883711a10402020202')
    installed_sizes = []
    for sequence, (extensions, returned) in enumerate(((stored, stored), (discarded, b''),
                                                        (stored + discarded, stored)), start=1):
        tx, parts = start_download(store_metadata=tlv(0xbf25, command_fields + extensions))
        expected = tlv(0xbf2d, tlv(0xa0, tlv(0xe3, response_fields + returned)))
        installed_sizes.append(finish_download(tx, parts, metadata_response=expected))
        passed(f'4.2.5.2.2/{sequence:02}')

    charge = len(field(stored, 0xbf22)[0])
    assert installed_sizes[0] == installed_sizes[2] == installed_sizes[1] + charge

    # Inspect the stage and authenticated metadata of each negative installation result.
    def rejected_metadata(metadata, iccid, segment_tag, command, reason):
        tx, parts = start_download(store_metadata=metadata)
        for segment in parts:
            reply = store(segment)
            if reply:
                assert segment[0] == segment_tag
                assert check_receipt(tx, reply, iccid) == ('errorResult', {'bppCommandId': command, 'errorReason': reason})
                break
        else:
            raise AssertionError('Expected a signed installation failure')
        for target in {ICCID, iccid}:
            request = encode('ProfileInfoListRequest', {'searchCriteria': ('iccid', target)})
            assert decode('ProfileInfoListResponse', store(request)) == ('profileInfoListOk', [])

    basic = dict(iccid=ICCID, serviceProviderName='SP Name 1', profileName='Operational Profile Name 1')
    for sequence, override, iccid in ((1, {'iccid': other_iccid}, other_iccid),
                                       (2, {'profileOwner': {'mccMnc': bytes.fromhex('92f928')},
                                            'profilePolicyRules': (bytes([0x20]), 3)}, ICCID)):
        request = encode('StoreMetadataRequest', dict(basic, **override))
        rejected_metadata(request, iccid, 0x86, 5, 13)
        passed(f'4.2.7.2.1/{sequence:02}')

    basic_fields, _ = field(encode('StoreMetadataRequest', basic), 0xbf25)
    for extension, reason in ((bytes.fromhex('9f810100'), 26), (bytes.fromhex('9f0100'), 1)):
        rejected_metadata(tlv(0xbf25, basic_fields + extension), ICCID, 0x88, 2, reason)
    print(f'StoreMetadata unknown and malformed tag receipts passed ({curve})', flush=True)

    # SGP.22 §2.4a.1.4 permits RFC 5646 tags, including private use and grandfathered forms.
    for language in ('i-klingon', 'de-DE-u-co-phonebk', 'x-private'):
        fields = dict(common, serviceProviderMessage={'languageTag': language, 'message': '欢迎'})
        tx, parts = start_download(store_metadata=encode('StoreMetadataRequest', fields))
        expected = tlv(0xbf2d, tlv(0xa0, tlv(0xe3, response_fields)))
        assert finish_download(tx, parts, metadata_response=expected) == installed_sizes[1]
        print(f'StoreMetadata accepted {language} ({curve})', flush=True)

    for language in ('en-x', 'en-a', '1'):
        fields = dict(common, serviceProviderMessage={'languageTag': language, 'message': '欢迎'})
        rejected_metadata(encode('StoreMetadataRequest', fields), ICCID, 0x88, 2, 1)
        print(f'StoreMetadata rejected {language} with a signed input error ({curve})', flush=True)

    # Count only the retained vendor payload. The A1 request and BF22 readback
    # both span multiple APDUs at these lengths.
    payload = tlv(4, bytes(range(256)) * 65)
    vendor = tlv(0x30, tlv(0x80, bytes.fromhex('883711')) + tlv(0xa1, payload))
    for tag in (0xbf22, 0xbf23):
        extension = tlv(tag, vendor)
        tx, parts = start_download(store_metadata=tlv(0xbf25, command_fields + extension))
        stored = tag == 0xbf22
        expected = tlv(0xbf2d, tlv(0xa0, tlv(0xe3, response_fields + (extension if stored else b''))))
        size = finish_download(tx, parts, metadata_response=expected)
        assert size == installed_sizes[1] + (len(vendor) if stored else 0)
        print(f'Fragmented {len(extension)}-byte {tag:04X} readback and capacity passed ({curve})', flush=True)


    jpeg = (icons / 'ICON_JPG.jpg' if icons else TOOLS.parent / 'fixtures/rsp/metadata.jpg').read_bytes()
    check_store_metadata(store, start_download, check_receipt, passed, basic, common, jpeg, mep)
    check_group_identifiers(store, start_download, check_receipt, passed, basic)
    check_nai_download(store, start_download, check_receipt, passed, common, icons)


def check_group_identifiers(store, start_download, check_receipt, passed, profile1):
    iccid9 = bytes.fromhex('989209012143658776f5')
    profile9 = dict(iccid=iccid9, serviceProviderName='SP Name 9', profileName='Operational Profile Name 9')
    package9 = make_operational_package(9, iccid9, bytes.fromhex('082999984365870921'))
    # Annex E requires PO1_PIN1 to be enabled even before the GID checks.
    pins = saip.ProfileElementSequence.from_der(package9).get_pes_for_type('pinCodes')
    pin1, = (pin for pe in pins for pin in pe.decoded['pinCodes'][1] if pin['keyReference'] == 1)
    assert pin1['pinValue'] == bytes.fromhex('32343638ffffffff') and pin1['pinAttributes'] & 1
    gids = dict(gid1=b'GSMA', gid2=bytes.fromhex('525350ff'))
    owner1 = dict(mccMnc=bytes.fromhex('92f918'), **gids)
    plmn9 = dict(mccMnc=bytes.fromhex('92f998'))
    owner9 = dict(plmn9, **gids)
    for sequence, fields, owner, package in ((8, profile9, owner9, package9), (9, profile1, owner1, None),
                                              (10, profile9, plmn9, package9)):
        metadata = dict(fields, profileOwner=owner)
        if sequence != 10:
            metadata['profilePolicyRules'] = (bytes([0x20]), 3)
        tx, segments = start_download(store_metadata=encode('StoreMetadataRequest', metadata), package=package)
        for segment in segments:
            reply = store(segment)
            if reply:
                assert segment[0] == 0x86
                result = check_receipt(tx, reply, fields['iccid'])
                break
        else:
            raise AssertionError('Missing LoadProfileElements result')
        if sequence == 8:
            assert next(segments, None) is None
            assert result[0] == 'successResult', result
            assert saip.asn1.decode('EUICCResponse', result[1]['ppiResponse']) == {'peStatus': [{'status': 0}]}
            expected = [{'profileOwner': owner9}]
            query = {'tagList': bytes([0xb7])}
        else:
            assert result == ('errorResult', {'bppCommandId': 5, 'errorReason': 13}), result
            expected = []
            query = {'searchCriteria': ('iccid', fields['iccid'])}
        listing = encode('ProfileInfoListRequest', query)
        assert decode('ProfileInfoListResponse', store(listing)) == ('profileInfoListOk', expected)
        if sequence == 8:
            reset = encode('EuiccMemoryResetRequest', {'resetOptions': (bytes([0x80]), 1)})
            assert decode('EuiccMemoryResetResponse', store(reset))['resetResult'] == 0
        passed(f'4.2.7.2.1/{sequence:02}')


def check_nai_download(store, start_download, check_receipt, passed, common, icons):
    iccid = bytes.fromhex('98109909002143658779')
    package = make_operational_package(10, iccid, None)
    metadata = dict(common, iccid=iccid, profileName='Operational Profile Name 10')
    del metadata['profileOwner']
    metadata['icon'] = profile_icon(icons, 10)
    context = runpy.run_path(str(TOOLS / 'check-authenticated-info.py'))['device_context'](matching_id='')
    kind, params = decode('CtxParams1', context)
    params.pop('matchingIdSource', None)
    params['operationType'] = (bytes([0x80]), 1)
    params['deviceInfo']['deviceCapabilities']['deviceAdditionalFeatureSupport'] = {'naiSupport': bytes.fromhex('100000')}
    context = encode('CtxParams1', (kind, params))
    query = encode('ProfileInfoListRequest', {'searchCriteria': ('iccid', iccid)})
    for sequence in (11, 12):
        if sequence == 12:
            metadata['profileOwner'] = {'mccMnc': bytes.fromhex('92f928')}
        tx, segments = start_download(ctx=context, store_metadata=encode('StoreMetadataRequest', metadata), package=package)
        for segment in segments:
            raw = store(segment)
            if raw:
                assert segment[0] == 0x86
                result = check_receipt(tx, raw, iccid)
                break
        else:
            raise AssertionError('Missing installation receipt for the NAI Profile')
        if sequence == 11:
            assert next(segments, None) is None and result[0] == 'successResult', result
            aid = result[1]['aid']
            assert len(aid) == 16 and aid[:13] == bytes.fromhex('a0000005591010ffffffff8900')
            assert int.from_bytes(aid[13:15], 'big') >= 0x10 and aid[-1] == 0
            assert saip.asn1.decode('EUICCResponse', result[1]['ppiResponse']) == {'peStatus': [{'status': 0}]}
            default_info = {key: metadata[key] for key in (
                'iccid', 'serviceProviderName', 'profileName', 'iconType', 'icon', 'profileClass')}
            default_info.update(isdpAid=aid, profileState=0)
            assert decode('ProfileInfoListResponse', store(query)) == ('profileInfoListOk', [default_info])
            remove = encode('DeleteProfileRequest', ('iccid', iccid))
            assert decode('DeleteProfileResponse', store(remove)) == {'deleteResult': 0}
        else:
            assert result == ('errorResult', {'bppCommandId': 5, 'errorReason': 13}), result
        assert decode('ProfileInfoListResponse', store(query)) == ('profileInfoListOk', [])
        passed(f'4.2.7.2.1/{sequence:02}')


def check_store_metadata(store, start_download, check_receipt, passed, basic, common, jpeg, mep):
    """SGP.23-1 §4.2.5.2.1. Each new order starts on an empty card."""
    owner = common['profileOwner']
    notifications = common['notificationConfigurationInfo']
    ppr1, ppr2, both = (b'\x40', 2), (b'\x20', 3), (b'\x60', 3)
    several = [
        {'profileManagementOperation': (bytes([0x80 >> event]), event + 1),
         'notificationAddress': f'testsmdpplus{server}.example.com'}
        for event, servers in enumerate(((3, 2), (2, 3), (3, 4), (1, 3))) for server in servers
    ]
    listing = encode('ProfileInfoListRequest', {'searchCriteria': ('iccid', ICCID),
                                                 'tagList': bytes.fromhex('5a9192939495b6b799')})

    def start(fields):
        return start_download(store_metadata=encode('StoreMetadataRequest', fields))

    def check_rejection(fields, reason):
        tx, segments = start(fields)
        for segment in segments:
            reply = store(segment)
            if reply:
                assert segment[0] == 0x88
                assert check_receipt(tx, reply, ICCID) == ('errorResult', {'bppCommandId': 2, 'errorReason': reason})
                return
        raise AssertionError('Missing StoreMetadata failure result')

    cases = [
        dict(common, profilePolicyRules=ppr1),
        dict(basic, iconType=0, icon=jpeg),
        dict(basic, notificationConfigurationInfo=notifications),
        dict(basic, profileOwner=owner, profilePolicyRules=ppr2),
        dict(basic, profileOwner=owner, profilePolicyRules=both),
        dict(basic, notificationConfigurationInfo=several),
    ]
    empty = ('profileInfoListOk', [])
    for sequence, fields in enumerate(cases, 1):
        if mep and sequence in (1, 5):
            continue  # PPR1 is SEP-only.
        assert decode('ProfileInfoListResponse', store(listing)) == empty
        tx, segments = start(fields)
        *prefix, last = segments
        for segment in prefix:
            assert store(segment) == b''
        outcome, details = check_receipt(tx, store(last), ICCID)
        assert outcome == 'successResult', details
        assert saip.asn1.decode('EUICCResponse', details['ppiResponse']) == {'peStatus': [{'status': 0}]}
        kind, profiles = decode('ProfileInfoListResponse', store(listing))
        assert kind == 'profileInfoListOk' and len(profiles) == 1
        expected = dict(fields, profileClass=2)
        # An owner derived from public EFs may be returned even when the SM-DP+ omitted it.
        actual = profiles[0]
        if 'profileOwner' not in fields and 'profileOwner' in actual:
            expected['profileOwner'] = owner
        assert actual == expected, (sequence, actual, expected)
        passed(f'4.2.5.2.1/{sequence:02}')
        if sequence == 6:
            check_rejection(fields, 9)
            assert decode('ProfileInfoListResponse', store(listing)) == (kind, profiles)
            passed('4.2.5.2.1/07')
        reset = encode('EuiccMemoryResetRequest', {'resetOptions': (b'\x80', 1)})
        assert decode('EuiccMemoryResetResponse', store(reset))['resetResult'] == 0

    for sequence, fields in [(8, dict(basic, profilePolicyRules=ppr2)),
                             (9, dict(basic, profilePolicyRules=ppr2, profileOwner={'mccMnc': bytes.fromhex('92f9ee')}))]:
        check_rejection(fields, 15)
        assert decode('ProfileInfoListResponse', store(listing)) == empty
        passed(f'4.2.5.2.1/{sequence:02}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--vesta', type=Path)
    parser.add_argument('--port', type=int, default=39248)
    parser.add_argument('--curve', choices=('NIST', 'BRP'), help='run one certificate suite')
    parser.add_argument('--icons', type=Path, help='Annex H directory with profile_O{1,2,10}.png and ICON_JPG.jpg')
    parser.add_argument('--identity', type=Path)
    parser.add_argument('--client', choices=('NIST', 'BRP'))
    args = parser.parse_args()
    if args.client:
        return run_cases(args.identity, args.client, args.icons)
    if not args.vesta:
        parser.error('--vesta is required')
    linux = runpy.run_path(str(TOOLS / 'check-linux.py'))
    with tempfile.TemporaryDirectory() as tmp:
        for curve in ([args.curve] if args.curve else ('NIST', 'BRP')):
            directory = Path(tmp) / curve
            identity(directory, curve)
            db = directory / 'card.db'
            rat = directory / 'rat.der'
            rules = runpy.run_path(str(TOOLS / 'check-info-v3.py'))['default_rat']()
            rat.write_bytes(encode('GetRatResponse', rules))
            subprocess.run(init_command(args.vesta, db, linux['EID'], '--rat', rat), check=True)
            with linux['mounted'](args, db, directory, ADDRESS):
                subprocess.run([sys.executable, linux['PCSC'], sys.executable, __file__,
                                '--client', curve, '--identity', directory,
                                *(['--icons', args.icons.resolve()] if args.icons else [])], check=True)


if __name__ == '__main__':
    main()
