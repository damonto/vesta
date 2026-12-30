#!/usr/bin/env python3
"""Check SGP.23-1 authenticated EUICCInfo and independent server certificate variants."""
import argparse
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
from zipfile import ZipFile

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from pySim.esim import rsp
from pySim.esim.x509_cert import CertificateSet, CertAndPrivkey
from sgp23 import initialize

from lab_card import init_command

TOOLS = Path(__file__).resolve().parent
ADDRESS = 'testsmdpplus1.example.com'
DISCOVERY = 'testrootsmds.example.com'
RPM = runpy.run_path(str(TOOLS / 'check-rpm.py'))
tlv = RPM['tlv']


def device_context(matching_id=None, source=None, *, imei=False, rpm=False, iccid=None):
    releases = {
        'gsmSupportedRelease': 5, 'utranSupportedRelease': 8,
        'cdma2000onexSupportedRelease': 1, 'cdma2000hrpdSupportedRelease': 1,
        'cdma2000ehrpdSupportedRelease': 2, 'eutranEpcSupportedRelease': 2,
        'contactlessSupportedRelease': 9, 'nrEpcSupportedRelease': 0x17,
        'nr5gcSupportedRelease': 0x17, 'eutran5gcSupportedRelease': 0x17, 'lpaSvn': 3,
    }
    if imei:
        releases = {k: releases[k] for k in ('gsmSupportedRelease', 'utranSupportedRelease',
                                             'cdma2000onexSupportedRelease', 'eutranEpcSupportedRelease', 'lpaSvn')}
    capabilities = {key: bytes([release, 0, 0]) for key, release in releases.items()}
    capabilities.update(catSupportedClasses=(bytes.fromhex('fffffffc'), 30), euiccFormFactorType=0)
    device = dict(tac=bytes(4), deviceCapabilities=capabilities, lpaRspCapability=(bytes([0xc0]), 2))
    params = {'deviceInfo': device, 'matchingIdSource': source or ('none', None)}
    if imei:
        device['imei'] = bytes.fromhex('0000000011111111')
    if rpm:
        params['operationType'] = (bytes([0x40]), 2)
    if iccid is not None:
        params['iccid'] = iccid
    if matching_id is not None:
        params['matchingId'] = matching_id
    return rsp.asn1_v3.encode('CtxParams1', ('ctxParamsForCommonAuthentication', params))


CASES = {'O': ('4.2.13.2.1/03', '4.2.13.2.4/01'), 'A': ('4.2.13.2.1/04',),
         'B': ('4.2.13.2.1/05',), 'C': ('4.2.13.2.1/06',)}


def server_credentials(lab, variant, discovery):
    signer = CertAndPrivkey()
    role = 'ds' if discovery else 'dp'
    identity = lab / 'identity'
    signer.cert_from_der_file(identity / f'{role}auth.der')
    if variant == 'O':
        key = 'ds-test-key.pem' if discovery else 'smdpp-data/certs/DPauth/SK_S_SM_DPauth_ECDSA_NIST.pem'
        signer.privkey_from_pem_file(lab / key)
        return signer, b'', (TOOLS.parent / 'fixtures/crl/good.crl').read_bytes()
    signer.privkey_from_pem_file(lab / ('ds-test-key.pem' if discovery else 'dp-auth-key.pem'))
    issuers = [identity / f'{role}-subca.der', identity / f'{role}-ci-subca.der']
    certs = tlv(0xa1, b''.join(path.read_bytes() for path in issuers if path.is_file()))
    names = {'A': ('root', role), 'B': ('root', 'ci-subca'), 'C': ('root', 'ci-subca', role)}
    return signer, certs, b''.join((lab / (name + '.crl')).read_bytes() for name in names[variant])


def start_authentication(connection, card_lab, card_variant, server_lab):
    card, send = connection
    initialize(card, send)
    store = RPM['select_isdr'](send)
    before = store(tlv(0xbf20, b''))
    info = rsp.asn1_v3.decode('EUICCInfo1', before)
    signing = 'euiccCiPKIdListForSigning' if card_variant == 'O' else 'euiccCiPKIdListForSigningV3'
    chain = CertificateSet(RPM['certificate'](card_lab / 'identity', 'ci.der'))
    server_root = RPM['certificate'](server_lab / 'identity', 'ci.der')
    server_kid = server_root.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
    assert chain.root_cert_id in info[signing] and server_kid in info['euiccCiPKIdListForVerification']
    return store, before, info, chain


def get_challenge(store):
    challenge = rsp.asn1_v3.decode('GetEuiccChallengeResponse', store(tlv(0xbf2e, b'')))['euiccChallenge']
    assert len(challenge) == 16
    return challenge


def server_request(svn, kid, challenge, context, credentials, *, legacy=False, discovery=False, certificate=None,
                   address=None):
    signer, server_certs, crls = credentials
    address = address or (DISCOVERY if discovery else ADDRESS)
    session = {'serverSvn': svn, 'crlStaplingV3Used': True}
    if not legacy:
        session['euiccCiPKIdToBeUsedV3'] = kid
    fields = {'transactionId': os.urandom(16), 'euiccChallenge': challenge, 'serverAddress': address,
              'serverChallenge': os.urandom(16), 'sessionContext': session,
              'serverRspCapability': (bytes([0xc0]), 2) if discovery else (bytes([0x90]), 4)}
    signed = rsp.asn1_v3.encode('ServerSigned1', fields)
    request = (signed + tlv(0x5f37, signer.ecdsa_sign(signed)) + (tlv(4, kid) if legacy else b'')
               + (certificate or signer.get_cert_as_der()) + context + server_certs + tlv(0xa2, crls))
    return fields, tlv(0xbf38, request)


def authenticate(connection, card_lab, card_variant, server_lab, server_variant, context, discovery=False):
    store, before, info, chain = start_authentication(connection, card_lab, card_variant, server_lab)
    credentials = server_credentials(server_lab, server_variant, discovery)
    fields, request = server_request(info['highestSvn'], chain.root_cert_id, get_challenge(store), context, credentials,
                                     legacy=card_variant == 'O', discovery=discovery)
    response = verify_authentication(store(request), fields, context, chain, card_lab / 'identity')
    return store, before, response['euiccSigned1']


def verify_authentication(raw, fields, context, chain, identity):
    kind, response = rsp.asn1_v3.decode('AuthenticateServerResponse', raw)
    assert kind == 'authenticateResponseOk', response
    leaf = rsp.asn1.encode('Certificate', response['euiccCertificate'])
    issuers = [rsp.asn1.encode('Certificate', cert) for cert in
               [response['nextCertInChain'], *response.get('otherCertsInChain', [])]]
    expected = [identity / name for name in ('eum-subca.der', 'eum.der', 'ci-subca.der')]
    assert leaf == (identity / 'euicc.der').read_bytes()
    assert issuers == [path.read_bytes() for path in expected if path.is_file()]
    card = x509.load_der_x509_certificate(leaf)
    for issuer in issuers:
        chain.add_intermediate_cert(x509.load_der_x509_certificate(issuer))
    chain.verify_cert_chain(card)
    signature = response['euiccSignature1']
    assert len(signature) == 64
    der = utils.encode_dss_signature(int.from_bytes(signature[:32], 'big'), int.from_bytes(signature[32:], 'big'))
    payload = rsp.extract_euiccSigned1(raw)
    card.public_key().verify(der, payload, ec.ECDSA(hashes.SHA256()))
    assert payload.endswith(context)
    reply = response['euiccSigned1']
    assert all(reply[name] == fields[name] for name in ('transactionId', 'serverAddress', 'serverChallenge'))
    assert reply['euiccInfo2']
    return response


def verify(connection, lab, sequence, variant):
    store, before, reply = authenticate(connection, lab, variant, lab, variant, device_context())
    info = rsp.asn1_v3.decode('EUICCInfo1', before)
    signing = 'euiccCiPKIdListForSigning' if variant == 'O' else 'euiccCiPKIdListForSigningV3'
    ci = CertificateSet(RPM['certificate'](lab / 'identity', 'ci.der'))
    assert info[signing][0] == ci.root_cert_id
    assert ci.root_cert_id in info['euiccCiPKIdListForVerification']
    if sequence.startswith('4.2.13.2.1/'):
        assert store(tlv(0xbf20, b'')) == before
    else:
        actual = rsp.asn1_v3.decode('EUICCInfo2', store(tlv(0xbf22, b'')))
        expected = reply['euiccInfo2']
        for info in (actual, expected):
            del info['extCardResource']
        assert actual == expected
    print(f'{sequence} passed after Variant {variant} authentication with stapled CRL.', flush=True)


def variant_lab(lab, variant):
    if variant == 'O':
        return lab
    if variant == 'Ov3':
        return lab / 'ov3-card'
    return lab / f'variant-{variant.lower()}-card'


def verify_server_variants(connection, lab, card_variant):
    card_lab = variant_lab(lab, card_variant)
    for sequence, server in enumerate('OABC', 1):
        authenticate(connection, card_lab, card_variant, variant_lab(lab, server), server, device_context('04386-AGYFT-A74Y8-3F815'))
        print(f'4.2.18.2.13/{sequence:02} passed (card {card_variant}, SM-DP+ {server})', flush=True)
    context = device_context('07399-BGH7E-T8779', ('smdsOid', '2.999.15'))
    authenticate(connection, card_lab, card_variant, lab, 'O', context, discovery=True)
    print(f'4.2.18.2.14/01 passed (card {card_variant}, SM-DS O)', flush=True)


def verify_v3_server_cases(connection, lab, variant):
    index = 'ABC'.index(variant)
    contexts = [(1 + index * 3, device_context()), (2 + index * 3, device_context('04386-AGYFT-A74Y8-3F815')),
                (3 + index * 3, device_context(imei=True))]
    if variant == 'A':
        contexts.append((10, device_context(rpm=True, iccid=bytes.fromhex('989209012143658709f5'))))
    for number, context in contexts:
        authenticate(connection, lab, variant, lab, variant, context)
        print(f'4.2.18.2.9/{number:02} passed (SM-DP+ {variant})', flush=True)

    for number in range(1, 9):
        store, _, info, _ = start_authentication(connection, lab, variant, lab)
        verify_v3_server_error(store, info, lab, variant, number)


def verify_v3_server_error(store, info, lab, variant, sequence):
    index = 'ABC'.index(variant)
    fixtures = TOOLS.parent / 'fixtures/standards/SGP.26_v3.0.2-2026_files_v2.zip'
    with ZipFile(fixtures) as archive:
        prefix = f'/Invalid Test Cases/Variant {variant}/SM-DP+/SM_DPauth/'

        def certificate(case):
            filename, = (n for n in archive.namelist() if n.endswith(prefix + case + f'_VAR{variant}.der'))
            return archive.read(filename)

        bad_cert = certificate('Invalid Signature/CERT_S_SM_DPauth_INV_SIGN_NIST')
        short_curve = certificate('Invalid Curve/CERT_S_SM_DPauth_INV_CURVE_NIST192')
    auth, issuers, crls = server_credentials(lab, variant, False)
    binding = CertAndPrivkey()
    binding.cert_from_der_file(lab / 'identity/dppb.der')
    binding.privkey_from_pem_file(lab / 'dp-pb-key.pem')
    cases = [
        ('invalid certificate', 1, auth, bad_cert),
        ('invalid signature', 2, binding, auth.get_cert_as_der()),
        ('unsupported curve', 3, auth, short_curve),
        ('challenge mismatch', 6, auth, None),
        ('unknown CI', 7, auth, None),
        ('invalid role', 5, binding, None),
        ('no session', 4, auth, None),
        ('invalid certificate for RPM', 1, auth, bad_cert),
    ]
    case, code, signer, cert = cases[sequence - 1]
    kid = CertificateSet(RPM['certificate'](lab / 'identity', 'ci.der')).root_cert_id
    assert kid == info['euiccCiPKIdListForSigningV3'][0] == info['euiccCiPKIdListForVerification'][0]
    echo = os.urandom(16) if case == 'no session' else get_challenge(store)
    if case == 'challenge mismatch':
        echo = bytes([echo[0] ^ 1]) + echo[1:]
    if case == 'unknown CI':
        kid = bytes([kid[0] ^ 1]) + kid[1:]
        assert kid not in info['euiccCiPKIdListForSigningV3']
    rpm = case == 'invalid certificate for RPM'
    context = device_context(rpm=rpm, iccid=bytes.fromhex('989209012143658709f5') if rpm else None)
    fields, request = server_request(info['highestSvn'], kid, echo, context, (signer, issuers, crls),
                                     certificate=cert)
    kind, error = rsp.asn1_v3.decode('AuthenticateServerResponse', store(request))
    assert kind == 'authenticateResponseError' and error['authenticateErrorCode'] == code, (case, kind, error)
    if case != 'no session':
        assert error['transactionId'] == fields['transactionId']
    print(f'4.2.18.2.{10 + index}/{sequence:02} passed (SM-DP+ {variant}, {case}, error {code})', flush=True)


def trusted_identity(lab, card, identity, roots):
    identity.mkdir(mode=0o700)
    source = variant_lab(lab, card) / 'identity'
    for name in ('ci.der', 'eum.der', 'euicc.der', 'euicc-key.pem', 'eum-subca.der', 'ci-subca.der'):
        if (source / name).is_file():
            (identity / name).write_bytes((source / name).read_bytes())
    for variant in roots:
        root = identity / 'rsp-roots' / variant
        root.mkdir(parents=True)
        (root / 'ci.der').write_bytes((variant_lab(lab, variant) / 'identity/ci.der').read_bytes())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lab', type=Path, required=True)
    parser.add_argument('--vesta', type=Path)
    parser.add_argument('--port', type=int, default=3387)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--v3-server-cases', action='store_true', help='exercise V3 SM-DP+ nominal and error sequences')
    modes.add_argument('--server-variants', action='store_true', help='exercise independent card and server chains')
    parser.add_argument('--client', choices=[*CASES, 'Ov3'], help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.client:
        connection = RPM['connect_card']()
        if args.v3_server_cases:
            return verify_v3_server_cases(connection, args.lab, args.client)
        if args.server_variants:
            return verify_server_variants(connection, args.lab, args.client)
        if args.client not in CASES:
            parser.error('Ov3 requires --server-variants')
        for sequence in CASES[args.client]:
            verify(connection, args.lab, sequence, args.client)
        return
    if not args.vesta:
        parser.error('--vesta is required')
    linux = runpy.run_path(str(TOOLS / 'check-linux.py'))
    with tempfile.TemporaryDirectory() as directory:
        variants = [*CASES, 'Ov3'] if args.server_variants else 'ABC' if args.v3_server_cases else CASES
        for variant in variants:
            card = Path(directory) / f'{variant}.redb'
            lab = variant_lab(args.lab, variant)
            identity, server, flags = lab / 'identity', ADDRESS, []
            if args.server_variants or args.v3_server_cases:
                identity = Path(directory) / variant
                trusted_identity(args.lab, variant, identity, ('O', 'A') if args.server_variants else (variant,))
                server = None
                if args.server_variants:
                    lab, flags = args.lab, ['--server-variants']
                else:
                    flags = ['--v3-server-cases']
            subprocess.run(init_command(args.vesta, card, linux['EID'], '--root-ds', DISCOVERY), check=True)
            with linux['mounted'](args, card, identity, server):
                subprocess.run([sys.executable, linux['PCSC'], sys.executable, __file__,
                                '--client', variant, '--lab', lab.resolve(), *flags], check=True)


if __name__ == '__main__':
    main()
