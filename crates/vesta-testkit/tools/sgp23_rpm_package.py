"""Prepare and verify signed RPM exchanges for the PC/SC and USB/IP clients."""
from dataclasses import dataclass
from pathlib import Path
import runpy

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from pySim.esim.rsp import asn1_v3
from pySim.esim.x509_cert import CertificateSet

from sgp23 import proactive_response
from sgp23_lists import expected_rpm_results

TOOLS = Path(__file__).resolve().parent
auth = runpy.run_path(str(TOOLS / 'check-authenticated-info.py'))
rpm = auth['RPM']
tlv, field = rpm['tlv'], rpm['field']


@dataclass(frozen=True)
class SignedRequest:
    """Keep the exact request and its response binding together across intervening APDUs."""
    payload: bytes
    transaction: bytes
    proof: bytes
    fault: str | None


def signed_request(store, lab, address, commands, *, target_port=None, context_iccid=None, fault=None,
                   enterprise=False):
    identity = lab / 'identity'
    chain = CertificateSet(rpm['certificate'](identity, 'ci.der'))
    info = asn1_v3.decode('EUICCInfo1', store(bytes.fromhex('bf2000')))
    # These two labs use the SGP.26 Variant O card and server on NIST P-256.
    assert 'euiccCiPKIdListForSigningV3' not in info
    assert info['euiccCiPKIdListForSigning'][0] == chain.root_cert_id
    assert chain.root_cert_id in info['euiccCiPKIdListForVerification']
    credentials = auth['server_credentials'](lab, 'O', False)
    context = auth['device_context'](rpm=True, iccid=context_iccid)
    if enterprise:
        # Annex G, CTX_PARAMS1_RPM_ENTERPRISE omits ICCID.
        kind, params = asn1_v3.decode('CtxParams1', context)
        params.pop('iccid', None)
        params['deviceInfo']['lpaRspCapability'] = (b'\x10', 4)
        context = asn1_v3.encode('CtxParams1', (kind, params))
    fields, request = auth['server_request'](info['highestSvn'], chain.root_cert_id, auth['get_challenge'](store),
                                            context, credentials, legacy=True, address=address)
    reply = auth['verify_authentication'](store(request), fields, context, chain, identity)
    tx, card_sig = fields['transactionId'], reply['euiccSignature1']
    content = {'transactionId': tx, 'rpmPackage': commands}
    if fault == 'transaction':
        content['transactionId'] = bytes([tx[0] ^ 1]) + tx[1:]
    signed = bytes(asn1_v3.encode('SmdpSigned3', content))
    if fault == 'empty_config':
        assert signed.endswith(bytes.fromhex('bf2a029b00'))
        signed = signed[:-2] + bytes.fromhex('ba00')
    proof = credentials[0].ecdsa_sign(signed + tlv(0x5f37, card_sig))
    if fault == 'signature':
        proof = bytes([proof[0] ^ 1]) + proof[1:]
    args = {'smdpSigned3': content, 'smdpSignature3': proof}
    if target_port is not None:
        args['targetEsimPort'] = target_port
    request = asn1_v3.encode('LoadRpmPackageRequest', args)
    if fault == 'empty_config':
        request = tlv(0xbf44, signed + tlv(0x5f37, proof))
    return SignedRequest(request, tx, proof, fault)


def verify_response(lab, request, raw, expected):
    name, result = asn1_v3.decode('LoadRpmPackageResult', raw)
    assert name == 'loadRpmPackageResultSigned'
    data = result['loadRpmPackageResultDataSigned']
    sig = result['euiccSignRPR']
    assert len(sig) == 64
    envelope, _ = field(raw, 0xbf44)
    result_fields, _ = field(envelope, 0xa0)
    value, _ = field(result_fields, 0xa0)
    signed = tlv(0xa0, value)
    # A decoder may consume just the first object. Check every byte, including
    # the implicit [1] tag of euiccSignRPR. The request proof retains 5F37.
    assert raw == tlv(0xbf44, tlv(0xa0, signed + tlv(0x81, sig))), 'Invalid signed RPM envelope'
    der = utils.encode_dss_signature(int.from_bytes(sig[:32], 'big'), int.from_bytes(sig[32:], 'big'))
    rpm['certificate'](lab / 'identity', 'euicc.der').public_key().verify(
        der, signed + tlv(0x5f37, request.proof), ec.ECDSA(hashes.SHA256()))

    if request.fault in ('transaction', 'signature'):
        wanted = ('loadRpmPackageErrorCodeSigned', {'transaction': 5, 'signature': 2}[request.fault])
    else:
        wanted = ('rpmPackageExecutionResult', expected_rpm_results(expected, data['finalResult']))
    # Encode the complete expected signed data. Decoding and comparing
    # dotted OIDs loses the first two arcs for identifiers such as 2.999.10.
    wanted_data = dict(transactionId=request.transaction, notificationMetadata=data['notificationMetadata'],
                       smdpOid=rpm['manager_oid'](lab), finalResult=wanted)
    encoded = asn1_v3.encode('LoadRpmPackageResultDataSigned', wanted_data)
    assert signed == tlv(0xa0, field(encoded, 0x30)[0]), (data, wanted_data)
    return data['notificationMetadata']


def signed_switch(store, lab, address, operations, target_port=None):
    commands = [{'rpmCommandDetails': (name, {'iccid': iccid})} for name, iccid in operations]
    expected = [{'iccid': iccid, 'rpmCommandResultData': (op + 'Result', {op + 'Result': 0})}
                for op, iccid in operations]
    request = signed_request(store, lab, address, commands, target_port=target_port)
    raw, le = proactive_response(store(request.payload, None))
    return verify_response(lab, request, raw, expected), le
