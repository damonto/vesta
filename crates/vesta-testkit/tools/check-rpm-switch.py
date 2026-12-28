#!/usr/bin/env python3
"""Verify signed MEP-B RPM replacement through Linux PC/SC, including cold recovery."""
import argparse
from pathlib import Path
import runpy
import sqlite3
import subprocess
import sys
import tempfile

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from pySim.esim.rsp import asn1_v3
from pySim.esim.x509_cert import CertificateSet
from smartcard.System import readers
from sgp23 import proactive_response
from sgp23_lists import expected_rpm_results

tools = Path(__file__).resolve().parent
rpm = runpy.run_path(str(tools / 'check-rpm.py'))
tlv, field = rpm['tlv'], rpm['field']
first = bytes.fromhex('98001032547698103214')
second = bytes.fromhex('98001032547698103224')


def signed_package(store, lab, address, commands, expected, *, target_port=None, proactive=False,
                   context_iccid=None, fault=None, enterprise=False):
    auth = runpy.run_path(str(tools / 'check-authenticated-info.py'))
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
    raw, le = proactive_response(store(request, None)) if proactive else (store(request), None)
    name, result = asn1_v3.decode('LoadRpmPackageResult', raw)
    assert name == 'loadRpmPackageResultSigned'
    data = result['loadRpmPackageResultDataSigned']
    value = field(field(field(raw, 0xbf44)[0], 0xa0)[0], 0xa0)[0]
    sig = result['euiccSignRPR']
    assert len(sig) == 64
    der = utils.encode_dss_signature(int.from_bytes(sig[:32], 'big'), int.from_bytes(sig[32:], 'big'))
    rpm['certificate'](lab / 'identity', 'euicc.der').public_key().verify(
        der, tlv(0xa0, value) + tlv(0x5f37, proof), ec.ECDSA(hashes.SHA256()))
    if fault in ('transaction', 'signature'):
        wanted = ('loadRpmPackageErrorCodeSigned', {'transaction': 5, 'signature': 2}[fault])
    else:
        wanted = ('rpmPackageExecutionResult', expected_rpm_results(expected, data['finalResult']))
    # Encode the complete expected signed data. Decoding and comparing
    # dotted OIDs loses the first two arcs for identifiers such as 2.999.10.
    wanted_data = dict(transactionId=tx, notificationMetadata=data['notificationMetadata'],
                       smdpOid=rpm['manager_oid'](lab), finalResult=wanted)
    assert tlv(0xa0, value) == tlv(0xa0, field(asn1_v3.encode(
        'LoadRpmPackageResultDataSigned', wanted_data), 0x30)[0]), (data, wanted_data)
    return data['notificationMetadata'], le


def signed_switch(store, lab, address, operations, target_port=None):
    commands = [{'rpmCommandDetails': (name, {'iccid': iccid})} for name, iccid in operations]
    expected = [{'iccid': id_, 'rpmCommandResultData': (op+'Result', {op+'Result': 0})}
                for op, id_ in operations]
    return signed_package(store, lab, address, commands, expected, target_port=target_port, proactive=True)


def client(lab, phase):
    reader, = [r for r in readers() if 'Vesta' in str(r)]
    connection = reader.createConnection()
    connection.connect()

    def send(apdu, sw=0x9000):
        data, hi, lo = connection.transmit(list(apdu))
        while hi == 0x61:
            more, hi, lo = connection.transmit([1, 0xc0, 0, 0, lo])
            data.extend(more)
        if sw is None:
            return bytes(data) + bytes([hi, lo])
        assert hi * 256 + lo == sw, (apdu[:5].hex(), hex(hi * 256 + lo), hex(sw))
        return bytes(data)

    def store(data, sw=0x9000):
        for i, start in enumerate(range(0, len(data), 220)):
            block = data[start:start+220]
            last = start + len(block) == len(data)
            reply = send(bytes([0x81, 0xe2, 0x91 if last else 0x11, i, len(block)])
                         + block + (bytes(1) if last else b''), sw if last else 0x9000)
        return reply

    send(bytes.fromhex('807c04000980010190010391010200'))
    send(bytes.fromhex('807c0001'))
    if phase == 'verify':
        send(bytes.fromhex('00a4000c022fe2'))
        assert send(bytes.fromhex('00b000000a')) == second
        return
    send(bytes.fromhex('8010000003000080'))
    send(bytes.fromhex('807c0000'))
    profile = bytearray(35)
    profile[2], profile[34] = 0x80, 0x10
    send(bytes([0x80, 0x10, 0, 0, len(profile)]) + profile)
    send(bytes.fromhex('0070000001'))
    send(bytes.fromhex('01a4040c10a0000005591010ffffffff8900000100'))

    operations = [('disable', first), ('delete', first), ('enable', second)]
    _, le = signed_switch(store, lab, 'localhost', operations, target_port=1)
    if phase == 'reject':
        assert send(bytes([0x80, 0x12, 0, 0, le])) == bytes.fromhex('d00c810301790082028182920101')
        send(bytes.fromhex('801400000c810301790082028281830130'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lab', required=True, type=Path)
    parser.add_argument('--vesta', type=Path)
    parser.add_argument('--port', type=int, default=3268)
    parser.add_argument('--client', choices=('reject', 'commit', 'verify'))
    args = parser.parse_args()
    if args.client:
        client(args.lab, args.client)
        return
    linux = runpy.run_path(str(tools / 'check-linux.py'))
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / 'card.db'
        one = args.lab / 'smdpp-data/upp/VESTA.der'
        two = Path(tmp) / 'second.der'
        image = one.read_bytes()
        for old, new in [(first, second), (bytes.fromhex('89000123456789012341'), bytes.fromhex('89000123456789012342'))]:
            assert image.count(old) == 1
            image = image.replace(old, new)
        two.write_bytes(image)
        subprocess.run([args.vesta, 'init', db, linux['EID'], '--mep-b-ports', '2',
                        '--factory-test-profile', one, '--factory-test-profile', two], check=True)
        with linux['mounted'](args, db, args.lab / 'identity', 'localhost'):
            linux['checks']['check_sequence']([('0070000001', '019000')])
        config = asn1_v3.encode('RpmConfiguration', {
            'managingDpList': [{'managingDpOid': rpm['manager_oid'](args.lab), 'rpmType': (bytes([0xe0]), 3)}],
            'allowedCiPKId': rpm['ci_id'](args.lab), 'profileOwnerOid': '1.2.3'})
        with sqlite3.connect(db) as con:
            con.execute('DELETE FROM factory_test_profiles')
            con.execute('UPDATE profiles SET class=2')
            con.execute('UPDATE profiles SET esim_port=1 WHERE iccid=?', [first])
            con.execute('INSERT INTO profile_rpm_configuration SELECT iccid, ? FROM profiles', [field(config, 0x30)[0]])
            con.execute("INSERT INTO subscriptions SELECT iccid, 126, 'operator.example' FROM profiles")
        for phase in ('reject', 'commit', 'verify'):
            with linux['mounted'](args, db, args.lab / 'identity', 'localhost'):
                subprocess.run([sys.executable, linux['PCSC'], sys.executable, __file__, '--client', phase,
                                '--lab', args.lab], check=True)
            with sqlite3.connect(db) as con:
                plans = con.execute('SELECT * FROM rpm_pending').fetchall()
                assert plans == ([(1, first, 1, second)] if phase == 'commit' else []), plans
                active = con.execute('SELECT iccid,esim_port FROM profiles WHERE esim_port IS NOT NULL').fetchall()
                assert active == [(second if phase == 'verify' else first, 1)], active
                events = con.execute('SELECT event FROM notifications ORDER BY seq').fetchall()
                expected = {'reject': [1], 'commit': [1, 1], 'verify': [1, 1, 4, 2, 8]}
                assert [e for e, in events] == expected[phase], events
        print('Signed MEP-B RPM disable/delete/enable, LSI rejection, cold recovery and ordered notifications passed')


if __name__ == '__main__':
    main()
