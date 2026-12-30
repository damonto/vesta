#!/usr/bin/env python3
"""Cold-reopen one Linux card, rotate the local SM-DP+ keys, and install a second Profile."""
import argparse
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
from zipfile import ZipFile

from lab_card import init_command

TOOLS = Path(__file__).resolve().parent


def rotate(certificates, role, work, fixtures):
    entity = 'SM-DS' if role == 'DSauth' else 'SM-DP+'
    path = f'{entity}/SM_{role}/SM_{role}-ext.cnf'
    config = work / f'{role}.cnf'
    config.write_bytes(fixtures(path))
    request = work / f'{role}.csr'
    folder = certificates / role
    folder.mkdir(exist_ok=True)
    key = folder / f'SK_S_SM_{role}_ECDSA_NIST.pem'
    cert = folder / f'CERT_S_SM_{role}_ECDSA_NIST.der'
    subprocess.run(['openssl', 'req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
                    '-nodes', '-keyout', key, '-out', request, '-subj', f'/O=RSP Test/CN=Rotated {role}'], check=True)
    subprocess.run(['openssl', 'x509', '-req', '-in', request, '-CA', certificates / 'CertificateIssuer/test.der',
                    '-CAkey', work / 'ci.pem', '-extfile', config, '-extensions', 'extend', '-days', '30',
                    '-sha256', '-outform', 'DER', '-out', cert], check=True)


def verify_client(work, address, phase):
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, utils
    from pySim.esim.rsp import asn1_v3

    helpers = runpy.run_path(str(TOOLS / 'check-rpm.py'))
    tlv, field = helpers['tlv'], helpers['field']
    store = helpers['open_isdr']()
    info = asn1_v3.decode('EUICCInfo1', store(tlv(0xbf20, b'')))
    kid, = info['euiccCiPKIdListForSigning']
    certs = work / 'smdpp-data/certs'

    def credential(role):
        folder = certs / role
        key = serialization.load_pem_private_key((folder / f'SK_S_SM_{role}_ECDSA_NIST.pem').read_bytes(), None)
        return (folder / f'CERT_S_SM_{role}_ECDSA_NIST.der').read_bytes(), key

    def sign(key, message):
        sig = key.sign(message, ec.ECDSA(hashes.SHA256()))
        return tlv(0x5f37, b''.join(i.to_bytes(32, 'big') for i in utils.decode_dss_signature(sig)))

    auth, auth_key = credential('DPauth')
    pb, pb_key = credential('DPpb')
    tx = tlv(0x80, b'rotation')

    def authenticate(cert, key, server=address):
        challenge = field(field(store(tlv(0xbf2e, b'')), 0xbf2e)[0], 0x80)[0]
        signed = tlv(0x30, tx + tlv(0x81, challenge) + tlv(0x83, server.encode()) + tlv(0x84, bytes(16)))
        ctx = tlv(0xa0, tlv(0xa1, tlv(0x80, bytes(4)) + tlv(0xa1, b'')))
        return field(store(tlv(0xbf38, signed + sign(key, signed) + tlv(4, kid) + cert + ctx)), 0xbf38)[0]

    if phase == 'pinned':
        assert authenticate(auth, auth_key) == tlv(0xa1, tx + tlv(2, bytes([1])))
        print('Original pinned policy rejected the valid rotated credential.')
        return

    ds, ds_key = credential('DSauth')
    discovery = 'ds.test.example'
    signed2 = asn1_v3.encode('SmdsSigned2', {'transactionId': b'rotation',
                             'requestSpecificData': ('pushServiceRegistrationResult', {})})
    for signer, expected in [(pb_key, tlv(0x81, bytes([2]))), (ds_key, tlv(0x80, b''))]:
        choice = field(authenticate(ds, ds_key, discovery), 0xa0)[0]
        signature, _ = field(field(choice, 0x30)[1], 0x5f37)
        result = store(tlv(0xbf45, signed2 + sign(signer, signed2 + tlv(0x5f37, signature))))
        assert result == tlv(0xbf45, expected)
    print(f'{phase}: verified signed SM-DS response and rejected a different signer.')
    if phase == 'original':
        return

    for cert, key, server, reason in [
        (auth, auth_key, 'unknown.example', 1),
        (pb, pb_key, address, 5),
        (auth, pb_key, address, 2),
        ((work / 'expired.der').read_bytes(), auth_key, address, 1),
        ((work / 'other-auth.der').read_bytes(), auth_key, address, 1),
    ]:
        assert authenticate(cert, key, server) == tlv(0xa1, tx + tlv(2, bytes([reason])))
    for cert, key, reason in [(auth, auth_key, 1), ((work / 'other-pb.der').read_bytes(), pb_key, 1),
                              (pb, auth_key, 2)]:
        choice = field(authenticate(auth, auth_key), 0xa0)[0]
        _, fields = field(choice, 0x30)
        card_signature, _ = field(fields, 0x5f37)
        signed = tlv(0x30, tx + tlv(1, bytes([0])))
        request = tlv(0xbf21, signed + sign(key, signed + tlv(0x5f37, card_signature)) + cert)
        assert field(store(request), 0xbf21)[0] == tlv(0xa1, tx + tlv(2, bytes([reason])))
    print('Eight ES10 refusals passed for service address, OID, role, validity and proof of possession.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lab', required=True, type=Path)
    parser.add_argument('--vesta', default='vesta')
    parser.add_argument('--lpac', default='lpac')
    parser.add_argument('--smdpp', required=True, type=Path)
    parser.add_argument('--port', type=int, default=3287, help='USB/IP port')
    parser.add_argument('--state-dir', type=Path)
    parser.add_argument('--client', type=Path, help=argparse.SUPPRESS)
    parser.add_argument('--phase', choices=['original', 'rotated', 'pinned'], help=argparse.SUPPRESS)
    args = parser.parse_args()
    args.lab = args.lab.resolve()
    args.smdpp = args.smdpp.resolve(strict=True)
    linux = runpy.run_path(str(TOOLS / 'check-linux.py'))
    checks = linux['checks']
    args.server = checks['LAB_SERVER']
    if args.client:
        verify_client(args.client, args.server, args.phase)
        return
    port = int(os.environ.get('VESTA_TEST_PORT', '18443'))
    with tempfile.TemporaryDirectory(dir=args.state_dir) as temp:
        work = Path(temp).resolve()
        identity = work / 'identity'
        identity.mkdir()
        for name in ['ci.der', 'eum.der', 'euicc.der', 'euicc-key.pem', 'ds-address']:
            shutil.copyfile(args.lab / 'identity' / name, identity / name)
        # Variant O SM-DP+ has RegisteredID 2.999.10. No DP leaves on the card.
        (identity / 'dp-oid.der').write_bytes(bytes.fromhex('060388370a'))
        (identity / 'ds-oid.der').write_bytes(bytes.fromhex('060388370f'))
        data = work / 'smdpp-data'
        data.mkdir()
        (data / 'upp').symlink_to(args.lab / 'smdpp-data/upp', target_is_directory=True)
        certs = data / 'certs'
        shutil.copytree(args.lab / 'smdpp-data/certs', certs)
        ds = certs / 'DSauth'
        ds.mkdir()
        shutil.copyfile(args.lab / 'identity/dsauth.der', ds / 'CERT_S_SM_DSauth_ECDSA_NIST.der')
        shutil.copyfile(args.lab / 'ds-test-key.pem', ds / 'SK_S_SM_DSauth_ECDSA_NIST.pem')
        args.ca = certs / 'DPtls/CERT_S_SM_DP_TLS_NIST.pem'
        args.signing_identity = identity
        db = work / 'card.db'
        subprocess.run(init_command(args.vesta, db, linux['EID']), check=True)
        client = [sys.executable, linux['PCSC'], sys.executable, __file__, '--client', work,
                  '--lab', args.lab, '--smdpp', args.smdpp, '--phase']
        expected = set()
        for phase, order in [('original', 'controlled'), ('rotated', 'controlled-tca-8.2.12.1-v2')]:
            if phase == 'rotated':
                archive = TOOLS.parent / 'fixtures/standards/SGP.26_v3.0.2-2026_files_v2.zip'
                with ZipFile(archive) as z:
                    def fixture(path):
                        name, = (n for n in z.namelist() if n.endswith('/Valid Test Cases/Variant O/' + path))
                        return z.read(name)
                    (work / 'ci.pem').write_bytes(fixture('CI/SK_CI_SIG_NIST.pem'))
                    for role in ('DPauth', 'DPpb', 'DSauth'):
                        rotate(certs, role, work, fixture)
                    for role in ('auth', 'pb'):
                        (work / f'other-{role}.der').write_bytes(fixture(
                            f'SM-DP+/SM_DP{role}/CERT_S_SM_DP2{role}_VARO_SIG_NIST.der'))
                    subprocess.run(['openssl', 'x509', '-req', '-in', work / 'DPauth.csr', '-CA',
                                    certs / 'CertificateIssuer/test.der', '-CAkey', work / 'ci.pem',
                                    '-extfile', work / 'DPauth.cnf', '-extensions', 'extend', 
                                    '-not_before', '20200101000000Z', '-not_after', '20200102000000Z',
                                    '-outform', 'DER', '-out', work / 'expired.der'], check=True)
            _, matching_id, iccid = checks['ORDERS'][order]
            expected.add(iccid)
            args.peer_log = work / f'{phase}.log'
            with linux['local_smdpp'](args.smdpp, work, port, args.peer_log), linux['mounted'](args, db, identity, args.server):
                if phase == 'original':
                    subprocess.run([*client, phase], check=True)
                receipt = checks['lpac'](args, 'profile', 'download', '-s', args.server, '-m', matching_id, https=True)
                seq = receipt['seqNumber']
                checks['verify_notification_signer'](args, seq, installation=True)
                checks['deliver_installation'](args, seq)
                rows = checks['lpac'](args, 'profile', 'list')
                assert {row['iccid'] for row in rows} == expected
                print(f'{phase}: installed {iccid}, verified signed receipt {seq} and server confirmation', flush=True)
        with linux['mounted'](args, db, identity, args.server):
            rows = checks['lpac'](args, 'profile', 'list')
            assert {row['iccid'] for row in rows} == expected and len(rows) == 2
            print('Both Profiles persisted after cold reopening the same card.', flush=True)
            subprocess.run([*client, 'rotated'], check=True)
        with linux['mounted'](args, db, args.lab / 'identity', args.server):
            subprocess.run([*client, 'pinned'], check=True)


if __name__ == '__main__':
    main()
