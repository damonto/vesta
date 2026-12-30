#!/usr/bin/env python3
"""Install a loopback TS.48 order across the 32-bit notification counter boundary."""
import argparse
from pathlib import Path
import runpy
import sqlite3
import subprocess
import sys
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from pySim.esim.rsp import asn1_v3
from smartcard.System import readers

from lab_card import init_command

FIRST_WIDE = 1 << 32


def verify(identity):
    reader, = readers()
    connection = reader.createConnection()
    connection.connect()

    def send(apdu):
        response, sw1, sw2 = connection.transmit(list(apdu))
        while sw1 == 0x61:
            more, sw1, sw2 = connection.transmit([1, 0xc0, 0, 0, sw2])
            response.extend(more)
        assert (sw1, sw2) == (0x90, 0), (apdu[:4].hex(), sw1, sw2)
        return bytes(response)

    def es10(request, response, fields):
        der = asn1_v3.encode(request, fields)
        apdu = bytes([0x81, 0xe2, 0x91, 0, len(der)]) + der + b'\0'
        return asn1_v3.decode(response, send(apdu))

    def retrieve(number):
        return es10('RetrieveNotificationsListRequest', 'RetrieveNotificationsListResponse',
                    {'searchCriteria': ('seqNumber', number)})

    assert send(bytes.fromhex('0070000001')) == b'\1'
    send(bytes.fromhex('01a4040c10a0000005591010ffffffff8900000100'))
    collection, notifications = retrieve(FIRST_WIDE)
    assert collection == 'notificationList' and len(notifications) == 1
    kind, receipt = notifications[0]
    assert kind == 'profileInstallationResult'
    data = receipt['profileInstallationResultData']
    assert data['notificationMetadata']['seqNumber'] == FIRST_WIDE
    result, success = data['finalResult']
    assert result == 'successResult'
    aid = success['aid']
    assert len(aid) == 16 and aid[:13] == bytes.fromhex('a0000005591010ffffffff8900')
    assert int.from_bytes(aid[13:15], 'big') >= 0x10 and aid[-1] == 0
    cert = x509.load_der_x509_certificate((identity / 'euicc.der').read_bytes())
    sig = receipt['euiccSignPIR']
    assert len(sig) == 64
    proof = utils.encode_dss_signature(int.from_bytes(sig[:32], 'big'), int.from_bytes(sig[32:], 'big'))
    cert.public_key().verify(proof, asn1_v3.encode('ProfileInstallationResultData', data), ec.ECDSA(hashes.SHA256()))
    assert es10('ProfileInfoListRequest', 'ProfileInfoListResponse',
                {'searchCriteria': ('isdpAid', aid), 'tagList': bytes.fromhex('4f')}) == (
                    'profileInfoListOk', [{'isdpAid': aid}])
    for number, expected in [(1 << 80, 1), (FIRST_WIDE, 0), (FIRST_WIDE, 1)]:
        status = es10('NotificationSentRequest', 'NotificationSentResponse', {'seqNumber': number})
        assert status == {'deleteNotificationStatus': expected}
        assert retrieve(number) == ('notificationList', [])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lab', required=True, type=Path)
    parser.add_argument('--vesta', default='vesta')
    parser.add_argument('--lpac', default='lpac')
    parser.add_argument('--port', type=int, default=3285)
    parser.add_argument('--client', action='store_true')
    args = parser.parse_args()
    identity = args.lab / 'identity'
    if args.client:
        verify(identity)
        return
    linux = runpy.run_path(str(Path(__file__).with_name('check-linux.py')))
    checks = linux['checks']
    args.server = checks['LAB_SERVER']
    args.ca = args.lab / 'smdpp-data/certs/DPtls/CERT_S_SM_DP_TLS_NIST.pem'
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / 'card.db'
        subprocess.run(init_command(args.vesta, db, linux['EID']), check=True)
        with sqlite3.connect(db) as conn:
            conn.execute('UPDATE card SET seq=?', (FIRST_WIDE - 1,))
        with linux['mounted'](args, db, identity, args.server):
            receipt = checks['lpac'](args, 'profile', 'download', '-s', args.server, '-m', 'VESTA', https=True)
            assert receipt['seqNumber'] == FIRST_WIDE
        with linux['mounted'](args, db, identity, args.server):
            notices = checks['lpac'](args, 'notification', 'list')
            assert any(row['seqNumber'] == FIRST_WIDE for row in notices)
            subprocess.run([sys.executable, linux['PCSC'], sys.executable, __file__,
                            '--client', '--lab', args.lab], check=True)
    print('lpac TS.48 install, cold reopen, signed PIR 4294967296, ISD-P lookup and ES10b removal passed')


if __name__ == '__main__':
    main()
