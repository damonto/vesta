#!/usr/bin/env python3
"""Exercise SGP.23-1 §4.2.27.2.1/02 using policy-bearing Annex E test Profiles."""
import argparse
from pathlib import Path
import runpy
import shutil
import ssl
import subprocess
import sys
import tempfile
from zipfile import ZipFile

from pySim.esim.rsp import asn1_v3
from pySim.utils import dec_iccid
from sgp23 import initialize, make_operational_package

from lab_card import init_command

TOOLS = Path(__file__).resolve().parent
ADDRESS = 'testsmdpplus1.example.com'
IDENTITIES = {
    3: ('989209014365870921f5', '082999281132547696'),
    4: ('989209015476981032f9', '082999484365870921'),
}


def additional_rat():
    def rule(mask, size, plmn, groups, consent):
        operator = {'mccMnc': bytes.fromhex(plmn), **groups}
        return {'pprIds': (bytes([mask]), size), 'allowedOperators': [operator],
                'pprFlags': (b'\x80', 1) if consent else (b'', 0)}

    wildcard = {'gid1': b'', 'gid2': b''}
    return asn1_v3.encode('GetRatResponse', {'rat': [
        rule(0x40, 2, '92f928', {'gid1': b'GSMA', 'gid2': b'RSP\xff'}, True),
        rule(0x40, 2, '92f948', {}, True),
        rule(0x20, 3, '92eeee', wildcard, False),
        rule(0x60, 3, 'eeeeee', wildcard, True),
    ]})


def verify(args):
    peer = runpy.run_path(str(TOOLS / 'check-list-notification.py'))
    open_card = runpy.run_path(str(TOOLS / 'check-rpm.py'))['open_isdr']
    check_signature = runpy.run_path(str(TOOLS / 'check-controlled.py'))['verify_signed_notification']
    def listing(store):
        return peer['exchange'](store, 'ProfileInfoListRequest', {'tagList': bytes.fromhex('5a99')},
                                'ProfileInfoListResponse')
    def profile(number):
        rules = (bytes([0x40]), 2) if number == 4 else (bytes([0x20]), 3)
        return {'iccid': bytes.fromhex(IDENTITIES[number][0]), 'profilePolicyRules': rules}

    store = open_card(initialize=initialize)
    assert store(bytes.fromhex('bf4300')) == additional_rat()
    if args.client == 'reopen':
        assert listing(store) == ('profileInfoListOk', [profile(3)])
        return
    assert listing(store) == ('profileInfoListOk', [])
    del store
    for number in (4, 3):
        seq, tx = peer['download'](args, ADDRESS, f'VESTA-RAT-{number}')
        store = open_card()
        choice, notices = peer['exchange'](store, 'RetrieveNotificationsListRequest',
            {'searchCriteria': ('seqNumber', seq)}, 'RetrieveNotificationsListResponse')
        assert choice == 'notificationList'
        (kind, receipt), = notices
        assert kind == 'profileInstallationResult'
        result = receipt['profileInstallationResultData']
        assert result['transactionId'] == tx and result['finalResult'][0] == 'successResult'
        assert result['notificationMetadata']['iccid'] == profile(number)['iccid']
        raw = asn1_v3.encode('PendingNotification', (kind, receipt))
        check_signature(raw, args.lab / 'identity', True)
        assert listing(store) == ('profileInfoListOk', [profile(number)])
        del store
        if number == 4:
            peer['lpac'](args, 'profile', 'delete', dec_iccid(IDENTITIES[number][0]))
            assert listing(open_card()) == ('profileInfoListOk', [])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lab', type=Path, required=True)
    parser.add_argument('--vesta', type=Path)
    parser.add_argument('--smdpp', type=Path)
    parser.add_argument('--lpac', default='lpac')
    parser.add_argument('--port', type=int, default=3390)
    parser.add_argument('--dp-port', type=int, default=18449)
    parser.add_argument('--ca', type=Path)
    parser.add_argument('--client', choices=('install', 'reopen'))
    args = parser.parse_args()
    if args.client:
        return verify(args)
    if not args.vesta or not args.smdpp:
        parser.error('--vesta and --smdpp are required')
    linux = runpy.run_path(str(TOOLS / 'check-linux.py'))
    peer = runpy.run_path(str(TOOLS / 'check-list-notification.py'))
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        lab = work / 'lab'
        upp = lab / 'smdpp-data/upp'
        upp.mkdir(parents=True)
        (lab / 'smdpp-data/certs').symlink_to((args.lab / 'smdpp-data/certs').resolve())
        shutil.copytree(args.lab / 'identity', lab / 'identity')
        for number in IDENTITIES:
            wire, imsi = map(bytes.fromhex, IDENTITIES[number])
            (upp / f'VESTA-RAT-{number}.der').write_bytes(make_operational_package(number, wire, imsi))
        ca = work / 'ci.pem'
        ca.write_text(ssl.DER_cert_to_PEM_cert((lab / 'identity/ci.der').read_bytes()))
        rat = work / 'rat.der'
        rat.write_bytes(additional_rat())
        card = work / 'vesta.redb'
        subprocess.run(init_command(args.vesta, card, linux['EID'], '--rat', rat), check=True)
        dp = work / 'dp'
        with ZipFile(TOOLS.parent / 'fixtures/standards/SGP.26_v3.0.2-2026_files_v2.zip') as archive:
            peer['prepare_server'](lab, dp, 0, lab / 'identity', archive)
        with linux['local_smdpp'](args.smdpp.resolve(), dp, args.dp_port, dp / 'server.log', address=ADDRESS):
            for phase in ('install', 'reopen'):
                with linux['mounted'](args, card, lab / 'identity', ADDRESS):
                    subprocess.run([sys.executable, linux['PCSC'], sys.executable, __file__, '--client', phase,
                                    '--lab', lab, '--lpac', args.lpac, '--dp-port', str(args.dp_port),
                                    '--ca', ca], check=True)
        print('Verified four ordered PPARs, signed PPR1 installation, deletion, signed PPR2 installation and cold readback.')


if __name__ == '__main__':
    main()
