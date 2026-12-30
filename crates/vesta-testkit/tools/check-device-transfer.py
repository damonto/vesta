#!/usr/bin/env python3
"""Transfer a Profile between two Linux cards (SGP.22 §3.11.1)."""
import argparse
import json
from pathlib import Path
import runpy
import secrets
import shutil
import subprocess
import sys
import tempfile
from zipfile import ZipFile

from pySim.esim.rsp import asn1_v3
from pySim.utils import dec_iccid

from lab_card import init_command

TOOLS = Path(__file__).resolve().parent
OLD_EID = '89049032123451234512345678901332'


def old_identity(lab, work):
    """Issue a distinct Variant O card identity under the public SGP.26 laboratory CI."""
    identity = work / 'old-identity'
    shutil.copytree(lab / 'identity', identity)
    with ZipFile(TOOLS.parent / 'fixtures/standards/SGP.26_v3.0.2-2026_files_v2.zip') as archive:
        def fixture(variant, name):
            suffix = f'/Valid Test Cases/Variant {variant}/{name}'
            member, = (n for n in archive.namelist() if n.endswith(suffix))
            return archive.read(member)

        (work / 'issuer.pem').write_bytes(fixture('Ov3', 'EUM/SK_EUM_SIG_NIST.pem'))
        extensions = fixture('O', 'EUM/EUM-ext.cnf').decode().splitlines()
        extensions = [line for line in extensions if not line.startswith('nameConstraints=')]
        extensions.extend(['nameConstraints=critical,permitted;dirName:ein,permitted;dirName:source',
                           '[ein]', 'O=RSP Test EUM', f'serialNumber={OLD_EID[:8]}', '[source]',
                           'O=RSP Test EUM', f'serialNumber={OLD_EID}'])
        (work / 'issuer.cnf').write_text('\n'.join(extensions) + '\n')
        (work / 'ci.pem').write_bytes(fixture('O', 'CI/SK_CI_SIG_NIST.pem'))
        (work / 'leaf.cnf').write_bytes(fixture('O', 'eUICC/eUICC-ext.cnf'))
    # Both v2 clients select the same CI. Issue a separate laboratory EUM
    # whose permitted directoryName subtree includes the source eUICC.
    issuer = subprocess.run(['openssl', 'req', '-new', '-key', work / 'issuer.pem', '-subj',
                             '/O=RSP Test EUM/CN=Transfer EUM'], check=True, capture_output=True)
    subprocess.run(['openssl', 'x509', '-req', '-CA', identity / 'ci.der', '-CAkey', work / 'ci.pem',
                    '-days', '7', '-sha256', '-extfile', work / 'issuer.cnf', '-outform', 'DER',
                    '-out', identity / 'eum.der'], input=issuer.stdout, check=True)
    key = identity / 'euicc-key.pem'
    subprocess.run(['openssl', 'genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256',
                    '-out', key], check=True)
    csr = subprocess.run(['openssl', 'req', '-new', '-key', key, '-subj',
                          f'/O=RSP Test EUM/serialNumber={OLD_EID}/CN=Old eUICC'], check=True, capture_output=True)
    subprocess.run(['openssl', 'x509', '-req', '-CA', identity / 'eum.der', '-CAkey', work / 'issuer.pem',
                    '-days', '7', '-sha256', '-extfile', work / 'leaf.cnf', '-outform', 'DER',
                    '-out', identity / 'euicc.der'], input=csr.stdout, check=True)
    return identity


def read_configuration():
    store = runpy.run_path(str(TOOLS / 'check-rpm.py'))['open_isdr']()
    request = asn1_v3.encode('ProfileInfoListRequest', dict(tagList=bytes.fromhex('5abf20')))
    kind, profiles = asn1_v3.decode('ProfileInfoListResponse', store(request))
    if kind != 'profileInfoListOk':
        raise ValueError(f'GetProfilesInfo failed: {profiles}')
    configurations = {}
    for profile in profiles:
        choice, config = profile['deviceChangeConfiguration']
        if choice != 'usingStoredAc':
            raise ValueError('expected a stored activation code')
        iccid = dec_iccid(profile['iccid'].hex())
        if iccid in configurations:
            raise ValueError('duplicate source ICCID')
        configurations[iccid] = config
    print(json.dumps(configurations))


def deliver_management(checks, args, operation, iccid):
    notices = checks['lpac'](args, 'notification', 'list')
    notice, = (n for n in notices if n['profileManagementOperation'] == operation and n['iccid'] == iccid)
    seq = notice['seqNumber']
    if notice['notificationAddress'] != args.server:
        raise ValueError('unexpected management notification destination')
    checks['verify_notification_signer'](args, seq, installation=False)
    checks['lpac'](args, 'notification', 'process', '-r', str(seq), https=True)
    if any(n['seqNumber'] == seq for n in checks['lpac'](args, 'notification', 'list')):
        raise ValueError('acknowledged management notification remains queued')


def read_transfer_metadata():
    store = runpy.run_path(str(TOOLS / 'check-rpm.py'))['open_isdr']()
    request = asn1_v3.encode('ProfileInfoListRequest', dict(tagList=bytes.fromhex('5a919295b6bf20')))
    response = store(request)
    kind, profiles = asn1_v3.decode('ProfileInfoListResponse', response)
    if kind != 'profileInfoListOk' or len(profiles) != 1 or 'deviceChangeConfiguration' not in profiles[0]:
        raise ValueError('expected one Profile with Device Change metadata')
    print(response.hex())


def recover_after_failed_install(args, linux, checks, peer, order, work, old, new, identity, token, saved, metadata):
    # The destination order deliberately lacks a mandatory PIN. Require the
    # signed PE-processing failure and its delivery before releasing recovery.
    lpac = checks['lpac']
    def request_recovery(deny=False):
        order.start_session()
        with peer['serve_order'](order, work / 'smdpp-data/certs/DPtls') as port:
            command = [sys.executable, TOOLS / 'check-request-to-dp.py', str(port), args.ca,
                       args.iccid, '--recovery-file', saved]
            return json.loads(checks['client'](command + (['--expect-denial'] if deny else [])))

    with linux['mounted'](args, old, identity, args.server):
        if request_recovery(deny=True) is not None:
            raise ValueError('premature recovery released a code')
        print('Recovery before the permanent failure was refused with 8.2/1.2.', flush=True)
    destination = args.lab.resolve() / 'identity'
    args.signing_identity = destination
    with linux['mounted'](args, new, destination, args.server):
        try:
            lpac(args, 'profile', 'download', '-a', order.activation, https=True)
        except subprocess.CalledProcessError:
            pass
        else:
            raise ValueError('expected a permanent Profile installation error')
    with linux['mounted'](args, new, destination, args.server):
        if lpac(args, 'profile', 'list'):
            raise ValueError('failed Profile became visible after power cycle')
        notice, = lpac(args, 'notification', 'list')
        seq = notice['seqNumber']
        checks['verify_notification_signer'](args, seq, installation=True)
        result = checks['installation_receipt'](args, seq)['profileInstallationResultData']
        meta = result['notificationMetadata']
        kind, detail = result['finalResult']
        if (meta['iccid'] != order.iccid or meta['seqNumber'] != seq or meta['notificationAddress'] != args.server
                or kind != 'errorResult' or detail['bppCommandId'] != 5 or detail['errorReason'] != 12):
            raise ValueError('incorrect signed permanent installation error')
        checks['deliver_installation'](args, seq)
        if lpac(args, 'notification', 'list'):
            raise ValueError('acknowledged failure receipt remains queued')
        print('Destination reported permanent installation error 12. SM-DP+ acknowledged its signed receipt.', flush=True)

    order.recovery_code = '$'.join(('1', args.server, token))
    args.signing_identity = identity
    with linux['mounted'](args, old, identity, args.server):
        code = request_recovery()
        if code != order.recovery_code or order.next_method is not None:
            raise ValueError('source eUICC did not verify the recovery activation code')
        upp = work / 'smdpp-data/upp'
        shutil.copyfile(upp / f'VESTA-TRANSFER-{args.iccid}.der', upp / (token + '.der'))
        reply = lpac(args, 'profile', 'download', '-a', code, https=True)
        checks['verify_notification_signer'](args, reply['seqNumber'], installation=True)
        checks['deliver_installation'](args, reply['seqNumber'])
        lpac(args, 'profile', 'enable', args.iccid, '0')
    with linux['mounted'](args, old, identity, args.server):
        if checks['client']([sys.executable, __file__, '--read-transfer-metadata']) != metadata:
            raise ValueError('recovered Profile metadata differs from original')
        result = checks['client']([args.euicc_go_reader])
        if (f'EID={OLD_EID} profiles=1 ' not in result
                or f'ICCID={args.iccid} state=enabled name="VESTA-TRANSFER-{args.iccid}"' not in result):
            raise ValueError('unexpected recovered Profile after power cycle')
        print(result.strip())


def transfer(args, work):
    linux = runpy.run_path(str(TOOLS / 'check-linux.py'))
    checks = linux['checks']
    args.server, _, args.iccid = checks['ORDERS']['controlled']
    args.order = 'controlled'
    lab = args.lab.resolve()
    data = work / 'smdpp-data'
    certs = data / 'certs'
    shutil.copytree(lab / 'smdpp-data/certs', certs)
    upp = data / 'upp'
    upp.mkdir()
    packages = lab / 'smdpp-data/upp'
    identity = old_identity(lab, work)
    args.ca = certs / 'DPtls/CERT_S_SM_DP_TLS_NIST.pem'
    args.signing_identity = identity
    online = args.request_to_dp or args.recover_source
    if online:
        peer = runpy.run_path(str(TOOLS / 'check-request-to-dp.py'))
        alias = identity / 'smdp' / peer['ADDRESS']
        alias.mkdir(parents=True)
        for name in ('dpauth.der', 'dppb.der'):
            shutil.copyfile(identity / name, alias / name)
    old, new = work / 'old.db', work / 'new.db'
    subprocess.run(init_command(args.vesta, old, OLD_EID), check=True)
    subprocess.run(init_command(args.vesta, new, linux['EID']), check=True)
    second_iccid = '89000123456789012358'
    sources = {args.iccid: packages / 'VESTA.der'}
    if args.multiple or args.mixed:
        sources[second_iccid] = packages / 'VESTA-RESET-SECOND.der'
    targets = {i: (i, package) for i, package in sources.items()}
    retained = set()
    if args.mixed or args.retain_source:
        retained.add(args.iccid)
        if args.mixed:
            targets[args.iccid] = ('89000123456789012366', packages / 'VESTA-TRANSFER-REPLACEMENT.der')
        else:
            targets[args.iccid] = (second_iccid, packages / 'VESTA-RESET-SECOND.der')
    issued, replacements = {}, {}
    for iccid, package in sources.items():
        token = secrets.token_hex(16).upper()
        config = {'activationCodeForDc': '$'.join(('1', args.server, token))}
        if iccid not in retained:
            config['deleteOldProfile'] = None
        issued[iccid] = config
        replacements[token] = targets[iccid][1]
        shutil.copyfile(package, upp / f'VESTA-TRANSFER-{iccid}.der')
    configurations = issued
    if online:
        configurations = {args.iccid: dict(smdpAddressForDc=peer['ADDRESS'], eidRequired=None, tacRequired=None,
                                           allowedCiPKId=peer['helpers']['ci_id'](lab).hex())}
        bindings = dict.fromkeys(replacements, linux['EID'])
        if args.recover_source:
            recovery_token = secrets.token_hex(16).upper()
            bindings[recovery_token] = OLD_EID
            (work / 'recovery-metadata.json').write_text(json.dumps({recovery_token: f'VESTA-TRANSFER-{args.iccid}'}))
            saved = work / 'lpa-recovery.json'
        (work / 'target-eids.json').write_text(json.dumps(bindings))
    (work / 'source-configuration.json').write_text(json.dumps(configurations))
    lpac = checks['lpac']
    with linux['local_smdpp'](args.smdpp.resolve(), work, int(args.server.split(':')[1]), args.peer_log):
        if online:
            with linux['mounted'](args, new, lab / 'identity', args.server):
                target_eid = lpac(args, 'chip', 'info')['eidValue']
                if target_eid != linux['EID']:
                    raise ValueError('target EID differs from the requested destination')
        with linux['mounted'](args, old, identity, args.server):
            if lpac(args, 'chip', 'info')['eidValue'] != OLD_EID:
                raise ValueError('old eUICC identity mismatch')
            for iccid in sources:
                reply = lpac(args, 'profile', 'download', '-s', args.server,
                             '-m', f'VESTA-TRANSFER-{iccid}', https=True)
                checks['deliver_installation'](args, reply['seqNumber'])
            lpac(args, 'profile', 'enable', args.iccid, '0')
        # Finish the source-side operations for all selected Profiles before
        # passing any activation code to the destination (SGP.22 §3.11.1.1).
        with linux['mounted'](args, old, identity, args.server):
            states = {p['iccid']: p['profileState'] for p in lpac(args, 'profile', 'list')}
            if states != {i: 'enabled' if i == args.iccid else 'disabled' for i in sources}:
                raise ValueError('unexpected initial Profile state')
            if online:
                if args.recover_source:
                    original_metadata = checks['client']([sys.executable, __file__, '--read-transfer-metadata'])
                order = peer['Order'](lab, identity, OLD_EID, target_eid, args.iccid,
                                      issued[args.iccid]['activationCodeForDc'], args.server, args.recover_source)
                with peer['serve_order'](order, certs / 'DPtls') as port:
                    command = [sys.executable, TOOLS / 'check-request-to-dp.py', str(port), args.ca,
                               args.iccid, '--target-eid', target_eid]
                    if args.recover_source:
                        command.extend(['--recovery-file', saved])
                    code = json.loads(checks['client'](command))
                if order.next_method is not None or code != order.activation:
                    raise ValueError('Device Change did not return the expected activation code')
                deliver_management(checks, args, 'disable', args.iccid)
                deliver_management(checks, args, 'delete', args.iccid)
                activation_codes = [code]
            else:
                received = json.loads(checks['client']([sys.executable, __file__, '--read-configuration']))
                if received != issued:
                    raise ValueError('unexpected source configuration')
                for iccid, config in received.items():
                    if 'deleteOldProfile' in config:
                        if states[iccid] == 'enabled':
                            lpac(args, 'profile', 'disable', iccid, '0')
                            deliver_management(checks, args, 'disable', iccid)
                        lpac(args, 'profile', 'delete', iccid)
                        deliver_management(checks, args, 'delete', iccid)
                activation_codes = [config['activationCodeForDc'] for config in received.values()]
        with linux['mounted'](args, old, identity, args.server):
            remaining = {p['iccid']: p['profileState'] for p in lpac(args, 'profile', 'list')}
            if remaining != {i: states[i] for i in retained}:
                raise ValueError(f'unexpected source Profiles on cold reopen: {remaining}')
            print(f'Old eUICC {OLD_EID} after transfer: {remaining}', flush=True)
        for token, package in replacements.items():
            shutil.copyfile(packages / 'VESTA-MISSING-PIN.der' if args.recover_source else package, upp / (token + '.der'))
        if args.recover_source:
            return recover_after_failed_install(args, linux, checks, peer, order, work, old, new,
                                                identity, recovery_token, saved, original_metadata)
        if online:
            with linux['mounted'](args, old, identity, args.server):
                offset = args.peer_log.stat().st_size
                try:
                    lpac(args, 'profile', 'download', '-a', code, https=True)
                except subprocess.CalledProcessError:
                    with args.peer_log.open('rb') as log:
                        log.seek(offset)
                        if b'Replacement order refused for another authenticated EID' not in log.read():
                            raise ValueError('old eUICC failed for a reason other than EID mismatch')
                else:
                    raise ValueError('old eUICC downloaded the destination-bound order')
        args.signing_identity = lab / 'identity'
        enabled = targets[args.iccid][0]
        expected = {iccid for iccid, _ in targets.values()}
        with linux['mounted'](args, new, args.signing_identity, args.server):
            for code in activation_codes:
                reply = lpac(args, 'profile', 'download', '-a', code, https=True)
                seq = reply['seqNumber']
                checks['verify_notification_signer'](args, seq, installation=True)
                checks['deliver_installation'](args, seq)
            states = {p['iccid']: p['profileState'] for p in lpac(args, 'profile', 'list')}
            if states != dict.fromkeys(expected, 'disabled'):
                raise ValueError('unexpected installed Profiles on destination')
            lpac(args, 'profile', 'enable', enabled, '0')
        with linux['mounted'](args, new, args.signing_identity, args.server):
            output = checks['client']([args.euicc_go_reader])
            if (f"EID={linux['EID']} profiles={len(expected)} " not in output
                    or any(f"ICCID={i} state={'enabled' if i == enabled else 'disabled'} " not in output
                           for i in expected)):
                raise ValueError(f'unexpected destination card on cold reopen: {output}')
            print(output.strip())


def main():
    if sys.argv[1:] == ['--read-transfer-metadata']:
        return read_transfer_metadata()
    if sys.argv[1:] == ['--read-configuration']:
        return read_configuration()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lab', type=Path, required=True)
    parser.add_argument('--lpac', default='lpac')
    parser.add_argument('--vesta', default='vesta')
    parser.add_argument('--smdpp', type=Path, required=True)
    parser.add_argument('--euicc-go-reader', required=True)
    parser.add_argument('--peer-log', type=Path)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--multiple', action='store_true', help='transfer two selected Profiles together')
    modes.add_argument('--retain-source', action='store_true', help='omit deleteOldProfile in source metadata')
    modes.add_argument('--mixed', action='store_true', help='retain the enabled source and delete the disabled source')
    modes.add_argument('--request-to-dp', action='store_true', help='request the replacement order via ES9+')
    modes.add_argument('--recover-source', action='store_true', help='recover on the source after a permanent installation failure')
    parser.add_argument('--state-dir', type=Path)
    parser.add_argument('--port', type=int, default=3355)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=args.state_dir) as directory:
        work = Path(directory).resolve()
        args.peer_log = args.peer_log.resolve() if args.peer_log else work / 'dp.log'
        transfer(args, work)


if __name__ == '__main__':
    main()
