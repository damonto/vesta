#!/usr/bin/env python3
"""Install decoded ConfigureISDP, StoreMetadata and UPP bytes through a fresh local test session."""
import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import runpy
import subprocess
import tempfile

from pySim.esim import saip
from pySim.esim.rsp import asn1_v3

TOOLS = Path(__file__).resolve().parent
switch = runpy.run_path(str(TOOLS / 'check-switch-notifications.py'))
linux = switch['tool']('check-linux.py')
reader_tools = switch['tool']('check-annex-k-download.py')
field, tlv = switch['field'], switch['tlv']


@contextmanager
def reader(vesta, db, lab, address):
    command = [vesta, 'apdu', db, '--identity-dir', lab / 'identity', '--smdp-address', address]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as card:
        def exchange(opcode, data):
            func = {0x62: 'connect', 0x6f: 'transmit'}[opcode]
            line = json.dumps({'func': func, 'param': data.hex()}, separators=(',', ':'))
            print(line, file=card.stdin, flush=True)
            reply = json.loads(card.stdout.readline())['payload']
            assert reply['ecode'] == 0
            return True if opcode == 0x62 else bytes.fromhex(reply['data'])

        try:
            yield reader_tools['apdu_reader'](exchange)
        finally:
            card.stdin.close()


def replay(vesta, lab, directory, db):
    config, tail = field((directory / 'configure-isdp.der').read_bytes(), 0xbf24)
    assert not tail
    metadata = (directory / 'metadata.der').read_bytes()
    upp = (directory / 'upp.der').read_bytes()
    fields, tail = field(metadata, 0xbf25)
    assert not tail
    iccid, _ = field(fields, 0x5a)
    eid = linux['EID']
    identity = lab / 'identity'
    address = switch['addresses'][0]
    subprocess.run([vesta, 'init', db, eid], check=True, stdout=subprocess.DEVNULL)
    with reader(vesta, db, lab, address) as send:
        switch['initialize_ports'](send, 'sep')
        store = switch['rpm']['select_isdr'](send)
        tx, point, binding = switch['prepare_order'](store, lab / 'smdpp-data/certs', identity, address)
        segments = switch['packages']['bpp_segments'](
            tx, point, bytes.fromhex(eid), binding, package=upp, store_metadata=metadata,
            proprietary=config, host_id=b'GSMA SM-XX')
        for segment in segments:
            receipt = store(segment)
            if receipt:
                break
        else:
            raise AssertionError('card did not return an installation receipt')
        switch['verify_notification'](receipt, identity, True)
        data = asn1_v3.decode('ProfileInstallationResult', receipt)['profileInstallationResultData']
        assert data['transactionId'] == tx
        kind, details = data['finalResult']
        installed = kind == 'successResult'
        if installed:
            assert next(segments, None) is None
        print(f'{directory}: {kind}', flush=True)
        if not installed:
            print(f"  command={details['bppCommandId']} reason={details['errorReason']}")
        if details.get('ppiResponse'):
            status = saip.asn1.decode('EUICCResponse', details['ppiResponse'])['peStatus']
            print('  PE statuses', [(p.get('identification'), p['status']) for p in status])

    with reader(vesta, db, lab, address) as send:
        store = switch['rpm']['select_isdr'](send)
        assert store(tlv(0xbf2b, b'')) == tlv(0xbf2b, tlv(0xa0, receipt))
        request = asn1_v3.encode('ProfileInfoListRequest', {'tagList': bytes.fromhex('5a')})
        kind, profiles = asn1_v3.decode('ProfileInfoListResponse', store(request))
        assert kind == 'profileInfoListOk'
        assert [p['iccid'] for p in profiles] == ([iccid] if installed else [])
        print(f'  signed receipt recovered after restart, installed profiles={len(profiles)}', flush=True)
    return installed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--vesta', type=Path, required=True)
    parser.add_argument('--lab', type=Path, required=True, help='public prepare-lab.py output')
    parser.add_argument('directories', type=Path, nargs='+')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        results = [replay(args.vesta.resolve(), args.lab.resolve(), d, Path(tmp) / f'card-{i}.db')
                   for i, d in enumerate(args.directories)]
    return 0 if all(results) else 1


if __name__ == '__main__':
    raise SystemExit(main())
