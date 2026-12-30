#!/usr/bin/env python3
"""Check SGP.23-1 §§4.2.8–9 configured-address sequences through Linux PC/SC."""
import argparse
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

from pySim.esim.rsp import asn1_v3
from sgp23 import initialize

from lab_card import init_command

TOOLS = Path(__file__).resolve().parent
ROOT = 'testrootsmds.example.com'
ROOTS = (ROOT, 'second.ds.example', 'third.ds.example')
DP1 = 'testsmdpplus1.example.com'
DP2 = 'testsmdpplus2.example.com'


def verify(initial, replacement=None):
    store = runpy.run_path(str(TOOLS / 'check-rpm.py'))['open_isdr'](initialize=initialize)

    def read(expected):
        response = store(asn1_v3.encode('EuiccConfiguredDataRequest', {}))
        addresses = asn1_v3.decode('EuiccConfiguredDataResponse', response)
        assert addresses['rootDsAddress'] == ROOT, addresses
        assert addresses.get('defaultDpAddress') == (expected or None), addresses

    if replacement is None:
        read(initial)
    else:
        response = store(asn1_v3.encode('SetDefaultDpAddressRequest', {'defaultDpAddress': replacement}))
        assert asn1_v3.decode('SetDefaultDpAddressResponse', response) == {'setDefaultDpAddressResult': 0}
        read(replacement)


def verify_ci(phase):
    store = runpy.run_path(str(TOOLS / 'check-rpm.py'))['open_isdr'](initialize=initialize)

    def query(name, request):
        return asn1_v3.decode(name + 'Response', store(asn1_v3.encode(name + 'Request', request)))

    initial = query('EuiccConfiguredData', {})
    assert (initial['rootDsAddress'], *initial['additionalRootDsAddresses']) == ROOTS
    supported = {entry['ciPKId'] for entry in initial['ciList']}
    selected = initial['ciList'][0]['ciPKId']
    assert supported and all(entry['ciName'] for entry in initial['ciList'])
    if phase == 'cleared':
        assert 'defaultDpAddress' not in initial and 'allowedCiPKId' not in initial
        return

    if phase == 'set':
        assert 'defaultDpAddress' not in initial and 'allowedCiPKId' not in initial
        assert query('SetDefaultDpAddress', {'defaultDpAddress': DP1, 'allowedCiPKId': selected}) == {
            'setDefaultDpAddressResult': 0}
        expected = dict(initial, defaultDpAddress=DP1, allowedCiPKId=selected)
        assert query('EuiccConfiguredData', {}) == expected
        unknown = bytes(20)
        assert unknown not in supported
        assert query('SetDefaultDpAddress', {'defaultDpAddress': DP2, 'allowedCiPKId': unknown}) == {
            'setDefaultDpAddressResult': 8}
        assert query('EuiccConfiguredData', {}) == expected
    else:
        assert phase == 'clear' and initial['defaultDpAddress'] == DP1 and initial['allowedCiPKId'] == selected
        assert query('SetDefaultDpAddress', {'defaultDpAddress': ''}) == {'setDefaultDpAddressResult': 0}


def main():
    if sys.argv[1:2] == ['--ci-client']:
        return verify_ci(sys.argv[2])
    if sys.argv[1:2] == ['--client']:
        return verify(*sys.argv[2:])
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--vesta', required=True, type=Path)
    parser.add_argument('--identity', required=True, type=Path, help='card identity directory with trusted CI certificates')
    parser.add_argument('--port', type=int, default=3383)
    args = parser.parse_args()
    linux = runpy.run_path(str(TOOLS / 'check-linux.py'))
    for seq, (initial, replacement) in enumerate([('', DP1), (DP1, DP2), (DP1, ''), ('', '')], 1):
        with tempfile.TemporaryDirectory() as directory:
            card = Path(directory) / 'vesta.redb'
            command = init_command(args.vesta, card, linux['EID'], '--root-ds', ROOT)
            if initial:
                command.extend(['--default-dp', initial])
            subprocess.run(command, check=True)
            cases = [[initial, replacement], [replacement]]
            if seq <= 2:
                cases.insert(0, [initial])
            for arguments in cases:
                with linux['mounted'](args, card, args.identity, server=None):
                    subprocess.run([sys.executable, linux['PCSC'], sys.executable, __file__,
                                    '--client', *arguments], check=True)
            if seq <= 2:
                print(f'4.2.8.2.1 sequence {seq:02} passed.', flush=True)
            print(f'4.2.9.2.1 sequence {seq:02} passed, including cold readback.', flush=True)

    with tempfile.TemporaryDirectory() as directory:
        card = Path(directory) / 'vesta.redb'
        subprocess.run(init_command(args.vesta, card, linux['EID'], '--root-ds', *ROOTS), check=True)
        for phase in ('set', 'clear', 'cleared'):
            with linux['mounted'](args, card, args.identity, server=None):
                subprocess.run([sys.executable, linux['PCSC'], sys.executable, __file__,
                                '--ci-client', phase], check=True)
        print('Verified three ordered SM-DS roots, SM-DP+ CI selection, unsupported CI and cold readback.', flush=True)


if __name__ == '__main__':
    main()
