#!/usr/bin/env python3
"""Verify the SGP.23-1 challenge, EUICCInfo and GetEID sequences over Linux PC/SC."""

import argparse
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

from osmocom.tlv import bertlv_parse_one_rawtag
from pySim.esim.rsp import asn1_v3
from sgp23 import initialize

from lab_card import CERT_LABEL, CERT_REGISTRAR, init_command

TOOLS = Path(__file__).resolve().parent
PLATFORM = '1.3.6.1.4.1.32473/Vesta integration test'


def bits(encoded):
    data, length = encoded
    return {i for i in range(length) if data[i // 8] & (0x80 >> (i % 8))}


def default_rat():
    # SGP.23-1 Annex G.2.4, PPRS_ALLOWED for all operators with consent.
    return {'rat': [{'pprIds': (b'\x60', 3),
                     'allowedOperators': [{'mccMnc': bytes.fromhex('eeeeee'), 'gid1': b'', 'gid2': b''}],
                     'pprFlags': (b'\x80', 1)}]}


def verify(sequence):
    store = runpy.run_path(str(TOOLS / 'check-rpm.py'))['open_isdr'](initialize=initialize)

    def challenge():
        value = asn1_v3.decode('GetEuiccChallengeResponse', store(bytes.fromhex('bf2e00')))['euiccChallenge']
        assert len(value) == 16
        return value

    if sequence == '4.2.27.2.1/01':
        response = store(asn1_v3.encode('GetRatRequest', {}))
        assert response == asn1_v3.encode('GetRatResponse', default_rat())
        return
    if sequence == '4.2.12.2.1/01':
        assert challenge() != challenge()
        return
    if sequence.startswith('4.2.25.2.1/'):
        valid = sequence.endswith('/01')
        request = asn1_v3.encode('GetEuiccDataRequest', {'tagList': bytes([0x5a if valid else 0x6b])})
        if valid:
            eid = asn1_v3.decode('GetEuiccDataResponse', store(request))['eidValue']
            assert eid.hex() == '89049032123451234512345678901235'
        else:
            assert store(request, 0x6a80) == b''
        return
    if sequence == '4.2.13.2.1/02':
        challenge()
    if sequence == '4.2.13.2.9/01':
        second = asn1_v3.decode('EUICCInfo2', store(bytes.fromhex('bf2200')))
        assert bits(second['treProperties']) == {1, 2}
        assert second['treProductReference'] == PLATFORM
        return
    first = asn1_v3.decode('EUICCInfo1', store(bytes.fromhex('bf2000')))
    assert first['highestSvn'] == bytes.fromhex('030100')
    assert first['lowestSvn'] == bytes.fromhex('020100')
    assert first['euiccCiPKIdListForVerification']
    assert first['euiccCiPKIdListForSigning'] or first.get('euiccCiPKIdListForSigningV3')
    assert bits(first['euiccRspCapability'])
    if sequence.startswith('4.2.13.2.1/'):
        return
    second = asn1_v3.decode('EUICCInfo2', store(bytes.fromhex('bf2200')))
    for field in ('lowestSvn', 'highestSvn', 'euiccRspCapability', 'euiccCiPKIdListForSigning',
                  'euiccCiPKIdListForVerification', 'euiccCiPKIdListForSigningV3'):
        assert first.get(field) == second.get(field), field
    assert bytes.fromhex('020301') <= second['baseProfilePackageVersion'] < bytes.fromhex('030000')
    assert second['additionalProfilePackageVersions'] == [bytes.fromhex('030301')]
    assert second['globalplatformVersion'] >= bytes.fromhex('020300')
    assert second['certificationDataObject'] == {'platformLabel': CERT_LABEL, 'discoveryBaseURL': CERT_REGISTRAR}
    # This CI-trusted configuration supports all conditional options in
    # 4.2.13.2.8 except OS update. Bit 1 is the deprecated LoadCRL command.
    rsp = bits(second['euiccRspCapability'])
    required = {0, 2, 4, 5, 6, 7, 8, 9, 10, 11, 13, 14, 15, 16, 17, 18, 20, 21, 22, 23}
    assert required <= rsp and not {1, 19} & rsp, sorted(rsp)
    uicc = bits(second['uiccCapability'])
    assert {4, 27, 28, 29} <= uicc and uicc.intersection({6, 7}), sorted(uicc)
    resources = second['extCardResource']
    tag, _, count, _ = bertlv_parse_one_rawtag(resources)
    assert (tag, count) == (0x81, bytes(1))
    assert bits(second['treProperties']) == {1, 2}
    assert second['treProductReference'] == PLATFORM
    print(f'RSP bits {sorted(rsp)}, UICC bits {sorted(uicc)}', flush=True)


SEQUENCES = ('4.2.12.2.1/01', '4.2.13.2.1/01', '4.2.13.2.1/02',
             '4.2.13.2.8/01', '4.2.13.2.9/01', '4.2.25.2.1/01', '4.2.25.2.1/02', '4.2.27.2.1/01')


def main():
    if sys.argv[1:] == ['--client']:
        for sequence in SEQUENCES:
            verify(sequence)
            print(f'SGP.23-1 {sequence} passed', flush=True)
        def occupy_channels(connection, send):
            initialize(connection, send)
            for channel in (1, 2, 3):
                assert send(bytes.fromhex('0070000001')) == bytes([channel])

        store = runpy.run_path(str(TOOLS / 'check-rpm.py'))['open_isdr'](initialize=occupy_channels)
        info = asn1_v3.decode('EUICCInfo2', store(bytes.fromhex('bf2200')))
        assert info['treProductReference'] == PLATFORM
        print('Read EUICCInfo2 with ISD-R on allocated channel 4.', flush=True)
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--vesta', required=True, type=Path)
    parser.add_argument('--identity', required=True, type=Path, help='a CI-trusted laboratory identity')
    parser.add_argument('--port', type=int, default=3381)
    args = parser.parse_args()
    linux = runpy.run_path(str(TOOLS / 'check-linux.py'))
    with tempfile.TemporaryDirectory() as directory:
        card = Path(directory) / 'vesta.redb'
        rat = Path(directory) / 'default-rat.der'
        rat.write_bytes(asn1_v3.encode('GetRatResponse', default_rat()))
        subprocess.run(init_command(args.vesta, card, linux['EID'], '--rat', rat, '--integrated-tre-remote-memory',
                        PLATFORM), check=True)
        with linux['mounted'](args, card, args.identity, server=None):
            subprocess.run([sys.executable, linux['PCSC'], sys.executable, __file__, '--client'], check=True)


if __name__ == '__main__':
    main()
