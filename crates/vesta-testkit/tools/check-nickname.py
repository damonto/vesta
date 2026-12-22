#!/usr/bin/env python3
"""Verify SGP.23-1 §4.2.26 with independently installed operational Profile 1."""
import argparse
from contextlib import closing
from pathlib import Path
import runpy
import sqlite3
import subprocess
import sys
import tempfile

from pySim.esim.rsp import asn1_v3
from sgp23 import initialize

TOOLS = Path(__file__).resolve().parent
PROFILE = bytes.fromhex('989209012143658709f5')
UNKNOWN = bytes.fromhex('9892010a2143658709f8')
CASES = [('', 'Nickname 2'), ('Nickname 1', 'Nickname 2'), ('Nickname 1', ''), ('', '')]


def verify(sequence, phase, store):
    enabled = 5 <= sequence <= 8
    initial, new = CASES[(sequence - 1) % 4]

    def rename(iccid, nickname, status):
        raw = store(asn1_v3.encode('SetNicknameRequest', {'iccid': iccid, 'profileNickname': nickname}))
        assert asn1_v3.decode('SetNicknameResponse', raw) == {'setNicknameResult': status}

    def read(nickname):
        request = {'searchCriteria': ('iccid', PROFILE)}
        raw = store(asn1_v3.encode('ProfileInfoListRequest', request))
        kind, profiles = asn1_v3.decode('ProfileInfoListResponse', raw)
        assert kind == 'profileInfoListOk'
        profile, = profiles
        assert profile['iccid'] == PROFILE and profile['profileState'] == int(enabled)
        assert profile['profileClass'] == 2
        assert profile.get('profileNickname') == (nickname or None), profile

    if phase == 'prepare':
        read('')
        if initial:
            rename(PROFILE, initial, 0)
            read(initial)
    elif phase == 'exercise':
        read(initial)
        rename(UNKNOWN if sequence == 9 else PROFILE, new, int(sequence == 9))
        read(initial if sequence == 9 else new)
    else:
        read(initial if sequence == 9 else new)


def main():
    if sys.argv[1:2] == ['--client']:
        store = runpy.run_path(str(TOOLS / 'check-rpm.py'))['open_isdr'](initialize=initialize)
        return verify(int(sys.argv[2]), sys.argv[3], store)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--vesta', required=True, type=Path)
    parser.add_argument('--identity', required=True, type=Path)
    parser.add_argument('--disabled-card', required=True, type=Path, help='list-notifications sequence 1 card')
    parser.add_argument('--enabled-card', required=True, type=Path, help='list-notifications sequence 2 card')
    parser.add_argument('--port', default=3386, type=int)
    args = parser.parse_args()
    linux = runpy.run_path(str(TOOLS / 'check-linux.py'))
    with tempfile.TemporaryDirectory() as work:
        for sequence in range(1, 10):
            source = args.enabled_card if 5 <= sequence <= 8 else args.disabled_card
            card = Path(work) / f'{sequence}.db'
            uri = source.resolve(strict=True).as_uri() + '?mode=ro'
            with closing(sqlite3.connect(uri, uri=True)) as src, closing(sqlite3.connect(card)) as dst:
                src.backup(dst)

            def client(phase):
                subprocess.run([sys.executable, linux['PCSC'], sys.executable, __file__,
                                '--client', str(sequence), phase], check=True)
            with linux['mounted'](args, card, args.identity, 'testsmdpplus1.example.com'):
                client('prepare')
                client('exercise')
            with linux['mounted'](args, card, args.identity, 'testsmdpplus1.example.com'):
                client('reopen')
            print(f'4.2.26.2.1/{sequence:02} passed including cold readback', flush=True)


if __name__ == '__main__':
    main()
