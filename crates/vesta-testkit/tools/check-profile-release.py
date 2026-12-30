#!/usr/bin/env python3
"""SGP.23-1 §5.2.5.2.1, non-volatile memory before and after deleting Operational Profile 1."""
import argparse
from pathlib import Path
import runpy
import subprocess
import tempfile

from pySim.esim.rsp import asn1_v3

from lab_card import init_command

TOOLS = Path(__file__).resolve().parent
switch = runpy.run_path(str(TOOLS / 'check-switch-notifications.py'))
free_memory = switch['tool']('check-memory-reset.py')['free_memory']
reader = switch['tool']('check-annex-k-download.py')['card_reader']
linux = switch['tool']('check-linux.py')


def exercise(args, db, mode):
    ports = [] if mode == 'sep' else [f'--mep-{mode}-ports', '2' if mode == 'b' else '3']
    subprocess.run(init_command(args.vesta, db, linux['EID'], *ports), check=True)
    identity = args.lab / 'identity'
    query = switch['notifications']['exchange']
    with reader(args.vesta, db, args.lab, linux, address=switch['addresses'][0]) as send:
        switch['initialize_ports'](send, mode)
        store = switch['rpm']['select_isdr'](send)
        empty = free_memory(store)
        receipt, aid = switch['install'](store, 1, args.lab / 'smdpp-data/certs', identity, args.icons, linux['EID'])
        numbers = switch['check_queue'](store, identity, [('profileInstallationResult', 1, 128),
                                                         ('otherSignedNotification', 1, 128)], receipt)
        switch['acknowledge'](store, numbers)
        installed = free_memory(store)
        assert installed < empty, (installed, empty)
        # SGP.22 §5.7.15 permits rounding. Vesta reports its byte-granular estimate.
        info = query(store, 'ProfileInfoListRequest', {'searchCriteria': ('isdpAid', aid),
                                                       'tagList': bytes.fromhex('9f25')}, 'ProfileInfoListResponse')
        assert info == ('profileInfoListOk', [{'profileSize': empty - installed}]), info
        request = asn1_v3.encode('DeleteProfileRequest', ('iccid', switch['iccids'][0]))
        assert asn1_v3.decode('DeleteProfileResponse', store(request)) == {'deleteResult': 0}
        deleted_notice = switch['check_queue'](store, identity, [('otherSignedNotification', 1, 16)])
        switch['acknowledge'](store, deleted_notice)
        released = free_memory(store)
        assert released > installed, (released, installed)
    with reader(args.vesta, db, args.lab, linux, address=switch['addresses'][0]) as send:
        switch['initialize_ports'](send, mode)
        store = switch['rpm']['select_isdr'](send)
        assert query(store, 'ProfileInfoListRequest', {}, 'ProfileInfoListResponse') == ('profileInfoListOk', [])
        switch['notifications']['list_local'](store, [])
        assert free_memory(store) == released
    print(f'{mode.upper()} ISD-P {aid.hex()} free NVM {empty} -> {installed} -> {released} bytes; '
          f'9F25 {info[1][0]["profileSize"]} bytes; '
          f'delete notification {deleted_notice[0]}; empty profile and notification lists after restart', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--vesta', default='vesta')
    parser.add_argument('--lab', type=Path, required=True)
    parser.add_argument('--icons', type=Path, help='directory containing the Annex H icons')
    parser.add_argument('--state-dir', type=Path)
    args = parser.parse_args()
    args.lab = args.lab.resolve(strict=True)
    with tempfile.TemporaryDirectory(dir=args.state_dir) as work:
        for mode in ('sep', 'a1', 'a2', 'b'):
            exercise(args, Path(work) / f'{mode}.redb', mode)
