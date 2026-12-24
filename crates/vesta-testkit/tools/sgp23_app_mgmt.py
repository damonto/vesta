"""SGP.23-1 §5.2.7.2.1. Check USIM and SSD access on a disabled Profile."""
import subprocess

import sgp23_mep as mep
from sgp23_update import send_script

USIM = bytes.fromhex('a0000000871002ff33ff018900000100')
SSD = bytes.fromhex('a00000055910100102736456616c7565')
SELECT_USIM = bytes.fromhex('00a4040410') + USIM + b'\x00'
SELECT_SSD = bytes.fromhex('00a4040010') + SSD + b'\x00'
DELETE_SSD = bytes.fromhex('80e40080124f10') + SSD + b'\x00'


def checks(mode):
    yield '5.2.7.2.1/01'


def execute(args, mode, sequence, work):
    from sgp23_sequences import MODES, DP1, change_profile, linux, notifications, release, rpm, switch
    assert sequence in checks(mode)
    port = MODES[mode]
    ports = [] if mode == 'SEP' else [f'--mep-{port}-ports', '2' if port == 'b' else '3']
    db = work / 'card.db'
    subprocess.run([args.vesta, 'init', db, linux['EID'], *ports], check=True)
    iccid = switch['iccids'][0]

    with release['reader'](args.vesta, db, args.lab, linux, address=DP1) as send:
        def select(target):
            if mode != 'SEP':
                mep.select_port(send, target)

        def initialize():
            atr = send.power_on()
            assert atr and (mode == 'SEP' or atr[8] & 1)
            switch['initialize_ports'](send, port)

        def enable():
            select(0)
            store = rpm['select_isdr'](send)
            if mode == 'SEP':
                change_profile(store, port, 'enable', iccid)
                return 0
            target, = mep.enable_on_ports(send, store, port, [iccid], notifications, rpm)
            return target

        def check_applications(target):
            initialize()
            select(target)
            fcp, tail = rpm['field'](send(SELECT_USIM), 0x62)
            assert fcp and not tail
            fci, tail = rpm['field'](send(SELECT_SSD), 0x6f)
            assert not tail and rpm['field'](fci, 0x84)[0] == SSD

        initialize()
        store = rpm['select_isdr'](send)
        switch['install'](store, 1, args.lab / 'smdpp-data/certs', args.lab / 'identity', args.icons, linux['EID'])
        initialize()
        target = enable()
        check_applications(target)
        select(0)
        change_profile(rpm['select_isdr'](send), port, 'disable', iccid)
        select(target)
        assert send(SELECT_USIM, 0x6a82) == b''
        assert send(SELECT_SSD, 0x6a82) == b''
        initialize()
        select(target)
        send_script(send, [DELETE_SSD], disabled=True)
        # A rejected envelope may have no receipt. Confirm the SSD actually survived.
        check_applications(enable())
