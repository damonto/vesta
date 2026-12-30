"""Run the populated-card SGP.23-1 §4.2.24 memory resets over USB/IP CCID."""
from pathlib import Path
import runpy
import subprocess
from types import SimpleNamespace

from pySim.esim.rsp import asn1_v3
from smartcard.scard import SCARD_RESET_CARD

from lab_card import init_command

reset = runpy.run_path(str(Path(__file__).with_name('check-memory-reset.py')))
SECTIONS = {'SEP': 1, 'MEP-A1': 3, 'MEP-A2': 5, 'MEP-B': 7}


def checks(mode):
    section = SECTIONS[mode]
    for number in range(1, 5 if mode == 'SEP' else 6):
        yield f'4.2.24.2.{section}/{number:02}'
    yield f'4.2.24.2.{section + 1}/{1 if mode == "SEP" else 2:02}'  # catBusy


class Connection:
    """Expose the PC/SC reset operations used by the shared terminal procedures."""
    def __init__(self, send):
        self.send = send

    def reconnect(self, disposition):
        assert disposition == SCARD_RESET_CARD
        self.atr = self.send.power_on()

    def getATR(self):
        return self.atr

    def transmit(self, command):
        response = self.send(bytes(command), None)
        return list(response[:-2]), response[-2], response[-1]

    def disconnect(self):
        # The reader context closes the USB/IP connection after each phase.
        pass


def execute(args, mode, sequence, work):
    from sgp23_sequences import MODES, change_profile, info, linux, release, rpm, switch
    assert sequence in checks(mode)
    port = MODES[mode]
    section, suffix = sequence.split('/')
    busy = int(section.split('.')[-1]) != SECTIONS[mode]
    # Reuse the enabled-profile setup for the conditional catBusy cases.
    number = (2 if mode == 'SEP' else 4) if busy else int(suffix)
    db, rat = work / 'vesta.redb', work / 'rat.der'
    rules = info['default_rat']()
    options = []
    if mode != 'SEP':
        rules['rat'][0]['pprIds'] = (bytes([0x20]), 3)
        options = [f'--mep-{port}-ports', '2' if port == 'b' else '3']
    rat.write_bytes(asn1_v3.encode('GetRatResponse', rules))
    subprocess.run(init_command(args.vesta, db, linux['EID'], '--rat', rat,
                    '--root-ds', reset['ROOT_DS'], *options), check=True)

    def install(index, iccid):
        metadata = switch['operational_metadata'](index, iccid, args.icons)
        _, aid = switch['install_order'](store, index, args.lab / 'smdpp-data/certs', args.lab / 'identity',
                                         linux['EID'], reset['ADDRESS'], metadata)
        return aid

    def connect_card():
        return Connection(send), send

    phases = ('configure', 'busy', 'busy-reopen') if busy else ('configure', 'exercise', 'reopen')
    for phase in phases:
        client = SimpleNamespace(mep=None if mode == 'SEP' else port, sequence=number, phase=phase,
                                 fixtures=work, state_dir=work)
        with release['reader'](args.vesta, db, args.lab, linux, address=reset['ADDRESS']) as send:
            if phase == 'configure':
                switch['initialize_ports'](send, port)
                store = rpm['select_isdr'](send)
                if mode == 'SEP':
                    ids = reset['INFO']['ICCIDS']
                    install(1, ids[0])
                    if busy:
                        install(2, ids[1])
                    if number == 2:
                        change_profile(send, store, port, 'enable', ids[0])
                    else:
                        install(3, ids[2])
            reset['client'](client, connect_card=connect_card, install=install)
