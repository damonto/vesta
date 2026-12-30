#!/usr/bin/env python3
"""Check CCID Escape and simulated PIN verification over loopback USB/IP."""
import argparse
from pathlib import Path
import runpy
import socket
import subprocess
import sys
import tempfile
import time
import tomllib

from lab_card import init_command

TOOLS = Path(__file__).resolve().parent
USB = runpy.run_path(str(TOOLS / 'check-annex-k-download.py'))
LINUX = runpy.run_path(str(TOOLS / 'check-linux.py'))
HEX = bytes.fromhex
# Public TS.48 USIM and its local PIN2.
ICCID = HEX('98001032547698103214')
VERIFY = HEX('00 00 02 08 00 08 04 03 ff 0000 00 000000 0020008108') + bytes([0xff]) * 8


def pin_support(submit):
    header = submit(1, 0, 9, HEX('8006000200000900'))
    assert header[:2] == HEX('0902')
    length = int.from_bytes(header[2:4], 'little')
    data = submit(1, 0, length, HEX('800600020000') + header[2:4])
    assert len(data) == length
    while data:
        size, kind = data[:2]
        assert 2 <= size <= len(data)
        if kind == 0x21:
            assert size == 54
            return data[52]
        data = data[size:]
    raise AssertionError('CCID class descriptor missing')


def check(vesta, db, pin):
    port = USB['free_port']()
    address = ('127.0.0.1', port)
    args = [vesta, 'serve', db, '--listen-address', f'{address[0]}:{port}']
    if pin:
        args += ['--reader-pin-file', pin]
    with subprocess.Popen(args) as proc:
        try:
            LINUX['wait_for_listener'](proc, port, 15, 'CCID software reader')
            with socket.create_connection(address) as conn:
                submit, ccid = USB['open_usbip'](conn)
                assert pin_support(submit) == int(bool(pin))
                send = USB['apdu_reader'](ccid)
                manifest = tomllib.loads((TOOLS.parents[2] / 'Cargo.toml').read_text())
                assert ccid(0x6b, b'\x00') == manifest['workspace']['package']['version'].encode()
                if not pin:
                    assert not ccid(0x69, VERIFY, status_error=(0x40, 0))
                    send(HEX('80aa000005a903830107'))
                    assert send(HEX('0070000001')) == b'\x01'
                    send(HEX('01a4040c10a0000005591010ffffffff8900000100'))
                    for tag in ('bf20', 'bf22'):
                        send(HEX('81e2910003' + tag + '0000'), 0x6985)
                    assert send(HEX('81e2910014bf3111a00c5a0a') + ICCID + HEX('81010000')) == HEX('bf3103800100')
                else:
                    send(HEX('00a4040c0ca0000000871002ff49ff0589'))
                    # VERIFY decrements the retry counter. Successful reader PIN entry restores it.
                    send(HEX('002000810831323334ffffffff'), 0x63c2)
                    assert ccid(0x69, VERIFY) == HEX('9000')
                    send(HEX('002000810831323334ffffffff'), 0x63c2)
        finally:
            proc.terminate()


def pcsc_verify(vesta, db, pin):
    from smartcard.System import readers
    from smartcard.pcsc.PCSCPart10 import getFeatureRequest

    before = set(map(str, readers()))
    port = USB['free_port']()
    command = [vesta, 'serve', db, '--listen-address', f'127.0.0.1:{port}',
               '--reader-pin-file', pin]
    with LINUX['mounted_exporter'](port, command):
        for _ in range(100):
            added = [r for r in readers() if str(r).startswith('Vesta eUICC (VESTA-1)')
                     and str(r) not in before]
            if added:
                break
            time.sleep(0.05)
        reader, = added
        card = reader.createConnection()
        card.connect()
        try:
            features = dict(getFeatureRequest(card))
            _, sw1, sw2 = card.transmit(list(HEX('00a4040c0ca0000000871002ff49ff0589')))
            assert (sw1, sw2) == (0x90, 0)
            # PC/SC Part 10 adds a second timeout and a host-endian APDU length.
            apdu = VERIFY[15:]
            request = bytes(2) + VERIFY[2:15] + len(apdu).to_bytes(4, sys.byteorder) + apdu
            assert card.control(features['FEATURE_VERIFY_PIN_DIRECT'], list(request)) == [0x90, 0]
        finally:
            card.disconnect()
    print('PC/SC Part 10 PIN2 verification passed')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--vesta', type=Path, required=True)
    parser.add_argument('--lab', type=Path, required=True)
    parser.add_argument('--pcsc', action='store_true',
                        help='also verify PIN2 through Linux VHCI and the system pcscd')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='vesta-ccid-pin-') as temp:
        db, pin = Path(temp) / 'vesta.redb', Path(temp) / 'pin'
        pin.touch(mode=0o600)
        pin.write_text('9999\n')
        subprocess.run(init_command(args.vesta, db, LINUX['EID'], '--factory-test-profile',
                        args.lab / 'smdpp-data/upp/VESTA.der'), check=True)
        pin.chmod(0o644)
        rejected = subprocess.run([args.vesta, 'serve', db, '--listen-address', '127.0.0.1:0',
                                   '--reader-pin-file', pin], capture_output=True, timeout=5)
        assert rejected.returncode != 0 and b'private regular file' in rejected.stderr
        pin.chmod(0o600)
        check(args.vesta, db, None)
        check(args.vesta, db, pin)
        if args.pcsc:
            pcsc_verify(args.vesta, db, pin)
        print('CCID descriptors, Escape, identity-free ES10 and reader PIN verification passed')


if __name__ == '__main__':
    main()
