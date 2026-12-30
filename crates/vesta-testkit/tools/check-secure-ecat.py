#!/usr/bin/env python3
"""Check TS 102 484 §12 eCAT over loopback USB/IP CCID with the public TS.48 USIM."""
import argparse
from contextlib import contextmanager
import hmac
from pathlib import Path
import runpy
import secrets
import socket
import subprocess
import tempfile

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.cmac import CMAC

from lab_card import init_command

TOOLS = Path(__file__).resolve().parent
transport = runpy.run_path(str(TOOLS / 'check-annex-k-download.py'))
linux = runpy.run_path(str(TOOLS / 'check-linux.py'))
h = bytes.fromhex
ICCID = h('98001032547698103214')
AID = h('a0000000871002ff49ff0589')


@contextmanager
def reader(vesta, db, endpoint):
    port = transport['free_port']()
    command = [vesta, 'serve', db, '--listen-address', f'127.0.0.1:{port}',
               '--ecat-endpoint', endpoint]
    with subprocess.Popen(command) as process:
        try:
            linux['wait_for_listener'](process, port, 15, 'eCAT card')
            with socket.create_connection(('127.0.0.1', port)) as conn:
                yield transport['open_reader'](conn)
        finally:
            process.terminate()


def tlv(tag, data):
    assert len(data) < 128
    return bytes([tag, len(data)]) + data


def apdu(ins, data):
    return bytes([0x80, ins, 0, 0, len(data)]) + data


def envelope(tag, body):
    return apdu(0xc2, tlv(tag, body)) + b'\0'


def control(stage, fields):
    return apdu(0x14, h('81030173') + bytes([stage]) + h('82028281830100') + tlv(0xa3, fields))


def handshake(send, psk, encrypted):
    def digest(key, data):
        return hmac.digest(key, data, 'sha256')

    assert send(envelope(0xd6, h('99011b820282818d020441')), 0x911b) == h('8f0131')
    assert send(h('801200001b')) == h('d019810301730182028131a30e') + tlv(0x86, AID)
    send(control(1, h('870102830154840141') + tlv(0x85, ICCID) + tlv(0x86, AID)), 0x9122)
    request = send(h('8012000022'))
    master_id = request[-16:]
    assert request == h('d020810301730282028131a315870182') + tlv(0x88, master_id)

    terminal = secrets.token_bytes(16)
    offer = h('0404')
    suite = offer if encrypted else h('0004')
    send(control(2, tlv(0x89, offer) + tlv(0x88, master_id) + tlv(0x8a, terminal)), 0x9147)
    start = send(h('8012000047'))
    connection, nonce = start[19:35], start[37:53]
    master = digest(psk, master_id)
    first = digest(master, nonce + terminal + b'\x01')
    proof = digest(first[:16], master_id + terminal + offer + connection + nonce + suite)[:16]
    common = tlv(0x89, suite) + tlv(0x8b, connection)
    assert start == h('d045810301730382028131') + tlv(0xa3, common + tlv(0x8c, nonce) + tlv(0x8f, proof))
    confirmation = digest(first[:16], connection + nonce + suite + proof)[:16]
    send(control(3, common + tlv(0x8d, confirmation) + h('8e00')))

    kid = digest(master, first + nonce + terminal + b'\x02')[:16] if encrypted else first[16:]

    def protect(fields, prefix=b'', profile_reply=False):
        if encrypted:
            cipher = Cipher(algorithms.AES(first[16:]), modes.CBC(bytes(16))).encryptor()
            padded = fields + b'\x80' + bytes((-len(fields) - 1) % 16)
            fields = tlv(0xa2, cipher.update(padded) + cipher.finalize())
        mac = CMAC(algorithms.AES(kid))
        mac.update(h('8f0131') if profile_reply else prefix + fields)
        return prefix + fields + tlv(0xe0, mac.finalize()[:8])

    return protect


def exercise(vesta, lab, work):
    db, endpoint = work / 'vesta.redb', work / 'ecat.tsv'
    subprocess.run(init_command(vesta, db, linux['EID'], '--factory-test-profile',
                    lab / 'smdpp-data/upp/VESTA.der'), check=True)
    endpoint.touch(mode=0o600)
    previous = None
    # Interrupt a live encrypted channel and reopen the same database with
    # a fresh key, first with the same suite, then with integrity only.
    for mode in ('encrypted', 'encrypted', 'integrity'):
        psk = secrets.token_bytes(32)
        endpoint.write_text(f'{mode}\t89000123456789012341\t{AID.hex()}\t54\tA\t{psk.hex()}\n')
        with reader(vesta, db, endpoint) as send:
            if previous is None:
                assert send(h('0070000001')) == b'\x01'
                send(h('01a4040c10a0000005591010ffffffff8900000100'))
                assert send(h('81e2910014bf3111a00c5a0a') + ICCID + h('81010000')) == h('bf3103800100')
                send.power_on()
            caps = bytearray(32)
            caps[4], caps[30], caps[31] = 1, 0x80, 0x20
            send(apdu(0x10, caps), 0x910e)
            assert send(h('801200000e')) == h('d00c81030105008202818299011b')
            send(h('801400000c810301050082028281830100'))
            if previous is not None:
                send(previous, 0x6985)
            protect = handshake(send, psk, mode == 'encrypted')
            if previous is not None:
                send(previous, 0x9862)
            data = h('a1038000018d0204418e20') + bytes(31) + b'\x40'
            profile = envelope(0xd6, protect(data, prefix=h('99011b82023181')))
            assert send(profile) == protect(h('a103c000018f0131120101'), profile_reply=True)
            send(profile, 0x9862)
            if previous is None:
                previous = profile
                continue
            print(f'{mode} eCAT rejected the previous Profile before and after a fresh handshake')
            previous = profile
            close = envelope(0xde, h('82023181') + protect(h('a1038000029000')))
            assert send(close) == protect(h('a103c00002'))
            send(envelope(0xde, h('820231819000')))
            print(f'{mode} eCAT handshake, protected Profile, replay rejection and close passed')


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('enable Python assertions')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--vesta', default='vesta')
    parser.add_argument('--lab', type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        exercise(args.vesta, args.lab, Path(directory))
