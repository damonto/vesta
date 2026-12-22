#!/usr/bin/env python3
"""Independent PC/SC network peer for the CSIM BCMCS service (C.S0023-D §4.9)."""
import argparse
from pathlib import Path
import runpy

from Cryptodome.Cipher import AES


root_peer = runpy.run_path(str(Path(__file__).with_name('check-csim-root.py')))
FLOW = bytes.fromhex('123456')
TK_RAND = bytes.fromhex('1032547698badcfe')
SK_RAND = bytes.fromhex('ab896745')
BAK_A = bytes.fromhex('9028517648f632151392705431786499')
BAK_B = bytes.fromhex('dcf6c57d73deabc2d04ae02245613950')
EXPIRY = bytes.fromhex('10203040')


def tlv(tag, value):
    return bytes([tag, len(value)]) + value


def identifiers(flow, bak_id):
    return b'\x01' + tlv(0x80, flow) + tlv(0x81, bytes([bak_id]))


def record(flow, bak_id):
    return bytes([len(flow)]) + flow + bytes([1, bak_id, len(EXPIRY)]) + EXPIRY


def wrap_bak(root, key, random):
    # S.S0083-A §§4.5.2–3. The ESP_AES mask for one block uses counter zero.
    tk = root_peer['f3'](root, random * 2, b'BCGK')
    mask = AES.new(tk, AES.MODE_ECB).encrypt(random + bytes(8))
    return root_peer['xor'](key, mask)


def verify(phase):
    cold = phase == 'reopen'
    send = root_peer['open_reader'](cold)
    send(0, 0xa4, 4, 12, root_peer['CSIM'])
    root = root_peer['service_key'](root_peer['ORIGINAL'], b'BCMCS')

    def update(bak_id, key):
        random = TK_RAND[:7] + bytes([bak_id])
        data = identifiers(FLOW, bak_id) + tlv(0x83, EXPIRY) + tlv(0x82, random) + wrap_bak(root, key, random)
        assert send(0x80, 0x58, 1, data=data) == b''

    def read_records(fid):
        send(0, 0xa4, p2=12, data=fid.to_bytes(2, 'big'))
        return [send(0, 0xb2, number, 4, le=11) for number in (1, 2)]

    def retrieve(bak_id, key):
        fields = identifiers(FLOW, bak_id) + tlv(0x82, SK_RAND)
        expected = root_peer['f3'](key, SK_RAND * 4, b'BCGK')
        assert send(0x80, 0x58, data=fields, le=18) == tlv(0x85, expected)
        # X.S0022-A §11.3.2 and RFC 3711 §4.3.1. At KDR zero, changing
        # the packet index leaves the session encryption key unchanged.
        salt = SK_RAND.rjust(14, b'\0')
        session_key = AES.new(key, AES.MODE_ECB).encrypt(salt + bytes(2))
        for packet in (0, 0xabcde0123456):
            data = fields + tlv(0x84, packet.to_bytes(6, 'big'))
            assert send(0x80, 0x58, 3, data=data, le=18) == tlv(0x85, session_key)
        timestamp = bytes.fromhex('12345678')
        sha1_block = root_peer['sha1_block']
        outer = root_peer['xor'](key.ljust(64, bytes(1)), bytes([0x5c]) * 64)
        state = sha1_block(root_peer['SHA1_IV'], outer)
        signature = sha1_block(state, (timestamp + bytes([0x80])).ljust(64, bytes(1)))[:4]
        data = identifiers(FLOW, bak_id) + tlv(0x86, timestamp)
        assert send(0x80, 0x58, 4, data=data, le=6) == tlv(0x87, signature)

    if not cold:
        send(0, 0xa4, p2=12, data=bytes.fromhex('6f35'))
        send(0, 0xd6, data=b'\0')
        assert send(0x80, 0x50, p2=2, data=b'\x40\0', le=1) == b'\0'
        assert send(0x80, 0xcc, le=1) == b'\0'
        update(3, BAK_A)
        assert read_records(0x6f64)[0] == record(FLOW, 3)
        assert read_records(0x6f63) == [b'\xff' * 11] * 2
        retrieve(3, BAK_A)
        assert record(FLOW, 3) in read_records(0x6f63)
        update(4, BAK_B)
        assert read_records(0x6f64)[0] == record(FLOW, 4)
        print('T=1: committed BCMCS root, verified updated and current BAK metadata, link and SRTP keys')
        return

    assert record(FLOW, 3) in read_records(0x6f63)
    assert read_records(0x6f64)[0] == record(FLOW, 4)
    retrieve(3, BAK_A)
    assert send(0x80, 0x58, 2, data=identifiers(FLOW, 9), sw=0x9402) == b''
    assert send(0x80, 0x58, 2, data=identifiers(b'\x11\x22\x33', 4), sw=0x9404) == b''
    assert send(0x80, 0x58, 2, data=identifiers(FLOW, 4)) == b''
    assert record(FLOW, 4) not in read_records(0x6f64)
    missing = identifiers(FLOW, 4) + tlv(0x82, SK_RAND)
    assert send(0x80, 0x58, data=missing, le=18, sw=0x6a88) == b''
    update(4, BAK_B)
    retrieve(4, BAK_B)
    assert record(FLOW, 4) in read_records(0x6f63)
    assert send(0x80, 0x58, 2, data=identifiers(FLOW, 4)) == b''
    assert record(FLOW, 4) not in read_records(0x6f63)
    assert record(FLOW, 4) in read_records(0x6f64)
    assert send(0x80, 0x58, 2, data=identifiers(FLOW, 4)) == b''
    assert record(FLOW, 4) not in read_records(0x6f64)
    print('T=0: recovered current and updated BAKs, verified deletion diagnostics, both key types and EF readback')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('phase', choices=['install', 'reopen'])
    verify(parser.parse_args().phase)
