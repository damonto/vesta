#!/usr/bin/env python3
"""Exercise both C.S0016-D secure-mode key sources through PC/SC."""
from pathlib import Path
import hashlib
import runpy
import secrets
import sys

from Cryptodome.Cipher import AES


PEER = runpy.run_path(str(Path(__file__).with_name('check-csim-root.py')))
SSD = bytes.fromhex('cc3812949f4dcd0d31050234580e63b4')
PRL = bytes.fromhex('001200010000400121000280005000008119')
NUMBER = bytes.fromhex('3cab')

def secret_bits(value):
    return f'{len(value):05b}' + ''.join(f'{byte:08b}' for byte in value)


def pack(bits):
    bits += '0' * (-len(bits) % 8)
    return int(bits, 2).to_bytes(len(bits) // 8, 'big')


def nai_table(items):
    bits = f'{len(items):04b}'
    for index, *values in items:
        bits += f'{index:04b}' + ''.join(secret_bits(value) for value in values)
    return pack(bits)


def transform(key, fresh, download, block, data):
    prefix = ((fresh << 9) | (int(download) << 8) | block).to_bytes(3, 'big')
    cipher = AES.new(key, AES.MODE_ECB)
    mask = bytearray()
    for counter in range((len(data) + 15) // 16):
        repeated = counter.to_bytes(4, 'big') * 4
        mask.extend(cipher.encrypt(prefix + repeated[3:]))
    return bytes(a ^ b for a, b in zip(data, mask))


def main(cold):
    send = PEER['open_reader'](cold)
    send(0, 0xa4, 4, 12, PEER['CSIM'])
    send(0x80, 0x4c, 1, le=2, sw=0x6985)
    send(0, 0xa4, p2=12, data=bytes.fromhex('6f35'))
    send(0, 0xd6, data=bytes(1))
    send(0x80, 0x4c, 1, le=2, sw=0x9804)
    assert send(0, 0x70, le=1) == b'\x01'
    send(1, 0xa4, 4, 12, PEER['CSIM'])

    def query(block, *, target=0, selector=b'', channel=0, sw=0x9000):
        return send(0x80 | channel, 0x54, p2=target, data=bytes([block]) + selector, le=0, sw=sw)

    def fresh(channel=0):
        value = int.from_bytes(send(0x80 | channel, 0x4c, 1, le=2), 'big')
        assert value < 0x8000
        return value

    def put(value):
        send(0x80, 0x4c, data=value.to_bytes(2, 'big'))

    def start(source, random):
        assert send(0x80, 0x4a, p2=source, data=random, le=1) == bytes(1)
        return PEER['f3'](SSD if source == 0 else PEER['ORIGINAL'], random * 2, b'AHAG')

    def stop():
        assert send(0x80, 0x4a, 1, le=1) == bytes(1)

    def download(key, value, target, block, data, result):
        encoded = transform(key, value, True, block, data)
        assert send(0x80, 0x56, p2=target, data=bytes([block, len(encoded)]) + encoded,
                    le=len(result)) == result

    number = query(1)
    radio = query(2)
    for block in (8, 9, 10, 13):
        query(block, target=3, sw=0x6982)
    for block in (8, 9, 10, 12):
        send(0x80, 0x56, p2=3, data=bytes([block, 1, 0]), le=2, sw=0x6982)
    pap = nai_table([(1, b'lab PAP'), (3, b'second')])
    simple = nai_table([(1, b'simple CHAP'), (5, b'other NAI')])
    original_mobile = nai_table([(2, b'first AAA', b'first HA')])
    mobile = nai_table([(2, b'second AAA', b'second HA')])
    hrpd = pack(secret_bits(b'HRPD CHAP'))
    committed = ((8, pap), (9, simple), (10, mobile), (13, hrpd))
    assert len(radio) > 32
    assert number == (b'\x01\x02\x00' + NUMBER if cold else bytes.fromhex('010600a123456789a0'))

    for source in (0, 1):
        random = secrets.token_bytes(8)
        key = start(source, random)
        query(1, sw=0x6982)
        first = fresh()
        for block, expected in ((1, number), (2, radio)):
            assert query(block) == expected[:3] + transform(key, first, False, block, expected[3:])
        query(2, sw=0x6982)
        query(1, channel=1, sw=0x6982)
        second = fresh(1)
        assert first != second
        assert query(1, channel=1) == number[:3] + transform(key, second, False, 1, number[3:])
        start(source, random)
        query(1, channel=1, sw=0x6982)
        assert fresh() not in (first, second)
        stop()
        assert query(1) == number

    key = start(1, secrets.token_bytes(8))

    def verify_block(value, block, data):
        assert query(block, target=3) == bytes([block, len(data), 0]) + transform(key, value, False, block, data)

    def chap():
        challenge = secrets.token_bytes(16)
        for option, index, secret in ((0, b'\x01', b'simple CHAP'), (0, b'\x05', b'other NAI'),
                                      (4, b'', b'HRPD CHAP')):
            assert send(0x80, 0x80, option, data=b'\x2a' + index + challenge, le=16) == \
                hashlib.md5(b'\x2a' + secret + challenge).digest()
        send(0x80, 0x80, data=b'\x2a\x03' + challenge, le=16, sw=0x6985)

    registration = bytes(range(32))
    rrq = registration + bytes.fromhex('2401001200000001')

    def registration_start(channel):
        send(0x80 | channel, 0x80, 1, data=b'\x02' + registration[:16])

    def registration_finish(channel, phase, partial):
        cla = 0x80 | channel
        ha = phase + b' HA'
        data = registration[16:] if partial else b'\x02' + registration
        assert send(cla, 0x80, 1, 3 if partial else 2, data, 16) == hashlib.md5(ha + registration + ha).digest()
        send(cla, 0x80, 2, 2, rrq)
        challenge = secrets.token_bytes(16)
        aaa = phase + b' AAA'
        expected = hashlib.md5(challenge[:1] + aaa + hashlib.md5(rrq).digest() + challenge).digest()
        assert send(cla, 0x80, 3, data=b'\x02' + challenge, le=16) == expected

    if cold:
        value = fresh()
        prl = query(1, target=1, selector=bytes([0, 0, len(PRL)]))
        body = bytes([1, 0, 0, len(PRL)]) + PRL
        assert prl == bytes([1, 0, len(body)]) + transform(key, value, False, 1, body)
        for block, payload in committed:
            verify_block(value, block, payload)
        chap()
        registration_finish(1, b'second', False)
        print("T=0: committed NAM, PRL and all four secret blocks survived remount; verified CHAP, MN-HA and MN-AAA")
        return

    # The segment header is inside PARAM_DATA. Each download response echoes
    # the decoded offset and length in the clear.
    send(0, 0x20, p2=10, data=b'55555555')
    send(0, 0xa4, p2=12, data=bytes.fromhex('6f4a'))
    send(0, 0xd6, data=bytes.fromhex('64886000'))  # Six NAIs, 16-octet passwords, PAP and CHAP.
    send(0, 0xa4, p2=12, data=bytes.fromhex('6f4b'))
    send(0, 0xd6, data=bytes.fromhex('6488404200'))  # Six NAIs, AAA/HA MD5 with 16-octet limits.
    send(0, 0xa4, p2=12, data=bytes.fromhex('6f56'))
    send(0, 0xd6, data=bytes.fromhex('488080'))
    put(0x1234)
    query(1, sw=0x6982)
    download(key, 0x1234, 0, 1, NUMBER, b'\x01\x00')
    for block, payload in ((8, pap), (9, simple), (10, original_mobile), (12, hrpd)):
        download(key, 0x1234, 3, block, payload, bytes([block, 0]))
    download(key, 0x1234, 1, 0, bytes([0, 0, 0, 8]) + PRL[:8], bytes([0, 0, 0, 0, 8]))
    assert send(0x80, 0xcc, le=1) == b'\x01'
    value = fresh()
    for block, _ in committed:
        verify_block(value, block, bytes(1))
    put(0x1235)
    download(key, 0x1235, 1, 0, bytes([1, 0, 8, 10]) + PRL[8:], bytes([0, 0, 0, 8, 10]))
    for value, (block, payload, result) in enumerate((
        (8, nai_table([(6, b'x')]), 0x1f),
        (9, nai_table([(6, b'x')]), 0x20),
        (10, nai_table([(6, b'x', b'y')]), 0x21),
        (8, nai_table([(0, bytes(17))]), 0x17),
        (9, nai_table([(0, bytes(17))]), 0x18),
        (10, nai_table([(0, bytes(17), b'y')]), 0x19),
        (10, nai_table([(0, b'x', bytes(17))]), 0x1a),
        (12, pack(secret_bits(bytes(17))), 0x25),
        (9, nai_table([(1, b'x'), (1, b'y')]), 4),
    ), 0x2000):
        put(value)
        download(key, value, 3, block, payload, bytes([block, result]))
    # Disable HRPD CHAP after staging. All other blocks must remain pending.
    send(0, 0xd6, p2=2, data=b'\x00')
    assert send(0x80, 0xcc, le=1) == b'\x01'
    send(0, 0xd6, p2=2, data=b'\x80')
    send(0, 0xa4, p2=12, data=bytes.fromhex('6f36'))
    send(0, 0xd6, data=b'\x07')  # Retain revision 1 but withdraw the root-key revision.
    send(0x80, 0xcc, le=1, sw=0x6a81)
    send(0, 0xd6, data=b'\x08')
    assert send(0x80, 0xcc, le=1) == bytes(1)
    chap()
    for channel in (0, 1):
        registration_start(channel)
    put(0x1236)
    download(key, 0x1236, 3, 10, mobile, b'\x0a\x00')
    assert send(0x80, 0xcc, le=1) == bytes(1)
    # Complete the old registration on one channel. Restart the other channel
    # at its first block and authenticate with the newly committed generation.
    registration_finish(1, b'first', True)
    registration_finish(0, b'second', False)
    value = fresh()
    for block, payload in committed:
        verify_block(value, block, payload)
    put(0x1237)
    download(key, 0x1237, 0, 1, bytes.fromhex('2120'), b'\x01\x00')
    for block in (8, 9, 10, 12):
        download(key, 0x1237, 3, block, bytes(1), bytes([block, 0]))
    print("T=1: four protected secret blocks, size/index errors, atomic COMMIT and Mobile IP key rotation verified")


if __name__ == '__main__':
    main(sys.argv[1] == 'reopen')
