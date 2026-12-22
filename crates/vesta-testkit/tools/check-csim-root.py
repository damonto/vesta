#!/usr/bin/env python3
"""Network peer for C.S0016-D root and service key exchanges on a Linux PC/SC reader."""
import argparse
from hashlib import sha1, sha256
from pathlib import Path
import runpy
import secrets

from Cryptodome.Cipher import AES
from smartcard.CardConnection import CardConnection
from smartcard.System import readers


# C.S0016-D §§5.3–5.4, fixed 1024-bit group. Only the network half of
# the agreement is retained by the peer across the reader's cold remount.
PRIME = int(
    "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74"
    "020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f1437"
    "4fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed"
    "ee386bfb5a899fa5ae9f24117c4b1fe649286651ece65381ffffffffffffffff", 16)
CSIM = bytes.fromhex("a0000003431002f310ffff89020000ff")
USIM = bytes.fromhex("a0000000871002ff49ff0589")
ISIM = bytes.fromhex("a0000000871004ff49ff0589")

# TS 35.208 set 1 and the OPc installed by this order.
ORIGINAL = bytes.fromhex("465b5ce8b199b49faa5f0a2ee238a6bc")
OPC = bytes.fromhex("cd63cb71954a9f4e48a5994e37a02baf")
RAND = bytes.fromhex("23553cbe9637a89d218ae64dae47bf35")
SQN = 0xff9bb4d0b607


def xor(left, right):
    return bytes(a ^ b for a, b in zip(left, right, strict=True))


def vector(key, number, *, resync=False, opc=OPC):
    """TS 35.206 MILENAGE with the published default rotations and constants."""
    cipher = AES.new(key, AES.MODE_ECB)
    temp = cipher.encrypt(xor(RAND, opc))
    sequence = number.to_bytes(6, 'big')
    amf = bytes(2) if resync else bytes.fromhex("b9b9")
    first = xor((sequence + amf) * 2, opc)
    mac = xor(cipher.encrypt(xor(first[8:] + first[:8], temp)), opc)
    block = xor(temp, opc)

    def output(offset, constant):
        rotated = block[offset:] + block[:offset]
        return xor(cipher.encrypt(xor(rotated, constant.to_bytes(16, 'big'))), opc)

    if resync:
        return xor(sequence, output(12, 8)[:6]) + mac[8:]
    second = output(0, 1)
    return (xor(sequence, second[:6]) + amf + mac[:8], second[8:], output(4, 2), output(8, 4))


SHA1_IV = bytes.fromhex("67452301efcdab8998badcfe10325476c3d2e1f0")


def sha1_block(state, block):
    mask = 0xffffffff

    def rotate(word, bits):
        return ((word << bits) | (word >> (32 - bits))) & mask

    initial = [int.from_bytes(state[i:i + 4], 'big') for i in range(0, 20, 4)]
    words = [int.from_bytes(block[i:i + 4], 'big') for i in range(0, 64, 4)]
    a, b, c, d, e = initial
    for i in range(80):
        if i >= 16:
            words.append(rotate(words[i - 3] ^ words[i - 8] ^ words[i - 14] ^ words[i - 16], 1))
        if i < 20:
            function, k = (b & c) | (~b & d), 0x5a827999
        elif i < 40:
            function, k = b ^ c ^ d, 0x6ed9eba1
        elif i < 60:
            function, k = (b & c) | (b & d) | (c & d), 0x8f1bbcdc
        else:
            function, k = b ^ c ^ d, 0xca62c1d6
        step = (rotate(a, 5) + function + e + k + words[i]) & mask
        a, b, c, d, e = step, a, rotate(b, 30), c, d
    return b''.join(((x + y) & mask).to_bytes(4, 'big') for x, y in zip(initial, (a, b, c, d, e)))


def compress(seed, block):
    """S.S0078-B §2.4.1, single-block compression and whitening for the test peer."""
    digest = sha1_block(xor(SHA1_IV, seed + bytes(4)), block)
    # Exhibit 3-12 defines the whitening as binary polynomial arithmetic.
    multiplier = 0x9de9c9c8efd5781148231401901f2d493f4c6365
    product = 0x75efd15c4b8f8f514ef3bcc3794a765e7eec45e0
    x = int.from_bytes(digest, 'big')
    for bit in range(160):
        if (multiplier >> bit) & 1:
            product ^= x << bit
    modulus = (1 << 160) | 0x2d
    while product.bit_length() > 160:
        product ^= modulus << (product.bit_length() - 161)
    return product.to_bytes(20, 'big')[:8]


def f0(seed, counter, family=b'AHAG'):
    block = bytearray(xor(counter.to_bytes(8, 'big') + bytes(8), bytes([0x5c]) * 16) * 4)
    block[11:16] = xor(block[11:16], b'\x41' + family)
    return compress(seed, block)


def f3(key, rand, family):
    result = bytearray()
    for i in range(2):
        block = bytearray(xor(i.to_bytes(4, 'big') + bytes(12), bytes([0x5c]) * 16) * 4)
        block[11:16] = xor(block[11:16], b'\x45' + family)
        block[24:40] = xor(block[24:40], rand)
        result.extend(compress(key, block))
    return bytes(result)


def service_key(root, label):
    intermediate = f0(root, 0, b'SKGK') + f0(root, 1, b'SKGK')
    return f3(intermediate, label.ljust(16, b'\0'), b'SKGK')


def password_factor(role, password, revision):
    """C.S0016-D §§5.6.2 and 5.10.2 specify 1152-bit role-specific masks."""
    digest, widths = (sha1, [16] * 9) if revision == 5 else (sha256, [32] * 4 + [16])
    parts = (digest(role.to_bytes(4, 'big') + i.to_bytes(4, 'big') + password).digest()[-width:]
             for i, width in enumerate(widths, start=1))
    return int.from_bytes(b''.join(parts), 'big')


def exchange(send, revision, password=None):
    start = secrets.token_bytes(20) + bytes([revision, 0, 0])
    assert send(0x80, 0x50, data=start, le=1) == bytes(1)
    enhanced = revision in (5, 8)
    secret = secrets.randbelow((1 << (384 if revision in (5, 7, 8) else 256)) - 4) + 4
    base_public = pow(13 if enhanced else 2, secret, PRIME)
    published = base_public
    if enhanced:
        assert password is not None and len(password) == 16
        published = base_public * password_factor(2, password, revision) % PRIME
    result = send(0x80, 0x50, p2=1, data=b'\x80' + published.to_bytes(128, 'big'), le=130)
    assert len(result) == 130 and result[:2] == bytes([0, 128])
    card_public = int.from_bytes(result[2:], 'big')
    if enhanced:
        card_public = card_public * pow(password_factor(1, password, revision), -1, PRIME) % PRIME
    assert 1 < card_public < PRIME - 1
    shared = pow(card_public, secret, PRIME).to_bytes(128, 'big')
    if enhanced:
        # §5.6.3. The base station builds BS_PARAM in mobile-then-base order.
        param = password + card_public.to_bytes(128, 'big') + base_public.to_bytes(128, 'big') + shared
        header = bytes.fromhex('0000000300000c80')
        digest = sha1 if revision == 5 else sha256
        return b'', digest(header + param + param).digest()[-16:]
    seed = shared[-16:]
    if revision == 3:
        return f0(seed, 0), f0(seed, 1) + f0(seed, 2)
    return b'', seed


def check_cave(send, a_key, deferred):
    peer = runpy.run_path(str(Path(__file__).with_name('check-csim-cave.py')))
    randssd = peer['RANDSSD'] if deferred else bytes.fromhex("4356791221abcd")
    challenge = send(0x80, 0x8a, data=bytes(4), le=4)
    send(0x80, 0x82, data=randssd + bytes([4 if deferred else 0]) + bytes(7))
    ssd = peer['ssd_for'](a_key, randssd)
    send(0x80, 0x82, p2=1, data=peer['signature'](ssd, challenge))
    def authenticate(control, expected):
        body = bytes(1) + peer['RAND'] + bytes(4) + bytes([control]) + bytes(7)
        assert send(0, 0x88, p2=0x80, data=body, le=3) == peer['signature'](expected)
    if deferred:
        authenticate(0, bytes(16))
        authenticate(4, ssd)
    else:
        authenticate(0, ssd)


def check_service_keys(send, authenticate, cold, path, factory):
    wlan = service_key(ORIGINAL, b'WLAN')
    # TS 35.208 set 19 parameters for the optional independently personalized WLAN.
    factory_key = bytes.fromhex('5122250214c33e723a5dd523fc145fc0')
    opc = bytes.fromhex('981d464c7c52eb6e5036234984ad0bcf') if factory else OPC
    initial = 0x16f3b3f70fc1 if factory else 0
    last = initial + 32

    def challenge(key, number, *, sw=0x9000, replay=False, operator=opc):
        token, res, ck, ik = vector(key, number, opc=operator)
        reply = send(0, 0x88, p2=0x82, data=RAND + bytes([16]) + token, le=0, sw=sw)
        if sw != 0x9000:
            assert not reply
        elif replay:
            assert reply == b'\x01' + vector(key, number, resync=True, opc=operator)
        else:
            assert reply == b'\x00' + ck + ik + bytes([len(res)]) + res

    def generate(mask):
        assert send(0x80, 0x50, p2=2, data=bytes([mask, 0]), le=1) == bytes(1)

    if cold:
        root = path.read_bytes()
        assert len(root) == 16
        send(0x80, 0xcc, le=1, sw=0x6985)
        challenge(wlan, last, replay=True)
        challenge(service_key(root, b'WLAN'), last + 32, sw=0x9804)
        challenge(wlan, last + 32)
        for channel in (0, 1):
            authenticate(channel, root, SQN + 32)
        authenticate(2, ORIGINAL, SQN + 32)
        print("T=0: WLAN retained its key and replay state after discarding an uncommitted rotation")
        return

    send(0, 0xa4, p2=12, data=bytes.fromhex('6f35'))
    send(0, 0xd6, data=bytes(1))
    _, root = exchange(send, 4)
    generate(0x80)
    generate(0x60)
    generate(0)
    if factory:
        challenge(factory_key, initial + 1)
        challenge(wlan, last, sw=0x9804)
    else:
        challenge(wlan, last, sw=0x6a81)
    assert send(0x80, 0xcc, le=1) == bytes(1)
    if factory:
        challenge(wlan, initial + 1, replay=True)
        challenge(wlan, last, operator=OPC, sw=0x9804)
        challenge(factory_key, last, sw=0x9804)
    challenge(service_key(root, b'WLAN'), last, sw=0x9804)
    for label in (b'IMS', b'BCMCS'):
        challenge(service_key(ORIGINAL, label), last, sw=0x9804)
    challenge(wlan, last)
    challenge(wlan, last, replay=True)
    for channel in (0, 1):
        authenticate(channel, root, SQN)
    authenticate(2, ORIGINAL, SQN)
    generate(0x20)  # Derived from the newly committed root, never committed itself.
    with path.open('xb') as state:
        state.write(root)
    print("T=1: staged revision 4 root and revision 6 service keys committed together; WLAN verified against the previous permanent root")
    if factory:
        print("WLAN kept the factory OPc and the last factory SQN across the root replacement")


def open_reader(cold):
    reader, = readers()
    card = reader.createConnection()
    card.connect(CardConnection.T0_protocol if cold else CardConnection.T1_protocol)

    def send(cla, ins, p1=0, p2=0, data=b'', le=None, sw=0x9000):
        command = bytes([cla, ins, p1, p2])
        if data:
            command += bytes([len(data)]) + data
        if le is not None:
            command += bytes([le])
        response, sw1, sw2 = card.transmit(list(command))
        actual = (sw1 << 8) | sw2
        assert actual == sw, f"{command[:4].hex()}: expected {sw:04x}, got {actual:04x}"
        return bytes(response)

    return send


def main(phase, path, revision, factory=False, password=None):
    reference = vector(ORIGINAL, SQN)
    assert reference == tuple(bytes.fromhex(x) for x in (
        "55f328b43577b9b94a9ffac354dfafb3", "a54211d5e3ba50bf",
        "b40ba9a3c58b2a05bbf0d987b21bf8cb", "f769bcd751044604127672711c6d3441"))
    if revision in (3, 6):
        seed = bytes.fromhex("b0abb99d6ac6a74eb98eb6c2dab1a551")
        rand = bytes.fromhex("4b052b20e2a06c8ff700da512b4e111e")
        assert f0(seed, 0) + f0(seed, 1) == rand
        key = bytes.fromhex("ad1b5a159be86b2ca66c7ae40bba9b9d")
        assert f3(key, rand, b'AHAG') == bytes.fromhex("6efdd832f6ffd4dca84a5496fa6e2993")
    cold = phase == 'reopen'
    send = open_reader(cold)
    send(0, 0xa4, 4, 12, CSIM)
    for channel, aid in [(1, USIM), (2, ISIM)]:
        assert send(0, 0x70, le=1) == bytes([channel])
        send(channel, 0xa4, 4, 12, aid)

    def authenticate(channel, key, number, accepted=True):
        token, res, ck, ik = vector(key, number)
        data = RAND + bytes([len(token)]) + token
        if channel == 0:
            expected = bytes(1) + ck + ik + bytes([len(res)]) + res
            failure = 0x9804
        else:
            data = bytes([16]) + data
            expected = bytes([0xdb, len(res)]) + res + bytes([16]) + ck + bytes([16]) + ik
            if channel == 1:  # UST service 27 adds the GSM cipher key.
                kc = xor(xor(ck[:8], ck[8:]), xor(ik[:8], ik[8:]))
                expected += bytes([8]) + kc
            failure = 0x9862
        reply = send(channel, 0x88, p2=0x81, data=data, le=0, sw=0x9000 if accepted else failure)
        assert reply == (expected if accepted else b''), f"AKA response mismatch on channel {channel}"

    if revision == 6:
        check_service_keys(send, authenticate, cold, path, factory)
        return
    if cold:
        saved = path.read_bytes()
        assert len(saved) == (24 if revision == 3 else 16)
        a_key, committed = saved[:-16], saved[-16:]
        send(0x80, 0xcc, le=1, sw=0x6985)
        for channel in (0, 1):
            authenticate(channel, committed, SQN + 64)
        authenticate(2, ORIGINAL, SQN + 64)
        if a_key:
            check_cave(send, a_key, deferred=False)
            print("T=0: fresh SSD update confirmed the revision 3 A-key")
        print("T=0: cold restart retained the committed shared root key and discarded the pending rotation")
        return

    send(0, 0xa4, p2=12, data=bytes.fromhex('6f35'))
    send(0, 0xd6, data=bytes(1))
    a_key, committed = exchange(send, revision, password)
    # Both mapped applications accept the same sequence on their own array.
    for channel in (0, 1):
        authenticate(channel, committed, SQN, accepted=False)
        authenticate(channel, ORIGINAL, SQN)
    if a_key:
        check_cave(send, a_key, deferred=True)
    assert send(0x80, 0xcc, le=1) == bytes(1)
    for channel in (0, 1):
        authenticate(channel, ORIGINAL, SQN + 32, accepted=False)
        authenticate(channel, committed, SQN + 32)
    authenticate(2, committed, SQN + 32, accepted=False)
    authenticate(2, ORIGINAL, SQN + 32)
    with path.open('xb') as state:
        state.write(a_key + committed)
    exchange(send, revision, password)
    print(f"T=1: revision {revision} agreement and COMMIT verified by CSIM, mapped USIM and independent ISIM AKA")


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('phase', choices=['install', 'reopen'])
    parser.add_argument('state', type=Path)
    parser.add_argument('revision', type=int, choices=[3, 4, 5, 6])
    parser.add_argument('--factory-wlan', action='store_true')
    parser.add_argument('--password-file', type=Path)
    args = parser.parse_args()
    if (args.password_file is not None) != (args.revision == 5):
        parser.error('revision 5 requires its own MS_PW file')
    main(args.phase, args.state, args.revision, args.factory_wlan,
         args.password_file.read_bytes() if args.password_file else None)
