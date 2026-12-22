#!/usr/bin/env python3
"""Act as the network peer for the public 3GPP2 CSIM test subscription over PC/SC."""
from pathlib import Path
import secrets
import sys

from smartcard.CardConnection import CardConnection
from smartcard.System import readers

# S.S0053-0 v2.0 exhibits 2-4 and 2-5. The peer uses its fixture A-key to
# calculate AUTHBS for a fresh RANDBS. No card-generated key is read back.
TABLE = bytes.fromhex(
    "d9235fe6ca6897b07bf20c3411a58d4e0a46778d109f5e62f134eca5c9b3d82b"
    "5947e3d2ffae64ca158b7d3821bc96004956231597e4cb6ff2703c88bad10dae"
    "e238ba449f835d1cdeabc765f176092086bd0af13ca72993cb455fe8107462de"
    "b87780d11226ac6de9cff3543a0b954eb130a496f857498e051f627cc32bdaed"
    "bb860d7a97136c4e5130e5f22fd8c4a99176f01743382984a2dbef655eca0dbc"
    "e7fad8816f001442257c5dc99eb633ab5a6f9bd9fe7144c537a2882d00b613ec"
    "4e96a85ab5d7c38d3ff2ec0460711b290479e3c71b66814a259ddc5f3eb0f8a2"
    "9134f65c6789730522aacbeebf18d04df536ae012f94c3498bbd5812e0776cda"
)

A_KEY = bytes.fromhex("c442f56be9e17158")
ESN = bytes.fromhex("d75a96ec")
IMSI_S1 = bytes.fromhex("792971")
RANDSSD = bytes.fromhex("4d18eeaa05895c")
PUBLISHED_SSD = bytes.fromhex("cc3812949f4dcd0d31050234580e63b4")
RAND = bytes.fromhex("34a2b05f")
CMEA = bytes.fromhex("a07b1cd102756914")
VPM = bytes.fromhex(
    "189394824a1a2f99a539f95b4d22d57cee32ac216b260d36a7c96388578cb957"
    "e2d6ca1d77b61fd5c71a73a417b2121e953470e39bca3fd050be4fd64780ccb8df"
)
AID = bytes.fromhex("a0000003431002f310ffff89020000ff")
# Fixed 512-bit safe prime for the revision 2 conformance test only.
P = int("df5e9d22b6727fdab620c9908d86282b2a618fc9b17c1a1c4f917d7b760eb1ad"
        "de2755494f2ae4df8757f97016ddb78de298bbee2f00239cd24d23879a397f3f", 16)
G = int("ef456731abca009486782cda54621011368aabdd", 16)


def cave(key, random, data):
    def cycle(word):
        bit = (word ^ (word >> 1) ^ (word >> 2) ^ (word >> 22)) & 1
        return (word >> 1) | (bit << 31)

    register = bytearray(key + b'\xc7' + data + ESN)
    lfsr = (int.from_bytes(random, "big") ^ int.from_bytes(key[:4], "big")
            ^ int.from_bytes(key[4:], "big")) or int.from_bytes(random, "big")
    offsets = [128, 128]
    for row in reversed(range(8)):
        mixed = bytearray()
        for i, value in enumerate(register):
            result = register[(i + 1) % 16]
            for part, (shift, mask) in enumerate(((24, 15), (16, 240))):
                for _ in range(32):
                    offsets[part] = (offsets[part] + ((lfsr >> shift) ^ value)) & 255
                    nibble = TABLE[offsets[part]] & mask
                    if nibble != value & mask:
                        break
                    lfsr = cycle(lfsr)
                else:
                    lfsr = (lfsr & ~255) | ((lfsr + 1) & 255)
                result ^= nibble
            mixed.append(result)
            lfsr = cycle(lfsr)
        for i, value in enumerate(mixed):
            register[TABLE[16 * row + i] & 15] = (value >> 1) | ((mixed[i - 1] & 1) << 7)
    return bytes(register)


def ssd_for(key, randssd=RANDSSD):
    return cave(key, randssd[3:], randssd[:3])


def signature(ssd, random=RAND, data=IMSI_S1):
    registers = cave(ssd[:8], random, data)
    return bytes([(registers[0] ^ registers[13]) & 3, registers[1] ^ registers[14],
                  registers[2] ^ registers[15]])


def check_otapa(send, a_key, ssd, cold):
    def file(fid):
        send(0xa4, 0, 12, fid.to_bytes(2, "big"), cla=0)

    def request(start):
        # C.S0065-C §9.4.2.6 uses b8 for Start/Stop and b1 for the returned lock.
        return send(0xee, data=bytes([0x80 if start else 0]) + bytes(11), le=6)

    def validate(data):
        return send(0xce, data=bytes([2, len(data)]) + data, le=2)

    def response(challenge):
        key = bytes(a ^ b for a, b in zip(a_key, ssd[:8]))
        value = int.from_bytes(signature(key, challenge), "big")
        return (0x800000 | (value << 5)).to_bytes(3, "big")

    file(0x6f35)
    if cold:
        assert send(0xb0, le=1, cla=0)[0] & 2
        send(0xcc, le=1, sw=0x6985)
    else:
        # The preceding A-key COMMIT is in user-initiated mode.
        assert request(True) == bytes([6, 0])
        file(0x6f34)
        send(0xd6, data=bytes(1), cla=0)
        file(0x6f35)
        send(0xd6, data=bytes([4]), cla=0)
        assert request(True) == bytes(2)
        assert validate(bytes([0x40])) == bytes([2, 0])
        assert send(0xcc, le=1) == bytes(1)
        assert request(False) == bytes(2)
    reply = request(True)
    assert len(reply) == 6 and reply[:2] == bytes([0, 1])
    assert send(0xcc, le=1) == bytes([10])
    token = response(reply[2:])
    if cold:
        wrong = bytes([token[0], token[1] ^ 1, token[2]])
        for _ in range(6):
            assert validate(wrong) == bytes([2, 13])
        assert request(True) == bytes([6, 0])
        send(0xcc, le=1, sw=0x6985)
        print("T=0: permanent NAM lock restored, six SPASM failures barred further sessions")
    else:
        assert validate(token) == bytes([2, 0])
        assert send(0xb0, le=1, cla=0)[0] & 3 == 2
        # Leave a pending unlock. A cold re-open must retain the permanent lock.
        print("T=1: independently verified SPASM with the committed A-key and SSD")


def main(phase, peer_path):
    assert ssd_for(A_KEY) == PUBLISHED_SSD and signature(PUBLISHED_SSD).hex() == "0366f6"
    reader, = readers()
    card = reader.createConnection()
    cold = phase == "reopen"
    card.connect(CardConnection.T0_protocol if cold else CardConnection.T1_protocol)

    def send(ins, p1=0, p2=0, data=b'', le=None, cla=0x80, sw=0x9000):
        apdu = bytes([cla, ins, p1, p2])
        if data:
            apdu += bytes([len(data)]) + data
        if le is not None:
            apdu += bytes([le])
        result, sw1, sw2 = card.transmit(list(apdu))
        actual = (sw1 << 8) | sw2
        assert actual == sw, f"{apdu[:4].hex()}: expected {sw:04X}, got {actual:04X}"
        return bytes(result)

    def select(channel=0):
        send(0xa4, 4, 12, AID, cla=channel)

    def auth(random=RAND, control=0, width=0, digits=bytes(3), kind=0, channel=0):
        # EF.USGIND selects the provisioned UIMID. Supply a different ESN_ME.
        body = (bytes([kind]) + random + bytes([width]) + digits + bytes([control])
                + bytes.fromhex("01020304000000"))
        return send(0x88, 0, 0x80, body, 3, cla=channel)

    def update(key, randssd, deferred=False):
        challenge = send(0x8a, data=bytes(4), le=4)
        control = 4 if deferred else 0
        send(0x82, data=randssd + bytes([control]) + bytes(7))
        ssd = ssd_for(key, randssd)
        send(0x82, p2=1, data=signature(ssd, challenge))
        return ssd

    select()
    send(0x8e, data=b'\xff\xff', le=8, sw=0x9834)
    if cold:
        a_key = peer_path.read_bytes()
        assert len(a_key) == 8
        assert auth() == signature(ssd_for(a_key))
        # A fresh update proves that the rotated A-key also survived restart.
        next_ssd = update(a_key, bytes.fromhex("4356791221abcd"))
        assert auth() == signature(next_ssd)
        check_otapa(send, a_key, next_ssd, cold=True)
        print("T=0: restored revision 2 A-key and SSD, accepted a fresh network challenge and update")
        return

    assert auth() == signature(bytes(16))
    send(0x82, p2=1, data=bytes(3), sw=0x9834)
    # Fail AUTHBS deliberately. The previous SSD must still authenticate.
    challenge = send(0x8a, data=bytes(4), le=4)
    send(0x82, data=RANDSSD + bytes(8))
    wrong = bytearray(signature(PUBLISHED_SSD, challenge))
    wrong[-1] ^= 1
    send(0x82, p2=1, data=wrong, sw=0x6982)
    send(0x82, p2=1, data=wrong, sw=0x9834)
    assert auth() == signature(bytes(16))
    assert update(A_KEY, RANDSSD) == PUBLISHED_SSD
    assert auth(control=0x10).hex() == "0366f6"
    assert send(0x8e, data=bytes([0, 64]), le=73) == CMEA + VPM
    assert auth(bytes.fromhex("5375df99")).hex() == "00255a"
    for start, end in [(3, 19), (19, 64), (3, 3)]:
        assert send(0x8e, data=bytes([start, end]), le=9 + end - start) == CMEA + VPM[start:end + 1]
    assert send(0x8e, data=b'\xff\xff', le=8) == CMEA
    assert auth(width=12, digits=bytes.fromhex('000123')) == signature(PUBLISHED_SSD, RAND, bytes.fromhex('792123'))
    assert auth(kind=1) == signature(PUBLISHED_SSD, RAND[1:] + b'\x8d')

    # Starting a new SSD sequence on another channel invalidates the first one.
    assert send(0x70, le=1, cla=0) == b'\x01'
    select(1)
    send(0x8a, data=bytes(4), le=4)
    send(0x8a, data=bytes(4), le=4, cla=0x81)
    send(0x82, data=RANDSSD + bytes(8), sw=0x9834)
    send(0x70, 0x80, 1, cla=0)
    select()
    send(0x8e, data=b'\xff\xff', le=8, sw=0x9834)
    send(0xa4, 0, 12, bytes.fromhex('6f35'), cla=0)
    send(0xd6, data=b'\x00', cla=0)
    assert send(0x50, p2=1, data=b'\x01\x02', le=66) == b'\x06\x00'
    send(0x8a, data=bytes(4), le=4)
    send(0x82, data=RANDSSD + b'\x04' + bytes(7), sw=0x9834)
    start = secrets.token_bytes(20) + b'\x02\x40\x14' + P.to_bytes(64, 'big') + G.to_bytes(20, 'big')
    assert send(0x50, data=start, le=1) == b'\x00'
    y = secrets.randbelow((1 << 160) - 4) + 4
    peer = pow(G, y, P).to_bytes(64, 'big')
    result = send(0x50, p2=1, data=b'\x40' + peer, le=66)
    assert len(result) == 66 and result[:2] == b'\x00\x40'
    a_key = pow(int.from_bytes(result[2:], 'big'), y, P).to_bytes(64, 'big')[-8:]
    assert send(0x50, p2=1, data=b'\x40' + peer, le=66) == b'\x06\x00'
    staged_ssd = update(a_key, RANDSSD, deferred=True)
    assert auth() == signature(PUBLISHED_SSD) and auth(control=4) == signature(staged_ssd)
    assert send(0xcc, le=1) == b'\x00'
    assert auth() == signature(staged_ssd)
    check_otapa(send, a_key, staged_ssd, cold=False)
    # The network peer keeps its own half of the result in the private run directory.
    with peer_path.open('xb') as state:
        state.write(a_key)
    print("T=1: verified SSD update, AUTHBS failure, CMEA/VPM, two channels and revision 2 A-key commit")


if __name__ == '__main__':
    main(sys.argv[1], Path(sys.argv[2]))
