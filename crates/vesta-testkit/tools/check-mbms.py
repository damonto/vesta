#!/usr/bin/env python3
"""Exercise USIM MBMS key management with an independent BM-SC on the mounted PC/SC card."""
import hashlib
import hmac
import sys

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from smartcard.CardConnection import CardConnection
from smartcard.System import readers


USIM = bytes.fromhex("a0000000871002ff49ff0589")
DOMAIN = bytes.fromhex("00f110")
SERVER = b"bmsc.example"
IMPI = b"test@ims.example"
UA = bytes.fromhex("0100000001")
RANDOM = bytes(range(0xa0, 0xb0))
CSB = bytes.fromhex("31415926")
STREAM, DOWNLOAD, THIRD = 0x11220001, 0x11220002, 0x11220003
OTHER = 0x22440001
MSK = bytes(range(0x10, 0x20))
MTK = bytes(range(0x20, 0x30))
SALT = bytes(range(14))


def integer(value, size):
    return value.to_bytes(size, "big")


def lv(value, width=1):
    return integer(len(value), width) + value


def tlv(tag, value):
    size = len(value)
    length = bytes([size]) if size < 128 else bytes([0x81, size]) if size < 256 else b"\x82" + integer(size, 2)
    return bytes([tag]) + length + value


def xor(left, right):
    return bytes(x ^ y for x, y in zip(left, right, strict=True))


def gba(round_number, server=SERVER):
    # TS.48 artificial test USIM, TS 34.108 test algorithm and TS 33.220 Annex B.
    rand = bytes([0x55 * round_number]) * 16
    xd = xor(bytes(range(16)), rand)
    ck, ik = xd[1:] + xd[:1], xd[2:] + xd[:2]
    sqn = integer(0x120 + 0x20 * round_number, 6)
    amf = bytes.fromhex("8000")
    mac = xor(sqn + amf, xd[:8])
    autn = xor(sqn, xd[3:9]) + amf + xor(mac, hashlib.sha256(ik).digest()[:8])
    def derive(label):
        data = b"".join(field + integer(len(field), 2) for field in (label, rand, IMPI, server + UA))
        return hmac.digest(ck + ik, b"\x01" + data, "sha256")
    return (b"\xdd" + lv(rand) + lv(autn), b"\xdb" + lv(xd[:-1] + bytes([xd[-1] ^ 1])),
            derive(b"gba-me"), derive(b"gba-u"))


def transport_key(secret, constant, size):
    # RFC 3830 §§4.1.2 and 4.1.4. These test keys fit one input block.
    assert len(secret) <= 32 and size <= 20
    label = integer(constant, 4) + b"\xff" + CSB + RANDOM
    a1 = hmac.digest(secret, label, "sha1")
    return hmac.digest(secret, a1 + label, "sha1")[:size]


def kemac(secret, counter, prefix, plain):
    key = transport_key(secret, 0x150533e1, 16)
    salt = transport_key(secret, 0x29b88916, 14)
    iv = xor(salt, b"\x00\x00" + CSB + integer(counter, 8)) + b"\x00\x00"
    enc = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()
    cipher = enc.update(plain) + enc.finalize()
    packet = prefix + b"\x00\x01" + lv(cipher, 2) + b"\x01"
    return packet + hmac.digest(transport_key(secret, 0x2d22ac75, 20), packet, "sha1")


def key_id(identifier, sequence=None):
    ids = tlv(0, DOMAIN) + tlv(1, integer(identifier, 4))
    if sequence is not None:
        ids += tlv(2, integer(sequence, 2))
    return b"\x05\x03" + lv(ids, 2)


def service(identifier, counter, *, secret=None, server=SERVER, btid=b"bti", key=MSK,
            lower=0, upper=4, streaming=False, receipt=False):
    if secret is None:
        secret = gba(0, server)[3]
    header = bytes([1, 0, 21, 0x80 if receipt else 0]) + CSB
    mapping = b"\x01\x00" + bytes(9) if streaming else b"\x00\x01"
    # RFC 4563 and TS 33.246 §6.5.3 permit an opaque extension before KEMAC.
    payloads = key_id(identifier) + b"\x0b\x02" + integer(counter, 4) + b"\x06" + lv(RANDOM)
    payloads += b"\x06\x00" + lv(server, 2) + b"\x15\x00" + lv(btid, 2)
    payloads += b"\x01\xc8" + lv(b"terminal extension", 2)
    plain = b"\x00\x22" + lv(key, 2) + lv(integer(lower, 2)) + lv(integer(upper, 2))
    if identifier & 0xffff == 0:  # TS 33.246 §6.3.2.2.4, solicited pull.
        plain = b""
    return kemac(secret, counter, header + mapping + payloads, plain)


def verification(counter, btid=b"bti"):
    time = integer(counter, 4)
    packet = b"\x01\x01\x05\x00" + CSB + b"\x00\x01\x06\x02" + time
    packet += b"\x09\x00" + lv(btid, 2) + b"\x00\x01"
    key = transport_key(gba(0)[3], 0x2d22ac75, 20)
    return packet + hmac.digest(key, packet + SERVER + btid + time, "sha1")


def traffic(identifier, counter, seq, streaming=False):
    header = b"\x01\x00\x15\x00" + CSB + b"\x00\x01"
    payloads = key_id(identifier, seq) + b"\x01\x02" + integer(counter, 4)
    plain = bytes([0, 0x30 if streaming else 0]) + lv(MTK, 2)
    if streaming:
        plain += lv(SALT, 2)
    return kemac(MSK, counter, header + payloads, plain)


def user_id(server, btid):
    return tlv(0xa0, tlv(0x80, btid) + tlv(0x82, server))


def group_record(*slots):
    return DOMAIN + bytes([len(slots)]) + b"".join(integer(i, 4) + integer(t, 4) for i, t in slots)


class Terminal:
    def __init__(self, card):
        self.card = card

    def select_usim(self):
        self.send(bytes.fromhex("00a4040c") + lv(USIM))

    def send(self, cmd, sw=0x9000):
        data, hi, lo = self.card.transmit(list(cmd))
        if hi == 0x61:
            data += self.send(bytes([0, 0xc0, 0, 0, lo]), sw)
        else:
            assert (hi << 8 | lo) == sw, f"{cmd[:4].hex()} expected {sw:04x}, got {hi:02x}{lo:02x}"
        return bytes(data)

    def record(self, fid, index, width, expected):
        self.send(b"\x00\xa4\x00\x0c\x02" + integer(fid, 2))
        value = self.send(bytes([0, 0xb2, index, 4, width]))
        assert value == expected.ljust(width, b"\xff"), f"EF {fid:04x} record {index}"

    def boot(self, number, btid):
        challenge, response, _, _ = gba(number)
        assert self.send(bytes.fromhex("00880084") + lv(challenge) + b"\x00") == response
        self.send(bytes.fromhex("00a4000c026fd6"))
        self.send(bytes.fromhex("00d60011") + lv(lv(btid) + b"\x00"))

    def derive(self, number, server=SERVER):
        external = gba(number, server)[2]
        req = b"\xde" + lv(server + UA) + lv(IMPI)
        assert self.send(bytes.fromhex("00880084") + lv(req) + b"\x00") == b"\xdb" + lv(external)

    def exchange(self, mode, packet, expected=b"", sw=0x9000, repeat=False):
        body = tlv(0x53, bytes([mode]) + packet)
        for pos in range(0, len(body), 87):
            chunk = body[pos:pos + 87]
            status = 0x62f3 if pos + len(chunk) == len(body) else 0x63f1
            self.send(bytes([0, 0x89, 0 if pos else 0x80, 0x85]) + lv(chunk), status)
            if repeat:
                self.send(bytes.fromhex("00894085") + lv(chunk), status)
        result = tlv(0x53, b"\xdb" + expected)
        for pos in range(0, len(result), 16):
            piece = result[pos:pos + 16]
            status = sw if pos + len(piece) == len(result) else 0x62f1
            cmd = bytes([0, 0x89, 0x20 if pos else 0xa0, 0x85, len(piece)])
            reply = self.send(cmd, status)
            assert reply == (piece if sw == 0x9000 else b""), f"MBMS mode {mode}, output offset {pos}"
            if repeat and sw == 0x9000:
                assert self.send(bytes([0, 0x89, 0x60, 0x85, len(piece)]), status) == piece


def install(t):
    t.send(bytes.fromhex("00a4040c0ca0000000871004ff49ff0589"))
    t.send(bytes.fromhex("0089808503530101"), 0x9864)
    t.send(bytes.fromhex("00a4040c") + lv(USIM))
    update = service(STREAM, 1, streaming=True, receipt=True)
    t.exchange(1, update, sw=0x6985)
    t.boot(0, b"bti")
    t.derive(0)
    damaged = update[:-1] + bytes([update[-1] ^ 1])
    t.exchange(1, damaged, sw=0x9862)
    t.record(0x6fd8, 1, 96, user_id(SERVER, b"bti") + tlv(0x81, bytes(4)))
    t.exchange(1, update, verification(1), repeat=True)
    t.exchange(1, update, sw=0x9865)
    t.exchange(1, service(DOWNLOAD, 2))
    t.exchange(2, traffic(STREAM, 1, 2, True), MTK + SALT)
    t.exchange(2, traffic(DOWNLOAD, 1, 1), MTK)
    t.exchange(1, service(STREAM, 3, streaming=True, key=b"", lower=2, upper=3))
    t.exchange(1, service(OTHER, 4))
    t.exchange(1, service(0x33550001, 5), sw=0x9866)
    t.exchange(1, service(STREAM & 0xffff0000, 5))
    t.record(0x6fd7, 1, 20, group_record((STREAM, 1), (DOWNLOAD, 1)))
    t.record(0x6fd8, 1, 96, user_id(SERVER, b"bti") + tlv(0x81, integer(5, 4)))


def reopen(t):
    t.record(0x6fd7, 1, 20, group_record((STREAM, 1), (DOWNLOAD, 1)))
    t.exchange(2, traffic(STREAM, 2, 2, True), sw=0x9865)
    t.exchange(2, traffic(STREAM, 2, 4, True), sw=0x9865)
    packet = traffic(STREAM, 2, 3, True)
    t.exchange(2, packet[:-1] + bytes([packet[-1] ^ 1]), sw=0x9862)
    t.exchange(2, packet, MTK + SALT, repeat=True)
    t.exchange(1, service(THIRD, 6))
    t.exchange(2, traffic(DOWNLOAD, 2, 2), sw=0x6a88)
    t.record(0x6fd7, 1, 20, group_record((THIRD, 0), (STREAM, 2)))
    t.exchange(1, service(THIRD, 7, key=b"", lower=7, upper=2))
    t.exchange(2, traffic(THIRD, 1, 1), sw=0x6985)
    t.boot(1, b"new")
    t.derive(1)
    old = service(THIRD, 8)
    t.exchange(1, old, sw=0x9865)
    t.exchange(1, old[:-1] + bytes([old[-1] ^ 1]), sw=0x9862)
    t.record(0x6fd8, 1, 96, user_id(SERVER, b"new") + tlv(0x81, bytes(4)))
    t.exchange(1, service(THIRD, 1, btid=b"wrong"), sw=0x6a88)
    t.exchange(1, service(THIRD, 1, btid=b"new", secret=gba(1)[3]))
    for server, status in [(b"second.example", 0x9000), (b"third.example", 0x9867)]:
        t.derive(1, server)
        t.exchange(1, service(OTHER, 1, server=server, btid=b"new", secret=gba(1, server)[3]), sw=status)
    t.exchange(1, service(THIRD, 2, btid=b"new", secret=gba(1)[3]), sw=0x6985)
    t.derive(1)
    t.exchange(3, DOMAIN + integer(THIRD >> 16, 2))
    t.exchange(3, DOMAIN + integer(THIRD >> 16, 2), sw=0x6a88)
    t.exchange(4, user_id(SERVER, b"new"))
    t.exchange(4, user_id(SERVER, b"new"), sw=0x6a88)


def deleted(t):
    t.record(0x6fd7, 1, 20, b"")
    t.record(0x6fd7, 2, 20, group_record((OTHER, 0)))
    t.record(0x6fd8, 1, 96, b"")
    t.record(0x6fd8, 2, 96, user_id(b"second.example", b"new") + tlv(0x81, integer(1, 4)))
    t.record(0x6fda, 1, 100, tlv(0x80, b"third.example" + UA) + tlv(0x81, b"new"))
    t.record(0x6fda, 2, 100, b"")
    t.send(bytes.fromhex("00a4000c026fd6"))
    assert t.send(bytes.fromhex("00b0000064")) == bytes([255]) * 100
    t.exchange(2, traffic(THIRD, 1, 1), sw=0x6a88)
    t.exchange(2, traffic(OTHER, 1, 1), MTK)
    t.exchange(1, service(THIRD, 2, btid=b"new", secret=gba(1)[3]), sw=0x6985)


def suspended(card, phase):
    t = Terminal(card)
    traffic_packet = traffic(STREAM, 1, 2, True)
    request = tlv(0x53, b"\x02" + traffic_packet)
    receipt = tlv(0x53, b"\xdb" + verification(2))
    output = tlv(0x53, b"\xdb" + MTK + SALT)
    if phase == "install":
        t.select_usim()
        t.boot(0, b"bti")
        t.derive(0)
        t.exchange(1, service(STREAM, 1, streaming=True))
        assert t.send(bytes.fromhex("0070000001")) == b"\x01"
        t.send(bytes.fromhex("01a4040c") + lv(USIM))
        delivery = service(DOWNLOAD, 2, receipt=True)
        t.send(bytes.fromhex("01898085") + lv(tlv(0x53, b"\x01" + delivery)), 0x62f3)
        assert t.send(bytes.fromhex("0189a08509"), 0x62f1) == receipt[:9]
        t.send(bytes.fromhex("00898085") + lv(request[:19]), 0x63f1)
    elif phase == "resume-t0":
        t.send(bytes.fromhex("00894085") + lv(request[:19]), 0x63f1)
        t.send(bytes.fromhex("00890085") + lv(request[19:]), 0x62f3)
        assert t.send(bytes.fromhex("0089a08507"), 0x62f1) == output[:7]
        assert t.send(bytes.fromhex("0189608509"), 0x62f1) == receipt[:9]
        assert t.send(bytes.fromhex("01892085") + bytes([len(receipt) - 9])) == receipt[9:]
    else:
        assert t.send(bytes.fromhex("01896085") + bytes([len(receipt) - 9])) == receipt[9:]
        assert t.send(bytes.fromhex("0089608507"), 0x62f1) == output[:7]
        assert t.send(bytes.fromhex("00892085") + bytes([len(output) - 7])) == output[7:]
        t.exchange(2, traffic_packet, sw=0x9865)
        t.record(0x6fd7, 1, 20, group_record((DOWNLOAD, 0), (STREAM, 1)))
        t.record(0x6fd8, 1, 96, user_id(SERVER, b"bti") + tlv(0x81, integer(2, 4)))


if __name__ == "__main__":
    phase, = sys.argv[1:]
    reader, = readers()
    card = reader.createConnection()
    card.connect(CardConnection.T1_protocol if phase == "install" else CardConnection.T0_protocol)
    terminal = Terminal(card)
    try:
        terminal.select_usim()
        {"install": install, "reopen": reopen, "deleted": deleted}[phase](terminal)
    finally:
        terminal.card.disconnect()
    print(f"MBMS {phase} passed over PC/SC")
