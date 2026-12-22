#!/usr/bin/env python3
"""Independent TS 102 484 application endpoint over PC/SC."""
import hmac
import json
import os
import sys

from Cryptodome.Cipher import AES, DES, DES3
from Cryptodome.Hash import CMAC
from smartcard.CardConnection import CardConnection
from smartcard.System import readers


def tlv(tag, value):
    size = len(value)
    return bytes([tag]) + (bytes([size]) if size < 128 else bytes([0x81, size])) + value


def parse(data, tag):
    assert len(data) >= 2 and data[0] == tag
    if data[1] < 128:
        start, size = 2, data[1]
    else:
        assert data[1] == 0x81 and len(data) >= 3 and data[2] >= 128
        start, size = 3, data[2]
    assert len(data) >= start + size
    return data[start:start + size], data[start + size:]


def digest(key, data):
    return hmac.digest(key, data, "sha256")


def run(protocol, aid, msa, master, offered, selected, applet):
    reader, = [r for r in readers() if "Vesta eUICC" in str(r)]
    connection = reader.createConnection()
    connection.connect(CardConnection.T0_protocol if protocol == "T=0" else CardConnection.T1_protocol)

    def transmit(command, expected):
        data, hi, lo = connection.transmit(list(command))
        if (hi << 8 | lo) != expected:
            raise RuntimeError(f"{protocol} {command[:4].hex()} returned {hi:02x}{lo:02x}, expected {expected:04x}")
        return bytes(data)

    def manage(procedure, fields, length):
        body = tlv(0x73, fields)
        transmit(bytes([1, 0x73, procedure, 0x80, len(body)]) + body, 0x62f3)
        reply = transmit(bytes([1, 0x73, procedure, 0xa0, length]), 0x9000)
        fields, extra = parse(reply, 0x53 if procedure == 3 else 0x73)
        assert not extra
        return fields

    assert transmit(bytes.fromhex("0070000001"), 0x9000) == b"\x01"
    transmit(bytes([1, 0xa4, 4, 12, len(aid)]) + aid, 0x9000)
    def endpoint_list():
        fetch = bytes.fromhex("017300a000")
        data, hi, lo = connection.transmit(list(fetch))
        if hi == 0x6c:
            data = transmit(fetch[:-1] + bytes([lo]), 0x9000)
        else:
            assert (hi, lo) == (0x90, 0)
        fields, extra = parse(bytes(data), 0x73)
        assert not extra
        _, fields = parse(fields, 0x81)
        endpoints = []
        while fields:
            endpoint, fields = parse(fields, 0x82)
            endpoints.append(endpoint)
        assert bytes.fromhex("02013401fcffff") + aid in endpoints

    endpoint_list()
    tnonce = os.urandom(16)
    fields = manage(2, tlv(0x89, offered) + tlv(0x88, msa) + tlv(0x8a, tnonce), 60)
    suite, fields = parse(fields, 0x89)
    csa, fields = parse(fields, 0x8b)
    unonce, fields = parse(fields, 0x8c)
    proof, fields = parse(fields, 0x8f)
    assert not fields and suite == selected and len(csa) == len(unonce) == len(proof) == 16
    seed = unonce + tnonce
    t1 = digest(master, seed + b"\x01")
    t2 = digest(master, t1 + seed + b"\x02")
    k_mac, traffic = t1[:16], t1[16:] + t2[:26]

    def parity_key(packed):
        bits = "".join(f"{byte:08b}" for byte in packed)
        groups = [bits[start:start+7] for start in range(0, len(bits), 7)]
        return bytes((int(chunk, 2) << 1) | (1 - chunk.count("1") % 2) for chunk in groups)

    width = {1: 14, 2: 21, 4: 16}[suite[0]]
    if suite[0] == 4:
        cipher, enc = AES, traffic[:width]
    else:
        cipher, enc = DES3, parity_key(traffic[:width])
    mac = traffic[width:width+16] if suite[1] == 4 else parity_key(traffic[width:width+14])
    assert proof == digest(k_mac, msa + tnonce + offered + csa + unonce + suite)[:16]
    ssc = digest(k_mac, csa + unonce + suite + proof)[:16]
    size = 32
    number, = manage(3, tlv(0x89, suite) + tlv(0x8b, csa) + tlv(0x8d, ssc) + tlv(0x8e, bytes([size])), 3)
    assert not number & 63
    sw = 0x9200 | (number >> 5)
    def checksum(body):
        if suite[1] == 4:
            return CMAC.new(mac, body, ciphermod=AES).digest()[:8]
        blocks = DES.new(mac[:8], DES.MODE_CBC, bytes(8)).encrypt(body + bytes(-len(body) % 8))
        decrypted = DES.new(mac[8:], DES.MODE_ECB).decrypt(blocks[-8:])
        return DES.new(mac[:8], DES.MODE_ECB).encrypt(decrypted)
    transmit(bytes.fromhex("0184000008"), 0x6989)
    transmit(bytes.fromhex("01a4000c027fff"), 0x6989)
    def exchange(cmd, count):
        body = os.urandom(8) + count.to_bytes(8, "big") + tlv(0x82, cmd)
        body += os.urandom(-(len(body) + 8) % cipher.block_size)
        encrypted = cipher.new(enc, cipher.MODE_CBC, bytes(cipher.block_size)).encrypt(body + checksum(body))
        blob = tlv(0x81, encrypted)
        blob += bytes(-len(blob) % size)
        blocks = [blob[i:i+size] for i in range(0,len(blob),size)]
        for i, part in enumerate(blocks):
            left = len(blocks)-i-1
            block = tlv(0x80, part)
            transmit(bytes([1, 0x75, number | 4, left, len(block)]) + block, sw | int(left == 0))
        response = bytearray()
        while True:
            fetch = bytes([1, 0x75, number, 0, size+2])
            data, hi, lo = connection.transmit(list(fetch))
            assert hi == 0x92 and (lo & 0xfe) == (sw & 255)
            part, extra = parse(bytes(data), 0x80)
            assert len(part) == size and not extra
            response.extend(part)
            repeat = bytes([1, 0x75, number | 1, 0, size+2])
            assert transmit(repeat, hi << 8 | lo) == bytes(data)
            if not lo & 1:
                break
        encrypted, padding = parse(response, 0x81)
        assert not any(padding)
        clear = cipher.new(enc, cipher.MODE_CBC, bytes(cipher.block_size)).decrypt(encrypted)
        assert clear[-8:] == checksum(clear[:-8]) and clear[8:16] == (count + 1).to_bytes(8,"big")
        result, _ = parse(clear[16:-8], 0x83)
        return result
    if applet:
        transmit(bytes.fromhex("8141ff0005"), 0x6989)
        assert exchange(bytes.fromhex("8141ff0005"), 1) == bytes.fromhex("01000000019000")
        assert exchange(bytes.fromhex("0141ff0005"), 3) == bytes.fromhex("01000001019000")
        assert exchange(bytes.fromhex("1141ff0005"), 5) == bytes.fromhex("01000101019000")
    else:
        result = exchange(bytes.fromhex("0184000028"), 1)
        assert len(result) == 42 and result[-2:] == bytes.fromhex("9000")
        fid = "6f38" if aid[6] == 2 else "6f07"
        assert exchange(bytes.fromhex("01a4000c02" + fid), 3) == bytes.fromhex("9000")
        value = exchange(bytes.fromhex("01b0000001"), 5)
        assert len(value) == 3 and value[-2:] == bytes.fromhex("9000")
    # A logical channel number different from the authenticated endpoint is denied.
    assert exchange(bytes.fromhex("0084000008"), 7) == bytes.fromhex("6989")
    tag = digest(k_mac,csa)[:16]
    body = tlv(0x73,tlv(0x8b,csa + tag))
    transmit(bytes([1,0x73,4,0x80,len(body)]) + body,0x9000)
    transmit(bytes([1,0x75,number,0,size+2]),0x9863)
    connection.disconnect()

if __name__ == "__main__":
    settings = json.load(sys.stdin)
    # Also exercise preference when all suites are offered, and both mixed pairs.
    for offered, chosen in [("0707","0404"), ("0102","0102"), ("0202","0202"),
                           ("0402","0402"), ("0204","0204"), ("0104","0104")]:
        run(sys.argv[1], *(bytes.fromhex(settings[k]) for k in ("aid","msa","master")),
            bytes.fromhex(offered), bytes.fromhex(chosen), settings["applet"])
