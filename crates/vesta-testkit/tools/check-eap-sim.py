#!/usr/bin/env python3
"""Exercise RFC 4186 full authentication and fast re-authentication over Linux USB/IP.

Run with the public prepare-lab.py fixture, pySim, cryptography and system libcrypto.
"""
import argparse
import ctypes
from ctypes.util import find_library
import hashlib
import hmac
import os
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import tempfile

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from pySim.esim.saip import asn1

from lab_card import init_command

TOOLS = Path(__file__).resolve().parent
USB = runpy.run_path(str(TOOLS / 'check-annex-k-download.py'))
LINUX = runpy.run_path(str(TOOLS / 'check-linux.py'))
HEX = bytes.fromhex
USIM = HEX('a0000000871002ff49ff0589')
PERMANENT = b'1244070100000001@example.org'
PSEUDONYM = b'alias-482'
FIRST = b'fast-421@example.org'
SECOND = b'fast-422@example.org'


def profile_with_eap(package):
    """Provision one EAP-SIM client in the public TS.48 USIM directory record."""
    result = bytearray()
    added = False
    while package:
        (kind, fields), size = asn1.decode_with_length('ProfileElement', package)
        raw, package = package[:size], package[size:]
        if kind == 'mf':
            directory = fields['ef-dir']
            assert directory[1:3] == [('fillFileContent', HEX('61144f0c') + USIM + HEX('50045553494d')),
                                      ('fillFileOffset', 11)]
            record = HEX('611c4f0c') + USIM + HEX('730ca00a80011281026d34820145')
            directory[1:3] = [('fillFileContent', record), ('fillFileOffset', 3)]
            raw = asn1.encode('ProfileElement', (kind, fields))
        if kind == 'csim':
            eap = {
                'eap-header': {'mandated': None, 'identification': 30},
                'templateID': '2.23.143.1.2.12',
                'df-eap': [('fileDescriptor', {'fileID': HEX('6d34'), 'pinStatusTemplateDO': b'\x01'})],
                'ef-eapkeys': [('fileDescriptor', {'efFileSize': bytes([132])})],
                'ef-eapstatus': [],
            }
            result.extend(asn1.encode('ProfileElement', ('eap', eap)))
            added = True
        result.extend(raw)
    assert added
    return result


class Sha1Context(ctypes.Structure):
    """Public OpenSSL SHA_CTX layout from openssl/sha.h."""
    _fields_ = [('state', ctypes.c_uint32 * 5), ('bit_count', ctypes.c_uint32 * 2),
                ('data', ctypes.c_uint32 * 16), ('num', ctypes.c_uint)]


def expand(seed):
    # RFC 4186 Appendix B uses the SHA-1 compression function without message padding.
    crypto = ctypes.CDLL(find_library('crypto'))
    crypto.SHA1_Init.argtypes = [ctypes.POINTER(Sha1Context)]
    crypto.SHA1_Transform.argtypes = [ctypes.POINTER(Sha1Context), ctypes.c_char_p]
    crypto.SHA1_Transform.restype = None
    assert len(seed) == 20
    xkey = int.from_bytes(seed, 'big')
    keys = bytearray()
    for _ in range(8):
        ctx = Sha1Context()
        if crypto.SHA1_Init(ctypes.byref(ctx)) != 1:
            raise RuntimeError('SHA1_Init failed')
        crypto.SHA1_Transform(ctypes.byref(ctx), xkey.to_bytes(20, 'big') + bytes(44))
        word = struct.pack('>5I', *ctx.state)
        xkey = (1 + xkey + int.from_bytes(word, 'big')) % (1 << 160)
        keys.extend(word)
    return bytes(keys)


def attr(tag, value=b'', number=0):
    field = struct.pack('>H', number) + value + bytes(-len(value) % 4)
    return bytes([tag, (len(field) + 2) // 4]) + field


def fields(data):
    items = {}
    while data:
        tag, words = data[:2]
        size = words * 4
        assert 4 <= size <= len(data) and tag not in items
        items[tag], data = data[2:size], data[size:]
    return items


def packet(code, identifier, subtype, attrs):
    return struct.pack('>BBHBBH', code, identifier, 8 + len(attrs), 18, subtype, 0) + attrs


def signed(code, identifier, subtype, attrs, key, extra=b''):
    wire = packet(code, identifier, subtype, attrs + attr(11, bytes(16)))
    return wire[:-16] + hmac.digest(key, wire + extra, 'sha1')[:16]


def encrypted(key, inner):
    pad = -len(inner) % 16
    if pad:
        inner += attr(6, bytes(pad - 4))
    iv = os.urandom(16)
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return attr(129, iv) + attr(130, enc.update(inner) + enc.finalize())


def auth(send, wire, expected=0x9000):
    return send(HEX('00880081') + bytes([len(wire)]) + wire + bytes(1), expected)


def select_usim(send):
    send(HEX('00a4040c0c') + USIM)


def identify(send, expected):
    send(HEX('00a4000c026d34'))
    send(HEX('00a4000c024f02'))
    response = auth(send, HEX('0100000501'))
    assert response == struct.pack('>BBHB', 2, 0, 5 + len(expected), 1) + expected


def response_fields(wire, identifier, subtype):
    assert wire[:8] == packet(2, identifier, subtype, wire[8:])[:8]
    return fields(wire[8:])


def success(send, identifier, keys):
    auth(send, bytes([3, identifier, 0, 4]))
    assert send(HEX('00b0000001')) == b'\x02', 'EF.EAPSTATUS'
    send(HEX('00a4000c024f01'))
    assert send(HEX('00b0000084')) == HEX('8040') + keys[:64] + HEX('8140') + keys[64:], 'EF.EAPKEYS'


def full_auth(send):
    select_usim(send)
    rands = os.urandom(48)
    triplets = [send(HEX('008800801110') + rands[i:i + 16] + bytes(1)) for i in (0, 16, 32)]
    assert all(len(t) == 14 and t[0] == 4 and t[5] == 8 for t in triplets)
    identify(send, PERMANENT)
    start = auth(send, packet(1, 1, 10, attr(15, HEX('0001'), 2)))
    attrs = response_fields(start, 1, 10)
    assert attrs[16] == HEX('0001') and len(attrs[7]) == 18
    nonce = attrs[7][2:]
    mk = hashlib.sha1(PERMANENT + b''.join(t[6:] for t in triplets) + nonce + HEX('00010001')).digest()
    keys = expand(mk)
    names = attr(132, PSEUDONYM, len(PSEUDONYM)) + attr(133, FIRST, len(FIRST))
    result_ind = attr(135)
    challenge = signed(1, 2, 11, attr(1, rands) + encrypted(keys[:16], names) + result_ind,
                       keys[16:32], nonce)
    reply = signed(2, 2, 11, result_ind, keys[16:32], b''.join(t[1:5] for t in triplets))
    assert auth(send, challenge) == reply and auth(send, challenge) == reply
    auth(send, HEX('03020004'), 0x6200)
    notification = signed(1, 3, 12, attr(12, number=0x8000), keys[16:32])
    assert auth(send, notification) == signed(2, 3, 12, b'', keys[16:32])
    success(send, 3, keys[32:])
    return mk, keys


def reauthenticate(send, mk, keys, identity, stale=False):
    select_usim(send)
    identify(send, identity)
    nonce = os.urandom(16)
    inner = attr(19, number=1) + attr(21, nonce) + attr(133, SECOND, len(SECOND))
    request = signed(1, 1, 13, encrypted(keys[:16], inner), keys[16:32])
    reply = auth(send, request)
    attrs = response_fields(reply, 1, 13)
    assert auth(send, request) == reply, 'changed retransmission'
    # Authenticate the response in its received attribute order.
    mac = attrs[11][2:]
    assert len(mac) == 16
    mac_offset = reply.index(attr(11, mac)) + 4
    blank = reply[:mac_offset] + bytes(16) + reply[mac_offset + 16:]
    assert hmac.compare_digest(mac, hmac.digest(keys[16:32], blank + nonce, 'sha1')[:16])
    dec = Cipher(algorithms.AES(keys[:16]), modes.CBC(attrs[129][2:])).decryptor()
    out = fields(dec.update(attrs[130][2:]) + dec.finalize())
    assert out[19] == HEX('0001')
    if 6 in out:
        assert not any(out.pop(6))
    if stale:
        assert set(out) == {19, 20} and out[20] == bytes(2), 'AT_COUNTER_TOO_SMALL'
        auth(send, HEX('03010004'), 0x6200)
    else:
        assert set(out) == {19}
        seed = hashlib.sha1(identity + HEX('0001') + nonce + mk).digest()
        success(send, 1, expand(seed)[:128])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--vesta', type=Path, required=True)
    parser.add_argument('--lab', type=Path, required=True)
    args = parser.parse_args()
    assert expand(HEX('e576d5ca332e9930018bf1baee2763c795b3c712')) == HEX(
        '536e5ebc4465582aa6a8ec9986ebb62025af1942efcbf4bc72b3943421f2a974'
        '39d45aeaf4e30601983e972b6cfd46d1c363773365690d09cd44976b525f47d3'
        'a60a985e955c53b090b2e4b73719196a402542968fd14a888f46b9a7886e4488'
        '5949eab0fff69d52315c6c634fd14a7f0d52023d56f79698fa6596abeed4f93f'
        'bb48eb534d985414ceed0d9a8ed33c387c9dfdab92ffbdf240fcecf65a2c93b9'), 'RFC 4186 A.5'
    with tempfile.TemporaryDirectory(prefix='vesta-eap-sim-') as tmp:
        work = Path(tmp)
        db, profile = work / 'card.db', work / 'eap.der'
        profile.write_bytes(profile_with_eap((args.lab / 'smdpp-data/upp/VESTA.der').read_bytes()))
        identity_dir = shutil.copytree(args.lab / 'identity', work / 'identity')
        binding = identity_dir / 'eap-sim.tsv'
        binding.touch(mode=0o600)
        binding.write_text(f'89000123456789012341\t{USIM.hex()}\t6d34\t81\t{PERMANENT.decode()}\n')
        subprocess.run(init_command(args.vesta, db, LINUX['EID'], '--factory-test-profile', profile), check=True)

        def reader():
            return USB['card_reader'](args.vesta, db, work, LINUX)

        with reader() as send:
            send(HEX('80aa000005a903830107'))
            assert send(HEX('0070000001')) == b'\x01'
            send(HEX('01a4040c10a0000005591010ffffffff8900000100'))
            enable = HEX('81e2910014bf3111a00c5a0a9800103254769810321481010000')
            assert send(enable) == HEX('bf3103800100')
        with reader() as send:
            mk, keys = full_auth(send)
        with reader() as send:
            reauthenticate(send, mk, keys, FIRST)
        with reader() as send:
            reauthenticate(send, mk, keys, SECOND, stale=True)
        with reader() as send:
            select_usim(send)
            identify(send, PSEUDONYM + b'@example.org')
            start = auth(send, packet(1, 1, 10, attr(15, HEX('0001'), 2) + attr(17)))
            value = response_fields(start, 1, 10)[14]
            expected = PSEUDONYM + b'@example.org'
            assert value == attr(14, expected, len(expected))[2:]
    print('EAP-SIM over USB/IP passed full authentication, protected success, persistent identities, '
          'fast re-authentication, key export, retransmission and stale-counter handling.')


if __name__ == '__main__':
    main()
