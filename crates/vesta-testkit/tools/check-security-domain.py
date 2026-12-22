#!/usr/bin/env python3
"""Read the controlled-domain SSD registry over PC/SC with pySim's SCP03 client."""
import argparse
from hashlib import sha1, sha256, sha384, sha512
import subprocess

from dap_curves import CURVES
import logging
import os
from pathlib import Path

from osmocom.tlv import bertlv_parse_one_rawtag, bertlv_encode_len

from pySim.global_platform import GpCardKeyset, compute_kcv_aes
from pySim.global_platform.scp import SCP03, pad80
from smartcard.CardConnection import CardConnection
from smartcard.System import readers


INSTALL_PROFILE_METADATA = bytes.fromhex('80e6200016000010a0000005591010ffffffff8900000f0000000000')


def load_block(package, fixture):
    path = Path(__file__).resolve().parents[1] / "fixtures/javacard" / (fixture + ".der")
    tag, _, application, rest = bertlv_parse_one_rawtag(path.read_bytes())
    if tag != 0xa8 or rest:
        raise ValueError("expected a single PE-Application")
    return application_load_block(package, application)


def application_load_block(package, application):
    tag, _, _, fields = bertlv_parse_one_rawtag(application)
    load_tag, _, load, _ = bertlv_parse_one_rawtag(fields)
    aid_tag, _, aid, fields = bertlv_parse_one_rawtag(load)
    block_tag, _, block, rest = bertlv_parse_one_rawtag(fields)
    if (tag, load_tag, aid_tag, aid, block_tag, rest) != (0xa0, 0xa1, 0x4f, package, 0xc4, b""):
        raise ValueError("unexpected load package")
    return bytes([0xc4]) + bertlv_encode_len(len(block)) + block


def parameter_signature(algorithm, data):
    from cryptography.hazmat.primitives.cmac import CMAC
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES

    key = bytes(range(24))
    if algorithm == "aes":
        mac = CMAC(algorithms.AES(key))
        mac.update(data)
        return mac.finalize()[:4]
    encryptor = Cipher(TripleDES(key), modes.CBC(bytes(8))).encryptor()
    padded = data + bytes([0x80]) + bytes((-len(data) - 1) % 8)
    return (encryptor.update(padded) + encryptor.finalize())[-8:]


def signed_load_block(algorithm, owner, block, signing_key=None):
    from Cryptodome.Cipher import AES, DES
    from Cryptodome.Hash import CMAC

    cap = bertlv_parse_one_rawtag(block)[2]
    if algorithm == "aes":
        digest = sha512(cap).digest()
        signature = CMAC.new(bytes(range(32)), digest, ciphermod=AES).digest()
    elif algorithm in CURVES:
        from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
        curve = CURVES[algorithm]
        hash_fn = sha256 if curve.bits == 256 else sha384 if curve.bits == 384 else sha512
        digest = hash_fn(cap).digest()
        der = subprocess.check_output(["openssl", "dgst", "-" + hash_fn().name,
                                       "-sign", signing_key], input=digest)
        width = (curve.bits + 7) // 8
        r, s = decode_dss_signature(der)
        signature = r.to_bytes(width, "big") + s.to_bytes(width, "big")
    elif algorithm in ("rsa1024", "rsa2048"):
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding
        key = serialization.load_pem_private_key(signing_key.read_bytes(), password=None)
        digest = sha256(cap).digest()
        if algorithm == "rsa1024":
            signature = key.sign(digest, padding.PKCS1v15(), hashes.SHA1())
        else:
            scheme = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
            signature = key.sign(digest, scheme, hashes.SHA256())
    else:
        digest = sha1(cap).digest()
        padded = digest + bytes([0x80]) + bytes((-len(digest) - 1) % 8)
        first = bytes(range(8))
        final = DES.new(first, DES.MODE_CBC, iv=bytes(8)).encrypt(padded)[-8:]
        final = DES.new(bytes(range(8, 16)), DES.MODE_ECB).decrypt(final)
        signature = DES.new(first, DES.MODE_ECB).encrypt(final)
    dap = bytes([0x4f, len(owner)]) + owner + bytes([0xc3]) + bertlv_encode_len(len(signature)) + signature
    blocks = bytes([0xe2]) + bertlv_encode_len(len(dap)) + dap
    if algorithm == "aes":
        other = owner[:-1] + bytes([0xd1])
        tag = CMAC.new(bytes(range(64, 80)), digest, ciphermod=AES).digest()
        second = bytes([0x4f, len(other)]) + other + bytes([0xc3, len(tag)]) + tag
        blocks += bytes([0xe2, len(second)]) + second
    return digest, blocks + block


def ciphered_load_block(algorithm, block, explicit_iv=True):
    from Cryptodome.Cipher import AES, DES3

    data = bertlv_parse_one_rawtag(block)[2]
    cipher, width = (AES, 24) if algorithm == "aes" else (DES3, 16)
    iv = os.urandom(cipher.block_size) if explicit_iv else bytes(cipher.block_size)
    padded = data + bytes([0x80]) + bytes((-len(data) - 1) % cipher.block_size)
    encrypted = cipher.new(bytes(range(32, 32 + width)), cipher.MODE_CBC, iv=iv).encrypt(padded)
    return ((bytes([0xd3, len(iv)]) + iv if explicit_iv else b"")
            + bytes([0xd4]) + bertlv_encode_len(len(encrypted)) + encrypted)


def chained_confirmation(send, client, ins, p1, p2, data, expected_response=bytes(1), expected_status=0x9000):
    # GP 11.1.5.1 protects the complete command, then splits its data field.
    protected_size = (len(data) // 16 + 1) * 16 if client.do_cenc and data else len(data)
    if protected_size + client.mac_len > 255:
        # pySim's APDU wrapper only encodes one-byte Lc. Use the same
        # authenticated session for the encrypted extended INSTALL fixture.
        if ins not in (0xe4, 0xe6) or not client.do_cmac:
            raise ValueError("expected a protected long management command")
        header = bytes([0x84, ins, p1, p2])
        secured_data = client.sk._encrypt(pad80(data, 16)) if client.do_cenc else data
        lc = (len(secured_data) + client.mac_len).to_bytes(3, "big")
        body = secured_data + client.sk.calc_cmac(header + lc + secured_data)[:client.mac_len]
    else:
        wrapped = client.wrap_cmd_apdu(bytes([0x80, ins, p1, p2]) + bytes([len(data)]) + data + bytes(1))
        header = wrapped[:4]
        body = wrapped[5:5 + wrapped[4]]
    # Keep the first byte and the final two MAC bytes on separate APDUs.
    offsets = [0, *range(1, len(body) - 2, 255), len(body) - 2]
    for start, end in zip(offsets, offsets[1:]):
        part = body[start:end]
        fragment = header[:2] + bytes([p1 | 0x80, p2]) + bytes([len(part)]) + part
        if send(fragment):
            raise ValueError(f"intermediate {ins:02x} returned response data")
    result = send(header + bytes([2]) + body[-2:] + bytes(1), expected_status)
    if expected_response is not None and result != expected_response:
        raise ValueError(f"missing final {ins:02x} confirmation")
    return result


def card_resources(send, client):
    command = bytes.fromhex("80caff2100")
    tag, _, data, rest = bertlv_parse_one_rawtag(send(client.wrap_cmd_apdu(command)))
    if tag != 0xff21 or rest:
        raise ValueError("invalid Extended Card Resources template")
    values = []
    for wanted in (0x81, 0x82, 0x83):
        tag, _, value, data = bertlv_parse_one_rawtag(data)
        if tag != wanted or not value:
            raise ValueError("invalid Extended Card Resources field")
        values.append(int.from_bytes(value, "big"))
    if data:
        raise ValueError("trailing Extended Card Resources fields")
    return values


class TransferClient:
    def __init__(self, send):
        self.send = send

    @staticmethod
    def lv(data):
        return bytes([len(data)]) + data

    def session(self, aid, version, width):
        self.send(bytes.fromhex("00a4040c") + self.lv(aid))
        scp = SCP03(card_keys=GpCardKeyset(version, *fixture_keys(width)))
        scp.parse_init_update_resp(self.send(scp.gen_init_update_apdu(os.urandom(8))))
        self.send(scp.gen_ext_auth_apdu(3))
        return scp

    def command(self, scp, ins, p1, p2, data, sw=0x9000):
        return self.send(scp.wrap_cmd_apdu(bytes([0x80, ins, p1, p2]) + self.lv(data) + bytes(1)), sw)

    def check_owner(self, scp, kind, aid, owner):
        query = bytes([0x4f]) + self.lv(aid) + bytes.fromhex("5c01cc")
        result = self.command(scp, 0xf2, kind, 2, query)
        if result != bytes([0xe3]) + self.lv(bytes([0xcc]) + self.lv(owner)):
            raise ValueError(f"unexpected owner for {aid.hex()}: {result.hex()}")

    def move(self, scp, target, aid, sw=0x9000, operation=0x10):
        body = self.lv(target) + bytes(1) + self.lv(aid) + bytes(3)
        self.command(scp, 0xe6, operation, 0, body, sw)


def check_online_personalization(send, phase):
    manager = TransferClient(send)
    lv = manager.lv
    owner = bytes.fromhex("f056455354d0")
    package = bytes.fromhex("f0564553da")
    module = package + bytes([1])
    instance = module + bytes([2])
    scp = manager.session(owner, 0x30, 16)
    start = bytes(2) + lv(instance) + bytes(3)

    def store(raw, status=0x9000):
        return send(scp.wrap_cmd_apdu(raw), status)

    first = bytes.fromhex("80e20100020a1400")
    last = bytes.fromhex("80e2810101a500")
    # GpPersonalization counts every byte of the complete clear APDU.
    def updated(state, raw):
        return (2 * state + len(raw) + sum(raw)) % 256

    after_first = updated(0, first)
    restarted = updated(after_first, first)
    after_last = updated(restarted, last)
    case_three = bytes.fromhex("80e280000111")
    final_state = updated(after_last, case_three)
    if phase == "install":
        block = load_block(package, "gp-personalization")
        digest = sha256(bertlv_parse_one_rawtag(block)[2]).digest()
        manager.command(scp, 0xe6, 2, 0, lv(package) + lv(owner) + lv(digest) + bytes(2))
        for n, offset in enumerate(range(0, len(block), 192)):
            part = block[offset:offset + 192]
            manager.command(scp, 0xe8, 0x80 if offset + len(part) == len(block) else 0, n, part)
        manager.command(scp, 0xe6, 12, 0, lv(package) + lv(module) + lv(instance) +
                        lv(bytes(1)) + lv(bytes.fromhex("c900")) + bytes(1))
        manager.command(scp, 0xe6, 0x20, 0, start)
        store(last, 0x6a86)  # P2 starts at zero.
        opened = send(bytes.fromhex("0070000001"))[0]
        send(bytes([opened, 0xa4, 4, 12]) + lv(instance))
        manager.command(scp, 0xe6, 0x20, 0, start)
        store(first, 0x6985)  # The non-MultiSelectable applet is already active.
        send(bytes([0, 0x70, 0x80, opened]))
        manager.command(scp, 0xe6, 0x20, 0, start)
        assert store(first) == bytes([after_first])
        store(first, 0x6a86)  # Unexpected non-final P2 resets the block counter.
        assert store(first) == bytes([restarted])
        assert store(last) == bytes([after_last])
        store(last, 0x6985)
        manager.command(scp, 0xe6, 0x20, 0, start)
        store(case_three, 0x6a86)  # The callback returned data for ISO case 3.
    send(bytes.fromhex("00a4040c") + lv(instance))
    assert send(bytes.fromhex("8040000001")) == bytes([final_state])
    if phase == "reopen":
        scp = manager.session(owner, 0x30, 16)
        manager.command(scp, 0xe6, 0x20, 0, start)
        single = bytes.fromhex("80e28100012100")
        assert store(single) == bytes([updated(final_state, single)])
    print(f"Verified online GP personalization blocks and applet state {final_state:02x} ({phase})")


def check_delegated(send, scheme, phase, signing_key):
    from Cryptodome.Cipher import AES, DES
    from Cryptodome.Hash import CMAC

    def retail_mac(key, body):
        body += bytes([0x80]) + bytes((-len(body) - 1) % 8)
        state = DES.new(key[:8], DES.MODE_CBC, iv=bytes(8)).encrypt(body)[-8:]
        state = DES.new(key[8:], DES.MODE_ECB).decrypt(state)
        return DES.new(key[:8], DES.MODE_ECB).encrypt(state)

    trust = bytes.fromhex("f056455354d0")
    owner = bytes.fromhex("f056455354d1")
    package = bytes.fromhex("f056455354")
    module = package + bytes([1])
    instance = module + bytes([1])
    unique = bytes.fromhex("123456414243")
    token_id = b"DM"
    manager = TransferClient(send)
    lv = manager.lv

    def get_counter():
        send(bytes.fromhex("00a4040c") + lv(trust))
        value = send(bytes.fromhex("80ca00c200"))
        if len(value) != 4 or value[:2] != bytes.fromhex("c202"):
            raise ValueError("invalid GP confirmation counter")
        return int.from_bytes(value[2:], "big")

    def symmetric_mac(key, message):
        if scheme == "aes":
            return CMAC.new(key, message, ciphermod=AES).digest()
        return retail_mac(key, message)

    def signed_command(ins, p1, p2, fields, status=0x9000):
        # GP Appendix C.4 signs the unsegmented body length in one or three octets.
        encoded_length = len(fields).to_bytes(1 if len(fields) <= 255 else 3, "big")
        message = bytes([p1, p2]) + encoded_length + fields
        if scheme in ("tdes", "aes"):
            signature = symmetric_mac(bytes(range(16)), message)
        else:
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import ec, padding, utils
            key = serialization.load_pem_private_key(signing_key.read_bytes(), password=None)
            if scheme == "rsa1024":
                signature = key.sign(message, padding.PKCS1v15(), hashes.SHA1())
            elif scheme == "rsa2048":
                signature = key.sign(message, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
            else:
                r, s = utils.decode_dss_signature(key.sign(message, ec.ECDSA(hashes.SHA256())))
                signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        body = fields + (bytes([0x9e]) if ins == 0xe4 else b"") + bertlv_encode_len(len(signature)) + signature
        return chained_confirmation(send, client, ins, p1, p2, body, expected_response=None, expected_status=status)

    def check_receipt(result, counter, context, identifier=None):
        confirmation = bytes([2]) + counter.to_bytes(2, "big") + lv(unique)
        if identifier is not None:
            confirmation += lv(identifier)
        expected = symmetric_mac(bytes(range(32, 48)), confirmation + context)
        confirmed = lv(expected) + confirmation
        if result != bertlv_encode_len(len(confirmed)) + confirmed:
            raise ValueError("incorrect delegated management receipt or confirmation data")

    counter = get_counter()
    client = manager.session(owner, 0x30, 16)
    if phase == "install":
        assert counter == 0
        block = load_block(package, "echo")
        digest = sha256(bertlv_parse_one_rawtag(block)[2]).digest()
        request = lv(package) + lv(owner) + lv(digest) + lv(b"")
        manager.command(client, 0xe6, 2, 0, request + lv(bytes(8)), 0x6982)
        assert signed_command(0xe6, 2, 0, request) == bytes(1)
        for index, offset in enumerate(range(0, len(block), 176)):
            chunk = block[offset:offset + 176]
            last = offset + len(chunk) == len(block)
            response = manager.command(client, 0xe8, 0x80 if last else 0, index, chunk)
            if last:
                check_receipt(response, 0, lv(package) + lv(owner))
            else:
                assert response == bytes(1)
        request = lv(package) + lv(module) + lv(instance) + lv(bytes(1)) + lv(bytes.fromhex("c900"))
        result = signed_command(0xe6, 12, 0, request)
        check_receipt(result, 1, lv(package) + lv(instance))
        manager.check_owner(client, 0x40, instance, owner)
        assert get_counter() == 2
    else:
        assert counter == 2
        manager.check_owner(client, 0x40, instance, owner)
        target = bytes([0x4f]) + lv(package)
        manager.command(client, 0xe4, 0, 0x80, target, 0x6982)
        reference = bytes.fromhex("42031234564503414243")
        if scheme == "aes":
            # The long identifier also makes the outer confirmation use BER long form.
            token_id = bytes(range(128))
            provider = bytes(103)
            reference += bytes.fromhex("5f20") + lv(provider)
        reference += bytes([0x93]) + bertlv_encode_len(len(token_id)) + token_id
        request = target + bytes([0xb6]) + bertlv_encode_len(len(reference)) + reference
        if scheme == "aes":
            if len(request) != 257:
                raise ValueError("unexpected extended signed DELETE size")
        if phase == "rollback":
            assert signed_command(0xe4, 0, 0x80, request, 0x6581) == b""
            print("Confirmed failed GP counter write reports 6581")
            return
        result = signed_command(0xe4, 0, 0x80, request)
        check_receipt(result, 2, lv(package), token_id)
        manager.command(client, 0xf2, 0x20, 2, target + bytes.fromhex("5c014f"), 0x6a88)
        assert get_counter() == 3
    print(f"Verified delegated {scheme} {phase} via SCP03, GP confirmations and GET DATA C2")


def check_ara_transfer(send, phase):
    client = TransferClient(send)
    source = bytes.fromhex("f056455354d0")
    dest = bytes.fromhex("f056455354d1")
    direct = bytes.fromhex("f056455354ce")
    remote = bytes.fromhex("f056455354cd")
    policy = (Path(__file__).resolve().parents[1] / "fixtures/ara-client-policy.ber").read_bytes()
    read = bytes.fromhex("f300")

    def begin(scp, aid, sw=0x9000):
        client.command(scp, 0xe6, 0x20, 0, bytes(2) + client.lv(aid) + bytes(3), sw)

    if phase == "direct":
        old = client.session(source, 0x30, 16)
        client.check_owner(old, 0x40, direct, source)
        ch, = send(bytes.fromhex("0070000001"))
        send(bytes([ch, 0xa4, 4, 12]) + client.lv(direct))
        client.move(old, dest, direct, 0x6985)
        send(bytes([0, 0x70, 0x80, ch]))
        begin(old, direct)
        client.move(old, dest, direct)
        client.command(old, 0xe2, 0x91, 0, read, 0x6985)
        begin(old, direct, 0x6982)
        print("Verified selected provider refusal and termination of old-owner personalization")
        return
    new = client.session(dest, 0x31, 24)
    for aid, expected in ((direct, policy), (remote, bytes.fromhex("ff4000"))):
        client.check_owner(new, 0x40, aid, dest)
        begin(new, aid)
        if client.command(new, 0xe2, 0x91, 0, read) != expected:
            raise ValueError("ARA-C policy changed during transfer")
    print(f"Verified both ARA-C owners and policies after direct and RAM transfers during {phase}")


def check_rfm_transfer(send, phase):
    client = TransferClient(send)
    source = bytes.fromhex("f056455354d0")
    dest = bytes.fromhex("f056455354d1")
    instance = source + bytes([1])
    if phase == "deleted":
        owner = client.session(dest, 0x31, 24)
        client.command(owner, 0xf2, 0x40, 2, bytes([0x4f]) + client.lv(instance), 0x6a88)
        print("Verified native RFM deletion after cold remount")
        return
    if phase in ("busy", "move"):
        owner = client.session(source, 0x30, 16)
        client.check_owner(owner, 0x40, instance, source)
        fields = client.lv(dest) + bytes(1) + client.lv(instance) + bytes.fromhex("0005ef03cf014400")
        client.command(owner, 0xe6, 0x40, 0, fields, 0x6985 if phase == "busy" else 0x9000)
        if phase == "busy":
            client.check_owner(owner, 0x40, instance, source)
            return
    owner = client.session(dest, 0x31, 24)
    client.check_owner(owner, 0x40, instance, dest)
    if phase == "delete":
        client.command(owner, 0xe4, 0, 0, bytes([0x4f]) + client.lv(instance))
    print(f"Verified native RFM registry ownership during {phase}")



def check_issuer_transfer(send, phase):
    client = TransferClient(send)
    issuer, source, dest, child = (bytes.fromhex("f056455354") + bytes([i]) for i in range(0xd0, 0xd4))
    app = bytes.fromhex("f0564553540101")
    cap = app[:-2]
    if phase == "install":
        send(bytes.fromhex("00a4040c") + client.lv(app))
        send(bytes.fromhex("80445a00"))
        root = client.session(issuer, 0x30, 16)
        client.move(root, dest, cap, 0x6985)  # source 87 permits only instances
        client.move(root, child, app, 0x6985)  # target 82 permits only its own hierarchy
        client.check_owner(root, 0x40, app, source)
        client.check_owner(root, 0x20, cap, source)
        # The issuer can perform a joint registry update on a descendant's instance.
        client.move(root, dest, app, operation=0x40)
        # Registry updates require ancestry even when both domains permit extradition.
        client.move(root, source, app, 0x6985, operation=0x40)
        client.move(root, source, app)
        client.move(root, dest, app)
        owner = client.session(source, 0x31, 24)
        client.move(owner, child, cap, 0x6985)
        client.move(owner, dest, cap)  # destination grants all AM requesters for files
        owner = client.session(dest, 0x31, 24)
        client.move(owner, child, cap)  # target is in the requester's own hierarchy
        owner = client.session(child, 0x31, 24)
        client.move(owner, dest, cap)
    recipient = client.session(dest, 0x31, 24)
    if phase == "deleted":
        for kind, aid in ((0x20, cap), (0x40, app)):
            client.command(recipient, 0xf2, kind, 2, bytes([0x4f]) + client.lv(aid), 0x6a88)
        send(bytes.fromhex("00a4040c") + client.lv(app), 0x6a82)
        print("Verified deletion after repeated ownership transfers and cold remount")
        return
    client.check_owner(recipient, 0x40, app, dest)
    client.check_owner(recipient, 0x20, cap, dest)
    send(bytes.fromhex("00a4040c") + client.lv(app))
    if send(bytes.fromhex("8045000001")) != bytes([0x5a]):
        raise ValueError("transferred instance lost its field")
    if phase == "reopen":
        recipient = client.session(dest, 0x31, 24)
        client.command(recipient, 0xe4, 0, 0x80, bytes([0x4f]) + client.lv(cap))
    print(f"Verified third-party extradition policies and instance data during {phase}")


def check_extradition(send, phase, registry_update):
    parent = bytes.fromhex("f056455354d0")
    child = bytes.fromhex("f056455354d1")
    app = bytes.fromhex("f0564553540101")
    package = app[:-2]

    client = TransferClient(send)
    lv, session, command, check_owner = client.lv, client.session, client.command, client.check_owner

    if phase == "deleted":
        recipient = session(child, 0x31, 24)
        for kind, aid in ((0x20, package), (0x40, app)):
            command(recipient, 0xf2, kind, 2, bytes([0x4f]) + lv(aid), 0x6a88)
        send(bytes.fromhex("00a4040c") + lv(app), 0x6a82)
        print("Verified CAP and instance deletion after a second cold remount")
        return

    if phase == "install":
        send(bytes.fromhex("00a4040c") + lv(app))
        send(bytes.fromhex("80445a00"))
    actor = session(parent, 0x30, 16)
    request = lv(child) + bytes(1) + lv(app) + bytes(3)
    operation = 0x40 if registry_update else 0x10
    if registry_update:
        request = request[:-2] + lv(bytes.fromhex("ef03cf0141")) + bytes(1)
    if phase == "install":
        check_owner(actor, 0x40, app, parent)
        closed_child = bytes.fromhex("f056455354d3")
        command(actor, 0xe6, operation, 0, lv(closed_child) + request[1 + len(child):], 0x6985)
        command(actor, 0xe6, 0x10, 0, lv(closed_child) + bytes(1) + lv(package) + bytes(3), 0x6985)
        check_owner(actor, 0x40, app, parent)
        check_owner(actor, 0x20, package, parent)
        restrict = bytes(2) + lv(child) + bytes.fromhex("0005ef03d901")
        command(actor, 0xe6, 0x40, 0, restrict + bytes([0x10, 0]))
        command(actor, 0xe6, operation, 0, request, 0x6985)
        check_owner(actor, 0x40, app, parent)
        command(actor, 0xe6, 0x40, 0, restrict + bytes(2))
        command(actor, 0xe6, operation, 0, request[:-1] + lv(b"token"), 0x6a80)
        if registry_update:
            command(actor, 0xe6, operation, 0, request[:-2] + bytes([0x40, 0]), 0x6a81)
            check_owner(actor, 0x40, app, parent)
        if command(actor, 0xe6, operation, 0, request) != bytes(1):
            raise ValueError("missing extradition confirmation")
        check_owner(actor, 0x20, package, parent)
        check_owner(actor, 0x40, app, child)
        move_load = lv(child) + bytes(1) + lv(package) + bytes(3)
        command(actor, 0xe6, 0x10, 0, move_load)
    command(actor, 0xe6, operation, 0, request, 0x6982)
    recipient = session(child, 0x31, 24)
    check_owner(recipient, 0x40, app, child)
    if registry_update:
        if send(bytes.fromhex("0070000001")) != bytes([1]) or send(bytes.fromhex("8145000001")) != bytes([0x5a]):
            raise ValueError("implicit channel did not reopen the extradited applet with its stored field")
        send(bytes.fromhex("00708001"))
    send(bytes.fromhex("00a4040c") + lv(app))
    if send(bytes.fromhex("8045000001")) != bytes([0x5a]):
        raise ValueError("extradition changed the applet field")
    recipient = session(child, 0x31, 24)
    check_owner(recipient, 0x20, package, child)
    if phase == "reopen":
        command(recipient, 0xe4, 0, 0x80, bytes([0x4f]) + lv(package))
    print(f"Verified independent applet and CAP extradition and applet selection during {phase}")


def check_cross_load(send, phase):
    parent = bytes.fromhex("f056455354d0")
    child = bytes.fromhex("f056455354d2")
    package = bytes.fromhex("f056455354")

    def lv(value):
        return bytes([len(value)]) + value

    def session(domain):
        send(bytes.fromhex("00a4040c") + lv(domain))
        scp = SCP03(card_keys=GpCardKeyset(0x30, *fixture_keys(16)))
        scp.parse_init_update_resp(send(scp.gen_init_update_apdu(os.urandom(8))))
        send(scp.gen_ext_auth_apdu(3))
        return scp

    def command(scp, ins, p1, p2, payload, sw=0x9000):
        return send(scp.wrap_cmd_apdu(bytes([0x80, ins, p1, p2]) + lv(payload) + bytes(1)), sw)

    if phase == "install":
        scp = session(parent)
        clear = load_block(package, "echo")
        digest, signed = signed_load_block("tdes", child, clear)
        dap = signed[:-len(clear)]
        encrypted = ciphered_load_block("tdes", clear)
        install = lv(package) + lv(child) + lv(digest) + bytes(2)

        sibling = bytes.fromhex("f056455354d3")
        command(scp, 0xe6, 2, 0, lv(package) + lv(sibling) + lv(digest) + bytes(2), 0x6985)

        def load(payload, sw):
            assert command(scp, 0xe6, 2, 0, install) == bytes(1)
            for i, offset in enumerate(range(0, len(payload), 192)):
                chunk = payload[offset:offset + 192]
                last = offset + len(chunk) == len(payload)
                reply = command(scp, 0xe8, 0x80 if last else 0, i, chunk, sw if last else 0x9000)
                assert reply == (b"" if last and sw != 0x9000 else bytes(1))

        load(encrypted, 0x6982)
        load(dap + clear, 0x6a80)
        load(dap + encrypted, 0x9000)

    scp = session(child)
    query = bytes([0x4f]) + lv(package) + bytes.fromhex("5c01cc")
    registry = command(scp, 0xf2, 0x20, 2, query)
    assert registry == bytes.fromhex("e308cc06") + child, registry.hex()
    # The child cannot use the implicit-extradition path to load into its parent.
    command(scp, 0xe6, 2, 0, lv(package[:-1] + bytes([0x55])) + lv(parent) + bytes(3), 0x6985)
    print(f"Verified implicit extradition to the personalized child and destination registry during {phase}")


def check_dynamic(send, client, phase, channel, fixture, dap, load_dap, ciphered_load, signing_key):
    package = bytes.fromhex("f056455354")
    module = package + bytes([1])
    instance = module + bytes([1])
    second = module + bytes([2])
    provider = bytes.fromhex("5f2003565354")
    app_provider = bytes.fromhex("5f2003415050")
    second_provider = bytes.fromhex("5f200453454c32")
    owner = bytes.fromhex("f056455354d0")

    def lv(data):
        return bytes([len(data)]) + data

    def protected(ins, p1, p2, data, expected=0x9000):
        command = bytes([0x80, ins, p1, p2]) + lv(data) + bytes([0])
        return send(client.wrap_cmd_apdu(command), expected)

    def confirmation(ins, p1, p2, data):
        if protected(ins, p1, p2, data) != bytes([0]):
            raise ValueError(f"unexpected GP confirmation for {ins:02x}/{p1:02x}")

    def install_request(aid, params, module_aid=module):
        return (lv(package) + lv(module_aid) + lv(aid)
                + lv(bytes([0])) + lv(params) + bytes([0]))

    def registry(subset, aid, expected_tags, expected=None, *, criteria=b""):
        query = bytes([0x4f]) + lv(aid) + criteria + bytes([0x5c]) + lv(expected_tags)
        response = protected(0xf2, subset, 2, query, 0x6a88 if expected is None else 0x9000)
        if expected is not None and response != bytes([0xe3]) + bertlv_encode_len(len(expected)) + expected:
            raise ValueError(f"unexpected registry data for {aid.hex()}: {response.hex()}")

    if fixture == "file-view":
        select_mf = bytes([channel]) + bytes.fromhex("a40004023f0000")
        read_scratch = bytes([channel]) + bytes.fromhex("b0000008")
        initial_scratch = bytes.fromhex("0001020304050607")
        installed_scratch = bytes.fromhex("0001510304050607")
        disabled_mf = send(select_mf)
        send(bytes([channel]) + bytes.fromhex("2800010830303030ffffffff"))
        enabled_mf = send(select_mf)
        if enabled_mf == disabled_mf or not enabled_mf.startswith(b"\x62"):
            raise ValueError("enabling PIN1 did not update the MF FCP")
        send(bytes([channel]) + bytes.fromhex("a4000c022f31"))
        if phase == "install" and send(read_scratch) != initial_scratch:
            raise ValueError("unexpected initial EF 2F31 contents")

    if phase == "install":
        count, nvm, ram = card_resources(send, client)
        # Authorized Management alone cannot impose irreversible OPEN restrictions.
        protected(0xe6, 0x40, 0, bytes.fromhex("0000000005ef03d9014000"), 0x6982)
        registry(0x20, package, bytes([0x4f]))
        registry(0x40, instance, bytes([0x4f]))
        block = load_block(package, fixture)
        digest = sha256(bertlv_parse_one_rawtag(block)[2]).digest()
        if load_dap:
            digest, block = signed_load_block(load_dap, owner, block, signing_key)
        if ciphered_load:
            clear = load_block(package, fixture)
            headers = block[:-len(clear)]
            encoded = ciphered_load_block(load_dap, clear, explicit_iv=load_dap == "aes")
            block = headers + encoded
        def memory_field(tag, size):
            width = 2 if size < 32768 else 4
            return bytes([tag, width]) + size.to_bytes(width, "big")

        def load_request(code, volatile, persistent, provider_field=provider):
            fields = memory_field(0xc6, code) + memory_field(0xc7, volatile) + memory_field(0xc8, persistent)
            system = bytes([0xef]) + lv(fields) + bytes([0xb6]) + bertlv_encode_len(len(provider_field)) + provider_field
            return lv(package) + lv(owner) + lv(digest) + bertlv_encode_len(len(system)) + system + bytes(1)

        # The host uses a common non-volatile pool for code and data.
        protected(0xe6, 2, 0, load_request(nvm, ram, 1), 0x6a84)
        protected(0xe6, 2, 0, load_request(1, ram + 1, 1), 0x6a84)
        request = load_request(nvm - 1, ram, 1)
        chained_confirmation(send, client, 0xe6, 0x02, 0, request)
        protected(0xe8, 0, 1, block[:192], 0x6a80)
        protected(0xe8, 0, 0, block[:192], 0x6985)
        registry(0x20, package, bytes([0x4f]))
        def load_package(parameters=request, payload=block, final_status=0x9000):
            chained_confirmation(send, client, 0xe6, 0x02, 0, parameters)
            for index, offset in enumerate(range(0, len(payload), 192)):
                chunk = payload[offset:offset + 192]
                last = offset + len(chunk) == len(payload)
                if last and final_status != 0x9000:
                    protected(0xe8, 0x80, index, chunk, final_status)
                else:
                    confirmation(0xe8, 0x80 if last else 0, index, chunk)

        if ciphered_load:
            load_package(payload=headers + clear, final_status=0x6a80)
            if load_dap == "aes":
                load_package(payload=headers + bertlv_parse_one_rawtag(encoded)[3], final_status=0x6982)
            else:
                load_package(payload=headers + ciphered_load_block(load_dap, clear))
                confirmation(0xe4, 0, 0, bytes([0x4f]) + lv(package))
            changed = bytearray(encoded)
            changed[-32] ^= 1
            load_package(payload=headers + changed, final_status=0x6982)
            registry(0x20, package, bytes([0x4f]))
            print(f"Verified {load_dap} ciphered LOAD policy and digest before publication")

        if load_dap:
            _, _, _, remaining = bertlv_parse_one_rawtag(block)
            bare = remaining
            if load_dap == "aes":
                _, _, _, bare = bertlv_parse_one_rawtag(remaining)
                # Both the owner and an independent mandated domain must verify.
                load_package(payload=block[:len(block) - len(remaining)] + bare, final_status=0x6982)
                load_package(payload=remaining, final_status=0x6982)
            load_package(payload=bare, final_status=0x6982)
            invalid = bytearray(block)
            invalid[len(block) - len(bare) - 1] ^= 1
            load_package(payload=bytes(invalid), final_status=0x6982)
            registry(0x20, package, bytes([0x4f]))
            print(f"Verified missing and invalid {load_dap} Load File DAP rejection before registration")

        if fixture == "echo" and not dap:
            provider_id = bytes(range(215))
            long_provider = bytes.fromhex("5f20") + bertlv_encode_len(len(provider_id)) + provider_id
            load_package(load_request(nvm - 1, ram, 1, long_provider))
            registry(0x20, package, bytes.fromhex("5f20"), long_provider)
            print("Verified encrypted extended-length chained INSTALL and loaded package provider")
        else:
            load_package()
        delete_aid = bytes([0x4f]) + lv(package)
        chained_confirmation(send, client, 0xe4, 0, 0, delete_aid)
        registry(0x20, package, bytes([0x4f]))
        protected(0xe4, 0, 0, delete_aid, 0x6a88)
        if card_resources(send, client) != [count, nvm, ram]:
            raise ValueError("DELETE did not release the dynamic package's NVM")
        load_package()
        if fixture == "echo" and not dap:
            for aid in (instance, second):
                confirmation(0xe6, 0x0c, 0, install_request(aid, bytes.fromhex("c900")))
            send(bytes([channel, 0xa4, 4, 0x0c]) + lv(second))
            occupied = card_resources(send, client)
            protected(0xe4, 0, 0x80, delete_aid, 0x6985)
            if card_resources(send, client) != occupied:
                raise ValueError("rejected related-object DELETE changed card resources")
            for aid in (instance, second):
                registry(0x40, aid, bytes([0x4f]), bytes([0x4f]) + lv(aid))
            send(bytes([channel, 0xa4, 4, 0x0c]) + lv(owner))
            chained_confirmation(send, client, 0xe4, 0, 0x80, delete_aid)
            for subset, aid in ((0x20, package), (0x40, instance), (0x40, second)):
                registry(subset, aid, bytes([0x4f]))
            if card_resources(send, client) != [count, nvm, ram]:
                raise ValueError("related-object DELETE did not release both instances and their code")
            load_package()
        registry(0x40, instance, bytes([0x4f]))
        params = bytes.fromhex("c900")
        if fixture == "echo" and not dap:
            params += bytes.fromhex("ef03cf0153")
        if fixture == "terminal-profile":
            params += bytes.fromhex("ea0a80082000000000000000")
        if fixture == "file-view":
            file_access = bytes.fromhex("ea09810700040200000400")
            rejected = install_request(instance, bytes.fromhex("c90152") + file_access)
            before_install = card_resources(send, client)
            protected(0xe6, 0x0c, 0, rejected, 0x6a80)
            registry(0x40, instance, bytes([0x4f]))
            if card_resources(send, client) != before_install:
                raise ValueError("failed GP installation changed resource counters")
            if send(read_scratch) != initial_scratch:
                raise ValueError("failed GP installation modified EF 2F31")
            send(bytes([channel]) + bytes.fromhex("a4000c022f36"))
            if send(read_scratch) != initial_scratch:
                raise ValueError("failed GP installation left the linked EF changed or deactivated")
            send(bytes([channel]) + bytes.fromhex("a4000c022f31"))
            params = bytes.fromhex("c90151") + file_access
        if dap:
            toolkit = bytes.fromhex("2000000000000000")
            grant = bytes.fromhex("02000004")
            usim = bytes.fromhex("A0000000871002FF49FF0589")
            signed = lv(instance)
            tk_sig = parameter_signature(dap, signed + lv(toolkit))
            mf_sig = parameter_signature(dap, signed + lv(b"") + lv(grant))
            adf_sig = parameter_signature(dap, signed + lv(usim) + lv(grant))

            def parameters(tk, mf, adf):
                ea = bytes([0x80]) + lv(toolkit)
                if tk:
                    ea += bytes([0xc3]) + lv(tk)
                access = lv(b"") + lv(grant) + lv(mf) + lv(usim) + lv(grant) + lv(adf)
                return bytes.fromhex("c900ea") + lv(ea + bytes([0x81]) + lv(access))

            for tk, mf, adf in ((b"", mf_sig, adf_sig), (tk_sig, b"", adf_sig),
                                (tk_sig, mf_sig, mf_sig), (tk_sig, mf_sig, adf_sig[:-1])):
                protected(0xe6, 0x0c, 0, install_request(instance, parameters(tk, mf, adf)), 0x6a80)
            params = parameters(tk_sig, mf_sig, adf_sig)
            protected(0xe6, 0x0c, 0, install_request(second, params), 0x6a80)
            registry(0x40, instance, bytes([0x4f]))
        installation = install_request(instance, params + bytes([0xb6]) + lv(app_provider))
        if fixture == "terminal-profile":
            send(bytes.fromhex("801000000223a7"))
        chained_confirmation(send, client, 0xe6, 0x0c, 0, installation)
        if dap:
            print(f"Verified {dap} Toolkit, MF and ADF DAP binding before GP installation")
        if fixture == "file-view" and send(read_scratch) != installed_scratch:
            raise ValueError("GP installation write not visible on the terminal channel")
        protected(0xe4, 0, 0, delete_aid, 0x6985)
        protected(0xe6, 0x0c, 0, installation, 0x6985)
        # GP Table 11-43 permits omitting the module for a single-applet CAP.
        second_install = install_request(second, bytes.fromhex("c900"), module_aid=b"")
        if fixture == "terminal-profile":
            send(bytes.fromhex("801000000151"))
        chained_confirmation(send, client, 0xe6, 4, 0, second_install)
        registry(0x40, second, bytes.fromhex("9f70"), bytes.fromhex("9f700103"))
        send(bytes([channel, 0xa4, 4, 0x0c]) + lv(second), 0x6985)
        promote_params = bytes([0xb6]) + lv(second_provider)
        if fixture == "echo" and not dap:
            promote_params = bytes.fromhex("ef03cf0143") + promote_params
        promote = bytes(2) + lv(second) + lv(bytes(1)) + lv(promote_params) + bytes(1)
        chained_confirmation(send, client, 0xe6, 8, 0, promote)
        protected(0xe6, 8, 0, promote, 0x6985)
        after_count, after_nvm, after_ram = card_resources(send, client)
        if after_count != count + 2 or after_nvm >= nvm or after_ram != ram:
            raise ValueError("resource counters disagree with completed LOAD and INSTALL")

    registry(0x40, b"", bytes.fromhex("4f5f20"), bytes([0x4f]) + lv(instance) + app_provider,
             criteria=bytes.fromhex("df810101ff") + app_provider)
    registry(0x40, second, bytes.fromhex("4f5f20"), bytes([0x4f]) + lv(second) + second_provider,
             criteria=second_provider)
    registry(0x40, b"", bytes.fromhex("5f20"), criteria=provider)
    registry(0x20, b"", bytes.fromhex("4f5f20"), bytes([0x4f]) + lv(package) + provider,
             criteria=provider)
    registry(0x20, package, bytes.fromhex("5f20"), criteria=bytes.fromhex("5f200100"))
    registry(0x10, package, bytes.fromhex("84cecc"),
             bytes([0x84]) + lv(module) + bytes.fromhex("ce020100cc") + lv(owner))
    registry(0x40, instance, bytes.fromhex("9f70c4cc"),
             bytes.fromhex("9f700107c4") + lv(package) + bytes([0xcc]) + lv(owner))
    registry(0x40, second, bytes.fromhex("9f70"), bytes.fromhex("9f700107"))
    registry(0x40, second, bytes.fromhex("9f70"), bytes.fromhex("9f700107"),
             criteria=bytes([0xcc]) + lv(owner))
    registry(0x40, second, bytes.fromhex("9f70"), criteria=bytes([0xcc]) + lv(second))
    if fixture == "file-view":
        if phase == "reopen" and send(read_scratch) != installed_scratch:
            raise ValueError(f"incorrect installed EF 2F31 contents during {phase}")
        # Restore PIN1 to its initial state before comparing live and installed FCP.
        send(select_mf)
        send(bytes([channel]) + bytes.fromhex("2600010830303030ffffffff"))
        send(bytes([channel, 0xa4, 4, 0x0c]) + lv(instance))
        cla = bytes([0x80 | channel])
        if send(cla + bytes.fromhex("4d000000")) != enabled_mf:
            raise ValueError("GP installer did not capture the enabled PIN1")
        if send(cla + bytes.fromhex("4b007800")) != disabled_mf:
            raise ValueError("FileView.status did not observe the disabled PIN1")
        send(bytes([channel, 0xa4, 4, 0x0c]) + lv(second))
        send(cla + bytes.fromhex("4b007800"), 0x6982)
        print(f"Verified GP installer file contents, PIN status, current FCP and instance access during {phase}")
        return
    if fixture == "terminal-profile":
        read = bytes([0x80 | channel, 0x46, 0, 0, 2])
        for aid, value in [(second, bytes.fromhex("0051")), (instance, bytes.fromhex("a723"))]:
            send(bytes([channel, 0xa4, 4, 0x0c]) + lv(aid))
            if send(read) != value:
                raise ValueError(f"wrong installation-time terminal capabilities for {aid.hex()}")
        print(f"Verified terminal capabilities captured by two GP installers during {phase}")
        return
    # The basic channel holds the SSD, and the first supplementary channel
    # is still open. The next OPEN must activate Echo without a SELECT APDU.
    assigned = channel + 1
    parameter = bytes([0xcf, 1, 0x40 | assigned])
    update = bytes(2) + lv(instance) + bytes(1) + lv(bytes([0xef]) + lv(parameter)) + bytes(1)
    if phase == "install":
        chained_confirmation(send, client, 0xe6, 0x40, 0, update)
        remaining = card_resources(send, client)
        chained_confirmation(send, client, 0xe6, 0x40, 0, update)
        if card_resources(send, client) != remaining:
            raise ValueError("repeated implicit selection assignment consumed resources")
    expected = parameter
    if not dap:
        expected += bytes.fromhex("cf0153")
        registry(0x40, second, bytes([0xcf]), bytes.fromhex("cf0143"))
    registry(0x40, instance, bytes([0xcf]), expected)
    if send(bytes.fromhex("0070000001")) != bytes([assigned]):
        raise ValueError("unexpected implicit Echo channel")
    if send(bytes([0x80 | assigned, 0x45, 0, 0, 1])) != bytes([9 if phase == "install" else 0x56]):
        raise ValueError("MANAGE CHANNEL did not select the registered Echo instance")
    send(bytes([0, 0x70, 0x80, assigned]))
    send(bytes([channel, 0xa4, 4, 0x0c]) + lv(second))
    if send(bytes([0x80 | channel, 0x45, 0, 0, 1])) != bytes([9]):
        raise ValueError("separately installed instance returned incorrect field")
    send(bytes([channel, 0xa4, 4, 0x0c]) + lv(instance))
    if phase == "install":
        if send(bytes([0x80 | channel, 0x45, 0, 0, 1])) != bytes([9]):
            raise ValueError("Echo installer did not initialize its field")
        send(bytes([0x80 | channel, 0x44, 0x56, 0]))
    if send(bytes([0x80 | channel, 0x45, 0, 0, 1])) != bytes([0x56]):
        raise ValueError("incorrect dynamic Echo persistent field")
    if send(bytes([0x80 | channel, 0x46, 0, 0]) + lv(b"Vesta") + bytes([5])) != b"Vesta":
        raise ValueError("dynamic Echo returned incorrect APDU data")
    print(f"Verified dynamic Echo registry, executable module and applet field during {phase}")


def set_native_lock(send, client, aid, locked, initial):
    command = bytes([0x80, 0xf0, 0x40, 0x80 if locked else 0, len(aid)]) + aid
    send(client.wrap_cmd_apdu(command))
    fields = bytes([0x4f, len(aid)]) + aid + bytes.fromhex("5c029f70")
    query = bytes([0x80, 0xf2, 0x40, 2, len(fields)]) + fields + bytes(1)
    state = initial | (0x80 if locked else 0)
    if send(client.wrap_cmd_apdu(query)) != bytes.fromhex("e3049f7001") + bytes([state]):
        raise ValueError("unexpected native application lifecycle")


def check_personalization(send, client, channel, select_domain, phase, level):
    policy = (Path(__file__).resolve().parents[1] / "fixtures/ara-policy.ber").read_bytes()
    initial = policy[:-1] + bytes([3]) if phase == "reopen" and level == 1 else policy
    updated = policy[:-1] + bytes([level])
    ara_select = bytes([channel]) + bytes.fromhex("a4040c09a00000015141434c00")
    direct_get = bytes([0x80 | channel]) + bytes.fromhex("caff4000")
    start = bytes.fromhex("80e620000f000009a00000015141434c0000000000")

    def begin():
        chained_confirmation(send, client, 0xe6, 0x20, 0, start[5:-1])

    def store(p1, p2, data, expected=0x9000):
        apdu = bytes([0x80, 0xe2, p1, p2, len(data)]) + data
        if p1 & 1:
            apdu += bytes([0])
        return send(client.wrap_cmd_apdu(apdu), expected)

    ara = ara_select[5:]
    if phase == "reopen" and level == 1:
        send(ara_select, 0x6985)
        set_native_lock(send, client, ara, False, 7)
    send(ara_select)
    if send(direct_get) != initial:
        raise ValueError("incorrect initial ARA-M rules")
    begin()
    command = bytes([0xf0, len(updated) - 3]) + updated[3:]
    store(0x10, 0, command[:6])
    send(bytes([channel]) + select_domain[1:])
    store(0x90, 1, command[6:], 0x6985)
    send(ara_select)
    if send(direct_get) != initial:
        raise ValueError("interrupted STORE modified rules")
    record = updated[3:]
    def write_block(offset, payload, expected=0x9000):
        begin()
        prefix = bytes([0xe7, 3]) + offset.to_bytes(2, 'big') + bytes([len(payload)])
        header = bytes([0xf0, len(record)]) if offset == 0 else b''
        store(0x90, 0, prefix + header + payload, expected)

    # Keep a GP command chain open across the first two E7 fragments.
    begin()
    store(0x10, 0, bytes([0xe7, 3, 0, 0, 3, 0xf0, len(record)]) + record[:3])
    store(0x90, 1, bytes([0xe7, 3, 0, 3, 4]) + record[3:7])
    begin()
    store(0x91, 0, bytes.fromhex("f300"), 0x6985)
    write_block(0, record[:3], 0x6a80)
    write_block(8, record[7:16], 0x6a80)
    write_block(7, record[7:16])
    write_block(7, record[7:16])
    if send(direct_get) != initial:
        raise ValueError('incomplete rule became visible')
    write_block(16, record[16:])
    refresh = bytes([0x80 | channel]) + bytes.fromhex('cadf2000')
    committed = send(refresh)
    write_block(16, record[16:])
    if send(refresh) != committed:
        raise ValueError('repeated final block committed the rule twice')
    store(0x91, 0, bytes.fromhex("f300"), 0x6985)
    begin()
    if store(0x91, 0, bytes.fromhex("f300")) != updated or send(direct_get) != updated:
        raise ValueError("updated ARA-M rules differ across interfaces")
    def read_block(offset, length, tag, expected=0x9000):
        begin()
        return store(0x91, 0, bytes([0xe7, 3]) + offset.to_bytes(2, "big")
                     + bytes([length, tag, 0]), expected)

    if read_block(0, 8, 0xf4) != updated[:8]:
        raise ValueError("wrong initial FF40 block")
    begin()
    store(0x91, 0, bytes.fromhex("f500"), 0x6985)
    read_block(9, 12, 0xf5, 0x6a80)
    for _ in range(2):
        if read_block(8, 255, 0xf5) != updated[8:]:
            raise ValueError("incorrect final or repeated FF40 block")
    if level == 3:
        begin()
        set_native_lock(send, client, ara, True, 7)
        if send(direct_get) != updated:
            raise ValueError("locking ARA-M interrupted the already selected application")
        send(ara_select, 0x6985)
        send(direct_get, 0x6d00)
        send(client.wrap_cmd_apdu(start), 0x6985)
        if phase == "reopen":
            set_native_lock(send, client, ara, False, 7)
            send(ara_select)
            if send(direct_get) != updated:
                raise ValueError("unlock changed committed ARA-M rules")
    print(f"Verified ARA-M personalization, cross-channel interruption and readback ({phase}, level {level})")


def confirm_metadata_refresh(send, length, tags, iccid=None):
    from pySim.esim.rsp import asn1_v3

    refresh = send(bytes([0x80, 0x12, 0, 0, length]))
    assert len(refresh) == length
    outer, _, fields, trailing = bertlv_parse_one_rawtag(refresh)
    assert outer == 0xd0 and not trailing
    command, _, details, fields = bertlv_parse_one_rawtag(fields)
    assert command == 0x81 and len(details) == 3 and details[1:] == bytes([1, 0x0a])
    devices, _, direction, fields = bertlv_parse_one_rawtag(fields)
    assert devices == 0x82 and direction == bytes.fromhex('8182')
    aid, _, selected, fields = bertlv_parse_one_rawtag(fields)
    assert aid & 0x7f == 0x2f and selected == bytes.fromhex('a0000005591010ffffffff8900000100')
    tag, _, refresh_data, fields = bertlv_parse_one_rawtag(fields)
    assert tag & 0x7f == 0x3b and not fields
    choice, data = asn1_v3.decode('AlertData', bytes(refresh_data))
    assert choice == 'metadataUpdateEnabledProfile' and data['tagList'] == tags
    assert data.get('iccid') == iccid
    response = bytes([0x81, 3]) + details + bytes.fromhex('82028281830100')
    send(bytes([0x80, 0x14, 0, 0, len(response)]) + response)


def check_domain_objects(send, client, phase):
    objects = {0x42: bytes.fromhex("891234"), 0x45: b"OS1", 0x5f50: b"sd.example"}
    fields = b"".join(tag.to_bytes(2, "big").lstrip(b"\0") + bytes([len(value)]) + value
                      for tag, value in objects.items())
    if phase == "install":
        body = bytes([0, 0x70, len(fields)]) + fields
        send(client.wrap_cmd_apdu(bytes([0x80, 0xe2, 0x88, 0, len(body)]) + body))
        # A forbidden dynamic object after a valid update must roll back the whole command.
        send(client.wrap_cmd_apdu(bytes.fromhex("80e29000064201ffd30100")), 0x6a80)
    for tag, value in objects.items():
        selector = tag.to_bytes(2, "big")
        response = send(client.wrap_cmd_apdu(b"\x80\xca" + selector + b"\0"))
        if response != selector.lstrip(b"\0") + bytes([len(value)]) + value:
            raise ValueError(f"incorrect personalized Security Domain object {tag:04x} during {phase}")


def check_profile_metadata(send, client, channel, phase, level):
    # SGP.23-1 INSTALL_PERSO_RES_ISDP, routed to this MNO-SD's enabled Profile.
    def begin():
        assert send(client.wrap_cmd_apdu(INSTALL_PROFILE_METADATA)) == bytes([0])

    def store(p1, block, value, expected=0x9000):
        apdu = bytes([0x80, 0xe2, p1, block, len(value)]) + value
        return send(client.wrap_cmd_apdu(apdu), expected)

    # At level 1 the LPA capability is absent. At level 3 the terminal initially
    # omits Application Update in its profile. Both cases complete with 9000.
    def terminal_profile(application_update):
        value = bytearray(35)
        value[2] = 0x80  # REFRESH
        value[34] = 0x08 if application_update else 0
        send(bytes([0x80, 0x10, 0, 0, len(value)]) + value)

    terminal_profile(level == 1)
    send(bytes([channel]) + bytes.fromhex('a4040c10a0000005591010ffffffff8900000100'))
    query = bytes([0x80 | channel]) + bytes.fromhex('e2910006bf2d035c019200')
    before = send(query)
    if phase == 'reopen' or level == 3:
        assert before == bytes.fromhex('bf2d08a006e30492024f4b')
    begin()
    store(0x90, 0, bytes.fromhex('bf2a0d9b0b') + b'hri.example')
    if level == 3:
        terminal_profile(True)
    begin()
    store(0x10, 0, bytes.fromhex('bf2a0492'))
    assert send(query) == before
    store(0x90, 2, bytes.fromhex('024f4b'), 0x6a86)
    store(0x90, 1, bytes.fromhex('024f4b'), 0x6985)
    for request, code in [('bf2a035c0192', 0x6a80), ('bf2a0792015899020780', 0x6a81)]:
        begin()
        store(0x90, 0, bytes.fromhex(request), code)
        assert send(query) == before
    begin()
    store(0x10, 0, bytes.fromhex('bf2a0792'))
    last = bytes.fromhex('024f4b5c019b')
    if level == 3:
        length = store(0x90, 1, last, 'proactive')
        confirm_metadata_refresh(send, length, bytes.fromhex('929b'))
    else:
        store(0x90, 1, last)
    assert send(query) == bytes.fromhex('bf2d08a006e30492024f4b')
    if level == 1:
        recipients = bytes([0x80 | channel]) + bytes.fromhex('e2910006bf2d035c01b600')
        empty = bytes.fromhex('bf2d06a004e302b600')
        if phase == 'install':
            begin()
            store(0x90, 0, bytes.fromhex('bf2a02b600'))
            assert send(recipients) == empty
        else:
            assert send(recipients) == empty
            begin()
            store(0x90, 0, bytes.fromhex('bf2a035c01b6'))
            assert send(recipients) == bytes.fromhex('bf2d04a002e300')


def check_a2_metadata(send):
    iccid = bytes.fromhex("98001032547698103214")
    assert send(bytes.fromhex("807c04000980010190010291010100")) == bytes.fromhex("80010190020202910101")
    send(bytes.fromhex("0070000001"))
    send(bytes.fromhex("01a4040c10a0000005591010ffffffff8900000100"))
    enable = bytes.fromhex("81e2910014bf3111a00c5a0a") + iccid + bytes.fromhex("81010000")
    assert send(enable) == bytes.fromhex("bf3106800100810101")
    # Both Profiles compete for the one negotiated Profile port.
    assert send(enable.replace(iccid, bytes.fromhex("98001032547698103224"))) == bytes.fromhex("bf310380010a")
    send(bytes.fromhex("80aa000005a903830117"))

    def terminal_profile(last):
        send(bytes.fromhex("8010000023") + bytes(34) + bytes([last]))

    terminal_profile(8)
    send(bytes.fromhex("807c0001"))
    terminal_profile(16)
    send(bytes.fromhex("00a4040c06f056455354d0"))
    keys = [bytes(range(start, start + 16)) for start in (0, 16, 32)]
    client = SCP03(card_keys=GpCardKeyset(0x30, *keys))
    client.parse_init_update_resp(send(client.gen_init_update_apdu(os.urandom(8))))
    send(client.gen_ext_auth_apdu(3))
    assert send(client.wrap_cmd_apdu(INSTALL_PROFILE_METADATA)) == bytes([0])
    update = bytes.fromhex("80e2900007bf2a0492024f4b")
    length = send(client.wrap_cmd_apdu(update), "proactive")
    assert send(bytes([0x80, 0x12, 0, 0, length])) == bytes.fromhex("d00c810301790082028182920100")
    send(bytes.fromhex("801400000c810301790082028281830100"))
    send(bytes.fromhex("807c0000"))
    length = send(bytes.fromhex("80f2000c"), "proactive")
    confirm_metadata_refresh(send, length, bytes([0x92]), iccid)


def fixture_keys(width):
    return [bytes(base + i % 16 for i in range(width)) for base in (0, 16, 32)]


def ram_test_keys(version):
    return [bytes([version + i]) * 16 for i in (1, 2, 3)]


def check_ara_client_lock(send, phase):
    client = bytes.fromhex("f056455354ce")
    owner = bytes.fromhex("f056455354d0")
    select = bytes.fromhex("00a4040c06") + client
    locking = phase == "lock"
    send(select, 0x9000 if locking else 0x6985)
    send(bytes.fromhex("00a4040c06") + owner)
    scp = SCP03(card_keys=GpCardKeyset(0x30, *fixture_keys(16)))
    scp.parse_init_update_resp(send(scp.gen_init_update_apdu(os.urandom(8))))
    send(scp.gen_ext_auth_apdu(3))
    fields = bytes.fromhex("4f06") + client + bytes.fromhex("5c054fcc9f70c4")
    command = bytes([0x80, 0xf2, 0x40, 2, len(fields)]) + fields + bytes(1)
    entry = bytes.fromhex("e3144f06") + client + bytes.fromhex("cc06") + owner + bytes.fromhex("9f7001")
    if send(scp.wrap_cmd_apdu(command)) != entry + bytes([7 if locking else 0x87]):
        raise ValueError("unexpected imported ARA-C owner, package or lifecycle")
    policy = (Path(__file__).resolve().parents[1] / "fixtures/ara-client-policy.ber").read_bytes()
    master = bytes.fromhex("a00000015141434c00")

    def begin(target, expected=0x9000):
        data = bytes(2) + bytes([len(target)]) + target + bytes(3)
        apdu = bytes([0x80, 0xe6, 0x20, 0, len(data)]) + data + bytes(1)
        return send(scp.wrap_cmd_apdu(apdu), expected)

    def read(value, expected=0x9000):
        apdu = bytes([0x80, 0xe2, 0x91, 0, len(value)]) + value + bytes(1)
        return send(scp.wrap_cmd_apdu(apdu), expected)

    if locking:
        begin(client)
        if read(bytes.fromhex("e703000005f300")) != policy[:5]:
            raise ValueError("owner SD did not read the client's first E7 block")
        begin(master)
        read(bytes.fromhex("e7030005fff500"), 0x6985)
        begin(client)
        read(bytes.fromhex("e7030005fff500"), 0x6985)
        begin(client)
        command = bytes.fromhex("80e2900002f200")
        send(scp.wrap_cmd_apdu(command))
    else:
        begin(client, 0x6985)
    if locking:
        channel, = send(bytes.fromhex("0070000001"))
        send(bytes([channel]) + bytes.fromhex("a4040c09") + master)
        device = bytes([0x80 | channel])
        get_all = device + bytes.fromhex("caff4000")
        get_tag = device + bytes.fromhex("cadf2000")
        specific = device + bytes.fromhex("caff5006e1044f00c10000")
        before = send(get_tag)
        if policy[3:] not in send(get_all) or send(specific) == bytes.fromhex("ff5000"):
            raise ValueError("registered ARA-C rules absent before locking")
        send(device + bytes.fromhex("caff4004"))
    set_native_lock(send, scp, client, locking, 7)
    if locking:
        send(device + bytes.fromhex("caff6000"), 0x6985)
        if send(get_tag) == before or policy[3:] in send(get_all) or send(specific) != bytes.fromhex("ff5000"):
            raise ValueError("ARA-M still advertises locked ARA-C rules")
        begin(master)
        if policy[3:] in read(bytes.fromhex("f400")):
            raise ValueError("locked ARA-C rules included in management read")
        send(bytes([0, 0x70, 0x80, channel]))
    if not locking:
        begin(client)
        if read(bytes.fromhex("f300")) != policy:
            raise ValueError("detached ARA-C rules unavailable through the owner SD")
    send(select, 0x6985 if locking else 0x9000)
    print(f"Verified imported ARA-C registry and {phase} through its associated domain")


def check_library_load(send, phase):
    packages = [bytes.fromhex(aid) for aid in ("f056455355", "f056455356", "f056455354")]
    parent, derived, consumer = packages
    module = consumer + b"\x01"
    owner = bytes.fromhex("f056455354d0")
    manager = TransferClient(send)
    scp = manager.session(owner, 0x30, 16)
    lv = manager.lv

    def confirmed(ins, p1, p2, data):
        if manager.command(scp, ins, p1, p2, data) != bytes(1):
            raise ValueError(f"missing GP confirmation for {ins:02x}")

    def status(package, present):
        search = bytes([0x4f]) + lv(package) + bytes.fromhex("5c034f84ce")
        result = manager.command(scp, 0xf2, 0x10, 2, search, 0x9000 if present else 0x6a88)
        if present:
            fields = bytes([0x4f]) + lv(package)
            if package == consumer:
                fields += bytes([0x84]) + lv(module)
            fields += bytes.fromhex("ce020100")
            if result != bytes([0xe3]) + lv(fields):
                raise ValueError(f"unexpected registry for {package.hex()}: {result.hex()}")

    if phase == "install":
        path = Path(__file__).resolve().parents[1] / "fixtures/javacard/rmi-library-inherited.der"
        elements = path.read_bytes()
        for package in packages:
            tag, _, application, elements = bertlv_parse_one_rawtag(elements)
            if tag != 0xa8:
                raise ValueError("expected PE-Application in the library chain")
            block = application_load_block(package, application)
            digest = sha256(bertlv_parse_one_rawtag(block)[2]).digest()
            confirmed(0xe6, 2, 0, lv(package) + lv(owner) + lv(digest) + bytes(2))
            for number, offset in enumerate(range(0, len(block), 192)):
                segment = block[offset:offset + 192]
                last = offset + len(segment) == len(block)
                confirmed(0xe8, 0x80 if last else 0, number, segment)
        if elements:
            raise ValueError("unexpected trailing PE")
        confirmed(0xe6, 0x0c, 0, lv(consumer) + lv(module) + lv(module + bytes([1]))
                  + bytes.fromhex("010002c90000"))
    for package in packages:
        status(package, phase != "deleted")
    if phase == "delete":
        def remove(package, related=False, expected=0x9000):
            result = manager.command(scp, 0xe4, 0, 0x80 if related else 0,
                                     bytes([0x4f]) + lv(package), expected)
            if expected == 0x9000 and result != bytes(1):
                raise ValueError("missing DELETE confirmation")

        remove(derived, expected=0x6985)
        remove(consumer, related=True)
        remove(parent, expected=0x6985)
        status(parent, True)
        status(derived, True)
        remove(derived)
        remove(parent)
    print(f"Verified GP interface library registry and dependencies ({phase})")


def check_uninstall(send, phase):
    first = bytes.fromhex("f056455354570101")
    second = bytes.fromhex("f056455354570102")
    observer = bytes.fromhex("f0564553540101")
    package = bytes.fromhex("4f06f05645535457")

    def select(aid):
        send(bytes.fromhex("00a4040c") + TransferClient.lv(aid))

    if phase == "reopen":
        select(second)
        assert send(bytes.fromhex("8042000005")) == bytes([3, 1, 0, 1, 6])
        send(bytes.fromhex("80410000"))
        select(first)
        send(bytes.fromhex("80400000"))
        select(second)
        return

    if phase == "remove-package":
        select(observer)
        assert send(bytes.fromhex("8036040008")) == second
        # Release the external reference by retaining the observer's other instance.
        assert send(bytes.fromhex("8036030007f056455354010201")) == bytes([1])
        manager = TransferClient(send)
        owner = manager.session(bytes.fromhex("f056455354d0"), 0x30, 16)
        assert manager.command(owner, 0xe4, 0, 0x80, package) == bytes(1)
        return

    channel, = send(bytes.fromhex("0070000001"))
    assert channel == 1
    manager = TransferClient(lambda command, sw=0x9000: send(bytes([command[0] | channel]) + command[1:], sw))
    child = manager.session(bytes.fromhex("f056455354d1"), 0x31, 24)
    target = bytes([0x4f]) + manager.lv(first)
    select(first)
    send(bytes.fromhex("80400100"))
    manager.command(child, 0xe4, 0, 0, target, 0x6982)
    owner = manager.session(bytes.fromhex("f056455354d0"), 0x30, 16)
    manager.command(owner, 0xe4, 0, 0x80, package, 0x6985)
    assert send(bytes.fromhex("8042000005")) == bytes([0, 0, 1, 1, 0])
    select(second)
    manager.command(owner, 0xe4, 0, 0, target, 0x6985)
    assert send(bytes.fromhex("8042000005")) == bytes([1, channel, 0, 1, 2])
    select(observer)
    assert send(bytes.fromhex("80360300") + manager.lv(second) + bytes([1])) == bytes([1])
    manager.command(owner, 0xe4, 0, 0x80, package, 0x6985)
    select(second)
    assert send(bytes.fromhex("8042000005")) == bytes([3, channel, 0, 1, 6])
    send(bytes([0, 0x70, 0x80, channel]))


def check_ara_delete(send, application):
    select = bytes.fromhex("00a4040c06f056455354d0")
    send(select)
    scp = SCP03(card_keys=GpCardKeyset(0x30, *fixture_keys(16)))
    scp.parse_init_update_resp(send(scp.gen_init_update_apdu(os.urandom(8))))
    send(scp.gen_ext_auth_apdu(3))
    channel, = send(bytes.fromhex("0070000001"))
    aid = bytes.fromhex("f056455354ce" if application == "client" else "a00000015141434c00")
    send(bytes([channel, 0xa4, 4, 0x0c, len(aid)]) + aid)
    target = bytes([0x4f, len(aid)]) + aid
    delete = bytes([0x80, 0xe4, 0, 0, len(target)]) + target + bytes(1)
    send(scp.wrap_cmd_apdu(delete), 0x6985)
    send(bytes([0, 0x70, 0x80, channel]))
    chained_confirmation(send, scp, 0xe4, 0, 0, target)
    send(scp.wrap_cmd_apdu(delete), 0x6a88)


def check_ram_key_state(send, state):
    for version in (0x30, 0x31):
        keys = fixture_keys(16) if state == "initial" and version == 0x30 else ram_test_keys(version)
        send(bytes.fromhex("00a4040c06f056455354d0"))
        scp = SCP03(card_keys=GpCardKeyset(version, *keys))
        scp.parse_init_update_resp(send(scp.gen_init_update_apdu(os.urandom(8))))
        send(scp.gen_ext_auth_apdu(3))
        query = bytes.fromhex("80f240020c4f07f056455354d0015c014f00")
        if send(scp.wrap_cmd_apdu(query)) != bytes.fromhex("e3094f07f056455354d001"):
            raise ValueError("missing associated RFM application in the authenticated registry")
    tag, _, entries, trailing = bertlv_parse_one_rawtag(send(bytes.fromhex("80ca00e000")))
    if tag != 0xe0 or trailing:
        raise ValueError("malformed GET DATA key information")
    added = []
    while entries:
        tag, _, record, entries = bertlv_parse_one_rawtag(entries)
        if tag != 0xc0 or len(record) < 4:
            raise ValueError("malformed key information record")
        if record[1] == 2:
            added.append(record)
    expected = [bytes([key_id, 2, 0x88, 16]) for key_id in (1, 2, 3)] if state == "updated" else []
    if sorted(added) != expected:
        raise ValueError("unexpected KVN 2 transport key inventory")
    print(f"Authenticated both RAM-managed SCP03 versions with {state} key material")



def check_domain_lock(send, phase):
    parent = bytes.fromhex("f056455354d0")
    child = bytes.fromhex("f056455354d1")
    app = bytes.fromhex("f0564553540101")
    package = bytes.fromhex("f056455354")
    app_query = bytes.fromhex("80f240020d4f07") + app + bytes.fromhex("5c029f7000")
    package_query = bytes.fromhex("80f22002074f05") + package + bytes(1)

    def on(channel, command, sw=0x9000):
        return send(bytes([command[0] | channel]) + command[1:], sw)

    def select(channel, aid, sw=0x9000):
        on(channel, bytes.fromhex("00a4040c06") + aid, sw)

    def authenticate(channel, version, width):
        client = SCP03(card_keys=GpCardKeyset(version, *fixture_keys(width)))
        client.parse_init_update_resp(on(channel, client.gen_init_update_apdu(os.urandom(8))))
        on(channel, client.gen_ext_auth_apdu(3))
        return client

    if phase == "deleted":
        send(bytes.fromhex("00a4040c07") + app, 0x6a82)
        select(0, child)
        owner = authenticate(0, 0x31, 24)
        for query in (app_query, package_query):
            send(owner.wrap_cmd_apdu(query), 0x6a88)
        print("Verified the deleted Profile applet and CAP are absent after a cold remount")
        return

    [other] = send(bytes.fromhex("0070000001"))
    expected_fci = on(0, bytes.fromhex("00a4040006") + parent + bytes([0]))
    if expected_fci[:1] != b"\x6f":
        raise ValueError("issuer SELECT did not return an FCI template")
    prefix = parent[:-1]
    def occurrence(channel, p2, sw=0x9000):
        command = bytes([0, 0xa4, 4, p2, len(prefix)]) + prefix + bytes([0])
        return on(channel, command, sw)

    if occurrence(other, 0) != expected_fci:
        raise ValueError("first registry prefix match returned a different issuer FCI")
    if phase == "install":
        child_fci = on(0, bytes.fromhex("00a4040006") + child + bytes([0]))
        if occurrence(other, 2) != child_fci:
            raise ValueError("next registry prefix match did not select the child domain")
        occurrence(other, 2)  # Echo applet
        on(other, bytes.fromhex("00a4040205fffffffffe00"), 0x6a82)
    occurrence(other, 2, 0x6a82 if phase == "install" else 0x6985)
    for channel, p2 in ((0, 0), (other, 2)):
        if on(channel, bytes([0, 0xa4, 4, p2, 0])) != expected_fci:
            raise ValueError("issuer SELECT without an AID returned different FCI")
    source_session = authenticate(other, 0x30, 16)
    [inherited] = on(other, bytes.fromhex("0070000001"))
    if on(inherited, bytes.fromhex("00ca00d300")) != bytes([0]):
        raise ValueError("new domain channel must start unauthenticated")
    if on(other, source_session.wrap_cmd_apdu(bytes.fromhex("80ca00d300"))) != bytes.fromhex("d30183"):
        raise ValueError("opening the channel changed the original security level")
    send(bytes([0, 0x70, 0x80, inherited]))
    select(0, parent)
    issuer = authenticate(0, 0x30, 16)
    query = bytes.fromhex("80f240020c4f06") + child + bytes.fromhex("5c029f7000")
    def state(expected, request=query):
        if send(issuer.wrap_cmd_apdu(request)) != bytes.fromhex("e3049f7001") + bytes([expected]):
            raise ValueError("unexpected child lifecycle in parent registry")

    lock = bytes.fromhex("80f0408306") + child
    unlock = bytes.fromhex("80f0400006") + child
    if phase == "install":
        state(15)
        select(other, child)
        session = authenticate(other, 0x31, 24)
        on(other, session.wrap_cmd_apdu(lock))
        on(other, bytes.fromhex("00ca00d300"), 0x6985)
    state(0x8f)
    select(other, child, 0x6985)
    send(issuer.wrap_cmd_apdu(lock), 0x6985)
    send(issuer.wrap_cmd_apdu(unlock))
    state(15)
    select(other, child)
    session = authenticate(other, 0x31, 24)
    candidate = bytes.fromhex("f056455354dd")
    params = bytes([len(candidate)]) + candidate + bytes(4)
    load = bytes([0x80, 0xe6, 2, 0, len(params)]) + params + bytes(1)
    def restrict_child(mask):
        data = bytes([0, 0, len(child)]) + child + bytes([0, 5, 0xef, 3, 0xd9, 1, mask, 0])
        apdu = bytes([0x80, 0xe6, 0x40, 0, len(data)]) + data + bytes(1)
        if send(issuer.wrap_cmd_apdu(apdu)) != bytes(1):
            raise ValueError("unexpected domain restriction confirmation")

    if phase == "install":
        on(other, session.wrap_cmd_apdu(load))
        restrict_child(2)
    on(other, session.wrap_cmd_apdu(load), 0x6985)
    send(issuer.wrap_cmd_apdu(load))
    if phase == "reopen":
        restrict_child(0)
        on(other, session.wrap_cmd_apdu(load))
    if phase == "install":
        send(issuer.wrap_cmd_apdu(lock))
        on(other, session.wrap_cmd_apdu(query), 0x6985)
        state(0x8f)
    else:
        on(other, session.wrap_cmd_apdu(bytes.fromhex("80ca00d300")))
        send(issuer.wrap_cmd_apdu(unlock), 0x6985)
    if phase == "install":
        state(7, app_query)
        for _ in range(2):
            send(issuer.wrap_cmd_apdu(bytes.fromhex("80f0608006") + child))
            state(0x87, app_query)
    else:
        state(0x87, app_query)
        on(other, bytes.fromhex("00a4040c07") + app, 0x6985)
        for _ in range(2):
            send(issuer.wrap_cmd_apdu(bytes.fromhex("80f0600006") + child))
            state(7, app_query)
        on(other, bytes.fromhex("00a4040c07") + app)
        # Only the owning child may delete this provisioned Echo instance.
        # Keep it selected on the other channel for the first owner request.
        delete = bytes.fromhex("80e40000094f07") + app + bytes(1)
        delete_load = bytes.fromhex("80e40000074f05") + package + bytes(1)
        cascade = bytes.fromhex("80e40080074f05") + package + bytes(1)
        send(issuer.wrap_cmd_apdu(delete), 0x6982)
        send(issuer.wrap_cmd_apdu(cascade), 0x6982)
        [manager] = send(bytes.fromhex("0070000001"))
        select(manager, child)
        child_session = authenticate(manager, 0x31, 24)
        on(manager, child_session.wrap_cmd_apdu(delete), 0x6985)
        on(manager, child_session.wrap_cmd_apdu(cascade), 0x6985)
        select(other, child)
        on(manager, child_session.wrap_cmd_apdu(delete_load), 0x6985)
        if on(manager, child_session.wrap_cmd_apdu(delete)) != bytes(1):
            raise ValueError("unexpected provisioned instance deletion confirmation")
        if on(manager, child_session.wrap_cmd_apdu(package_query)) != bytes.fromhex("e30b4f05f0564553549f700101"):
            raise ValueError("the instance deletion changed the provisioned CAP registration")
        if on(manager, child_session.wrap_cmd_apdu(delete_load)) != bytes(1):
            raise ValueError("unexpected provisioned CAP deletion confirmation")
        on(manager, child_session.wrap_cmd_apdu(package_query), 0x6a88)
        send(bytes([0, 0x70, 0x80, manager]))
        send(issuer.wrap_cmd_apdu(app_query), 0x6a88)
    send(bytes([0, 0x70, 0x80, other]))
    print(f"Verified SSD lock, parent authorization and registry state during {phase}")


def key_fields(client, new_keys, kvn):
    fields = bytes([kvn])
    checks = bytes([kvn])
    for key in new_keys:
        encrypted = client.encrypt_key(key)
        check = compute_kcv_aes(key)[:3]
        checks += check
        fields += bytes([0x88, len(encrypted)]) + encrypted + bytes([len(check)]) + check
    return fields, checks


def check_private_quota(send, phase):
    manager = TransferClient(send)
    aid = bytes.fromhex("f056455354d0")
    monitor, = send(bytes.fromhex("0070000001"))
    send(bytes([monitor]) + bytes.fromhex("a4040c06f056455354d0"))

    def nvm():
        fields = send(bytes([monitor]) + bytes.fromhex("caff2100"))
        while fields:
            tag, _, value, fields = bertlv_parse_one_rawtag(fields)
            if tag == 0x82:
                return int.from_bytes(value, "big")
        raise ValueError("missing NVM counter")

    def write(data, expected=0x9000):
        obj = bytes([0x42, len(data)]) + data
        send(session.wrap_cmd_apdu(bytes([0x80, 0xe2, 0x90, 0, len(obj)]) + obj), expected)

    before = nvm()
    value = bytes(range(30))
    if phase == "install":
        session = manager.session(aid, 0x30, 16)
        wrapped, expected = key_fields(session, fixture_keys(16), 0x31)
        chained_confirmation(send, session, 0xd8, 0, 0x81, wrapped, expected)
        assert nvm() == before
        write(value)
        assert nvm() == before - 24
    session = manager.session(aid, 0x31, 16)
    full = nvm()
    write(value + b"x", 0x6a84)
    assert send(bytes([monitor]) + bytes.fromhex("ca004200")) == value and nvm() == full
    wrapped, _ = key_fields(session, fixture_keys(16), 0x32)
    manager.command(session, 0xd8, 0, 0x81, wrapped, 0x6a84)
    write(value[:1])
    assert nvm() == full + 24
    write(value)
    assert nvm() == full
    print(f"Verified SSD private NVM for SCP03 key slots and STORE DATA during {phase}")


def initial_ssd_keys(send, phase):
    manager = TransferClient(send)
    issuer = bytes.fromhex("f056455354d0")
    child = bytes.fromhex("f056455354d5")
    # The fixture issuer's version 30 is never copied to the new SSD.
    if phase == "install":
        owner = manager.session(issuer, 0x30, 16)
        body = (bytes.fromhex("07a000000151535008a000000151535041")
                + manager.lv(child) + bytes.fromhex("018006c9048102030000"))
        chained_confirmation(send, owner, 0xe6, 12, 0, body)
        borrowed = manager.session(child, 0x30, 16)
        manager.command(borrowed, 0xf2, 0x40, 2, bytes.fromhex("4f00"), 0x6982)
        borrowed = manager.session(child, 0x30, 16)
        fields, checks = key_fields(borrowed, fixture_keys(24), 0x31)
        manager.command(borrowed, 0xd8, 0, 0x81, fields[:-1] + bytes([fields[-1] ^ 1]), 0x6982)
        channel, = send(bytes.fromhex("0070000001"))
        def other_channel(apdu, sw=0x9000):
            return send(bytes([apdu[0] | channel]) + apdu[1:], sw)
        other = TransferClient(other_channel)
        concurrent = other.session(child, 0x30, 16)
        borrowed = manager.session(child, 0x30, 16)
        chained_confirmation(send, borrowed, 0xd8, 0, 0x81, fields, checks)
        # Neither this session nor an earlier issuer handshake on channel 1
        # can add another key set once the first one is committed.
        fields, _ = key_fields(concurrent, fixture_keys(16), 0x32)
        other.command(concurrent, 0xd8, 0, 0x81, fields, 0x6982)
        send(bytes([0, 0x70, 0x80, channel]))
        manager.command(borrowed, 0xf2, 0x40, 2, bytes.fromhex("4f00"), 0x6982)
    send(bytes.fromhex("00a4040c") + manager.lv(child))
    parent = SCP03(card_keys=GpCardKeyset(0x30, *fixture_keys(16)))
    send(parent.gen_init_update_apdu(os.urandom(8)), 0x6a88)
    manager.session(child, 0x31, 24)
    owner = manager.session(issuer, 0x30, 16)
    entry = manager.command(owner, 0xf2, 0x40, 2, bytes.fromhex("4f") + manager.lv(child)
                            + bytes.fromhex("5c029f70"))
    if entry != bytes.fromhex("e3049f70010f"):
        raise ValueError(f"unexpected SSD lifecycle {entry.hex()}")
    explicit = bytes.fromhex("f056455354d6")
    if phase == "install":
        prefix = bytes.fromhex("07a000000151535008a000000151535041") + manager.lv(explicit) + bytes.fromhex("0180")
        for invalid in ("09c9078102030084010100", "0ac908810203008400840000"):
            manager.command(owner, 0xe6, 12, 0, prefix + bytes.fromhex(invalid), 0x6a80)
        body = prefix + bytes.fromhex("08c90681020300840000")
        chained_confirmation(send, owner, 0xe6, 12, 0, body)
        initial = manager.session(explicit, 0x30, 16)
        wrapped, expected = key_fields(initial, fixture_keys(16), 0x32)
        chained_confirmation(send, initial, 0xd8, 0, 0x81, wrapped, expected)
        owner = manager.session(issuer, 0x30, 16)
        query = bytes([0x4f]) + manager.lv(explicit) + bytes.fromhex("5c029f70")
        if manager.command(owner, 0xf2, 0x40, 2, query) != bytes.fromhex("e3049f700107"):
            raise ValueError("installed C9.84 did not preserve SELECTABLE")
        own = manager.session(explicit, 0x32, 16)
        send(own.wrap_cmd_apdu(bytes.fromhex("80f0400f") + manager.lv(explicit)))
    owner = manager.session(issuer, 0x30, 16)
    query = bytes([0x4f]) + manager.lv(explicit) + bytes.fromhex("5c029f70")
    if manager.command(owner, 0xf2, 0x40, 2, query) != bytes.fromhex("e3049f70010f"):
        raise ValueError("explicit PERSONALIZED lifecycle is missing")
    print(f"Verified independent SCP03 authentication of personalized SSD during {phase}")


def retry_initial_ssd_keys(send, phase):
    manager = TransferClient(send)
    issuer = bytes.fromhex("f056455354d0")
    child = bytes.fromhex("f056455354d7")
    if phase == "fault":
        owner = manager.session(issuer, 0x30, 16)
        body = (bytes.fromhex("07a000000151535008a000000151535041")
                + manager.lv(child) + bytes.fromhex("018006c9048102030000"))
        chained_confirmation(send, owner, 0xe6, 12, 0, body)
    # A failed lifecycle-journal write must roll back the keys and NVM charge.
    initial = manager.session(child, 0x30, 16)
    wrapped, expected = key_fields(initial, fixture_keys(16), 0x33)
    if phase == "fault":
        manager.command(initial, 0xd8, 0, 0x81, wrapped, 0x6581)
        return
    chained_confirmation(send, initial, 0xd8, 0, 0x81, wrapped, expected)
    manager.session(child, 0x33, 16)
    print("Verified retry after failed lifecycle-journal write")


def move_domain_keys(send, phase):
    send(bytes.fromhex("00a4040c06f056455354d0"))
    original = fixture_keys(16)
    rotated = [bytes(octet ^ 0xa5 for octet in key) for key in original]
    if phase == "install":
        client = SCP03(card_keys=GpCardKeyset(0x30, *original))
        client.parse_init_update_resp(send(client.gen_init_update_apdu(os.urandom(8))))
        send(client.gen_ext_auth_apdu(3))
        before = card_resources(send, client)[1]
        for first, count in ((1, 2), (3, 1)):
            fields, checks = key_fields(client, rotated[first-1:first-1+count], 0x3c)
            p2 = first | (0x80 if count > 1 else 0)
            chained_confirmation(send, client, 0xd8, 0x30, p2, fields, checks)
        if card_resources(send, client)[1] != before:
            raise ValueError("key move changed available NVM")
    entries = b"".join(bytes([0xc0, 4, slot, 0x3c, 0x88, 16]) for slot in (1, 2, 3))
    inventory = send(bytes.fromhex("00ca00e000"))
    if phase == "ram-readback":
        filtered = bytearray()
        while inventory:
            tag, size, record, inventory = bertlv_parse_one_rawtag(inventory)
            if tag != 0xc0 or size < 4:
                raise ValueError("invalid key information record")
            if record[1] >= 0x30:
                filtered.extend(bytes([tag, size]) + record)
        inventory = filtered
    if inventory != entries:
        raise ValueError("unexpected key directory after migration")
    for kvn in (0x30, 0, 0x3c):
        client = SCP03(card_keys=GpCardKeyset(kvn, *rotated))
        init = client.gen_init_update_apdu(os.urandom(8))
        if kvn == 0x30:
            send(init, 0x6a88)
            continue
        response = send(init)
        if response[10] != 0x3c:
            raise ValueError("wrong SCP03 version selected")
        client.parse_init_update_resp(response)
        send(client.gen_ext_auth_apdu(3))
        card_resources(send, client)
    print(f"Verified SCP03 migration 30 to 3c and automatic key selection during {phase}")


def replace_domain_keys(send, version, keys, replacement, phase, mode):
    def authenticate(values, kvn=version):
        client = SCP03(card_keys=GpCardKeyset(kvn, *values), s_mode=mode)
        client.parse_init_update_resp(send(client.gen_init_update_apdu(os.urandom(mode))))
        send(client.gen_ext_auth_apdu(3))
        return client

    client = authenticate(keys)
    _, initial_nvm, _ = card_resources(send, client)
    fields, checks = key_fields(client, replacement, version)
    # A failure on the third KCV must leave all three old keys usable.
    bad = fields[:-1] + bytes([fields[-1] ^ 1])
    command = bytes([0x80, 0xd8, version, 0x81, len(bad)]) + bad + bytes(1)
    send(client.wrap_cmd_apdu(command), 0x6982)
    client = authenticate(keys)
    chained_confirmation(send, client, 0xd8, version, 0x81, fields, checks)
    # A C-ENC command verifies that the new ENC key works as well as MAC.
    client = authenticate(replacement)
    query = bytes.fromhex("80f24002024f0000")
    if not send(client.wrap_cmd_apdu(query)):
        raise ValueError("empty GP registry after key replacement")
    fields, checks = key_fields(client, keys[1:2], version)
    chained_confirmation(send, client, 0xd8, version, 2, fields, checks)
    mixed = [replacement[0], keys[1], replacement[2]]
    client = authenticate(mixed)
    fields, checks = key_fields(client, replacement[1:], version)
    chained_confirmation(send, client, 0xd8, version, 0x82, fields, checks)
    client = authenticate(replacement)
    if not send(client.wrap_cmd_apdu(query)):
        raise ValueError("empty GP registry after partial key replacements")
    if card_resources(send, client)[1] != initial_nvm:
        raise ValueError("same-width SCP03 replacements changed available NVM")
    added = [bytes([byte]) * len(keys[0]) for byte in (0x36, 0x58, 0x72)]
    if phase == "install":
        fields, checks = key_fields(client, added, 0x3f)
        chained_confirmation(send, client, 0xd8, 0, 0x81, fields, checks)
    client = authenticate(added, 0x3f)
    if not send(client.wrap_cmd_apdu(query)):
        raise ValueError("empty GP registry for the additional key version")
    if phase == "install":
        fields, checks = key_fields(client, added[2:], 0x3e)
        chained_confirmation(send, client, 0xd8, 0, 3, fields, checks)
    else:
        fields, checks = key_fields(client, added[:2], 0x3e)
        chained_confirmation(send, client, 0xd8, 0, 0x81, fields, checks)
        client = authenticate(added, 0x3e)
        if not send(client.wrap_cmd_apdu(query)):
            raise ValueError("empty GP registry after completing the partial key version")
    added_slots = 4 if phase == "install" else 2
    if card_resources(send, client)[1] != initial_nvm - added_slots * len(keys[0]):
        raise ValueError("available NVM does not reflect the new SCP03 slots")
    print(f"Verified the additional SCP03 key version during {phase}")
    print("Verified separate MAC replacement and consecutive MAC/DEK replacement")
    print("Verified atomic three-key replacement and authentication under the new key set")


def check_scp03_responses(card, protocol):
    def exchange(apdu, sw=0x9000):
        data, sw1, sw2 = card.transmit(list(apdu))
        while sw1 == 0x61:
            part, sw1, sw2 = card.transmit([0, 0xc0, 0, 0, sw2])
            data += part
        if (sw1 << 8 | sw2) != sw:
            raise ValueError(f"{protocol} {apdu[:4].hex()}: expected {sw:04x}, got {sw1:02x}{sw2:02x}")
        return bytes(data)

    def unwrap(client, reply, sw):
        status = sw.to_bytes(2, "big")
        if sw != 0x9000 and status[0] not in (0x62, 0x63):
            assert not reply
        elif client.do_renc and len(reply) == client.s_mode:
            # No ciphertext or padding is present when the response data is empty.
            assert reply == client.sk.calc_rmac(status)[:client.s_mode]
            return b""
        return client.unwrap_rsp_apdu(status, reply)

    def protected(client, apdu, sw=0x9000, limit=None):
        cmd = client.wrap_cmd_apdu(bytes.fromhex(apdu))
        if limit is not None:
            cmd = cmd[:-1] + bytes([limit])
        return unwrap(client, exchange(cmd, sw), sw)

    for index, option in enumerate((0x20, 0x60, 0x21, 0x61)):
        mode = 16 if option & 1 else 8
        aid = bytes.fromhex("f056455354") + bytes([0xd0 + index])
        exchange(bytes.fromhex("00a4040c06") + aid)
        expected = bytes.fromhex("731606072a864886fc6b01640b06092a864886fc6b0403") + bytes([option])
        if exchange(bytes.fromhex("00ca006600")) != expected:
            raise ValueError(f"incorrect recognition data for SCP03 option {option:02x}")


        def authenticate(level, sw=0x9000):
            client = SCP03(card_keys=GpCardKeyset(0x30, *fixture_keys(16)), s_mode=mode)
            init = exchange(client.gen_init_update_apdu(os.urandom(mode)))
            assert init[12] == option and len(init) == 13 + 2 * mode
            client.parse_init_update_resp(init)
            assert not exchange(client.gen_ext_auth_apdu(level), sw)
            return client

        encrypted = bool(option & 0x40)
        if not encrypted:
            authenticate(0x33, 0x6982)
        for level in ((0x11, 0x13, 0x33) if encrypted else (0x11, 0x13)):
            client = authenticate(level)
            protected(client, "80ca123400", 0x6a88)
            assert protected(client, "80ca00d300") == bytes([0xd3, 1, 0x80 | level])
            directory = protected(client, "80ca00e000")
            assert bertlv_parse_one_rawtag(directory)[0] == 0xe0
            if protocol == "T=1":
                first = protected(client, "80f240020a4f05f0564553545c014f00", 0x6310, 10)
                assert len(first) == 10
                rest = protected(client, "80f240030a4f05f0564553545c014f00")
                assert len(rest) == 30
            all_domains = "094f04f05645535c014f00"
            first = protected(client, "80f24002" + all_domains, 0x6310)
            rest = protected(client, "80f24003" + all_domains)
            entries = first + rest
            aids = []
            while entries:
                tag, _, entry, entries = bertlv_parse_one_rawtag(entries)
                aid_tag, _, listed_aid, tail = bertlv_parse_one_rawtag(entry)
                assert tag == 0xe3 and aid_tag == 0x4f and not tail
                aids.append(listed_aid)
            assert len(first) <= 256 and len(set(aids)) == len(aids) == 17

            def send_block(command, sw=0x9000):
                reply = exchange(command, sw)
                return reply if command[2] & 0x80 else unwrap(client, reply, sw)

            fields, checks = key_fields(client, fixture_keys(16), 0x30)
            chained_confirmation(send_block, client, 0xd8, 0x30, 0x81, fields, checks)
        transitions = [(1, 0x10)]
        if encrypted:
            transitions.append((0x13, 0x30))
        for base, extra in transitions:
            client = authenticate(base)
            assert not protected(client, f"807a{extra:02x}010100")
            client.security_level |= extra
            protected(client, f"807a{extra:02x}010100", 0x6985)
            assert protected(client, "80ca00d300") == bytes([0xd3, 1, 0x80 | base | extra])
            assert not protected(client, "8078000300")
            client.security_level = base
            assert protected(client, "80ca00d300") == bytes([0xd3, 1, 0x80 | base])
        print(f"{protocol} SCP03 i={option:02x} authenticated responses and level transitions")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--online-personalization", choices=("install", "reopen"))
    parser.add_argument("--private-quota", choices=("install", "reopen"))
    parser.add_argument("--delegated", choices=("install", "reopen"))
    parser.add_argument("--responses", choices=("T=0", "T=1"))
    parser.add_argument("--s16", action="store_true")
    parser.add_argument("--key-bits", type=int, choices=(128, 192, 256), default=128)
    parser.add_argument("--move-keys", choices=("install", "reopen", "ram-readback"))
    parser.add_argument("--replace-keys", choices=("install", "reopen"))
    parser.add_argument("--ara-client-lock", choices=("lock", "unlock"))
    parser.add_argument("--ara-delete", nargs="?", const="master", choices=("master", "client"))
    parser.add_argument("--uninstall", choices=("install", "reopen", "remove-package"))
    parser.add_argument("--ram-key-state", choices=("initial", "updated"))
    parser.add_argument("--rsa-info", action="store_true", help="verify the RSA public key directory entry")
    parser.add_argument("--metadata-phase", choices=("install", "reopen"))
    parser.add_argument("--a2-metadata", action="store_true")
    parser.add_argument("--owner", action="store_true", help="verify the MNO-SD and its associated entries")
    parser.add_argument("--associated-app", choices=("install", "reopen"), help="verify explicit SSD ownership")
    parser.add_argument("--dynamic", choices=("install", "reopen"), help="verify dynamic loading and installation")
    parser.add_argument("--lock-phase", choices=("install", "reopen", "deleted"))
    parser.add_argument("--initial-key-retry", choices=("fault", "retry"))
    parser.add_argument("--initial-keys", choices=("install", "reopen"))
    parser.add_argument("--personalize", action="store_true", help="verify SSD personalization before loading")
    parser.add_argument("--dynamic-applet", choices=("echo", "terminal-profile", "file-view"), default="echo")
    parser.add_argument("--dap", choices=("aes", "tdes"))
    parser.add_argument("--load-dap", choices=("aes", "tdes", "rsa1024", "rsa2048", *CURVES))
    parser.add_argument("--dap-signing-key", type=Path)
    parser.add_argument("--ciphered-load", action="store_true")
    parser.add_argument("--registry-update", action="store_true")
    parser.add_argument("--ara-transfer", choices=("direct", "install", "reopen"))
    parser.add_argument("--rfm-transfer", choices=("busy", "move", "moved", "delete", "deleted"))
    parser.add_argument("--issuer-transfer", choices=("install", "reopen", "deleted"))
    parser.add_argument("--extradition", choices=("install", "reopen", "deleted"))
    parser.add_argument("--delegated-signature", nargs=2, metavar=("SCHEME", "PHASE"))
    parser.add_argument("--library-load", choices=("install", "reopen", "delete", "deleted"))
    parser.add_argument("--cross-load", choices=("install", "reopen"))
    parser.add_argument("--combined", nargs=2, metavar=("MANAGEMENT", "PHASE"))
    args = parser.parse_args()
    logging.disable(logging.DEBUG)
    [reader] = [r for r in readers() if "Vesta" in str(r)]
    card = reader.createConnection()
    if args.responses:
        card.connect(CardConnection.T0_protocol if args.responses == "T=0" else CardConnection.T1_protocol)
        check_scp03_responses(card, args.responses)
        return
    if phase := args.initial_keys or args.library_load or args.online_personalization or (args.combined and args.combined[1]):
        card.connect(CardConnection.T1_protocol if phase == "install" else CardConnection.T0_protocol)
    else:
        card.connect()

    def send(command, expected=0x9000):
        data, sw1, sw2 = card.transmit(list(command))
        if expected == 'proactive':
            if sw1 != 0x91 or not sw2 or data:
                raise RuntimeError(f'{command[:4].hex()} expected proactive command, got {sw1:02x}{sw2:02x}')
            return sw2
        if sw1 * 256 + sw2 != expected:
            raise RuntimeError(f"{command[:4].hex()} expected {expected:04x}, got {sw1:02x}{sw2:02x}")
        return bytes(data)

    if args.online_personalization:
        check_online_personalization(send, args.online_personalization)
        return

    if args.delegated:
        from delegated_management import check
        check(send, args.delegated, TransferClient(send), load_block)
        return

    if args.combined:
        from gp_combined import check
        check(send, TransferClient(send), load_block, chained_confirmation, *args.combined)
        return

    if args.delegated_signature:
        check_delegated(send, *args.delegated_signature, args.dap_signing_key)
        return

    if args.private_quota:
        check_private_quota(send, args.private_quota)
        return

    if args.initial_key_retry:
        retry_initial_ssd_keys(send, args.initial_key_retry)
        return

    if args.initial_keys:
        initial_ssd_keys(send, args.initial_keys)
        return

    if args.ara_transfer:
        check_ara_transfer(send, args.ara_transfer)
        return

    if args.rfm_transfer:
        check_rfm_transfer(send, args.rfm_transfer)
        return

    if args.issuer_transfer:
        check_issuer_transfer(send, args.issuer_transfer)
        return

    if args.extradition:
        check_extradition(send, args.extradition, args.registry_update)
        return

    if args.move_keys:
        move_domain_keys(send, args.move_keys)
        return

    if args.library_load:
        check_library_load(send, args.library_load)
        return

    if args.cross_load:
        check_cross_load(send, args.cross_load)
        return

    if args.lock_phase:
        check_domain_lock(send, args.lock_phase)
        return

    if args.ara_client_lock:
        check_ara_client_lock(send, args.ara_client_lock)
        return

    if args.ara_delete:
        check_ara_delete(send, args.ara_delete)
        return

    if args.uninstall:
        check_uninstall(send, args.uninstall)
        return

    if args.ram_key_state:
        check_ram_key_state(send, args.ram_key_state)
        return

    if args.a2_metadata:
        check_a2_metadata(send)
        return

    select = bytes.fromhex("00a4040c06f056455354d0")
    status = bytes.fromhex("80f24002024f0000")
    recognition = (bytes.fromhex("730906072a864886fc6b01") if args.dynamic else
                   bytes.fromhex("731606072a864886fc6b01640b06092a864886fc6b0403") + bytes([int(args.s16)]))
    expected_fci = bytes([0x6f, 14 + len(recognition)]) + bytes.fromhex("8406f056455354d0")
    expected_fci += bytes([0xa5, 4 + len(recognition)]) + recognition
    if send(bytes.fromhex("00a4040006f056455354d000")) != expected_fci + bytes.fromhex("9f6501ff"):
        raise ValueError("incorrect Security Domain SELECT FCI")
    if send(select):
        raise ValueError("SELECT requesting no response data returned an FCI")
    version = {128: 0x30, 192: 0x31, 256: 0x32}[args.key_bits]
    width = args.key_bits // 8
    key_info = b"".join(bytes([0xc0, 4, slot, version, 0x88, width]) for slot in (1, 2, 3))
    if args.rsa_info:
        key_info += bytes.fromhex("c0060420a003a100")
    if args.load_dap in CURVES:
        curve = CURVES[args.load_dap]
        key_info += bytes([0xc0, 6, 1, 0x73, 0xb0, 2 * ((curve.bits + 7) // 8), 0xf0, curve.reference])
    elif args.load_dap:
        key_info += bytes.fromhex({"aes": "c00401738820", "tdes": "c00401738010",
                                  "rsa1024": "c0060173a003a180", "rsa2048": "c0060173a003a100"}[args.load_dap])
    if args.ciphered_load:
        key_info += bytes.fromhex("c00401758818" if args.load_dap == "aes" else "c00401758010")
    initial_info = key_info
    def records(kvn, slots):
        return b"".join(bytes([0xc0, 4, slot, kvn, 0x88, width]) for slot in slots)
    added_info = records(0x3f, (1, 2, 3)) + records(0x3e, (3,))
    if args.replace_keys == "reopen":
        key_info += added_info
    gp_get_keys = bytes.fromhex("80ca00e000")
    expected = bytes([0xe0, len(key_info)]) + key_info
    if send(gp_get_keys) != expected or send(bytes.fromhex("00ca00e000")) != key_info:
        raise ValueError("unexpected Key Information Template for the selected SD")
    resource_data = send(bytes.fromhex("00caff2100"))
    public_data = {0xff21: resource_data, 0xd3: bytes([0]), 0x66: recognition}
    if args.dynamic:
        public_data.update({0x42: bytes.fromhex("123456"), 0x45: b"ABC", 0x5f50: b"vesta.local",
                            0x66: bytes.fromhex("5301ee") + recognition})
    applications = send(bytes.fromhex("80ca2f00025c0000"))
    if send(bytes.fromhex("00cb2f00025c0000")) != applications:
        raise ValueError("ISO and GP application lists differ")
    if args.owner:
        public_data[0x67] = bytes.fromhex("a00980010381010082010181038040008203000000830102870100")
        if args.metadata_phase != "reopen":
            public_data.update({0x42: bytes.fromhex("010203040506"),
                                0x45: bytes.fromhex("060504030201")})
        # The installation phase personalizes the domain again over SCP03.
        # check_domain_objects verifies those replacements on a cold reopen.
        # Two SDs, three NAAs, sixteen Echo instances and four native RFM instances.
        if not resource_data.startswith(bytes.fromhex("810119")):
            raise ValueError("incorrect owner Profile application count")
        rfm_aids = [bytes.fromhex("a000000559101000") + bytes([suffix]) for suffix in range(1, 5)]
        for aid in rfm_aids:
            if bytes.fromhex("610b4f09") + aid not in applications:
                raise ValueError("RFM instance missing from the owner's application list")
    if args.associated_app:
        expected_aids = [bytes.fromhex("f0564553540101"), bytes.fromhex("a00000015141434c00")]
        expected_apps = b"".join(bytes([0x61, len(aid) + 2, 0x4f, len(aid)]) + aid for aid in expected_aids)
        if applications != expected_apps:
            raise ValueError("wrong list of directly associated applications")
    send(bytes.fromhex("80ca2f00025c0100"), 0x6a80)
    for tag, value in public_data.items():
        selector = tag.to_bytes(2, "big")
        encoded = selector.lstrip(b"\0") + bytes([len(value)]) + value
        if (send(b"\x80\xca" + selector + b"\0") != encoded
                or send(b"\x00\xca" + selector + b"\0") != value):
            raise ValueError(f"unexpected public SD object {tag:04x}")
    [channel] = send(bytes.fromhex("0070000001"))
    send(bytes([channel]) + select[1:])
    send(status, 0x6982)
    set_personalized = bytes.fromhex("80f0400f06f056455354d0")
    if args.personalize:
        send(set_personalized, 0x6982)
    mode = 16 if args.s16 else 8
    other = 24 - mode
    unsupported = SCP03(card_keys=GpCardKeyset(version, *fixture_keys(width)), s_mode=other)
    send(unsupported.gen_init_update_apdu(os.urandom(other)), 0x6700)
    original = fixture_keys(width)
    replacement = [bytes(b ^ 0xa5 for b in key) for key in original]
    keys = replacement if args.replace_keys == "reopen" else original
    for level in ((3,) if args.dynamic else (1, 3)):
        if args.metadata_phase:
            send(bytes.fromhex('00a4000c023f00'))
            flags = 0x07 if level == 1 else 0x17
            send(bytes.fromhex('80aa000005a9038301') + bytes([flags]))
            send(select)
        client = SCP03(card_keys=GpCardKeyset(version, *keys), s_mode=mode)
        response = send(client.gen_init_update_apdu(os.urandom(mode)))
        if response[12] != int(args.s16) or len(response) != 13 + 2 * mode:
            raise ValueError("unexpected SCP03 option or response length")
        client.parse_init_update_resp(response)
        auth = client.gen_ext_auth_apdu(level)
        send(bytes([auth[0] | channel]) + auth[1:], 0x6982)
        send(auth)
        query_level = bytes.fromhex("80ca00d300")
        if send(client.wrap_cmd_apdu(query_level)) != bytes([0xd3, 1, 0x80 | level]):
            raise ValueError("incorrect authenticated SD security level")
        if send(bytes([query_level[0] | channel]) + query_level[1:]) != bytes.fromhex("d30100"):
            raise ValueError("SCP03 security level leaked across logical channels")
        if send(client.wrap_cmd_apdu(gp_get_keys)) != expected:
            raise ValueError("incorrect protected GET DATA response")
        wrapped = client.wrap_cmd_apdu(status)
        send(bytes([wrapped[0] | channel]) + wrapped[1:], 0x6982)
        if args.dynamic:
            send(wrapped)
            if args.personalize:
                life_cycle = bytes.fromhex("80f240020c4f06f056455354d05c029f7000")
                if args.dynamic == "install":
                    if send(client.wrap_cmd_apdu(life_cycle)) != bytes.fromhex("e3049f700107"):
                        raise ValueError("expected a SELECTABLE SSD before personalization")
                    send(client.wrap_cmd_apdu(bytes.fromhex("80e60200010000")), 0x6982)
                    send(client.wrap_cmd_apdu(set_personalized))
                if send(client.wrap_cmd_apdu(life_cycle)) != bytes.fromhex("e3049f70010f"):
                    raise ValueError("expected a PERSONALIZED SSD")
                send(client.wrap_cmd_apdu(set_personalized), 0x6985)
                send(client.wrap_cmd_apdu(bytes.fromhex("80f0400706f056455354d0")), 0x6985)
            check_dynamic(send, client, args.dynamic, channel, args.dynamic_applet, args.dap, args.load_dap, args.ciphered_load, args.dap_signing_key)
            send(wrapped, 0x6982)
            continue
        if args.associated_app:
            send(wrapped)
            parent = bytes.fromhex("e308cc06f056455354d0")
            for query in ("80f240020c4f07f05645535401015c01cc00",
                          "80f220020a4f05f0564553545c01cc00",
                          "80f240020e4f09a00000015141434c005c01cc00"):
                if send(client.wrap_cmd_apdu(bytes.fromhex(query))) != parent:
                    raise ValueError("incorrect security domain association")
            for aid, parameter in [(bytes.fromhex("f056455354d0"), 0x52),
                                   (bytes.fromhex("f0564553540101"), 0x53),
                                   (bytes.fromhex("a00000015141434c00"), 0x42)]:
                query = bytes([0x4f, len(aid)]) + aid + bytes.fromhex("5c01cf")
                command = bytes([0x80, 0xf2, 0x40, 2, len(query)]) + query + bytes(1)
                if send(client.wrap_cmd_apdu(command)) != bytes.fromhex("e303cf01") + bytes([parameter]):
                    raise ValueError("incorrect implicit selection from the installed profile")
            if send(bytes.fromhex("0070000001")) != bytes([2]):
                raise ValueError("unexpected implicit ARA-M channel")
            if args.associated_app == "reopen" and level == 1:
                # Installation left ARA-M locked. GP selects the Final Application.
                if send(bytes.fromhex("82ca00d300")) != bytes.fromhex("d30100"):
                    raise ValueError("incorrect security level on the fallback domain")
            else:
                refresh = send(bytes.fromhex("82cadf2000"))
                if len(refresh) != 11 or not refresh.startswith(bytes.fromhex("df2008")):
                    raise ValueError("implicit ARA-M did not return its refresh tag")
            send(bytes.fromhex("00708002"))
            check_personalization(send, client, channel, select, args.associated_app, level)
            lock = bytes.fromhex("80f0408007f0564553540101")
            unlock = bytes.fromhex("80f0400007f0564553540101")
            select_app = bytes.fromhex("01a4040c07f0564553540101")
            if args.associated_app == "reopen" and level == 1:
                send(select_app, 0x6985)
                send(client.wrap_cmd_apdu(unlock))
            send(select_app)
            send(bytes([channel]) + select[1:])
            send(client.wrap_cmd_apdu(lock))
            send(client.wrap_cmd_apdu(lock), 0x6985)
            send(select_app, 0x6985)
            if level == 1 or args.associated_app == "reopen":
                send(client.wrap_cmd_apdu(unlock))
                send(select_app)
                send(bytes([channel]) + select[1:])
            send(wrapped, 0x6982)
            continue
        if args.owner:
            records = [bytes.fromhex("e3154f06f056455354d09f70010fc503800000ea028000"),
                       bytes.fromhex("e3174f08a0000001510000009f70010fc50382dc00ea028000")]
            records.extend(bytes.fromhex("e3164f07f05645535401") + bytes([suffix]) +
                           bytes.fromhex("9f700107c503000000ea028000") for suffix in range(1, 17))
            records.extend(bytes.fromhex("e3184f09a000000559101000") + bytes([suffix]) +
                           bytes.fromhex("9f700103c503000000ea028000") for suffix in range(1, 5))
            first = send(wrapped, 0x6310)
            next_page = bytes.fromhex("80f24003024f0000")
            second = send(client.wrap_cmd_apdu(next_page), 0x6310)
            last = send(client.wrap_cmd_apdu(next_page))
            apps = records[1:]  # P1=40 excludes the issuer.
            expected_pages = (apps[:10], apps[10:20], apps[20:])
            if (first, second, last) != tuple(b"".join(page) for page in expected_pages):
                raise ValueError("incorrect MNO-SD registry page or continuation")
            # Request all four registry subsets. The issuer appears once and the
            # last page contains the RFM instances followed by the single load file.
            combined = bytes.fromhex("80f2f002024f0000")
            more = bytes.fromhex("80f2f003024f0000")
            module_record = bytes.fromhex("e3134f05f0564553549f7001018406f05645535401")
            for request, page, sw in [(combined, records[:10], 0x6310),
                                          (more, records[10:20], 0x6310),
                                          (more, records[20:] + [module_record], 0x9000)]:
                if send(client.wrap_cmd_apdu(request), sw) != b"".join(page):
                    raise ValueError("incorrect combined GP registry page")
            app = bytes.fromhex("80f240020e4f07f05645535401015c039f70cc00")
            if send(client.wrap_cmd_apdu(app)) != bytes.fromhex("e30c9f700107cc06f056455354d0"):
                raise ValueError("incorrect applet owner or lifecycle")
            for aid in rfm_aids:
                query = bytes.fromhex("80f24002104f09") + aid + bytes.fromhex("5c03c4ccc500")
                if send(client.wrap_cmd_apdu(query)) != bytes.fromhex("e30dcc06f056455354d0c503000000"):
                    raise ValueError("incorrect native RFM registration")
            set_native_lock(send, client, rfm_aids[0], True, 3)
            set_native_lock(send, client, rfm_aids[0], False, 3)
            # The 16 instances share one load file and one executable module.
            package = bytes.fromhex("80f22002024f0000")
            if send(client.wrap_cmd_apdu(package)) != bytes.fromhex("e30b4f05f0564553549f700101"):
                raise ValueError("incorrect load file registry")
            module = bytes.fromhex("80f21002064f005c0284ce00")
            if send(client.wrap_cmd_apdu(module)) != bytes.fromhex("e30c8406f05645535401ce020100"):
                raise ValueError("incorrect executable module or CAP version")
            # Search by the load file independently of the instance AID prefix.
            instances = bytes.fromhex("80f240020c4f00c405f0564553545c014f00")
            wanted = [bytes.fromhex("e3094f07f05645535401") + bytes([n]) for n in range(1, 17)]
            if send(client.wrap_cmd_apdu(instances)) != b"".join(wanted):
                raise ValueError("incorrect instances for the selected load file")
            by_version = bytes.fromhex("80f22002094f00ce0201005c014f00")
            if send(client.wrap_cmd_apdu(by_version)) != bytes.fromhex("e3074f05f056455354"):
                raise ValueError("incorrect registry results for CAP version 1.0")
            send(client.wrap_cmd_apdu(bytes.fromhex("80f22002094f00ce0201015c014f00")), 0x6a88)
            for subset, aid, expected_record in [
                    (0x80, "", "06f056455354d00f80"),
                    (0x40, "f0564553540101", "07f05645535401010700"),
                    (0x20, "f056455354", "05f0564553540100"),
                    (0x10, "f056455354", "05f05645535401000106f05645535401")]:
                prefix = bytes.fromhex(aid)
                query = bytes([0x80, 0xf2, subset, 0, 2 + len(prefix), 0x4f, len(prefix)]) + prefix + bytes(1)
                if send(client.wrap_cmd_apdu(query)) != bytes.fromhex(expected_record):
                    raise ValueError(f"unexpected legacy GP registry subset {subset:02x}")
            send(client.wrap_cmd_apdu(bytes.fromhex("80f240020b4f06f056455354d05c01cc00")), 0x6a88)
            owner_query = bytes.fromhex("80f280020b4f06f056455354d05c01cc00")
            if send(client.wrap_cmd_apdu(owner_query)) != bytes.fromhex("e308cc06f056455354d0"):
                raise ValueError("incorrect MNO-SD self association")
            issuer_query = bytes.fromhex("80f28002074f01ff5c024fea00")
            if send(client.wrap_cmd_apdu(issuer_query)) != bytes.fromhex("e30c4f06f056455354d0ea028000"):
                raise ValueError("incorrect issuer registry or menu parameters")
            send(client.wrap_cmd_apdu(bytes.fromhex("80f24003024f0000")), 0x6a88)
            if args.metadata_phase:
                if level == 3:
                    check_domain_objects(send, client, args.metadata_phase)
                check_profile_metadata(send, client, channel, args.metadata_phase, level)
                send(bytes([channel]) + select[1:])
            continue
        registry = send(wrapped)
        if registry != bytes.fromhex("e3154f06f056455354d09f70010fc503808000ea028000"):
            raise ValueError("unexpected SSD registry entry")
        # An SSD authenticated with its own key cannot personalize the parent ISD-P.
        send(client.wrap_cmd_apdu(INSTALL_PROFILE_METADATA), 0x6982)
        send(client.wrap_cmd_apdu(bytes.fromhex("80f24002054f03a0000000")), 0x6a88)
        send(client.wrap_cmd_apdu(bytes.fromhex("80f24003024f0000")), 0x6a88)
        send(wrapped, 0x6982)
    send(bytes([0, 0x70, 0x80, channel]))
    if args.replace_keys:
        send(select)
        # On reopening, rotate back to the original set. This also verifies
        # that the updated DEK was recovered, including for 192-bit keys.
        new_keys = original if args.replace_keys == "reopen" else replacement
        replace_domain_keys(send, version, keys, new_keys, args.replace_keys, mode)
        keys = new_keys
        if args.replace_keys == "install":
            key_info += added_info
        else:
            key_info = initial_info + records(0x3e, (1, 2, 3)) + records(0x3f, (1, 2, 3))
        expected = bytes([0xe0, len(key_info)]) + key_info
        if send(gp_get_keys) != expected:
            raise ValueError("unexpected key directory after adding key slots")
    if args.associated_app:
        card.disconnect()
        card = reader.createConnection()
        card.connect(CardConnection.T0_protocol)
        send(select)
        gp_list = bytes.fromhex("80ca2f00025c0000")
        iso_list = bytes.fromhex("00cb2f00025c0000")
        if send(gp_list) != applications or send(iso_list) != applications:
            raise ValueError("T=0 returned a different application directory")
        client = SCP03(card_keys=GpCardKeyset(version, *keys))
        client.parse_init_update_resp(send(client.gen_init_update_apdu(os.urandom(8))))
        send(client.gen_ext_auth_apdu(3))
        if send(client.wrap_cmd_apdu(gp_get_keys)) != expected:
            raise ValueError("T=0 did not return the protected key directory")
        if send(client.wrap_cmd_apdu(gp_list)) != applications:
            raise ValueError("T=0 did not return the protected application directory")
        print("Verified T=0 short case 4 GET DATA for public and SCP03-protected directories")
    print("Verified SD registry, SCP03 C-MAC/C-ENC, channel isolation and replay rejection through PC/SC")


if __name__ == "__main__":
    main()
