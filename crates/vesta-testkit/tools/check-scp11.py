#!/usr/bin/env python3
"""Check GP Amendment F mutual authentication and secure messaging over Linux USB/IP."""
import argparse
from copy import deepcopy
from pathlib import Path
import runpy
import subprocess
import tempfile

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.ciphers.algorithms import AES
from cryptography.hazmat.primitives.cmac import CMAC
from cryptography.hazmat.primitives.kdf.x963kdf import X963KDF
from pySim.esim.saip import asn1
from pySim.global_platform import GpCardKeyset
from pySim.global_platform.scp import SCP03, Scp03SessionKeys
from delegated_management import TOKEN_KEY

from lab_card import init_command

TOOLS = Path(__file__).resolve().parent
USB = runpy.run_path(str(TOOLS / 'check-annex-k-download.py'))
LINUX = runpy.run_path(str(TOOLS / 'check-linux.py'))
GP = runpy.run_path(str(TOOLS / 'check-security-domain.py'))
RPM = runpy.run_path(str(TOOLS / 'check-rpm.py'))
tlv, field = RPM['tlv'], RPM['field']
AID = bytes.fromhex('f056455354d0')
DELETE_SD = AID + b'\x01'
DELETE_CHILD = DELETE_SD + b'\x01'
CUMULATIVE_SD = AID + b'\x02'
CUMULATIVE_CHILD = CUMULATIVE_SD + b'\x01'
OWNER = bytes.fromhex('010203040506')
CA_ID = b'Lab CA'
CHANNEL_APP = bytes.fromhex('f0221222080101')
# (KVN, agreement key access, DEK access, DEK usage)
ACCESS_CASES = ((3, 1, 0, 0xc8), (4, 2, 1, 0xc8), (5, 2, 2, 0xc8),
                (6, 0, 0, 0x48), (7, 0, 0, 0x88), (8, 0, 2, 0xc8))


def point(key):
    return key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def certificate(key, issuer_key, issuer, subject, serial, usage, rules=b''):
    data = (tlv(0x93, bytes([serial])) + tlv(0x42, issuer) + tlv(0x5f20, subject) + tlv(0x95, usage)
            + tlv(0x5f24, bytes.fromhex('20991231')) + rules + tlv(0x7f49, tlv(0xb0, point(key)) + tlv(0xf0, bytes(1))))
    signature = issuer_key.sign(data, ec.ECDSA(hashes.SHA256()))
    size = (issuer_key.curve.key_size + 7) // 8
    raw = b''.join(integer.to_bytes(size, 'big') for integer in utils.decode_dss_signature(signature))
    return tlv(0x7f21, data + tlv(0x5f37, raw))


def apdu(ins, p1, p2, data):
    return bytes([0x80, ins, p1, p2, len(data)]) + data


def key_record(kid, usage, kind, value):
    return dict(keyIdentifier=bytes([kid]), keyVersionNumber=b'\x02', keyUsageQualifier=usage,
                keyComponents=[dict(keyType=bytes([kind]), keyData=value),
                               dict(keyType=b'\xf0', keyData=bytes(1))])


def add_access_cases(pe, kid, private, cert):
    for version, agreement_access, dek_access, usage in ACCESS_CASES:
        ref = bytes([kid, version])
        agreement = key_record(kid, bytes([0, 0x80]), 0xb1, private)
        agreement.update(keyVersionNumber=bytes([version]), keyAccess=bytes([agreement_access]))
        dek = bytes([kid + 1, version]) * 8
        pe['keyList'].extend([agreement, dict(keyIdentifier=bytes([kid + 1]),
            keyVersionNumber=bytes([version]), keyAccess=bytes([dek_access]), keyUsageQualifier=bytes([usage]),
            keyComponents=[dict(keyType=bytes([0x88]), keyData=dek)])])
        store = tlv(0xa6, tlv(0x83, ref)) + tlv(0xbf21, cert)
        pe['instance']['processData'].append(apdu(0xe2, 0x90, 0, store))


def package(source, ca, card_key, width):
    output = bytearray()
    found = False
    while source:
        (kind, pe), size = asn1.decode_with_length('ProfileElement', source)
        raw, source = source[:size], source[size:]
        if kind == 'header':
            # The Application Provider Identifier in an instance CRT requires SAIP v3.
            pe.update({'major-version': 3, 'minor-version': 3})
            pe['eUICC-Mandatory-services'].update(dict.fromkeys(('scp11ac', 'scp11c-authorization-mechanism', 's16mode')))
            raw = asn1.encode('ProfileElement', (kind, pe))
        if kind == 'end':
            fixture = (TOOLS.parent / 'fixtures/javacard/gp-applet-channel.der').read_bytes()
            kind_app, app = asn1.decode('ProfileElement', fixture)
            app['app-Header']['identification'] = 81
            output.extend(asn1.encode('ProfileElement', (kind_app, app)))
        if kind == 'securityDomain' and pe['instance']['instanceAID'] == AID:
            found = True
            instance = pe['instance']
            instance['controlReferenceTemplate'] = dict(applicationProviderIdentifier=OWNER)
            instance['applicationPrivileges'] = bytes.fromhex('807000')
            option = 0x3d | (0x40 if width == 16 else 0)
            instance['applicationSpecificParametersC9'] += tlv(0x81, bytes([0x11, option]))
            pe['keyList'].append(key_record(0x10, b'\x82', 0xb0, point(ca)))
            pe['keyList'].append(dict(keyIdentifier=bytes([1]), keyVersionNumber=bytes([0x70]), keyAccess=bytes([1]),
                                      keyUsageQualifier=bytes([0x81]),
                                      keyComponents=[dict(keyType=bytes([0x88]), keyData=TOKEN_KEY)]))
            mapping = tlv(0xa6, tlv(0x42, CA_ID) + tlv(0x83, bytes([0x10, 2])))
            instance['processData'].append(apdu(0xe2, 0x90, 0, mapping))
            allowed = tlv(0xa6, tlv(0x83, bytes([0x10, 2]))) + tlv(0x70, tlv(0x93, bytes([1])))
            instance['processData'].append(apdu(0xe2, 0x90, 0, allowed))
            for kid in (0x11, 0x15):
                card_mapping = tlv(0xa6, tlv(0x80, bytes([1])) + tlv(0x42, CA_ID + bytes([kid])) + tlv(0x83, bytes([kid, 2])))
                instance['processData'].append(apdu(0xe2, 0x90, 0, card_mapping))
                private = card_key.private_numbers().private_value.to_bytes(32, 'big')
                pe['keyList'].append(key_record(kid, b'\x00\x80', 0xb1, private))
                cert = certificate(card_key, ca, CA_ID, OWNER, kid, b'\x00\x80')
                add_access_cases(pe, kid, private, cert)
                store = tlv(0xa6, tlv(0x83, bytes([kid, 2]))) + tlv(0xbf21, cert)
                instance['processData'].append(apdu(0xe2, 0x90, 0, store))
            raw = asn1.encode('ProfileElement', (kind, pe))
            removable = deepcopy(pe)
            removable.pop('sdPersoData', None)
            for number, parent, aid in ((112, AID, DELETE_SD), (113, DELETE_SD, DELETE_CHILD),
                                        (114, CUMULATIVE_SD, CUMULATIVE_SD), (115, CUMULATIVE_SD, CUMULATIVE_CHILD)):
                removable['sd-Header']['identification'] = number
                removable['instance'].update(instanceAID=aid, extraditeSecurityDomainAID=parent,
                                             applicationPrivileges=b'\x80')
                raw += asn1.encode('ProfileElement', (kind, removable))
        output.extend(raw)
    assert found
    return output


class EstablishedKeys(Scp03SessionKeys):
    """Use the SCP11 keys and receipt with pySim's SCP03 message protection."""
    def __init__(self, enc, mac, rmac, receipt):
        self.s_enc, self.s_mac, self.s_rmac = enc, mac, rmac
        self.mac_chaining_value, self.block_nr = receipt, 0


def establish(send, card_key, oce, width, variant, key_size, version=2, identifiers=False, status=0x9000, qualifier=0x3c):
    kid = {1: 0x11, 3: 0x15}[variant]
    ephemeral = ec.generate_private_key(ec.SECP256R1())
    usage = bytes([qualifier, 0x88, key_size])
    params = variant | (4 if identifiers else 0)
    crt = tlv(0x90, bytes([0x11, params]))
    for tag, value in zip((0x95, 0x80, 0x81), usage):
        crt += tlv(tag, bytes([value]))
    shared = usage
    if identifiers:
        name = CA_ID + bytes([kid])
        host = b'Lab host'
        crt += tlv(0x84, host) + tlv(0x42, name)
        card_ids = [OWNER] if variant == 3 else [OWNER, bytes.fromhex('060504030201')]
        for identity in [host, *card_ids]:
            shared += bytes([len(identity)]) + identity
    request = tlv(0xa6, crt) + tlv(0x5f49, point(ephemeral))
    reply = send(apdu(0x82, 0 if identifiers else version, kid, request) + bytes(1), expected=status)
    if status != 0x9000:
        return None
    pk, tail = field(reply, 0x5f49)
    receipt, tail = field(tail, 0x86)
    assert not tail and (pk == point(card_key)) == (variant == 3)
    public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pk)
    secret = ephemeral.exchange(ec.ECDH(), public) + oce.exchange(ec.ECDH(), card_key.public_key())
    material = X963KDF(algorithm=hashes.SHA256(), length=5 * key_size, sharedinfo=shared).derive(secret)
    proof, enc, mac, rmac, dek = (material[i:i + key_size] for i in range(0, len(material), key_size))
    verifier = CMAC(AES(proof))
    verifier.update(request + tlv(0x5f49, pk))
    verifier.verify(receipt)
    # GP Amendment F §5.3.2 uses SCP03 secure messaging with the receipt as ICV.
    channel = SCP03(GpCardKeyset(0, enc, mac, dek), s_mode=width)
    channel.sk = EstablishedKeys(enc, mac, rmac, receipt)
    channel.security_level = {0x34: 0x11, 0x3c: 0x33, 0x1c: 3, 0x74: 0x13}[qualifier]
    return channel


def exchange(send, ca, card_key, width, variant, key_size, restricted=False, stored_peer=None, identifiers=False,
             domain=AID):
    kid = {1: 0x11, 3: 0x15}[variant]
    send(bytes([0, 0xa4, 4, 0x0c, len(domain)]) + domain)
    expected_info = send(bytes.fromhex('80ca00e000'))
    sd_store = send(apdu(0xca, 0xbf, 0x21, tlv(0xa6, tlv(0x83, bytes([kid, 2])))) + b'\x00')
    bundle, tail = field(sd_store, 0xbf21)
    assert not tail
    body, tail = field(bundle, 0x7f21)
    assert not tail
    rest = body
    for tag, expected in [(0x93, bytes([kid])), (0x42, CA_ID), (0x5f20, OWNER),
                          (0x95, bytes([0, 0x80])), (0x5f24, bytes.fromhex('20991231'))]:
        value, rest = field(rest, tag)
        assert value == expected
    ec_key, rest = field(rest, 0x7f49)
    expected_key = tlv(0xb0, point(card_key)) + tlv(0xf0, bytes(1))
    assert ec_key == expected_key
    signature, tail = field(rest, 0x5f37)
    assert not tail and len(signature) == 64
    r, s = (int.from_bytes(signature[i:i + 32], 'big') for i in (0, 32))
    ca.public_key().verify(utils.encode_dss_signature(r, s), body[:-len(rest)], ec.ECDSA(hashes.SHA256()))
    oce = stored_peer
    if oce is None:
        oce = ec.generate_private_key(ec.SECP256R1())
        ka = ec.generate_private_key(ec.SECP256R1())
        unlisted = certificate(oce, ca, CA_ID, OWNER, 3, bytes([0, 0x80]))
        send(apdu(0x2a, 2, 0x10, unlisted), expected=0x6640)
        rules = tlv(0xbf20, tlv(0xef, tlv(0x8c, bytes([0x45])) + tlv(0x8e, CUMULATIVE_SD))) if restricted and variant == 3 else b''
        subject = b'Lab client' if restricted else OWNER
        for p2, cert in [(0x90, certificate(ka, ca, CA_ID, b'Lab KA', 1, b'\x82')),
                         (0x10, certificate(oce, ka, b'Lab KA', subject, 2, b'\x00\x80', rules))]:
            send(apdu(0x2a, 0x82, p2, cert[:80]))
            send(apdu(0x2a, 2, p2, cert[80:]))
    channel = establish(send, card_key, oce, width, variant, key_size, identifiers=identifiers)
    for _ in range(2):
        protected = channel.wrap_cmd_apdu(bytes.fromhex('80ca00e000'))
        raw = send(protected)
        assert channel.unwrap_rsp_apdu(b'\x90\x00', raw) == expected_info

    if variant == 3:
        for operation in (0x80, 0x81):
            protected = channel.wrap_cmd_apdu(bytes([0x80, 0x12, 0, operation]))
            response = send(protected)
            assert response == channel.sk.calc_rmac(bytes.fromhex('9000'))[:width]

    return oce, channel


def check_store_authorization(send, channel, width):
    write = apdu(0xe2, 0x90, 0, tlv(0x45, b'Lab image'))
    raw = send(channel.wrap_cmd_apdu(write))
    assert channel.sk.calc_rmac(bytes.fromhex('9000'))[:width] == raw
    forbidden = apdu(0xe2, 0x90, 0, tlv(0x42, b'Other provider'))
    send(channel.wrap_cmd_apdu(forbidden), expected=0x6985)


def check_applet_dek(send, reference, usage):
    # The test applet calls SecureChannel.encryptData and decryptData.
    plain = bytes(range(16))
    ciphertext = reference.dek_encrypt(plain)
    for ins, bit, data, result in [(0x48, 0x80, plain, ciphertext), (0x46, 0x40, ciphertext, plain)]:
        allowed = usage & bit
        actual = send(apdu(ins, 0, 0, data) + bytes([16]), expected=0x9000 if allowed else 0x6985)
        if allowed:
            assert actual == result
    # The OCE does not own the applet. Rejection must preserve its ANY_AUTHENTICATED session.
    assert send(bytes.fromhex('8040000001')) == bytes([0x73])


def replace_scp03_key(send, channel, reference, status):
    # PUT KEY P1 names the existing SCP03 key, independently of the ECKA key.
    key = bytes(range(0x90, 0xa0))
    kcv = SCP03(GpCardKeyset(0, key, key, key)).dek_encrypt(bytes([1]) * 16)[:3]
    params = bytes([0x30]) + tlv(0x88, reference.dek_encrypt(key)) + bytes([3]) + kcv
    raw = send(channel.wrap_cmd_apdu(apdu(0xd8, 0x30, 1, params) + bytes(1)), expected=status)
    if status == 0x9000:
        assert channel.unwrap_rsp_apdu(bytes.fromhex('9000'), raw) == bytes([0x30]) + kcv


def check_key_access(send, card_key, oce, width):
    for variant, kid in [(1, 0x11), (3, 0x15)]:
        for target in (AID, CHANNEL_APP):
            send(bytes([0, 0xa4, 4, 0x0c, len(target)]) + target)
            app = target == CHANNEL_APP
            if app:
                check_applet_dek(send, establish(send, card_key, oce, width, variant, 16), 0xc8)
            for version, agreement_access, dek_access, usage in ACCESS_CASES:
                permitted = agreement_access == 0 or agreement_access == (2 if app else 1)
                channel = establish(send, card_key, oce, width, variant, 16, version,
                                    status=0x9000 if permitted else 0x6985)
                if not permitted:
                    continue
                dek = bytes([kid + 1, version]) * 8
                reference = SCP03(GpCardKeyset(0, dek, dek, dek))
                if app:
                    check_applet_dek(send, reference, usage if dek_access != 1 else 0)
                else:
                    allowed = variant == 1 and dek_access != 2 and usage & 0x40
                    replace_scp03_key(send, channel, reference, 0x9000 if allowed else 0x6985)


def update_allowlist(send, channel, width, counter, status):
    reference = tlv(0xa6, tlv(0x83, bytes([0x10, 2])))
    data = reference + tlv(0x92, counter.to_bytes(2, 'big')) + tlv(0x70, tlv(0x93, bytes([1])))
    response = send(channel.wrap_cmd_apdu(apdu(0xe2, 0x90, 0, data)), expected=status)
    if status == 0x9000:
        assert response == channel.sk.calc_rmac(bytes.fromhex('9000'))[:width]


def main():
    if not __debug__:
        raise RuntimeError('enable Python assertions for interoperability checks')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--vesta', type=Path, required=True)
    parser.add_argument('--lab', type=Path, required=True)
    args = parser.parse_args()
    source = (args.lab / 'smdpp-data/upp/VESTA-DOMAIN-OWNER.der').read_bytes()
    with tempfile.TemporaryDirectory(prefix='vesta-scp11-') as temp:
        for width in (8, 16):
            work = Path(temp)
            db = work / f's{width}.redb'
            ca, card_key = (ec.generate_private_key(ec.SECP256R1()) for _ in range(2))
            upp = work / 'domain.der'
            upp.write_bytes(package(source, ca, card_key, width))
            subprocess.run(init_command(args.vesta, db, LINUX['EID'], '--factory-test-profile', upp), check=True)
            with USB['card_reader'](args.vesta, db, args.lab, LINUX) as send:
                send(bytes.fromhex('80aa000005a903830107'))
                send(bytes.fromhex('0070000001'))
                send(bytes.fromhex('01a4040c10a0000005591010ffffffff8900000100'))
                send(bytes.fromhex('81e2910014bf3111a00c5a0a9800103254769810321481010000'))
            # Create the domain over SCP11c and provision its independent SCP03 keys.
            online_sd = AID + bytes([3])
            with USB['card_reader'](args.vesta, db, args.lab, LINUX) as send:
                _, channel = exchange(send, ca, card_key, width, 3, 16)
                install = (bytes.fromhex('07a000000151535008a000000151535041')
                           + GP['TransferClient'].lv(online_sd) + bytes.fromhex('018006c9048102030000'))
                raw = send(channel.wrap_cmd_apdu(apdu(0xe6, 12, 0, install) + bytes(1)))
                assert channel.unwrap_rsp_apdu(bytes.fromhex('9000'), raw) == bytes(1)
                borrowed = GP['TransferClient'](send).session(online_sd, 0x30, 16)
                fields, checks = GP['key_fields'](borrowed, GP['fixture_keys'](24), 0x31)
                GP['chained_confirmation'](send, borrowed, 0xd8, 0, 0x81, fields, checks)
            for variant in (1, 3):
                for size in (16, 24, 32):
                    with USB['card_reader'](args.vesta, db, args.lab, LINUX) as send:
                        peer, _ = exchange(send, ca, card_key, width, variant, size, identifiers=(size == 24))
                    if variant == 1 and size == 16:
                        with USB['card_reader'](args.vesta, db, args.lab, LINUX) as send:
                            exchange(send, ca, card_key, width, variant, size, stored_peer=peer)
                    print(f"SCP11{ {1:'a', 3:'c'}[variant]} S{width} AES-{size * 8} passed", flush=True)
            with USB['card_reader'](args.vesta, db, args.lab, LINUX) as send:
                send(bytes([0, 0xa4, 4, 0x0c, len(AID)]) + AID)
                query = bytes.fromhex('80ca00e000')
                expected = send(query)
                for variant, qualifier in ((1, 0x34), (3, 0x34), (3, 0x1c), (3, 0x74)):
                    channel = establish(send, card_key, peer, width, variant, 16, qualifier=qualifier)
                    response = send(channel.wrap_cmd_apdu(query))
                    assert channel.unwrap_rsp_apdu(bytes.fromhex('9000'), response) == expected
                check_key_access(send, card_key, peer, width)
            print(f'SCP11a/c S{width} ECKA and DEK access through SD and applet passed', flush=True)
            echo_package = bytes.fromhex('f056455354')
            echo_class = echo_package + b'\x01'
            committed, pending = (echo_class + bytes([suffix]) for suffix in (0x21, 0x22))
            with USB['card_reader'](args.vesta, db, args.lab, LINUX) as send:
                _, channel = exchange(send, ca, card_key, width, 3, 16)
                for aid in (committed, pending):
                    response = send(channel.wrap_cmd_apdu(bytes.fromhex('80120080')))
                    assert response == channel.sk.calc_rmac(bytes.fromhex('9000'))[:width]
                    fields = (echo_package, echo_class, aid, bytes(1), bytes.fromhex('c900'), b'')
                    parameters = b''.join(bytes([len(value)]) + value for value in fields)
                    response = send(channel.wrap_cmd_apdu(apdu(0xe6, 0x0c, 0, parameters) + bytes(1)))
                    assert channel.unwrap_rsp_apdu(bytes.fromhex('9000'), response) == bytes(1)
                    if aid == committed:
                        response = send(channel.wrap_cmd_apdu(bytes.fromhex('80120081')))
                        assert response == channel.sk.calc_rmac(bytes.fromhex('9000'))[:width]
            # A new reader process must recover the incomplete transaction before selection.
            with USB['card_reader'](args.vesta, db, args.lab, LINUX) as send:
                for aid, status in ((pending, 0x6a82), (committed, 0x9000)):
                    send(bytes([0, 0xa4, 4, 0x0c, len(aid)]) + aid, expected=status)
            print(f'SCP11c S{width} committed and interrupted applet installations passed', flush=True)
            with USB['card_reader'](args.vesta, db, args.lab, LINUX) as send:
                _, channel = exchange(send, ca, card_key, width, 3, 16, restricted=True)
                check_store_authorization(send, channel, width)
            print(f'SCP11c S{width} BF20 STORE DATA authorization passed', flush=True)
            with USB['card_reader'](args.vesta, db, args.lab, LINUX) as send:
                for target, status in ((DELETE_SD, 0x6985), (CUMULATIVE_SD, 0x9000)):
                    _, channel = exchange(send, ca, card_key, width, 3, 16, restricted=True)
                    command = apdu(0xe4, 0, 0x40, tlv(0x4f, target)) + bytes(1)
                    raw = send(channel.wrap_cmd_apdu(command), expected=status)
                    if status == 0x9000:
                        assert channel.unwrap_rsp_apdu(bytes.fromhex('9000'), raw) == bytes(1)
            with USB['card_reader'](args.vesta, db, args.lab, LINUX) as send:
                for target, status in ((CUMULATIVE_SD, 0x6a82), (CUMULATIVE_CHILD, 0x6a82), (DELETE_SD, 0x9000)):
                    send(bytes([0, 0xa4, 4, 0x0c, len(target)]) + target, expected=status)
            print(f'SCP11c S{width} BF20 cumulative deletion and persistence passed', flush=True)
            with USB['card_reader'](args.vesta, db, args.lab, LINUX) as send:
                peer, channel = exchange(send, ca, card_key, width, 1, 16, restricted=True)
                replace_scp03_key(send, channel, channel, 0x6982)
                fields = (echo_package, echo_class, pending, bytes(1), bytes.fromhex('c900'))
                install = b''.join(bytes([len(v)]) + v for v in fields)
                unsigned_install = apdu(0xe6, 0x0c, 0, install + bytes(1)) + bytes(1)
                for command in (bytes.fromhex('80f24002024f0000'), apdu(0xe2, 0x90, 0, tlv(0x45, b'Lab image')),
                                unsigned_install):
                    channel = establish(send, card_key, peer, width, 1, 16)
                    send(channel.wrap_cmd_apdu(command), expected=0x6982)
                token = CMAC(AES(TOKEN_KEY))
                token.update(bytes([0x0c, 0, len(install)]) + install)
                command = apdu(0xe6, 0x0c, 0, install + bytes([16]) + token.finalize()) + bytes(1)
                channel = establish(send, card_key, peer, width, 1, 16)
                response = send(channel.wrap_cmd_apdu(command))
                assert channel.unwrap_rsp_apdu(bytes.fromhex('9000'), response) == bytes(1)
                send(bytes([0, 0xa4, 4, 0x0c, len(pending)]) + pending)
            print(f'SCP11a S{width} non-owner management authorization passed', flush=True)
            with USB['card_reader'](args.vesta, db, args.lab, LINUX) as send:
                _, channel = exchange(send, ca, card_key, width, 3, 16)
                update_allowlist(send, channel, width, 1, 0x9000)
            with USB['card_reader'](args.vesta, db, args.lab, LINUX) as send:
                send(bytes([0, 0xa4, 4, 0x0c, len(AID)]) + AID)
                crt = bytes.fromhex('a60d9002110395013c800188810110')
                peer = ec.generate_private_key(ec.SECP256R1())
                send(apdu(0x82, 2, 0x15, crt + tlv(0x5f49, point(peer))) + bytes(1), expected=0x6985)
                _, channel = exchange(send, ca, card_key, width, 3, 16)
                update_allowlist(send, channel, width, 1, 0x6a80)
            print(f'SCP11c S{width} allowlist update, peer invalidation and replay check passed', flush=True)
            with USB['card_reader'](args.vesta, db, args.lab, LINUX) as send:
                _, channel = exchange(send, ca, card_key, width, 3, 16, domain=DELETE_SD)
                delete = apdu(0xe4, 0, 0x20, tlv(0x4f, DELETE_SD)) + bytes(1)
                send(channel.wrap_cmd_apdu(delete), expected=0x6985)
                own = GP['TransferClient'](send).session(online_sd, 0x31, 24)
                assert send(bytes.fromhex('0070000001')) == bytes([1])
                send(bytes([1, 0xa4, 4, 0x0c, len(online_sd)]) + online_sd)
                delete = apdu(0xe4, 0, 0x20, tlv(0x4f, online_sd)) + bytes(1)
                send(own.wrap_cmd_apdu(delete), expected=0x6985)
                send(bytes.fromhex('00708001'))
                assert send(own.wrap_cmd_apdu(delete)) == b''
            with USB['card_reader'](args.vesta, db, args.lab, LINUX) as send:
                for target, status in ((online_sd, 0x6a82), (DELETE_SD, 0x9000), (AID, 0x9000)):
                    send(bytes([0, 0xa4, 4, 0x0c, len(target)]) + target, expected=status)
            print(f'SCP11c S{width} security domain self-deletion provenance and restart passed', flush=True)


if __name__ == '__main__':
    main()
