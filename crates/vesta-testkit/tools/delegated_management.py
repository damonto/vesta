"""GlobalPlatform Appendix C delegated management fixtures and independent PC/SC checks."""

from hashlib import sha256

ACTOR = bytes.fromhex("f056455354d0")
RECIPIENT = bytes.fromhex("f056455354d1")
AUTHORITY = bytes.fromhex("f056455354da")
PROVIDER = b"Vesta"
IMAGE = b"test"
TOKEN_ID = b"DM"
TOKEN_KEY = bytes(range(64, 80))
RECEIPT_KEY = bytes(range(80, 96))


def delegated_profile(prefix, end, ids, keys, ram_options, ota_keys, rfm, tlv):
    def record(version, usage, key):
        component = tlv(0x30, tlv(0x80, b"\x88") + tlv(0x86, key))
        return tlv(0x30, tlv(0x95, bytes([usage])) + tlv(0x96, b"\x01")
                   + tlv(0x82, b"\x01") + tlv(0x83, bytes([version])) + tlv(0x30, component))

    def domain(identifier, fields, options, material, perso=b""):
        header = tlv(0xa0, tlv(0x80, b"") + tlv(0x81, bytes([identifier])))
        return tlv(0xa6, header + tlv(0xa1, fields + options) + tlv(0xa2, material) + perso)

    identity = tlv(0x42, PROVIDER) + tlv(0x45, IMAGE)
    personalization = tlv(0xa3, tlv(4, bytes([0, 0x70, len(identity)]) + identity))
    authority = domain(110, ids[:-len(ACTOR)] + AUTHORITY,
                       bytes.fromhex("820380608083010fc90481020300"),
                       record(0x70, 0x81, TOKEN_KEY) + record(0x71, 0x44, RECEIPT_KEY),
                       personalization)
    actor = domain(111, ids + tlv(0x4f, AUTHORITY),
                   bytes.fromhex("8201a083010fc9088102030081028000") + ram_options,
                   ota_keys + keys)
    recipient = domain(117, ids[:-len(ACTOR)] + RECIPIENT + tlv(0x4f, AUTHORITY),
                       bytes.fromhex("82018083010fc90d81020300820108830108870108"), keys)
    return prefix + authority + actor + recipient + rfm + end


def check(send, phase, client, load_block):
    from Cryptodome.Cipher import AES
    from Cryptodome.Hash import CMAC

    lv = client.lv
    package = bytes.fromhex("f056455354")
    module = package + b"\x01"
    instance = module + b"\x01"
    reference = bytes.fromhex("b6049302") + TOKEN_ID

    def mac(key, message):
        return CMAC.new(key, message, ciphermod=AES).digest()

    def token(p1, p2, body):
        return mac(TOKEN_KEY, bytes([p1, p2]) + lv(body))

    def receipt(counter, context):
        confirmed = lv(counter.to_bytes(2, "big")) + lv(PROVIDER + IMAGE) + lv(TOKEN_ID)
        return lv(lv(mac(RECEIPT_KEY, confirmed + context)) + confirmed)

    def count(expected):
        send(bytes.fromhex("00a4040c") + lv(AUTHORITY))
        if send(bytes.fromhex("80ca00c200")) != b"\xc2\x02" + expected.to_bytes(2, "big"):
            raise ValueError("Unexpected confirmation counter")

    count(0 if phase == "install" else 5)
    scp = client.session(ACTOR, 0x30, 16)

    def command(ins, p1, p2, data, expected):
        if client.command(scp, ins, p1, p2, data) != expected:
            raise ValueError(f"Incorrect confirmation for {ins:02x} {p1:02x} {p2:02x}")

    if phase == "install":
        from osmocom.tlv import bertlv_parse_one_rawtag
        block = load_block(package, "echo")
        digest = sha256(bertlv_parse_one_rawtag(block)[2]).digest()
        load = lv(package) + lv(RECIPIENT) + lv(digest) + lv(reference)
        command(0xe6, 2, 0, load + lv(token(2, 0, load)), bytes(1))
        for index, offset in enumerate(range(0, len(block), 160)):
            chunk = block[offset:offset + 160]
            last = offset + len(chunk) == len(block)
            command(0xe8, 0x80 if last else 0, index, chunk,
                    receipt(0, lv(package) + lv(RECIPIENT)) if last else bytes(1))
        install = lv(package) + lv(module) + lv(instance) + lv(bytes(1)) + lv(b"\xc9\x00" + reference)
        command(0xe6, 4, 0, install + lv(token(4, 0, install)), receipt(1, lv(package) + lv(instance)))
        selectable = bytes(2) + lv(instance) + lv(bytes(1)) + lv(reference)
        command(0xe6, 8, 0, selectable + lv(token(8, 0, selectable)), receipt(2, lv(package) + lv(instance)))
        params = bytes.fromhex("ef03cf0143") + reference
        update = bytes(2) + lv(instance) + bytes(1) + lv(params)
        context = bytes(1) + lv(instance) + bytes(2) + lv(params)
        command(0xe6, 0x40, 0, update + lv(token(0x40, 0, update)), receipt(3, context))
        move = lv(ACTOR) + bytes(1) + lv(instance) + bytes(1) + lv(reference)
        context = lv(RECIPIENT) + lv(instance) + lv(ACTOR)
        command(0xe6, 0x10, 0, move + lv(token(0x10, 0, move)), receipt(4, context))
        count(5)
    else:
        client.check_owner(scp, 0x40, instance, ACTOR)
        for counter, aid in enumerate((instance, package), start=5):
            body = b"\x4f" + lv(aid) + reference
            command(0xe4, 0, 0, body + b"\x9e" + lv(token(0, 0, body)), receipt(counter, lv(aid)))
        count(7)
    print(f"Verified GP delegated operations, AES receipts and confirmation counter during {phase}")
