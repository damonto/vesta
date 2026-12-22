#!/usr/bin/env python3
"""Independent PC/SC peer for eHRPD USIM and IMS ISIM interoperability.

Run install on the freshly bound and remounted fixture using T=1. It creates
STATE_FILE and leaves the final eHRPD agreement and operator download pending.
After an external cold remount, run reopen with the same files using T=0.
PASSWORD_FILE contains the raw 16-byte MS_PW.
"""

import argparse
from pathlib import Path
import runpy
import secrets

from Cryptodome.Cipher import AES


TOOLS = Path(__file__).resolve().parent
SECURE = runpy.run_path(str(TOOLS / "check-csim-secure.py"))
ROOT = SECURE["PEER"]
transform = SECURE["transform"]
ORIGINAL = ROOT["ORIGINAL"]
OPC = ROOT["OPC"]
RAND = ROOT["RAND"]
SQN = ROOT["SQN"]
vector = ROOT["vector"]
xor = ROOT["xor"]
service_key = ROOT["service_key"]

# Published TS 35.208 set 1 OP and set 19 OPc.
SET1_OP = bytes.fromhex("cdc202d5123e20f62b6d676ac72cb318")
SET19_OPC = bytes.fromhex("981d464c7c52eb6e5036234984ad0bcf")
FACTORY_OPERATOR = OPC + b"\x80"
RAW_OPERATOR = SET1_OP + b"\x00"
FIXED_OPERATOR = SET19_OPC + b"\x80"

IMS_KEY = service_key(ORIGINAL, b"IMS")
WLAN_KEY = service_key(ORIGINAL, b"WLAN")
OTA_PAIRS = bytes.fromhex("0002 0104 0106 0107 0108 0301 0603 0702")

# Channel and AUTHENTICATE P2 for each subscription.
ENDPOINTS = {
    "CSIM": (0, 0x81),
    "USIM": (1, 0x81),
    "ISIM": (2, 0x81),
    "WLAN": (0, 0x82),
}

LAST_ROUND = 5


def expect(actual, expected, operation):
    if actual != expected:
        raise AssertionError(f"{operation} returned an unexpected result")


def lv(value):
    return bytes([len(value)]) + value


def opc_from_op(key, op):
    return xor(AES.new(key, AES.MODE_ECB).encrypt(op), op)


def open_apps(cold):
    send = ROOT["open_reader"](cold)
    send(0, 0xa4, 4, 12, ROOT["CSIM"])
    for channel, name in ((1, "USIM"), (2, "ISIM")):
        expect(send(0, 0x70, le=1), bytes([channel]), f"open {name} channel")
        send(channel, 0xa4, 4, 12, ROOT[name])
    return send


def program(send):
    send(0, 0xa4, p2=12, data=bytes.fromhex("6f35"))
    send(0, 0xd6, data=b"\x00")


def generate(send, mask):
    expect(send(0x80, 0x50, p2=2, data=bytes([mask, 0]), le=1),
           b"\x00", f"revision 6 generation mask {mask:02x}")


def commit(send):
    expect(send(0x80, 0xcc, le=1), b"\x00", "COMMIT")


def check_clear_parameters(send):
    expect(send(0x80, 0x54, p2=3, data=b"\x0e", le=0),
           bytes.fromhex("0e010080"), "clear MILENAGE capability query")
    expect(send(0x80, 0x54, p2=3, data=b"\x0f", le=0, sw=0x6982),
           b"", "clear operator query")
    expect(send(0x80, 0x56, p2=3, data=b"\x0d" + lv(FACTORY_OPERATOR),
                le=2, sw=0x6982), b"", "clear operator download")


def secure_operator(send, permanent, *, stage=None):
    """Check the permanent operator and optionally stage (downlink FRESH, operator17)."""
    nonce = secrets.token_bytes(8)
    smck = ROOT["f3"](ORIGINAL, nonce * 2, b"AHAG")
    expect(send(0x80, 0x4a, p2=1, data=nonce, le=1), b"\x00",
           "start secure mode with the permanent CSIM root")

    def read_operator():
        encoded_fresh = send(0x80, 0x4c, p1=1, le=2)
        fresh = int.from_bytes(encoded_fresh, "big")
        if len(encoded_fresh) != 2 or fresh >= 0x8000:
            raise AssertionError("invalid uplink FRESH")
        wire = b"\x0f\x11\x00" + transform(smck, fresh, False, 15, permanent)
        expect(send(0x80, 0x54, p2=3, data=b"\x0f", le=0),
               wire, "secure operator query")

    try:
        read_operator()
        if stage is not None:
            down_fresh, operator = stage
            expect(send(0x80, 0x4c, data=down_fresh.to_bytes(2, "big")),
                   b"", "set downlink FRESH")
            ciphertext = transform(smck, down_fresh, True, 13, operator)
            expect(send(0x80, 0x56, p2=3, data=b"\x0d" + lv(ciphertext), le=2),
                   b"\x0d\x00", "secure operator download")
            read_operator()
    finally:
        expect(send(0x80, 0x4a, p1=1, le=1), b"\x00", "stop secure mode")


def aka(send, app, key, number, *, opc=OPC, replay=False, sw=0x9000):
    channel, p2 = ENDPOINTS[app]
    autn, res, ck, ik = vector(key, number, opc=opc)
    data = (lv(RAND) if channel else RAND) + lv(autn)

    if sw != 0x9000:
        expected = b""
    elif replay:
        auts = vector(key, number, resync=True, opc=opc)
        expected = b"\xdc" + lv(auts) if channel else b"\x01" + auts
    elif channel:
        expected = b"\xdb" + lv(res) + lv(ck) + lv(ik)
        if app == "USIM":
            kc = xor(xor(ck[:8], ck[8:]), xor(ik[:8], ik[8:]))
            expected += lv(kc)
    else:
        expected = b"\x00" + ck + ik + lv(res)

    reply = send(channel, 0x88, p2=p2, data=data, le=0, sw=sw)
    expect(reply, expected, f"{app} AKA at SQN {number:012x}")


def subscription_sqn(round_number):
    # Keep the same IND across rounds and start above the factory SQN.
    return SQN + 32 * (round_number + 1)


def check_active(send, round_number, ehrpd_key, ehrpd_opc, ims_key, *, replay=False):
    number = subscription_sqn(round_number)
    aka(send, "CSIM", ORIGINAL, number, replay=replay)
    aka(send, "USIM", ehrpd_key, number, opc=ehrpd_opc, replay=replay)
    aka(send, "ISIM", ims_key, number, replay=replay)
    # The WLAN subscription starts with its own newly provisioned SQN array.
    aka(send, "WLAN", WLAN_KEY, 32 * round_number, replay=replay)


def install(password):
    send = open_apps(cold=False)
    send(0, 0xa4, p2=12, data=bytes.fromhex("6f36"))
    expect(send(0, 0xb0, le=17), b"\x08" + OTA_PAIRS, "EF.OTA")
    program(send)
    check_clear_parameters(send)
    secure_operator(send, FACTORY_OPERATOR)

    _, root7 = ROOT["exchange"](send, 7)
    generate(send, 0x20)
    n0 = subscription_sqn(0)
    aka(send, "USIM", root7, n0, sw=0x9862)
    aka(send, "WLAN", WLAN_KEY, 32, sw=0x6a81)
    for app in ("CSIM", "USIM", "ISIM"):
        aka(send, app, ORIGINAL, n0)
    commit(send)

    aka(send, "USIM", root7, n0, replay=True)
    n1 = subscription_sqn(1)
    aka(send, "USIM", ORIGINAL, n1, sw=0x9862)
    aka(send, "CSIM", root7, n1, sw=0x9804)
    check_active(send, 1, root7, OPC, ORIGINAL)
    print("T=1 revision 7 eHRPD and initial WLAN provisioning verified")

    generate(send, 0x80)
    secure_operator(send, FACTORY_OPERATOR, stage=(0x4101, RAW_OPERATOR))
    opc7 = opc_from_op(root7, SET1_OP)
    n2 = subscription_sqn(2)
    aka(send, "ISIM", IMS_KEY, n2, sw=0x9862)
    aka(send, "USIM", root7, n2, opc=opc7, sw=0x9862)
    aka(send, "ISIM", ORIGINAL, n1, replay=True)
    commit(send)

    secure_operator(send, RAW_OPERATOR)
    aka(send, "ISIM", IMS_KEY, n1, replay=True)
    aka(send, "USIM", root7, n1, opc=opc7, replay=True)
    aka(send, "ISIM", ORIGINAL, n2, sw=0x9862)
    aka(send, "ISIM", service_key(root7, b"IMS"), n2, sw=0x9862)
    aka(send, "USIM", root7, n2, opc=OPC, sw=0x9862)
    aka(send, "WLAN", IMS_KEY, 64, sw=0x9804)
    check_active(send, 2, root7, opc7, IMS_KEY)
    print("T=1 revision 6 IMS derivation and secure OP download verified")

    _, root8 = ROOT["exchange"](send, 8, password)
    opc8 = opc_from_op(root8, SET1_OP)
    n3 = subscription_sqn(3)
    aka(send, "USIM", root8, n3, opc=opc8, sw=0x9862)
    aka(send, "USIM", root7, n2, opc=opc7, replay=True)
    commit(send)

    aka(send, "USIM", root8, n2, opc=opc8, replay=True)
    aka(send, "USIM", root7, n3, opc=opc7, sw=0x9862)
    check_active(send, 3, root8, opc8, IMS_KEY)
    print("T=1 revision 8 agreement and retained raw OP verified")

    secure_operator(send, RAW_OPERATOR, stage=(0x4102, FIXED_OPERATOR))
    n4 = subscription_sqn(4)
    aka(send, "USIM", root8, n4, opc=SET19_OPC, sw=0x9862)
    commit(send)
    aka(send, "USIM", root8, n3, opc=SET19_OPC, replay=True)
    aka(send, "USIM", root8, n4, opc=opc8, sw=0x9862)
    check_active(send, 4, root8, SET19_OPC, IMS_KEY)

    _, pending = ROOT["exchange"](send, 8, password)
    if pending == root8:
        raise AssertionError("fresh revision 8 agreements produced identical roots")
    secure_operator(send, FIXED_OPERATOR, stage=(0x4103, RAW_OPERATOR))
    aka(send, "USIM", pending, subscription_sqn(LAST_ROUND),
        opc=opc_from_op(pending, SET1_OP), sw=0x9862)
    check_active(send, LAST_ROUND, root8, SET19_OPC, IMS_KEY)
    return root8, pending


def reopen(committed, pending):
    send = open_apps(cold=True)
    expect(send(0x80, 0xcc, le=1, sw=0x6985), b"", "COMMIT after cold remount")
    program(send)
    check_clear_parameters(send)
    secure_operator(send, FIXED_OPERATOR)

    # Check each AUTS against its last accepted SQN before advancing any array.
    check_active(send, LAST_ROUND, committed, SET19_OPC, IMS_KEY, replay=True)
    next_round = LAST_ROUND + 1
    number = subscription_sqn(next_round)
    aka(send, "USIM", pending, number, opc=opc_from_op(pending, SET1_OP), sw=0x9862)
    aka(send, "USIM", pending, number, opc=SET19_OPC, sw=0x9862)
    aka(send, "USIM", committed, number, opc=opc_from_op(committed, SET1_OP), sw=0x9862)
    check_active(send, next_round, committed, SET19_OPC, IMS_KEY)
    print("T=0 verified pending-update discard, permanent OPc and all four AKA replay states")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("install", "reopen"))
    parser.add_argument("state_file", type=Path, metavar="STATE_FILE")
    parser.add_argument("password_file", type=Path, metavar="PASSWORD_FILE")
    args = parser.parse_args()

    if args.phase == "install":
        password = args.password_file.read_bytes()
        if len(password) != 16:
            parser.error("MS_PW must be 16 bytes")
        expect(opc_from_op(ORIGINAL, SET1_OP), OPC, "TS 35.208 set 1 OPc")
        committed, pending = install(password)
        with args.state_file.open("xb") as state:
            state.write(committed + pending)
        print("T=1 verified fixed OPc and staged a final uncommitted rotation")
    else:
        roots = args.state_file.read_bytes()
        if len(roots) != 32:
            parser.error("the peer state must contain two eHRPD roots")
        reopen(roots[:16], roots[16:])


if __name__ == "__main__":
    main()
