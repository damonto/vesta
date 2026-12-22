#!/usr/bin/env python3
"""Relay LTE ProSe reports from the USB/IP card to the local PC3ch test peer."""
import hashlib
from pathlib import Path
import subprocess
import sys

from osmocom.tlv import bertlv_encode_len, bertlv_parse_one_rawtag
from smartcard.CardConnection import CardConnection
from smartcard.System import readers

REPORT = (
    b'<prose-pc3ch-message xmlns="urn:3GPP:ns:ProSe:PC3ch:2014"><USAGE_INFORMATION_REPORT_LIST>'
    b'<transaction-ID>42</transaction-ID><UE-identity><MCC>001</MCC><MNC>01</MNC>'
    b'<MSIN>0123456063</MSIN></UE-identity><usage-information-report sequence-number="0"/>'
    b'</USAGE_INFORMATION_REPORT_LIST></prose-pc3ch-message>'
)
NAF = 'prose-function.mnc001.mcc001.pub.3gppnetwork.org'
USIM = bytes.fromhex('a0000000871002ff49ff0589')


def tlv(tag, value):
    return bytes([tag]) + bertlv_encode_len(len(value)) + value


def fields(data):
    while data:
        tag, _, value, data = bertlv_parse_one_rawtag(data)
        yield tag, value


def run(phase):
    protocol = CardConnection.T1_protocol if phase == 'install' else CardConnection.T0_protocol
    reader, = [r for r in readers() if 'Vesta eUICC' in str(r)]
    card = reader.createConnection()
    card.connect(protocol)

    def transmit(command):
        data, sw1, sw2 = card.transmit(list(command))
        if sw1 == 0x61:
            data, sw1, sw2 = card.transmit([0, 0xc0, 0, 0, sw2])
        if sw1 == 0x91:
            return bytes(data), sw2
        if (sw1, sw2) != (0x90, 0):
            raise ValueError(f'{command[:4].hex()} returned {sw1:02x}{sw2:02x}')
        return bytes(data), None

    def command(ins, data):
        return transmit(bytes([0x80, ins, 0, 0, len(data)]) + data)[1]

    tp = bytearray(33)
    tp[32] = 8
    if phase == 'reopen':
        tp[:17] = bytes.fromhex('00008102010c00000000000f2000000001')
        tp[21] = 0x10
    assert command(0x10, tp) is None
    fragment = REPORT[:243] if phase == 'install' else REPORT[243:]
    # TS 102 223 §6.10.8 permits additional octets after both device identities.
    devices = bytes.fromhex("8281aa") if phase == "reopen" else bytes.fromhex("8281")
    envelope = tlv(0x82, devices) + tlv(0xf4, fragment)
    if phase == 'reopen':
        envelope += tlv(0xf0, b'')
    pending = command(0xc2, tlv(0xdf, envelope))
    if phase == 'install':
        assert pending is None
        print('T=1 stored a 243-byte ProSe ENVELOPE ahead of the cold restart')
        return
    assert pending is not None
    peer_path = Path(__file__).with_name('prose-ctf.py')
    with subprocess.Popen([sys.executable, peer_path, NAF, '42'],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as peer:
        incoming = bytearray()
        closed = False
        observed = []
        for _ in range(128):
            if pending is None:
                if closed:
                    break
                assert incoming, 'BIP waited for an empty test endpoint'
                event = bytes.fromhex('99010982028281b8028300') + tlv(0xb7, bytes([min(len(incoming), 255)]))
                pending = command(0xc2, tlv(0xd6, event))
                assert pending is not None
            fetched, _ = transmit(bytes([0x80, 0x12, 0, 0, pending]))
            outer, = fields(fetched)
            assert outer[0] == 0xd0
            command_data = dict(fields(outer[1]))
            details = command_data[0x81]
            kind = details[1]
            observed.append(kind)
            response = tlv(0x81, details) + bytes.fromhex('82028281830100')
            if kind == 1:
                assert details[2] == 1 and command_data[0x92] == bytes.fromhex('013f007fff6fd6')
                assert command_data[0xaf] == USIM
                transmit(bytes.fromhex('00a4040c0c') + USIM)
                ik = bytes(range(2, 16)) + bytes([0, 1])
                mac = bytes(a ^ b for a, b in zip(bytes.fromhex('0001020305258607'), hashlib.sha256(ik).digest()))
                challenge = bytes.fromhex('0088008423dd10') + bytes(16) + bytes.fromhex('100304050606288000') + mac
                transmit(challenge)
                transmit(bytes.fromhex('00a4000c026fd6'))
                transmit(bytes.fromhex('00d60011190362746914') + b'2099-05-28T13:20:00Z')
            elif kind == 0x40:
                assert command_data[0xbc] == bytes.fromhex('0201bb')
                assert command_data[0xbe] == bytes.fromhex('21c0000201')
                response += bytes.fromhex('b8028300b50103b9020080')
            elif kind == 0x43:
                peer.stdin.write(command_data[0xb6].hex() + '\n')
                peer.stdin.flush()
                line = peer.stdout.readline()
                assert line, 'PC3ch test peer closed early'
                incoming.extend(bytes.fromhex(line.strip()))
                response += bytes.fromhex('b70180')
            elif kind == 0x42:
                size = command_data[0xb7][0]
                payload = incoming[:size]
                del incoming[:size]
                response += tlv(0xb6, payload) + tlv(0xb7, bytes([min(len(incoming), 255)]))
            elif kind == 0x41:
                closed = True
            else:
                assert kind == 5
            pending = command(0x14, response)
        peer.stdin.close()
        assert peer.wait(timeout=5) == 0
        assert closed and pending is None and {1, 0x40, 0x43, 0x42, 0x41} <= set(observed)
        print('T=0 completed GBA refresh and the authenticated PC3ch report after cold restart')


if __name__ == '__main__':
    run(sys.argv[1])
