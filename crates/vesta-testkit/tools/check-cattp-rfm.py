#!/usr/bin/env python3
"""Drive a protected PUSH and RFM exchange over a terminal-emulated BIP channel."""
from collections import deque
import sys

from osmocom.tlv import bertlv_encode_len, bertlv_parse_one_rawtag
from pySim.cattp import CatTpConnection
from pySim.ota import OtaDialectCatTp, OtaDialectSms, OtaKeyset, SPI
from smartcard.CardConnection import CardConnection
from smartcard.System import readers

h = bytes.fromhex


def tlv(tag, value):
    return bytes([tag]) + bertlv_encode_len(len(value)) + value


def contents(data, tag):
    actual, _, value, rest = bertlv_parse_one_rawtag(data)
    assert actual == tag and not rest, f"expected single {tag:02x} object"
    return value


def main(suspension=False, ram_phase=None):
    max_pdu = 80 if suspension or ram_phase else 48
    [reader] = [r for r in readers() if "Vesta" in str(r)]
    card = reader.createConnection()
    card.connect(CardConnection.T0_protocol if ram_phase == "reopen" else CardConnection.T1_protocol)
    keys = OtaKeyset("aes_cbc", 1, bytes(range(16)), "aes_cmac", 1, bytes(range(16, 32)))
    target = h("c00003" if ram_phase else "b0ff01")
    received = []
    next_command = deque()

    def receive(connection, packet):
        received.append(packet)
        if next_command:
            # Carry the next script and the cumulative PoR ACK in the same PDU.
            connection.send_sdu(next_command.popleft())

    peer = CatTpConnection(1025, max_pdu=max_pdu, max_sdu=1024, window=1, on_sdu=receive)
    peer.listen()
    incoming = deque()

    def transmit(command):
        data, sw1, sw2 = card.transmit(list(command))
        assert sw1 == 0x91 or (sw1, sw2) == (0x90, 0), f"{command[:4].hex()} -> {sw1:02x}{sw2:02x}"
        return bytes(data), sw2 if sw1 == 0x91 else None

    def send_data(ins, data):
        return transmit(bytes([0x80, ins, 0, 0, len(data)]) + data)

    def drain(pending, before_peer_ack=None, reset_before_final_ack=False, on_display=None):
        for _ in range(300):
            incoming.extend(peer.pop_tx())
            if pending is None:
                if not incoming:
                    return
                event = h("99010982028281b8028300b701") + bytes([len(incoming[0])])
                _, pending = send_data(0xc2, tlv(0xd6, event))
                continue
            command, _ = transmit(h("80120000") + bytes([pending]))
            fields = contents(command, 0xd0)
            _, _, details, rest = bertlv_parse_one_rawtag(fields)
            _, _, _, rest = bertlv_parse_one_rawtag(rest)
            kind = details[1]
            result = tlv(0x81, details) + h("82028281830100")
            if kind == 0x40:
                assert rest == h("b50103b9020400bc03011000be05217f000001"), "OPEN CHANNEL parameters"
                result = tlv(0x81, details) + h("82028281830107b8028300b50103b90200") + bytes([max_pdu])
            elif kind == 0x42:
                if before_peer_ack:
                    before_peer_ack()
                    if received:
                        before_peer_ack = None
                packet = incoming.popleft()
                result += tlv(0xb6, packet) + h("b70100")
            elif kind == 0x43:
                peer.on_pdu(contents(rest, 0xb6))
                if reset_before_final_ack and received:
                    assert peer.pop_tx(), "expected final ACK to withhold"
                    peer.close()
                    reset_before_final_ack = False
                result += h("b701") + bytes([max_pdu])
            elif kind == 0x21:
                assert on_display is not None
                if on_display():
                    return  # The test reset the card instead of answering DISPLAY TEXT.
            else:
                assert kind == 5, f"unexpected proactive command {kind:02x}"
            _, pending = send_data(0x14, result)
        raise AssertionError("BIP command sequence did not finish")

    def push(counter, operation, fields):
        keys.cntr = counter
        command = bytes([0x80, 0xec, 1, operation, len(fields)]) + fields
        packet = OtaDialectSms().encode_cmd(keys, target, SPI.parse(h("1e00")), command)
        user_data = h("027000") + packet
        deliver = h("400291217ff662219100000000") + bytes([len(user_data)]) + user_data
        _, pending = send_data(0xc2, tlv(0xd1, h("82028381") + tlv(0x8b, deliver)))
        assert pending is not None
        drain(pending)

    transmit(h("801000001100000102010c00000000000f2000000002"))
    if ram_phase:
        base = 8 if ram_phase == "reopen" else 4
    else:
        base = 50 if suspension else 30
    push(base, 1, h("b9020400bc03011000be05217f000001"))
    push(base + 1, 2, h("bc03000401"))
    assert peer.state == "OPEN"
    if ram_phase:
        codec = OtaDialectCatTp()
        spi = SPI.parse(h("1e19"))
        # A successful early receipt starts DISPLAY TEXT on acknowledgement. The
        # next packet requests suspension and resumes with the same SSD backend.
        display = h("8103072100820281028d020441")
        start = tlv(0xaa, h("810182") + tlv(0x81, display))
        query = h("80f240020c4f07f056455354d0015c014f00")
        script = tlv(0xaa, h("810181") + tlv(0x22, query))
        keys.cntr = base + 2
        first = codec.encode_cmd(keys, target, spi, start)
        keys.cntr = base + 3
        second = codec.encode_cmd(keys, target, spi, script)
        next_command.append(second)
        peer.send_sdu(first)
        displays = []

        def before_display_response():
            assert len(received) == 1
            displays.append(True)

        drain(None, on_display=before_display_response)
        assert len(displays) == 1 and len(received) == 2
        for counter, expected in [(base + 2, "ab03800101"),
                                  (base + 3, "ab12800102230de3094f07f056455354d0019000")]:
            report, _ = codec.decode_resp(keys, spi, received.pop(0), remote_format="expanded")
            assert report.tar == target and int.from_bytes(report.cntr, "big") == counter
            assert int(report.response_status) == 0 and report.secured_data == h(expected)
        peer.send_sdu(second)
        drain(None)
        report, _ = codec.decode_resp(keys, spi, received.pop(), remote_format="expanded")
        assert int(report.response_status) == 2 and not report.secured_data
        print(f"Verified SSD CAT-TP PUSH, early PoR, suspended GET STATUS and replay receipt ({ram_phase})")
        return
    # Both TARs belong to the application that opened this link. A long expanded
    # command and its receipt exercise long-form BER lengths and CAT-TP segmentation.
    keys.cntr = 32
    alias = h("b0ff02")
    spi = SPI.parse(h("1e19"))
    codec = OtaDialectCatTp()
    select = h("00a4000c022f71")
    write = h("00d6000002ca7e")
    read = h("00b0000002")
    transmit(select)
    before, _ = transmit(read)
    marker = h("810182")
    if suspension:
        # Each early PoR is acknowledged in the same PDU as the next command.
        # Its tail starts DISPLAY TEXT just before that next command is examined.
        display = h("8103072100820281028d020441")
        for counter, reset in [(52, False), (54, True)]:
            keys.cntr = counter
            start = codec.encode_cmd(keys, alias, spi, tlv(0xaa, marker + tlv(0x81, display)))
            keys.cntr += 1
            value = h("dead" if reset else "aabb")
            body = h("810181") + tlv(0x22, select) + tlv(0x22, h("00d6000002") + value)
            packet = codec.encode_cmd(keys, alias, spi, tlv(0xaa, body))
            assert len(packet) <= max_pdu - 18
            next_command.append(packet)
            before, _ = transmit(read)
            assert before != value
            displays = []

            def verify_suspended():
                assert len(received) == 1 and transmit(read)[0] == before
                displays.append(True)
                if reset:
                    card.disconnect()
                    card.connect(CardConnection.T1_protocol)
                    transmit(select)
                    return True

            peer.send_sdu(start)
            drain(None, on_display=verify_suspended)
            assert len(displays) == 1
            expected = ["ab03800101"] if reset else ["ab03800101", "ab0780010323029000"]
            assert len(received) == len(expected)
            for index, result in enumerate(expected):
                report, _ = codec.decode_resp(keys, spi, received.pop(0), remote_format="expanded")
                assert report.tar == alias and int.from_bytes(report.cntr, "big") == counter + index
                assert int(report.response_status) == 0 and report.secured_data == h(result)
            assert transmit(read)[0] == (before if reset else value)
        print("Verified suspended CAT-TP receipt after DISPLAY TEXT and cancellation on reset")
        return

    assert before != h("ca7e")
    # The card must retain the old value through the last outbound PDU.
    # Only the peer's cumulative ACK permits the trailing write.
    script = tlv(0xaa, tlv(0x22, select) + tlv(0x22, read) * 30 + marker + tlv(0x22, write))
    packet = codec.encode_cmd(keys, alias, spi, script)

    def verify_before_ack():
        assert transmit(read)[0] == before

    for status in (0, 2):
        peer.send_sdu(packet)
        drain(None, verify_before_ack if status == 0 else None)
        assert len(received) == 1, "expected one authenticated response"
        report, _ = codec.decode_resp(keys, spi, received.pop(), remote_format="expanded")
        assert report.tar == alias and int.from_bytes(report.cntr, "big") == 32
        assert int(report.response_status) == status
        expected = tlv(0xab, h("800120") + tlv(0x23, before + h("9000")) * 30) if status == 0 else b""
        assert report.secured_data == expected
        assert transmit(read)[0] == h("ca7e")
    # A peer can receive the PoR and close before its final ACK reaches the card.
    keys.cntr = 33
    script = tlv(0xaa, tlv(0x22, select) + marker + tlv(0x22, h("00d6000002dead")))
    peer.send_sdu(codec.encode_cmd(keys, alias, spi, script))
    drain(None, reset_before_final_ack=True)
    assert len(received) == 1 and peer.state == peer.CLOSE_WAIT
    report, _ = codec.decode_resp(keys, spi, received.pop(), remote_format="expanded")
    assert report.tar == alias and int.from_bytes(report.cntr, "big") == 33
    assert int(report.response_status) == 0 and report.secured_data == h("ab03800102")
    assert transmit(read)[0] == h("ca7e")
    print("Verified loss of the CAT-TP link before the final receipt ACK")
    print("Verified SMS PUSH, CAT-TP handshake, segmented early RFM receipt, write after peer ACK and replay receipt")


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", nargs="?", choices=("suspension", "ram-install", "ram-reopen"))
    mode = parser.parse_args().mode
    main(suspension=mode == "suspension",
         ram_phase=mode.removeprefix("ram-") if mode and mode.startswith("ram-") else None)
