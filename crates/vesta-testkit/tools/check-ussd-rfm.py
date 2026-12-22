#!/usr/bin/env python3
"""Verify TS 31.115 §6 secured USSD using pySim and a Linux PC/SC reader."""
import argparse

from osmocom.tlv import bertlv_encode_len, bertlv_parse_one_rawtag
from pySim.ota import OtaDialectCatTp, OtaKeyset, SPI
from smartcard.CardConnection import CardConnection
from smartcard.System import readers


class UssdCodec(OtaDialectCatTp):
    # TS 31.115 §6 uses the generic TS 102 225 packet with USSD identifiers.
    CPI = 0x03
    RPI = 0x04


def tlv(tag, value):
    return bytes([tag]) + bertlv_encode_len(len(value)) + value


def fields(data):
    while data:
        tag, _, value, data = bertlv_parse_one_rawtag(data)
        yield tag & 0x7f, value


def main(phase):
    h = bytes.fromhex
    keys = OtaKeyset("aes_cbc", 1, bytes(range(16)), "aes_cmac", 1, bytes(range(16, 32)))
    codec = UssdCodec()
    spi = SPI.parse(h("1e19"))
    tar = h("b0ff01")
    select, read = h("00a4000c022f71"), h("00b0000002")
    [reader] = [r for r in readers() if "Vesta" in str(r)]
    card = reader.createConnection()
    card.connect(CardConnection.T0_protocol if phase in ("finish", "toolkit-reopen", "csim-reopen") else CardConnection.T1_protocol)

    def transmit(apdu):
        data, sw1, sw2 = card.transmit(list(apdu))
        assert (sw1, sw2) == (0x90, 0) or sw1 == 0x91, f"{apdu[:4].hex()}: {sw1:02x}{sw2:02x}"
        return bytes(data), sw2 if sw1 == 0x91 else None

    def command(ins, data, le=False):
        return transmit(bytes([0x80, ins, 0, 0, len(data)]) + data + (bytes(1) if le else b""))

    def envelope(string):
        assert 1 <= len(string) <= 160
        data = tlv(0xd9, h("82028381") + tlv(0x8a, bytes([0x96]) + string))
        return h("80c20000") + bytes([len(data)]) + data + bytes(1)

    def download(string):
        return transmit(envelope(string))

    def verify(packet, counter, status, content, coding="compact"):
        report, _ = codec.decode_resp(keys, spi, packet, remote_format=coding)
        assert report.tar == tar and int.from_bytes(report.cntr, "big") == counter
        assert int(report.response_status) == status and report.secured_data == content, (
            counter, int(report.response_status), report.secured_data.hex()
        )

    def fetch_receipt_part(pending):
        assert pending is not None
        fetched, _ = transmit(h("80120000") + bytes([pending]))
        tag, _, body, rest = bertlv_parse_one_rawtag(fetched)
        assert tag == 0xd0 and not rest
        items = dict(fields(body))
        details = items[1]
        assert details[1:] == h("1200") and items[2] == h("8183")
        string = items[0x0a]
        assert 5 < len(string) <= 161 and string[:2] == h("9605")
        return details, string

    def collect_receipt(pending, before_ack=None):
        received = bytearray()
        group = None
        for seq in range(1, 256):
            details, string = fetch_receipt_part(pending)
            ref, total, number = string[2:5]
            assert number == seq and 1 < total <= 255
            if group is None:
                group = (ref, total)
            assert group == (ref, total)
            received.extend(string[5:])
            if before_ack:
                before_ack()
            _, pending = command(0x14, tlv(0x81, details) + h("820282818301008d0104"))
            if seq == total:
                assert pending is None
                break
            assert pending is not None
        return bytes(received)

    # Advertise SEND USSD and USSD application mode.
    terminal = bytearray(23)
    terminal[3], terminal[22] = 8, 0x80
    if phase not in ("deferred", "deferred-reopen"):
        assert command(0x10, terminal) == (b"", None)
    if phase in ("deferred", "deferred-reopen"):
        display = h("8103072100820281028d020441")
        terminal[2] = 1
        _, pending = command(0x10, terminal)
        def send_script(counter, body):
            keys.cntr = counter
            return download(bytes([1]) + codec.encode_cmd(keys, tar, spi, tlv(0xaa, body)))

        def check_final(pending, counter, result):
            fetched, _ = transmit(h("80120000") + bytes([pending]))
            tag, _, body, rest = bertlv_parse_one_rawtag(fetched)
            items = dict(fields(body))
            assert tag == 0xd0 and not rest and items[1][1:] == h("1200")
            assert items[2] == h("8183") and items[0x0a][:2] == h("9601")
            verify(items[0x0a][2:], counter, 0, result, "expanded")
            assert command(0x14, tlv(0x81, items[1]) + h("820282818301008d0104")) == (b"", None)

        if phase == "deferred-reopen":
            check_final(pending, 64, h("ab06800101810101"))
            transmit(select)
            assert transmit(read)[0] == h("dd62")
            print("Verified reset discards suspended USSD write and delivers the reserved failure receipt")
            return
        assert pending is None
        transmit(select)
        for counter, marker in [(62, h("dd62")), (64, h("dead"))]:
            _, pending = send_script(counter - 1, tlv(0x81, display))
            assert pending == len(display) + 2
            body = h("810181") + tlv(0x22, select) + h("810182") + tlv(0x22, h("00d6000002") + marker)
            data, waiting = send_script(counter, body)
            assert data[:1] == bytes([1]) and waiting == pending
            verify(data[1:], counter, 8, b"")
            if counter == 64:
                return  # Cold reset before the proactive session ends.
            assert transmit(h("80120000") + bytes([pending]))[0] == tlv(0xd0, display)
            assert transmit(read)[0] == h("dd60")
            _, pending = command(0x14, h("810307210082028281830100"))
            assert transmit(read)[0] == h("dd60")
            check_final(pending, counter, h("ab03800103"))
            assert transmit(read)[0] == marker
            print("Verified USSD more-time result and single SEND USSD acknowledgement before the deferred write")
        return
    if phase.startswith("csim-"):
        usim = h("a0000000871002ff49ff0589")
        csim = h("a0000003431002f310ffff89020000ff")

        def select_naa(aid):
            return transmit(h("00a4040c") + bytes([len(aid)]) + aid)[1]

        def cdma_capability(enabled):
            terminal[19] = 8 if enabled else 0
            return command(0x10, terminal)[1]

        def service44(enabled):
            transmit(h("00a4000c026f32"))
            transmit(h("0020000a08") + b"5" * 8)
            old, _ = transmit(h("00b0000501"))
            transmit(h("00d6000501") + bytes([(old[0] & 0xf7) | (8 if enabled else 0)]))

        def parts(reference, counter, marker):
            keys.cntr = counter
            script = [select, h("00d6000002") + marker] + [read] * 30
            packet = codec.encode_cmd(keys, tar, spi, script, remote_format="expanded")
            assert 156 < len(packet) <= 312
            return [bytes([5, reference, 2, n]) + part
                    for n, part in enumerate((packet[:156], packet[156:]), 1)]

        def stage(usim_parts, csim_parts):
            # Retransmit each trailing segment after the other NAA used the same reference.
            for _ in range(2):
                for aid, tail in ((usim, usim_parts[1]), (csim, csim_parts[1])):
                    assert select_naa(aid) is None
                    assert download(tail) == (b"", None)

        def finish(head, counter):
            response, pending = download(head)
            assert response[:1] == bytes([1])
            verify(response[1:], counter, 12, b"")
            return pending

        def check_receipt(pending, counter, marker):
            expected = tlv(0xab, h("800120") + tlv(0x23, marker + h("9000")) * 30)
            verify(collect_receipt(pending), counter, 0, expected, "expanded")

        later_usim = parts(0x47, 8, h("ad43"))
        later_csim = parts(0x47, 7, h("cd42"))
        if phase == "csim-install":
            assert select_naa(csim) is None
            service44(False)
            keys.cntr = 4
            single = bytes([1]) + codec.encode_cmd(keys, tar, spi, select + read)
            assert card.transmit(list(envelope(single)))[1:] == (0x69, 0x85)
            assert select_naa(usim) is None
            response, pending = download(single)
            assert pending is None and response[:1] == bytes([1])
            verify(response[1:], 4, 0, h("0290001234"))
            assert select_naa(csim) is None
            service44(True)
            first_usim = parts(0x46, 5, h("ad40"))
            first_csim = parts(0x46, 6, h("cd41"))
            stage(first_usim, first_csim)
            assert select_naa(usim) is None
            check_receipt(finish(first_usim[0], 5), 5, h("ad40"))
            assert select_naa(csim) is None
            assert finish(first_csim[0], 6) is None
            stage(later_usim, later_csim)
            _, unacknowledged = fetch_receipt_part(cdma_capability(True))
            assert unacknowledged[4] == 1
            print("Verified per-NAA service checks and staged overlapping USSD references with a fetched CSIM receipt")
        else:
            assert select_naa(usim) is None
            assert cdma_capability(True) is None
            check_receipt(select_naa(csim), 6, h("cd41"))
            assert cdma_capability(False) is None
            assert finish(later_csim[0], 7) is None
            assert select_naa(usim) is None
            assert cdma_capability(True) is None
            check_receipt(finish(later_usim[0], 8), 8, h("ad43"))
            check_receipt(select_naa(csim), 7, h("cd42"))

            # An unrelated USIM acknowledgement must not resume the CSIM's
            # retained RFM write. Observe the file on a separate channel.
            terminal[3] = 0
            assert command(0x10, terminal) == (b"", None)
            assert select_naa(usim) is None
            usim_receipt = parts(0x48, 9, h("ad09"))
            assert download(usim_receipt[1]) == (b"", None)
            assert finish(usim_receipt[0], 9) is None
            channel, _ = transmit(h("0070000001"))
            assert len(channel) == 1 and 1 <= channel[0] <= 3
            transmit(channel + h("a4000c023f00"))
            fcp, _ = transmit(channel + h("a40004022f7100"))
            assert select_naa(csim) is None
            keys.cntr = 10
            body = (tlv(0x22, h("00a40004022f7100")) * 8 + h("810182")
                    + tlv(0x22, h("00d6000002cd0a")))
            early = bytes([1]) + codec.encode_cmd(keys, tar, spi, tlv(0xaa, body))
            assert finish(early, 10) is None
            assert select_naa(usim) is None
            terminal[3] = 8
            check_receipt(cdma_capability(True), 9, h("ad09"))

            def before_csim_ack():
                assert transmit(channel + h("b0000002"))[0] == h("ad09")

            before_csim_ack()
            receipt = collect_receipt(select_naa(csim), before_csim_ack)
            expected = tlv(0xab, h("800109") + tlv(0x23, fcp + h("9000")) * 8)
            verify(receipt, 10, 0, expected, "expanded")
            assert transmit(channel + h("b0000002"))[0] == h("cd0a")
            print("Verified cold-reopened USIM and CSIM fragments, independent long receipts and CSIM retransmission")
            print("Verified that only the CSIM's final acknowledgement releases its retained RFM write")
        return
    if phase.startswith("toolkit-"):
        tar = h("b1ff01")
        keys.cntr = 4
        payload = bytes(range(165))
        packet = codec.encode_cmd(keys, tar, spi, payload)
        parts = [bytes([5, 23, 2, i + 1]) + packet[i*156:(i+1)*156] for i in range(2)]

        def select_app(instance):
            transmit(h("00a4040c07f05645535401") + bytes([instance]))

        def query():
            return transmit(h("8041000009"))[0]

        if phase == "toolkit-install":
            select_app(3)
            assert card.transmit(list(h("80400000")))[1:] == (0x6f, 0x12)
            select_app(2)
            transmit(h("80400000"))
            select_app(1)
            transmit(h("80400100"))
            assert download(parts[1]) == (b"", None)
            first = tlv(0xd9, h("82028381") + tlv(0x8a, bytes([0x96]) + parts[0]))
            assert card.transmit(list(h("80c20000") + bytes([len(first)]) + first + bytes(1)))[1:] == (0x93, 0)
            transmit(h("80400000"))
            reply, pending = download(parts[0])
            assert pending is None and reply[0] == 1
            verify(reply[1:], 4, 0, h("0501a4"))
            assert query() == h("0001001e00a500a401"), query().hex()
            select_app(2)
            assert query() == bytes(9)
        else:
            select_app(1)
            assert query() == h("0001001e00a500a401")
            assert download(parts[1]) == (b"", None)
            reply, _ = download(parts[0])
            verify(reply[1:], 4, 2, b"")
            tar = h("b1ff03")
            keys.cntr = 5
            reply, _ = download(bytes([1]) + codec.encode_cmd(keys, tar, spi, b"AB"))
            verify(reply[1:], 5, 0, h("050142"))
            select_app(2)
            assert query() == h("0001001a0002414200")
            keys.cntr = 6
            empty = bytes([1]) + codec.encode_cmd(keys, tar, spi, b"")
            # The applet posts false on an empty payload. T=0 must preserve
            # the warning status alongside the authenticated response.
            reply, sw1, sw2 = card.transmit(list(envelope(empty)))
            assert (sw1, sw2) == (0x62, 0) and reply[0] == 1
            verify(bytes(reply[1:]), 6, 0, h("050100"))
            assert query() == h("0002") + (1 + len(empty)).to_bytes(2, "big") + bytes(5)
        print("Verified formatted USSD TAR routing, USAT handler fields and secured receipt", phase)
        return
    if phase == "ram-unlock":
        tar = h("c00003")
        keys.cntr = 13
        unlock = h("80f0400007f056455354d001")
        script = tlv(0xaa, h("810182") + tlv(0x22, unlock))
        data, pending = download(bytes([1]) + codec.encode_cmd(keys, tar, spi, script))
        assert pending is None and data[:1] == bytes([1])
        verify(data[1:], 13, 0, h("ab03800101"), "expanded")
        print("Verified USSD RAM unlock following a secured cell broadcast lock")
        return
    keys.cntr = 40
    commands = [select, h("00d6000002dd40")] + [read] * 30
    packet = codec.encode_cmd(keys, tar, spi, commands, remote_format="expanded")
    parts = [packet[pos:pos + 156] for pos in range(0, len(packet), 156)]
    assert len(parts) == 2
    parts = [bytes([5, 0x47, len(parts), i]) + part for i, part in enumerate(parts, 1)]

    if phase == "stage":
        keys.cntr = 39
        single = bytes([1]) + codec.encode_cmd(keys, tar, spi, select + read)
        data, pending = download(single)
        assert pending is None and data[:1] == bytes([1])
        verify(data[1:], 39, 0, h("029000bc02"))
        assert download(parts[1]) == (b"", None)
        assert download(parts[1]) == (b"", None)
        print("Verified single USSD receipt and staged the duplicate trailing segment")
        return

    data, pending = download(parts[0])
    assert pending is not None and data[:1] == bytes([1])
    verify(data[1:], 40, 12, b"")
    # An unformatted download without subscribers has no response data.
    # T=0 still performs GET RESPONSE after the outstanding FETCH notice.
    assert download(bytes([0, 0x41])) == (b"", pending)
    # Expect the complete authenticated receipt via SEND USSD in sequence.
    received = collect_receipt(pending)
    expected = tlv(0xab, h("800120") + tlv(0x23, h("dd409000")) * 30)
    verify(bytes(received), 40, 0, expected, "expanded")
    # In direct mode the UICC first delivers the complete FACILITY return result.
    marker = h("810182")
    keys.cntr = 41
    body = tlv(0x22, select) + marker + tlv(0x22, h("00d6000002dd41"))
    direct, pending = download(bytes([1]) + codec.encode_cmd(keys, tar, spi, tlv(0xaa, body)))
    assert pending is None and direct[:1] == bytes([1])
    verify(direct[1:], 41, 0, h("ab03800102"), "expanded")
    transmit(select)
    assert transmit(read)[0] == h("dd41")

    # A longer early receipt must finish all SEND USSD segments before the write.
    fcp_select = h("00a40004022f7100")
    fcp, _ = transmit(fcp_select)
    keys.cntr = 42
    body = tlv(0x22, fcp_select) * 8 + marker + tlv(0x22, h("00d6000002dd42"))
    notice, pending = download(bytes([1]) + codec.encode_cmd(keys, tar, spi, tlv(0xaa, body)))
    assert pending is not None and notice[:1] == bytes([1])
    verify(notice[1:], 42, 12, b"")

    def before_ack():
        assert transmit(read)[0] == h("dd41")

    report = collect_receipt(pending, before_ack)
    verify(report, 42, 0, tlv(0xab, h("800109") + tlv(0x23, fcp + h("9000")) * 8), "expanded")
    assert transmit(read)[0] == h("dd42")
    print("Verified direct and segmented USSD early receipts and deferred file writes")
    print("Verified cold-reopened USSD assembly, status 0C and segmented SEND USSD receipt")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=["stage", "finish", "ram-unlock", "toolkit-install", "toolkit-reopen",
                                          "csim-install", "csim-reopen", "deferred", "deferred-reopen"])
    main(parser.parse_args().phase)
