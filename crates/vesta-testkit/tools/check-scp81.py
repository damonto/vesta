#!/usr/bin/env python3
"""Run a loopback TLS-PSK administration server and a PC/SC BIP terminal."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from http.client import parse_headers
from pathlib import Path
import socket
import ssl
import sys
import time

from osmocom.tlv import bertlv_encode_len, bertlv_parse_one_rawtag
from pySim.esim.saip import ProfileElementSequence
from pySim.ota import OtaDialectSms, OtaKeyset, SPI
from smartcard.CardConnection import CardConnection
from smartcard.System import readers


def tlv(tag, value):
    return bytes([tag]) + bertlv_encode_len(len(value)) + value


def fields(data):
    while data:
        tag, _, value, data = bertlv_parse_one_rawtag(data)
        yield tag, value


PROTOCOL = "globalplatform-remote-admin/1.0"
MEDIA = "application/vnd.globalplatform.card-content-mgt"


def serve(listener, psk, identity, http, expected, version, interrupt, query_tag):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = context.maximum_version = version
    context.set_ciphers("PSK-AES128-CBC-SHA256")
    context.set_psk_server_callback(lambda name: psk if name == identity else b"")
    conn, _ = listener.accept()
    conn.settimeout(10)
    with conn, context.wrap_socket(conn, server_side=True, suppress_ragged_eofs=False) as tls:
        assert tls.version() == ("TLSv1.3" if version == ssl.TLSVersion.TLSv1_3 else "TLSv1.2")
        assert tls.cipher()[0] in ("TLS_AES_128_GCM_SHA256", "TLS_AES_128_CCM_SHA256", "PSK-AES128-CBC-SHA256")
        with tls.makefile("rb") as stream:
            for uri in [http[0x8c], b"/result"]:
                assert stream.readline(512) == b"POST " + uri + b" HTTP/1.1\r\n"
                headers = parse_headers(stream)
                assert headers["Host"] == http[0x8a].decode()
                assert headers["X-Admin-From"] == http[0x8b].decode()
                assert headers["X-Admin-Protocol"] == PROTOCOL
                if uri == b"/result":
                    assert headers["Content-Type"] == MEDIA + "-response;version=1.0"
                    assert headers["X-Admin-Script-Status"] == "ok"
                    assert int(headers["Content-Length"]) == len(expected)
                    assert stream.read(len(expected)) == expected
                    if interrupt:
                        # Drop TCP halfway through the reply after verifying the script result.
                        tls.sendall(b"HTTP/1.1 204 No")
                        break
                    tls.sendall(f"HTTP/1.1 204 No Content\r\nX-Admin-Protocol: {PROTOCOL}\r\n\r\n".encode())
                    assert stream.read(1) == b""  # A clean TLS close_notify is required.
                    break
                assert int(headers.get("Content-Length", 0)) == 0
                script = tlv(0xaa, tlv(0x22, bytes([0x80, 0xca, 0, query_tag, 0])))
                # Separate TLS records exercise incremental HTTP parsing across BIP reads.
                tls.sendall(f"HTTP/1.1 200 OK\r\nX-Admin-Protocol: {PROTOCOL}\r\n".encode())
                tls.sendall((f"Content-Type: {MEDIA};version=1.0\r\nContent-Length: {len(script)}\r\n"
                             "X-Admin-Next-URI: /result\r\n\r\n").encode() + script)

    if interrupt:
        conn, _ = listener.accept()
        conn.settimeout(10)
        with conn, context.wrap_socket(conn, server_side=True) as tls, tls.makefile("rb") as stream:
            assert stream.readline(512) == b"POST /result HTTP/1.1\r\n"
            headers = parse_headers(stream)
            assert headers["X-Admin-Resume"] == "true"
            assert headers["X-Admin-Protocol"] == PROTOCOL
            assert headers["Host"] == http[0x8a].decode()
            assert headers["X-Admin-From"] == http[0x8b].decode()
            assert "Content-Length" not in headers and "X-Admin-Script-Status" not in headers
            tls.sendall(f"HTTP/1.1 204 No Content\r\nX-Admin-Protocol: {PROTOCOL}\r\n\r\n".encode())
            assert stream.read(1) == b""


def answer_dns(sock, name, with_ipv6):
    # Python socket transports one UDP query and response at a time.
    for kind in (28, 1):
        packet, addr = sock.recvfrom(512)
        assert packet[2:12] == bytes.fromhex("01000001000000000000")
        assert packet[12:] == name + kind.to_bytes(2, "big") + b"\x00\x01"
        n = int(kind == 1 or with_ipv6)
        reply = packet[:2] + bytes.fromhex("81800001") + n.to_bytes(2, "big") + bytes(4) + packet[12:]
        if kind == 1:
            reply += bytes.fromhex("c00c000100010000001e00047f000001")
        elif with_ipv6:
            reply += bytes.fromhex("c00c001c00010000001e0010") + socket.inet_pton(socket.AF_INET6, "::1")
        sock.sendto(reply, addr)


def terminal(card, endpoint, triggers, dns_port, dns_address, refuse_discovery, restart_phase=None):
    def transmit(command):
        data, sw1, sw2 = card.transmit(list(command))
        assert sw1 == 0x91 or (sw1, sw2) == (0x90, 0), f"{command[:4].hex()} -> {sw1:02x}{sw2:02x}"
        return bytes(data), sw2 if sw1 == 0x91 else None

    def send(ins, body):
        return transmit(bytes([0x80, ins, 0, 0, len(body)]) + body)

    with ExitStack() as resources:
        sock = None
        incoming = bytearray()
        profile = bytes.fromhex("00000102010c00000000000f2000000003") + bytes(15) + b"\x01"
        _, pending = send(0x10, profile)
        discovery = False
        udp = False
        triggered = 0
        completed = 0
        refused_first_open = False
        dropped = False
        refused_ipv6 = 0
        retry_after = None
        retry_close = None
        tested_close = False
        for _ in range(2048):
            if pending is None:
                if restart_phase == "idle":
                    return
                if retry_close is not None:
                    time.sleep(0.05)
                    _, pending = transmit(bytes.fromhex("80f2000c00"))
                    assert time.monotonic() < retry_close + 5, "timed out polling CLOSE CHANNEL"
                    continue
                if retry_after is not None and sock is None:
                    time.sleep(0.05)
                    _, pending = transmit(bytes.fromhex("80f2000c00"))
                    assert time.monotonic() < retry_after + 5, "timed out polling retry"
                    continue
                if triggered < len(triggers) and (triggered == 0 or (sock is not None and not udp)):
                    _, pending = send(0xc2, triggers[triggered])
                    triggered += 1
                    continue
                assert sock is not None, "SCP81 trigger did not open a BIP channel"
                packet = sock.recv(4096)
                if not packet:
                    assert completed == 0 and not dropped and not incoming
                    if restart_phase == "interrupt":
                        return
                    dropped = True
                    event = bytes.fromhex("99010a82028281b8020305")
                    _, pending = send(0xc2, tlv(0xd6, event))
                    continue
                incoming.extend(packet)
                event = bytes.fromhex("99010982028281b8028300") + tlv(0xb7, bytes([min(len(incoming), 255)]))
                _, pending = send(0xc2, tlv(0xd6, event))
                continue
            command, _ = transmit(bytes.fromhex("80120000") + bytes([pending]))
            [(tag, body)] = fields(command)
            assert tag == 0xd0
            details, devices, *rest = fields(body)
            kind = details[1][1]
            result = tlv(*details) + bytes.fromhex("82028281830100")
            if kind == 5:
                assert any(tag & 0x7f == 0x19 and {9, 10} <= set(value) for tag, value in rest)
            elif kind == 0x40:
                assert restart_phase != "idle", "completed SCP81 session restarted"
                assert sock is None
                objects = {tag & 0x7f: v for tag, v in rest}
                if details[1][2] == 9:
                    assert dns_port and 0x3c not in objects and 0x3e not in objects
                    if refuse_discovery:
                        _, pending = send(0x14, tlv(*details) + bytes.fromhex("82028281830130"))
                        continue
                    discovery = True
                    result += bytes.fromhex("b8028300b50103b9020030c005217f000001")
                    _, pending = send(0x14, result)
                    continue
                if objects[0x3c][0] == 1:
                    assert objects[0x3c][1:] == dns_port.to_bytes(2, "big")
                    assert objects[0x3e] == b"\x21" + socket.inet_aton(dns_address)
                    sock = resources.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                    sock.settimeout(10)
                    sock.connect((dns_address, dns_port))
                    udp = True
                    result += bytes.fromhex("b8028300b50103b9020030")
                    _, pending = send(0x14, result)
                    continue
                assert objects[0x3c] == bytes([2]) + endpoint[1].to_bytes(2, "big")
                if objects[0x3e] == b"\x57" + socket.inet_pton(socket.AF_INET6, "::1"):
                    refused_ipv6 += 1
                    assert dns_port and refused_ipv6 <= 2
                    if refused_ipv6 == 2:
                        assert time.monotonic() >= retry_after
                        retry_after = None
                    else:
                        retry_after = time.monotonic() + 1
                    _, pending = send(0x14, tlv(*details) + bytes.fromhex("8202828183023a00"))
                    continue
                assert objects[0x3e] == bytes.fromhex("217f000001")
                if not refused_first_open and not dns_port and restart_phase is None:
                    refused_first_open = True
                    retry_after = time.monotonic() + 1
                    _, pending = send(0x14, tlv(*details) + bytes.fromhex("8202828183023a00"))
                    continue
                if retry_after is not None:
                    assert time.monotonic() >= retry_after
                    retry_after = None
                sock = resources.enter_context(socket.create_connection(endpoint, timeout=10))
                result += bytes.fromhex("b8028300") + tlv(0xb5, objects[0x35]) + bytes.fromhex("b9020030")
            else:
                assert devices[1] == bytes.fromhex("8123")
                if discovery:
                    assert kind == 0x41
                    discovery = False
                    _, pending = send(0x14, result)
                    continue
                assert sock is not None
                if kind == 0x43:
                    [(tag, data)] = rest
                    assert tag == 0xb6 and 0 < len(data) <= 48
                    sock.sendall(data)
                    result += bytes.fromhex("b70130")
                elif kind == 0x42:
                    [(tag, length)] = rest
                    assert tag == 0xb7 and 0 < length[0] <= 48
                    assert incoming, "stale Data Available on the new channel"
                    count = min(length[0], len(incoming))
                    result += tlv(0xb6, incoming[:count])
                    del incoming[:count]
                    result += tlv(0xb7, bytes([min(255, len(incoming))]))
                else:
                    assert kind == 0x41 and not incoming
                    if udp and not tested_close:
                        tested_close = True
                        retry_close = time.monotonic() + 1
                        _, pending = send(0x14, tlv(*details) + bytes.fromhex("8202828183022000"))
                        assert pending is None
                        # A late event still refers to the UDP channel awaiting CLOSE.
                        event = bytes.fromhex("99010982028281b8028300b70107")
                        _, pending = send(0xc2, tlv(0xd6, event))
                        continue
                    if retry_close is not None:
                        assert time.monotonic() >= retry_close
                        retry_close = None
                    _, pending = send(0x14, result)
                    sock.close()
                    sock = None
                    if udp:
                        udp = False
                        continue
                    if dropped and completed == 0:
                        dropped = False
                        # Resume uses a fresh TCP connection after releasing the old ID.
                        continue
                    completed += 1
                    if restart_phase == "resume" or completed == len(triggers):
                        assert not dns_port or (refused_ipv6 == 2 and tested_close)
                        return
                    continue
            _, pending = send(0x14, result)
        raise AssertionError("BIP command sequence did not finish")


def profile(package, configured):
    sd = ProfileElementSequence.from_der(Path(package).read_bytes()).get_pes_for_type("securityDomain")[0].decoded
    version = ssl.TLSVersion.TLSv1_3 if Path(package).stem.endswith("-tls13") else ssl.TLSVersion.TLSv1_2
    admin, *dns_objects = sd["sdPersoData"]
    dns = bool(dns_objects)
    [(tag, params)] = fields(admin[3:])
    assert tag == 0x85
    params_encoded = params
    params = dict(fields(params))
    http = dict(fields(params[0x89]))
    identity = params[0x85][1:1 + params[0x85][0]].decode()
    [psk] = [c["keyData"] for key in sd["keyList"] for c in key["keyComponents"] if c["keyType"] == b"\x85"]
    retry = tlv(0x8a, bytes.fromhex("0001a503000010")) if configured else b""
    get_data = dns_objects[0][3:] if dns else tlv(0x85, params_encoded + retry)
    expected = tlv(0xab, bytes.fromhex("800101") + tlv(0x23, get_data + bytes.fromhex("9000")))
    return version, dns, http, identity, psk, get_data, expected


def trigger_messages(endpoint, counter, dns_port=0, dns_address=None, queued=True):
    # Only override the port. The Profile supplies the bearer, address and other CAT TLVs.
    connection = tlv(0x3c, b"\x02" + endpoint[1].to_bytes(2, "big"))
    key = bytes.fromhex("11223344556677889910111213141516")  # Published TCA SCP80 key
    keys = OtaKeyset("aes_cbc", 1, key, "aes_cmac", 1, key)
    triggers = []
    immediate_retry = bytes.fromhex("0001a503000000")
    overrides = [tlv(0x86, immediate_retry)]
    if queued:
        overrides.append(tlv(0x89, tlv(0x8c, b"/queued")))
    for index, extra in enumerate(overrides):
        body = tlv(0x83, tlv(0x84, connection) + extra)
        if dns_port:
            resolver = tlv(0x3c, b"\x01" + dns_port.to_bytes(2, "big"))
            if index:
                resolver += tlv(0x3e, b"\x21" + socket.inet_aton(dns_address))
            body += tlv(0xb3, tlv(0xfa, resolver))
        trigger = tlv(0x81, body)
        keys.cntr = counter + index
        packet = OtaDialectSms().encode_cmd(keys, bytes.fromhex("b20100"), SPI.parse(bytes.fromhex("1e00")), trigger)
        ud = bytes.fromhex("027000") + packet
        deliver = bytes.fromhex("400291217ff662219100000000") + bytes([len(ud)]) + ud
        triggers.append(tlv(0xd1, bytes.fromhex("82028381") + tlv(0x8b, deliver)))
    return triggers


def main(package, protocol, counter, restart_phase=None, port=None):
    version, dns, http, identity, psk, get_data, expected = profile(package, restart_phase is None)
    [reader] = [r for r in readers() if "Vesta" in str(r)]
    card = reader.createConnection()
    card.connect({"T=0": CardConnection.T0_protocol, "T=1": CardConnection.T1_protocol}[protocol])
    try:
        if restart_phase:
            endpoint = ("127.0.0.1", port)
            triggers = trigger_messages(endpoint, counter, queued=False) if restart_phase == "interrupt" else []
            terminal(card, endpoint, triggers, 0, None, False, restart_phase)
            print(f"Verified SCP81 {restart_phase} over {protocol}")
            return
        with socket.create_server(("127.0.0.1", 0)) as listener, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as dns_sock, ThreadPoolExecutor(max_workers=2) as executor:
            listener.settimeout(10)
            endpoint = listener.getsockname()
            refuse_discovery = dns and protocol == "T=0"
            dns_address = "127.0.0.5" if refuse_discovery else "127.0.0.1"
            dns_sock.bind((dns_address, 0))
            dns_sock.settimeout(10)
            dns_port = dns_sock.getsockname()[1] if dns else 0
            def serve_sessions():
                for config, interrupt in ((http, True), ({**http, 0x8c: b"/queued"}, False)):
                    serve(listener, psk, identity, config, expected, version, interrupt, get_data[0])

            peers = [executor.submit(serve_sessions)]
            if dns:
                def resolve():
                    for attempt in range(2):
                        answer_dns(dns_sock, b"\x03ota\x04test\x043gpp\x03com\x00", attempt == 0)
                peers.append(executor.submit(resolve))
            triggers = trigger_messages(endpoint, counter, dns_port, dns_address)
            terminal(card, endpoint, triggers, dns_port, dns_address, refuse_discovery)
            for peer in peers:
                peer.result()
    finally:
        card.disconnect()
    if dns:
        discovery = "fallback DNS" if refuse_discovery else "DNS-from-ME"
        print(f"Verified {discovery}, explicit DNS, AAAA/A, deferred CLOSE and late Data Available on {protocol}")
    print(f"Verified two queued SCP81 {version.name} sessions, OPEN retry, GET DATA, HTTP resume and BIP close over {protocol}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], int(sys.argv[3]),
         *([sys.argv[4], int(sys.argv[5])] if len(sys.argv) > 4 else []))
