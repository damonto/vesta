"""In-memory PC3ch peer for the Linux APDU integration test (Python 3.13+)."""
import hashlib
import hmac
import ssl
import sys
import xml.etree.ElementTree as ET

namespace = "urn:3GPP:ns:ProSe:PC3ch:2014"
host = sys.argv[1]
response_transaction = sys.argv[2]
naf = host.encode("ascii") + bytes.fromhex("01000100a8")
fields = (b"gba-u", bytes(16), b"001010123456063@ims.mnc001.mcc001.3gppnetwork.org", naf)
seed = b"\x01" + b"".join(f + len(f).to_bytes(2, "big") for f in fields)
ck = bytes(range(1, 16)) + b"\x00"
ik = bytes(range(2, 16)) + b"\x00\x01"
key = hmac.digest(ck + ik, seed, hashlib.sha256)

context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_2
context.set_ciphers("PSK-AES128-GCM-SHA256")
context.set_psk_server_callback(
    lambda identity: key if identity == "3GPP-bootstrapping-uicc;bti" else b"",
    identity_hint="3GPP-bootstrapping-uicc",
)
def check_name(sock, name, context):
    assert name == host

context.set_servername_callback(check_name)
incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
session = context.wrap_bio(incoming, outgoing, server_side=True)
request = bytearray()
responded = False
for line in sys.stdin:
    incoming.write(bytes.fromhex(line))
    try:
        session.do_handshake()
        if not responded:
            request.extend(session.read(65535))
            if b"\r\n\r\n" in request:
                head, body = request.split(b"\r\n\r\n", 1)
                start, *headers = head.decode("ascii").split("\r\n")
                assert start == "POST / HTTP/1.1"
                fields = dict(h.split(": ", 1) for h in headers)
                assert fields["Host"] == host
                assert fields["Content-Type"] == "application/3gpp-prose-pc3ch+xml"
                if len(body) == int(fields["Content-Length"]):
                    root = ET.fromstring(body)
                    assert root.tag == f"{{{namespace}}}prose-pc3ch-message"
                    ns = {"p": namespace}
                    report = root.find("p:USAGE_INFORMATION_REPORT_LIST", ns)
                    assert report is not None and report.findtext("p:transaction-ID", namespaces=ns) == "42"
                    imsi = [report.findtext(f"p:UE-identity/p:{field}", namespaces=ns)
                            for field in ("MCC", "MNC", "MSIN")]
                    assert imsi == ["001", "01", "0123456063"]
                    assert report.find("p:usage-information-report", ns).get("sequence-number") == "0"
                    if response_transaction == "reject":
                        outcome = ('<response-reject><transaction-ID>42</transaction-ID>'
                                   '<cause-value>3</cause-value></response-reject>')
                    else:
                        outcome = (f'<response-accept><transaction-ID>{response_transaction}'
                                   '</transaction-ID></response-accept>')
                    xml = (f'<prose-pc3ch-message xmlns="{namespace}">'
                           f'<USAGE_INFORMATION_REPORT_LIST_RESPONSE>{outcome}'
                           '</USAGE_INFORMATION_REPORT_LIST_RESPONSE>'
                           '</prose-pc3ch-message>').encode()
                    session.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/3gpp-prose-pc3ch+xml\r\n"
                                  + f"Content-Length: {len(xml)}\r\n\r\n".encode() + xml)
                    responded = True
    except ssl.SSLWantReadError:
        pass
    print(outgoing.read().hex(), flush=True)
assert responded
