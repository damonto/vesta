#!/usr/bin/env python3
"""Exercise SGP.22 §3.9 with a loopback SERAM peer and a PC/SC device fixture."""
import argparse
from base64 import b64decode, b64encode
from contextlib import closing
from http.client import HTTPSConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import runpy
import ssl
from threading import Thread

from osmocom.tlv import bertlv_parse_one_rawtag
from pySim.esim.rsp import asn1_v3
from pySim.utils import enc_iccid
from smartcard.System import readers

ICCID = '89000123456789012341'
SE = '//se-id/ICCID/' + ICCID
APPLICATION = '//aid/F056455354/0101'
ABSENT = '//aid/F056455354/01FE'
PROTOCOL = 'globalplatform-remote-admin/1.1.1'
COMMAND_TYPE = 'application/vnd.globalplatform.card-content-mgt;version=1.0'
RESPONSE_TYPE = 'application/vnd.globalplatform.card-content-mgt-response;version=1.0'

# One command per script. The server defines independent expected wire results.
STEPS = [
    ('/pcm/enable', None, '', ABSENT, 'aa0722058045000001'),
    ('/pcm/app', 'unknown-application', '', APPLICATION, 'aa06220480447b00'),
    ('/pcm/verify', 'ok', 'ab0780010123029000', APPLICATION, 'aa0722058045000001'),
    ('/pcm/done', 'ok', 'ab0880010123037b9000', None, ''),
]


class Peer(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def do_POST(self):
        step = self.server.step
        path, status, expected, target, script = STEPS[step]
        assert self.path == path
        assert self.headers['X-Admin-Protocol'] == PROTOCOL
        assert self.headers['X-Admin-From'] == 'vesta-lab-device'
        assert self.headers['X-Admin-Script-Status'] == status
        assert self.headers['X-Admin-Targeted-SE' if status else 'X-Admin-SE-List'] == SE
        assert self.headers['Content-Type'] == (RESPONSE_TYPE if expected else None)
        assert self.rfile.read(int(self.headers['Content-Length'])).hex() == expected

        self.send_response(200 if target else 204)
        self.send_header('X-Admin-Protocol', PROTOCOL)
        payload = bytes.fromhex(script)
        if target:
            self.send_header('X-Admin-Next-URI', STEPS[step + 1][0])
            self.send_header('X-Admin-Targeted-SE', SE)
            self.send_header('X-Admin-Targeted-Application', target)
            self.send_header('Content-Type', COMMAND_TYPE)
            self.send_header('Content-Length', str(len(payload)))
        self.server.step += 1
        self.end_headers()
        if payload:
            self.wfile.write(payload)


def exchange(connection, command):
    data, sw1, sw2 = connection.transmit(list(command))
    while sw1 == 0x61:
        more, sw1, sw2 = connection.transmit([command[0] & 3, 0xc0, 0, 0, sw2])
        data.extend(more)
    return bytes(data) + bytes([sw1, sw2])


def read_configuration(connection):
    iccid = bytes.fromhex(enc_iccid(ICCID))
    assert exchange(connection, bytes.fromhex('00a4040c10a0000005591010ffffffff8900000100')) == b'\x90\x00'
    query = asn1_v3.encode('ProfileInfoListRequest', {'searchCriteria': ('iccid', iccid),
                                                        'tagList': bytes.fromhex('5a9f70bc')})
    reply = exchange(connection, bytes([0x80, 0xe2, 0x91, 0, len(query)]) + query + bytes(1))
    assert reply[-2:] == b'\x90\x00'
    kind, entries = asn1_v3.decode('ProfileInfoListResponse', reply[:-2])
    profile, = entries
    assert kind == 'profileInfoListOk' and profile['profileState'] == 1 and profile['iccid'] == iccid
    config = profile['lprConfiguration']
    assert config == {'pcmpAddress': 'localhost', 'dpiEnable': '/pcm/enable', 'triggerLprOnEnableProfile': None}
    return config


def deliver(connection, target, script):
    assert target in (APPLICATION, ABSENT)
    tag, _, inner, rest = bertlv_parse_one_rawtag(script)
    assert tag == 0xaa and not rest
    tag, _, command, rest = bertlv_parse_one_rawtag(inner)
    assert tag == 0x22 and not rest and command in map(bytes.fromhex, ('8045000001', '80447b00'))
    opened = exchange(connection, bytes.fromhex('0070000001'))
    assert len(opened) == 3 and opened[1:] == b'\x90\x00' and 1 <= opened[0] <= 3
    channel = opened[0]
    try:
        aid = bytes.fromhex(''.join(target.split('/')[3:]))
        selected = exchange(connection, bytes([channel, 0xa4, 4, 12, len(aid)]) + aid)
        if selected == b'\x6a\x82':
            return 'unknown-application', b''
        assert selected == b'\x90\x00'
        response = exchange(connection, bytes([command[0] | channel]) + command[1:])
        value = bytes([0x80, 1, 1, 0x23, len(response)]) + response
        return 'ok', bytes([0xab, len(value)]) + value
    finally:
        assert exchange(connection, bytes([0, 0x70, 0x80, channel])) == b'\x90\x00'


def run_session(connection, config, certs):
    certificate = certs / 'CERT_S_SM_DP_TLS_NIST.pem'
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(certificate, certs / 'SK_S_SM_DP_TLS_NIST.pem')
    with HTTPServer(('127.0.0.1', 0), Peer) as server:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        server.step = 0
        worker = Thread(target=server.serve_forever)
        worker.start()
        try:
            with closing(HTTPSConnection(config['pcmpAddress'], server.server_port, timeout=10,
                                         context=ssl.create_default_context(cafile=str(certificate)))) as http:
                path = config['dpiEnable']
                headers = {'X-Admin-SE-List': SE}
                body = b''
                for _ in STEPS:
                    http.request('POST', path, body, {'X-Admin-Protocol': PROTOCOL,
                                 'X-Admin-From': 'vesta-lab-device', **headers})
                    with http.getresponse() as response:
                        assert response.headers['X-Admin-Protocol'] == PROTOCOL
                        script = response.read()
                        if response.status == 204:
                            assert not script and response.headers['X-Admin-Next-URI'] is None
                            break
                        assert response.status == 200 and response.headers['Content-Type'] == COMMAND_TYPE
                        assert response.headers['X-Admin-Targeted-SE'] == SE
                        path = response.headers['X-Admin-Next-URI']
                        assert path in {step[0] for step in STEPS[1:]}
                        status, body = deliver(connection, response.headers['X-Admin-Targeted-Application'], script)
                        headers = {'X-Admin-Targeted-SE': SE, 'X-Admin-Script-Status': status}
                        if body:
                            headers['Content-Type'] = RESPONSE_TYPE
                else:
                    raise RuntimeError('PCMP session did not terminate')
            assert server.step == len(STEPS)
        finally:
            server.shutdown()
            worker.join()


def bpp_segments(package):
    tag, _, contents, rest = bertlv_parse_one_rawtag(package)
    assert tag == 0xbf36 and not rest
    prefix = package[:-len(contents)]
    while contents:
        tag, _, value, remaining = bertlv_parse_one_rawtag(contents)
        encoded = contents[:len(contents) - len(remaining)]
        if tag in (0xbf23, 0xa0, 0xa2):
            yield prefix + encoded
            prefix = b''
        else:
            assert tag in (0xa1, 0xa3) and value
            yield encoded[:-len(value)]
            while value:
                _, _, _, tail = bertlv_parse_one_rawtag(value)
                yield value[:len(value) - len(tail)]
                value = tail
        contents = remaining


def download(server, ca, *, matching_id='VESTA-PCMP', store=None, smdp_address=None):
    # The stock lpac device profile omits lpaProxySupport. Send real ES10b
    # requests with pySim's v3 DeviceInfo, preserving the signed wire objects.
    host, _, port = server.partition(':')
    if host != '127.0.0.1' or not port.isascii() or not port.isdigit() or not 0 < int(port) <= 65535:
        raise ValueError('expected a loopback SM-DP+ host and port')
    authority = smdp_address or server
    helpers = runpy.run_path(str(Path(__file__).with_name('check-rpm.py')))
    if store is None:
        store = helpers['open_isdr'](terminal_capability=0x87)
    tlv = helpers['tlv']
    transport = runpy.run_path(str(Path(__file__).with_name('lpac-https.py')))['exchange']
    tls = ssl.create_default_context(cafile=str(ca))

    def encoded(data):
        return b64encode(data).decode('ascii')

    def post(method, **fields):
        request = dict(url=f'https://{authority}/gsma/rsp2/es9plus/{method}',
                       headers=['Content-Type: application/json', 'X-Admin-Protocol: gsma/rsp/v2.2.0'],
                       tx=json.dumps(fields).encode().hex())
        result = transport(request, authority, tls, int(port), loopback=True)
        assert result['rcode'] == 200
        return json.loads(bytes.fromhex(result['rx']))

    def signed_fields(packet, names):
        return b''.join(b64decode(packet[name], validate=True) for name in names)

    challenge = asn1_v3.decode('GetEuiccChallengeResponse', store(tlv(0xbf2e, b'')))['euiccChallenge']
    init = post('initiateAuthentication', smdpAddress=authority, euiccChallenge=encoded(challenge),
                euiccInfo1=encoded(store(tlv(0xbf20, b''))), lpaRspCapability=encoded(bytes.fromhex('85020308')))
    transaction = init['transactionId']
    signed = asn1_v3.decode('ServerSigned1', b64decode(init['serverSigned1'], validate=True))
    assert 1 <= len(signed['transactionId']) <= 16 and signed['transactionId'].hex().upper() == transaction
    context = dict(matchingId=matching_id, matchingIdSource=('activationCode', None),
                   deviceInfo=dict(tac=bytes(4), deviceCapabilities={}, lpaRspCapability=(bytes([8]), 5)))
    ctx = asn1_v3.encode('CtxParams1', ('ctxParamsForCommonAuthentication', context))
    auth = store(tlv(0xbf38, signed_fields(init, ('serverSigned1', 'serverSignature1',
                                                  'euiccCiPKIdToBeUsed', 'serverCertificate')) + ctx))
    peer = post('authenticateClient', transactionId=transaction, authenticateServerResponse=encoded(auth))
    assert peer['transactionId'] == transaction
    prepare = store(tlv(0xbf21, signed_fields(peer, ('smdpSigned2', 'smdpSignature2', 'smdpCertificate'))))
    bound = post('getBoundProfilePackage', transactionId=transaction, prepareDownloadResponse=encoded(prepare))
    assert bound['transactionId'] == transaction
    package = b64decode(bound['boundProfilePackage'], validate=True)
    segments = bpp_segments(package)
    for segment in segments:
        if result := store(segment):
            break
    else:
        raise ValueError('missing ProfileInstallationResult')
    receipt = asn1_v3.decode('ProfileInstallationResult', result)['profileInstallationResultData']
    assert receipt['transactionId'] == signed['transactionId']
    if receipt['finalResult'][0] == 'successResult':
        assert next(segments, None) is None
    return result


def main():
    if not __debug__:
        raise RuntimeError('run the PCMP test with assertions enabled')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('phase', choices=['download', 'install', 'reopen'])
    parser.add_argument('ca', type=Path)
    parser.add_argument('--server')
    args = parser.parse_args()
    if args.phase == 'download':
        result = download(args.server, args.ca)
        receipt = asn1_v3.decode('ProfileInstallationResult', result)['profileInstallationResultData']
        assert receipt['finalResult'][0] == 'successResult', receipt['finalResult']
        print(json.dumps({'seqNumber': receipt['notificationMetadata']['seqNumber']}))
        return
    reader, = readers()
    connection = reader.createConnection()
    connection.connect()
    try:
        config = read_configuration(connection)
        if args.phase == 'install':
            run_session(connection, config, args.ca.parent)
            print('Enable trigger and DPI read from BF2D; PCMP accepted unknown-application, write and read results, HTTP 204')
        else:
            assert deliver(connection, APPLICATION, bytes.fromhex('aa0722058045000001')) == (
                'ok', bytes.fromhex('ab0880010123037b9000'))
            print('Cold mount confirmed LPR metadata and the application byte 7B over PC/SC')
    finally:
        connection.disconnect()


if __name__ == '__main__':
    main()
