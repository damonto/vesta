#!/usr/bin/env python3
"""Retrieve an SM-DS event and install its Profile on the same Linux PC/SC card."""
import argparse
from base64 import b64decode, b64encode
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import runpy
import shutil
import ssl
import subprocess
import sys
import tempfile
from threading import Thread
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from pySim.esim import rsp
from pySim.esim.x509_cert import CertAndPrivkey, CertificateSet, oid

from lab_card import init_command

TOOLS = Path(__file__).resolve().parent
ROOT_DS = 'localhost'
BASE = '/gsma/rsp2/es9plus/'
# DeviceInfo tag 85 with the signedSmdsResponseV3Support bit (SGP.22 §4.2).
LPA_CAPABILITY = bytes.fromhex('85020204')
CHECKING_CAPABILITY = bytes.fromhex('85020005')


def encoded(data):
    return b64encode(data).decode('ascii')


class DiscoveryOrder:
    def __init__(self, lab, eid, entry, address=ROOT_DS):
        self.address = address
        self.entry = entry
        self.eid = eid
        self.pending = {}
        self.ecid = None
        identity = lab / 'identity'
        self.chain = CertificateSet(x509.load_der_x509_certificate((identity / 'ci.der').read_bytes()))
        self.signer = CertAndPrivkey(oid.id_rspRole_ds_auth_v2)
        self.signer.cert_from_der_file(identity / 'dsauth.der')
        self.signer.privkey_from_pem_file(lab / 'ds-test-key.pem')
        self.card = (identity / 'euicc.der').read_bytes()

    def initiate(self, request):
        kid = self.chain.root_cert_id
        capability = b64decode(request.get('lpaRspCapability', ''), validate=True)
        if capability not in (b'', LPA_CAPABILITY, CHECKING_CAPABILITY):
            raise ValueError('unexpected discovery client capability')
        info = rsp.asn1_v3.decode('EUICCInfo1', b64decode(request['euiccInfo1'], validate=True))
        challenge = b64decode(request['euiccChallenge'], validate=True)
        if (request['smdpAddress'] != self.address or len(challenge) != 16
                or any(kid not in info[name] for name in ('euiccCiPKIdListForSigning', 'euiccCiPKIdListForVerification'))):
            raise ValueError('unexpected discovery configuration')
        tx, nonce = os.urandom(16), os.urandom(16)
        self.pending[tx] = nonce, capability, info.get('euiccRspCapability')
        fields = dict(transactionId=tx, euiccChallenge=challenge, serverAddress=self.address, serverChallenge=nonce)
        if capability:
            fields.update(sessionContext=dict(serverSvn=bytes([3, 1, 0]), crlStaplingV3Used=False),
                          serverRspCapability=(b'\x40', 2))
        signed = rsp.asn1_v3.encode('ServerSigned1', fields)
        return dict(transactionId=tx.hex().upper(), serverSigned1=encoded(signed),
                    serverSignature1=encoded(bytes.fromhex('5f3740') + self.signer.ecdsa_sign(signed)),
                    euiccCiPKIdToBeUsed=encoded(bytes.fromhex('0414') + kid),
                    serverCertificate=encoded(self.signer.get_cert_as_der()))

    def events(self, request):
        tx = bytes.fromhex(request['transactionId'])
        nonce, capability, card_caps = self.pending.pop(tx)
        wire = b64decode(request['authenticateServerResponse'], validate=True)
        kind, result = rsp.asn1_v3.decode('AuthenticateServerResponse', wire)
        if kind != 'authenticateResponseOk':
            raise ValueError(f'discovery authentication failed: {result}')
        cert = rsp.asn1.encode('Certificate', result['euiccCertificate'])
        if cert != self.card:
            raise ValueError('unexpected lab identity')
        card = x509.load_der_x509_certificate(cert)
        issuer = rsp.asn1_v3.encode('Certificate', result['nextCertInChain'])
        self.chain.add_intermediate_cert(x509.load_der_x509_certificate(issuer))
        self.chain.verify_cert_chain(card)
        signature = result['euiccSignature1']
        if len(signature) != 64:
            raise ValueError('invalid signature size')
        der = utils.encode_dss_signature(int.from_bytes(signature[:32], 'big'), int.from_bytes(signature[32:], 'big'))
        card.public_key().verify(der, rsp.extract_euiccSigned1(wire), ec.ECDSA(hashes.SHA256()))
        signed = result['euiccSigned1']
        eid, = card.subject.get_attributes_for_oid(x509.NameOID.SERIAL_NUMBER)
        if (eid.value != self.eid or signed['transactionId'] != tx or signed['serverChallenge'] != nonce
                or signed['serverAddress'] != self.address):
            raise ValueError('discovery response does not match order')
        operation, params = signed['ctxParams1']
        if operation != 'ctxParamsForCommonAuthentication':
            raise ValueError('expected default event retrieval')
        entries = self.lookup(params)
        if capability:
            bits = (b'\x05', 8) if capability == CHECKING_CAPABILITY else (b'\x04', 6)
            if (params['deviceInfo'].get('lpaRspCapability') != bits
                    or signed['euiccInfo2']['euiccRspCapability'] != card_caps):
                raise ValueError('discovery capabilities changed during authentication')
            records = dict(eventEntries=entries)
            if capability == CHECKING_CAPABILITY:
                if self.ecid is None:
                    self.ecid = os.urandom(24)
                records['ecId'] = self.ecid
            signed2 = rsp.asn1_v3.encode('SmdsSigned2', dict(transactionId=tx,
                                         requestSpecificData=('eventList', records)))
            proof = self.signer.ecdsa_sign(signed2 + bytes.fromhex('5f3740') + signature)
            return dict(transactionId=request['transactionId'], smdsSigned2=encoded(signed2),
                        smdsSignature2=encoded(bytes.fromhex('5f3740') + proof))
        return dict(transactionId=request['transactionId'], eventEntries=[{k: r[k] for k in ('eventId', 'rspServerAddress')} for r in entries])

    def lookup(self, params):
        if params.get('matchingId'):
            raise ValueError('expected default event retrieval')
        return [dict(self.entry, eventType=1)]


@contextmanager
def discovery_server(order, tls):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            method = {BASE + 'initiateAuthentication': order.initiate, BASE + 'authenticateClient': order.events}.get(self.path)
            if method is None:
                return self.send_error(404)
            size = int(self.headers['Content-Length'])
            if not 0 < size <= 65536:
                return self.send_error(400)
            result = method(json.loads(self.rfile.read(size)))
            result['header'] = {'functionExecutionStatus': {'status': 'Executed-Success'}}
            body = json.dumps(result).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tls / 'CERT_S_SM_DP_TLS_NIST.pem', tls / 'SK_S_SM_DP_TLS_NIST.pem')
    with HTTPServer(('127.0.0.1', 0), Handler) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            thread.join()


def client(args, root, port):
    transport = runpy.run_path(str(TOOLS / 'lpac-https.py'))
    context = ssl.create_default_context(cafile=args.ca)
    if args.signed:
        helpers = runpy.run_path(str(TOOLS / 'check-rpm.py'))
        (entry,), _ = signed_events(helpers['open_isdr'](), helpers['tlv'], root, port, context, transport['exchange'])
        print(json.dumps({'eventEntries': [entry]}))
        return 0

    def forward(packet):
        response = transport['exchange'](packet, root, context, port)
        if urlsplit(packet['url']).path == BASE + 'authenticateClient' and response['rcode'] == 200:
            # lpac prints only addresses. Retain the EventID from the same TLS response.
            print(json.dumps({'eventEntries': json.loads(bytes.fromhex(response['rx']))['eventEntries']}), flush=True)
        return response
    return transport['run_client']([args.lpac, 'profile', 'discovery', '-s', root], forward)


def signed_events(store, tlv, root, port, context, exchange, matching=None, ecids=None):
    def post(method, body):
        packet = dict(url='https://' + root + BASE + method, headers=['Content-Type: application/json'],
                      tx=json.dumps(body).encode().hex())
        response = exchange(packet, root, context, port)
        if response['rcode'] != 200:
            raise ValueError(f'ES11 {method} returned {response["rcode"]}')
        return json.loads(bytes.fromhex(response['rx']))

    challenge = rsp.asn1_v3.decode('GetEuiccChallengeResponse', store(tlv(0xbf2e, b'')))['euiccChallenge']
    capability = CHECKING_CAPABILITY if ecids is not None else LPA_CAPABILITY
    init = post('initiateAuthentication', dict(euiccChallenge=encoded(challenge),
                euiccInfo1=encoded(store(tlv(0xbf20, b''))), smdpAddress=root, lpaRspCapability=encoded(capability)))
    params = dict(deviceInfo=dict(tac=bytes(4), deviceCapabilities={}, lpaRspCapability=(capability[-1:], 8 - capability[-2])),
                  matchingIdSource=('none', None))
    if matching:
        event_id, source_oid = matching
        params.update(matchingId=event_id, matchingIdSource=('smdsOid', source_oid))
    ctx = rsp.asn1_v3.encode('CtxParams1', ('ctxParamsForCommonAuthentication', params))
    request = b''.join(b64decode(init[key], validate=True) for key in
                       ('serverSigned1', 'serverSignature1', 'euiccCiPKIdToBeUsed', 'serverCertificate'))
    auth = store(tlv(0xbf38, request + ctx))
    # EuiccSigned1 ends with CtxParams1. Compare DER because asn1tools can misread
    # a multi-octet first OID subidentifier (for example the test SM-DS 2.999.15).
    if not rsp.extract_euiccSigned1(auth).endswith(ctx):
        raise ValueError('card did not sign the requested discovery context')
    result = post('authenticateClient', dict(transactionId=init['transactionId'], authenticateServerResponse=encoded(auth)))
    signed = b64decode(result['smdsSigned2'], validate=True)
    verify = tlv(0xbf45, signed + b64decode(result['smdsSignature2'], validate=True))
    if store(verify) != tlv(0xbf45, tlv(0x80, b'')):
        raise ValueError('eUICC rejected signed event list')
    data = rsp.asn1_v3.decode('SmdsSigned2', signed)
    kind, records = data['requestSpecificData']
    if data['transactionId'].hex().upper() != init['transactionId'] or kind != 'eventList':
        raise ValueError('unexpected signed event list')
    if ecids is not None:
        ecid = records['ecId']
        if not 16 <= len(ecid) <= 32:
            raise ValueError('invalid ECID in signed SM-DS response')
        ecids[root] = ecid.hex()
    entries = records['eventEntries']
    if any(entry['eventType'] != 1 for entry in entries):
        raise ValueError('expected a Profile download event')
    cert = x509.load_der_x509_certificate(b64decode(init['serverCertificate'], validate=True))
    names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    source_oid, = names.get_values_for_type(x509.RegisteredID)
    return entries, source_oid.dotted_string


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lab', type=Path, required=True)
    parser.add_argument('--lpac', default='lpac')
    parser.add_argument('--vesta', default='vesta')
    parser.add_argument('--smdpp', type=Path)
    parser.add_argument('--port', type=int, default=3348)
    parser.add_argument('--state-dir', type=Path)
    parser.add_argument('--peer-log', type=Path, help='retain the local SM-DP+ log')
    parser.add_argument('--trusted-ci', action='store_true', help='provision only a CI root for server verification')
    parser.add_argument('--signed', action='store_true', help='use a pySim client for SGP.22 v3 signed event retrieval')
    parser.add_argument('--euicc-go-reader')
    parser.add_argument('--client', nargs=2, metavar=('ROOT_DS', 'TLS_PORT'))
    args = parser.parse_args()
    lab = args.lab.resolve()
    tls = lab / 'smdpp-data/certs/DPtls'
    args.ca = tls / 'CERT_S_SM_DP_TLS_NIST.pem'
    if args.client:
        root, port = args.client
        if root != ROOT_DS:
            raise ValueError('unexpected root SM-DS')
        return client(args, root, int(port))
    if not args.smdpp or not args.euicc_go_reader:
        parser.error('--smdpp and --euicc-go-reader are required')
    linux = runpy.run_path(str(TOOLS / 'check-linux.py'))
    checks = linux['checks']
    args.server, _, args.iccid = checks['ORDERS']['controlled']
    args.order = 'controlled'
    with tempfile.TemporaryDirectory(dir=args.state_dir) as tmp:
        work = Path(tmp).resolve()
        certs = work / 'smdpp-data/certs'
        certs.parent.mkdir()
        shutil.copytree(lab / 'smdpp-data/certs', certs)
        event = os.urandom(16).hex()
        upp = work / 'smdpp-data/upp'
        upp.mkdir()
        shutil.copyfile(lab / 'smdpp-data/upp/VESTA.der', upp / (event + '.der'))
        identity = work / 'identity'
        if args.trusted_ci:
            anchor = identity / 'rsp-roots/test'
            anchor.mkdir(parents=True)
            for name in ('ci.der', 'eum.der', 'euicc.der', 'euicc-key.pem'):
                shutil.copyfile(lab / 'identity' / name, identity / name)
            shutil.copyfile(lab / 'identity/ci.der', anchor / 'ci.der')
            authorization = None
        else:
            shutil.copytree(lab / 'identity', identity)
            (identity / 'ds-address').write_text(ROOT_DS)
            authorization = args.server
        args.signing_identity = identity
        args.peer_log = args.peer_log.resolve() if args.peer_log else work / 'dp.log'
        db = work / 'vesta.redb'
        subprocess.run(init_command(args.vesta, db, linux['EID'], '--root-ds', ROOT_DS), check=True)
        order = DiscoveryOrder(lab, linux['EID'], {'rspServerAddress': args.server, 'eventId': event})
        with (discovery_server(order, tls) as port, linux['local_smdpp'](args.smdpp.resolve(), work, int(args.server.split(':')[1]), args.peer_log),
              linux['mounted'](args, db, identity, authorization)):
            root = checks['lpac'](args, 'chip', 'info')['EuiccConfiguredAddresses']['rootDsAddress']
            command = [sys.executable, __file__, '--client', root, str(port), '--lab', lab, '--lpac', args.lpac]
            output = checks['client'](command + (['--signed'] if args.signed else []))
            packets = [json.loads(line) for line in output.splitlines()]
            entry, = next(p['eventEntries'] for p in packets if 'eventEntries' in p)
            if not args.signed:
                answer, = (p['payload'] for p in packets if p.get('type') == 'lpa')
                if answer['code'] or answer['data'] != [entry['rspServerAddress']]:
                    raise ValueError('unexpected lpac discovery result')
            if entry['rspServerAddress'] != args.server:
                raise ValueError('unexpected discovery result')
            args.matching_id = entry['eventId']
            print('Verified signed ES11 EventRecord.' if args.signed else 'Authenticated ES11 event received by lpac.', flush=True)
            checks['install'](args)
        with linux['mounted'](args, db, identity, authorization):
            checks['reopen'](args)
    return 0


if __name__ == '__main__':
    sys.exit(main())
