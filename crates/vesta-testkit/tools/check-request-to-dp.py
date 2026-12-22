#!/usr/bin/env python3
"""Single-order SGP.22 §3.11 ES9+ loopback peer and independent ES10b client."""
import argparse
from base64 import b64decode, b64encode
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.client import HTTPSConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import runpy
import ssl
from threading import Thread

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from pySim.esim import rsp
from pySim.esim.bsp import BspInstance
from pySim.esim.x509_cert import CertAndPrivkey, CertificateSet, oid
from pySim.utils import enc_iccid

TOOLS = Path(__file__).resolve().parent
helpers = runpy.run_path(str(TOOLS / 'check-rpm.py'))
tlv = helpers['tlv']
field = helpers['field']
ADDRESS = 'localhost'
SOURCE_TAC = bytes.fromhex('21436587')
TARGET_TAC = bytes.fromhex('10325476')
ADMIN = 'gsma/rsp/v2.1.0'
JSON_TYPE = 'application/json;charset=UTF-8'
INITIATE = '/gsma/rsp2/es9plus/initiateAuthentication'
AUTHENTICATE = '/gsma/rsp2/es9plus/authenticateClient'
CONFIRM = '/gsma/rsp3/es9plus/confirmDeviceChange'


def b64(data):
    return b64encode(data).decode('ascii')


def binary(obj, name):
    return b64decode(obj[name], validate=True)


def verify(key, sig, data):
    if len(sig) != 64:
        raise ValueError('invalid signature length')
    der = utils.encode_dss_signature(int.from_bytes(sig[:32], 'big'), int.from_bytes(sig[32:], 'big'))
    key.verify(der, data, ec.ECDSA(hashes.SHA256()))


class RecoveryNotAllowed(Exception):
    pass


class Order:
    def __init__(self, lab, source, old_eid, target_eid, iccid, activation, destination, recovery_supported=False):
        self.chain = CertificateSet(helpers['certificate'](source, 'ci.der'))
        self.card = helpers['certificate'](source, 'euicc.der')
        self.signer = CertAndPrivkey(oid.id_rspRole_dp_auth_v2)
        self.signer.cert_from_der_file(lab / 'identity/dpauth.der')
        self.signer.privkey_from_pem_file(lab / 'smdpp-data/certs/DPauth/SK_S_SM_DPauth_ECDSA_NIST.pem')
        self.old_eid = old_eid
        self.target_eid = bytes.fromhex(target_eid)
        self.iccid = bytes.fromhex(enc_iccid(iccid))
        self.activation = activation
        self.destination = destination
        self.recovery_until = (datetime.now(timezone.utc) + timedelta(days=1)) if recovery_supported else None
        self.recovery_code = None
        self.start_session()

    def start_session(self):
        self.tx = os.urandom(16)
        self.challenge = os.urandom(16)
        self.proof4 = None
        self.next_method = INITIATE

    def initiate(self, request):
        info = rsp.asn1_v3.decode('EUICCInfo1', binary(request, 'euiccInfo1'))
        kid = self.chain.root_cert_id
        caps, length = info['euiccRspCapability']
        if (kid not in info['euiccCiPKIdListForSigning'] or info['euiccCiPKIdListForVerification'] != [kid]
                or request['smdpAddress'] != ADDRESS or len(binary(request, 'euiccChallenge')) != 16
                or length < 13 or (caps[1] & 0x18) != 0x18):
            raise ValueError('unexpected Device Change capabilities')
        signed = rsp.asn1_v3.encode('ServerSigned1', dict(transactionId=self.tx, serverAddress=ADDRESS,
                    euiccChallenge=binary(request, 'euiccChallenge'), serverChallenge=self.challenge,
                    sessionContext=dict(serverSvn=bytes([3, 1, 0]), crlStaplingV3Used=False),
                    serverRspCapability=(b'', 0)))
        return dict(serverSigned1=b64(signed), serverSignature1=b64(tlv(0x5f37, self.signer.ecdsa_sign(signed))),
                    euiccCiPKIdToBeUsed=b64(tlv(4, kid)), serverCertificate=b64(self.signer.get_cert_as_der()))

    def authenticate(self, request):
        wire = binary(request, 'authenticateServerResponse')
        kind, auth = rsp.asn1_v3.decode('AuthenticateServerResponse', wire)
        if kind != 'authenticateResponseOk':
            raise ValueError(f'AuthenticateServer failed: {auth}')
        card = x509.load_der_x509_certificate(rsp.asn1_v3.encode('Certificate', auth['euiccCertificate']))
        issuer = x509.load_der_x509_certificate(rsp.asn1_v3.encode('Certificate', auth['nextCertInChain']))
        self.chain.add_intermediate_cert(issuer)
        self.chain.verify_cert_chain(card)
        eid, = card.subject.get_attributes_for_oid(x509.NameOID.SERIAL_NUMBER)
        signed = auth['euiccSigned1']
        sig = auth['euiccSignature1']
        verify(card.public_key(), sig, rsp.extract_euiccSigned1(wire))
        kind, ctx = signed['ctxParams1']
        if (card != self.card or eid.value != self.old_eid or signed['transactionId'] != self.tx
                or signed['serverChallenge'] != self.challenge or signed['serverAddress'] != ADDRESS
                or ctx['iccid'] != self.iccid or ctx['deviceInfo']['tac'] != SOURCE_TAC):
            raise ValueError('authenticated card, challenge or requested destination differs from order')
        fields = dict(transactionId=self.tx, ccRequiredFlag=False)
        if kind == 'ctxParamsForProfileRecovery':
            if not self.recovery_code or datetime.now(timezone.utc) >= self.recovery_until:
                raise RecoveryNotAllowed
            fields['activationCodeForProfileRecovery'] = self.recovery_code
        elif (kind != 'ctxParamsForDeviceChange' or ctx['targetEidValue'] != self.target_eid
              or ctx['targetTacValue'] != TARGET_TAC):
            raise ValueError('incorrect transfer destination')
        signed4 = rsp.asn1_v3.encode('SmdpSigned4', fields)
        self.proof4 = tlv(0x5f37, self.signer.ecdsa_sign(signed4 + tlv(0x5f37, sig)))
        return dict(smdpSigned4=b64(signed4), smdpSignature4=b64(self.proof4))

    def confirm(self, request):
        # SGP.22 §5.6.6 encrypts DeviceChangeData for capable cards when deletion is required.
        wire = binary(request, 'prepareDeviceChangeResponse')
        kind, prepared = rsp.asn1_v3.decode('PrepareDeviceChangeResponse', wire)
        if kind != 'prepareDeviceChangeResponseOk':
            raise ValueError(f'PrepareDeviceChange failed: {prepared}')
        signed3 = prepared['euiccSigned3']
        sig = prepared['euiccSignature3']
        verify(self.card.public_key(), sig, rsp.asn1_v3.encode('EUICCSigned3', signed3) + self.proof4)
        if signed3['transactionId'] != self.tx or 'hashCc' in signed3:
            raise ValueError('unexpected signed Device Change confirmation')
        sender = ec.generate_private_key(self.signer.priv_key.curve)
        receiver = ec.EllipticCurvePublicKey.from_encoded_point(sender.curve, signed3['eacEuiccOtpk'])
        host_id = b'localhost'
        bsp = BspInstance.from_kdf(sender.exchange(ec.ECDH(), receiver), 0x88, 16, host_id, bytes.fromhex(self.old_eid))
        change = dict(iccid=self.iccid, activationCodeForDc=self.activation, deleteOldProfile=None,
                      deleteNotificationForDcSupport=None, notificationAddress=self.destination)
        if self.recovery_until:
            change.update(profileRecoverySupport=None, profileRecoveryValidityPeriod=self.recovery_until)
        data = rsp.asn1_v3.encode('DeviceChangeData', change)
        encrypted = dict(controlRefTemplate=dict(keyType=b'\x88', keyLen=b'\x10', hostId=host_id),
                    eacSmdpOtpk=sender.public_key().public_bytes(serialization.Encoding.X962,
                                                               serialization.PublicFormat.UncompressedPoint),
                    sequenceOf87=[field(block, 0x87)[0] for block in bsp.encrypt_and_mac(0x87, data)])
        signed5 = rsp.asn1_v3.encode('SmdpSigned5', dict(transactionId=self.tx,
                    deviceChangeResponse=('encryptedDeviceChangeData', encrypted)))
        proof = self.signer.ecdsa_sign(signed5 + tlv(0x5f37, sig))
        return dict(smdpSigned5=b64(signed5), smdpSignature5=b64(tlv(0x5f37, proof)))


@contextmanager
def serve_order(order, tls):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            routes = {INITIATE: (order.initiate, AUTHENTICATE), AUTHENTICATE: (order.authenticate, None if order.recovery_code else CONFIRM),
                      CONFIRM: (order.confirm, None)}
            if self.path != order.next_method or self.path not in routes:
                return self.send_error(409)
            if (self.headers.get('X-Admin-Protocol') != ADMIN or self.headers.get('Content-Type') != JSON_TYPE
                    or self.headers.get('User-Agent') != 'gsma-rsp-lpad'):
                return self.send_error(400)
            size = int(self.headers['Content-Length'])
            if not 0 < size <= 65536:
                return self.send_error(400)
            body = json.loads(self.rfile.read(size))
            if self.path != INITIATE and body.get('transactionId') != order.tx.hex().upper():
                return self.send_error(400)
            method, following = routes[self.path]
            try:
                result = method(body)
                order.next_method = following
                result['transactionId'] = order.tx.hex().upper()
                status = dict(status='Executed-Success')
            except RecoveryNotAllowed:
                order.next_method = None
                result = {}
                status = dict(status='Failed', statusCodeData=dict(subjectCode='8.2', reasonCode='1.2'))
            result['header'] = dict(functionExecutionStatus=status)
            data = json.dumps(result).encode()
            self.send_response(200)
            self.send_header('Content-Type', JSON_TYPE)
            self.send_header('X-Admin-Protocol', ADMIN)
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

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


def client(port, ca, target_eid, iccid, recovery_file, expect_denial):
    store = helpers['open_isdr']()
    context = ssl.create_default_context(cafile=ca)

    def post(path, **body):
        conn = HTTPSConnection(ADDRESS, port, context=context, timeout=20)
        try:
            conn.request('POST', path, json.dumps(body), {'Content-Type': JSON_TYPE,
                         'X-Admin-Protocol': ADMIN, 'User-Agent': 'gsma-rsp-lpad'})
            response = conn.getresponse()
            if response.status != 200:
                raise ValueError(f'{path} failed with HTTP {response.status}')
            if response.headers.get('X-Admin-Protocol') != ADMIN or response.headers.get('Content-Type') != JSON_TYPE:
                raise ValueError(f'{path} returned unexpected ES9+ headers')
            result = json.loads(response.read())
            status = result['header']['functionExecutionStatus']
            if expect_denial and path == AUTHENTICATE:
                if status != dict(status='Failed', statusCodeData=dict(subjectCode='8.2', reasonCode='1.2')):
                    raise ValueError('server did not reject early recovery with Profile – Not allowed')
                return None
            if status['status'] != 'Executed-Success':
                raise ValueError(f'{path} did not succeed')
            return result
        finally:
            conn.close()

    def relay(tag, result, names, extra=b''):
        return store(tlv(tag, b''.join(binary(result, name) for name in names) + extra))

    if target_eid:
        listing = rsp.asn1_v3.encode('ProfileInfoListRequest', dict(searchCriteria=('iccid', iccid),
                                           tagList=bytes.fromhex('bf20')))
        kind, profiles = rsp.asn1_v3.decode('ProfileInfoListResponse', store(listing))
        if kind != 'profileInfoListOk':
            raise ValueError('could not read device change configuration')
        profile, = profiles
        choice, cfg = profile['deviceChangeConfiguration']
        if choice != 'requestToDp' or cfg['smdpAddressForDc'] != ADDRESS or not {'eidRequired', 'tacRequired'} <= cfg.keys():
            raise ValueError('unexpected Device Change configuration')
        kid = cfg['allowedCiPKId']
        address = cfg['smdpAddressForDc']
    else:
        saved = json.loads(recovery_file.read_text())
        if (saved['iccid'] != iccid.hex() or saved['address'] != ADDRESS
                or datetime.now(timezone.utc) >= datetime.fromisoformat(saved['until'])):
            raise ValueError('missing or expired recovery information')
        address = saved['address']
        kid = bytes.fromhex(saved['ci'])
    info = rsp.asn1_v3.decode('EUICCInfo1', store(tlv(0xbf20, b'')))
    if kid not in info['euiccCiPKIdListForVerification']:
        raise ValueError('configured CI unavailable')
    info['euiccCiPKIdListForVerification'] = [kid]
    challenge = rsp.asn1_v3.decode('GetEuiccChallengeResponse', store(tlv(0xbf2e, b'')))['euiccChallenge']
    init = post(INITIATE, smdpAddress=address, euiccChallenge=b64(challenge),
                euiccInfo1=b64(rsp.asn1_v3.encode('EUICCInfo1', info)), lpaRspCapability=b64(tlv(0x85, bytes([0]))))
    signed1 = rsp.asn1_v3.decode('ServerSigned1', binary(init, 'serverSigned1'))
    server_cert = x509.load_der_x509_certificate(binary(init, 'serverCertificate'))
    issuer = server_cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value.key_identifier
    if (signed1['serverAddress'] != address or issuer != kid
            or signed1['transactionId'].hex().upper() != init['transactionId']):
        raise ValueError('common authentication differs from selected address, CI or transaction')
    params = dict(iccid=iccid, deviceInfo=dict(tac=SOURCE_TAC, deviceCapabilities={}, lpaRspCapability=(b'', 0)))
    if target_eid:
        params.update(targetEidValue=bytes.fromhex(target_eid), targetTacValue=TARGET_TAC)
    kind = 'ctxParamsForDeviceChange' if target_eid else 'ctxParamsForProfileRecovery'
    ctx = rsp.asn1_v3.encode('CtxParams1', (kind, params))
    auth = relay(0xbf38, init, ('serverSigned1', 'serverSignature1', 'euiccCiPKIdToBeUsed', 'serverCertificate'), ctx)
    tx = init['transactionId']
    auth_reply = post(AUTHENTICATE, transactionId=tx, authenticateServerResponse=b64(auth))
    if auth_reply is None:
        print(json.dumps(None))
        return
    if auth_reply['transactionId'] != tx:
        raise ValueError('unexpected AuthenticateClient transaction')
    if not target_eid:
        verified = relay(0xbf62, auth_reply, ('smdpSigned4', 'smdpSignature4'))
        if rsp.asn1_v3.decode('VerifyProfileRecoveryResponse', verified) != ('verifyProfileRecoveryOk', None):
            raise ValueError('eUICC rejected Profile Recovery signature')
        signed4 = rsp.asn1_v3.decode('SmdpSigned4', binary(auth_reply, 'smdpSigned4'))
        print(json.dumps(signed4['activationCodeForProfileRecovery']))
        return
    prepared = relay(0xbf4d, auth_reply, ('smdpSigned4', 'smdpSignature4'))
    confirmed = post(CONFIRM, transactionId=tx, prepareDeviceChangeResponse=b64(prepared))
    if confirmed['transactionId'] != tx:
        raise ValueError('unexpected ConfirmDeviceChange transaction')
    request = tlv(0xbf4b, binary(confirmed, 'smdpSigned5') + binary(confirmed, 'smdpSignature5'))
    if rsp.asn1_v3.decode('VerifyDeviceChangeResponse', store(request)) != ('verifyDeviceChangeError', 8):
        raise ValueError('expected enabled source to require disable before deletion')
    disabled = store(tlv(0xbf32, tlv(0xa0, tlv(0x5a, iccid)) + tlv(0x81, bytes([0]))))
    if disabled != tlv(0xbf32, tlv(0x80, bytes([0]))):
        raise ValueError('source Profile disable failed')
    kind, data = rsp.asn1_v3.decode('VerifyDeviceChangeResponse', store(request))
    if kind != 'verifyDeviceChangeOk' or data['iccid'] != iccid or 'deleteOldProfile' not in data:
        raise ValueError('source card did not confirm deletion')
    if recovery_file:
        if 'profileRecoverySupport' not in data:
            raise ValueError('SM-DP+ omitted recovery information')
        until = data['profileRecoveryValidityPeriod'].replace(tzinfo=timezone.utc)
        recovery_file.write_text(json.dumps(dict(iccid=iccid.hex(), address=address, ci=kid.hex(), until=until.isoformat())))
    print(json.dumps(data['activationCodeForDc']))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('port', type=int)
    parser.add_argument('ca', type=Path)
    parser.add_argument('--target-eid')
    parser.add_argument('--recovery-file', type=Path)
    parser.add_argument('--expect-denial', action='store_true')
    parser.add_argument('iccid')
    args = parser.parse_args()
    if not args.target_eid and not args.recovery_file:
        parser.error('a target EID or a saved recovery file is required')
    client(args.port, args.ca, args.target_eid, bytes.fromhex(enc_iccid(args.iccid)), args.recovery_file, args.expect_denial)
