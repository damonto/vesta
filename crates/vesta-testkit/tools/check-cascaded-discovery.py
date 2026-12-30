#!/usr/bin/env python3
"""Exercise cascaded SGP.22 ES12/15 registration, ES11 retrieval and ES12/15 deletion over loopback TLS."""
import argparse
from contextlib import contextmanager
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import runpy
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
from threading import Thread
from urllib.parse import urlsplit
from zipfile import ZipFile

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from lab_card import init_command

TOOLS = Path(__file__).resolve().parent
DISCOVERY = runpy.run_path(str(TOOLS / 'check-discovery.py'))
ROOT = 'testrootsmds.example.com'
ALTERNATIVE = 'testsmds1.example.com'
ROOT_OID, ALT_OID, DP_OID = '2.999.15', '2.999.15.2', '2.999.10'
ES12 = '/gsma/rsp2/es12/'
ALREADY_USED = ('8.9.5', '3.3')
UNKNOWN = ('8.9.5', '3.9')
ASN1_PATH = '/gsma/rsp2/asn1'
DER = 'application/x-gsma-rsp-asn1'
ASN1 = DISCOVERY['rsp'].asn1_v3


def post(host, port, context, path, body):
    # Map only the TCP endpoint. TLS still checks the peer's original GSMA DNS name.
    connection = http.client.HTTPSConnection(host, port, context=context, timeout=15)
    connection._create_connection = lambda addr, timeout, source: socket.create_connection(
        ('127.0.0.1', port), timeout, source)
    try:
        binary = path == ASN1_PATH
        connection.request('POST', path, body if binary else json.dumps(body),
                           {'Content-Type': DER if binary else 'application/json;charset=UTF-8',
                            'X-Admin-Protocol': 'gsma/rsp/v3.1.0' if path.startswith(ES12) else 'gsma/rsp/v2.1.0'})
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError(f'{host}{path}: HTTP {response.status}')
        data = response.read(65536)
        if binary and response.headers.get_content_type() != DER:
            raise ValueError('unexpected CheckEvent response type')
        return data if binary else json.loads(data)
    finally:
        connection.close()


def status(error=None):
    result = dict(status='Executed-Success')
    if error:
        result = dict(status='Failed', statusCodeData=dict(zip(('subjectCode', 'reasonCode'), error)))
    return dict(header=dict(functionExecutionStatus=result))


class ManagementClient:
    def __init__(self, host, port, caller, context):
        self.host, self.port, self.caller, self.context = host, port, caller, context

    def call(self, method, fields):
        body = dict(fields, header=dict(functionRequesterIdentifier=self.caller,
                                        functionCallIdentifier=os.urandom(8).hex()))
        result = post(self.host, self.port, self.context, ES12 + method, body)
        execution = result['header']['functionExecutionStatus']
        if execution['status'] == 'Executed-Success':
            return None
        code = execution['statusCodeData']
        assert execution['status'] == 'Failed'
        return code['subjectCode'], code['reasonCode']


class EventDirectory(DISCOVERY['DiscoveryOrder']):
    def __init__(self, lab, eid, address, upstream=None):
        super().__init__(lab, eid, None, address)
        self.upstream = upstream
        self.records = {}
        self.expired = set()

    def check_event(self, wire):
        kind, fields = ASN1.decode('RemoteProfileProvisioningRequest', wire)
        if kind != 'checkEventRequest':
            raise ValueError('expected ES11.CheckEvent')
        ecid = fields['ecId']
        if fields['smdsAddress'].casefold() != self.address.casefold():
            result = 'checkEventError', 1
        elif ecid in self.expired:
            result = 'checkEventError', 3
        elif ecid != self.ecid:
            result = 'checkEventError', 4
        else:
            pending = any(eid == self.eid for eid, _, _ in self.records.values())
            result = 'checkEventOk', dict(isPendingEvent=pending)
        print(f'{self.address}: ES11.CheckEvent {result}', flush=True)
        return ASN1.encode('RemoteProfileProvisioningResponse', ('checkEventResponse', result))


    def manage(self, caller, method, request):
        if caller != (DP_OID if self.upstream else ALT_OID):
            raise ValueError('unexpected TLS client for discovery management')
        header = request['header']
        if header['functionRequesterIdentifier'] != caller or not header['functionCallIdentifier']:
            raise ValueError('invalid management request header')
        key = caller, request['eventId']
        if method == 'registerEvent':
            if key in self.records:
                return ALREADY_USED
            entry = {k: request[k] for k in ('eventId', 'rspServerAddress', 'eventType', 'serviceProviderName')}
            forwarded = None
            if self.upstream and request['forwardingIndicator']:
                if request['rootSmdsAddress'] != ROOT:
                    raise ValueError('unconfigured cascade destination')
                forwarded = os.urandom(16).hex()
                upstream = dict(request, rspServerAddress=self.address, eventId=forwarded, forwardingIndicator=False)
                del upstream['rootSmdsAddress']
                if self.upstream.call(method, upstream):
                    return '8.9', '4.2'
            self.records[key] = (request['eid'], entry, forwarded)
        elif method == 'deleteEvent':
            record = self.records.get(key)
            if not record or record[0] != request['eid']:
                return UNKNOWN
            if record[2]:
                error = self.upstream.call(method, dict(eid=record[0], eventId=record[2]))
                if error not in (None, UNKNOWN):
                    return '8.9', '4.2'
            del self.records[key]
        else:
            raise ValueError('unknown ES12 method')
        print(f'{self.address}: accepted {method} from TLS RegisteredID {caller}', flush=True)
        return None

    def lookup(self, params):
        matching = params.get('matchingId')
        assert not matching or self.upstream
        entries = [entry for eid, entry, forwarded in self.records.values()
                   if eid == self.eid and entry['eventType'] == 1 and (not matching or matching == forwarded)]
        if matching and len(entries) != 1:
            raise ValueError('specific retrieval did not identify one event')
        return entries


def tls_client(work, peer=None):
    context = ssl.create_default_context(cafile=work / 'ci.crt')
    if peer:
        context.load_cert_chain(work / f'{peer}.crt', work / f'{peer}.key')
    return context


@contextmanager
def serve(directory, work, name):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers['Content-Length'])
            if not 0 < length <= 65536:
                return self.send_error(400)
            method = self.path.rsplit('/', 1)[-1]
            data = self.rfile.read(length)
            binary = self.path == ASN1_PATH
            if binary and self.headers.get_content_type() != DER:
                return self.send_error(415)
            request = data if binary else json.loads(data)
            if self.path in (ES12 + 'registerEvent', ES12 + 'deleteEvent'):
                cert = self.connection.getpeercert(binary_form=True)
                if not cert:
                    return self.send_error(403)
                leaf = x509.load_der_x509_certificate(cert)
                san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
                caller, = san.get_values_for_type(x509.RegisteredID)
                result = status(directory.manage(caller.dotted_string, method, request))
            elif binary:
                result = directory.check_event(request)
            elif self.path == DISCOVERY['BASE'] + 'initiateAuthentication':
                result = dict(directory.initiate(request), **status())
            elif self.path == DISCOVERY['BASE'] + 'authenticateClient':
                result = dict(directory.events(request), **status())
            else:
                return self.send_error(404)
            response = result if binary else json.dumps(result).encode()
            self.send_response(200)
            self.send_header('Content-Type', DER if binary else 'application/json;charset=UTF-8')
            self.send_header('X-Admin-Protocol', 'gsma/rsp/v3.1.0' if self.path.startswith(ES12) else 'gsma/rsp/v2.1.0')
            self.send_header('Content-Length', str(len(response)))
            self.end_headers()
            self.wfile.write(response)

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(work / f'{name}.crt', work / f'{name}.key')
    context.load_verify_locations(cafile=work / 'ci.crt')
    context.verify_mode = ssl.CERT_OPTIONAL  # ES11 authenticates via eUICC, ES12/15 use client TLS.
    with HTTPServer(('127.0.0.1', 0), Handler) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            thread.join()


def credentials(lab, work):
    certs = work / 'smdpp-data/certs'
    shutil.copytree(lab / 'smdpp-data/certs', certs)
    ci = x509.load_der_x509_certificate((lab / 'identity/ci.der').read_bytes())
    (work / 'ci.crt').write_bytes(ci.public_bytes(Encoding.PEM))
    archive = TOOLS.parent / 'fixtures/standards/SGP.26_v3.0.2-2026_files_v2.zip'
    with ZipFile(archive) as z:
        def fixture(path):
            member, = [n for n in z.namelist() if n.endswith('/Valid Test Cases/Variant O/' + path)]
            return z.read(member)

        for name, prefix, entity in [('root', 'DS', 'SM-DS'), ('alt', 'DS2', 'SM-DS'), ('dp', 'DP', 'SM-DP+')]:
            directory = entity + '/SM_' + prefix[:2] + 'tls/'
            der = fixture(directory + f'CERT_S_SM_{prefix}_VARO_TLS_NIST.der')
            (work / f'{name}.crt').write_bytes(x509.load_der_x509_certificate(der).public_bytes(Encoding.PEM))
            (work / f'{name}.key').write_bytes(fixture(directory + f'SK_S_SM_{prefix}_TLS_NIST.pem'))
        # Issue the alternative DSauth leaf with the same RegisteredID as its DS2 TLS certificate.
        (work / 'ci.pem').write_bytes(fixture('CI/SK_CI_SIG_NIST.pem'))
        rotate = runpy.run_path(str(TOOLS / 'check-leaf-rotation.py'))['rotate']
        rotate(certs, 'DSauth', work, lambda path: fixture(path).replace(b'RID:2.999.15', b'RID:2.999.15.2'))


def card_client(work, phase, ports):
    helpers = runpy.run_path(str(TOOLS / 'check-rpm.py'))
    store = helpers['open_isdr']()
    context = tls_client(work)
    def exchange(packet, host, context, port):
        url = urlsplit(packet['url'])
        assert url.hostname == host and url.scheme == 'https'
        result = post(host, port, context, url.path, json.loads(bytes.fromhex(packet['tx'])))
        return dict(rcode=200, rx=json.dumps(result).encode().hex())

    state = work / 'device-ecids.json'
    ecids = json.loads(state.read_text()) if state.exists() else {}

    def check(host, port, ecid, address=None):
        body = ASN1.encode('RemoteProfileProvisioningRequest', ('checkEventRequest',
                           dict(smdsAddress=address or host, ecId=bytes.fromhex(ecid))))
        wire = post(host, port, context, ASN1_PATH, body)
        kind, result = ASN1.decode('RemoteProfileProvisioningResponse', wire)
        assert kind == 'checkEventResponse'
        return result

    previous = ecids.copy()
    if ecids:
        assert ecids[ROOT] != ecids[ALTERNATIVE]
        assert check(ROOT, ports[0], ecids[ALTERNATIVE]) == ('checkEventError', 4)
        assert check(ROOT, ports[0], ecids[ROOT], ALTERNATIVE) == ('checkEventError', 1)
        alt = check(ALTERNATIVE, ports[1], ecids[ALTERNATIVE], ALTERNATIVE.upper())
        root = check(ROOT, ports[0], ecids[ROOT])
        if phase == 'empty':
            assert root == alt == ('checkEventOk', {'isPendingEvent': False})
            print('No pending events at either SM-DS; the device skipped event retrieval.')
            return
        pending = ('checkEventOk', {'isPendingEvent': True})
        if phase == 'expired-root':
            assert root == ('checkEventError', 3) and alt == pending
            del ecids[ROOT]
        elif phase == 'unknown-alternative':
            assert root == pending and alt == ('checkEventError', 4)
            del ecids[ALTERNATIVE]
        else:
            raise ValueError('unexpected cached ECIDs at initial retrieval')

    def retrieve(host, port, matching=None):
        return DISCOVERY['signed_events'](store, helpers['tlv'], host, port, context, exchange, matching, ecids)

    roots, issuer = retrieve(ROOT, ports[0])
    assert issuer == ROOT_OID
    names = [entry['serviceProviderName'] for entry in roots]
    expected = ['Vesta cascade', 'Second order'] if phase == 'retrieve' else ['Second order']
    assert names == expected
    results = {}
    for root in roots:
        assert root['rspServerAddress'] == ALTERNATIVE
        events, alt_oid = retrieve(root['rspServerAddress'], ports[1], (root['eventId'], issuer))
        event, = events
        assert alt_oid == ALT_OID and event['eventId'] != root['eventId']
        assert event['serviceProviderName'] == root['serviceProviderName']
        results[event['serviceProviderName']] = event
    if previous:
        renewed = ROOT if phase == 'expired-root' else ALTERNATIVE
        for address, old in previous.items():
            assert (ecids[address] != old) == (address == renewed)
    state.write_text(json.dumps(ecids))
    print(json.dumps(results))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lab', required=True, type=Path)
    parser.add_argument('--vesta', type=Path)
    parser.add_argument('--smdpp', type=Path)
    parser.add_argument('--lpac')
    parser.add_argument('--euicc-go-reader')
    parser.add_argument('--peer-log', type=Path)
    parser.add_argument('--port', type=int, default=3398)
    parser.add_argument('--client', choices=['retrieve', 'expired-root', 'unknown-alternative', 'empty'])
    parser.add_argument('--ds-ports', type=int, nargs=2)
    args = parser.parse_args()
    if args.client:
        return card_client(args.lab, args.client, args.ds_ports)
    if not all([args.vesta, args.smdpp, args.lpac, args.euicc_go_reader, args.peer_log]):
        parser.error('vesta, SM-DP+ script, both clients and peer log are required')
    linux = runpy.run_path(str(TOOLS / 'check-linux.py'))
    checks = linux['checks']
    eid = linux['EID']
    args.server, _, args.iccid = checks['ORDERS']['controlled']
    args.order = 'controlled'
    args.lab = args.lab.resolve()
    args.peer_log = args.peer_log.resolve()
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        credentials(args.lab, work)
        event_id = os.urandom(16).hex()
        upp = work / 'smdpp-data/upp'
        upp.mkdir()
        shutil.copyfile(args.lab / 'smdpp-data/upp/VESTA.der', upp / (event_id + '.der'))
        identity = work / 'identity'
        anchor = identity / 'rsp-roots/test'
        anchor.mkdir(parents=True)
        for name in ('ci.der', 'eum.der', 'euicc.der', 'euicc-key.pem'):
            shutil.copyfile(args.lab / 'identity' / name, identity / name)
        shutil.copyfile(identity / 'ci.der', anchor / 'ci.der')
        args.signing_identity = identity
        args.ca = work / 'smdpp-data/certs/DPtls/CERT_S_SM_DP_TLS_NIST.pem'
        db = work / 'vesta.redb'
        subprocess.run(init_command(args.vesta, db, eid, '--root-ds', ROOT), check=True)
        root = EventDirectory(args.lab, eid, ROOT)
        with serve(root, work, 'root') as root_port:
            upstream = ManagementClient(ROOT, root_port, ALT_OID, tls_client(work, 'alt'))
            alternative = EventDirectory(args.lab, eid, ALTERNATIVE, upstream)
            alt_signer = work / 'smdpp-data/certs/DSauth'
            alternative.signer.cert_from_der_file(alt_signer / 'CERT_S_SM_DSauth_ECDSA_NIST.der')
            alternative.signer.privkey_from_pem_file(alt_signer / 'SK_S_SM_DSauth_ECDSA_NIST.pem')
            with (serve(alternative, work, 'alt') as alt_port,
                  linux['local_smdpp'](args.smdpp.resolve(), work, int(args.server.split(':')[1]), args.peer_log)):
                dp = ManagementClient(ALTERNATIVE, alt_port, DP_OID, tls_client(work, 'dp'))
                request = dict(eid=eid, eventId=event_id, rspServerAddress=args.server,
                               forwardingIndicator=True, rootSmdsAddress=ROOT, eventType=1,
                               serviceProviderName='Vesta cascade')
                assert dp.call('registerEvent', request) is None
                assert dp.call('registerEvent', request) == ALREADY_USED
                second = dict(request, eventId=os.urandom(16).hex(), serviceProviderName='Second order')
                assert dp.call('registerEvent', second) is None
                def client(phase):
                    return checks['client']([sys.executable, __file__, '--client', phase, '--lab', work,
                                             '--ds-ports', str(root_port), str(alt_port)]).strip()
                with linux['mounted'](args, db, identity, server=None):
                    assert checks['lpac'](args, 'chip', 'info')['EuiccConfiguredAddresses']['rootDsAddress'] == ROOT
                    events = json.loads(client('retrieve'))
                    assert events['Second order']['eventId'] == second['eventId']
                    event = events['Vesta cascade']
                    assert event['rspServerAddress'] == args.server and event['eventId'] == event_id
                    print('Root and alternative EventRecords verified by eUICC; alternative matched root EventID.', flush=True)
                    args.matching_id = event['eventId']
                    checks['install'](args)
                deletion = dict(eid=eid, eventId=event_id)
                assert dp.call('deleteEvent', deletion) is None
                assert dp.call('deleteEvent', deletion) == UNKNOWN
                root.expired.add(root.ecid)
                root.ecid = None
                with linux['mounted'](args, db, identity, server=None):
                    remaining = json.loads(client('expired-root'))
                    assert remaining['Second order']['eventId'] == second['eventId']
                    print('Cold retrieval preserved exactly the second order after cascading deletion of the first.')
                    alternative.ecid = None
                    assert json.loads(client('unknown-alternative')) == remaining
                    print('Device retrieved the signed event after unknown alternative ECID and kept the root ECID.')
                    assert dp.call('deleteEvent', dict(eid=eid, eventId=second['eventId'])) is None
                    print(client('empty'), flush=True)
                    checks['reopen'](args)


if __name__ == '__main__':
    main()
