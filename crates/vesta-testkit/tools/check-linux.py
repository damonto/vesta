#!/usr/bin/env python3
"""Exercise a fresh Vesta database through Linux USB/IP, libccid, lpac and euicc-go."""
import argparse
from contextlib import closing, contextmanager, suppress
import fcntl
import os
from pathlib import Path
import re
import runpy
import sqlite3
import subprocess
import sys
import tempfile
import time

TOOLS = Path(__file__).resolve().parent
CHECK = TOOLS / 'check-controlled.py'
checks = runpy.run_path(str(CHECK))
PCSC = checks['PCSC']
ORDERS = checks['ORDERS']
EID = checks['EID']
HOST = '127.0.0.1'
BUS = '1-1'
USB = Path('/sys/bus/usb/devices')


def run(*cmd, **kwargs):
    return subprocess.run(cmd, check=True, **kwargs)


def wait_for_listener(process, port, timeout, service):
    """Wait until this child owns the loopback listening socket."""
    proc = Path('/proc') / str(process.pid)
    address = f'0100007F:{port:04X}'
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f'{service} exited before listening on {HOST}:{port}')
        # During execve, /proc/<pid>/fd can briefly deny access. Retry
        # without relaxing the child socket ownership check.
        with suppress(FileNotFoundError, ProcessLookupError, PermissionError):
            sockets = set()
            for fd in (proc / 'fd').iterdir():
                with suppress(FileNotFoundError):
                    sockets.add(os.readlink(fd))
            for row in (proc / 'net/tcp').read_text().splitlines()[1:]:
                fields = row.split()
                if fields[1] == address and fields[3] == '0A':
                    if f'socket:[{fields[9]}]' in sockets:
                        return
        time.sleep(0.05)
    raise RuntimeError(f'{service} did not listen on {HOST}:{port} within {timeout} seconds')


@contextmanager
def local_smdpp(script, work, port, log, address=None):
    with log.open('w') as output:
        proc = subprocess.Popen([sys.executable, TOOLS / 'smdpp-ppr2.py', script], cwd=work,
                                stdout=output, stderr=subprocess.STDOUT,
                                env=dict(os.environ, VESTA_TEST_PORT=str(port),
                                         VESTA_TEST_DP_ADDRESS=address or f"127.0.0.1:{port}"))
        try:
            wait_for_listener(proc, port, 60, f'local SM-DP+ (log {log})')
            yield
        finally:
            proc.terminate()
            proc.wait()


def check_scp81_restart(args, db, identity_dir, server):
    from concurrent.futures import ThreadPoolExecutor
    import socket
    script = TOOLS / 'check-scp81.py'
    scp81 = runpy.run_path(str(script))
    package = TOOLS.parent / 'fixtures/tca/8.2.6.5-v3.der'
    version, _, http, name, psk, data, expected = scp81['profile'](package, False)
    with socket.create_server((HOST, 0)) as listener, ThreadPoolExecutor(max_workers=1) as executor:
        listener.settimeout(30)
        port = str(listener.getsockname()[1])
        peer = executor.submit(scp81['serve'], listener, psk, name, http, expected, version, True, data[0])
        for phase, protocol in [('interrupt', 'T=1'), ('resume', 'T=0'), ('idle', 'T=1')]:
            with mounted(args, db, identity_dir, server):
                print(checks['client']([sys.executable, script, package, protocol, '17', phase, port]), end='')
            with closing(sqlite3.connect(db)) as observer:
                remaining = observer.execute('SELECT attempts FROM scp81_sessions').fetchall()
                if remaining != ([(1,)] if phase == 'interrupt' else []):
                    raise RuntimeError(f'unexpected SCP81 retry count after {phase}: {remaining!r}')
        peer.result()
    print('Verified fresh TLS and empty HTTP resume at /result after Linux exporter restart', flush=True)


def imported_reader(controller, port):
    for row in controller.read_text().splitlines()[1:]:
        _, number, status, _, _, _, busid = row.split()
        if int(number) == port and status == '006':
            device = USB / busid
            try:
                if all((device / key).read_text().strip() == value for key, value in
                       [('idVendor', '1209'), ('idProduct', '0001'), ('serial', 'VESTA-1')]):
                    return device
            except FileNotFoundError:
                pass  # Enumeration may still be creating device attributes.
    return None


@contextmanager
def mounted(args, db, identity, server):
    command = [args.vesta, 'serve', db, '--listen-address', f'{HOST}:{args.port}',
               '--identity-dir', identity]
    command.extend(['--trusted-ci'] if server is None else ['--smdp-address', server])
    if token := getattr(args, 'pkcs11', None):
        command.extend(['--pkcs11', *token])
    with mounted_exporter(args.port, command):
        yield


@contextmanager
def controller_lock():
    # Serialize VHCI port allocation and removal. Each mounted reader has its
    # own USB node and private pcscd while clients exchange APDUs.
    with Path('/sys/devices/platform/vhci_hcd.0/status').open() as controller:
        fcntl.flock(controller, fcntl.LOCK_EX)
        yield


@contextmanager
def mounted_exporter(port, command):
    exporter = subprocess.Popen(command)
    local_port = None
    dev = None
    try:
        # Opening and migrating the card database can wait for host storage
        # before the exporter creates its listening socket.
        wait_for_listener(exporter, port, 30, 'USB/IP exporter')
        with controller_lock():
            attach = run('sudo', '-n', 'usbip', '--debug', '--tcp-port', str(port),
                         'attach', '-r', HOST, '-b', BUS, capture_output=True, text=True)
            # Linux usbip may retry after EBUSY. The final successful candidate is ours.
            ports = re.findall(r'got free port (\d+)', attach.stdout + attach.stderr)
            if not ports:
                raise RuntimeError('usbip did not report the imported port')
            local_port = int(ports[-1])
            expected = [HOST, str(port), BUS]
            record = Path('/run/vhci_hcd') / f'port{local_port}'
            if run('sudo', '-n', 'cat', record, capture_output=True, text=True).stdout.split() != expected:
                raise RuntimeError('USB/IP import record differs from the requested endpoint')
            for _ in range(100):
                dev = imported_reader(Path('/sys/devices/platform/vhci_hcd.0/status'), local_port)
                if dev is not None:
                    break
                time.sleep(0.05)
            else:
                raise RuntimeError('Vesta did not enumerate at the imported port')
            run('udevadm', 'settle')
            bus, num = (int((dev / name).read_text()) for name in ('busnum', 'devnum'))
            node = f'/dev/bus/usb/{bus:03}/{num:03}'
            if not os.access(node, os.R_OK | os.W_OK):
                run('sudo', '-n', 'setfacl', '-m', f'u:{os.getuid()}:rw', node)
        previous = os.environ.get('VESTA_TEST_USB_DEVICE')
        os.environ['VESTA_TEST_USB_DEVICE'] = node
        try:
            yield node
        finally:
            if previous is None:
                os.environ.pop('VESTA_TEST_USB_DEVICE', None)
            else:
                os.environ['VESTA_TEST_USB_DEVICE'] = previous
    finally:
        try:
            if local_port is not None and exporter.poll() is None:
                with controller_lock():
                    record = Path('/run/vhci_hcd') / f'port{local_port}'
                    actual = subprocess.run(['sudo', '-n', 'cat', record], capture_output=True, text=True)
                    if actual.returncode == 0 and actual.stdout.split() == [HOST, str(port), BUS]:
                        run('sudo', '-n', 'usbip', 'detach', '-p', str(local_port))
                        # Detach can return before the kernel removes the USB device.
                        if dev is not None:
                            for _ in range(100):
                                if not dev.exists():
                                    break
                                time.sleep(0.05)
                            else:
                                raise RuntimeError(f'{dev} remained present after USB/IP detach')
        finally:
            exporter.terminate()
            exporter.wait()


# SGP.22 §4.3 factory parameters for the controlled-public-owner order.
TRE_REFERENCE = '1.3.6.1.4.1.32473/Vesta lab'
EUM_INFO = bytes.fromhex('0056ff')
CERT_LABEL = '1.3.6.1.4.1.32473/Vesta field test'
SAS_NUMBER = 'Vesta lab test number'
CERT_REGISTRAR = 'https://dloa.example.test/discovery'


def check_ecasd_eid():
    for protocol in ('T=0', 'T=1'):
        checks['check_sequence']([
            ('80AA000005A903830107', '9000'),
            ('0070000001', '019000'),
            ('01A4040C10A0000005591010FFFFFFFF8900000200', '9000'),
            ('00A4040C10A0000005591010FFFFFFFF8900000100', '9000'),
            ('81CA005A12', '5A10' + EID + '9000'),
            ('00708001', '9000'),
            ('80E2910006BF3E035C015A00', 'BF3E125A10' + EID + '9000'),
        ], protocol)


def check_factory_info():
    from osmocom.tlv import bertlv_parse_one_rawtag
    from pySim.esim.rsp import asn1_v3

    select = '00A4040C10A0000005591010FFFFFFFF8900000100'
    replies = checks['exchange_sequence']([
        '80AA000005A903830107', select, '80E2910003BF200000', '80E2910003BF220000',
    ])
    if replies[:2] != [bytes.fromhex('9000')] * 2:
        raise ValueError('terminal capability or ISD-R selection failed')
    for tag, reply in zip((0xbf20, 0xbf22), replies[2:]):
        if reply[-2:] != bytes.fromhex('9000'):
            raise ValueError('GetEUICCInfo failed')
        outer, _, fields, rest = bertlv_parse_one_rawtag(reply[:-2])
        if outer != tag or rest:
            raise ValueError('unexpected GetEUICCInfo response')
        if tag == 0xbf22:
            info = asn1_v3.decode('EUICCInfo2', reply[:-2])
            if info['sasAcreditationNumber'] != SAS_NUMBER:
                raise ValueError('incorrect factory SAS accreditation number in EUICCInfo2')
            cert = info['certificationDataObject']
            if cert != {'platformLabel': CERT_LABEL, 'discoveryBaseURL': CERT_REGISTRAR}:
                raise ValueError('incorrect factory certification data in EUICCInfo2')
        additional = []
        while fields:
            field, _, value, fields = bertlv_parse_one_rawtag(fields)
            if field in (0x8d, 0x8e, 0x92):
                additional.append((field, value))
        expected = [(0x8d, bytes.fromhex('0560')), (0x8e, TRE_REFERENCE.encode()), (0x92, EUM_INFO)]
        if additional != (expected if tag == 0xbf22 else []):
            raise ValueError('unexpected TRE or EUM information in GetEUICCInfo')


def check_isim_sms_state(db, phase):
    usim = bytes.fromhex('a0000000871002ff49ff0589')
    first = bytes.fromhex('a0000000871004ff49ff0589')
    second = bytes.fromhex('a0000000871004ff49ff058a')
    with closing(sqlite3.connect(db.resolve().as_uri() + '?mode=ro', uri=True)) as observer:
        singles = dict(observer.execute('SELECT aid,envelope FROM cat_sms_pp'))
        groups = dict(observer.execute('SELECT aid,data FROM cat_sms_assembled'))
        parts = set(observer.execute('SELECT aid,ref,seq,total,data FROM cat_sms_parts'))
    prefix = bytes.fromhex('820283818b0f000291217ff66221910000000001')
    if singles != {usim: prefix + b'U', first: prefix + b'A\xb1\x08tel:+123', second: prefix + b'B'}:
        raise RuntimeError('stored D1 envelopes differ from the messages delivered to each AID')
    expected_parts = {(usim, 7, 2, 2, b'u'), (first, 7, 2, 2, b'a'), (second, 7, 2, 2, b'b')}
    expected_groups = {usim: b'Uu', first: b'Aa', second: b'Bb'}
    if parts != (expected_parts if phase == 'install' else set()):
        raise RuntimeError('unexpected stored ISIM/USIM segments')
    if groups != ({} if phase == 'install' else expected_groups):
        raise RuntimeError('SMS-PP payload did not reach its original subscription')
    print(f'Verified D1 delivery to two ISIMs and one USIM ({phase})', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lab', required=True, type=Path)
    parser.add_argument('--vesta', default='vesta')
    parser.add_argument('--pkcs11', nargs=4, metavar=('MODULE', 'SERIAL', 'KEY_ID', 'PIN_FILE'),
                        help='sign with this PKCS#11 token when starting the card')
    parser.add_argument('--port', default=3245, type=int)
    parser.add_argument('--lpac', default='lpac')
    parser.add_argument('--euicc-go-reader', required=True)
    parser.add_argument('--jcrmi-sdk', type=Path, help='Oracle Java Card 3.1 SDK for the independent RMI client (JDK 17 on PATH)')
    parser.add_argument('--card-identity', type=Path, help='card and trusted peers for controlled orders')
    parser.add_argument('--signing-identity', type=Path, help='expected signer of controlled installation and enable notifications')
    parser.add_argument('--peer-log', type=Path, help='check installation notification delivery in the local smdpp-ppr2.py log')
    parser.add_argument('--primary-dp', help='primary SM-DP+ provisioned on the controlled card')
    parser.add_argument('--public-identity', type=Path)
    parser.add_argument('--public-ca', type=Path)
    parser.add_argument('--deny-aka', action='store_true', help='verify a signed invalid USIM AKA parameter rejection')
    parser.add_argument('--deny-card-lock', action='store_true', help='verify signed rejection of a Card Lock privilege assignment')
    parser.add_argument('--deny-pin', action='store_true', help='verify a signed missing USIM PIN rejection')
    parser.add_argument('--deny-tca', action='store_true', help='verify signed installation refusals for TCA negative cases')
    parser.add_argument('--deny-library', action='store_true', help='also verify a signed unsupported-library refusal')
    parser.add_argument('--deny-ppr2', action='store_true', help='also verify a signed empty-RAT refusal with pySim')
    parser.add_argument('--state-dir', type=Path, help='parent for a fresh private run directory')
    parser.add_argument('orders', nargs='+', choices=[*ORDERS, 'local', 'all'],
                        help='order names, local for all controlled orders, or all to include sysmocom')
    args = parser.parse_args()
    if any(name in ('local', 'all') for name in args.orders):
        if len(args.orders) != 1:
            parser.error('use local or all alone, or list individual orders')
        local_only = args.orders == ['local']
        args.orders = [name for name, (server, _, _) in ORDERS.items()
                       if not local_only or server == checks['LAB_SERVER']]
    if os.geteuid() == 0:
        parser.error('run as the test user, with sudo access for USB/IP and per-device ACLs')
    if 'sysmocom' in args.orders and (not args.public_identity or not args.public_ca):
        parser.error('sysmocom requires --public-identity and --public-ca')
    if not 0 < args.port < 65536:
        parser.error('invalid TCP port')
    state = Path(tempfile.mkdtemp(prefix='vesta-linux-', dir=args.state_dir))
    print(f'Linux run directory: {state}', flush=True)
    peer = ['--peer-log', args.peer_log] if args.peer_log else []
    for index, order in enumerate(args.orders):
        if ORDERS[order][1].removeprefix('TCA-') in checks['TCA_SIGNED_REFUSALS']:
            continue  # Verified below using the original signed failure receipt.
        public = order == 'sysmocom'
        server = ORDERS[order][0] if public else args.primary_dp or ORDERS[order][0]
        identity = args.public_identity if public else args.card_identity or args.lab / 'identity'
        ca = args.public_ca if order == 'sysmocom' else args.lab / 'smdpp-data/certs/DPtls/CERT_S_SM_DP_TLS_NIST.pem'
        db = state / f'{index}-{order}.db'
        options = ['--rat', TOOLS.parent / 'fixtures/ts48-ppr2-rat.der'] if order == 'controlled-ppr2' else []
        if order in ('controlled-umpc', 'controlled-file-view', 'controlled-structure-file-view', 'controlled-file-termination'):
            options.extend(['--factory-env-classes', 'TA-HA'])
        if order in ('controlled-umpc', 'controlled-structure-file-view', 'controlled-file-termination'):
            options.extend(['--factory-umpc', '1e0a010000'])
        suspension = order in ('controlled-mixed-supi', 'controlled-array', 'controlled-owner-pin',
                               'controlled-multi', 'controlled-atr-event', 'controlled-ara-suspend',
                               'controlled-mbms-suspend', 'controlled-gba-suspend', 'controlled-terminal-suspend',
                               'controlled-ecat-suspend', 'controlled-ecat-menu-suspend', 'controlled-isdr-suspend')
        if suspension:
            options.extend(['--factory-umpc', '1e0a020000'])
        if order == 'controlled-public-owner':
            options.extend(['--additional-euicc-info', EUM_INFO.hex(), '--integrated-tre-remote-memory', TRE_REFERENCE,
                            '--certification-data', CERT_LABEL, CERT_REGISTRAR, '--sas-accreditation-number', SAS_NUMBER])
        if order == 'controlled-memory-reset':
            from cryptography import x509
            ci = x509.load_der_x509_certificate((identity / 'ci.der').read_bytes())
            key_id = ci.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
            options.extend(['--default-dp', 'factory.example', '--default-dp-ci', key_id.hex()])
        run(args.vesta, 'init', db, EID, *options)
        phases = [('install', ['--ca', ca]), ('reopen', ['--euicc-go-reader', args.euicc_go_reader])]
        if suspension:
            phases.insert(1, ('resume-t0', []))
            if order != 'controlled-mixed-supi':
                phases.insert(2, ('resume-t1', []))
        if order == 'controlled-file-termination':
            phases.append(('terminated', []))
        if order == 'controlled-memory-reset':
            phases.append(('after-reset', ['--ca', ca]))
            phases.append(('combined-reset', ['--ca', ca]))
        for phase, extra in phases:
            print(f'{order} {phase}', flush=True)
            with mounted(args, db, identity, server):
                if phase in ('resume-t0', 'resume-t1') or (order == 'controlled-mixed-supi' and phase == 'reopen'):
                    # A SELECT by AID from an LPA would consume the saved state.
                    print(checks['client']([sys.executable, TOOLS / 'check-suspension.py',
                                            phase, state / 'resume-token', order]), flush=True)
                    if phase in ('resume-t0', 'resume-t1'):
                        continue
                if order == 'controlled-public-owner':
                    check_ecasd_eid()
                signer = ['--signing-identity', args.signing_identity] if args.signing_identity and not public else []
                run(sys.executable, CHECK, '--order', order, '--lpac', args.lpac, *signer,
                    *([] if public else peer), phase, *extra)
                if args.jcrmi_sdk and order in ('controlled-rmi-supplementary', 'controlled-rmi-unicode', 'controlled-rmi-wide', 'controlled-rmi-service', 'controlled-rmi-subclass', 'controlled-rmi-applet', 'controlled-rmi-import', 'controlled-rmi-library', 'controlled-rmi-library-inherited', 'controlled-library-load', 'controlled-rmi-inherited'):
                    run(sys.executable, PCSC, 'sh', TOOLS.parent / 'fixtures/javacard/rmi/client.sh',
                        args.jcrmi_sdk.resolve(), *(['--inherited'] if order in ('controlled-rmi-inherited', 'controlled-rmi-library-inherited', 'controlled-library-load') else []),
                        'Vesta eUICC (VESTA-1) 00 00',
                        'T=1' if phase == 'install' else 'T=0')
                if order == 'controlled-library-load' and phase == 'reopen':
                    run(sys.executable, PCSC, sys.executable, TOOLS / 'check-security-domain.py',
                        '--library-load', 'delete')
                if suspension and phase == 'install':
                    print(checks['client']([sys.executable, TOOLS / 'check-suspension.py',
                                            phase, state / 'resume-token', order]), flush=True)
                if order == 'controlled-csim-cave':
                    print(checks['client']([sys.executable, TOOLS / 'check-csim-cave.py', phase,
                                            state / 'csim-cave-network.bin']), flush=True)
                if order == 'controlled-csim-secure':
                    print(checks['client']([sys.executable, TOOLS / 'check-csim-secure.py', phase]), flush=True)
                key_orders = {'controlled-csim-root': '4', 'controlled-csim-combined': '3',
                              'controlled-csim-service': '6'}
                if order in key_orders:
                    revision = key_orders[order]
                    print(checks['client']([sys.executable, TOOLS / 'check-csim-root.py', phase,
                                            state / f'csim-root-{revision}.bin', revision]), flush=True)
                if order == 'controlled-csim-bcmcs':
                    print(checks['client']([sys.executable, TOOLS / 'check-csim-bcmcs.py', phase]), flush=True)
                if order == 'controlled-pcmp':
                    print(checks['client']([sys.executable, TOOLS / 'check-pcmp.py', phase, ca]), flush=True)
                if order == 'controlled-mbms':
                    print(checks['client']([sys.executable, TOOLS / 'check-mbms.py', phase]), flush=True)
                if order == 'controlled-public-owner':
                    check_factory_info()
            if order == 'controlled-tca-8.2.6.5-v3' and phase == 'reopen':
                check_scp81_restart(args, db, identity, server)
            if order == 'controlled-mbms' and phase == 'reopen':
                with mounted(args, db, identity, server):
                    print(checks['client']([sys.executable, TOOLS / 'check-mbms.py', 'deleted']), flush=True)
            if order == 'controlled-ota-rfm' and phase == 'reopen':
                for followup in ('after-cattp', 'after-broadcast-page', 'after-ussd-parts'):
                    with mounted(args, db, identity, server):
                        checks['check_ota_rfm'](followup)
            if order == 'controlled-ram-content' and phase == 'reopen':
                with mounted(args, db, identity, server):
                    checks['check_sequence']([('00a4040c07f0564553540101', '6a82'),
                                              ('00a4040c06f056455354d0', '9000'),
                                              ('80ca2f00025c0000', '9000')])
            if order == 'controlled-uninstall' and phase == 'reopen':
                with mounted(args, db, identity, server):
                    checks['check_sequence']([('00a4040c08f056455354570101', '6a82'),
                                              ('00a4040c08f056455354570102', '9000'),
                                              ('8042000005', '04000000089000')])
                    print(checks['client']([sys.executable, TOOLS / 'check-security-domain.py',
                                            '--uninstall', 'remove-package']), flush=True)
                with mounted(args, db, identity, server):
                    checks['check_sequence']([('00a4040c08f056455354570102', '6a82'),
                                              ('00a4040c07f0564553540101', '9000'),
                                              ('8036040007', 'f05645535401029000')])
            if order == 'controlled-native-sim' and phase == 'install':
                command = [args.vesta, 'sim-bind-aka', db, ORDERS[order][2]]
                for invalid in ('a0000000871004ff49ff0589', 'a0000000871002ffff'):
                    result = subprocess.run([*command, invalid], capture_output=True)
                    if result.returncode == 0:
                        raise RuntimeError('native SIM accepted an invalid subscription')
                for _ in range(2):
                    run(*command, 'a0000000871002ff49ff0589')
            if order == 'controlled-voice-groups':
                group_key = state / 'group-key.bin'
                command = [args.vesta, 'usim-group-cmac', db, ORDERS[order][2], 'a0000000871002ff49ff0589']
                if phase == 'install':
                    for service, slot, start in [('vgcs', '1', 0), ('vgcs', '2', 16), ('vbs', '1', 32)]:
                        group_key.write_bytes(bytes(range(start, start + 16)))
                        run(*command, service, '12', slot, group_key)
                with mounted(args, db, identity, server):
                    checks['check_voice_groups'](phase)
                if phase == 'reopen':
                    group_key.write_bytes(bytes(range(48, 64)))
                    run(*command, 'vgcs', '12', '2', group_key)
                    run(*command, 'vbs', '12', '1', '--remove')
                    with mounted(args, db, identity, server):
                        checks['check_voice_groups']('rotated')
            if order in ('controlled-csim-enhanced', 'controlled-csim-ehrpd'):
                password = state / 'csim-ms-pw.bin'
                iccid = ORDERS[order][2]
                csim = 'a0000003431002f310ffff89020000ff'
                if phase == 'install':
                    password.write_bytes(os.urandom(16))
                    run(args.vesta, 'csim-otasp-password', db, iccid, csim, password)
                    if order == 'controlled-csim-ehrpd':
                        for purpose, target in [('ehrpd', 'a0000000871002ff49ff0589'),
                                                ('ims', 'a0000000871004ff49ff0589')]:
                            run(args.vesta, 'csim-bind-aka', db, iccid, csim, purpose, target)
                with mounted(args, db, identity, server):
                    if order == 'controlled-csim-ehrpd':
                        peer_command = [TOOLS / 'check-csim-ehrpd.py', phase, state / 'csim-ehrpd.bin', password]
                    else:
                        peer_command = [TOOLS / 'check-csim-root.py', phase, state / 'csim-root-5.bin',
                                        '5', '--password-file', password]
                    print(checks['client']([sys.executable, *peer_command]), flush=True)
            if order == 'controlled-csim-uak':
                aid = 'a0000003431002f310ffff89020000ff'
                if phase == 'install':
                    config = state / 'uak.bin'
                    # Published S.S0055-A / S.S0078-B UAK and family, separate
                    # from the TS 35.208 set 1 subscription in this Profile.
                    config.write_bytes(b'AHAG' + bytes.fromhex('5501c020869b8fef7a33bb12a0d02e63'))
                    run(args.vesta, 'csim-uak', db, ORDERS[order][2], aid, config)
                command = '805e0000040001020305'
                select = ('00a4040c10' + aid, '9000')
                trace = [select]
                if phase == 'install':
                    trace.extend([(command, '01909c1dca9000'),
                                  ('008800812123553cbe9637a89d218ae64dae47bf351055f328b43577b9b94a9ffac354dfafb300',
                                   '00b40ba9a3c58b2a05bbf0d987b21bf8cbf769bcd751044604127672711c6d344108a54211d5e3ba50bf9000'),
                                  (command, '01909c1dca9000'), ('805c0000', '9000')])
                trace.extend([(command, '01ea1b54e79000'), ('805c0000', '6985')])
                with mounted(args, db, identity, server):
                    checks['check_sequence'](trace, protocol='T=1' if phase == 'install' else 'T=0')
                print(f'Confirmed CSIM UMAC known answers ({phase})', flush=True)
            if order in ('controlled-csim-access', 'controlled-csim-service-factory'):
                if phase == 'install':
                    wlan = state / 'csim-wlan.bin'
                    # TS 35.208 set 19, distinct from the 3G Access credentials.
                    wlan.write_bytes(bytes.fromhex('5122250214c33e723a5dd523fc145fc0'
                                                   '981d464c7c52eb6e5036234984ad0bcf'
                                                   '16f3b3f70fc1'))
                    run(args.vesta, 'csim-wlan-milenage', db, ORDERS[order][2],
                        'a0000003431002f310ffff89020000ff', wlan)
                with mounted(args, db, identity, server):
                    if order == 'controlled-csim-access':
                        checks['check_csim_wlan'](phase)
                    else:
                        print(checks['client']([sys.executable, TOOLS / 'check-csim-root.py', phase,
                                                state / 'csim-wlan-factory.bin', '6', '--factory-wlan']),
                              flush=True)
            if order == 'controlled-ara-transfer':
                iccid = ORDERS[order][2]
                policy = TOOLS.parent / 'fixtures/ara-policy.ber'
                if phase == 'install':
                    run(args.vesta, 'ara-import', db, iccid, policy)
                    empty = state / 'empty-ara.ber'
                    empty.write_bytes(bytes.fromhex('ff4000'))
                    for aid, rules in [('F056455354CE', policy.with_name('ara-client-policy.ber')),
                                       ('F056455354CD', empty)]:
                        run(args.vesta, 'ara-client-import', db, iccid, aid, rules,
                            '--security-domain', 'F056455354D0')
                with mounted(args, db, identity, server):
                    if phase == 'install':
                        run(sys.executable, PCSC, sys.executable, TOOLS / 'check-security-domain.py',
                            '--ara-transfer', 'direct')
                        checks['check_ota_rfm']('ara-transfer')
                    run(sys.executable, PCSC, sys.executable, TOOLS / 'check-security-domain.py',
                        '--ara-transfer', phase)
            if order == 'controlled-ara-delete':
                policy = TOOLS.parent / 'fixtures/ara-policy.ber'
                keys = state / 'ara-master-keys.bin'
                client_keys = state / 'ara-client-keys.bin'
                iccid = ORDERS[order][2]
                def check_client_lock(action):
                    run(sys.executable, PCSC, sys.executable, TOOLS / 'check-security-domain.py',
                        '--ara-client-lock', action)
                def check_provider(action):
                    run(sys.executable, PCSC, sys.executable, TOOLS / 'check-ara-management.py',
                        keys, policy, '--client', action, '--client-keys', client_keys)
                if phase == 'install':
                    client_keys.write_bytes(os.urandom(48))
                    run(args.vesta, 'ara-client-import', db, iccid, 'F056455354CE',
                        policy.with_name('ara-client-policy.ber'), '--security-domain', 'F056455354D0')
                    run(args.vesta, 'ara-keys', db, iccid, client_keys, '--client-aid', 'F056455354CE')
                else:
                    with mounted(args, db, identity, server):
                        checks['check_ota_rfm']('ara-delete-absent')
                        check_client_lock('unlock')
                        check_provider('detached')
                    run(args.vesta, 'ara-import', db, iccid, policy)
                    with mounted(args, db, identity, server):
                        checks['check_sequence']([('00a4040c09a00000015141434c00', '9000'),
                                                  ('8050300008000102030405060700', '6982')])
                keys.write_bytes(os.urandom(48))
                run(args.vesta, 'ara-keys', db, iccid, keys)
                with mounted(args, db, identity, server):
                    check_provider('register')
                    if phase == 'install':
                        check_client_lock('lock')
                    else:
                        run(sys.executable, PCSC, sys.executable, TOOLS / 'check-security-domain.py',
                            '--ara-delete', 'client')
                if phase == 'reopen':
                    with mounted(args, db, identity, server):
                        checks['check_sequence']([('00a4040c06f056455354ce', '6a82'),
                                                  ('00a4040c09a00000015141434c00', '9000'),
                                                  ('80caff4000', policy.read_bytes().hex() + '9000')])
            if order in ('controlled-ara-quota', 'controlled-ara-grant'):
                options = ['--domain-grant'] if order == 'controlled-ara-grant' else []
                keys = state / 'ara-keys.bin'
                if phase == 'install':
                    keys.write_bytes(os.urandom(48))
                    run(args.vesta, 'ara-keys', db, ORDERS[order][2], keys)
                with mounted(args, db, identity, server):
                    run(sys.executable, PCSC, sys.executable, TOOLS / 'check-ara-management.py',
                        keys, TOOLS.parent / 'fixtures/ara-policy.ber', '--quota', phase, *options)
            if order == 'controlled-ara' and phase == 'install':
                keyset = state / 'ara-keys.bin'
                for length in (48, 72, 96):
                    keyset.write_bytes(os.urandom(length))
                    run(args.vesta, 'ara-keys', db, ORDERS[order][2], keyset)
                    with mounted(args, db, identity, server):
                        run(sys.executable, PCSC, sys.executable, TOOLS / 'check-ara-management.py',
                            keyset, TOOLS.parent / 'fixtures/ara-policy.ber', '--count-baseline', state / 'ara-count')
            if order == 'controlled-ara' and phase == 'reopen':
                policy = TOOLS.parent / 'fixtures/ara-policy.ber'
                run(args.vesta, 'ara-client-import', db, ORDERS[order][2], 'F056455354CE',
                    policy.with_name('ara-client-policy.ber'))
                client_keys = state / 'ara-client-keys.bin'
                client_keys.write_bytes(os.urandom(48))
                run(args.vesta, 'ara-keys', db, ORDERS[order][2], client_keys, '--client-aid', 'F056455354CE')
                for operation in ('register', 'verify'):
                    with mounted(args, db, identity, server):
                        run(sys.executable, PCSC, sys.executable, TOOLS / 'check-ara-management.py',
                            state / 'ara-keys.bin', policy, '--client', operation, '--client-keys', client_keys,
                            '--count-baseline', state / 'ara-count')
            if order in ('controlled-rfm-transfer', 'controlled-rfm-ram-transfer') and phase == 'reopen':
                with mounted(args, db, identity, server):
                    run(sys.executable, PCSC, sys.executable, TOOLS / 'check-security-domain.py',
                        '--rfm-transfer', 'deleted')
            if order == 'controlled-library-load' and phase == 'reopen':
                with mounted(args, db, identity, server):
                    run(sys.executable, PCSC, sys.executable, TOOLS / 'check-security-domain.py',
                        '--library-load', 'deleted')
            if order in ('controlled-combined-install', 'controlled-combined-delegated'):
                mode = order.rsplit('-', 1)[1]
                if phase == 'install':
                    with closing(sqlite3.connect(db)) as observer:
                        observer.execute("CREATE TRIGGER fail_combined BEFORE INSERT ON gp_records "
                                         "WHEN substr(NEW.fields,1,1)=X'A2' "
                                         "BEGIN SELECT RAISE(ABORT,'simulated second record failure'); END")
                        observer.commit()
                        try:
                            with mounted(args, db, identity, server):
                                run(sys.executable, PCSC, sys.executable, TOOLS / 'check-security-domain.py',
                                    '--combined', mode, 'rollback')
                            if observer.execute('SELECT count(*) FROM gp_records').fetchone() != (0,):
                                raise RuntimeError('failed combined INSTALL persisted a registry entry')
                        finally:
                            observer.execute('DROP TRIGGER fail_combined')
                            observer.commit()
                elif phase == 'reopen':
                    with mounted(args, db, identity, server):
                        run(sys.executable, PCSC, sys.executable, TOOLS / 'check-security-domain.py',
                            '--combined', mode, 'inspect')
            if order in ('controlled-extradition', 'controlled-registry-extradition', 'controlled-issuer-transfer') and phase == 'reopen':
                with mounted(args, db, identity, server):
                    run(sys.executable, PCSC, sys.executable, TOOLS / 'check-security-domain.py',
                        '--issuer-transfer' if order == 'controlled-issuer-transfer' else '--extradition', 'deleted')
            if order == 'controlled-delegated-tdes' and phase == 'install':
                with closing(sqlite3.connect(db)) as observer:
                    observer.execute("CREATE TRIGGER fail_confirmation BEFORE UPDATE ON domain_receipt_counters "
                                     "BEGIN SELECT RAISE(ABORT, 'injected counter write failure'); END")
                    observer.commit()
                    try:
                        with mounted(args, db, identity, server):
                            run(sys.executable, PCSC, sys.executable, TOOLS / 'check-security-domain.py',
                                '--delegated-signature', 'tdes', 'rollback')
                        if observer.execute("SELECT value FROM domain_receipt_counters").fetchall() != [(2,)]:
                            raise RuntimeError('failed DELETE advanced the receipt counter')
                    finally:
                        observer.execute('DROP TRIGGER fail_confirmation')
                        observer.commit()
                # The next cold reopen checks both objects and retries the same signed DELETE.
            if order == 'controlled-initial-ssd-keys' and phase == 'reopen':
                with closing(sqlite3.connect(db)) as observer:
                    def allocation():
                        return observer.execute(
                            'SELECT sum(bytes) FROM scp03_domain_allocations GROUP BY iccid'
                        ).fetchall()
                    if allocation() != [(120,)]:
                        raise RuntimeError('incorrect NVM charge for two initial key sets')
                    observer.execute(
                        "CREATE TRIGGER fail_initial_lifecycle BEFORE INSERT ON gp_records "
                        "WHEN NEW.fields=X'8306F056455354D7' "
                        "BEGIN SELECT RAISE(ABORT, 'injected lifecycle write failure'); END")
                    observer.commit()
                    try:
                        with mounted(args, db, identity, server):
                            run(sys.executable, PCSC, sys.executable, TOOLS / 'check-security-domain.py',
                                '--initial-key-retry', 'fault')
                        count = observer.execute(
                            "SELECT count(*) FROM scp03_keysets WHERE aid=X'F056455354D7'").fetchone()
                        if count != (0,) or allocation() != [(120,)]:
                            raise RuntimeError('initial key or allocation survived a failed journal write')
                    finally:
                        observer.execute('DROP TRIGGER fail_initial_lifecycle')
                        observer.commit()
                    with mounted(args, db, identity, server):
                        run(sys.executable, PCSC, sys.executable, TOOLS / 'check-security-domain.py',
                            '--initial-key-retry', 'retry')
                    if allocation() != [(168,)]:
                        raise RuntimeError('retried initial key set was not charged once')
            if order == 'controlled-domain-lock':
                uri = f'{db.resolve().as_uri()}?mode=ro'
                with closing(sqlite3.connect(uri, uri=True)) as observer:
                    records = observer.execute(
                        'SELECT fields FROM gp_records WHERE iccid IN '
                        '(SELECT iccid FROM profiles WHERE esim_port IS NOT NULL)').fetchall()
                expected = []
                if phase == 'install':
                    expected = [(bytes.fromhex('8406f056455354d1'),),
                                (bytes.fromhex('8607f056455354d102'),)]
                elif phase == 'reopen':
                    expected = [(bytes.fromhex('8907f0564553540101'),),
                                (bytes.fromhex('8a05f056455354'),)]
                if sorted(records) != expected:
                    raise RuntimeError('unexpected persisted domain or application registry change')
                if phase == 'reopen':
                    with mounted(args, db, identity, server):
                        run(sys.executable, PCSC, sys.executable, TOOLS / 'check-security-domain.py',
                            '--lock-phase', 'deleted')
            if order == 'controlled-csim-sms':
                uri = f'{db.resolve().as_uri()}?mode=ro'
                with closing(sqlite3.connect(uri, uri=True)) as observer:
                    rows = observer.execute(
                        'SELECT lower(hex(aid)),envelope,lower(hex(tpdu)) FROM cat_cdma_sms '
                        'WHERE iccid IN (SELECT iccid FROM profiles WHERE esim_port IS NOT NULL)').fetchall()
                first = 'a0000003431002f310ffff89020000ff'
                second = 'a0000003431002f310ffff890200008a'
                expected = {
                    (first, 0xd1, '00080f010800321a0a92216a0800031102300203008480000210070601040303201420'),
                    (first, 0xd2, '0101020020080b00031882200104200a9b08'),
                    (second, 0xd1, '00080800035117700201370205d01b0a031000021007'),
                    (second, 0xd2, '0101020020080e0104101428607e01000003122440'),
                }
                if set(rows) != expected:
                    raise RuntimeError('persisted CATPT TPDUs differ from the four delivered packets')
                print('Verified point-to-point and broadcast CATPT TPDUs for each CSIM', flush=True)
            if order == 'controlled-prose-upload':
                with closing(sqlite3.connect(f'{db.resolve().as_uri()}?mode=ro', uri=True)) as observer:
                    rows = observer.execute('SELECT transaction_id,length(data) FROM cat_prose_reports').fetchall()
                    attempts, = observer.execute('SELECT count(*) FROM cat_prose_attempts').fetchone()
                if rows != ([(None, 243)] if phase == 'install' else []) or attempts:
                    raise RuntimeError(f'unexpected persistent ProSe state after {phase}')
                print(f'Verified {len(rows)} queued ProSe reports and {attempts} attempts after {phase}', flush=True)
            if order == 'controlled-isim-sms':
                check_isim_sms_state(db, phase)
            if order == 'controlled-sms-pp':
                uri = f'{db.resolve().as_uri()}?mode=ro'
                with closing(sqlite3.connect(uri, uri=True)) as observer:
                    rows = observer.execute(
                        'SELECT aid,envelope FROM cat_sms_pp WHERE iccid IN '
                        '(SELECT iccid FROM profiles WHERE esim_port IS NOT NULL)').fetchall()
                    parts = observer.execute('SELECT ref,seq,data FROM cat_sms_parts ORDER BY ref,seq').fetchall()
                    assembled = observer.execute('SELECT dcs,data FROM cat_sms_assembled').fetchall()
                if phase == 'install':
                    if parts != [(7, 2, b'B'), (8, 2, b'D')] or assembled != [(0x1a, bytes.fromhex('03a903a4'))]:
                        raise RuntimeError('unexpected incomplete SMS-PP group')
                elif parts or assembled != [(0xf2, b'CD')]:
                    raise RuntimeError('unexpected reassembled SMS-PP payload after reopen')
                expected = bytes.fromhex('820283818b0f000291217ff6622191000000000101'
                                         if phase == 'install' else
                                         '820283818b14400291217ff26221910000000006032401010802')
                if rows != [(bytes.fromhex('a0000000871002ff49ff0589'), expected)]:
                    raise RuntimeError('persisted SMS-PP differs from the delivered message')
            if order == 'controlled-mms-transfer':
                uri = f'{db.resolve().as_uri()}?mode=ro'
                with closing(sqlite3.connect(uri, uri=True)) as observer:
                    rows = observer.execute(
                        'SELECT submission,complete,data FROM cat_mms_transfers WHERE iccid IN '
                        '(SELECT iccid FROM profiles WHERE esim_port IS NOT NULL) AND aid=? AND path=? AND identifier=? '
                        'ORDER BY submission,complete',
                        (bytes.fromhex('a0000000871002ff49ff0589'),
                         bytes.fromhex('3f007f105f3b4f48'), bytes([1]))).fetchall()
                expected = ([(0, 1, b'Retrieved'), (1, 0, b'A')] if phase == 'install'
                            else [(1, 0, b''), (1, 1, b'AB')])
                if rows != expected:
                    raise RuntimeError('unexpected committed MMS transfer status after ' + phase)
            if order == 'controlled-mms':
                uri = f'{db.resolve().as_uri()}?mode=ro'
                with closing(sqlite3.connect(uri, uri=True)) as observer:
                    rows = observer.execute(
                        'SELECT complete,data FROM cat_mms_notifications WHERE iccid IN '
                        '(SELECT iccid FROM profiles WHERE esim_port IS NOT NULL) AND aid=? ORDER BY complete',
                        (bytes.fromhex('a0000000871002ff49ff0589'),)).fetchall()
                message = checks['mms_notification'](b'm' * 245)
                expected = ([(0, message[:224]), (1, checks['mms_notification'](b'one'))]
                            if phase == 'install' else [(1, message)])
                if rows != expected:
                    raise RuntimeError('unexpected committed MMS notification after ' + phase)
            if order == 'controlled-cell-broadcast':
                # Read the committed page independently after the host closes.
                uri = f'{db.resolve().as_uri()}?mode=ro'
                with closing(sqlite3.connect(uri, uri=True)) as observer:
                    rows = observer.execute(
                        'SELECT aid, page FROM cat_cell_broadcast WHERE iccid IN '
                        '(SELECT iccid FROM profiles WHERE esim_port IS NOT NULL)').fetchall()
                serial = 1 if phase == 'install' else 2
                expected = bytes([0, serial, 0x10, 0, 0x44, 0x11]) + bytes([0xac]) * 82
                if rows != [(bytes.fromhex('a0000000871002ff49ff0589'), expected)]:
                    raise RuntimeError('persisted cell broadcast differs from the downloaded page')

    refusals = [
        (args.deny_ppr2, 'ppr2', 'controlled-ppr2', []),
        (args.deny_library, 'library', 'controlled-interface', []),
        (args.deny_card_lock, 'card-lock', 'controlled-domain', []),
        (args.deny_pin, 'pin', 'controlled', []),
        (args.deny_aka, 'aka', 'controlled', ['--invalid-aka']),
    ]
    for version in (2, 3):
        for case in checks['tca_denials'](version):
            refusals.append((args.deny_tca, f'{case}-v{version}', f'controlled-tca-df-link-{version}',
                             ['--tca-case', case]))
    for case in sorted(checks['TCA_SIGNED_REFUSALS']):
        order = 'controlled-tca-' + case
        refusals.append((order in args.orders, case, order, []))
    for requested, name, order, extra in refusals:
        if not requested:
            continue
        db = state / f'denied-{name}.db'
        identity = args.lab / 'identity'
        ca = args.lab / 'smdpp-data/certs/DPtls/CERT_S_SM_DP_TLS_NIST.pem'
        run(args.vesta, 'init', db, EID)
        for phase_args in ([], ['--reopen']):
            with mounted(args, db, identity, ORDERS[order][0]):
                run(sys.executable, CHECK, '--order', order, '--lpac', args.lpac,
                    *peer, 'deny', '--ca', ca, '--euicc-cert', identity / 'euicc.der', *extra, *phase_args)


if __name__ == '__main__':
    main()
