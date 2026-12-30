#!/usr/bin/env python3
"""Apply two signed Vesta Linux releases and query the active image through USB/IP."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import socket
import sqlite3
import subprocess
import sys
import tempfile

from pySim.esim.rsp import asn1_v3

from lab_card import init_command

TOOLS = Path(__file__).resolve().parent
ROOT = TOOLS.parents[2]
MANAGER = ROOT / 'crates/vesta-host/tools/os-update.py'
CCID = runpy.run_path(str(TOOLS / 'check-annex-k-download.py'))
LINUX = runpy.run_path(str(TOOLS / 'check-linux.py'))
SELECT = runpy.run_path(str(TOOLS / 'check-rpm.py'))['select_isdr']


def exercise(image, work):
    store = work / 'store'
    key, public = work / 'key.pem', work / 'eum.pem'
    subprocess.run(['openssl', 'genpkey', '-algorithm', 'EC', '-pkeyopt',
                    'ec_paramgen_curve:P-256', '-out', key], check=True)
    subprocess.run(['openssl', 'pkey', '-in', key, '-pubout', '-out', public], check=True)
    manager = [sys.executable, MANAGER, store]
    subprocess.run([*manager, 'init', public], check=True)
    db = work / 'card.db'
    subprocess.run(init_command(image, db, LINUX['EID']), check=True)
    with sqlite3.connect(db) as card:
        schema, = card.execute('PRAGMA user_version').fetchone()

    package = work / 'package'
    package.mkdir()
    # Stripping the debug build reduces disk use while exercising the same code.
    subprocess.run(['strip', '-o', package / 'vesta', image], check=True)
    with (package / 'vesta').open('rb') as binary:
        digest = hashlib.file_digest(binary, 'sha256').hexdigest()

    def sign(version):
        info = dict(product='vesta-linux', firmwareVersion=[0, 1, version], rspVersion='3.1.0',
                    databaseFormat=schema, eum='Test EUM', serviceImpact='unavailableDuringRestart',
                    rebootRequired=True, sha256=digest)
        (package / 'release.json').write_text(json.dumps(info))
        subprocess.run(['openssl', 'dgst', '-sha256', '-sign', key, '-out',
                        package / 'release.sig', package / 'release.json'], check=True)

    def apply(ok):
        result = subprocess.run([*manager, 'apply', package], capture_output=True)
        assert (result.returncode == 0) == ok, result.stderr

    def probe(version):
        address = '127.0.0.1'
        port = CCID['free_port']()
        identity = ROOT / 'docs/references/gsma/sgp26-test-identity'
        with subprocess.Popen([*manager, 'serve', db, '--listen-address', f'{address}:{port}',
                               '--identity-dir', identity, '--smdp-address', 'localhost:18443']) as proc:
            try:
                LINUX['wait_for_listener'](proc, port, 15, 'managed Vesta reader')
                with socket.create_connection((address, port)) as conn:
                    send = CCID['open_reader'](conn)
                    send(bytes.fromhex('80aa000007a9058100830107'))
                    command = SELECT(send)
                    for tag in (0x20, 0x22):
                        info = asn1_v3.decode('EUICCInfo1' if tag == 0x20 else 'EUICCInfo2',
                                              command(bytes([0xbf, tag, 0])))
                        assert info['euiccRspCapability'][0][2] & 0x10
                        if tag == 0x22:
                            assert info['euiccFirmwareVersion'] == bytes([0, 1, version])
                    if version == 1:
                        req = asn1_v3.encode('SetDefaultDpAddressRequest', {'defaultDpAddress': 'dp.example'})
                        assert asn1_v3.decode('SetDefaultDpAddressResponse', command(req))['setDefaultDpAddressResult'] == 0
                    configured = asn1_v3.decode('EuiccConfiguredDataResponse', command(bytes.fromhex('bf3c00')))
                    assert configured['defaultDpAddress'] == 'dp.example'
                sign(version + 1)
                apply(False)  # The running reader holds the shared release lock.
            finally:
                proc.terminate()

    sign(1)
    apply(True)
    probe(1)
    # Bit changes in either received file must leave the selected release intact.
    with (package / 'release.json').open('ab') as out:
        out.write(b' ')
    apply(False)
    sign(2)
    original_size = (package / 'vesta').stat().st_size
    with (package / 'vesta').open('ab') as out:
        out.write(b'bad')
    apply(False)
    with (package / 'vesta').open('r+b') as out:
        out.truncate(original_size)
    active = json.loads(subprocess.check_output([*manager, 'status']))
    assert active['firmwareVersion'] == [0, 1, 1]
    apply(True)
    sign(1)
    apply(False)
    probe(2)
    print('Signed 0.1.1 -> 0.1.2 update, rollback rejection, busy reader, modified image/manifest, '
          'USB/IP firmware and capabilities, and persisted default SM-DP+ passed.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--vesta', required=True, type=Path)
    options = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        exercise(options.vesta.resolve(strict=True), Path(directory))
