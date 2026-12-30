#!/usr/bin/env python3
"""Verify signed MEP-B RPM replacement through Linux PC/SC, including cold recovery."""
import argparse
from pathlib import Path
import runpy
import sqlite3
import subprocess
import sys
import tempfile

from pySim.esim.rsp import asn1_v3
from smartcard.System import readers

from sgp23_rpm_package import signed_switch

from lab_card import init_command

tools = Path(__file__).resolve().parent
rpm = runpy.run_path(str(tools / 'check-rpm.py'))
field = rpm['field']
first = bytes.fromhex('98001032547698103214')
second = bytes.fromhex('98001032547698103224')


def client(lab, phase):
    reader, = [r for r in readers() if 'Vesta' in str(r)]
    connection = reader.createConnection()
    connection.connect()

    def send(apdu, sw=0x9000):
        data, hi, lo = connection.transmit(list(apdu))
        while hi == 0x61:
            more, hi, lo = connection.transmit([1, 0xc0, 0, 0, lo])
            data.extend(more)
        if sw is None:
            return bytes(data) + bytes([hi, lo])
        assert hi * 256 + lo == sw, (apdu[:5].hex(), hex(hi * 256 + lo), hex(sw))
        return bytes(data)

    def store(data, sw=0x9000):
        for i, start in enumerate(range(0, len(data), 220)):
            block = data[start:start+220]
            last = start + len(block) == len(data)
            reply = send(bytes([0x81, 0xe2, 0x91 if last else 0x11, i, len(block)])
                         + block + (bytes(1) if last else b''), sw if last else 0x9000)
        return reply

    send(bytes.fromhex('807c04000980010190010391010200'))
    send(bytes.fromhex('807c0001'))
    if phase == 'verify':
        send(bytes.fromhex('00a4000c022fe2'))
        assert send(bytes.fromhex('00b000000a')) == second
        return
    send(bytes.fromhex('8010000003000080'))
    send(bytes.fromhex('807c0000'))
    profile = bytearray(35)
    profile[2], profile[34] = 0x80, 0x10
    send(bytes([0x80, 0x10, 0, 0, len(profile)]) + profile)
    send(bytes.fromhex('0070000001'))
    send(bytes.fromhex('01a4040c10a0000005591010ffffffff8900000100'))

    operations = [('disable', first), ('delete', first), ('enable', second)]
    _, le = signed_switch(store, lab, 'localhost', operations, target_port=1)
    if phase == 'reject':
        assert send(bytes([0x80, 0x12, 0, 0, le])) == bytes.fromhex('d00c810301790082028182920101')
        send(bytes.fromhex('801400000c810301790082028281830130'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lab', required=True, type=Path)
    parser.add_argument('--vesta', type=Path)
    parser.add_argument('--port', type=int, default=3268)
    parser.add_argument('--client', choices=('reject', 'commit', 'verify'))
    args = parser.parse_args()
    if args.client:
        client(args.lab, args.client)
        return
    linux = runpy.run_path(str(tools / 'check-linux.py'))
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / 'card.db'
        one = args.lab / 'smdpp-data/upp/VESTA.der'
        two = Path(tmp) / 'second.der'
        image = one.read_bytes()
        for old, new in [(first, second), (bytes.fromhex('89000123456789012341'), bytes.fromhex('89000123456789012342'))]:
            assert image.count(old) == 1
            image = image.replace(old, new)
        two.write_bytes(image)
        subprocess.run(init_command(args.vesta, db, linux['EID'], '--mep-b-ports', '2',
                        '--factory-test-profile', one, '--factory-test-profile', two), check=True)
        with linux['mounted'](args, db, args.lab / 'identity', 'localhost'):
            linux['checks']['check_sequence']([('0070000001', '019000')])
        config = asn1_v3.encode('RpmConfiguration', {
            'managingDpList': [{'managingDpOid': rpm['manager_oid'](args.lab), 'rpmType': (bytes([0xe0]), 3)}],
            'allowedCiPKId': rpm['ci_id'](args.lab), 'profileOwnerOid': '1.2.3'})
        with sqlite3.connect(db) as con:
            con.execute('DELETE FROM factory_test_profiles')
            con.execute('UPDATE profiles SET class=2')
            con.execute('UPDATE profiles SET esim_port=1 WHERE iccid=?', [first])
            con.execute('INSERT INTO profile_rpm_configuration SELECT iccid, ? FROM profiles', [field(config, 0x30)[0]])
            con.execute("INSERT INTO subscriptions SELECT iccid, 126, 'operator.example' FROM profiles")
        for phase in ('reject', 'commit', 'verify'):
            with linux['mounted'](args, db, args.lab / 'identity', 'localhost'):
                subprocess.run([sys.executable, linux['PCSC'], sys.executable, __file__, '--client', phase,
                                '--lab', args.lab], check=True)
            with sqlite3.connect(db) as con:
                plans = con.execute('SELECT * FROM rpm_pending').fetchall()
                assert plans == ([(1, first, 1, second)] if phase == 'commit' else []), plans
                active = con.execute('SELECT iccid,esim_port FROM profiles WHERE esim_port IS NOT NULL').fetchall()
                assert active == [(second if phase == 'verify' else first, 1)], active
                events = con.execute('SELECT event FROM notifications ORDER BY seq').fetchall()
                expected = {'reject': [1], 'commit': [1, 1], 'verify': [1, 1, 4, 2, 8]}
                assert [e for e, in events] == expected[phase], events
        print('Signed MEP-B RPM disable/delete/enable, LSI rejection, cold recovery and ordered notifications passed')


if __name__ == '__main__':
    main()
