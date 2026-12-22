#!/usr/bin/env python3
"""Exercise the enabled test Profile's ARA-M with pySim and pyscard on a disposable Vesta card."""
import argparse
import logging
import os
import time
from pathlib import Path

from pySim.global_platform import GpCardKeyset
from pySim.global_platform.scp import SCP03
from smartcard.System import readers


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('keys', type=Path)
    parser.add_argument('policy', type=Path, help='expected single short E2 record wrapped in FF40')
    parser.add_argument('--domain-grant', action='store_true')
    parser.add_argument('--quota', choices=['install', 'reopen'])
    parser.add_argument('--client', choices=['register', 'verify', 'detached'])
    parser.add_argument('--client-keys', type=Path)
    parser.add_argument('--count-baseline', type=Path, help='compare the installed application count before and after ARA-C import')
    args = parser.parse_args()
    if args.client and not args.client_keys:
        parser.error('--client requires --client-keys')
    # pySim emits key derivation inputs at DEBUG.
    logging.disable(logging.DEBUG)
    keys = args.keys.read_bytes()
    policy = args.policy.read_bytes()
    if len(keys) not in (48, 72, 96) or len(policy) < 5 or policy[:2] != bytes.fromhex('ff40') or policy[2] != len(policy) - 3:
        parser.error('expected a 48-, 72- or 96-byte keyset and short-form FF40 fixture')
    for _ in range(50):
        available = [r for r in readers() if 'Vesta' in str(r)]
        if available:
            break
        time.sleep(0.1)
    if len(available) != 1:
        raise SystemExit('expected exactly one Vesta PC/SC reader')
    card = available[0].createConnection()
    card.connect()

    def send(command, sw=0x9000):
        data, sw1, sw2 = card.transmit(list(command))
        if sw1 * 256 + sw2 != sw:
            raise RuntimeError(f'{command[:4].hex()}: expected {sw:04x}, got {sw1:02x}{sw2:02x}')
        return bytes(data)

    def authenticate(level, keyset=keys):
        width = len(keyset) // 3
        scp = SCP03(card_keys=GpCardKeyset(0x30, keyset[:width], keyset[width:2 * width], keyset[2 * width:]))
        scp.parse_init_update_resp(send(scp.gen_init_update_apdu(os.urandom(8))))
        send(scp.gen_ext_auth_apdu(level))
        return scp

    def store(scp, data, p1=0x90, p2=0):
        return scp.wrap_cmd_apdu(bytes([0x80, 0xe2, p1, p2, len(data)]) + data)

    if args.count_baseline:
        from osmocom.tlv import bertlv_parse_one_rawtag

        send(bytes.fromhex('00a4040c08a000000151000000'))
        fields = send(bytes.fromhex('00caff2100'))
        tag, _, count, _ = bertlv_parse_one_rawtag(fields)
        if tag != 0x81 or not count:
            raise ValueError('missing installed application count in Extended Card Resources')
        installed = int.from_bytes(count, 'big')
        # The TS.48 MNO-SD has the Global Registry privilege.
        fields = send(bytes.fromhex('80ca2f00025c0000'))
        if fields != send(bytes.fromhex('00cb2f00025c0000')):
            raise ValueError('GP and ISO application directories differ')
        aids = set()
        while fields:
            tag, _, template, fields = bertlv_parse_one_rawtag(fields)
            if tag != 0x61:
                raise ValueError('missing application template in 2F00')
            tag, _, aid, _ = bertlv_parse_one_rawtag(template)
            if tag != 0x4f or aid in aids:
                raise ValueError('missing or duplicate application AID in 2F00')
            aids.add(aid)
        naas = {bytes.fromhex(value) for value in (
            'a0000000871002ff49ff0589', 'a0000000871004ff49ff0589', 'a0000003431002f310ffff89020000ff')}
        if len(aids) != installed or not naas <= aids:
            raise ValueError('global application directory disagrees with FF21 or lacks a TS.48 NAA')
        if (bytes.fromhex('f056455354ce') in aids) != bool(args.client):
            raise ValueError('global application directory disagrees with ARA-C import state')
        if args.client:
            expected = int(args.count_baseline.read_text()) + 1
            if installed != expected:
                raise ValueError(f'expected {expected} installed applications after ARA-C import, got {installed}')
        else:
            args.count_baseline.write_text(str(installed))

    select = bytes.fromhex('00a4040c09a00000015141434c00')
    if args.client == 'detached':
        send(select, 0x6a82)
        send(bytes.fromhex('00a4040c06f056455354ce'))
        secure = authenticate(3, args.client_keys.read_bytes())
        local = (args.policy.parent / 'ara-client-policy.ber').read_bytes()
        assert send(secure.wrap_cmd_apdu(bytes.fromhex('80e2910002f30000'))) == local
        send(store(secure, bytes([0xf0, len(local) - 3]) + local[3:]), 0x6985)
        print('Detached ARA-C retained its own SCP03 key and local rules')
        return

    send(select)
    channel = send(bytes.fromhex('0070000001'))[0]
    send(bytes([channel]) + select[1:])
    get_tag = bytes([0x80 + channel]) + bytes.fromhex('cadf2000')
    original = send(get_tag)
    modern = send(bytes.fromhex('0070000001'))[0]
    send(bytes([modern]) + select[1:])
    send(bytes([0x80 | modern]) + bytes.fromhex('cadf2107e405e60301010000'))
    send(bytes([0x80 | modern]) + bytes.fromhex('caff4004'))
    send(bytes([0x80 + channel]) + bytes.fromhex('caff4004'))

    if args.quota:
        from osmocom.tlv import bertlv_parse_one_rawtag

        monitor = send(bytes.fromhex('0070000001'))[0]
        send(bytes([monitor]) + bytes.fromhex('a4040c08a000000151000000'))

        def resources():
            fields = send(bytes([monitor]) + bytes.fromhex('caff2100'))
            values = {}
            while fields:
                tag, _, value, fields = bertlv_parse_one_rawtag(fields)
                values[tag] = int.from_bytes(value, 'big')
            assert values[0x83] == 1024 * 1024 - (512 if args.domain_grant else 16)
            return values[0x82]

        growth = 0 if args.domain_grant else 12
        initial = resources()
        secure = authenticate(3)
        record = policy[3:]
        assert len(record) == 38 and record.count(bytes([0xab]) * 20) == 1
        second = record.replace(bytes([0xab]) * 20, bytes([0xac]) * 20)
        third = record.replace(bytes([0xab]) * 20, bytes([0xad]) * 20)
        both = bytes.fromhex('ff404c') + record + second
        read_all = bytes([0x80 | channel]) + bytes.fromhex('caff4000')

        def add(rule, expected=0x9000):
            send(store(secure, bytes([0xf0, len(rule)]) + rule), expected)

        if args.quota == 'install':
            assert send(read_all) == policy
            add(second)
            assert resources() == initial - growth
        full = resources()
        assert send(read_all) == both
        before = send(get_tag)
        add(third, 0x6a84)
        assert send(get_tag) == before and send(read_all) == both and resources() == full
        send(store(secure, bytes.fromhex('f100')))
        assert send(read_all) == bytes.fromhex('ff4000')
        assert resources() == full + growth
        add(record)
        assert resources() == full + growth
        add(second)
        assert send(read_all) == both and resources() == full
        print('ARA-M NVM limit, rollback and released space verified through PC/SC')
        return

    if args.client:
        secure = authenticate(3)
        client_id = bytes.fromhex('4f06f056455354ce')
        missing_id = bytes.fromhex('4f06f056455354cf')
        client_policy = (args.policy.parent / 'ara-client-policy.ber').read_bytes()
        client_rule = client_policy[3:]

        def read(source):
            command = bytes([0x80, 0xe2, 0x91, 0, len(source)]) + source + bytes([0])
            return send(secure.wrap_cmd_apdu(command))

        def register(ids):
            return store(secure, bytes([0xf7, len(ids)]) + ids)

        if args.client == 'register':
            send(bytes.fromhex('00a4040c06') + client_id[2:])
            secure = authenticate(3, args.client_keys.read_bytes())
            assert read(bytes.fromhex('f300')) == client_policy
            send(store(secure, bytes([0xf0, len(client_rule)]) + client_rule), 0x6985)
            assert send(get_tag) == original
            send(select)
            secure = authenticate(3)
            assert read(bytes.fromhex('f600')) == bytes.fromhex('ff7000')
            send(register(missing_id))
            assert send(get_tag) == original
            # Validate the entire deprecated multi-AID form before publishing any client.
            send(register(client_id + bytes.fromhex('4f020102')), 0x6a80)
            assert read(bytes.fromhex('f600')) == bytes.fromhex('ff7000')
            send(register(client_id + missing_id))
            assert send(get_tag) != original
        before = send(get_tag)
        send(register(client_id))
        assert send(get_tag) == before
        assert read(bytes.fromhex('f600')) == bytes.fromhex('ff7008') + client_id
        query = bytes([0xf3, len(client_id)]) + client_id
        assert read(query) == client_policy
        assert read(bytes.fromhex('e703000005') + query) == client_policy[:5]
        assert read(bytes.fromhex('e7030005fff500')) == client_policy[5:]
        assert read(bytes.fromhex('f300')) == policy
        aggregate = bytes.fromhex('ff40') + bytes([len(policy[3:]) + len(client_rule)]) + policy[3:] + client_rule
        assert read(bytes.fromhex('f400')) == aggregate
        send(store(secure, bytes([0xf0, len(client_rule)]) + client_rule), 0x6a89)
        assert send(bytes([0x80 | channel]) + bytes.fromhex('caff4000')) == aggregate
        assert send(bytes([0x80 | channel]) + bytes.fromhex('caff5006e1044f00c10000')) == bytes.fromhex('ff5005e303d00100')
        assert send(get_tag) == before
        # The client is an independent management target; the public device
        # interface remains at ARA-M. SELECT must end the master's session.
        assert send(bytes.fromhex('00a4040006') + client_id[2:] + bytes(1)) == bytes.fromhex('6f088406') + client_id[2:]
        send(bytes.fromhex('80caff4000'), 0x6d00)
        send(bytes.fromhex('80e2910002f30000'), 0x6982)
        secure = authenticate(3, args.client_keys.read_bytes())
        assert read(bytes.fromhex('f300')) == client_policy
        assert read(bytes.fromhex('e703000005f300')) == client_policy[:5]
        assert read(bytes.fromhex('e7030005fff500')) == client_policy[5:]
        for query in [bytes.fromhex('f400'), bytes.fromhex('f600'), bytes.fromhex('f800'),
                      bytes([0xf3, len(client_id)]) + client_id]:
            command = bytes([0x80, 0xe2, 0x91, 0, len(query)]) + query + bytes(1)
            send(secure.wrap_cmd_apdu(command), 0x6a80)
        send(store(secure, bytes([0xf0, len(policy) - 3]) + policy[3:]), 0x6a89)
        assert send(get_tag) == before
        send(store(secure, bytes.fromhex('f100')))
        assert read(bytes.fromhex('f300')) == bytes.fromhex('ff4000')
        assert send(bytes([0x80 | channel]) + bytes.fromhex('caff4000')) == policy
        removed = send(get_tag)
        assert removed != before
        send(store(secure, bytes([0xf0, len(client_rule)]) + client_rule))
        assert read(bytes.fromhex('f300')) == client_policy
        restored = send(get_tag)
        assert restored != removed
        send(store(secure, bytes.fromhex('f200')))
        assert send(get_tag) != restored
        send(select)
        assert send(bytes.fromhex('80caff4000')) == aggregate
        print(f'ARA-C {args.client} and independently authenticated rule management verified through PC/SC')
        return

    secure = authenticate(3)
    erase = store(secure, bytes.fromhex('f100'))
    send(erase)
    send(bytes([0x80 + channel]) + bytes.fromhex('caff6000'), 0x6985)
    send(bytes([0x80 | modern]) + bytes.fromhex('caff6000'), 0x6984)
    assert send(get_tag) != original
    send(erase, 0x6982)
    send(bytes.fromhex('80caff4000'), 0x6982)
    send(select)
    assert send(bytes.fromhex('80caff4000')) == bytes.fromhex('ff4000')

    secure = authenticate(1)
    data = bytes([0xf0, len(policy) - 3]) + policy[3:]
    send(store(secure, data[:6], 0x10))
    assert send(bytes([0x80 + channel]) + bytes.fromhex('caff4000')) == bytes.fromhex('ff4000')
    send(store(secure, data[6:], 0x90, 1))
    for request, response in [('f300', policy), ('f400', policy), ('f600', bytes.fromhex('ff7000')),
                              ('f800', bytes.fromhex('ff7f0ee405e603010000e405e603010100'))]:
        command = bytes.fromhex('80e2910002' + request + '00')
        assert send(secure.wrap_cmd_apdu(command)) == response
    # Include an extension in E2. Keep its required objects and report the warning.
    record = policy[3:]
    extended = bytes([0xe2, record[1] + 2]) + record[2:] + bytes.fromhex('ec00')
    send(store(secure, bytes([0xf0, len(extended)]) + extended), 0x6382)
    before = send(get_tag)
    send(store(secure, bytes.fromhex('f200')))
    assert send(get_tag) != before
    assert send(bytes([0x80 | channel]) + bytes.fromhex('caff4000')) == policy
    send(bytes([0, 0x70, 0x80, modern]))
    send(bytes([0, 0x70, 0x80, channel]))
    print('ARA-M SCP03 C-MAC and C-ENC verified through PC/SC')


if __name__ == '__main__':
    main()
