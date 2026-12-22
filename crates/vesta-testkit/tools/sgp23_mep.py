"""Multi-port profile management over Linux PC/SC."""
from pathlib import Path
import runpy

from pySim.esim.rsp import asn1_v3
from smartcard.scard import SCARD_RESET_CARD
from sgp23 import PROFILE_STATE_CHANGE, initialize as initialize_port, terminal_profile

MODES = {'a1': 1, 'a2': 2, 'b': 3}
TERMINAL = bytes.fromhex('ffffffffffff1fffff0302ffff9fffefdfff0fff0fffff0fff03003f7fff03ffff003000')


def select_port(send, port):
    assert send(bytes([0x80, 0x7c, 0, port])) == b''


def configure(connection, send, mode, initialize, terminal=TERMINAL, *, mep_b_priority='030201'):
    connection.reconnect(disposition=SCARD_RESET_CARD)
    atr = bytes(connection.getATR())
    assert atr[3:8] == bytes.fromhex('80a1453fc6') and atr[8] & 1, atr.hex()
    number = MODES[mode]
    priorities = {'a1': '010203', 'a2': '020103', 'b': mep_b_priority}
    data = bytes.fromhex('8001028101009003' + priorities[mode] + '910102')
    response = send(bytes([0x80, 0x7c, 4, 0, len(data)]) + data + b'\x00')
    highest = 1 if mode == 'b' else 2
    expected = bytes([0x80, 1, highest, 0x90, 2, number, number, 0x91, 1, 2])
    assert response == expected, response.hex()
    if initialize:
        for port in range(highest + 1):
            select_port(send, port)
            initialize_port(connection, send, terminal, reset=False)
        select_port(send, 0)


def refresh_port(send, mode, target, changed):
    if mode == 'a1':
        request = send(bytes.fromhex('801200000e'))
        assert request == bytes.fromhex('d00c8103017900820281829201') + bytes([target]), request.hex()
        send(bytes.fromhex('801400000c810301790082028281830100'))
        select_port(send, target)
    command = send(bytes.fromhex('80120000') + bytes([0 if mode == 'a1' else 11]))
    details = bytes([0x81, 3, 1, 1, 9 if changed else 4])
    assert command == bytes.fromhex('d009') + details + bytes.fromhex('82028182'), command.hex()
    if changed:
        send(bytes.fromhex('801400000c') + details + bytes.fromhex('82028281830100'))
    else:
        response = send(bytes([0x80, 0x7c, 1, target, 0]))
        assert response[0] == 0x80 and response[1] == len(response) - 2 and response[2] in (0x3b, 0x3f), response.hex()


def profile_info(args, number, iccid, aid):
    return dict(iccid=iccid, isdpAid=aid, iconType=1, profileClass=2,
                icon=(args.icons / f'profile_O{number}.png').read_bytes(),
                serviceProviderName=f'SP Name {number}', profileName=f'Operational Profile Name {number}')


def switch_profile(args, peer, rpm, profile, first=None, first_port=None):
    mode = args.mep
    ports = (0, 1) if mode == 'b' else (1, 2)
    intended_port = next(port for port in ports if port != first_port)
    command_port = intended_port if mode == 'b' else 0
    for sequence in range(1, 3 if mode == 'a2' else 7):
        kind = 'isdpAid' if sequence % 2 else 'iccid'
        selector = kind, profile[kind]
        target = intended_port
        refresh = mode != 'a2' and sequence <= 4
        changed = refresh and sequence >= 3
        terminal = PROFILE_STATE_CHANGE + TERMINAL[34:] if changed else TERMINAL
        for operation in ('Enable', 'Disable'):
            enabled = operation == 'Enable'
            connection, send = rpm['connect_card']()
            try:
                configure(connection, send, mode, initialize=True, terminal=terminal)
                select_port(send, command_port)
                store = rpm['select_isdr'](send)
                fields = {'profileIdentifier': selector, 'refreshFlag': refresh}
                if mode == 'a1' and enabled:
                    fields['targetEsimPort'] = target
                request = asn1_v3.encode(operation + 'ProfileRequest', fields)
                sw = (0x910e if mode == 'a1' else 0x910b) if refresh else 0x9000
                reply = asn1_v3.decode(operation + 'ProfileResponse', store(request, sw))
                expected = {operation.lower() + 'Result': 0}
                if enabled and mode == 'a2':
                    target = reply['targetEsimPort']
                    assert target in ports and target != first_port, reply
                    expected['targetEsimPort'] = target
                assert reply == expected, reply
                if refresh:
                    refresh_port(send, mode, target, changed)
                    initialize_port(connection, send, terminal, reset=False)
                    if mode == 'b':
                        store = rpm['select_isdr'](send)
                elif enabled:
                    select_port(send, target)
                    terminal_profile(send, terminal)
                select_port(send, command_port)
                criteria = {} if first else {'searchCriteria': selector}
                listing = peer['exchange'](store, 'ProfileInfoListRequest', criteria,
                                           'ProfileInfoListResponse')
                expected_profiles = [dict(profile, profileState=int(enabled))]
                if first:
                    state = listing[1][0]['profileState'] if mode == 'b' else 1
                    assert state in (0, 1)
                    expected_profiles.insert(0, dict(first, profileState=state))
                    select_port(send, first_port)
                    send(bytes.fromhex('00a4000c022fe2'))
                    assert send(bytes.fromhex('00b000000a')) == first['iccid']
                assert listing == ('profileInfoListOk', expected_profiles), listing
                select_port(send, target)
                send(bytes.fromhex('00a4000c022fe2'), 0x9000 if enabled else 0x6a82)
                if enabled:
                    assert send(bytes.fromhex('00b000000a')) == profile['iccid']
            finally:
                connection.disconnect()
            print(f'MEP-{mode.upper()} {operation} Profile {1 if first is None else 2} sequence {sequence:02} passed', flush=True)


def switch_errors(args, peer, rpm, profile, enabled):
    unknown = {'isdpAid': bytes.fromhex('a0000005591010ffffffff8900ffff00'),
               'iccid': bytes.fromhex('9892090143658709ffff')}
    for operation in ('Enable', 'Disable'):
        code = 2 if (operation == 'Enable') == enabled else 1
        for index, kind in enumerate(('isdpAid', 'iccid')):
            connection, send = rpm['connect_card']()
            try:
                configure(connection, send, args.mep, initialize=True)
                store = rpm['select_isdr'](send)
                selector = kind, (unknown if code == 1 else profile)[kind]
                fields = {'profileIdentifier': selector, 'refreshFlag': args.mep != 'a2'}
                if operation == 'Enable' and args.mep == 'a1':
                    fields['targetEsimPort'] = 1
                result = peer['exchange'](store, operation + 'ProfileRequest', fields, operation + 'ProfileResponse')
                assert result == {operation.lower() + 'Result': code}, result
                query = {'searchCriteria': (kind, profile[kind])}
                listing = peer['exchange'](store, 'ProfileInfoListRequest', query, 'ProfileInfoListResponse')
                assert listing == ('profileInfoListOk', [dict(profile, profileState=int(enabled))]), listing
            finally:
                connection.disconnect()
            section = 2 * MODES[args.mep] + (7 if operation == 'Enable' else 4)
            seq = (code - 1) * 2 + index + 1
            print(f'4.2.{21 if operation == "Enable" else 22}.2.{section}/{seq:02} passed', flush=True)


def busy_memory_reset(connection, send, store, mode, targets, iccids):
    sms = runpy.run_path(str(Path(__file__).with_name('check-switch-errors.py')))
    query = asn1_v3.encode('ProfileInfoListRequest', {})
    before = asn1_v3.decode('ProfileInfoListResponse', store(query))
    assert before[0] == 'profileInfoListOk' and [p['iccid'] for p in before[1]] == list(iccids[:2]), before
    receipts = []
    for counter, port in enumerate(targets, start=1):
        select_port(send, port)
        receipts.append(sms['queue_mno_status'](connection, counter))
    command_port = targets[-1] if mode == 'b' else 0
    select_port(send, command_port)
    reset = asn1_v3.encode('EuiccMemoryResetRequest', {'resetOptions': (bytes([0x80]), 1)})
    allowed = (0x9000, 0x9100 | receipts[-1][0]) if mode == 'b' else 0x9000
    reply = asn1_v3.decode('EuiccMemoryResetResponse', store(reset, allowed))
    assert reply == {'resetResult': 5}, reply
    for port, receipt in reversed(list(zip(targets, receipts, strict=True))):
        select_port(send, port)
        sms['confirm_sms_receipt'](send, *receipt)
    select_port(send, command_port)
    assert asn1_v3.decode('ProfileInfoListResponse', store(query)) == before
    print(f'4.2.24.2.{2 * MODES[mode] + 2}/02 passed with two SMS receipts', flush=True)


def enable_on_ports(send, store, mode, iccids, peer, rpm):
    ports = (0, 1) if mode == 'b' else (1, 2)
    targets = []
    for index, (target, iccid) in enumerate(zip(ports, iccids)):
        fields = {'profileIdentifier': ('iccid', iccid), 'refreshFlag': False}
        expected = {'enableResult': 0}
        if mode == 'a1':
            fields['targetEsimPort'] = target
        elif mode == 'b' and index:
            send(bytes.fromhex('01708001'))
            select_port(send, target)
            store = rpm['select_isdr'](send)
        observed = peer['exchange'](store, 'EnableProfileRequest', fields, 'EnableProfileResponse')
        if mode == 'a2':
            target = observed.get('targetEsimPort')
            assert target in ports and target not in targets, observed
            expected['targetEsimPort'] = target
        assert observed == expected, (observed, expected)
        targets.append(target)
    return targets


def perform(args, peer, rpm, install_profile, iccids):
    if args.client == 'mep-switch':
        first_aid = install_profile(args, 1, iccids[0], peer, rpm)
        first = profile_info(args, 1, iccids[0], first_aid)
        switch_profile(args, peer, rpm, first)
        switch_errors(args, peer, rpm, first, enabled=False)
        connection, send = rpm['connect_card']()
        try:
            configure(connection, send, args.mep, initialize=True)
            first_port, = enable_on_ports(send, rpm['select_isdr'](send), args.mep, iccids[:1], peer, rpm)
        finally:
            connection.disconnect()
        switch_errors(args, peer, rpm, first, enabled=True)
        second_aid = install_profile(args, 2, iccids[1], peer, rpm)
        return switch_profile(args, peer, rpm, profile_info(args, 2, iccids[1], second_aid), first, first_port)
    nominal = args.client == 'mep-list'
    busy = args.client == 'mep-busy'
    count = {'mep-list': 3, 'mep-busy': 2, 'mep-reset': 1}[args.client]
    installed = iccids[:count]
    for i, iccid in enumerate(installed, start=1):
        install_profile(args, i, iccid, peer, rpm)

    connection, send = rpm['connect_card']()
    configure(connection, send, args.mep, initialize=False)
    store = rpm['select_isdr'](send)
    if nominal:
        response = peer['exchange'](store, 'SetNicknameRequest', {'iccid': iccids[2], 'profileNickname': 'Nickname 3'},
                                    'SetNicknameResponse')
        assert response == {'setNicknameResult': 0}
    targets = enable_on_ports(send, store, args.mep, installed, peer, rpm)

    # §4.2.24 memory reset and §4.2.20 profile queries use different MEP-B priorities.
    configure(connection, send, args.mep, initialize=True, mep_b_priority='030102' if busy else '030201')
    for iccid, port in zip(installed, targets):
        select_port(send, port)
        assert send(bytes.fromhex('00a4000c022fe2')) == b''
        assert send(bytes.fromhex('00b000000a')) == iccid
    if busy:
        select_port(send, targets[-1] if args.mep == 'b' else 0)
        try:
            return busy_memory_reset(connection, send, rpm['select_isdr'](send), args.mep, targets, iccids)
        finally:
            connection.disconnect()
    select_port(send, 0)
    store = rpm['select_isdr'](send)
    if nominal:
        for port in ((0, 1) if args.mep == 'b' else (0,)):
            if port:
                send(bytes.fromhex('01708001'))
                select_port(send, port)
                store = rpm['select_isdr'](send)
            request = {'tagList': bytes.fromhex('5a9f709f24')}
            result, entries = peer['exchange'](store, 'ProfileInfoListRequest', request, 'ProfileInfoListResponse')
            assert result == 'profileInfoListOk' and len(entries) == 3, (result, entries)
            for index, (entry, iccid) in enumerate(zip(entries, iccids, strict=True)):
                expected = {'iccid': iccid, 'profileState': int(index < 2)}
                if index < 2:
                    expected['enabledOnEsimPort'] = targets[index]
                    if args.mep == 'b' and targets[index] != port:
                        assert entry['profileState'] in (0, 1)
                        expected['profileState'] = entry['profileState']
                assert entry == expected, (entry, expected)
            print(f'MEP-{args.mep.upper()} command port {port}, tag 9F24, '
                  f'reported ports {[entry.get("enabledOnEsimPort") for entry in entries]}', flush=True)
    else:
        request = asn1_v3.encode('EuiccMemoryResetRequest', {'resetOptions': (b'\x80', 1)})
        assert store(request, 0x910b) == bytes.fromhex('bf3403800100')
        query = asn1_v3.encode('ProfileInfoListRequest', {})
        assert store(query, 0x6985) == b''
        assert send(bytes.fromhex('801200000b')) == bytes.fromhex('d009810301790182028182')
        configure(connection, send, args.mep, initialize=True)
        assert asn1_v3.decode('ProfileInfoListResponse', rpm['select_isdr'](send)(query)) == ('profileInfoListOk', [])

    section = MODES[args.mep] + (2 if nominal else 5)
    print(f'4.2.20.2.{section}/01 passed MEP-{args.mep.upper()} {args.client}', flush=True)
