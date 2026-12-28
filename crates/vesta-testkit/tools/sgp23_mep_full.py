"""Exercise local profile management with two occupied eSIM ports over PC/SC."""
from pathlib import Path
import runpy

from pySim.esim.rsp import asn1_v3
from sgp23_lists import profiles_by_iccid
from sgp23 import initialize
from sgp23_mep import TERMINAL, configure, select_port


def snapshot(store, iccids):
    """Compare Profile and notification content independently of response order."""
    def query(name):
        request = asn1_v3.encode(name + 'Request', {})
        return asn1_v3.decode(name + 'Response', store(request))

    profiles = profiles_by_iccid(query('ProfileInfoList'), iccids)
    choice, notices = query('ListNotification')
    assert choice == 'notificationMetadataList', choice
    return profiles, sorted(notices, key=lambda notice: notice['seqNumber'])


def check(args, peer, rpm, iccids):
    mode = args.mep
    ports = (0, 1) if mode == 'b' else (1, 2)
    sms = runpy.run_path(str(Path(__file__).with_name('check-switch-errors.py')))
    connection, send = rpm['connect_card']()
    try:
        configure(connection, send, mode, initialize=True)
        if mode == 'a2':
            store = rpm['select_isdr'](send)
            choice, entries = peer['exchange'](
                store, 'ProfileInfoListRequest', {'tagList': bytes.fromhex('5a9f24')}, 'ProfileInfoListResponse')
            assert choice == 'profileInfoListOk', choice
            assigned = {entry['iccid']: entry.get('enabledOnEsimPort') for entry in entries}
            assert len(entries) == len(assigned) == len(iccids) and assigned[iccids[2]] is None, entries
            ports = tuple(assigned[iccid] for iccid in iccids[:2])
            assert set(ports) == {1, 2}, entries
            send(bytes.fromhex('01708001'))
        for index, port in enumerate(ports):
            command_port = port if mode == 'b' else 0
            select_port(send, command_port)
            store = rpm['select_isdr'](send)
            profiles, notices = snapshot(store, iccids)
            assert profiles[2]['profileNickname'] == 'Nickname 3' and profiles[2]['profileState'] == 0

            def reject(operation, selector, codes, *, busy_length=0):
                fields = {'profileIdentifier': selector, 'refreshFlag': mode != 'a2'}
                if operation == 'Enable' and mode == 'a1':
                    fields['targetEsimPort'] = port
                request = asn1_v3.encode(operation + 'ProfileRequest', fields)
                status = (0x9000, 0x9100 | busy_length) if busy_length else 0x9000
                result = asn1_v3.decode(operation + 'ProfileResponse', store(request, status))
                assert result[operation.lower() + 'Result'] in codes and len(result) == 1, result

            for kind in ('iccid', 'isdpAid'):
                reject('Enable', (kind, profiles[1-index][kind]), (2, 10) if mode == 'a2' else (2,))
                reject('Disable', (kind, profiles[2][kind]), (2,))
                if mode == 'a2':
                    reject('Enable', (kind, profiles[2][kind]), (10,))
                assert snapshot(store, iccids) == (profiles, notices)
            for counter, operation in enumerate(('Disable',) if mode == 'a2' else ('Disable', 'Enable'), start=1):
                target = profiles[index if operation == 'Disable' else 2]
                receipts = []
                for target_port in ports:
                    select_port(send, target_port)
                    receipts.append(sms['queue_mno_status'](connection, 2 * index + counter))
                select_port(send, command_port)
                length = receipts[index][0] if mode == 'b' else 0
                reject(operation, ('isdpAid', target['isdpAid']), (5,), busy_length=length)
                responses = []
                for target_port, receipt in zip(ports, receipts, strict=True):
                    select_port(send, target_port)
                    responses.append(sms['fetch_sms_receipt'](send, *receipt))
                select_port(send, command_port)
                reject(operation, ('iccid', target['iccid']), (5,))
                for target_port, response in reversed(list(zip(ports, responses, strict=True))):
                    select_port(send, target_port)
                    send(response)
                select_port(send, command_port)
                assert snapshot(store, iccids) == (profiles, notices)
            send(bytes.fromhex('01708001'))
            for target_port, iccid in zip(ports, iccids):
                select_port(send, target_port)
                send(bytes.fromhex('00a4000c022fe2'))
                assert send(bytes.fromhex('00b000000a')) == iccid
            print(f'MEP-{mode.upper()} target port {port} kept both Profiles and notifications after rejected switches', flush=True)
        if mode in ('a1', 'b'):
            check_failed_refresh(connection, send, mode, ports[1], rpm, iccids)
            check_uninitialized_target(connection, send, mode, ports, peer, rpm, iccids)
    finally:
        connection.disconnect()


def check_failed_refresh(connection, send, mode, target, rpm, iccids):
    """SGP.22 §§5.7.16–17 preserve the enabled Profile when the terminal cannot refresh."""
    command_port = 0 if mode == 'a1' else target
    configure(connection, send, mode, initialize=True)
    select_port(send, command_port)
    store = rpm['select_isdr'](send)
    before = snapshot(store, iccids)
    for operation, iccid, result in [('Enable', iccids[2], '83022000'), ('Disable', iccids[1], '830130')]:
        fields = {'profileIdentifier': ('iccid', iccid), 'refreshFlag': True}
        if operation == 'Enable' and mode == 'a1':
            fields['targetEsimPort'] = target
        request = asn1_v3.encode(operation + 'ProfileRequest', fields)
        reply = store(request, 0x910e if mode == 'a1' else 0x910b)
        assert asn1_v3.decode(operation + 'ProfileResponse', reply) == {operation.lower() + 'Result': 0}
        if mode == 'a1':
            command = send(bytes.fromhex('801200000e'))
            assert command == bytes.fromhex('d00c8103017900820281829201') + bytes([target])
            send(bytes.fromhex('801400000c810301790082028281830100'))
            select_port(send, target)
        command = send(bytes.fromhex('801200000b'))
        assert command == bytes.fromhex('d009810301010482028182')
        data = bytes.fromhex('810301010482028281' + result)
        send(bytes.fromhex('80140000') + bytes([len(data)]) + data)
        select_port(send, command_port)
        assert snapshot(store, iccids) == before
        configure(connection, send, mode, initialize=True)
        select_port(send, command_port)
        store = rpm['select_isdr'](send)
        assert snapshot(store, iccids) == before
        select_port(send, target)
        send(bytes.fromhex('00a4000c022fe2'))
        assert send(bytes.fromhex('00b000000a')) == iccids[1]
        select_port(send, command_port)
    print(f'MEP-{mode.upper()} retained the enabled Profile and notifications after unsuccessful REFRESH', flush=True)


def check_uninitialized_target(connection, send, mode, ports, peer, rpm, iccids):
    # Both Profiles start enabled. Only the first Profile port receives TERMINAL PROFILE.
    configure(connection, send, mode, initialize=False)
    first, target = ports
    for port in range(first + 1):
        select_port(send, port)
        initialize(connection, send, TERMINAL, reset=False)
    select_port(send, target if mode == 'b' else 0)
    store = rpm['select_isdr'](send)
    query = {'searchCriteria': ('iccid', iccids[1])}
    choice, entries = peer['exchange'](store, 'ProfileInfoListRequest', query, 'ProfileInfoListResponse')
    assert choice == 'profileInfoListOk' and len(entries) == 1 and entries[0]['profileState'] == 1
    fields = {'profileIdentifier': ('isdpAid', entries[0]['isdpAid']), 'refreshFlag': True}
    reply = peer['exchange'](store, 'DisableProfileRequest', fields, 'DisableProfileResponse')
    assert reply == {'disableResult': 0}, reply
    if mode == 'a1':
        fields['targetEsimPort'] = target
    reply = peer['exchange'](store, 'EnableProfileRequest', fields, 'EnableProfileResponse')
    assert reply == {'enableResult': 7}, reply
    choice, entries = peer['exchange'](store, 'ProfileInfoListRequest', query, 'ProfileInfoListResponse')
    assert choice == 'profileInfoListOk' and len(entries) == 1 and entries[0]['profileState'] == 0
    select_port(send, target)
    send(bytes.fromhex('00a4000c022fe2'), 0x6a82)
    select_port(send, first)
    send(bytes.fromhex('00a4000c022fe2'))
    assert send(bytes.fromhex('00b000000a')) == iccids[0]
    print(f'MEP-{mode.upper()} immediately disabled the second Profile and rejected enable with CAT uninitialized', flush=True)
