"""SGP.23-1 §4.2.24.2 memory reset of MEP cards, including cold readback."""
from pySim.esim.rsp import asn1_v3
from sgp23_lists import assert_profiles, profiles_by_iccid
from sgp23_mep import busy_memory_reset, configure, enable_on_ports, select_port


def run_sequence(args, info, peer, rpm, free_memory, root_ds, *, connect_card, install):
    number = args.sequence
    pair = {0: (), 1: (1, 2), 2: (1, 3), 3: (1, 3), 4: (1, 2), 5: (1, 3)}[number]
    ids = [info['ICCIDS'][i - 1] for i in pair]
    enabled = number in (4, 5)
    keep_profiles = number in (2, 5)
    expected_dp = info['ADDRESS'] if number in (0, 1, 4) else None
    targets = (0, 1) if args.mep == 'b' else (1, 2)
    if enabled and args.mep == 'a2':
        # The configure, exercise and reopen phases can run in different processes.
        # Preserve the original EnableProfile assignments for independent readback.
        mapping = args.state_dir / f'mep-a2-reset-{number}.ports'
        if args.phase != 'configure':
            targets = tuple(mapping.read_bytes())
            assert sorted(targets) == [1, 2], targets
    if args.phase == 'configure':
        for i, iccid in zip(pair, ids, strict=True):
            if install is None:
                info['install_profile'](args, i, iccid, peer, rpm)
            else:
                install(i, iccid)

    connection, send = connect_card()
    try:
        configure(connection, send, args.mep, initialize=True, mep_b_priority='030102')
        if args.phase in ('busy', 'busy-reopen'):
            for port, iccid in zip(targets, ids, strict=True):
                select_port(send, port)
                assert send(bytes.fromhex('00a4000c022fe2')) == b''
                assert send(bytes.fromhex('00b000000a')) == iccid
            if args.phase == 'busy':
                select_port(send, targets[-1] if args.mep == 'b' else 0)
                busy_memory_reset(connection, send, rpm['select_isdr'](send), args.mep, targets, ids)
            return
        store = rpm['select_isdr'](send)

        def query(name, fields=None):
            return peer['exchange'](store, name + 'Request', fields or {}, name + 'Response')

        def notices():
            kind, items = query('ListNotification')
            assert kind == 'notificationMetadataList', kind
            return items

        if args.phase == 'configure':
            assert query('SetDefaultDpAddress', {'defaultDpAddress': info['ADDRESS']}) == {'setDefaultDpAddressResult': 0}
            if keep_profiles:
                assert query('SetNickname', {'iccid': ids[1], 'profileNickname': 'Nickname 3'}) == {'setNicknameResult': 0}
            if enabled:
                assigned = enable_on_ports(send, store, args.mep, ids, peer, rpm)
                if args.mep == 'a2':
                    mapping.write_bytes(bytes(assigned))
                configure(connection, send, args.mep, initialize=True, mep_b_priority='030102')
                store = rpm['select_isdr'](send)
            for item in notices():
                assert query('NotificationSent', {'seqNumber': item['seqNumber']}) == {'deleteNotificationStatus': 0}
            assert not notices()
            return

        if args.phase == 'exercise':
            config = query('EuiccConfiguredData')
            assert (config['rootDsAddress'], config['defaultDpAddress']) == (root_ds, info['ADDRESS'])
            before = profiles_by_iccid(query('ProfileInfoList'), ids)
            if number == 1:
                available = free_memory(store)
            mask = 0x20 if keep_profiles else 0xa0 if number == 3 else 0x80
            reset = asn1_v3.encode('EuiccMemoryResetRequest', {'resetOptions': peer['bit_string'](mask)})
            response = asn1_v3.decode('EuiccMemoryResetResponse', store(reset, 0x910b if number == 4 else 0x9000))
            # SGP.23-1 §4.2.24.2.{3,5,7}/02 and §4.2.24.2.7/05
            # accept either success code. The A1 and A2 /05 traces require ok.
            if number == 2 or (number == 5 and args.mep == 'b'):
                assert response in ({'resetResult': 0}, {'resetResult': 1}), response
            else:
                assert response == {'resetResult': int(number == 0)}, response
            if number == 4:
                assert send(bytes.fromhex('801200000b')) == bytes.fromhex('d009810301790182028182')
                configure(connection, send, args.mep, initialize=True, mep_b_priority='030102')
                store = rpm['select_isdr'](send)
            if number == 1:
                assert free_memory(store) > available
            if keep_profiles:
                assert_profiles(query('ProfileInfoList'), before)

        after = profiles_by_iccid(query('ProfileInfoList'), ids if keep_profiles else [])
        if keep_profiles:
            assert after[1]['profileNickname'] == 'Nickname 3'
        config = query('EuiccConfiguredData')
        assert config['rootDsAddress'] == root_ds and config.get('defaultDpAddress') == expected_dp, config
        events = notices()
        deleted = []
        disabled = []
        expected_ids = [iccid for i, iccid in zip(pair, ids) if i in (1, 2) and not keep_profiles]
        for event in events:
            iccid = event['iccid']
            assert iccid in expected_ids and event['notificationAddress'] == peer['ADDRESSES'][ids.index(iccid)]
            if event['profileManagementOperation'] == peer['bit_string'](peer['DELETE']):
                deleted.append(iccid)
            else:
                assert number == 4 and event['profileManagementOperation'] == peer['bit_string'](peer['DISABLE'])
                disabled.append(iccid)
        assert sorted(deleted) == sorted(expected_ids) and len(set(disabled)) == len(disabled), events
        for index, port in enumerate(targets):
            select_port(send, port)
            present = enabled and keep_profiles
            send(bytes.fromhex('00a4000c022fe2'), 0x9000 if present else 0x6a82)
            if present:
                assert send(bytes.fromhex('00b000000a')) == ids[index]
    finally:
        connection.disconnect()
