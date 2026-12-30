"""SGP.22 v3.1 RPM expectations using the SGP.23-1 v3.1.3 commands and fixtures."""
from sgp23_applicability import MODES


def command(operation, **fields):
    return dict(continueOnFailure=None, rpmCommandDetails=(operation, fields))


def enable_result(iccid, code):
    return dict(iccid=iccid, rpmCommandResultData=('enableResult', dict(enableResult=code)))


def list_result(entries):
    return dict(rpmCommandResultData=('listProfileInfoResult', ('profileInfoListOk', entries)))


def pending_list_result():
    return dict(rpmCommandResultData=('listProfileInfoResult', ('profileInfoListError', 11)))


def reopen(args, mode, work, assignments, *, capability=7):
    """Check all Profile states and read EF.ICCID on every assigned port after process restart."""
    from pySim.esim.rsp import asn1_v3
    from sgp23_lists import assert_profiles
    from sgp23_mep import select_port
    from sgp23_sequences import DP1, MODES as ports, linux, release, rpm, switch

    with release['reader'](args.vesta, work / 'vesta.redb', args.lab, linux, address=DP1) as send:
        switch['initialize_ports'](send, ports[mode], capability=capability)
        store = rpm['select_isdr'](send)
        query = asn1_v3.encode('ProfileInfoListRequest', dict(tagList=bytes.fromhex('5a9f70')))
        expected = [dict(iccid=wire, profileState=int(port is not None)) for wire, port in assignments.items()]
        assert_profiles(asn1_v3.decode('ProfileInfoListResponse', store(query)), expected)
        for wire, port in assignments.items():
            if port is None:
                continue
            if mode != 'SEP':
                select_port(send, port)
            assert not send(bytes.fromhex('00a4000c022fe2'))
            assert send(bytes.fromhex('00b000000a')) == wire
    print(mode, 'reopened, ports in installation order', list(assignments.values()))


def absent_fields(args, work, mode='SEP'):
    import sgp23_rpm_list as listing
    from sgp23_rpm import signed_command
    from sgp23_sequences import delete

    with listing.prepared(args, mode, 8, work) as (_, store, records):
        first = records[0]['iccid']
        for wire, tags, entries in ((first, 'bd9f1f', [{}]), (delete['UNKNOWN_ICCID'], 'bd9f1f', []),
                                    (first, '5abd9f1f', [dict(iccid=first)])):
            fields = dict(searchCriteria=('iccid', wire), tagList=bytes.fromhex(tags))
            signed_command(store, args.lab, ('listProfileInfo', fields), list_result(entries))
            print('SEP list', tags, 'matching records', len(entries), 'fields', [list(e) for e in entries])


def check_pending_list(lab, request, response, pending, iccid, tags):
    from sgp23 import proactive_response
    from sgp23_rpm import verify_result

    # §5.7.2 permits rejection of the entire command while REFRESH is pending.
    if response == bytes.fromhex('6985'):
        return '6985'
    raw, size = proactive_response(response)
    assert size == pending, (size, pending)
    # §5.7.15 only requires profileChangeOngoing when state is requested.
    expected = list_result([dict(iccid=iccid)]) if tags == '5a' else pending_list_result()
    verify_result(lab, request, raw, [expected])
    return expected['rpmCommandResultData'][1][0]


def pending_refresh(args, work, mode='SEP', *, tags='5a', same_package=False):
    import sgp23_rpm_list as listing
    from sgp23_rpm import prepare_command, refresh, signed_commands

    with listing.prepared(args, mode, 12, work) as (send, store, records):
        first = records[0]['iccid']
        fields = dict(searchCriteria=('iccid', first))
        if tags:
            fields['tagList'] = bytes.fromhex(tags)
        if same_package:
            expected = list_result([dict(iccid=first)]) if tags == '5a' else pending_list_result()
            commands = [command('enable', iccid=first), command('listProfileInfo', **fields)]
            size = signed_commands(store, args.lab, commands,
                                   [enable_result(first, 0), expected], proactive=True)
            print('SEP same package', tags or 'default', expected['rpmCommandResultData'][1][0])
        else:
            request = prepare_command(store, args.lab, ('listProfileInfo', fields))
            size = listing.pending_enable(store, records[0]['isdpAid'])
            response = store(request.payload, None, intermediate=0x9100 | size)
            outcome = check_pending_list(args.lab, request, response, size, first, tags)
            print(mode, 'separate BF44', tags or 'default', outcome)
        refresh(send, 'sep', size)
    reopen(args, mode, work, {first: 0})


def other_port(mode, occupied):
    if mode == 'SEP':
        return None
    ports = {0, 1} if mode == 'MEP-B' else {1, 2}
    ports.remove(occupied)
    return ports.pop()


def check_directory(store, profiles):
    from pySim.esim.rsp import asn1_v3
    from sgp23_lists import assert_profiles

    reply = store(bytes.fromhex('bf2d00'))
    assert_profiles(asn1_v3.decode('ProfileInfoListResponse', reply), profiles)


def multiple(args, work, mode):
    import sgp23_rpm_multi as multi
    from sgp23_rpm import refresh, signed_commands
    from sgp23_rpm_metadata import LPR
    from sgp23_sequences import MODES as ports

    with multi.prepared(args, mode, 7, work) as (send, store, occupied, first, second):
        target = other_port(mode, occupied)
        commands, _ = multi.package(7, first, second)
        expected = [
            enable_result(second['iccid'], 10 if target is None else 0),
            list_result([second]) if target is None else pending_list_result(),
            dict(iccid=first['iccid'], rpmCommandResultData=('contactPcmpResult', ('contactPcmpResponseOk', LPR))),
            dict(rpmCommandResultData=('rpmProcessingTerminated', 5)),
        ]
        size = signed_commands(store, args.lab, commands, expected, proactive=target is not None)
        if target is not None:
            store, _ = refresh(send, ports[mode], size, expected_port=target)
            second['profileState'] = 1
        check_directory(store, [first, second])
        print(mode, 'multi, signed Enable/List/ContactPCMP/terminated', '10/OK' if target is None else '0/11', 'OK/5')
    reopen(args, mode, work, {first['iccid']: occupied, second['iccid']: target})


def reference_profile(args, work, mode, *, enabled=True):
    import sgp23_rpm_enterprise as enterprise
    from sgp23_rpm import refresh, signed_command
    from sgp23_sequences import MODES as ports

    with enterprise.prepared(args, mode, 2 if enabled else 12, work) as (send, store, occupied, profiles, capability):
        check_directory(store, profiles)
        reference, other = (p['iccid'] for p in profiles)
        if enabled:
            target = other_port(mode, occupied)
            code = 10 if target is None else 0
        else:
            target, code = None, 6  # Reference Profile must be enabled first.
        size = signed_command(store, args.lab, ('enable', dict(iccid=other)), enable_result(other, code),
                              proactive=target is not None, enterprise=True)
        if target is not None:
            store, _ = refresh(send, ports[mode], size, expected_port=target, capability=capability)
            profiles[1]['profileState'] = 1
        check_directory(store, profiles)
        print(mode, 'enterprise reference enabled', enabled, 'signed Enable', code)
    reopen(args, mode, work, {reference: occupied, other: target}, capability=capability)


def sms(args, work, mode, *, pending=True):
    import sgp23_rpm_busy as busy
    from sgp23_rpm import refresh, signed_command
    from sgp23_sequences import MODES as ports

    with busy.prepared(args, mode, work) as (send, store, occupied, profiles):
        second, first = (p['iccid'] for p in profiles)
        if pending and occupied == 0:
            target, code = None, 5  # The command port has an outstanding SMS receipt.
        else:
            target = other_port(mode, occupied)
            code = 10 if target is None else 0
        if pending:
            size = busy.enable_with_sms(send, store, args.lab, occupied, second, code=code)
        else:
            size = signed_command(store, args.lab, ('enable', dict(iccid=second)), enable_result(second, code),
                                  proactive=target is not None)
        if target is not None:
            store, _ = refresh(send, ports[mode], size, expected_port=target)
            profiles[0]['profileState'] = 1
        check_directory(store, profiles)
        print(mode, 'SMS receipt verified' if pending else 'no SMS', 'signed Enable', code)
    reopen(args, mode, work, {second: target, first: occupied})


# Resolve the expectation before sending any APDU. No retry or status override.
# Keep this registry importable for offline plans without pySim or reader access.
_RULES = (
    ('4.2.28.2.4/08', ('SEP',), '5.7.15', absent_fields),
    ('4.2.28.2.4/12', ('SEP',), '5.7.2,5.7.15', pending_refresh),
    ('4.2.28.2.7/07', MODES, '2.10,3.7.3.1,5.7.15,5.7.16', multiple),
    ('4.2.28.2.9/02', MODES, '3.7.3.1,5.7.16', reference_profile),
    ('4.2.28.2.10/01', ('MEP-A1', 'MEP-A2'), '3.7.3.1,5.7.16', sms),
)
CHECKS = {(mode, sequence): (clauses, check)
          for sequence, modes, clauses, check in _RULES for mode in modes}
