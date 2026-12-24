"""SGP.23-1 §§4.2.1, 4.2.20–22. Check the directory and the active files on each LSI."""
import subprocess

from pySim.esim.rsp import asn1_v3
from sgp23 import PROFILE_STATE_CHANGE, TERMINAL_PROFILE, fetch_refresh, initialize, profile_icon, terminal_profile
import sgp23_mep as mep
from sgp23_reset import Connection

# Map each sequence to its terminal action, retaining the gaps for optional CAT cases.
def scenarios(mode):
    yield '4.2.1.2.1/01', 'select', 1
    yield '4.2.1.2.1/02', 'select', 2
    if mode == 'SEP':
        for number in range(1, 4):
            yield f'4.2.20.2.2/{number:02}', 'pending', number
        return
    index = ('MEP-A1', 'MEP-A2', 'MEP-B').index(mode)
    for number in (4 + index, 7 + index):
        yield f'4.2.1.2.1/{number:02}', 'select', number
    yield f'4.2.20.2.{3 + index}/01', 'ports', 1
    yield f'4.2.20.2.{6 + index}/01', 'pending', 3
    for section, operation, base in [(21, 'Enable', 8), (22, 'Disable', 5)]:
        nominal = base + 2 * index
        if mode == 'MEP-A2':
            numbers = (1, 2, 3, 4) if section == 21 else (1, 2, 4, 5)
            errors = (1, 2, 3, 4, 6, 7, 8, 9)
            if section == 21:
                errors += (11, 12)
        else:
            numbers = (1, 2, 3, 4, 5, 6, 9, 10, 11, 12, 13, 14)
            if section == 22:
                numbers += (19,)
            errors = (1, 2, 3, 4, 7, 8, 9, 10)
            if section == 21:
                errors += (12,)
        busy = (5, 10) if mode == 'MEP-A2' and section == 22 else ()
        if mode != 'MEP-A2':
            busy = (5, 6, 11)
        for n in busy:
            yield f'4.2.{section}.2.{nominal + 1}/{n:02}', 'busy' + operation, n
        for n in numbers:
            yield f'4.2.{section}.2.{nominal}/{n:02}', operation, n
        for n in errors:
            yield f'4.2.{section}.2.{nominal + 1}/{n:02}', 'reject' + operation, n


def checks(mode):
    return {name: (op, n) for name, op, n in scenarios(mode)}


def setup(operation, n, port):
    """Return number of installed and enabled profiles in Annex E order."""
    if operation == 'select':
        return 1, int(n == 2 or n >= 7)
    if operation == 'pending':
        return 1, int(n != 1)
    if operation == 'ports':
        return 3, 2
    if operation.startswith('busy'):
        enabled = 1 + int(n >= 10)
        return enabled + int(operation == 'busyEnable'), enabled
    if operation.startswith('reject'):
        if n <= 4:
            return 1, int((operation == 'rejectEnable') == (n >= 3))
        unknown = n in ((6, 7) if port == 'a2' else (7, 8))
        if unknown:
            return (2, 2) if operation == 'rejectDisable' else (1, 1)
        if operation == 'rejectDisable' or port == 'a2' and n >= 11:
            return 3, 2
        if n == 12:
            return (3 if port == 'a1' else 2), 1
        return 2, 2
    second = n > (2 if port == 'a2' else 8)
    return 1 + second, int(second) + (operation == 'Disable')


def execute(args, mode, sequence, work):
    from sgp23_sequences import MODES, DP1, change_profile, info, linux, notifications, profiles, release, rpm, switch
    port = MODES[mode]
    operation, n = checks(mode)[sequence]
    count, enabled = setup(operation, n, port)
    db = work / 'card.db'
    init = [args.vesta, 'init', db, linux['EID']]
    if port != 'sep':
        init.extend([f'--mep-{port}-ports', '2' if port == 'b' else '3'])
    if count == 3:
        rat = work / 'rat.der'
        rules = info['default_rat']()
        rules['rat'][0]['pprIds'] = (bytes([0x20]), 3)
        rat.write_bytes(asn1_v3.encode('GetRatResponse', rules))
        init.extend(['--rat', rat])
    subprocess.run(init, check=True)
    ids = profiles['ICCIDS'][:count]
    entries = []
    with release['reader'](args.vesta, db, args.lab, linux, address=DP1) as send:
        if count:
            switch['initialize_ports'](send, port)
            store = rpm['select_isdr'](send)
            for number, iccid in enumerate(ids, 1):
                metadata = switch['operational_metadata'](number, iccid, args.icons)
                _, aid = switch['install_order'](store, number, args.lab / 'smdpp-data/certs',
                                                 args.lab / 'identity', linux['EID'], DP1, metadata)
                entries.append(dict(iccid=iccid, isdpAid=aid, profileClass=2, iconType=1,
                                    icon=profile_icon(args.icons, number), profileState=int(number <= enabled),
                                    serviceProviderName=f'SP Name {number}', profileName=f'Operational Profile Name {number}'))
            if count == 3:
                nickname = {'iccid': ids[2], 'profileNickname': 'Nickname 3'}
                assert notifications['exchange'](store, 'SetNicknameRequest', nickname,
                                                 'SetNicknameResponse') == {'setNicknameResult': 0}
                entries[2].update(nickname)
            if port == 'sep':
                if enabled:
                    change_profile(store, port, 'enable', ids[0])
                targets = [0] if enabled else []
            else:
                if operation == 'select' and n == 9:
                    send(bytes.fromhex('01708001'))
                    mep.select_port(send, 1)
                    store = rpm['select_isdr'](send)
                targets = mep.enable_on_ports(send, store, port, ids[:enabled], notifications, rpm)
        connection = Connection(send)
        if operation == 'select':
            if n <= 2:
                atr = send.power_on()
                assert atr[3:8] == bytes.fromhex('80a1453fc6') and atr[8] & 2, atr.hex()
                initialize(None, send, reset=False)
            else:
                mep.configure(connection, send, port, False, mep_b_priority='030102')
                if n != 6:
                    mep.select_port(send, int(n == 9))
                initialize(None, send, mep.TERMINAL if port == 'a1' else TERMINAL_PROFILE, reset=False)
            rpm['select_isdr'](send, enabled=bool(enabled))
            return
        if operation == 'pending':
            assert send.power_on()
            switch['initialize_ports'](send, port)
            store = rpm['select_isdr'](send)
            pending(send, store, port, n, entries)
            return
        if operation == 'ports':
            mep.configure(connection, send, port, True)
            for command in ((0, 1) if port == 'b' else (0,)):
                mep.select_port(send, command)
                store = rpm['select_isdr'](send)
                query = {'tagList': bytes.fromhex('5a9f709f24')}
                result = notifications['exchange'](store, 'ProfileInfoListRequest', query, 'ProfileInfoListResponse')
                expected = [dict(iccid=iccid, profileState=1, enabledOnEsimPort=target)
                            for iccid, target in zip(ids, targets)]
                expected.append(dict(iccid=ids[2], profileState=0))
                assert result == ('profileInfoListOk', expected), result
                send(bytes.fromhex('01708001'))
            return
        if operation.startswith('busy'):
            busy_switch(connection, send, port, operation.removeprefix('busy'), n, entries, targets)
            return
        exercise_switch(connection, send, port, operation, n, entries, targets)


def pending(send, store, port, n, entries):
    from sgp23_sequences import rpm, switch
    if n == 3:
        request = asn1_v3.encode('EuiccMemoryResetRequest', {'resetOptions': (bytes([0x80]), 1)})
        assert store(request, 0x910b) == bytes.fromhex('bf3403800100')
        entries.clear()
    else:
        fields = {'profileIdentifier': ('iccid', entries[0]['iccid']), 'refreshFlag': True}
        name = 'EnableProfileRequest' if n == 1 else 'DisableProfileRequest'
        assert store(asn1_v3.encode(name, fields), 0x910b, case3=True) == b''
        entries[0]['profileState'] = int(n == 1)
    query = asn1_v3.encode('ProfileInfoListRequest', {})
    assert store(query, 0x6985) == b''
    if port == 'sep':
        fetch_refresh(send, 11, 4)
    else:
        assert send(bytes.fromhex('801200000b')) == bytes.fromhex('d009810301790182028182')
    assert send.power_on()
    switch['initialize_ports'](send, port)
    actual = asn1_v3.decode('ProfileInfoListResponse', rpm['select_isdr'](send)(query))
    assert actual == ('profileInfoListOk', entries), actual
    if port == 'sep':
        check_iccid(send, entries[0]['iccid'] if n == 1 else None)


def check_iccid(send, iccid):
    send(bytes.fromhex('00a4000c022fe2'), 0x9000 if iccid else 0x6a82)
    if iccid:
        assert send(bytes.fromhex('00b000000a')) == iccid


def busy_switch(connection, send, port, name, n, entries, targets):
    from sgp23_sequences import rpm
    from sgp23_sep import switches

    mep.configure(connection, send, port, True)
    selected = 1 if port == 'b' and name == 'Disable' and n == 11 else 0
    command = targets[selected] if port == 'b' else 0
    receipts = {}
    for target in reversed(targets) if selected == 0 else targets:
        mep.select_port(send, target)
        receipts[target] = switches['queue_mno_status'](connection, 1)
    mep.select_port(send, command)
    status = (0x9000, 0x9100 | receipts[command][0]) if port == 'b' else 0x9000
    store = rpm['select_isdr'](send, select_status=status)
    key = 'iccid' if n == 6 else 'isdpAid'
    entry = entries[-1] if name == 'Enable' else entries[selected]
    request = dict(profileIdentifier=(key, entry[key]), refreshFlag=n in (6, 11))
    if name == 'Enable' and port == 'a1':
        request['targetEsimPort'] = targets[0]
    response = store(asn1_v3.encode(name + 'ProfileRequest', request), status)
    assert asn1_v3.decode(name + 'ProfileResponse', response) == {name.lower() + 'Result': 5}
    for target in reversed(receipts):
        mep.select_port(send, target)
        switches['confirm_sms_receipt'](send, *receipts[target])
    mep.select_port(send, command)
    verify_directory(store, entries, targets, command, port)
    if name == 'Disable' and len(targets) == 1:
        verify_directory(store, entries, targets, command, port, (key, entry[key]))


def exercise_switch(connection, send, port, operation, n, entries, targets):
    from sgp23_sequences import rpm
    negative = operation.startswith('reject')
    name = operation.removeprefix('reject')
    enable = name == 'Enable'
    auto = port == 'a2'
    first = 0 if port == 'b' else 1
    second = n > (4 if negative else 2) if auto else n > 6
    target = first + int(second)
    uninitialized = not auto and ((negative and n == 12) or n == 19)
    changed = not auto and not negative and n in (3, 4, 11, 12)
    refresh = not auto and (negative or n not in (5, 6, 13, 14))
    terminal = PROFILE_STATE_CHANGE + mep.TERMINAL[34:] if changed else mep.TERMINAL
    mep.configure(connection, send, port, not uninitialized, terminal)
    if uninitialized:
        for i in range(first + 1):
            mep.select_port(send, i)
            initialize(None, send, terminal, reset=False)
    command = target if port == 'b' else 0
    cross = negative and enable and n in ((8, 9) if auto else (9, 10))
    if port == 'b' and negative and (cross or not enable and n in (7, 8, 9, 10)):
        command = 0
    mep.select_port(send, command)
    store = rpm['select_isdr'](send)
    by_aid = n % 2 == 1
    if auto and second and (negative and n < 10 or not enable):
        by_aid = n % 2 == 0
    if uninitialized:
        by_aid = True
    key = 'isdpAid' if by_aid else 'iccid'
    if not negative:
        selected = [entries[-1]]
        codes = (0,)
    elif n in ((1, 2, 6, 7) if auto else (1, 2, 7, 8)):
        selected = [dict(isdpAid=bytes.fromhex('a0000005591010ffffffff8900ffff00'),
                         iccid=bytes.fromhex('9892090143658709ffff'))]
        codes = (1,)
    elif uninitialized:
        selected, codes = [entries[-1]], (7,)
    elif auto and n >= 11:
        selected, codes = [entries[-1]], (10,)
    elif cross:
        selected = entries[::-1] if port == 'b' else entries
        codes = (2, 10) if auto else (2,)
    else:
        selected = [entries[-1] if not enable or port == 'b' else entries[0]]
        codes = (2,)
    for step, entry in enumerate(selected):
        fields = {'profileIdentifier': (key, entry[key]), 'refreshFlag': refresh}
        if enable and port == 'a1':
            fields['targetEsimPort'] = 2 - step if cross else target
        request = asn1_v3.encode(name + 'ProfileRequest', fields)
        status = 0x9000
        if refresh and not negative and not uninitialized:
            status = 0x910e if port == 'a1' else 0x910b
        result = asn1_v3.decode(name + 'ProfileResponse', store(request, status))
        if not negative and auto and enable:
            target = result.pop('targetEsimPort')
            assert target in (1, 2) and target not in targets
        assert len(result) == 1 and result[name.lower() + 'Result'] in codes, result
        if not negative:
            if enable:
                targets.append(target)
            else:
                target = targets.pop()
            entry['profileState'] = int(enable)
            if status != 0x9000:
                mep.refresh_port(send, port, target, changed)
                initialize(None, send, terminal, reset=False)
                if port == 'b':
                    store = rpm['select_isdr'](send)
            elif enable:
                mep.select_port(send, target)
                terminal_profile(send, terminal)
            elif uninitialized:
                mep.select_port(send, target)
                initialize(None, send, terminal, reset=False)
            mep.select_port(send, command)
        # MEP-B §4.2.21.2.13 checks the first response on LSI 1 for
        # the AID sequence and on LSI 0 for the ICCID sequence.
        move = cross and port == 'b' and step == 0
        if move and by_aid:
            command, store = other_isdr(send, rpm)
        verify_directory(store, entries, targets, command, port)
        if len(entries) == 1:
            for field in ('iccid', 'isdpAid'):
                verify_directory(store, entries, targets, command, port, (field, entries[0][field]))
        elif cross and not by_aid:
            verify_directory(store, entries, targets, command, port, ('iccid', entries[step]['iccid']))
        elif negative and not enable and not by_aid and len(entries) == 3:
            for active in entries[:2]:
                verify_directory(store, entries, targets, command, port, ('iccid', active['iccid']))
        if move and not by_aid:
            command, store = other_isdr(send, rpm)
    for number in (first, first + 1):
        mep.select_port(send, number)
        check_iccid(send, entries[targets.index(number)]['iccid'] if number in targets else None)


def other_isdr(send, rpm):
    send(bytes.fromhex('01708001'))
    mep.select_port(send, 1)
    return 1, rpm['select_isdr'](send)


def verify_directory(store, entries, targets, command, port, selector=None):
    fields = {'searchCriteria': selector} if selector else {}
    query = asn1_v3.encode('ProfileInfoListRequest', fields)
    kind, actual = asn1_v3.decode('ProfileInfoListResponse', store(query))
    expected = [entry for entry in entries if not selector or entry[selector[0]] == selector[1]]
    assert kind == 'profileInfoListOk' and len(actual) == len(expected), kind
    for item, entry in zip(actual, expected):
        # Annex E PROFILE_INFO{1,2}_MEPB allows either state on another port.
        if port == 'b' and entry['profileState'] and targets[entries.index(entry)] != command:
            assert item['profileState'] in (0, 1)
            entry = dict(entry, profileState=item['profileState'])
        assert item == entry, (item['iccid'], item['profileState'])
