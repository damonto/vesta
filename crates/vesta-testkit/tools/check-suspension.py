#!/usr/bin/env python3
"""Check TS 102 221 suspension across independent PC/SC cold mounts."""
from pathlib import Path
from runpy import run_path
import sys

from smartcard.CardConnection import CardConnection
from smartcard.System import readers


APPLET = '01a4040c07f0564553540101'


def native_files(send, phase):
    identity = bytes.fromhex('a10d0132f401f0ff00009134876765')
    record = bytes.fromhex('61184f10a0000000871002ff33ff01890000010050045553494d').ljust(38, b'\xff')
    if phase == 'install':
        send('00a4000c022f00')
        assert send('00b2000226') == record
        assert send('0070000001') == b'\x01'
        send('01a4040c10a0000000871002ff33ff018900000100')
        send('8178000100', expected=0x6982)
        send('01200001083132333435363738')
        assert send('8178000100') == identity
        send('01a4000c026f07')
    else:
        assert send('00b2000426') == record
        assert send('8178000100') == identity
    assert len(send('01b0000801')) == 1


def arrays(send, phase):
    if phase == 'install':
        send(APPLET)
        send('816b0000')
        send('816da5c3')
    # SELECT on resume would clear the second transient value.
    assert send('816c000004') == bytes.fromhex('0102a5c3')
    assert send('8165000008') == bytes.fromhex('1980a5fe5580a5fe')


def envelope(send, tag, body, expected=0x9000, le=False):
    length = bytes([len(body)]) if len(body) < 128 else bytes([0x81, len(body)])
    data = bytes([tag]) + length + body
    return send('80c20000' + (bytes([len(data)]) + data).hex() + ('00' if le else ''), expected)


def terminal_directory(send, phase):
    def register(ports, last=False, expected=0x9000):
        body = bytearray.fromhex('82028281')
        for port in ports:
            body.extend(bytes.fromhex('f104') + port.to_bytes(2, 'big') + bytes([4, 2]))
        if last:
            body.extend(bytes.fromhex('f000'))
        envelope(send, 0xdc, body, expected)

    if phase == 'install':
        send('00a4040c10a0000000871002ff33ff018900000100')
        assert send('0070000001') == b'\x01'
        assert len(send('0084000000')) == 256
        assert len(send('0184000010')) == 16
        register([8080], last=True)
        for start in range(0, 255, 16):
            register(range(start, min(start + 16, 255)))
    elif phase == 'resume-t0':
        # The unfinished replacement now has exactly 256 entries.
        register([255])
        assert len(send('0184000001')) == 1
    else:
        # A lost prefix on either cold mount would make this append succeed.
        register([256], last=True, expected=0x6a84)
        register([443], last=True)


def enable_ecat(send):
    send('801000001f' + (bytes(4) + bytes([1]) + bytes(25) + bytes([0x80])).hex(), 0x910e)
    assert send('801200000e') == bytes.fromhex('d00c810301050082028182990119')
    send('801400000c810301050082028281830100')


def register_ecat(send, name, caps, expected=0x9000):
    body = bytes.fromhex('990119820282818d0204') + name.encode('ascii')
    return envelope(send, 0xd6, body + bytes([0x8e, len(caps)]) + caps, expected, le=True)


def encapsulated(send, device, kind=None, fields=b'', expected=0x9000):
    body = bytes([0x82, 2, device, 0x81, 0x90])
    body += b'\0' if kind is None else bytes([1, kind]) + fields
    return envelope(send, 0xde, body, expected, le=True)


def ecat_sessions(send, phase):

    def applications(ports, last=False, expected=0x9000):
        inner = bytearray.fromhex('82028281')
        for port in ports:
            inner.extend(bytes.fromhex('f104') + port.to_bytes(2, 'big') + bytes([4, 2]))
        if last:
            inner.extend(bytes.fromhex('f000'))
        encapsulated(send, 0x31, 0xdc, inner, expected)

    def event_response(device, accepted):
        prefix = bytes.fromhex('8103017200820281') + bytes([device])
        details = bytes.fromhex('810301050082028182990104')
        assert send('8012000017') == bytes([0xd0, 21]) + prefix + details
        send('80140000188103017200820282818301008103010500820282818301' + ('00' if accepted else '30'))

    if phase == 'install':
        send(APPLET)
        send('81411000')  # Register for user activity.
        enable_ecat(send)
        caps = bytearray(30)
        caps[4], caps[29] = 0x21, 4
        for device, name in [(0x31, 'A'), (0x32, 'B')]:
            assert register_ecat(send, name, caps, 0x9117) == bytes([0x8f, 1, device])
            send('8076000004000101050a', 0x6985)
            event_response(device, accepted=device == 0x31)
        assert register_ecat(send, 'C', b'\x01') == bytes.fromhex('8f0133')
        applications([8080], last=True)
        for start in range(0, 255, 16):
            applications(range(start, min(start + 16, 255)))
    elif phase == 'resume-t0':
        # B refused USER ACTIVITY before suspension. A's directory is independent.
        assert register_ecat(send, 'B', b'\x01') == bytes.fromhex('8f00')
        encapsulated(send, 0x32, 0xd6, bytes.fromhex('82028281990104'), 0x6985)
        applications([255])
        encapsulated(send, 0x33)
        assert register_ecat(send, 'D', b'\x01') == bytes.fromhex('8f0133')
    else:
        applications([256], last=True, expected=0x6a84)
        assert register_ecat(send, 'D', b'\x01') == bytes.fromhex('8f00')
        encapsulated(send, 0x31, 0xd6, bytes.fromhex('82028281990104'), 0x9117)
        event_response(0x31, True)
        assert send('8140000002')[-1] == 0x10
        for device in (0x32, 0x31, 0x33):
            encapsulated(send, device)
            encapsulated(send, device, expected=0x6985)


def ecat_menus(send, phase):
    if phase == 'install':
        send(APPLET)
        enable_ecat(send)
        for device, name, result in [(0x31, 'A', '00'), (0x32, 'B', '30')]:
            assert register_ecat(send, name, bytes.fromhex('08000020'), 0x911e) == bytes([0x8f, 1, device])
            expected = f'd01c8103017200820281{device:02x}81030125808202818285008f0280428f020541'
            assert send('8012000000') == bytes.fromhex(expected)
            send('80140000188103017200820282818301008103012580820282818301' + result)
    else:
        select = bytes.fromhex('82020181900105')
        encapsulated(send, 0x32, 0xd3, select, 0x6985)
        if phase == 'resume-t0':
            encapsulated(send, 0x31, 0xd3, select)
            assert send('8140000004') == bytes.fromhex('05010705')
        else:
            encapsulated(send, 0x31, 0xd3, select + bytes.fromhex('9500'))
            assert send('8140000004') == bytes.fromhex('05020805')


def isdr_blocks(send, phase):
    # ISD-R is singly selectable. Channel three independently uses ECASD.
    ecat_menus(send, phase)
    eid = bytes.fromhex('5a1089049032123451234512345678901235')
    isdr = 'a4040c10a0000005591010ffffffff8900000100'
    if phase == 'install':
        assert send('0070000001') == bytes([2])
        send('02' + isdr)
        assert send('0070000001') == bytes([3])
        send('03' + isdr, 0x6985)
        send('03a4040c10a0000005591010ffffffff8900000200')
        send('82e2110001bf00')
    elif phase == 'resume-t0':
        assert send('83ca005a00') == eid
        send('82e21101023e0300')
        assert send('82e29102035c015a00') == bytes.fromhex('bf3e12') + eid
        send('82e2110002bf2000')
    else:
        assert send('83ca005a00') == eid
        info = send('82e29101010000')
        assert info.startswith(bytes.fromhex('bf20'))
        assert send('82e2910003bf200000') == info
        send('03' + isdr, 0x6985)


def owner_pin(send, phase):
    if phase == 'install':
        send(APPLET)
        assert send('81420000043132333401') == b'\x01'
        send('814c0100')
        assert send('814d000001') == b'\x00'
    assert send('8144000002') == bytes.fromhex('0301')
    if phase == 'resume-t1':
        # The final pre-decrement authorizes exactly one presentation.
        assert send('814e0000040000000002') == bytes.fromhex('0102')
        send('814e0000040000000002', expected=0x6a02)
        # Leave the legacy PIN at two tries for the ordinary restart trace.
        assert send('81420000010001') == b'\x00'


def multiselectable(send, phase):
    if phase == 'install':
        send(APPLET)
        send('8111a500')
        send('02a4040c07f0564553540102')
        send('82115a00')
    for channel, marker in ((1, 0xa5), (2, 0x5a)):
        data = send(f'{0x80 + channel:02x}10000006')
        assert len(data) == 6 and data[3] == channel and data[5] == marker


def atr_event(send, phase):
    if phase == 'install':
        send(APPLET)
        send('81417b00')
    assert send('8140000006') == bytes.fromhex('0000007b0101')
    if phase == 'resume-t1':
        send('8010000001ff')
        assert send('8140000006') == bytes.fromhex('0001017b0101')
        send('81417b00')


def management(send, phase):
    ara = 'a4040c09a00000015141434c00'
    config = 'cadf2107e405e60301010000'
    version = bytes.fromhex('df2107e505e603010100')
    policy = (Path(__file__).resolve().parents[1] / 'fixtures/ara-policy.ber').read_bytes()
    specific = bytes.fromhex('ff500ce30adb080000000000000001')
    if phase == 'install':
        for channel in range(1, 4):
            assert send('0070000001') == bytes([channel])
        send('01a4040c06f056455354d0')
        send('02' + ara)
        assert send('82' + config) == version
        assert send('82caff4004') == policy[:4]
        send('03' + ara)
        query = 'e116c114' + 'ab' * 20
        assert send('83caff5018' + query + '02') == specific[:2]
        send('00' + ara)  # First command on this selection will be sent after resume.
    elif phase == 'resume-t0':
        assert send('80' + config) == version
        assert send('82caff6002') == policy[4:6]
        assert send('83caff6003') == specific[2:5]
    else:
        assert send('82caff6000') == policy[6:]
        assert send('83caff6000') == specific[5:]
        send('82caff6000', expected=0x6985)
        send('82' + config, expected=0x6985)
    assert send('81ca00d300') == bytes.fromhex('d30100')
    if phase == 'resume-t1':
        assert send('8150300008000102030405060700')
        send('8076000004000101050a', expected=0x6985)


def local_key_transfer(send, phase):
    # Use the local-key identifier already established on each NAA by check_gba.
    usim = bytes.fromhex("a0000000871002ff49ff0589")
    isim = bytes.fromhex("a0000000871004ff49ff0589")

    def field(tag, value):
        return bytes([tag, len(value)]) + value

    def probe(aid):
        fields = (b"naf.example" + bytes.fromhex("0100000002"), bytes.fromhex("01234567890123456789"),
                  b"terminal.example.gba.application", aid, bytes(range(16)))
        ids = b"".join(field(tag, value) for tag, value in enumerate(fields, 0x83))
        return field(0x73, field(0x80, bytes([2])) + field(0xa0, ids))

    result = bytes.fromhex("73038001db")
    if phase == "install":
        send("00a4040c0c" + usim.hex())
        assert send("0070000001") == b"\x01"
        send("01a4040c0c" + isim.hex())
        send("008980860173", 0x63f1)
        send("018980" + field(0x86, probe(isim)).hex(), 0x62f3)
    elif phase == "resume-t0":
        send("008940860173", 0x63f1)
        send("008900" + field(0x86, probe(usim)[1:]).hex(), 0x62f3)
        assert send("0189a08605") == result
    else:
        assert send("0089a08605") == result
        assert send("0189608605") == result
        send("0189608601", 0x6985)


ORDERS = {
    'controlled-mixed-supi': (native_files, 'native logical channels, EF.DIR cursor and USIM PIN context'),
    'controlled-terminal-suspend': (terminal_directory, 'two challenge channels and segmented terminal application registration'),
    'controlled-ecat-suspend': (ecat_sessions, 'eCAT identities, accepted and rejected event lists, and client directory continuation'),
    'controlled-ecat-menu-suspend': (ecat_menus, 'accepted and rejected eCAT menus, item selection and help callbacks'),
    'controlled-isdr-suspend': (isdr_blocks, 'ISD-R block continuation with eCAT menus, ECASD, EID and EUICCInfo1'),
    'controlled-array': (arrays, 'applet selection, transient array lifetimes and contents'),
    'controlled-owner-pin': (owner_pin, 'OwnerPIN validation and pending final PIN presentation'),
    'controlled-multi': (multiselectable, 'two active applet instances and their separate transient bytes'),
    'controlled-atr-event': (atr_event, 'Toolkit registrations and first-command event delivery'),
    'controlled-gba-suspend': (local_key_transfer, 'USIM and ISIM GBA local-key transfers'),
    'controlled-ara-suspend': (management, 'unprotected security domain, ARA selections and rule-page offsets'),
}


def main(phase, token_file, order='controlled-mixed-supi'):
    reader, = readers()
    card = reader.createConnection()
    card.connect(CardConnection.T0_protocol if phase == 'resume-t0' else CardConnection.T1_protocol)

    def send(command, expected=0x9000):
        data, sw1, sw2 = card.transmit(list(bytes.fromhex(command)))
        actual = sw1 << 8 | sw2
        assert actual == expected, f'{command[:8]} expected {expected:04x}, got {actual:04x}'
        return bytes(data)

    capability = '80aa000007a9058100830107'
    if phase == 'install':
        assert send('00b0880005')[2] & 2
        send(capability)
    else:
        send('00a4000c022fe2')
        assert len(send('00b000000a')) == 10
        send(capability)
        send('8076010008' + token_file.read_bytes().hex())

    if order == "controlled-mbms-suspend":
        run_path(str(Path(__file__).with_name("check-mbms.py")))["suspended"](card, phase)
        description = "USIM MIKEY delivery, cached BM-SC receipt and MTK response"
    else:
        check, description = ORDERS[order]
        check(send, phase)
    if phase in ('install', 'resume-t0'):
        result = send('8076000004000101050a')
        assert len(result) == 10 and result[:2] == b'\x01\x05'
        token_file.write_bytes(result[2:])
    else:
        send('8076010008' + token_file.read_bytes().hex(), expected=0x6985)
        token_file.unlink()
    print(f'{phase}: {description} passed')


if __name__ == '__main__':
    main(sys.argv[1], Path(sys.argv[2]), *sys.argv[3:])
