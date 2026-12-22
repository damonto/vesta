"""GlobalPlatform §9.3.8 combined loading, installation and selection over PC/SC."""
from hashlib import sha256

from Cryptodome.Cipher import AES
from Cryptodome.Hash import CMAC
from osmocom.tlv import bertlv_parse_one_rawtag


def check(send, manager, load_block, chained, mode, phase):
    lv = manager.lv
    package = bytes.fromhex('f056455354')
    module = package + bytes([1])
    instance = module + bytes([1])
    delegated = mode == 'delegated'
    owner = package + bytes([0xd1 if delegated else 0xd0])
    trust = package + bytes([0xd0])
    channel = send(bytes.fromhex('0070000001'))[0]
    scp = manager.session(owner, 0x30, 16)
    block = load_block(package, 'echo')
    digest = sha256(bertlv_parse_one_rawtag(block)[2]).digest()
    provider = bytes.fromhex('5f2003434d42')
    reference = bytes([0xb6]) + lv(provider)
    begin = lv(package) + lv(owner) + lv(digest) + lv(b'' if delegated else reference)
    # Both the package and module are implicit in the last INSTALL. Exercise
    # the provider in each of the two permitted command positions.
    prefix = bytes(2) + lv(instance) + lv(bytes(1))
    constructor = bytes.fromhex('c900')
    end = prefix + lv(constructor + (reference if delegated else b''))

    def counter(expected):
        send(bytes.fromhex('00a4040c') + lv(trust))
        assert send(bytes.fromhex('80ca00c200')) == bytes.fromhex('c202') + expected.to_bytes(2, 'big')

    def stage():
        chained(send, scp, 0xe6, 0x0e, 1, begin + bytes(1))
        for i, offset in enumerate(range(0, len(block), 176)):
            chunk = block[offset:offset + 176]
            last = offset + len(chunk) == len(block)
            assert manager.command(scp, 0xe8, 0x80 if last else 0, i, chunk) == bytes(1)
        assert send(bytes([channel, 0xa4, 4, 0x0c]) + lv(instance), 0x6a82) == b''

    def commit(fields, status):
        token = b''
        if delegated:
            message = bytes([14, 1]) + lv(begin) + bytes([14, 3]) + lv(fields)
            token = CMAC.new(bytes(range(16)), message, ciphermod=AES).digest()
        return chained(send, scp, 0xe6, 14, 3, fields + lv(token),
                       expected_response=None, expected_status=status)

    def absent():
        for kind, aid in [(0x20, package), (0x40, instance)]:
            manager.command(scp, 0xf2, kind, 2, bytes([0x4f]) + lv(aid) + bytes.fromhex('5c014f'), 0x6a88)

    if phase == 'install':
        absent()
        stage()
        print('Staged the last LOAD, leaving the card before the final INSTALL')
        return
    if phase in ('rollback', 'reopen'):
        # Cold reset discarded the staged LOAD. A failed transaction left no package.
        absent()
        assert commit(end, 0x6985) == b''
        stage()
        if phase == 'rollback':
            assert commit(end, 0x6581) == b''
            print('Confirmed 6581 on injected failure of the second registry write')
            return
        wrong = lv(package + bytes([7])) + end[1:]
        assert commit(wrong, 0x6a80) == b''
        absent()
        stage()
        # Invalid toolkit installation parameters reach the profile installer
        # after the load record has been applied in memory.
        invalid_params = constructor + bytes.fromhex('ea03800120')
        assert commit(prefix + lv(invalid_params), 0x6a80) == b''
        absent()
        stage()
        if not delegated:
            conflict = reference[:-1] + bytes([0x44])
            assert commit(prefix + lv(constructor + conflict), 0x6a80) == b''
            absent()
            stage()
        reply = commit(end, 0x9000)
        if delegated:
            confirmation = bytes.fromhex('02000006123456414243')
            context = lv(package) + lv(instance) + lv(owner)
            mac = CMAC.new(bytes(range(32, 48)), confirmation + context, ciphermod=AES).digest()
            assert reply == lv(lv(mac) + confirmation)
        else:
            assert reply == bytes(1)
    for kind, aid in [(0x20, package), (0x40, instance)]:
        manager.check_owner(scp, kind, aid, owner)
        query = bytes([0x4f]) + lv(aid) + bytes.fromhex('5c025f20')
        assert manager.command(scp, 0xf2, kind, 2, query) == bytes([0xe3]) + lv(provider)
    if delegated:
        counter(1)
    send(bytes.fromhex('00a4040c') + lv(instance))
    assert send(bytes.fromhex('8045000001')) == bytes([9 if phase == 'reopen' else 0x56])
    if phase == 'reopen':
        send(bytes.fromhex('80445600'))
    management = 'delegated' if delegated else 'authorized'
    print(f'Verified combined {management} INSTALL, registry ownership, provider and Echo field ({phase})')
