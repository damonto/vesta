"""SGP.23-1 §4.2.2 ES6.UpdateMetadata over the MNO-SD's SMS-PP channel."""
from pathlib import Path
import subprocess

from pySim.esim.rsp import asn1_v3
from pySim.ota import OtaDialectSms, OtaKeyset, SPI, encode_expanded_cmd
from pySim.sms import SMS_SUBMIT

from sgp23 import PROFILE_STATE_CHANGE, initialize, profile_icon, proactive_response

from lab_card import init_command

CASE_NUMBERS = {
    1: (1, 2, 3, 5, 6, 7, 8, 9, 12, 13),
    3: (1, 2),
    4: (1, 2),
    5: (1, 2),
    6: (1, 2),
    7: (1, 2),
    8: (1, 2, 3, 4),
}
CASES = {f'4.2.2.2.{family}/{number:02}': (family, number)
         for family, numbers in CASE_NUMBERS.items() for number in numbers}
INSTALL = bytes.fromhex('80e6200016000010a0000005591010ffffffff8900000f0000000000')
TAR = bytes.fromhex('b20100')
ISDR = bytes.fromhex('a0000005591010ffffffff8900000100')
TAGS = bytes.fromhex('9192939499b6bf22ba9bbcbf20')
VENDOR1 = bytes.fromhex('bf220d300b8003883710a104c1020304')
VENDOR2 = bytes.fromhex('bf220d300b8003883711a10402020202')


def checks(mode):
    if mode == 'SEP':
        yield from CASES


def envelopes(packet, counter):
    from sgp23_sequences import rpm
    tlv = rpm['tlv']
    # TS 23.040 concatenation leaves 132 bytes in the first SMS and 134 thereafter.
    parts = [packet] if len(packet) <= 137 else [
        packet[:132], *(packet[start:start+134] for start in range(132, len(packet), 134))]
    for number, part in enumerate(parts, 1):
        header = bytes([0, 3, counter, len(parts), number]) if len(parts) > 1 else b''
        if number == 1:
            header += bytes.fromhex('7000')
        data = bytes([len(header)]) + header + part
        tpdu = bytes.fromhex('4405850213f27ff671301241557440') + bytes([len(data)]) + data
        body = tlv(0xd1, bytes.fromhex('020283810607913386094000f0') + tlv(0x0b, tpdu))
        yield bytes.fromhex('80c20000') + bytes([len(body)]) + body


def fetch(send, notice, command, devices):
    from sgp23_sequences import rpm
    field, tlv = rpm['field'], rpm['tlv']
    data, size = proactive_response(notice)
    assert not data
    raw = send(bytes([0x80, 0x12, 0, 0, size]))
    assert len(raw) == size
    fields, rest = field(raw, 0xd0)
    assert not rest
    details, fields = field(fields, 0x81)
    ids, fields = field(fields, 0x82)
    assert len(details) == 3 and details[1:] == command and ids == devices
    response = tlv(0x81, details) + bytes.fromhex('82028281830100')
    return fields, bytes.fromhex('80140000') + bytes([len(response)]) + response


def send_script(send, commands, *, counter=1, disabled=False):
    """Submit an Annex C SMS-PP script and verify the proof of receipt if required."""
    from sgp23_sequences import rpm
    field = rpm['field']
    spi = SPI.parse(bytes.fromhex('1221'))
    keys = OtaKeyset('implicit', 0, b'', 'triple_des_cbc2', 1, bytes.fromhex('112233445566778899aabbccddeeff10'),
                     cntr=counter)
    codec = OtaDialectSms()
    # Annex C MTD_SEND_SMS_PP. pySim's encode_cmd rejects multi-SMS scripts.
    # Sign the complete command packet before splitting it into SMS fragments.
    script = encode_expanded_cmd(commands)
    header = bytes.fromhex('1512210015') + TAR + counter.to_bytes(5, 'big') + bytes(1)
    prefix = (len(header) + 8 + len(script)).to_bytes(2, 'big') + header
    packet = prefix + keys.auth.sign(prefix + script) + script
    *fragments, last = envelopes(packet, counter)
    for part in fragments:
        assert send(part) == b''
    notice = send(last, None)
    if disabled and notice[-2] != 0x91:
        # §4.2.2.2.1/08 and §5.2.7.2.1 permit rejection without a proof of receipt.
        assert len(notice) == 2 and (notice == bytes.fromhex('9000') or 0x60 <= notice[0] <= 0x6f)
        return
    fields, response = fetch(send, notice, bytes.fromhex('1300'), bytes.fromhex('8183'))
    if fields[0] == 0x86:
        _, fields = field(fields, 0x86)
    tpdu, rest = field(fields, 0x8b)
    assert not rest
    receipt, result = codec.decode_resp(keys, spi, SMS_SUBMIT.from_bytes(tpdu).tp_ud, remote_format='expanded')
    assert receipt.tar == TAR
    if disabled:
        assert int(receipt.response_status) in (6, 9)
        assert send(response) == b''
        return
    assert int(receipt.response_status) == 0 and int.from_bytes(receipt.cntr, 'big') == counter
    assert result.number_of_commands == len(commands), result
    return receipt, result, response


def update(send, fields, status=0x9000, *, counter=1, alert=None, disabled=False):
    from sgp23_sequences import rpm
    tlv = rpm['tlv']
    request = tlv(0xbf2a, fields)
    commands = [INSTALL]
    for i, start in enumerate(range(0, len(request), 255)):
        part = request[start:start+255]
        p1 = 0x90 if start + len(part) == len(request) else 0x10
        commands.append(bytes([0x80, 0xe2, p1, i, len(part)]) + part)
    reply = send_script(send, commands, counter=counter, disabled=disabled)
    if disabled:
        return
    receipt, result, response = reply
    actual = int(result.last_status_word, 16)
    assert (actual == status if status is not None else 0x6000 <= actual < 0x7000), result
    expected = tlv(0x80, bytes([len(commands)])) + tlv(0x23, bytes.fromhex('009000'))
    expected += tlv(0x23, actual.to_bytes(2, 'big'))
    assert receipt.secured_data == tlv(0xab, expected), receipt.secured_data.hex()
    if alert is not None:
        fields, response = fetch(send, send(response, None), bytes.fromhex('010a'), bytes.fromhex('8182'))
        expected = tlv(0xaf, ISDR) + tlv(0xbb, tlv(0xbf4a, tlv(0xa0, tlv(0x5c, alert))))
        assert fields == expected, fields.hex()
    assert send(response) == b''


def optional_metadata(family, number, args):
    from sgp23_sequences import DP1, DP2, rpm
    from sgp23_rpm_metadata import OWNER, TAGS as RPM_TAGS

    if family == 5:
        manager = dict(managingDpOid=rpm['manager_oid'](args.lab), rpmType=(bytes([0xf0]), 4), tagList=RPM_TAGS)
        initial = dict(managingDpList=[manager], profileOwnerOid=OWNER)
        updated = dict(managingDpList=[], profileOwnerOid=OWNER)
        return 'rpmConfiguration', bytes([0xba]), initial, updated
    if family == 6:
        return 'hriServerAddress', bytes([0x9b]), 'testhriserver1.example.com', 'testhriserver3.example.com'
    if family == 7:
        initial = dict(pcmpAddress='testpcmp1.example.com', triggerLprOnEnableProfile=None)
        return 'lprConfiguration', bytes([0xbc]), initial, dict(pcmpAddress='testpcmp3.example.com')
    initial = ('requestToDp', dict(smdpAddressForDc=DP1, eidRequired=None))
    updated = ('requestToDp', dict(smdpAddressForDc=DP2))
    if number == 4:
        initial = ('usingStoredAc', dict(activationCodeForDc=f'1${DP1}$04386-AGYFT-A74Y8-3F815', deleteOldProfile=None))
    if number == 3:
        code = f'1${DP1}$04386-AGYFT-A74Y8-3F816${rpm["manager_oid"](args.lab)}'
        updated = ('usingStoredAc', dict(activationCodeForDc=code))
    return 'deviceChangeConfiguration', bytes.fromhex('bf20'), initial, updated


def run_case(send, family, number, expected, icons):
    from sgp23_sequences import rpm, switch

    def command(**fields):
        return rpm['field'](asn1_v3.encode('UpdateMetadataRequest', fields), 0xbf2a)[0]

    names = dict(serviceProviderName='SP Name 2', profileName='Operational Profile Name 2')
    if family == 3:
        update(send, VENDOR2 if number == 1 else command(tagsForDeletion=bytes.fromhex('bf22')),
               alert=bytes.fromhex('bf22'))
        return VENDOR2 if number == 1 else b''
    if family == 4:
        if number == 1:
            expected['notificationConfigurationInfo'] = [
                {'profileManagementOperation': (bytes([0x10]), 4), 'notificationAddress': switch['addresses'][1]}]
            fields = command(notificationConfigurationInfo=expected['notificationConfigurationInfo'])
        else:
            fields = command(tagsForDeletion=bytes([0xb6]))
        update(send, fields, alert=bytes([0xb6]))
    elif number in (1, 8):
        ppr2 = (bytes([0x20]), 3)
        update(send, command(profilePolicyRules=ppr2), disabled=number == 8)
        if number == 1:
            expected['profilePolicyRules'] = ppr2
    elif number in (2, 7):
        jpeg = icons / 'ICON_JPG.jpg' if icons else Path(__file__).resolve().parents[1] / 'fixtures/rsp/metadata.jpg'
        icon = dict(iconType=0, icon=jpeg.read_bytes())
        if number == 2:
            changes = dict(icon, profilePolicyRules=(bytes([0x40]), 2))
            update(send, command(**changes))
            expected.update(changes)
        else:
            update(send, command(**names, **icon, profilePolicyRules=(bytes([0xc0]), 2)), 0x6a81)
    elif number in (3, 5, 6):
        if number == 6:
            update(send, command(serviceProviderName='', profileName='', tagsForDeletion=bytes([0x99])))
        tags = bytes.fromhex('939499' if number == 5 else '99')
        update(send, command(**names, tagsForDeletion=tags), counter=2 if number == 6 else 1)
        expected.update(names)
        del expected['profilePolicyRules']
        if number == 5:
            del expected['icon'], expected['iconType']
    elif number == 9:
        update(send, command(), None)
    elif number == 12:
        enterprise = dict(enterpriseOid='2.888.99', enterpriseName='Enterprise Name 1')
        update(send, command(serviceProviderName='SP Name 2', enterpriseConfiguration=enterprise), 0x6985)
    elif number == 13:
        update(send, command(tagsForDeletion=bytes([0x91])), 0x6a80)
    else:
        raise ValueError(number)
    return b''


def execute(args, mode, sequence, work):
    from sgp23_sequences import change_profile, info, linux, release, rpm, switch
    assert sequence in checks(mode)
    family, number = CASES[sequence]
    db, rat = work / 'vesta.redb', work / 'rat.der'
    rat.write_bytes(asn1_v3.encode('GetRatResponse', info['default_rat']()))
    subprocess.run(init_command(args.vesta, db, linux['EID'], '--rat', rat), check=True)
    iccid, address = switch['iccids'][0], switch['addresses'][0]
    expected = dict(serviceProviderName='SP Name 1', profileName='Operational Profile Name 1',
                    iconType=1, icon=profile_icon(args.icons, 1), profilePolicyRules=(bytes([0x60]), 3))
    if family == 8:
        del expected['profilePolicyRules']
    optional = optional_metadata(family, number, args) if family >= 5 else None
    if optional:
        key, tag, initial, updated = optional
        expected[key] = initial
    order = dict(expected, iccid=iccid, profileOwner={'mccMnc': bytes.fromhex('92f918')})
    if family == 4:
        order['notificationConfigurationInfo'] = [
            {'profileManagementOperation': (bytes([0xf0]), 4), 'notificationAddress': address}]
    tlv, field = rpm['tlv'], rpm['field']
    query = asn1_v3.encode('ProfileInfoListRequest', {'searchCriteria': ('iccid', iccid), 'tagList': TAGS})

    def verify_profile(store, profile, extension):
        fields = field(asn1_v3.encode('ProfileInfo', profile), 0xe3)[0] + extension
        assert store(query) == tlv(0xbf2d, tlv(0xa0, tlv(0xe3, fields)))

    metadata = asn1_v3.encode('StoreMetadataRequest', order)
    if family == 3:
        metadata = tlv(0xbf25, field(metadata, 0xbf25)[0] + VENDOR1)
    with release['reader'](args.vesta, db, args.lab, linux, address=address) as send:
        initialize(None, send, reset=False, terminal_capability=0x87 if family == 7 else 7)
        store = rpm['select_isdr'](send)
        switch['install_order'](store, 1, args.lab / 'smdpp-data/certs', args.lab / 'identity',
                                linux['EID'], address, metadata)
        initial = expected.copy()
        if family == 4:
            initial['notificationConfigurationInfo'] = order['notificationConfigurationInfo']
        verify_profile(store, initial, VENDOR1 if family == 3 else b'')
        if number != 8:
            change_profile(send, store, 'sep', 'enable', iccid)
    with release['reader'](args.vesta, db, args.lab, linux, address=address) as send:
        if family == 1:
            initialize(None, send, reset=False)
        else:
            initialize(None, send, PROFILE_STATE_CHANGE + bytes.fromhex('3800'), reset=False, terminal_capability=0x17)
        if optional:
            if number % 2:
                changes = {key: updated}
                expected.update(changes)
            else:
                changes = {'tagsForDeletion': tag}
                del expected[key]
            fields = field(asn1_v3.encode('UpdateMetadataRequest', changes), 0xbf2a)[0]
            update(send, fields, alert=tag)
            extension = b''
        else:
            extension = run_case(send, family, number, expected, args.icons)
        store = rpm['select_isdr'](send)
        verify_profile(store, expected, extension)
