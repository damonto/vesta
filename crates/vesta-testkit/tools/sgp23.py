"""Common SGP.23-1 LPAd initialization over PC/SC."""
from sgp23_fixtures import profile_icon, sample_png

from osmocom.tlv import bertlv_encode_len, bertlv_parse_one_rawtag, comprehensiontlv_parse_one
from smartcard.scard import SCARD_RESET_CARD


TERMINAL_PROFILE = bytes.fromhex('ffffffff7f9d00dfbf00001fe2000000c7eb0000000168005000000000000200')
PROFILE_STATE_CHANGE = bytes.fromhex(
    'ff ff ff ff ff ff 1f ff ff 03 02 ff ff 9f ff ef df ff 0f ff 0f ff ff 0f ff 03 00 3f 7f ff 03 ff ff 20')


def proactive_response(response):
    assert len(response) >= 2 and response[-2] == 0x91, response.hex()
    return response[:-2], response[-1]


def fetch_refresh(terminal, le, qualifier):
    command = terminal(bytes([0x80, 0x12, 0, 0, le]))
    assert len(command) == (le or 256), command.hex()
    tag, length, fields, rest = bertlv_parse_one_rawtag(command)
    assert tag == 0xd0 and length == len(fields) and not rest, command.hex()
    assert command == bytes([tag]) + bertlv_encode_len(length) + fields, command.hex()
    objects = []
    while fields:
        tag, length, value, rest = comprehensiontlv_parse_one(fields)
        end = len(fields) - len(rest)
        tag_size = 3 if fields[0] == 0x7f else 1
        assert len(value) == length and fields[tag_size:end] == bertlv_encode_len(length) + value, command.hex()
        if not objects:
            # TERMINAL RESPONSE echoes the original Command Details, including its CR flag (§6.8.1).
            encoded_details = fields[:end]
        objects.append((tag['tag'], value))
        fields = rest
    assert len(objects) >= 2, command.hex()
    details_tag, details = objects[0]
    assert details_tag == 1 and len(details) == 3 and 1 <= details[0] <= 254
    assert details[1:] == bytes([1, qualifier]) and objects[1] == (2, bytes([0x81, 0x82])), command.hex()
    # ETSI TS 102 223 §6.6.13. Application-specific data is only for Application Update.
    optional_order = (0x12, 0x2f, 0x05, 0x1e, 0x50, 0x68, 0x3a)
    tags = [tag for tag, _ in objects[2:]]
    assert tags == [tag for tag in optional_order if tag in tags], command.hex()
    assert 0x50 not in tags or 0x05 in tags, command.hex()
    return encoded_details


def terminal_profile(send, profile):
    send(bytes([0x80, 0x10, 0, 0, len(profile)]) + profile)


def initialize(connection, send, profile=TERMINAL_PROFILE, *, reset=True, terminal_capability=7):
    if reset:
        connection.reconnect(disposition=SCARD_RESET_CARD)
        assert connection.getATR()
    fcp = send(bytes.fromhex('00a40004023f0000'))
    tag, _, _, rest = bertlv_parse_one_rawtag(fcp)
    assert tag == 0x62 and not rest
    send(bytes.fromhex('80aa000007a90581008301') + bytes([terminal_capability]))
    terminal_profile(send, profile)


def make_operational_package(number, wire_iccid, imsi, *, header_iccid=None):
    """Encode the SGP.23-1 v3.1.3 Annex E operational Profiles 1–4, 9 and 10."""
    from pySim.esim import saip

    if number not in (1, 2, 3, 4, 9, 10):
        raise ValueError(f'unsupported Annex E operational Profile {number}')
    octets = bytes.fromhex
    usim = octets('a0000000871002ff33ff018900000100')
    nai = number == 10
    adf = octets('a000000087100bff33ff018900000100') if nai else usim
    services = {'usim': None, 'milenage': None}
    if nai:
        services.update({'get-identity': None, 'profile-a-x25519': None})
    ust = {9: '0a2e178ce73204000000000000', 10: '0a2e178ce7320400000000000000001882'}
    mf_template = '2.23.143.1.2.1'
    usim_template = '2.23.143.1.2.4.2' if nai else '2.23.143.1.2.4'

    def mandated(identifier):
        return {'identification': identifier, 'mandated': None}

    def descriptor(**fields):
        return ('fileDescriptor', {name: octets(value) for name, value in fields.items()})

    def content(value):
        return ('fillFileContent', value)

    # Each record has 37 bytes. Annex E leaves the rest of each record erased.
    rules = (
        '8001019000800102a406830101950108800158a40683010a950108',
        '800101a40683010195010880015aa40683010a950108',
        '80015ba40683010a950108',
        '800101900080015a9700',
        '800103a406830101950108800158a40683010a950108',
        '800111a40683010195010880014aa40683010a950108',
        '800103a406830101950108800158a40683010a950108840132a406830101950108',
        '800101a406830101950108800102a406830181950108800158a40683010a950108',
        '800101900080011aa406830101950108800140a40683010a950108',
        '800101900080015aa40683010a950108',
        '8001019000800118a40683010a9501088001429700',
        '800101a40683010195010880015a9700',
        '800113a406830101950108800148a40683010a950108',
        '80015ea40683010a950108',
        '8001019000800102a010a406830101950108a406830102950108800158a40683010a950108',
    )
    arr = [descriptor(fileDescriptor='42210025', lcsi='05', efFileSize='022b')]
    for index, rule in enumerate(map(octets, rules)):
        arr.append(content(rule))
        if index + 1 < len(rules):
            arr.append(('fillFileOffset', 37 - len(rule)))
    elements = [
        ('header', {'major-version': 3 if nai else 2, 'minor-version': 1 if nai else 3, 'profileType': 'GSMA Profile Package',
                    'iccid': bytes((b >> 4) | ((b & 15) << 4) for b in (wire_iccid if header_iccid is None else header_iccid)),
                    'eUICC-Mandatory-services': services,
                    'eUICC-Mandatory-GFSTEList': [mf_template, usim_template]}),
        ('mf', {'mf-header': mandated(1), 'templateID': mf_template,
                'mf': [descriptor(pinStatusTemplateDO='01020a')],
                'ef-pl': [descriptor(securityAttributesReferenced='0f')],
                'ef-iccid': [content(wire_iccid)],
                'ef-dir': [descriptor(fileDescriptor='42210026', efFileSize='98'),
                           content(octets('61184f10') + usim + octets('50045553494d'))],
                'ef-arr': arr}),
        ('pukCodes', {'puk-Header': mandated(2), 'pukCodes': [
            {'keyReference': 1, 'pukValue': b'00000000', 'maxNumOfAttemps-retryNumLeft': 0x99},
            {'keyReference': 2, 'pukValue': b'12345678'},
            {'keyReference': 0x81, 'pukValue': b'92945678', 'maxNumOfAttemps-retryNumLeft': 0x88}]}),
        ('pinCodes', {'pin-Header': mandated(3), 'pinCodes': ('pinconfig', [
            {'keyReference': 1, 'pinValue': octets('32343638ffffffff' if number == 9 else '31323334ffffffff'),
             'pinAttributes': 7 if number == 9 else 6,
             'unblockingPINReference': 1},
            {'keyReference': 2, 'pinValue': octets('30303030ffffffff'), 'unblockingPINReference': 2},
            {'keyReference': 10, 'pinValue': octets('35363738ffffffff'), 'pinAttributes': 1}])}),
        ('usim', {'usim-header': mandated(4), 'templateID': usim_template,
                  'adf-usim': [descriptor(fileID='7ff1', dfName=adf.hex(), pinStatusTemplateDO='01810a')],
                  'ef-imsi': [('doNotCreate', None)] if nai else [content(imsi)], 'ef-arr': [descriptor(linkPath='2f06')],
                  'ef-ust': [content(octets(ust.get(number, '0a2e148ce73204000000000000')))],
                  'ef-spn': [content(octets('0247534d41206555494343ffffffffffff'))],
                  'ef-est': [content(bytes(1))], 'ef-acc': [content(octets('0040'))],
                  'ef-ecc': [content(octets('19f1ff01'))]}),
        ('pinCodes', {'pin-Header': mandated(5), 'pinCodes': ('pinconfig', [
            {'keyReference': 0x81, 'pinValue': octets('39323338ffffffff'), 'unblockingPINReference': 0x81,
             'pinAttributes': 1, 'maxNumOfAttemps-retryNumLeft': 0x22}])}),
        ('akaParameter', {'aka-header': mandated(6), 'algoConfiguration': ('algoParameter', {
            'algorithmID': 1, 'algorithmOptions': bytes([1]), 'key': bytes(range(16)),
            'opc': bytes(range(1, 16)) + bytes(1), 'authCounterMax': octets('010203')})}),
    ]
    if number == 9:
        after_usim = next(i for i, (kind, _) in enumerate(elements) if kind == 'usim') + 1
        elements.insert(after_usim, ('opt-usim', {
            'optusim-header': mandated(15), 'templateID': '2.23.143.1.2.5',
            'ef-gid1': [descriptor(efFileSize='04'), content(octets('47534d41'))],
            'ef-gid2': [descriptor(efFileSize='04'), content(octets('525350ff'))],
        }))
    if nai:
        before_aka = next(i for i, (kind, _) in enumerate(elements) if kind == 'akaParameter')
        elements[before_aka:before_aka] = [
            ('df-5gs', {'df-5gs-header': mandated(556), 'templateID': '2.23.143.1.2.13.3',
                        'df-df-5gs': [descriptor(pinStatusTemplateDO='01810a')],
                        'ef-supinai': [descriptor(lcsi='05', efFileSize='18'), content(b'\x80\x11testuser@gsma.org')],
                        'ef-routing-indicator': []}),
            ('df-saip', {'df-saip-header': mandated(261), 'templateID': '2.23.143.1.2.14',
                         'df-df-saip': [descriptor(lcsi='05', pinStatusTemplateDO='01810a')],
                         'ef-suci-calc-info-usim': [('fileDescriptor', {
                             'lcsi': octets('05'), 'efFileSize': octets('04'),
                             'proprietaryEFInfo': {'specialFileInformation': octets('40')}}),
                             content(octets('a0020100'))]}),
        ]
    common_key = '112233445566778899aabbccddeeff10'
    mno_keys = (('66778899aabbccdd1122334455eeff10', common_key, '99aabbccddeeff101122334455667788')
                if number in (1, 10) else (common_key,) * 3)
    for identifier, aid, privileges, c9, tar, keys in (
        (7, 'a000000151000000', '82dc00', '810280008201f08701f0', 'b20100', mno_keys),
        (8, 'a00000055910100102736456616c7565', '808000', '810280008201f0', '6c7565',
         ('11223344556677881122334455667788',) * 3),
    ):
        instance = {'applicationLoadPackageAID': octets('a0000001515350'), 'classAID': octets('a000000151535041'),
                    'instanceAID': octets(aid), 'applicationPrivileges': octets(privileges),
                    'lifeCycleState': octets('0f'), 'applicationSpecificParametersC9': octets(c9),
                    'applicationParameters': {'uiccToolkitApplicationSpecificParametersField':
                                              octets('0100000100000002011203' + tar + '00')}}
        key_list = [{'keyUsageQualifier': bytes([usage]), 'keyIdentifier': bytes([index]),
                     'keyVersionNumber': bytes([1]), 'keyComponents': [
                         {'keyType': octets('80'), 'keyData': octets(key)}]}
                    for index, (usage, key) in enumerate(zip((0x38, 0x34, 0xc8), keys), start=1)]
        elements.append(('securityDomain', {'sd-Header': mandated(identifier), 'instance': instance, 'keyList': key_list}))
    for index, tar in enumerate(('b00000', 'b00020'), start=1):
        rfm = {'rfm-header': {'identification': 10 + index}, 'instanceAID': octets('a000000559101000') + bytes([index]),
               'tarList': [octets(tar)], 'minimumSecurityLevel': octets('12'),
               'uiccAccessDomain': bytes(1), 'uiccAdminAccessDomain': bytes(1)}
        if index == 2:
            rfm['adfRFMAccess'] = {'adfAID': adf, 'adfAccessDomain': octets('02000100'),
                                   'adfAdminAccessDomain': octets('02000100')}
        elements.append(('rfm', rfm))
    elements.append(('end', {'end-header': mandated(99)}))
    return b''.join(saip.asn1.encode('ProfileElement', element, check_constraints=True) for element in elements)
