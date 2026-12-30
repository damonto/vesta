"""Single-port switching and rule authorization through the software reader."""
from pathlib import Path
import runpy
import subprocess

from pySim.esim.rsp import asn1_v3
from sgp23_lists import assert_profiles
from sgp23 import initialize, profile_icon
from sgp23_reset import Connection

from lab_card import init_command

switches = runpy.run_path(str(Path(__file__).with_name('check-switch-errors.py')))
ADDITIONAL = '4.2.27.2.1/02'
FORBIDDEN = '5.2.2.2.1/01'
DURING_AUTH = '5.2.3.2.1/01'
SWITCHES = {f'4.2.{section}.2.{family}/{n:02}': (section == 21, family, n)
            for section in (21, 22) for family in range(1, 5) for n in range(1, 7)}


BUSY = {f'4.2.{section}.2.{family}/{n:02}': (section, case, n == 8)
        for section in (21, 22) for family, case in ((2, 3), (4, 4)) for n in (7, 8)}
BUSY.update({f'4.2.21.2.{family}/{n:02}': (21, case, n == 2)
             for family, case in ((5, 4), (7, 3)) for n in (1, 2)})


def checks(mode):
    if mode == 'SEP':
        yield from BUSY
        yield from SWITCHES
        yield from (ADDITIONAL, FORBIDDEN, DURING_AUTH)


def execute(args, mode, sequence, work):
    from sgp23_sequences import DP1, change_profile, info, linux, release, rpm, switch
    assert mode == 'SEP'
    rat = work / 'rat.der'
    if sequence == ADDITIONAL:
        rat.write_bytes(switches['POLICY']['additional_rat']())
    else:
        rat.write_bytes(asn1_v3.encode('GetRatResponse', info['default_rat']()))
    db = work / 'vesta.redb'
    subprocess.run(init_command(args.vesta, db, linux['EID'], '--rat', rat), check=True)
    with release['reader'](args.vesta, db, args.lab, linux, address=DP1) as send:
        connection = Connection(send)
        initialize(connection, send)
        store = rpm['select_isdr'](send)
        certs, identity = args.lab / 'smdpp-data/certs', args.lab / 'identity'

        def install(number, *, enabled=False, reject=False):
            nonlocal store
            iccid = switches['ICCIDS'][number] if number != 3 else switch['tool']('check-profiles-info.py')['ICCIDS'][2]
            metadata = switch['operational_metadata'](number, iccid, args.icons)
            result = switch['install_order'](store, number, certs, identity, linux['EID'], DP1,
                                             metadata, reject_ppr=reject)
            if reject:
                return
            if enabled:
                store, _ = change_profile(send, store, 'sep', 'enable', iccid)
            return dict(iccid=iccid, isdpAid=result[1], profileState=int(enabled), profileClass=2,
                        serviceProviderName=f'SP Name {number}', profileName=f'Operational Profile Name {number}',
                        iconType=1, icon=profile_icon(args.icons, number))

        def assert_listing(*entries):
            response = store(asn1_v3.encode('ProfileInfoListRequest', {}))
            assert_profiles(asn1_v3.decode('ProfileInfoListResponse', response), entries)

        def ppr1_forbidden():
            data = asn1_v3.decode('EUICCInfo2', store(bytes.fromhex('bf2200')))
            return 1 in info['bits'](data.get('forbiddenProfilePolicyRules', (b'', 0)))

        if sequence == FORBIDDEN:
            assert not ppr1_forbidden()
            first = install(1)
            assert ppr1_forbidden()
            install(4, reject=True)
            assert_listing(first)
            change_profile(send, store, 'sep', 'delete', first['iccid'])
            assert not ppr1_forbidden()
        elif sequence == ADDITIONAL:
            assert store(bytes.fromhex('bf4300')) == rat.read_bytes()
            fourth = install(4)
            assert_listing(fourth)
            change_profile(send, store, 'sep', 'delete', fourth['iccid'])
            assert_listing(install(3))
        elif sequence == DURING_AUTH:
            first = install(1, enabled=True)
            initialize(connection, send)
            store = rpm['select_isdr'](send)

            def query():
                assert store(bytes.fromhex('bf4300')) == rat.read_bytes()
                assert_listing(first)
            switch['prepare_order'](store, certs, identity, DP1, during_auth=query)
        elif sequence in BUSY:
            section, case, refresh = BUSY[sequence]
            first = install(1, enabled=True)
            listed = [first, install(2)] if section == 21 else [first]
            switches['verify_busy']('Enable' if section == 21 else 'Disable', listed, listed[-1],
                                    case, 'iccid' if refresh else 'isdpAid', 1, lambda: (connection, send))
        else:
            enable, family, n = SWITCHES[sequence]
            case = 3 if family <= 2 else 4

            def connect():
                return connection, send
            if family in (1, 3):
                target = install(1, enabled=not enable)
                target['profileState'] = int(enable)
                switches['verify_switch'](case, n, enable, target, connect)
            else:
                code = (n + 1) // 2
                if code == 3:
                    entries = [install(4, enabled=True)]
                    if enable:
                        entries.append(install(1))
                else:
                    entries = [install(1, enabled=enable == (code == 2))]
                kind = 'isdpAid' if n % 2 else 'iccid'
                switches['verify_rejection']('Enable' if enable else 'Disable', code, entries,
                                             entries[-1], case, kind, connect)
