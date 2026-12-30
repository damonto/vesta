#!/usr/bin/env python3
"""Exercise the Go v3 LPAd and verify committed card state after a cold restart."""
import argparse
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

from lab_card import init_command


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--euicc', required=True, type=Path)
    parser.add_argument('--vesta', required=True, type=Path)
    parser.add_argument('--identity', required=True, type=Path)
    parser.add_argument('--test-profile', type=Path, help='prepared TS.48 test profile for MEP checks')
    parser.add_argument('--port', default=3279, type=int)
    args = parser.parse_args()
    harness = runpy.run_path(str(Path(__file__).with_name('check-linux.py')))
    eid = harness['EID']
    root = 'root.ds.example'
    server = 'dp.example'

    def cli(*command, answer=None, check=True):
        return subprocess.run([sys.executable, harness['PCSC'], args.euicc, '--driver', 'ccid',
                               *command], input=answer, stdout=subprocess.PIPE, text=True, check=check)

    def addresses():
        state = json.loads(cli('card', 'info', '--json').stdout)
        assert state['eid'] == eid and not state.get('read_errors'), state
        assert state['highest_svn'] == state['euicc_info1']['highest_svn'] == '3.1.0', state
        configured = state['configured_addresses']
        assert configured['root_smds_address'] == root, configured
        return configured

    def cleared():
        config = addresses()
        assert not config['default_smdp_address'] and 'allowed_ci_key_id' not in config, config

    with tempfile.TemporaryDirectory(prefix='euicc-go-v3-') as temp:
        card = Path(temp) / 'vesta.redb'
        subprocess.run(init_command(args.vesta, card, eid, '--root-ds', root), check=True)
        with harness['mounted'](args, card, args.identity, server):
            cleared()
            config = addresses()
            key_id = config['configured_ci'][0]['key_id']
            cli('card', 'set-default', '--ci-key-id', key_id, server)
            assert json.loads(cli('profile', 'list', '--json').stdout) == []
        with harness['mounted'](args, card, args.identity, server):
            config = addresses()
            assert config['default_smdp_address'] == server and config['allowed_ci_key_id'] == key_id, config
            invalid = cli('card', 'set-default', '--ci-key-id', '00' * 20, 'other.dp.example', check=False)
            assert invalid.returncode and addresses() == config, config
            cli('card', 'clear-default')
            cleared()
            cli('card', 'set-default', '--ci-key-id', key_id, server)
            cli('card', 'reset', '--default-address', answer=f'y\n{eid}\n')
        with harness['mounted'](args, card, args.identity, server):
            cleared()
        if args.test_profile:
            for mode, port in [('a1', '1'), ('a2', None), ('b', '1')]:
                db = Path(temp) / f'mep-{mode}.redb'
                subprocess.run(init_command(args.vesta, db, eid, '--mep-' + mode + '-ports', '3',
                                '--factory-test-profile', args.test_profile), check=True)
                selection = ['--mep', mode]
                if port is not None:
                    selection.extend(['--port', port])
                def profiles():
                    return json.loads(cli(*selection, 'profile', 'list', '--json').stdout)
                with harness['mounted'](args, db, args.identity, server):
                    [before] = profiles()
                    assert before['state'] == 'disabled', before
                    cli(*selection, '--yes', 'profile', 'enable', before['iccid'])
                with harness['mounted'](args, db, args.identity, server):
                    [enabled] = profiles()
                    assert (enabled['state'], enabled['esim_port']) == ('enabled', 1), enabled
                    cli(*selection, '--yes', 'profile', 'disable', before['iccid'])
                    [after] = profiles()
                    assert after['state'] == 'disabled', after
                print(f'Verified MEP-{mode.upper()} profile switching and port after restart.')
    print('Verified SGP.22 v3.1 information, profile listing, configured CI selection, '
          'address changes and memory reset across cold restarts.')


if __name__ == '__main__':
    main()
