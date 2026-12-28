#!/usr/bin/env python3
"""Independent RPM controls. These observations never contribute SGP.23 PASS results."""
import argparse
import hashlib
from pathlib import Path
import tempfile

from pySim.esim.rsp import asn1_v3

from sgp22_rpm import absent_fields, enable_result, multiple, other_port, pending_refresh, reference_profile, reopen, sms
from sgp23_rpm import refresh, signed_command
from sgp23_rpm_metadata import OWNER
import sgp23_rpm_multi as multi
from sgp23_sequences import DP1, MODES, linux, profiles, rpm, switch


def full_ports(args, work, mode):
    with multi.prepared(args, mode, 7, work) as (send, store, occupied, first, second):
        # Fill the only remaining port with a third Operational Profile.
        third = profiles['ICCIDS'][2]
        raw = switch['operational_metadata'](3, third, args.icons)
        data = asn1_v3.decode('StoreMetadataRequest', raw)
        del data['profilePolicyRules']
        manager = dict(managingDpOid=rpm['manager_oid'](args.lab), rpmType=(b'\x80', 1))
        data['rpmConfiguration'] = dict(managingDpList=[manager], pollingAddress=DP1, profileOwnerOid=OWNER)
        switch['install_order'](store, 3, args.lab / 'smdpp-data/certs', args.lab / 'identity',
                                linux['EID'], DP1, asn1_v3.encode('StoreMetadataRequest', data))
        size = signed_command(store, args.lab, ('enable', dict(iccid=third)), enable_result(third, 0), proactive=True)
        store, target = refresh(send, MODES[mode], size, expected_port=other_port(mode, occupied))
        wire = second['iccid']
        signed_command(store, args.lab, ('enable', dict(iccid=wire)), enable_result(wire, 10))
        print(mode, 'full ports, signed Enable 10')
    reopen(args, mode, work, {first['iccid']: occupied, wire: None, third: target})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--vesta', type=Path, required=True)
    parser.add_argument('--lab', type=Path, required=True)
    parser.add_argument('--icons', type=Path)
    args = parser.parse_args()
    if not __debug__:
        parser.error('Python assertions must be enabled')

    def fingerprint():
        with args.vesta.open('rb') as binary:
            return hashlib.file_digest(binary, 'sha256').hexdigest()

    def run(check, *params, **options):
        with tempfile.TemporaryDirectory(prefix='vesta-rpm-') as directory:
            check(args, Path(directory), *params, **options)

    build = fingerprint()
    print('Diagnostic controls only', build)
    run(absent_fields)
    for tags in ('5a', '9f70', None):
        for same_package in (False, True):
            run(pending_refresh, tags=tags, same_package=same_package)
    for mode in MODES:
        run(multiple, mode)
        if mode != 'SEP':
            run(full_ports, mode)
        for enabled in (True, False):
            run(reference_profile, mode, enabled=enabled)
        for pending in (False, True):
            run(sms, mode, pending=pending)
    assert fingerprint() == build


if __name__ == '__main__':
    main()
