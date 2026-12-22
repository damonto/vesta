"""Wrap a Vesta fixture compact CAP and its instances in a mandatory SAIP PE-Application."""
import argparse
from pathlib import Path
from zipfile import ZipFile


def tlv(tag, data):
    size = len(data)
    if size < 128:
        length = bytes([size])
    else:
        encoded = size.to_bytes((size.bit_length() + 7) // 8, 'big')
        length = bytes([0x80 | len(encoded)]) + encoded
    return bytes([tag]) + length + data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('cap', type=Path)
    parser.add_argument('pe', type=Path)
    parser.add_argument('--package-domain', type=bytes.fromhex, help='security domain AID for the load file')
    parser.add_argument('--instance-domain', type=bytes.fromhex, help='security domain AID for installed instances')
    parser.add_argument('--additional-instance', type=bytes.fromhex, action='append', default=[],
                        help='additional instance AID in hexadecimal')
    parser.add_argument('--instance-params', type=bytes.fromhex, action='append',
                        help='application parameters (C9), once per instance in declaration order')
    parser.add_argument('--file-access', type=bytes.fromhex, action='append',
                        help='TS 102 226 EA/81 bytes, once per instance, empty to omit')
    parser.add_argument('--admin-file-access', type=bytes.fromhex, action='append',
                        help='TS 102 226 EA/82 bytes, once per instance, empty to omit')
    parser.add_argument('--mf-read-instance', type=int, action='append', default=[],
                        help='grant MF ALWAYS read access to this zero-based instance index')
    parser.add_argument('--sim-toolkit', type=bytes.fromhex, action='append',
                        help='TS 102 226 EF/CA value for each instance, empty to omit')
    parser.add_argument('--toolkit-priorities', type=bytes.fromhex,
                        help='one nonzero ETSI Toolkit priority byte per instance, in declaration order')
    parser.add_argument('--toolkit-timers', type=bytes.fromhex,
                        help='one maximum timer count per instance, with --toolkit-priorities')
    parser.add_argument('--toolkit-services', type=bytes.fromhex,
                        help='one maximum service identifier count per Toolkit instance')
    parser.add_argument('--toolkit-channels', type=bytes.fromhex,
                        help='one maximum BIP channel count per Toolkit instance')
    parser.add_argument('--toolkit-msl', type=bytes.fromhex, action='append',
                        help='per instance: minimum security level field, empty to omit')
    parser.add_argument('--toolkit-tars', type=bytes.fromhex, action='append',
                        help='per instance: concatenated three-byte target addresses, empty to omit')
    parser.add_argument('--toolkit-menu', type=bytes.fromhex, action='append',
                        help='per instance: max text length followed by position/id pairs, in hexadecimal')
    parser.add_argument('--instance-states', type=bytes.fromhex,
                        help='one GP Life Cycle State byte per instance, in declaration order')
    parser.add_argument('--pe-id', type=int, default=42, choices=range(128))
    parser.add_argument('--process-data', type=bytes.fromhex, action='append', default=[],
                        help='append this raw personalization block to each instance')
    parser.add_argument('--strip-descriptor', action='store_true',
                        help='omit the optional Descriptor component from the load block')
    args = parser.parse_args()
    order = 'Header Directory Import Applet Class Method StaticField ConstantPool Descriptor RefLocation'.split()
    if args.strip_descriptor:
        order.remove('Descriptor')
    with ZipFile(args.cap) as archive:
        header_path, = (name for name in archive.namelist() if name.endswith('/javacard/Header.cap'))
        directory = header_path.removesuffix('Header.cap')
        if f'{directory}Applet.cap' not in archive.namelist():
            order.remove('Applet')
        components = {name: archive.read(f'{directory}{name}.cap') for name in order}
        export_path = f'{directory}Export.cap'
        if export_path in archive.namelist():
            components['Export'] = archive.read(export_path)
        resource_path = f'{directory}StaticResources.capx'
        if resource_path in archive.namelist():
            components['StaticResources'] = archive.read(resource_path)
    block = b''.join(components.values())
    header = components['Header']
    package = header[13:13 + header[12]]
    modules = []
    if 'Applet' in components:
        applets = components['Applet']
        pos = 4
        for _ in range(applets[3]):
            size = applets[pos]
            modules.append(applets[pos + 1:pos + 1 + size])
            pos += 3 + size  # AID length, AID and install_method_offset
        if not modules or pos != len(applets):
            parser.error('invalid Applet component')
    elif header[9] & 4 or args.additional_instance:
        parser.error('an applet installation requires an Applet component')
    package_owner = tlv(0x4f, args.package_domain) if args.package_domain else b''
    load = tlv(0xa1, tlv(0x4f, package) + package_owner + tlv(0xc4, block))
    instances = bytearray()
    assignments = [(module, module + bytes([1])) for module in modules]
    assignments.extend((modules[0], aid) for aid in args.additional_instance)
    if args.instance_states is not None and len(args.instance_states) != len(assignments):
        parser.error('supply one life cycle byte per instance')
    if args.instance_params is not None and len(args.instance_params) != len(assignments):
        parser.error('supply one parameter string per instance')
    if args.sim_toolkit is not None and len(args.sim_toolkit) != len(assignments):
        parser.error('supply one SIM file access and Toolkit parameter string per instance')
    if args.toolkit_priorities is not None and (
            len(args.toolkit_priorities) != len(assignments) or 0 in args.toolkit_priorities):
        parser.error('supply one nonzero Toolkit priority byte per instance')
    if args.toolkit_timers is not None and (args.toolkit_priorities is None
            or len(args.toolkit_timers) != len(assignments) or any(n > 8 for n in args.toolkit_timers)):
        parser.error('supply one timer count (0..8) for each Toolkit instance')
    if args.toolkit_services is not None and (args.toolkit_priorities is None
            or len(args.toolkit_services) != len(assignments) or any(n > 8 for n in args.toolkit_services)):
        parser.error('supply one service identifier count (0..8) for each Toolkit instance')
    if args.toolkit_channels is not None and (args.toolkit_priorities is None
            or len(args.toolkit_channels) != len(assignments) or any(n > 7 for n in args.toolkit_channels)):
        parser.error('supply one BIP channel count (0..7) for each Toolkit instance')
    if args.toolkit_menu is not None and (args.toolkit_priorities is None
            or len(args.toolkit_menu) != len(assignments)
            or any(len(menu) % 2 != 1 or len(menu) > 511 for menu in args.toolkit_menu)):
        parser.error('supply a maximum text length and up to 255 position/id pairs for each Toolkit instance')
    if args.file_access is not None and (len(args.file_access) != len(assignments) or args.mf_read_instance):
        parser.error('supply one file access value per instance and omit --mf-read-instance')
    if args.admin_file_access is not None and len(args.admin_file_access) != len(assignments):
        parser.error('supply one administrative file access value per instance')
    if any(index not in range(len(assignments)) for index in args.mf_read_instance):
        parser.error('invalid MF read instance index')
    for field in (args.toolkit_msl, args.toolkit_tars):
        if field is not None and (args.toolkit_priorities is None or len(field) != len(assignments)
                                  or any(len(value) > 255 for value in field)):
            parser.error('supply one MSL or TAR list per Toolkit instance')
    if args.toolkit_tars and any(len(value) % 3 for value in args.toolkit_tars):
        parser.error('each TAR must contain three bytes')
    for index, (class_aid, aid) in enumerate(assignments):
        app = b''.join(tlv(0x4f, a) for a in [package, class_aid, aid])
        if args.instance_domain:
            app += tlv(0x4f, args.instance_domain)
        app += tlv(0x82, bytes([0]))
        if args.instance_states is not None and args.instance_states[index] != 7:
            app += tlv(0x83, args.instance_states[index:index + 1])
        app += tlv(0xc9, args.instance_params[index] if args.instance_params else b'')
        uicc = b''
        if args.toolkit_priorities is not None:
            timers = args.toolkit_timers[index] if args.toolkit_timers else 0
            menu = args.toolkit_menu[index] if args.toolkit_menu else bytes(1)
            channels = args.toolkit_channels[index] if args.toolkit_channels else 0
            services = args.toolkit_services[index] if args.toolkit_services else 0
            msl = args.toolkit_msl[index] if args.toolkit_msl else b''
            tars = args.toolkit_tars[index] if args.toolkit_tars else b''
            toolkit = (bytes([args.toolkit_priorities[index], timers, menu[0], len(menu) // 2]) + menu[1:]
                       + bytes([channels, len(msl)]) + msl + bytes([len(tars)]) + tars + bytes([services]))
            uicc += tlv(0x80, toolkit)
        if args.file_access and args.file_access[index]:
            uicc += tlv(0x81, args.file_access[index])
        if index in args.mf_read_instance:
            uicc += tlv(0x81, bytes.fromhex('00040200000400'))
        if args.admin_file_access and args.admin_file_access[index]:
            uicc += tlv(0x82, args.admin_file_access[index])
        if args.sim_toolkit and args.sim_toolkit[index]:
            if uicc:
                parser.error('an instance with SIM EF/CA cannot also have UICC EA')
            app += tlv(0xef, tlv(0xca, args.sim_toolkit[index]))
        if uicc:
            app += tlv(0xea, uicc)
        if args.process_data:
            app += tlv(0x30, b''.join(tlv(4, block) for block in args.process_data))
        instances.extend(tlv(0x30, app))
    args.pe.write_bytes(tlv(0xa8, bytes.fromhex('a00580008101') + bytes([args.pe_id]) + load + (tlv(0xa2, instances) if instances else b'')))


if __name__ == '__main__':
    main()
