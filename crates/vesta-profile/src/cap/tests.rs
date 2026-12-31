use super::descriptors::ClassDescriptor;
use super::*;

fn read_classes(
    input: &[u8],
    minor: u8,
    framework: u8,
    java_lang: Option<u8>,
    extensions: InterfaceImports<'_>,
    owners: &[u16],
    selected: usize,
) -> Result<Classes> {
    select_applet(
        read_class_component(input, minor, framework, java_lang, extensions)?,
        owners,
        selected,
    )
}

fn load_block(mut input: &[u8]) -> &[u8] {
    use crate::required;
    let mut pe = required(&mut input, 0xa8).unwrap();
    required(&mut pe, 0xa0).unwrap();
    let mut load = required(&mut pe, 0xa1).unwrap();
    required(&mut load, 0x4f).unwrap();
    required(&mut load, 0xc4).unwrap()
}

fn component_range(block: &[u8], wanted: u8) -> core::ops::Range<usize> {
    let mut components = block;
    loop {
        let tag = bytes(&mut components, 1).unwrap()[0];
        let n = word(&mut components).unwrap();
        let offset = block.len() - components.len();
        bytes(&mut components, n).unwrap();
        if tag == wanted {
            return offset..offset + n;
        }
    }
}

#[test]
fn stripped_library_only_infers_zero_method_interfaces() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/stripped-marker/base.der"
    ));
    let mut parsed = parse_components(block).unwrap();
    library::link(&parsed, &[]).unwrap();
    let mut export = parsed.standard[10].unwrap().to_vec();
    export[2] = 1; // The only interface starts at 0.
    parsed.standard[10] = Some(&export);
    assert!(matches!(library::link(&parsed, &[]), Err(Error::Encoding)));

    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/ordinary-interface/api.der"
    ));
    let mut parsed = parse_components(block).unwrap();
    parsed.standard[11] = None;
    assert!(matches!(
        library::link(&parsed, &[]),
        Err(Error::Unsupported)
    ));
}

#[test]
fn library_export_component_follows_class_visibility() {
    // Oracle Converter and Verifier 3.0.5, package vesta.hidden:
    // class Hidden { static short two() { return 2; } }
    let block = load_block(include_bytes!(
        "../../tests/fixtures/package-visible-library.der"
    ));
    let (aid, version, library) = PackageCode::link(block, &[]).unwrap();
    assert_eq!(aid, [0xf0, 0x56, 0x45, 0x53, 0x55]);
    assert_eq!(version, [1, 0]);
    assert!(library.modules().is_empty());
    assert!(library.exports().static_exports.is_empty());

    // Making Hidden public requires an Export entry with class token zero.
    let descriptor = component_range(block, 11);
    let mut public = block.to_vec();
    assert_eq!(
        &public[descriptor.start..descriptor.start + 3],
        &[1, 0xff, 0]
    );
    public[descriptor.start + 1..descriptor.start + 3].copy_from_slice(&[0, 1]);
    assert!(matches!(
        PackageCode::link(&public, &[]),
        Err(Error::Encoding)
    ));

    // A present Export component requires at least one public class or interface.
    let mut empty_export = block.to_vec();
    let header = component_range(block, 1);
    let directory = component_range(block, 2);
    empty_export[header.start + 6] |= 2;
    empty_export[directory.start + 18..directory.start + 20].copy_from_slice(&1u16.to_be_bytes());
    empty_export.extend([10, 0, 1, 0]);
    assert!(matches!(
        PackageCode::link(&empty_export, &[]),
        Err(Error::Encoding)
    ));
}

#[test]
fn stripped_descriptor_accepts_original_or_zero_directory_size() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/static-fields-stripped.der"
    ));
    assert!(parse_components(block).unwrap().standard[11].is_none());
    PackageCode::link(block, &[]).unwrap();

    let mut stripped = block.to_vec();
    let directory = component_range(block, 2);
    stripped[directory.start + 20..directory.start + 22].fill(0);
    assert_eq!(
        load_file_module_aids(&stripped),
        load_file_module_aids(block)
    );
    PackageCode::link(&stripped, &[]).unwrap();
}

#[test]
fn stripped_package_verifies_the_entire_body_of_an_unreferenced_overload() {
    for fixture in [
        &include_bytes!("../../../vesta-testkit/fixtures/javacard/static-fields-stripped.der")[..],
        &include_bytes!("../../../vesta-testkit/fixtures/javacard/compact-counter.der")[..],
    ] {
        let block = load_block(fixture);
        let methods = component_range(block, 7);
        let directory = component_range(block, 2);
        // A compact method with two incoming words. It ignores the first and
        // returns the second, which is a short. No new relocation is needed.
        let body = [1, 0x20, 0x1d, 0x78];
        let size = ((methods.len() + body.len()) as u16).to_be_bytes();
        let mut cap = block.to_vec();
        cap[methods.start - 2..methods.start].copy_from_slice(&size);
        cap[directory.start + 12..directory.start + 14].copy_from_slice(&size);
        cap.splice(methods.end..methods.end, body);
        PackageCode::link(&cap, &[]).unwrap();

        // Even without any callers, a reference return cannot consume a short.
        cap[methods.end + body.len() - 1] = 0x77;
        assert!(matches!(PackageCode::link(&cap, &[]), Err(Error::Encoding)));
    }
}

#[test]
fn package_and_applet_must_have_distinct_aids() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/basic-service.der"
    ));
    let parsed = parse_components(block).unwrap();
    let mut package_info = &parsed.standard[1].unwrap()[9..];
    let package = aid(&mut package_info).unwrap();
    assert!(matches!(
        PackageHeader::read(&parsed, &[(package, 1)]),
        Err(Error::Conflict)
    ));
}

#[test]
fn applet_modules_share_their_package_rid() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/basic-service.der"
    ));
    let entries = component_range(block, 3);
    let mut package = block.to_vec();
    let aid_start = entries.start + 2; // count, AID_length, AID
    package[aid_start + 5] ^= 1;
    Package::link(&package).unwrap();
    assert_eq!(
        load_file_module_aids(&package).unwrap()[0],
        package[aid_start..aid_start + 6]
    );
    package[aid_start + 4] ^= 1;
    assert!(matches!(Package::link(&package), Err(Error::Encoding)));
    assert_eq!(load_file_module_aids(&package), Err(Error::Encoding));
}

#[test]
fn class_count_includes_interfaces_without_a_descriptor() {
    let applet = [0, 0x80, 3, 0, 0xff, 0, 0, 0, 0, 0];
    for (interfaces, valid) in [(254, true), (255, false)] {
        let mut data = alloc::vec![0x80; interfaces];
        data.extend(applet);
        assert_eq!(
            read_classes(&data, 1, 0x80, None, Default::default(), &[], 0).is_ok(),
            valid
        );
    }
}

#[test]
fn class_interface_limit_counts_distinct_inherited_interfaces() {
    // Sixteen marker interfaces occupy offsets 0..15. The parent
    // implements the first fifteen, and the child declares one interface.
    let mut data = alloc::vec![0x80; 16];
    data.extend([15, 0x80, 3, 0, 0xff, 0, 7, 0, 0, 0]);
    for interface in 0..15 {
        data.extend([0, interface, 0]);
    }
    data.extend([1, 0, 16, 0, 0xff, 0, 7, 0, 0, 0, 0, 0, 0]);
    let index = data.len() - 2;
    for (interface, valid) in [(14, true), (15, false)] {
        data[index] = interface;
        let result = read_classes(&data, 1, 0x80, None, Default::default(), &[], 0);
        assert_eq!(result.is_ok(), valid);
    }
}

#[test]
fn class_interface_table_includes_indirect_superinterfaces() {
    let mut data = alloc::vec![0x80, 0x81, 0, 0]; // B @1 extends A @0
    let class = data.len();
    data.extend([1, 0x80, 3, 0, 0xff, 0, 7, 0, 0, 0, 0, 1, 0]);
    assert!(matches!(
        read_classes(&data, 1, 0x80, None, Default::default(), &[], 0),
        Err(Error::Encoding)
    ));
    data[class] = 2;
    data.extend([0, 0, 0]);
    read_classes(&data, 1, 0x80, None, Default::default(), &[], 0).unwrap();
}

#[test]
fn class_instance_limit_includes_fields_from_all_ancestors() {
    let parent = [0, 0x80, 3, 253, 0xff, 0, 7, 0, 0, 0];
    let child = [0, 0, 0, 1, 0xff, 0, 7, 0, 0, 0];
    for (cells, valid) in [(1, true), (2, false)] {
        let leaf = [0, 0, 10, cells, 0xff, 0, 7, 0, 0, 0];
        let data = [parent, child, leaf].concat();
        assert_eq!(
            read_classes(&data, 1, 0x80, None, Default::default(), &[], 0).is_ok(),
            valid
        );
    }
}

#[test]
fn empty_virtual_tables_follow_the_immediate_parent_tables() {
    let parent = [0, 0x80, 3, 0, 0xff, 0, 4, 1, 0, 1, 0, 1, 0, 2];
    let child = [0, 0, 0, 0, 0xff, 0, 5, 0, 1, 0];
    for (public, package, valid) in [(5, 1, true), (8, 1, false), (5, 0, false)] {
        let mut child = child;
        child[6] = public;
        child[8] = package;
        let data = [parent.as_slice(), &child].concat();
        let result = read_classes(&data, 1, 0x80, None, Default::default(), &[], 0);
        assert_eq!(result.is_ok(), valid);
    }
}

#[test]
fn compact_class_component_orders_interfaces_before_classes_and_children() {
    let applet = [0, 0x80, 3, 0, 0xff, 0, 0, 0, 0, 0];
    let link = |bytes: &[u8]| read_classes(bytes, 1, 0x80, None, Default::default(), &[], 0);
    // Interface at offset 1 extends the empty interface at offset 0.
    link(&[&[0x80, 0x81, 0, 0][..], &applet].concat()).unwrap();
    // Both records are valid interfaces, but their hierarchy is reversed.
    assert!(matches!(
        link(&[&[0x81, 0, 3, 0x80][..], &applet].concat()),
        Err(Error::Encoding)
    ));
    assert!(matches!(
        link(&[applet.as_slice(), &[0x80]].concat()),
        Err(Error::Encoding)
    ));
}

fn record(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = alloc::vec![tag];
    match value.len() {
        0..=127 => out.push(value.len() as u8),
        128..=255 => out.extend([0x81, value.len() as u8]),
        n => {
            out.push(0x82);
            out.extend(u16::try_from(n).unwrap().to_be_bytes());
        }
    }
    out.extend(value);
    out
}

#[test]
fn applet_package_aids_are_distinct_across_loads_in_either_order() {
    use crate::{application::install, ApduTransport};

    let applet = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/basic-service.der"
    ));
    let library = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/scalar-library.der"
    ));
    let header = component_range(applet, 1);
    let applet_aid = load_file_module_aids(applet).unwrap().remove(0);
    let package_aid = &applet[header.start + 10..header.start + 15];

    // Rename the library to the applet's module AID, including the
    // component size recorded by Directory.
    let mut renamed = library.to_vec();
    let header = component_range(library, 1);
    let directory = component_range(library, 2);
    let size = u16::try_from(header.len() + 1).unwrap().to_be_bytes();
    renamed[directory.start..directory.start + 2].copy_from_slice(&size);
    renamed[header.start - 2..header.start].copy_from_slice(&size);
    renamed[header.start + 9] = applet_aid.len() as u8;
    renamed.splice(
        header.start + 10..header.start + 15,
        applet_aid.iter().copied(),
    );

    let load =
        |aid: &[u8], cap: &[u8]| record(0xa1, &[record(0x4f, aid), record(0xc4, cap)].concat());
    let first = load(package_aid, applet);
    let second = load(&applet_aid, &renamed);
    for pair in [[&first, &second], [&second, &first]] {
        let mut packages = Vec::new();
        let mut instances = Vec::new();
        for (i, record) in pair.into_iter().enumerate() {
            let result = install(
                record,
                true,
                ApduTransport::T0.into(),
                core::iter::empty(),
                &mut packages,
                &mut instances,
                None,
            );
            if i == 0 {
                result.unwrap();
            } else {
                assert!(matches!(result, Err(Error::Conflict)));
            }
        }
        assert_eq!(packages.len(), 1);
    }
}

#[test]
fn consumer_executes_static_call_to_last_of_128_imports() {
    use crate::{application::install, required, ApduTransport};

    let mut chain: &[u8] =
        include_bytes!("../../../vesta-testkit/fixtures/javacard/scalar-library.der");
    let provider = load_block(chain);
    required(&mut chain, 0xa8).unwrap();
    let consumer = load_block(chain);
    let mut client_pe = required(&mut chain, 0xa8).unwrap();
    required(&mut client_pe, 0xa0).unwrap();
    let mut client_load = required(&mut client_pe, 0xa1).unwrap();
    let client_aid = required(&mut client_load, 0x4f).unwrap();

    let mut packages = Vec::new();
    let mut applets = Vec::new();
    let mut load = |aid: &[u8], block: &[u8], instances: &[u8]| {
        let fields = [record(0x4f, aid), record(0xc4, block)].concat();
        let pe = [record(0xa1, &fields).as_slice(), instances].concat();
        install(
            &pe,
            true,
            ApduTransport::T0.into(),
            core::iter::empty(),
            &mut packages,
            &mut applets,
            None,
        )
    };

    // Tokens 0..2 already refer to framework, the original provider, and java.lang.
    let original = &provider[component_range(provider, 1)][10..];
    load(original, provider, &[]).unwrap();
    let mut extra = Vec::new();
    for token in 3..=127 {
        let aid = [0xf1, 0x56, 0x45, 0x53, token];
        let mut library = provider.to_vec();
        let header = component_range(&library, 1);
        library[header.start + 10..header.end].copy_from_slice(&aid);
        if token == 127 {
            // Only this provider adds instead of subtracting.
            let method = component_range(&library, 7);
            let code = &mut library[method];
            let subtract = code
                .windows(4)
                .position(|w| w == [0x1c, 0x1d, 0x43, 0x78])
                .unwrap();
            code[subtract + 2] = 0x41;
        }
        load(&aid, &library, &[]).unwrap();
        extra.extend([0, 1, aid.len() as u8]);
        extra.extend(aid);
    }

    let mut client = consumer.to_vec();
    let pool = component_range(&client, 5);
    let call = client[pool.clone()]
        .windows(4)
        .position(|w| w == [6, 0x81, 0, 0])
        .unwrap();
    client[pool.start + call + 1] = 0xff;
    let imports = component_range(&client, 4);
    let directory = component_range(&client, 2);
    let extend_client = |count, extra: &[u8]| {
        let mut block = client.clone();
        let size = u16::try_from(imports.len() + extra.len())
            .unwrap()
            .to_be_bytes();
        block[directory.start + 6..directory.start + 8].copy_from_slice(&size);
        block[directory.end - 3] = count;
        block[imports.start - 2..imports.start].copy_from_slice(&size);
        block[imports.start] = count;
        block.splice(imports.end..imports.end, extra.iter().copied());
        block
    };
    let valid = extend_client(128, &extra);
    extra.extend([0, 1, 5, 0xf1, 0x56, 0x45, 0x53, 128]);
    assert!(matches!(
        load(client_aid, &extend_client(129, &extra), client_pe),
        Err(Error::Encoding)
    ));
    load(client_aid, &valid, client_pe).unwrap();
    assert_eq!(
        applets[0].process(&[0x81, 0x40, 6, 2, 2], false),
        Ok(alloc::vec![0, 8])
    );
}

#[test]
fn applet_links_with_all_sgp22_table_2_minimum_package_versions() {
    // Table 2 provides versions. AIDs come from the respective export files.
    // Keep framework and java.lang at tokens 0 and 1, as used by echo.der.
    let packages: &[(&str, u8)] = &[
        ("A0000000620101", 6),                   // javacard.framework
        ("A0000000620001", 0),                   // java.lang
        ("A0000000620002", 0),                   // java.io
        ("A0000000620102", 6),                   // javacard.security
        ("A0000000620201", 6),                   // javacardx.crypto
        ("A0000000090005FFFFFFFF8911000000", 2), // uicc.access
        ("A0000000090005FFFFFFFF8913000000", 0), // uicc.system
        ("A0000000090005FFFFFFFF8912000000", 6), // uicc.toolkit
        ("A0000000871005FFFFFFFF8913100000", 0), // uicc.usim.access
        ("A0000000871005FFFFFFFF8913200000", 8), // uicc.usim.toolkit
        ("A00000015100", 6),                     // org.globalplatform
    ];
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/echo.der"
    ));
    let mut components = parse_components(block).unwrap();
    let count = packages.len() as u8;
    let mut imports = alloc::vec![count];
    for &(aid, minor) in packages {
        imports.extend([minor, 1, (aid.len() / 2) as u8]);
        for start in (0..aid.len()).step_by(2) {
            imports.push(u8::from_str_radix(&aid[start..start + 2], 16).unwrap());
        }
    }
    let mut directory = components.standard[2].unwrap().to_vec();
    directory[6..8].copy_from_slice(&(imports.len() as u16).to_be_bytes());
    let import_count = directory.len() - 3;
    directory[import_count] = count;
    components.standard[2] = Some(&directory);
    components.standard[4] = Some(&imports);
    Package::link_against(&components, &[]).unwrap();
}

#[test]
fn an_applet_package_cannot_import_itself() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/basic-service.der"
    ));
    let mut components = parse_components(block).unwrap();
    let header = components.standard[1].unwrap();
    let mut package_info = &header[9..];
    let package = aid(&mut package_info).unwrap();
    let mut imports = components.standard[4].unwrap().to_vec();
    let original_len = usize::from(imports[3]);
    imports[3] = package.len() as u8;
    imports.splice(4..4 + original_len, package.iter().copied());
    let mut directory = components.standard[2].unwrap().to_vec();
    directory[6..8].copy_from_slice(&(imports.len() as u16).to_be_bytes());
    components.standard[2] = Some(&directory);
    components.standard[4] = Some(&imports);
    assert!(matches!(
        Package::link_against(&components, &[]),
        Err(Error::Encoding)
    ));
}

#[test]
fn compact_custom_components_are_ignored_after_directory_validation() {
    // Include a 2.1 applet, a 2.2 library and a 2.3 applet. Their
    // directories have different standard component size tables.
    for profile in [
        include_bytes!("../../../vesta-testkit/fixtures/javacard/echo.der").as_slice(),
        include_bytes!("../../../vesta-testkit/fixtures/javacard/rmi-library.der").as_slice(),
        include_bytes!("../../../vesta-testkit/fixtures/javacard/basic-service.der").as_slice(),
    ] {
        let block = load_block(profile);
        let modules = load_file_module_aids(block).unwrap();
        let (package, version, _) = PackageCode::link(block, &[]).unwrap();
        let mut custom = block.to_vec();
        let directory = component_range(block, 2);
        let entry = [0xfe, 0, 3, 5, 0xf0, 1, 2, 3, 4];
        let size = ((directory.len() + entry.len()) as u16).to_be_bytes();
        custom[directory.start - 2..directory.start].copy_from_slice(&size);
        custom[directory.start + 2..directory.start + 4].copy_from_slice(&size);
        custom[directory.end - 1] = 1;
        custom.splice(directory.end..directory.end, entry);
        // The terminal may omit the off-card component listed in the Directory.
        PackageCode::link(&custom, &[]).unwrap();
        custom.extend_from_slice(&[0xfe, 0, 3, 0xca, 0xfe, 0xff]);
        let (linked, linked_version, _) = PackageCode::link(&custom, &[]).unwrap();
        assert_eq!((linked, linked_version), (package, version));
        assert_eq!(load_file_module_aids(&custom).unwrap(), modules);

        // Wrong size, invalid AID length, reserved or undeclared tag.
        for (offset, value) in [(2, 4), (3, 4), (0, 127), (0, 255)] {
            let mut bad = custom.clone();
            bad[directory.end + offset] = value;
            assert_eq!(load_file_module_aids(&bad), Err(Error::Encoding));
            assert!(matches!(PackageCode::link(&bad, &[]), Err(Error::Encoding)));
        }
    }
}

#[test]
fn stripped_cap_checks_instance_field_width_without_acc_int() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/static-fields-stripped.der"
    ));
    assert!(!Package::link(block).unwrap().scalar_int);
    let methods = component_range(block, 7);
    // The constructor writes the same byte field that process reads.
    let read = block[methods.clone()]
        .windows(2)
        .position(|op| op == [0xae, 0])
        .unwrap();
    let mut different_width = block.to_vec();
    different_width[methods.start + read] = 0xaf;
    assert!(matches!(
        Package::link(&different_width),
        Err(Error::Encoding)
    ));
}

#[test]
fn stripped_instance_field_tokens_are_scoped_to_the_declaring_class() {
    let pool = [[2, 0, 2, 0], [2, 0x81, 3, 0]];
    let narrow = Locations {
        previous: 0,
        deltas: &[1],
    };
    let wide = Locations {
        previous: 0,
        deltas: &[3],
    };
    // getfield_b_this of the applet and getfield_s_w of the imported
    // class both name token 0.
    let methods = [0xae, 0, 0xab, 0, 1];
    assert_eq!(
        stripped_instance_fields(2, (1, 0..0), false, &pool, &methods, narrow, wide),
        Ok(None)
    );
    // An imported int uses two cells only in the declaring class. The
    // applet still has one byte cell and the decoder's int layout marker.
    let methods = [0xae, 0, 0xac, 0, 1];
    assert_eq!(
        stripped_instance_fields(2, (1, 0..0), true, &pool, &methods, narrow, wide),
        Ok(Some(alloc::vec![FieldType::Byte]))
    );
    // Conversely, local int's low cell at index 1 does not reserve the
    // imported class's token 1.
    let pool = [[2, 0, 2, 0], [2, 0x81, 3, 1]];
    let methods = [0xb0, 0, 0xab, 0, 1];
    assert_eq!(
        stripped_instance_fields(2, (2, 0..0), true, &pool, &methods, narrow, wide),
        Ok(Some(alloc::vec![FieldType::Int, FieldType::IntLow]))
    );
}

#[test]
fn stripped_field_opcodes_agree_with_the_class_reference_range() {
    let pool = [[2, 0, 0, 0], [2, 0, 0, 1]];
    let infer = |opcode, index| {
        stripped_instance_fields(
            0,
            (2, 1..2),
            false,
            &pool,
            &[opcode, index],
            Locations {
                previous: 0,
                deltas: &[1],
            },
            Locations {
                previous: 0,
                deltas: &[],
            },
        )
    };
    assert_eq!(
        infer(0xad, 1),
        Ok(Some(alloc::vec![FieldType::Short, FieldType::Object]))
    );
    assert_eq!(infer(0xad, 0), Err(Error::Encoding));
    assert_eq!(infer(0xaf, 1), Err(Error::Encoding));
}

fn append_pool_entry(block: &[u8], entry: [u8; 4]) -> Vec<u8> {
    let pool = component_range(block, 5);
    let directory = component_range(block, 2);
    let size = ((pool.len() + 4) as u16).to_be_bytes();
    let mut extended = block.to_vec();
    extended[pool.start - 2..pool.start].copy_from_slice(&size);
    extended[directory.start + 8..directory.start + 10].copy_from_slice(&size);
    let count = (pool.len() - 2) / 4 + 1;
    extended[pool.start..pool.start + 2].copy_from_slice(&(count as u16).to_be_bytes());
    extended.splice(pool.end..pool.end, entry);
    extended
}

#[test]
fn stripped_client_checks_unused_local_int_field_tokens() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/instance-int-stripped.der"
    ));
    // Class offset 0 declares two consecutive int fields.
    for token in [0, 2] {
        Package::link(&append_pool_entry(block, [2, 0, 0, token])).unwrap();
    }
    for token in [1, 3, 4] {
        assert!(matches!(
            Package::link(&append_pool_entry(block, [2, 0, 0, token])),
            Err(Error::Encoding)
        ));
    }
}

#[test]
fn stripped_client_checks_unused_field_tokens_in_each_declaring_class() {
    let base = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.6.5-v3.der");
    let (prefix, end) = base.split_at(base.len() - 10);
    let library = include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/library-fields/unused-fields-base.der"
    );
    let provider = crate::install(&[prefix, library, end].concat()).unwrap();
    let client = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/library-fields/stripped-client.der"
    ));
    let link = |entry| {
        let block = append_pool_entry(client, entry);
        PackageCode::link(&block, &provider.packages)
    };
    // FieldBase (class 0) declares byte 1, boolean 2 and int 3.
    // UnusedFields (class 1) has a private constructor and a public int 0.
    // The client declares only byte 0.
    for entry in [
        [2, 0x81, 0, 1],
        [2, 0x81, 0, 2],
        [2, 0x81, 1, 0],
        [2, 0, 0, 0],
    ] {
        link(entry).unwrap();
    }
    for entry in [
        [2, 0x81, 0, 4],
        [2, 0x81, 0, 5],
        [2, 0x81, 0, 255],
        [2, 0x81, 1, 1], // low word in UnusedFields
        [2, 0x81, 1, 2], // private field in UnusedFields
        [2, 0x81, 2, 0], // no such class in this provider
        [2, 0, 0, 1],
    ] {
        assert!(matches!(link(entry), Err(Error::Encoding)), "{entry:?}");
    }
}

#[test]
fn stripped_cap_checks_unused_constant_pool_entries() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/static-fields-stripped.der"
    ));
    let pool = component_range(block, 5);
    let imports = block[component_range(block, 4).start];
    let mut extended = append_pool_entry(block, [1, 0x80, 3, 0]);
    Package::link(&extended).unwrap();

    for entry in [
        [1, 0x80, 3, 1],           // Classref padding
        [6, 1, 0, 0],              // internal static reference padding
        [1, 0x80 | imports, 0, 0], // external package index outside Import
        [0, 0, 0, 0],              // undefined constant type
        [3, 0x80, 3, 0x80],        // package-visible virtual in an imported package
    ] {
        extended[pool.end..pool.end + 4].copy_from_slice(&entry);
        assert!(
            matches!(Package::link(&extended), Err(Error::Encoding)),
            "{entry:?}"
        );
    }
}

#[test]
fn debug_component_requires_compact_format_2_2_or_later() {
    let mut block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/echo.der"
    ))
    .to_vec();
    assert_eq!(block[component_range(&block, 1).start + 4], 1);
    block.extend_from_slice(&[12, 0, 1, 0]);
    assert!(matches!(Package::link(&block), Err(Error::Encoding)));
}

#[test]
fn zero_directory_size_requires_an_absent_debug_component() {
    let mut block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/basic-service.der"
    ))
    .to_vec();
    let directory = component_range(&block, 2);
    assert_eq!(&block[directory.start + 22..directory.start + 24], &[0, 0]);
    Package::link(&block).unwrap();
    block.extend([12, 0, 0]);
    assert_eq!(load_file_module_aids(&block), Err(Error::Encoding));
    assert!(matches!(Package::link(&block), Err(Error::Encoding)));
}

#[test]
fn compact_cap_checks_non_remote_package_names() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/basic-service.der"
    ));
    let header = component_range(block, 1);
    let directory = component_range(block, 2);
    assert_eq!(block[header.end - 1], 0);
    let longest_ascii = [b'a'; 255];
    let longest_multibyte = "界".repeat(85);
    for (name, valid) in [
        (b"".as_slice(), true),
        (longest_ascii.as_slice(), true),
        (longest_multibyte.as_bytes(), true),
        (b"vesta/demo", true),
        (b"vesta.demo", false),
        (b"vesta//demo", false),
        (&[0xff], false),
    ] {
        let mut named = block.to_vec();
        let size = ((header.len() + name.len()) as u16).to_be_bytes();
        named[header.start - 2..header.start].copy_from_slice(&size);
        named[directory.start..directory.start + 2].copy_from_slice(&size);
        named[header.end - 1] = name.len() as u8;
        named.splice(header.end..header.end, name.iter().copied());
        let result = Package::link(&named);
        if valid {
            result.unwrap();
        } else {
            assert!(matches!(result, Err(Error::Encoding)));
        }
    }
}

#[test]
fn class_component_remote_signature_pool_requires_a_remote_type() {
    let mut component = alloc::vec![0, 2, 1, 0x10]; // signature ()V
    let applet = [0, 0x80, 3, 0, 0xff, 0, 7, 0, 0, 0];
    component.extend(applet);
    let imports = InterfaceImports {
        rmi: Some(0x81),
        ..Default::default()
    };
    assert!(matches!(
        read_classes(&component, 2, 0x80, None, imports, &[], 0),
        Err(Error::Encoding)
    ));
    component.truncate(4);
    // An interface may extend both Shareable and Remote.
    component.extend([0xe2, 0x80, 2, 0x81, 0, 1, b'I']);
    component.extend(applet);
    let classes = read_classes(&component, 2, 0x80, None, imports, &[], 0).unwrap();
    assert_eq!(classes.remote_names[&4], b"I");
}

#[test]
fn remote_interface_library_accepts_a_class_signature_pool() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/rmi-library.der"
    ));
    let mut components = parse_components(block).unwrap();
    let mut classes = components.standard[6].unwrap().to_vec();
    let mut directory = components.standard[2].unwrap().to_vec();
    let mut descriptor = components.standard[11].unwrap().to_vec();
    let mut exports = components.standard[10].unwrap().to_vec();

    // Insert the (short, short) -> short descriptor before the sole interface.
    classes.splice(0..2, [0, 3, 3, 0x44, 0x40]);
    directory[10..12].copy_from_slice(&(classes.len() as u16).to_be_bytes());
    descriptor[3..5].copy_from_slice(&5u16.to_be_bytes());
    let self_type = descriptor
        .windows(4)
        .position(|ty| ty == [5, 0x60, 0, 0x20])
        .unwrap();
    descriptor[self_type + 3] = 0x50;
    exports[1..3].copy_from_slice(&5u16.to_be_bytes());
    components.standard[2] = Some(&directory);
    components.standard[6] = Some(&classes);
    components.standard[10] = Some(&exports);
    components.standard[11] = Some(&descriptor);
    let (_, _, code) = library::link(&components, &[]).unwrap();
    assert_eq!(code.exports().exported[&0], 5);
    assert_eq!(
        code.exports().remote_interfaces[&5].name.as_ref(),
        b"Counter"
    );
}

#[test]
fn ordinary_interface_keeps_its_context_boundary_after_import() {
    let fixture =
        include_bytes!("../../../vesta-testkit/fixtures/javacard/ordinary-interface/api.der");
    let components = parse_components(load_block(fixture)).unwrap();
    let (aid, _, library) = library::link(&components, &[]).unwrap();
    let mut client = InterfaceTable {
        shareable: 0x8002,
        ..Default::default()
    };
    client
        .import_packages(
            [(0x81, (Shared::from(aid.as_slice()), library.exports()))].into(),
            Default::default(),
        )
        .unwrap();
    assert!(client.methods.contains_key(&(0x8100, 0)));
    assert_eq!(
        client.shareable_destination(0x8100, b"client", library.exports(), &aid),
        None
    );
}

#[test]
fn library_file_views_require_an_explicit_uicc_access_binding() {
    let aid = b"library".as_slice();
    let exporter = InterfaceTable {
        file_view_class: Some(0x8000),
        scalar_fields: Some(crate::jcvm::LibraryFields::new(
            aid,
            alloc::vec![(0, FieldType::Interface(0x8000))],
            alloc::vec![0],
        )),
        ..Default::default()
    };
    let imports = || [(0x81, (Shared::from(aid), &exporter))].into();
    // The provider's slot 0 is java.lang in the client.
    let mut client = InterfaceTable {
        java_lang: Some(0x80),
        file_view_class: Some(0x8200),
        ..Default::default()
    };
    client
        .import_packages(imports(), Default::default())
        .unwrap();
    assert_eq!(client.library_field_components[aid][&0x8000], 0x8200);
    let mut missing = InterfaceTable {
        java_lang: Some(0x80),
        ..Default::default()
    };
    assert!(matches!(
        missing.import_packages(imports(), Default::default()),
        Err(Error::Unsupported)
    ));
    let server = InterfaceTable {
        applet_family: alloc::vec![7],
        file_view_class: Some(0x8000),
        shareable: 0x8102,
        exported: [(0, 2)].into(),
        parents: [(2, alloc::vec![0x8102])].into(),
        ..Default::default()
    };
    let mut client = InterfaceTable {
        shareable: 0x8002,
        ..Default::default()
    };
    client
        .import_packages(
            [(0x81, (Shared::from(aid), &server))].into(),
            Default::default(),
        )
        .unwrap();
    assert_eq!(client.parents[&0x8100], [0x8002]);
}

#[test]
fn library_field_types_follow_the_dependency_aid_across_import_tables() {
    let dependency: Shared<[u8]> = [0xf0, 1, 2, 3, 4].as_slice().into();
    let provider: Shared<[u8]> = [0xf0, 1, 2, 3, 5].as_slice().into();
    let field_refs = Shared::new(crate::jcvm::LibraryClassRefs::default());
    let class = crate::jcvm::LibraryClass {
        fields: alloc::vec![FieldType::Helper(0x8000), FieldType::TypedArray(0x8000)],
        field_refs: Some(field_refs),
        ..Default::default()
    };
    let exporter = InterfaceTable {
        java_lang: Some(0x81),
        library_type_imports: [(0x80, dependency.clone())].into(),
        class_exports: [(0, Shared::new(class))].into(),
        ..Default::default()
    };
    let types = InterfaceTable {
        class_exports: [(0, Shared::default())].into(),
        ..Default::default()
    };
    let mut consumer = InterfaceTable {
        java_lang: Some(0x80),
        ..Default::default()
    };
    consumer
        .import_packages(
            [
                (0x81, (provider.clone(), &exporter)),
                (0x82, (dependency, &types)),
            ]
            .into(),
            Default::default(),
        )
        .unwrap();
    assert!(
        consumer.class_imports[&0x8100].fields
            == [FieldType::Helper(0x8200), FieldType::TypedArray(0x8200)]
    );
    let unavailable = [(0x80, (provider, &exporter))].into();
    assert!(matches!(
        InterfaceTable::default().import_packages(unavailable, Default::default()),
        Err(Error::Unsupported)
    ));
}

#[test]
fn runtime_array_components_use_the_defining_packages_ancestry() {
    let base_aid = b"parent".as_slice();
    let child_aid = b"child".as_slice();
    let parent = InterfaceTable {
        shareable: u16::MAX,
        exported: [(2, 12)].into(),
        parents: [(12, Vec::new())].into(),
        ..Default::default()
    };
    let child = InterfaceTable {
        shareable: u16::MAX,
        exported: [(3, 12)].into(),
        parents: [(12, alloc::vec![0x8002])].into(),
        imported: [(0x8002, (base_aid.into(), 12))].into(),
        class_exports: [(
            4,
            Shared::new(crate::jcvm::LibraryClass {
                lang_parent: 3,
                ..Default::default()
            }),
        )]
        .into(),
        ..Default::default()
    };
    let mut client = InterfaceTable {
        shareable: u16::MAX,
        java_lang: Some(0x81),
        array_components: [
            (0x8302, MethodType::Interface(0x8302)),
            (0x8403, MethodType::Interface(0x8403)),
            (0x8404, MethodType::Helper(0x8404)),
            (0x8103, MethodType::Helper(0x8103)),
        ]
        .into(),
        ..Default::default()
    };
    let packages = [(base_aid, (0x83, &parent)), (child_aid, (0x84, &child))].into();
    let runtime = RuntimeParents::from_packages(&packages, &client);
    client.parents = runtime.interfaces;
    client.helper_parents = runtime.classes;
    assert!(client.component_assignable(0x8403, 0x8302));
    assert!(!client.component_assignable(0x8302, 0x8403));
    assert!(client.component_assignable(0x8404, 0x8103));
    assert!(!client.component_assignable(0x8103, 0x8404));
}

#[test]
fn indirect_type_slots_follow_defining_aids_even_at_the_import_limit() {
    let mut installed = Vec::new();
    for mut fixture in [
        include_bytes!("../../../vesta-testkit/fixtures/javacard/library-external-types/base.der")
            .as_slice(),
        include_bytes!(
            "../../../vesta-testkit/fixtures/javacard/library-exception-classes/base.der"
        )
        .as_slice(),
    ] {
        let mut fields = crate::required(&mut fixture, 0xa8).unwrap();
        crate::required(&mut fields, 0xa0).unwrap();
        crate::application::install(
            fields,
            true,
            crate::ApduTransport::T0.into(),
            core::iter::empty(),
            &mut installed,
            &mut Vec::new(),
            None,
        )
        .unwrap();
    }
    installed.sort_by(|a, b| b.aid.cmp(&a.aid));
    let class = crate::jcvm::LibraryClass {
        fields: alloc::vec![FieldType::TypedArray(0x8000), FieldType::TypedArray(0x8100)],
        field_refs: Some(Shared::default()),
        ..Default::default()
    };
    let bridge = InterfaceTable {
        library_type_imports: [
            (0x80, installed[0].aid.as_slice().into()),
            (0x81, installed[1].aid.as_slice().into()),
        ]
        .into(),
        class_exports: [(0, Shared::new(class))].into(),
        ..Default::default()
    };
    let link = |installed: &[LoadPackage], count| {
        let mut client = InterfaceTable::default();
        client.import_packages(
            [(0x80, (b"bridge".as_slice().into(), &bridge))].into(),
            ImportContext {
                indirect: Some((count, installed)),
                ..Default::default()
            },
        )?;
        Ok(client)
    };
    for _ in 0..2 {
        let client = link(&installed, 126).unwrap();
        assert!(
            client.class_imports[&0x8000].fields
                == [FieldType::TypedArray(0xff00), FieldType::TypedArray(0xfe00)]
        );
        assert_eq!(client.class_imports.len(), 1);
        installed.reverse();
    }
    assert!(matches!(link(&installed, 127), Err(Error::Unsupported)));
    assert!(matches!(link(&installed, 128), Err(Error::Unsupported)));
}

#[test]
fn reexported_interface_translates_the_defining_caps_class_ref() {
    let base_aid: Shared<[u8]> = [0xf0, 1, 2, 3, 4].as_slice().into();
    let definition = (base_aid, 14);
    let exporter = InterfaceTable {
        shareable: 0x8002,
        exported: BTreeMap::from([(0, 19)]),
        imported: BTreeMap::from([(0x8100, definition.clone())]),
        parents: BTreeMap::from([(19, alloc::vec![0x8100, 0x8002])]),
        descriptors: BTreeMap::from([(19, Vec::new())]),
        ..Default::default()
    };
    let mut consumer = InterfaceTable {
        shareable: 0x8302,
        ..Default::default()
    };
    let provider: Shared<[u8]> = [0xf0, 4, 3, 2, 1].as_slice().into();
    let mut interfaces = Vec::new();
    consumer.import_interfaces(
        0x84,
        provider.clone(),
        ImportContext::default(),
        &exporter,
        &BTreeMap::new(),
        &mut interfaces,
    );
    assert!(interfaces[0].methods.is_none());
    assert!(!consumer.parents.contains_key(&0x8400));
    let visible = BTreeMap::from([(definition, 0x8200)]);
    let mut interfaces = Vec::new();
    consumer.import_interfaces(
        0x84,
        provider,
        ImportContext::default(),
        &exporter,
        &visible,
        &mut interfaces,
    );
    assert!(interfaces[0].methods.is_some());
    assert_eq!(consumer.parents[&0x8400], [0x8200, 0x8302]);
}

#[test]
fn library_array_declarations_translate_component_class_refs_between_packages() {
    let iface = 19;
    let remote_types =
        [iface, 0x8006, 0x8100].map(|class| DescriptorType::Reference { array: true, class });
    let exporter = InterfaceTable {
        java_lang: Some(0x81),
        shareable: 0x8002,
        exported: [(0, iface)].into(),
        parents: [(iface, alloc::vec![0x8002])].into(),
        descriptors: [(iface, alloc::vec![remote_types.to_vec()])].into(),
        methods: [(
            (iface, 0),
            MethodSignature {
                invocation: Invocation::Static,
                arguments: [
                    MethodType::Interface(iface),
                    MethodType::TypedArray(iface),
                    MethodType::TypedArray(0x8006),
                ]
                .into(),
                result: Some(MethodType::ObjectArray),
            },
        )]
        .into(),
        ..Default::default()
    };
    let mut consumer = InterfaceTable {
        java_lang: Some(0x82),
        shareable: 0x8302,
        ..Default::default()
    };
    let mut declarations = Vec::new();
    consumer.import_interfaces(
        0x84,
        [0xf0, 1, 2, 3, 4].as_slice().into(),
        ImportContext {
            declarations_only: true,
            ..Default::default()
        },
        &exporter,
        &BTreeMap::new(),
        &mut declarations,
    );
    let translated =
        [0x8400, 0x8306, 0x8200].map(|class| DescriptorType::Reference { array: true, class });
    assert!(declarations[0].methods.as_ref().unwrap()[0] == translated);
    let method = &consumer.methods[&(0x8400, 0)];
    assert!(
        method.arguments.as_ref()
            == [
                MethodType::Interface(0x8400),
                MethodType::TypedArray(0x8400),
                MethodType::TypedArray(0x8306)
            ]
    );
    assert!(method.result == Some(MethodType::ObjectArray));
}

#[test]
fn links_full_u1_applet_count() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/module-count-255.der"
    ));
    let modules = load_file_module_aids(block).unwrap();
    assert_eq!(modules.len(), usize::from(u8::MAX));
    let linked = Package::link_modules(block).unwrap();
    assert!(linked.iter().map(|module| &module.class).eq(&modules));
}

#[test]
fn sibling_modules_require_uniform_multiselection_capability() {
    let mut classes = alloc::vec![0, 0];
    classes.extend([0, 0x80, 3, 0, 0xff, 0, 7, 0, 0, 0]);
    classes.extend([1, 0x80, 3, 0, 0xff, 0, 7, 0, 0, 0, 0x80, 17, 2, 8, 9]);
    assert!(matches!(
        read_classes(&classes, 2, 0x80, None, Default::default(), &[2, 12], 0),
        Err(Error::Encoding)
    ));
    classes.truncate(22);
    classes[12] = 0;
    assert!(read_classes(&classes, 2, 0x80, None, Default::default(), &[2, 12], 1).is_ok());
}

#[test]
fn stripped_sibling_bindings_follow_install_references_in_applet_table_order() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/siblings.der"
    ));
    let mut stripped = parse_components(block).unwrap();
    stripped.standard[11] = None;
    let mut applets = stripped.standard[3].unwrap().to_vec();
    let declared = applet_entries(&applets).unwrap();
    assert_eq!(declared.len(), 2);
    let first_record_length = 1 + declared[0].0.len() + 2;
    applets[1..].rotate_left(first_record_length);
    stripped.standard[3] = Some(&applets);
    let linked = Package::link_against(&stripped, &[]).unwrap();
    let entries = applet_entries(&applets).unwrap();
    for (module, (aid, _)) in linked.iter().zip(&entries) {
        assert_eq!(module.class.as_slice(), *aid);
    }

    // Removing the allocation in one installer must reject the whole CAP.
    let mut methods = stripped.standard[7].unwrap().to_vec();
    let second_install = entries[0].1;
    methods[second_install + 2] = 0;
    stripped.standard[7] = Some(&methods);
    assert!(Package::link_against(&stripped, &[]).is_err());
}

#[test]
fn sibling_modules_check_each_installer_and_reject_duplicate_registry_entries() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/siblings.der"
    ));
    let applet = component_range(block, 3);
    let mut entries = &block[applet.clone()];
    assert_eq!(bytes(&mut entries, 1).unwrap(), [2]);
    let mut declarations = Vec::new();
    for _ in 0..2 {
        let name = aid(&mut entries).unwrap();
        let install = word(&mut entries).unwrap();
        let offset = applet.end - entries.len();
        declarations.push((
            offset - 2 - name.len()..offset - 2,
            offset - 2..offset,
            install,
        ));
    }
    let method = component_range(block, 7);
    for (_, _, install) in &declarations {
        let mut corrupted = block.to_vec();
        let header = if corrupted[method.start + install] & 0x80 == 0 {
            2
        } else {
            4
        };
        corrupted[method.start + install + header] = 0xff;
        assert!(Package::link_modules(&corrupted).is_err());
    }
    let mut duplicate = block.to_vec();
    duplicate.copy_within(declarations[0].0.clone(), declarations[1].0.start);
    assert!(matches!(
        Package::link_modules(&duplicate),
        Err(Error::Conflict)
    ));
    let mut duplicate = block.to_vec();
    duplicate.copy_within(declarations[0].1.clone(), declarations[1].1.start);
    assert!(matches!(
        Package::link_modules(&duplicate),
        Err(Error::Encoding)
    ));
}

#[test]
fn local_interfaces_require_complete_acyclic_ancestry() {
    // CAP 2.3: signature pool count, three interface declarations, then
    // an applet class with no implemented interfaces or method bodies.
    let applet = [
        0, 0x80, 3, 0, 0xff, 0, 7, 1, 0, 0, 0xff, 0xff, 0, 1, 2, 3, 4, 5, 6, 7, 8,
    ];
    let read = |interfaces: &[u8]| {
        let mut body = alloc::vec![0, 0];
        body.extend(interfaces);
        body.extend(applet);
        read_classes(&body, 3, 0x80, Some(0x81), Default::default(), &[], 0)
    };
    // A @2, B @3 extends A, C @6 extends B and transitively A.
    assert!(read(&[0x80, 0x81, 0, 2, 0x82, 0, 3, 0, 2]).is_ok());
    for invalid in [
        &[0x80, 0x81, 0, 2, 0x81, 0, 3][..], // omitted ancestor
        &[0x81, 0, 5, 0x81, 0, 2],           // cycle
        &[0x81, 0, 2],                       // self
        &[0x80, 0x82, 0, 2, 0, 2],           // duplicate
        &[0x81, 0, 5],                       // points at a class
    ] {
        assert!(matches!(read(invalid), Err(Error::Encoding)));
    }
}

#[test]
fn helper_virtual_slots_distinguish_imported_methods_from_local_declarations() {
    let header = [0, 0x81, 0, 0, 0xff, 0, 0, 1, 0, 0];
    let read = |header: &[u8], offsets: &[u8], parent: Option<&ClassInfo>| {
        ClassInfo::read(
            &mut &offsets[..],
            header,
            2,
            1,
            0x80,
            Default::default(),
            parent,
        )
    };
    assert!(read(&header, &[0xff, 0xff], None).is_ok());
    let overrides_equals = read(&header, &[0, 12], None).unwrap();
    let mut child = header;
    child[1..3].copy_from_slice(&2u16.to_be_bytes());
    assert!(matches!(
        read(&child, &[0xff, 0xff], Some(&overrides_equals)),
        Err(Error::Encoding)
    ));
    let mut with_package_method = header;
    with_package_method[9] = 1;
    assert!(matches!(
        read(&with_package_method, &[0xff, 0xff, 0xff, 0xff], None),
        Err(Error::Encoding)
    ));
    let mut new_public_method = header;
    new_public_method[6] = 1;
    assert!(matches!(
        read(&new_public_method, &[0xff, 0xff], None),
        Err(Error::Encoding)
    ));
}

#[test]
fn inherited_interface_slots_agree_on_the_concrete_target_per_receiver() {
    let parents = BTreeMap::from([(2, alloc::vec![]), (3, alloc::vec![2])]);
    let mut table = InterfaceTable::default();
    for (owner, current, adjust) in [(None, 6, 7), (Some(10), 8, 9)] {
        table
            .implementations
            .insert((owner, 2), alloc::vec![current]);
        // current has token 1 in the child, and token 0 in the parent.
        table
            .implementations
            .insert((owner, 3), alloc::vec![adjust, current]);
    }
    table.link_parents(parents.clone()).unwrap();

    // A different valid method index for the same signature cannot
    // substitute for current only in the parent's dispatch table.
    table.implementations.insert((Some(10), 2), alloc::vec![11]);
    assert_eq!(table.link_parents(parents.clone()), Err(Error::Encoding));
    table.implementations.remove(&(Some(10), 2));
    assert_eq!(table.link_parents(parents), Err(Error::Encoding));
}

#[test]
fn applet_subclasses_respect_declaring_classes_and_abstract_methods() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/derived-applet.der"
    ));
    Package::link(block).unwrap();
    let method = component_range(block, 7).start;
    let classes = component_range(block, 6).start;
    let desc = component_range(block, 11).start;
    let pool = component_range(block, 5).start + 2;

    // CounterApplet and DerivedApplet each declare private field token zero.
    // A well-typed reference to the other's slot must still be rejected.
    let mut invalid = block.to_vec();
    assert_eq!(&invalid[method + 94..method + 96], &[0xae, 1]);
    invalid[method + 94..method + 96].copy_from_slice(&[0xaf, 0]);
    assert!(Package::link(&invalid).is_err());

    // Keep the frame balanced but invoke the framework constructor directly.
    let mut invalid = block.to_vec();
    assert_eq!(
        &invalid[method + 82..method + 88],
        &[0x11, 1, 0x23, 0x8c, 0, 8]
    );
    invalid[method + 82..method + 88].copy_from_slice(&[0x10, 0, 0x3b, 0x8c, 0, 9]);
    assert!(Package::link(&invalid).is_err());

    for (at, expected, replacement) in [
        (classes + 40, 92, 77),     // abstract increment as the concrete target
        (desc + 88, 28, 30),        // byte result on an override returning short
        (pool + 4 * 10 + 2, 29, 2), // attempt to allocate CounterApplet
        (pool + 3, 0, 1),           // undeclared slot in the parent's namespace
    ] {
        let mut invalid = block.to_vec();
        assert_eq!(invalid[at], expected);
        invalid[at] = replacement;
        assert!(Package::link(&invalid).is_err(), "byte {at}");
    }
}

#[test]
fn abstract_helper_declarations_require_a_concrete_receiver() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/abstract-helpers.der"
    ));
    Package::link(block).unwrap();
    let descriptors = component_range(block, 11).start;
    let methods = component_range(block, 7).start;
    let pool = component_range(block, 5).start;
    // Converter ordering: BaseAdjustment is class 25, with abstract
    // adjust(short) at Method offset 260. Adding is class 70.
    let class_header = descriptors + 109;
    let declaration = descriptors + 151;
    let body = methods + 260;
    let allocated = pool + 2 + 6 * 4;
    assert_eq!(&block[class_header..class_header + 4], &[0xff, 0x80, 0, 25]);
    assert_eq!(&block[declaration..declaration + 4], &[2, 0x41, 1, 4]);
    assert_eq!(&block[body..body + 2], &[0x40, 0x20]);
    assert_eq!(&block[allocated..allocated + 4], &[1, 0, 70, 0]);
    for (index, replacement) in [
        (class_header + 1, 0x90), // final abstract class
        (class_header + 1, 0),    // abstract method in a concrete class
        (declaration + 1, 0x51),  // final abstract method
        (body, 0),                // missing ACC_ABSTRACT in Method header
        (body + 1, 0x10),         // missing argument slot
        (allocated + 2, 25),      // new BaseAdjustment
    ] {
        let mut invalid = block.to_vec();
        invalid[index] = replacement;
        assert!(Package::link(&invalid).is_err(), "byte {index}");
    }
}

#[test]
fn interface_descriptors_match_abstract_declarations_and_implementations() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/interface.der"
    ));
    Package::link(block).unwrap();
    let range = component_range(block, 11);
    let mut input = &block[range.clone()];
    let count = bytes(&mut input, 1).unwrap()[0];
    let mut declarations = None;
    for _ in 0..count {
        let header = bytes(&mut input, 9).unwrap();
        let n = |a, b| usize::from(u16::from_be_bytes([a, b]));
        bytes(
            &mut input,
            2 * usize::from(header[4]) + 7 * n(header[5], header[6]),
        )
        .unwrap();
        let methods = bytes(&mut input, 12 * n(header[7], header[8])).unwrap();
        if header[1] & 0x40 != 0 && methods.len() >= 24 {
            declarations = Some(range.end - input.len() - methods.len());
            break;
        }
    }
    let start = declarations.expect("fixture interface declares two methods");
    let first = &block[start..start + 12];
    let second = &block[start + 12..start + 24];
    assert_ne!(&first[4..6], &second[4..6]);
    for (offset, value) in [
        (0, second[0]), // duplicate token
        (0, 0x80),      // interface tokens are public
        (1, 0x01),      // must be abstract
        (3, 1),         // abstract declarations have no method body
        (7, 1),         // or bytecodes
    ] {
        let mut invalid = block.to_vec();
        invalid[start + offset] = value;
        assert!(matches!(Package::link(&invalid), Err(Error::Encoding)));
    }
    // Both signatures are valid on their own. Substituting one for the
    // other must fail at the mapping to the concrete virtual method.
    let mut invalid = block.to_vec();
    invalid[start + 4..start + 6].copy_from_slice(&second[4..6]);
    assert!(matches!(Package::link(&invalid), Err(Error::Encoding)));
}

#[test]
fn internal_class_references_check_both_offset_bytes() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/helper-wide.der"
    ));
    let pool = component_range(block, 5);
    for tag in [1, 2, 3] {
        let mut invalid = block.to_vec();
        let entry = invalid[pool.start + 2..pool.end]
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .find(|entry| entry[..3] == [tag, 1, 0x16])
            .unwrap();
        // Class, instance field and virtual method references must all
        // name the applet at 0x0116 for this package to link.
        entry[1] = 0;
        assert!(Package::link(&invalid).is_err(), "constant pool tag {tag}");
    }
}

#[test]
fn uicc_exception_allocation_and_throw_it_both_link() {
    let throw_it = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/uicc-system.der"
    ));
    Package::link(throw_it).unwrap();
    let allocated = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/uicc-exception.der"
    ));
    Package::link(allocated).unwrap();
}

#[test]
fn new_io_exception_subclass_requires_its_own_constructor() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/io-exception.der"
    ));
    Package::link(block).unwrap();
    let methods = component_range(block, 7);
    // LocalIOException() is the final method (two header bytes and five
    // bytecodes). Redirect calls to it to its superclass's constructor.
    let local_init = (methods.len() - 7) as u16;
    assert_eq!(&block[methods.end - 5..methods.end - 3], &[0x18, 0x8c]);
    let [hi, lo] = local_init.to_be_bytes();
    let mut invalid = block.to_vec();
    let pool = &mut invalid[component_range(block, 5)];
    let entries = pool[2..].as_chunks_mut::<4>().0;
    let io_init = [6, 0x81, 0, 0];
    assert!(entries.contains(&io_init));
    *entries.iter_mut().find(|e| **e == [6, 0, hi, lo]).unwrap() = io_init;
    assert!(matches!(Package::link(&invalid), Err(Error::Encoding)));
}

#[test]
fn local_exception_constructor_must_initialize_its_declared_parent() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/helper.der"
    ));
    let class = component_range(block, 6);
    let pool = component_range(block, 5);
    // Counter extends Object and its private constructor calls Object().
    assert_eq!(&block[class.start + 3..class.start + 5], &[0x80, 0]);
    assert_eq!(&block[pool.start + 2..pool.start + 6], &[6, 0x80, 0, 0]);
    for parent in 1..=11 {
        let mut child = block.to_vec();
        child[class.start + 4] = parent;
        assert!(matches!(Package::link(&child), Err(Error::Encoding)));
        child[pool.start + 4] = parent;
        Package::link(&child).unwrap();
    }
}

#[test]
fn framework_exception_subclass_links_with_an_inherited_reason() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/helper-legacy.der"
    ));
    for token in [4, 5, 7, 11, 12, 13, 14, 15] {
        let mut cap = block.to_vec();
        // Change the parent of Counter (class offset 12) from Object.
        let class = &mut cap[component_range(block, 6)];
        assert_eq!(&class[13..15], &[0x81, 0]);
        class[13..15].copy_from_slice(&[0x80, token]);
        class[18] = 3; // Object.equals, getReason, setReason.
        let pool = &mut cap[component_range(block, 5)];
        assert_eq!(&pool[62..66], &[6, 0x81, 0, 0]);
        pool[63..65].copy_from_slice(&[0x80, token]);
        if token == 15 {
            pool[65] = 1;
        } // UserException(short) follows UserException().
          // One extra sconst_0 in Counter() shifts Counter.read and .store.
        pool[29] += 1;
        pool[49] += 1;
        let descriptor = &mut cap[component_range(block, 11)];
        descriptor[69] += 1; // Counter() bytecode count.
        descriptor[77] += 1;
        descriptor[89] += 1;
        descriptor[131] = descriptor[91]; // (short)void from Counter.store.
        let locations = &mut cap[component_range(block, 9)];
        locations[19] += 1; // First relocated wide operand in Counter().
        cap[component_range(block, 2).start + 13] += 1;
        let method = component_range(block, 7).start;
        cap[method - 1] += 1; // Method component size.
        cap[method + 111] = 2; // Constructor max_stack.
        cap.insert(method + 114, 3); // aload_0; sconst_0; invokespecial.

        let package = Package::link(&cap).unwrap();
        assert_eq!(package.helper_fields[&12], [FieldType::Short]);
        assert_eq!(package.interfaces.helper_field_ranges[&12], 1..1);
        assert_eq!(
            package.interfaces.helper_parents[&12],
            u16::from_be_bytes([0x80, token])
        );
        let desc = component_range(&cap, 11);
        cap[desc.start + 131] = 0x24; // Wrongly declared as ()void.
        assert!(matches!(Package::link(&cap), Err(Error::Encoding)));
    }
}

#[test]
fn final_field_writes_require_the_declaring_class() {
    let method = |offset| [0xff, 8, 0, offset, 0, 0, 0, 0, 0, 0, 0, 0];
    let owner_methods = [method(1)];
    let peer_methods = [method(5)];
    let owner = ClassDescriptor {
        flags: 0,
        token: 0xff,
        offset: 0,
        fields: &[[0xff, 0x18, 0, 0, 2, 0, 0], [0, 0x10, 0, 0, 0, 0x80, 4]],
        methods: &owner_methods,
    };
    let peer = ClassDescriptor {
        offset: 12,
        fields: &[],
        methods: &peer_methods,
        ..owner
    };
    let classes = BTreeMap::from([(owner.offset, owner), (peer.offset, peer)]);
    let pool = [[5, 0, 0, 2], [2, 0, 0, 0]];
    let access = MemberAccess::from_descriptors(&classes, &pool, 0, field_imports());
    for index in 0..pool.len() {
        assert_eq!(access.check(1, index, true), Ok(()));
        assert_eq!(access.check(5, index, false), Ok(()));
        assert_eq!(access.check(5, index, true), Err(Error::Encoding));
    }
}

#[test]
fn package_visible_final_array_can_be_read_by_another_class() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/suci-registry.der"
    ));
    let mut cap = block.to_vec();
    let desc = &mut cap[component_range(block, 11)];
    // Move OWNER's descriptor from SuciApplet to Calculator, keeping
    // its static image offset and the two getstatic_a operands intact.
    assert_eq!(desc[0], 2);
    let helper = 1;
    let first_field = |start: usize| start + 9 + usize::from(desc[start + 4]) * 2;
    let helper_fields = first_field(helper);
    assert_eq!(&desc[helper + 5..helper + 7], &[0, 0]);
    let helper_methods = usize::from(u16::from_be_bytes([desc[helper + 7], desc[helper + 8]]));
    let applet = helper_fields + helper_methods * 12;
    let owner = first_field(applet);
    assert_eq!(&desc[owner..owner + 5], &[0xff, 0x1a, 0, 0, 0]);
    desc[owner + 1] = 0x18;
    desc[helper + 6] += 1;
    desc[applet + 6] -= 1;
    desc[helper_fields..owner + 7].rotate_right(7);
    Package::link(&cap).unwrap();
}

#[test]
fn private_helper_members_are_only_accessible_from_their_owner() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/helper.der"
    ));
    Package::link(block).unwrap();

    // Both instructions push the same short and use the same relocation.
    // Only Counter.read() has permission to read Counter.saved directly.
    let mut direct = block.to_vec();
    let code = &mut direct[component_range(block, 7)];
    let read = code.windows(3).position(|i| i == [0x8d, 0, 8]).unwrap();
    code[read..read + 3].copy_from_slice(&[0x7d, 0, 1]);
    assert!(matches!(Package::link(&direct), Err(Error::Encoding)));

    // Counter.read() itself becomes private. Its bytecode and signature
    // remain valid, but the applet no longer has access to the method.
    let mut private = block.to_vec();
    let desc = &mut private[component_range(block, 11)];
    let read = desc.windows(4).position(|d| d == [0xff, 8, 0, 8]).unwrap();
    desc[read + 1] = 0x0a;
    assert!(matches!(Package::link(&private), Err(Error::Encoding)));
}

#[test]
fn overloaded_constructors_check_duplicate_signatures_and_header_arity() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/constructors.der"
    ));
    Package::link(block).unwrap();
    let desc = component_range(block, 11);
    // The single class declares two fields followed by four constructors.
    let methods = desc.start + 10 + 2 * 7;
    let mut duplicate = block.to_vec();
    duplicate.copy_within(
        methods + 2 * 12 + 4..methods + 2 * 12 + 6,
        methods + 3 * 12 + 4,
    );
    assert!(matches!(Package::link(&duplicate), Err(Error::Encoding)));

    let mut arity = block.to_vec();
    let code = component_range(block, 7).start;
    let ctor = u16::from_be_bytes([block[methods + 2], block[methods + 3]]);
    let frame = code + usize::from(ctor) + 1;
    assert_eq!(arity[frame] >> 4, 1);
    arity[frame] += 0x10;
    assert!(Package::link(&arity).is_err());
}

#[test]
fn transient_array_factory_requires_its_declared_return_type() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/reference-graph.der"
    ));
    Package::link(block).unwrap();
    let mut invalid = block.to_vec();
    let pool = component_range(block, 5);
    let factory = invalid[pool.start + 2..pool.end]
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .find(|entry| **entry == [6, 0x80, 8, 14])
        .unwrap();
    // Substitute the byte[] factory while leaving the Object[] signature intact.
    factory[3] = 13;
    assert!(matches!(Package::link(&invalid), Err(Error::Encoding)));
}

#[test]
fn stripped_interface_exports_vm_word_calls_without_guessing_java_types() {
    // The fixture exports short add(short). A converter emits sload/sreturn
    // for byte and boolean as well. The on-card Export retains the token.
    let mut block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/applet-counter.der"
    ))
    .to_vec();
    let descriptor = component_range(&block, 11);
    block.drain(descriptor.start - 3..descriptor.end);
    let (aid, _, package) = PackageCode::link(&block, &[]).unwrap();
    let exporter = package.exports();
    let iface = exporter.exported[&0];
    assert_eq!(exporter.implementations[&(None, iface)].len(), 1);
    assert!(!exporter.descriptors.contains_key(&iface));

    let mut client = InterfaceTable {
        shareable: 0x8002,
        ..Default::default()
    };
    let (imports, _) = client
        .import_packages(
            [(0x82, (aid.as_slice().into(), exporter))].into(),
            Default::default(),
        )
        .unwrap();
    let imported = 0x8200;
    assert!(ImportedInterface::find(&imports, imported)
        .unwrap()
        .methods
        .is_none());
    let signature = &client.methods[&(imported, 0)];
    assert!(signature.arguments.as_ref() == [MethodType::Interface(imported), MethodType::Short]);
    assert!(signature.result == Some(MethodType::Short));
    assert_eq!(
        client.shareable_destination(imported, b"client", exporter, &aid),
        Some(iface)
    );
}

#[test]
fn stripped_references_preserve_local_slots_and_require_types_for_import() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/compact-counter.der"
    ));
    let class = read_class_component(
        &block[component_range(block, 6)],
        1,
        0x81,
        Some(0x80),
        InterfaceImports::default(),
    )
    .unwrap();
    let applet = class.classes.values().find(|c| c.extends_applet).unwrap();
    let &(slot, address) = applet.virtuals.iter().find(|v| v.0 == 8).unwrap();
    for (arguments, result) in [
        (&[MethodType::This][..], Some(MethodType::Object)),
        (&[MethodType::This][..], Some(MethodType::Buffer)),
        (&[MethodType::This, MethodType::Buffer][..], None),
        (&[MethodType::This, MethodType::Object][..], None),
        (
            &[MethodType::This, MethodType::Object, MethodType::Short][..],
            None,
        ),
    ] {
        let entries = [(
            address,
            Entry::Method(MethodSignature {
                invocation: Invocation::Virtual(slot),
                arguments: arguments.into(),
                result,
            }),
        )];
        let mut provider = InterfaceTable {
            shareable: 0x8102,
            implementations: [((None, 0x8102), Vec::new())].into(),
            ..Default::default()
        };
        stripped_interfaces::link(
            (applet, &BTreeMap::new()),
            &class.interface_ids,
            class.parents.clone(),
            Some(&block[component_range(block, 10)]),
            provider.shareable,
            entries.iter(),
            &mut provider,
        )
        .unwrap();
        let iface = provider.exported[&0];
        assert_eq!(provider.implementations[&(None, iface)], [0]);
        let signature = &provider.methods[&(iface, 0)];
        assert!(signature.result == result);
        assert!(signature.arguments[1..] == arguments[1..]);
        assert!(!provider.descriptors.contains_key(&iface));

        let mut client = InterfaceTable {
            shareable: 0x8002,
            ..Default::default()
        };
        let aid = b"test-provider";
        let (imports, _) = client
            .import_packages(
                [(0x82, (aid.as_slice().into(), &provider))].into(),
                Default::default(),
            )
            .unwrap();
        assert!(ImportedInterface::find(&imports, 0x8200)
            .unwrap()
            .methods
            .is_none());
        assert!(!client.methods.contains_key(&(0x8200, 0)));
    }
}

#[test]
fn stripped_helper_interfaces_resolve_slots_per_receiver() {
    // B @1 extends A @0. X implements A and B. Y implements only A,
    // using its second virtual method for the same interface token.
    let mut data = alloc::vec![0x80, 0x81, 0, 0];
    let x = data.len() as u16;
    data.extend([2, 0x81, 0, 0, 0xff, 0, 1, 2, 0, 0, 0, 10, 0, 20]);
    data.extend([0, 0, 1, 1, 0, 1, 2, 1, 2]);
    let y = data.len() as u16;
    data.extend([1, 0x81, 0, 0, 0xff, 0, 1, 2, 0, 0, 0, 30, 0, 40]);
    data.extend([0, 0, 1, 2]);
    data.extend([0, 0x80, 3, 0, 0xff, 0, 7, 0, 0, 0]);
    let classes = read_classes(&data, 1, 0x80, Some(0x81), Default::default(), &[], 0).unwrap();
    let method = |class, slot, result| {
        Entry::Method(MethodSignature {
            invocation: Invocation::HelperVirtual(class, slot),
            arguments: Shared::from([MethodType::Helper(class)]),
            result: Some(result),
        })
    };
    let link = |helpers: &BTreeMap<u16, ClassInfo>, last| {
        let entries = [
            (10, method(x, 1, MethodType::Buffer)),
            (20, method(x, 2, MethodType::Short)),
            (30, method(y, 1, MethodType::Short)),
            (40, last),
        ];
        let mut table = InterfaceTable::default();
        stripped_interfaces::link(
            (&classes.applet, helpers),
            &classes.interface_ids,
            classes.parents.clone(),
            None,
            0x8002,
            entries.iter(),
            &mut table,
        )?;
        Ok::<_, Error>(table)
    };
    let valid = method(y, 2, MethodType::Buffer);
    let mut helpers = classes.helpers;
    let table = link(&helpers, valid.clone()).unwrap();
    assert_eq!(table.implementations[&(Some(x), 0)], [0]);
    assert_eq!(table.implementations[&(Some(x), 1)], [0, 1]);
    assert_eq!(table.implementations[&(Some(y), 0)], [3]);
    assert!(table.methods[&(0, 0)].result == Some(MethodType::Buffer));
    assert!(table.exported.is_empty() && table.descriptors.is_empty());
    assert_eq!(
        link(&helpers, method(y, 2, MethodType::Short)).err(),
        Some(Error::Encoding)
    );
    assert_eq!(
        link(&helpers, method(x, 2, MethodType::Buffer)).err(),
        Some(Error::Unsupported)
    );
    let mut extra_arg = valid.clone();
    let Entry::Method(sig) = &mut extra_arg else {
        unreachable!()
    };
    sig.arguments = Shared::from([MethodType::Helper(y), MethodType::Short]);
    assert_eq!(link(&helpers, extra_arg).err(), Some(Error::Encoding));

    for (owner, interface, slots) in [
        (x, 1, alloc::vec![2]), // B omits the method inherited from A on X.
        (y, 0, Vec::new()),     // Y omits a method of A.
    ] {
        let declared = &mut helpers.get_mut(&owner).unwrap().interfaces.declared;
        let original = declared.insert(interface, slots).unwrap();
        assert_eq!(link(&helpers, valid.clone()).err(), Some(Error::Encoding));
        let declared = &mut helpers.get_mut(&owner).unwrap().interfaces.declared;
        declared.insert(interface, original);
    }
}

#[test]
fn stripped_applet_rejects_invalid_export_and_implementation_slots() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/compact-counter.der"
    ));
    let class = component_range(block, 6);
    let export = component_range(block, 10);
    assert_eq!(&block[export.clone()], &[1, 0, 0, 0, 0]);
    assert_eq!(&block[class.start + 24..class.start + 28], &[0, 0, 1, 8]);
    for (at, value) in [
        (export.start + 2, 3),    // exports the applet class
        (export.start + 4, 1),    // static method on a local interface
        (class.start + 27, 9),    // virtual slot absent from the class
        (class.start + 27, 0x80), // package-private implementation
    ] {
        let mut corrupt = block.to_vec();
        corrupt[at] = value;
        assert_eq!(
            Package::link(&corrupt).err(),
            Some(Error::Encoding),
            "offset {at}"
        );
    }
}

#[test]
fn application_export_tokens_resolve_only_public_shareable_interfaces() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/shareable.der"
    ));
    Package::link(block).unwrap();
    let header = component_range(block, 1).start;
    let class = component_range(block, 6).start;
    let export = component_range(block, 10).start;
    assert_eq!(block[header + 6], 6);
    assert_eq!(block[class], 0xc1);
    assert_eq!(&block[export..export + 5], &[1, 0, 0, 0, 0]);
    for (at, value) in [
        (header + 6, 4), // export flag and component disagree
        (export, 0),     // omits the public interface
        (export + 2, 3), // exports a class instead of the interface
        (export + 3, 1), // interface claims an exported static field
        (export + 4, 1), // interface claims an exported static method
        (class, 0x81),   // Shareable ancestor without ACC_SHAREABLE
    ] {
        let mut corrupt = block.to_vec();
        corrupt[at] = value;
        assert!(Package::link(&corrupt).is_err(), "offset {at}");
    }
}

#[test]
fn apdu_methods_check_original_export_types_before_word_verification() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/cla.der"
    ));
    Package::link(block).unwrap();
    let pool = component_range(block, 5);
    let mut invalid = block.to_vec();
    let entry = invalid[pool.start + 2..pool.end]
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .find(|entry| matches!(**entry, [3, _, 10, 17]))
        .unwrap();
    // Both methods return one word, but getCurrentState returns byte
    // whereas the original isValidCLA import declares boolean.
    entry[3] = 11;
    assert!(matches!(Package::link(&invalid), Err(Error::Encoding)));
}

#[test]
fn framework_and_object_constructors_require_void_signatures() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/helper.der"
    ));
    for cp_index in [0, 2] {
        let mut invalid = block.to_vec();
        let desc = &mut invalid[component_range(block, 11)];
        // The type table starts with the pool count and signature offsets.
        // Entry 1 describes the short field Counter.saved.
        let start = desc
            .windows(8)
            .position(|w| w == [0, 17, 0, 36, 0, 38, 0, 36])
            .unwrap();
        desc.copy_within(start + 4..start + 6, start + 2 + 2 * cp_index);
        assert!(matches!(Package::link(&invalid), Err(Error::Encoding)));
    }
}

#[test]
fn helper_and_applet_descriptors_can_arrive_in_either_order() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/helper.der"
    ));
    let mut reordered = block.to_vec();
    let desc = &mut reordered[component_range(block, 11)];
    assert_eq!(desc[0], 2);
    // Counter declares one field and three methods. Demo declares three methods.
    let helper_len = 9 + 7 + 3 * 12;
    let applet_len = 9 + 3 * 12;
    desc[1..1 + helper_len + applet_len].rotate_left(helper_len);
    Package::link(&reordered).unwrap();
}

fn with_word_offsets(block: &[u8], fields: &[usize]) -> Vec<u8> {
    let mut cap = block.to_vec();
    let desc = &mut cap[component_range(block, 11)];
    for &start in fields {
        let field = &mut desc[start..start + 7];
        assert_eq!(field[0], field[4]);
        let offset = 2 * u16::from(field[4]);
        field[2..4].copy_from_slice(&offset.to_be_bytes());
    }
    cap
}

#[test]
fn word_offsets_require_a_consistent_compact_21_descriptor() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/package-object-graph.der"
    ));
    // Node at offset 0 and PackageObjectGraph at offset 10 each have two fields.
    let original = Package::link(block).unwrap();
    let cap = with_word_offsets(block, &[10, 17, 52, 59]);
    let linked = Package::link(&cap).unwrap();
    assert_eq!(linked.helper_fields, original.helper_fields);
    assert_eq!(linked.field_types, original.field_types);
    for invalid in [
        with_word_offsets(block, &[17]),     // A single bad Classref.
        with_word_offsets(block, &[52, 59]), // Only the applet uses word offsets.
    ] {
        assert!(matches!(Package::link(&invalid), Err(Error::Encoding)));
    }

    let desc = component_range(block, 11);
    for (at, byte) in [
        (17, 0),    // Node.value token disagrees with slot 1.
        (18, 2),    // The applet cannot access a private Node.value.
        (18, 0x10), // The applet cannot write a final Node.value.
    ] {
        let mut invalid = cap.clone();
        invalid[desc.start + at] = byte;
        assert!(matches!(Package::link(&invalid), Err(Error::Encoding)));
    }

    let newer = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/counter.der"
    ));
    assert_eq!(newer[component_range(newer, 1).start + 4], 3);
    Package::link(newer).unwrap();
    let invalid = with_word_offsets(newer, &[10, 17, 24]);
    assert!(matches!(Package::link(&invalid), Err(Error::Encoding)));
}

#[test]
fn word_offsets_allow_erased_static_arrays_only_with_an_object_array_pool_type() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/package-object-graph.der"
    ));
    let cap = with_word_offsets(block, &[10, 17, 52, 59]);
    let object = (component_range(block, 11).len() - 102) as u8; // Type table starts at 102.
    let object_array = 0x37;
    let link = |input: &[u8], pool_type| {
        let mut parsed = parse_components(input).unwrap();
        let mut desc = parsed.standard[11].unwrap().to_vec();
        // Erase shared's declaration to java.lang.Object and vary its
        // CONSTANT_StaticFieldref signature independently.
        assert_eq!(&desc[47..52], &[0, 0, 0, 0, object_array]);
        assert_eq!(&desc[130..132], &[0, object_array]);
        desc.extend([5, 0x68, 0, 0]);
        desc[51] = object;
        desc[131] = pool_type;
        let mut directory = parsed.standard[2].unwrap().to_vec();
        directory[20..22].copy_from_slice(&(desc.len() as u16).to_be_bytes());
        parsed.standard[2] = Some(&directory);
        parsed.standard[11] = Some(&desc);
        Package::link_against(&parsed, &[])
    };
    assert_eq!(
        link(&cap, object_array).unwrap()[0].static_fields,
        [(0, FieldType::ObjectArray)]
    );
    // An Object or a short in the pool cannot justify Object[] storage.
    for wrong in [object, 0x2c] {
        assert!(matches!(link(&cap, wrong), Err(Error::Encoding)));
    }
    // A normal descriptor still requires the field and pool types to agree.
    assert!(matches!(link(block, object_array), Err(Error::Encoding)));
    // Never reinterpret a public, protected or final declaration.
    let field = component_range(block, 11).start + 45;
    for header in [[0, 9], [0, 12], [0xff, 0x1a]] {
        let mut exposed = cap.clone();
        exposed[field..field + 2].copy_from_slice(&header);
        assert!(matches!(
            link(&exposed, object_array),
            Err(Error::Unsupported)
        ));
    }

    // Replace the final throwIt with shared = null, preserving relocation
    // positions. CP #18 now aliases #13 and must agree with its type.
    let mut alias = cap.clone();
    let method = component_range(block, 7).end;
    assert_eq!(
        &alias[method - 7..method],
        &[0x11, 0x6d, 0, 0x8d, 0, 18, 0x7a]
    );
    alias[method - 7..method - 3].copy_from_slice(&[0, 0, 1, 0x7f]);
    let pool = component_range(block, 5).end;
    alias[pool - 4..pool].copy_from_slice(&[5, 0, 0, 0]);
    let signature = component_range(block, 11).start + 102 + 2 + 18 * 2;
    alias[signature + 1] = object_array;
    link(&alias, object_array).unwrap();
    alias[signature + 1] = object;
    assert!(matches!(link(&alias, object_array), Err(Error::Encoding)));
}

#[test]
fn int_instance_tokens_reserve_the_second_cell() {
    let imports = Imports {
        scalar_int: true,
        ..field_imports()
    };
    let field = |slot, ty| [slot, 2, 0, 0, slot, 0x80, ty];
    assert_eq!(
        instance_field_types(
            &[field(2, 4), field(0, 5)],
            InstanceFieldOwner::Class(0),
            0,
            &[],
            imports
        ),
        Ok(alloc::vec![
            FieldType::Int,
            FieldType::IntLow,
            FieldType::Short
        ])
    );
    assert_eq!(
        instance_field_types(
            &[field(0, 5), field(1, 4)],
            InstanceFieldOwner::Class(0),
            0,
            &[],
            imports
        ),
        Err(Error::Encoding)
    );
    let locations = |deltas| Locations {
        previous: 0,
        deltas,
    };
    let pool = [[2, 0, 0, 0], [2, 0, 0, 1]];
    assert_eq!(
        stripped_instance_fields(
            0,
            (2, 0..0),
            true,
            &pool,
            &[0xb0, 0],
            locations(&[1]),
            locations(&[])
        ),
        Err(Error::Encoding)
    );
    assert_eq!(
        stripped_instance_fields(
            0,
            (1, 0..0),
            true,
            &pool[..1],
            &[0xac, 0, 0],
            locations(&[]),
            locations(&[1])
        ),
        Err(Error::Encoding)
    );
}

#[test]
fn reference_arrays_preserve_the_declared_component_in_cap_signatures() {
    // Give pair(Object,Object) the result type ReferenceGraph[]. Its users
    // store this result in Object[] fields. CP #13 is the applet class.
    let mut block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/reference-graph.der"
    ))
    .to_vec();
    let method = component_range(&block, 7);
    let allocation = block[method.clone()]
        .windows(3)
        .position(|op| op == [0x91, 0, 4])
        .unwrap();
    block[method.start + allocation + 2] = 13;
    let descriptor = component_range(&block, 11);
    let signature = [0x0f, 0x68, 0x10, 0x06, 0x81, 0x00, 0xe8, 0x10, 0];
    let pair = block[descriptor.clone()]
        .windows(signature.len())
        .position(|s| s == signature)
        .unwrap();
    let result = descriptor.start + pair + 6;
    block[result..result + 3].copy_from_slice(&[0xe0, 0x00, 0x20]);
    let package = Package::link(&block).unwrap();
    assert!(matches!(
        package.interfaces.array_components.get(&2),
        Some(MethodType::This)
    ));

    // The class_ref is a Class component offset, not a class token.
    block[result + 2] = 0x30;
    assert!(matches!(Package::link(&block), Err(Error::Encoding)));
}

#[test]
fn static_helper_requires_a_mutable_local_reference() {
    let fields = |class, flags| {
        let types = [(
            0,
            alloc::vec![DescriptorType::Reference {
                array: false,
                class
            }],
        )];
        described_static_fields(
            &[[0xff, flags, 0, 0, 0, 0, 0]],
            &types,
            Imports {
                external_classes: &[0x8101],
                ..field_imports()
            },
            0,
            StaticFieldOwner::Applet,
        )
    };
    assert_eq!(fields(2, 0x0a).unwrap(), [(0, FieldType::Helper(2))]);
    assert_eq!(fields(2, 0x1a), Err(Error::Unsupported));
    assert_eq!(fields(0x8101, 0x0a), Err(Error::Unsupported));
}

#[test]
fn static_object_array_descriptor_can_have_the_null_initial_value() {
    let imports = Imports {
        java_lang: Some(0x81),
        ..field_imports()
    };
    let types = [(
        0,
        alloc::vec![DescriptorType::Reference {
            array: true,
            class: 0x8100
        }],
    )];
    let fields = described_static_fields(
        &[[0xff, 0x1a, 0, 0, 0, 0, 0]],
        &types,
        imports,
        0,
        StaticFieldOwner::Applet,
    )
    .unwrap();
    let image = StaticImage::read(&[0, 2, 0, 1, 0, 0, 0, 0, 0, 0], 2, 0, 0).unwrap();
    assert_eq!(fields, [(0, FieldType::ObjectArray)]);
    assert_eq!(image.values(&fields).unwrap(), [0]);
    for class in [2, 0x8002, 0x8006] {
        let typed = DescriptorType::Reference { array: true, class };
        let types = [(0, alloc::vec![typed])];
        let fields = described_static_fields(
            &[[0xff, 0x1a, 0, 0, 0, 0, 0]],
            &types,
            imports,
            0,
            StaticFieldOwner::Applet,
        )
        .unwrap();
        assert_eq!(fields, [(0, FieldType::TypedArray(class))]);
        assert!(fields[0].1.descriptor(imports, 0).unwrap() == typed);
        assert_eq!(image.values(&fields).unwrap(), [0]);
    }
}

#[test]
fn initialized_array_image_validates_counts_types_and_lengths() {
    let record = [0, 2, 0, 1, 0, 1, 4, 0, 2, 0xfe, 1, 0, 0, 0, 0];
    let image = StaticImage::read(&record, 2, 1, 2).unwrap();
    assert_eq!(image.values(&[(0, FieldType::ShortArray)]).unwrap(), [1]);
    assert_eq!(
        image.values(&[(0, FieldType::ByteArray)]),
        Err(Error::Encoding)
    );
    for (at, new) in [(3, 0), (5, 2), (6, 6), (6, 2), (8, 1), (8, 3)] {
        let mut invalid = record;
        invalid[at] = new;
        assert!(matches!(
            StaticImage::read(&invalid, 2, 1, 2),
            Err(Error::Encoding)
        ));
    }
    assert!(matches!(
        StaticImage::read(&record, 2, 1, 1),
        Err(Error::Encoding)
    ));
    assert!(matches!(
        StaticImage::read(&record, 2, 0, 2),
        Err(Error::Encoding)
    ));
    let methods = [0x7b, 0, 0];
    let pool = [[5, 0, 0, 0]];
    let fields = stripped_static_fields(
        2,
        &image,
        &pool,
        &methods,
        Locations {
            previous: 0,
            deltas: &[1],
        },
        true,
    )
    .unwrap();
    assert_eq!(fields, [(0, FieldType::ShortArray)]);
}

#[test]
fn stripped_arrays_require_typed_initializers_and_well_typed_reference_bindings() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/stripped-array-image.der"
    ));
    let mut rebound = block.to_vec();
    let method = component_range(block, 7);
    let relocations = component_range(block, 9);
    let mut encoded = &block[relocations];
    Locations::read(&mut encoded).unwrap(); // Skip one-byte references.
    let mut wide = Locations::read(&mut encoded).unwrap();
    let opcode = loop {
        let position = method.start + wide.next_position().unwrap() - 1;
        if rebound[position] == 0x7b {
            break position;
        }
    };
    rebound[opcode] = 0x7f;
    assert!(Package::link(&rebound).is_err());

    let valid = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/stripped-array-binding.der"
    ));
    let mut mismatched = valid.to_vec();
    let initializers = component_range(valid, 8);
    // Both arrays have two bytes of image data. Reinterpreting one as
    // byte[] leaves the component lengths valid but the binding ill-typed.
    assert_eq!(mismatched[initializers.start + 6], 4);
    mismatched[initializers.start + 6] = 3;
    assert!(matches!(Package::link(&mismatched), Err(Error::Encoding)));

    // A third default-null reference has no corresponding initializer.
    let mut untyped = block.to_vec();
    let static_start = component_range(block, 8).start;
    let directory = component_range(block, 2);
    let image_size = directory.end - 9; // no custom components
    assert_eq!(&block[static_start..static_start + 6], &[0, 4, 0, 2, 0, 2]);
    assert_eq!(&block[image_size..image_size + 2], &[0, 4]);
    untyped[image_size + 1] = 6;
    untyped[static_start + 1] = 6;
    untyped[static_start + 3] = 3;
    let linked = Package::link(&untyped).unwrap();
    assert_eq!(linked.static_fields.last(), Some(&(4, FieldType::Object)));
    assert_eq!(&linked.initial_statics[..3], &[1, 2, 0]);

    // The constructor binds its instance field to the initialized byte[].
    // Pointing the same getstatic_a at the short[] must fail verification
    // because process() reads the alias with baload.
    let mut alias = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/static-arrays.der"
    ))
    .to_vec();
    let descriptor = component_range(&alias, 11);
    alias.drain(descriptor.start - 3..descriptor.end);
    let linked = Package::link(&alias).unwrap();
    assert_eq!(linked.field_types.unwrap()[0], FieldType::ByteArray);
    let load = component_range(&alias, 7).start + 8;
    assert_eq!(&alias[load..load + 3], &[0x7b, 0, 1]);
    alias[load + 2] = 9;
    assert!(matches!(Package::link(&alias), Err(Error::Encoding)));
}

#[test]
fn stripped_static_image_links_scalar_accesses_at_verified_locations() {
    use crate::jcvm::AppletEnvironment;
    use core::cell::Cell;

    let mut block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/static-fields.der"
    ))
    .to_vec();
    let descriptor = component_range(&block, 11);
    block.drain(descriptor.start - 3..descriptor.end);
    let package = Package::link(&block).unwrap();
    assert_eq!(
        package.static_fields,
        [
            (0, FieldType::Byte),
            (1, FieldType::Short),
            (3, FieldType::Byte),
            (4, FieldType::Byte)
        ]
    );
    let values: Vec<_> = package
        .initial_statics
        .iter()
        .copied()
        .map(Cell::new)
        .collect();
    let environment = AppletEnvironment {
        statics: &values,
        ..Default::default()
    };
    let fields = [Cell::new(0)];
    let mut arrays = Vec::new();
    let mut engines = Vec::new();
    let mut pins = Vec::new();
    let mut objects = Vec::new();
    package
        .installer
        .install(
            package.constructor.as_ref(),
            environment,
            &package.program,
            crate::jcvm::InstanceFields {
                slots: &fields,
                arrays: &mut arrays,
                engines: &mut engines,
                objects: &mut objects,
                pins: &mut pins,
            },
            crate::jcvm::InstallParameters {
                aid: b"12345",
                privileges: &[0],
                application: &[],
            },
        )
        .unwrap();
    let dirty = Cell::new(false);
    let mut run = |command: &[u8]| {
        package
            .program
            .run_with_select(
                command,
                false,
                crate::jcvm::InstanceFields {
                    slots: &fields,
                    arrays: &mut arrays,
                    engines: &mut engines,
                    objects: &mut objects,
                    pins: &mut pins,
                },
                &dirty,
                environment,
            )
            .unwrap()
            .into_data()
            .unwrap()
    };
    let read = [0x80, 0x45, 0, 0, 7];
    assert_eq!(run(&read), [0x80, 1, 0xff, 0xdb, 1, 1, 1]);
    assert!(run(&[0x80, 0x46, 0x73, 0xd1]).is_empty());
    assert_eq!(run(&read), [0x73, 0xd1, 0xff, 0xd1, 0, 1, 1]);

    let entries = component_range(&block, 5).start + 2;
    for (entry, offset) in [(1, 1), (1, 2), (8, 4), (8, 5)] {
        let mut invalid = block.clone();
        invalid[entries + entry * 4 + 3] = offset;
        assert!(matches!(Package::link(&invalid), Err(Error::Encoding)));
    }
    // Unused static bytes have no type information in a stripped load file.
    // Keep their raw data without guessing short boundaries.
    let image = StaticImage {
        references: 0,
        arrays: Vec::new(),
        defaults: 1,
        initialized: &[0x80, 2, 3],
    };
    let empty = Locations {
        deltas: &[],
        previous: 0,
    };
    let fields = stripped_static_fields(4, &image, &[], &[], empty, true).unwrap();
    assert_eq!(image.values(&fields).unwrap(), [0, -128, 2, 3]);
}

#[test]
fn shared_reference_statics_require_the_declared_reference_type_and_image_segment() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/static-references.der"
    ));
    let methods = component_range(block, 7);
    let store = methods.start
        + block[methods.clone()]
            .windows(3)
            .position(|code| code == [0x7f, 0, 7])
            .unwrap();
    let mut bad_type = block.to_vec();
    // The stack has an AID. CP #9 denotes the Resources slot.
    bad_type[store + 2] = 9;
    assert!(matches!(Package::link(&bad_type), Err(Error::Encoding)));

    let mut bad_width = block.to_vec();
    bad_width[store] = 0x81; // putstatic_s
    assert!(matches!(Package::link(&bad_width), Err(Error::Encoding)));

    let mut bad_image = block.to_vec();
    let image = component_range(block, 8).start;
    assert_eq!(&bad_image[image..image + 8], &[0, 4, 0, 2, 0, 0, 0, 0]);
    // Preserve image_size while moving one reference into default scalar bytes.
    bad_image[image + 3] = 1;
    bad_image[image + 7] = 2;
    assert!(matches!(Package::link(&bad_image), Err(Error::Encoding)));
}

#[test]
fn scalar_static_image_agrees_with_directory_descriptors_and_references() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/static-fields.der"
    ));
    let package = Package::link(block).unwrap();
    assert_eq!(
        package.static_fields,
        [
            (0, FieldType::Byte),
            (1, FieldType::Short),
            (3, FieldType::Byte),
            (4, FieldType::Boolean),
        ]
    );
    assert_eq!(package.initial_statics, [0, -32767, -37, 1]);
    let directory = component_range(block, 2).start;
    let statics = component_range(block, 8).start;
    let descriptors = component_range(block, 11).start;
    let entries = component_range(block, 5).start + 2;
    for (pos, replacement) in [
        (directory + 23, 4),           // image_size disagrees
        (statics + 7, 2),              // default plus initialized sizes exceed image_size
        (statics + 13, 2),             // invalid initial boolean
        (descriptors + 10, 0),         // private static field has a public token
        (descriptors + 10 + 7 + 4, 0), // one descriptor aliases an occupied byte
        (entries + 4 + 3, 2),          // CP points into the middle of the short
        (entries + 8 * 4 + 3, 0),      // short CP entry refers to a byte
    ] {
        let mut invalid = block.to_vec();
        assert_ne!(invalid[pos], replacement);
        invalid[pos] = replacement;
        assert!(
            matches!(Package::link(&invalid), Err(Error::Encoding)),
            "{pos}"
        );
    }
    // A zero image prefix cannot end in the middle of a two-byte field.
    let image = StaticImage {
        references: 0,
        arrays: Vec::new(),
        defaults: 2,
        initialized: &[1, 2, 1],
    };
    assert_eq!(image.values(&package.static_fields), Err(Error::Encoding));
}

#[test]
fn compact_23_validates_token_mapping_and_resource_size() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/lifecycle.der"
    ));
    let class = component_range(block, 6);
    let mapping = class.end - 9;
    assert_eq!(&block[mapping..class.end], &[0, 1, 2, 3, 4, 5, 6, 7, 8]);
    let mut bad = block.to_vec();
    bad[mapping + 6] = 7;
    assert!(matches!(Package::link(&bad), Err(Error::Encoding)));
    bad[mapping + 6] = 6;
    bad[class.end - 1] = 9;
    assert!(matches!(Package::link(&bad), Err(Error::Encoding)));
    let mut resources = block.to_vec();
    resources[component_range(block, 2).start + 27] = 1;
    assert!(matches!(Package::link(&resources), Err(Error::Encoding)));
}

#[test]
fn compact_23_links_resources_with_extended_component_length() {
    let base = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/lifecycle.der"
    ));
    let size_field = component_range(base, 2).start + 24;
    let mut block = base.to_vec();
    let resource_len = i16::MAX as usize;
    let component_len = (2 + 3 * 6 + resource_len * 2) as u32;
    block[size_field..size_field + 4].copy_from_slice(&component_len.to_be_bytes());
    block.push(13);
    block.extend_from_slice(&component_len.to_be_bytes());
    block.extend_from_slice(&[0, 3, 0xff, 0xfe, 0, 0, 0x7f, 0xff, 0, 0, 0, 0, 0, 0]);
    block.extend_from_slice(&[0, 7, 0, 0, 0x7f, 0xff]);
    block.resize(block.len() + resource_len, 0x31);
    block.resize(block.len() + resource_len, 0x72);
    let package = Package::link(&block).unwrap();
    assert!(package.resources[&0].is_empty());
    assert_eq!(package.resources[&0xfffe].len(), resource_len);
    assert!(package.resources[&0xfffe].iter().all(|byte| *byte == 0x31));
    assert!(package.resources[&7].iter().all(|byte| *byte == 0x72));
    block.pop();
    assert!(matches!(Package::link(&block), Err(Error::Encoding)));
}

#[test]
fn static_resources_require_unique_ids_and_exact_payload_sizes() {
    for malformed in [
        &[0, 0][..],                     // no resources
        &[0, 1, 0, 1, 0, 0, 0],          // incomplete directory
        &[0, 1, 0, 1, 0, 0, 0x80, 0],    // exceeds short range
        &[0, 1, 0, 1, 0, 0, 0, 2, 0xab], // truncated data
        &[0, 1, 0, 1, 0, 0, 0, 0, 0xab], // trailing data
    ] {
        assert!(matches!(static_resources(malformed), Err(Error::Encoding)));
    }
    let duplicate = [0, 2, 1, 2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0];
    assert!(matches!(static_resources(&duplicate), Err(Error::Conflict)));
}

#[test]
fn static_toolkit_registry_requires_a_callback_owner() {
    for (fixture, has_callback) in [
        (
            include_bytes!("../../../vesta-testkit/fixtures/javacard/terminal-profile.der")
                .as_slice(),
            false,
        ),
        (
            include_bytes!("../../../vesta-testkit/fixtures/javacard/registry.der").as_slice(),
            true,
        ),
    ] {
        let mut components = parse_components(load_block(fixture)).unwrap();
        let mut descriptor = components.standard[11].unwrap().to_vec();
        assert_eq!(descriptor[0], 1);
        let first_field = 10 + 2 * usize::from(descriptor[5]);
        let fields = u16::from_be_bytes([descriptor[6], descriptor[7]]);
        let methods = u16::from_be_bytes([descriptor[8], descriptor[9]]);
        let type_table = first_field + 7 * usize::from(fields) + 12 * usize::from(methods);
        let [hi, lo] = u16::try_from(descriptor.len() - type_table)
            .unwrap()
            .to_be_bytes();
        descriptor[6..8].copy_from_slice(&(fields + 1).to_be_bytes());
        descriptor.splice(first_field..first_field, [0xff, 0x0a, 0, 0, 0, hi, lo]);
        descriptor.extend([5, 0x68, 0x10, 0x90]);
        let mut directory = components.standard[2].unwrap().to_vec();
        directory[20..22].copy_from_slice(&(descriptor.len() as u16).to_be_bytes());
        directory[28..30].copy_from_slice(&2u16.to_be_bytes());
        components.standard[2] = Some(&directory);
        components.standard[8] = Some(&[0, 2, 0, 1, 0, 0, 0, 0, 0, 0]);
        components.standard[11] = Some(&descriptor);

        let result = Package::link_against(&components, &[]);
        if has_callback {
            let modules = result.unwrap();
            let table = &modules[0].interfaces;
            assert!(table.native_static_roots.contains_key(&0));
            assert!(!table.opaque_native(table.registry_class));
        } else {
            assert!(matches!(result, Err(Error::Unsupported)));
        }
    }
}

#[test]
fn toolkit_interface_requires_an_implemented_process_callback() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/registry.der"
    ));
    let class = component_range(block, 6);
    let mapping = block[class.clone()]
        .windows(4)
        .position(|record| record == [0x81, 8, 1, 8])
        .unwrap();
    let mut invalid = block.to_vec();
    invalid[class.start + mapping + 3] = 127;
    assert!(matches!(Package::link(&invalid), Err(Error::Encoding)));
}

#[test]
fn uicc_callback_with_sim_toolkit_import() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/registry.der"
    ));
    let mut parsed = parse_components(block).unwrap();
    let mut imports = parsed.standard[4].unwrap().to_vec();
    let sim = 0x80 | imports[0];
    imports[0] += 1;
    imports.extend([
        6, 2, 16, 0xa0, 0, 0, 0, 9, 0, 3, 255, 255, 255, 255, 0x89, 0x10, 0x71, 0, 2,
    ]);
    let mut directory = parsed.standard[2].unwrap().to_vec();
    let count = directory.len() - 3;
    directory[count] = imports[0];
    directory[6..8].copy_from_slice(&(imports.len() as u16).to_be_bytes());
    parsed.standard[2] = Some(&directory);
    parsed.standard[4] = Some(&imports);

    // Use sim.toolkit.TerminalProfile.getValue(short,short) inside the
    // UICC processToolkit(short) callback. Its registry remains UICC.
    let mut pool = parsed.standard[5].unwrap().to_vec();
    let call = &mut pool[2 + 9 * 4..2 + 10 * 4];
    assert_eq!(call, [6, 0x81, 11, 3]);
    call.copy_from_slice(&[6, sim, 3, 4]);
    parsed.standard[5] = Some(&pool);
    let modules = Package::link_against(&parsed, &[]).unwrap();
    let table = &modules[0].interfaces;
    assert_eq!(table.sim_toolkit_package, Some(sim));
    assert_eq!(table.toolkit_interface, Some(0x8108));
    assert_eq!(table.registry_class, Some(0x8109));

    // SIM ToolkitConstants has no callback slots and coexists with UICC Toolkit.
    assert!(table.parents.contains_key(&u16::from_be_bytes([sim, 0])));

    // Mapping the same method to SIM processToolkit(byte) is ambiguous.
    let mut class = parsed.standard[6].unwrap().to_vec();
    class[2] += 1;
    let mapping = class.len() - 10;
    assert_eq!(&class[mapping - 4..mapping], &[0x81, 8, 1, 8]);
    class.splice(mapping..mapping, [sim, 1, 1, 8]);
    let mut descriptor = parsed.standard[11].unwrap().to_vec();
    descriptor[5] += 1;
    descriptor.splice(14..14, [sim, 1]);
    let mut directory = directory.clone();
    for (tag, data) in [(6, &class), (11, &descriptor)] {
        directory[2 * tag - 2..2 * tag].copy_from_slice(&(data.len() as u16).to_be_bytes());
        parsed.standard[tag] = Some(data);
    }
    parsed.standard[2] = Some(&directory);
    assert!(matches!(
        Package::link_against(&parsed, &[]),
        Err(Error::Unsupported)
    ));
}

#[test]
fn applet_event_mapping_resolves_each_receiver_and_checks_its_signature() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/uninstall.der"
    ));
    let package = Package::link(block).unwrap();
    let table = &package.interfaces;
    let event = table.applet_event.unwrap();
    assert_eq!(
        table
            .implementations
            .keys()
            .filter(|(_, id)| *id == event)
            .count(),
        3
    );
    let class = component_range(block, 6);
    let [hi, lo] = event.to_be_bytes();
    for token in [1, 8] {
        let mapping = block[class.clone()]
            .windows(4)
            .position(|record| record == [hi, lo, 1, token])
            .unwrap()
            + class.start;
        for replacement in [0, 127] {
            let mut bad = block.to_vec();
            bad[mapping + 3] = replacement;
            assert!(matches!(Package::link(&bad), Err(Error::Encoding)));
        }
    }
    let code = component_range(block, 7);
    // Oracle emits one invokeinterface instruction for the helper callback.
    let call = block[code.clone()]
        .windows(5)
        .position(|op| op == [0x8e, 1, 0, 8, 0])
        .unwrap()
        + code.start;
    for (operand, value) in [(1, 2), (4, 1)] {
        let mut bad = block.to_vec();
        bad[call + operand] = value;
        assert!(matches!(Package::link(&bad), Err(Error::Encoding)));
    }
}

#[test]
fn multi_selectable_mapping_must_match_distinct_public_callbacks() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/multi.der"
    ));
    let class = component_range(block, 6);
    let offset = block[class.clone()]
        .windows(5)
        .position(|record| record == [0x80, 17, 2, 8, 9])
        .unwrap()
        + class.start;
    for mapping in [[8, 8], [9, 8], [4, 6], [8, 127]] {
        let mut bad = block.to_vec();
        bad[offset + 3..offset + 5].copy_from_slice(&mapping);
        assert!(Package::link(&bad).is_err(), "{mapping:?}");
    }
}

#[test]
fn access_constants_link_as_empty_interfaces() {
    // Add one constants interface to a converter-produced single-class CAP.
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/cla.der"
    ));
    let original = parse_components(block).unwrap();
    let aid = [
        0xa0, 0, 0, 0, 0x87, 0x10, 5, 255, 255, 255, 255, 0x89, 0x13, 0x10, 0, 0,
    ];
    let uicc = [
        0xa0, 0, 0, 0, 9, 0, 5, 255, 255, 255, 255, 0x89, 0x11, 0, 0, 0,
    ];
    for (package_aid, minor) in [(aid, 0), (aid, 3), (uicc, 2)] {
        let mut imports = original.standard[4].unwrap().to_vec();
        let package = 0x80 | imports[0];
        imports[0] += 1;
        imports.extend([minor, 1, 16]);
        imports.extend(package_aid);
        for token in [0, 1, 2] {
            let mut components = original.clone();
            let mut class = original.standard[6].unwrap().to_vec();
            class[0] += 1;
            class.extend([package, token, 0]);
            let mut descriptor = original.standard[11].unwrap().to_vec();
            descriptor[5] += 1;
            descriptor.splice(10..10, [package, token]);
            let mut directory = original.standard[2].unwrap().to_vec();
            let import_count = directory.len() - 3;
            directory[import_count] = imports[0];
            for (tag, data) in [(4, &imports), (6, &class), (11, &descriptor)] {
                directory[2 * tag - 2..2 * tag].copy_from_slice(&(data.len() as u16).to_be_bytes());
                components.standard[tag] = Some(data);
            }
            components.standard[2] = Some(&directory);
            let result = Package::link_against(&components, &[]);
            if token == 1 || (token == 0 && package_aid == aid) {
                let modules = result.unwrap();
                let id = u16::from_be_bytes([package, token]);
                assert!(modules[0]
                    .interfaces
                    .implementations
                    .contains_key(&(None, id)));
            } else {
                assert!(result.is_err());
            }
        }
    }
    assert!(matches!(
        Library::resolve(&aid, 1, 4),
        Err(Error::RequiredLibrary)
    ));
}

#[test]
fn extended_length_requires_consistent_interface_metadata() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/extended.der"
    ));
    let class = component_range(block, 6);
    let descriptor = component_range(block, 11);
    // This converter fixture ends Class with its marker record and a
    // nine-byte inherited method mapping. Descriptor lists the same ref.
    let interface = class.end - 12;
    assert_eq!(&block[interface..interface + 3], &[0x81, 0, 0]);
    assert_eq!(
        &block[descriptor.start + 10..descriptor.start + 12],
        &[0x81, 0]
    );
    for (offset, replacement) in [
        (interface + 2, 1),            // marker cannot declare methods
        (descriptor.start + 5, 0),     // missing interface
        (descriptor.start + 10, 0x80), // different package
        (descriptor.start + 11, 1),    // different interface
    ] {
        let mut invalid = block.to_vec();
        invalid[offset] = replacement;
        assert!(Package::link(&invalid).is_err());
    }
}

#[test]
fn equals_override_preserves_public_object_to_boolean_contract() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/extended.der"
    ));
    assert!(Package::link(block).is_ok());
    let class = component_range(block, 6).start;
    // CAP 2.3, no class signatures, table base zero, eight public tokens.
    assert_eq!(block[class + 8..class + 10], [0, 8]);
    let method_offset = &block[class + 12..class + 14];
    let mut final_method = block.to_vec();
    final_method[class + 14..class + 16].copy_from_slice(method_offset);
    assert!(matches!(
        Package::link(&final_method),
        Err(Error::Unsupported)
    ));

    let descriptor = component_range(block, 11).start;
    let method_count = u16::from_be_bytes([block[descriptor + 8], block[descriptor + 9]]);
    let interfaces = usize::from(block[descriptor + 5]);
    let fields = u16::from_be_bytes([block[descriptor + 6], block[descriptor + 7]]);
    let methods = descriptor + 10 + 2 * interfaces + 7 * usize::from(fields);
    let types = methods + usize::from(method_count) * 12;
    let pos = block[methods..types]
        .as_chunks::<12>()
        .0
        .iter()
        .position(|d| d[2..4] == *method_offset)
        .unwrap();
    let method = methods + pos * 12;
    let mut protected = block.to_vec();
    protected[method + 1] = 4;
    assert!(matches!(Package::link(&protected), Err(Error::Encoding)));

    let offset = u16::from_be_bytes([block[method + 4], block[method + 5]]);
    let signature = types + usize::from(offset);
    // Six nibbles encode a reference, the four-nibble class ref and boolean.
    assert_eq!(block[signature], 6);
    let mut wrong_return = block.to_vec();
    wrong_return[signature + 3] = (block[signature + 3] & 0xf0) | 3;
    assert!(matches!(Package::link(&wrong_return), Err(Error::Encoding)));
}

#[test]
fn class_reference_interval_must_cover_the_array_fields_in_the_descriptor() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/persistent-array.der"
    ));
    let class_offset = component_range(block, 6).start;
    // The fixture targets CAP 2.1. Its five private array fields
    // occupy slots 0 through 4. An ostensibly valid one-slot interval
    // must still be rejected when compared with the Descriptor.
    assert_eq!(block[class_offset + 3..class_offset + 6], [5, 0, 5]);
    for (first, count) in [(1, 1), (255, 0), (1, 2), (0, 0)] {
        let mut invalid = block.to_vec();
        invalid[class_offset + 4..class_offset + 6].copy_from_slice(&[first, count]);
        assert!(matches!(Package::link(&invalid), Err(Error::Encoding)));
    }
}

fn field_imports() -> Imports<'static> {
    Imports {
        framework: 0x80,
        ..Imports::default()
    }
}

#[test]
fn rel17_uicc_imports_allow_earlier_versions_and_reject_future_exports() {
    // TS 102 241 v17.0.0 Annex C, Tables C.1a, C.1b, C.2 and C.6.
    for (package, minor) in [(0x11, 2), (0x12, 12), (0x13, 2), (0x17, 0)] {
        let aid = [
            0xa0, 0, 0, 0, 9, 0, 5, 255, 255, 255, 255, 0x89, package, 0, 0, 0,
        ];
        for supported in 0..=minor {
            assert!(Library::resolve(&aid, 1, supported).is_ok());
        }
        for (major, minor) in [(1, minor + 1), (2, 0)] {
            assert!(matches!(
                Library::resolve(&aid, major, minor),
                Err(Error::RequiredLibrary)
            ));
        }
    }
}

#[test]
fn suspend_mechanism_uses_all_three_export_slots_with_or_without_descriptor() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/suspension.der"
    ));
    let mut stripped = block.to_vec();
    let descriptor = component_range(block, 11);
    stripped.drain(descriptor.start - 3..descriptor.end);
    for cap in [block, &stripped] {
        let package = Package::link(cap).unwrap();
        let table = &package.interfaces;
        let id = u16::from_be_bytes([table.suspend_resume_package.unwrap(), 1]);
        let methods = &table.implementations[&(None, id)];
        assert_eq!(methods.len(), 3);
        let mut invalid = cap.to_vec();
        let class = component_range(cap, 6);
        let slots = invalid[class.clone()]
            .windows(3)
            .position(|s| s == [0x81, 1, 3])
            .unwrap()
            + class.start
            + 3;
        invalid[slots + 2] = invalid[slots];
        assert!(Package::link(&invalid).is_err());
    }
}

#[test]
fn scws_aid_does_not_resolve_to_suspend_resume() {
    let scws = [
        0xa0, 0, 0, 0, 9, 0, 5, 255, 255, 255, 255, 0x89, 0x14, 0, 0, 0,
    ];
    assert!(!matches!(
        Library::resolve(&scws, 1, 0),
        Ok(Library::SuspendResume)
    ));
}

#[test]
fn usat_import_resolves_the_release_17_interface() {
    let aid = [
        0xa0, 0, 0, 0, 0x87, 0x10, 5, 255, 255, 255, 255, 0x89, 0x13, 0x20, 0, 0,
    ];
    assert!(matches!(Library::resolve(&aid, 1, 11), Ok(Library::Usat)));
    for (major, minor) in [(1, 12), (2, 0)] {
        assert!(matches!(
            Library::resolve(&aid, major, minor),
            Err(Error::RequiredLibrary)
        ));
    }
    let imports = Imports {
        usat: Some(0x82),
        ..field_imports()
    };
    assert!(matches!(
        imports.reference_type(0x8201, 0),
        Ok(MethodType::Interface(0x8201))
    ));
    assert!(imports.reference_type(0x8203, 0).is_err());
}

#[test]
fn object_field_descriptor_resolves_the_imported_java_lang_package() {
    let imports = Imports {
        java_lang: Some(0x81),
        ..field_imports()
    };
    let descriptor = FieldType::Object.descriptor(imports, 0).unwrap();
    let table = [(20, alloc::vec![descriptor])];
    assert!(matches!(
        descriptor,
        DescriptorType::Reference {
            array: false,
            class: 0x8100
        }
    ));
    assert_eq!(
        instance_field_type(20, &table, imports, 0),
        Ok(FieldType::Object)
    );
    assert_eq!(
        instance_field_type(20, &table, field_imports(), 0),
        Err(Error::Unsupported)
    );
}

#[test]
fn array_field_descriptor_points_to_a_single_reference_type() {
    use DescriptorType::Primitive;
    // These offsets are relative to type_descriptor_info, not the first
    // signature. A reference field must point to the start of a signature.
    let table = [
        (20, alloc::vec![Primitive(0xb)]),
        (22, alloc::vec![Primitive(4)]),
        (24, alloc::vec![Primitive(0xb), Primitive(1)]),
        (27, alloc::vec![Primitive(0xc)]),
    ];
    assert_eq!(
        instance_field_type(20, &table, field_imports(), 0),
        Ok(FieldType::ByteArray)
    );
    assert_eq!(
        instance_field_type(0x8004, &table, field_imports(), 0),
        Ok(FieldType::Short)
    );
    for encoded in [0, 21, 22, 24, 0x800b] {
        assert_eq!(
            instance_field_type(encoded, &table, field_imports(), 0),
            Err(Error::Encoding)
        );
    }
    assert_eq!(
        instance_field_type(27, &table, field_imports(), 0),
        Ok(FieldType::ShortArray)
    );
}

#[test]
fn converter_mixed_field_tokens_determine_slot_order() {
    // Converter 3.1 output for public short, protected byte[],
    // private byte[], private short. Descriptor entries can arrive out of order.
    let table = [(0x12, alloc::vec![DescriptorType::Primitive(0xb)])];
    let mut descriptors = [
        [2, 2, 0, 0, 2, 0, 0x12],
        [0, 1, 0, 0, 0, 0x80, 4],
        [3, 2, 0, 0, 3, 0x80, 4],
        [1, 4, 0, 0, 1, 0, 0x12],
    ];
    assert_eq!(
        instance_field_types(
            &descriptors,
            InstanceFieldOwner::Class(0),
            0,
            &table,
            field_imports()
        ),
        Ok(alloc::vec![
            FieldType::Short,
            FieldType::ByteArray,
            FieldType::ByteArray,
            FieldType::Short
        ])
    );
    descriptors[0][1] = 4;
    descriptors[3][1] = 2;
    assert_eq!(
        instance_field_types(
            &descriptors,
            InstanceFieldOwner::Class(0),
            0,
            &table,
            field_imports()
        ),
        Err(Error::Encoding)
    );
}

#[test]
fn handler_and_protected_range_belong_to_the_same_method_body() {
    let mut body = [0; 32];
    body[24] = 0x80; // extended header
    let entries = [[0, 19, 0x80, 5, 0, 20, 0, 0], [0, 28, 0x80, 4, 0, 31, 0, 0]];
    let component = MethodComponent {
        body: &body,
        handlers: &entries,
    };
    assert_eq!(component.handler_range(17, 24).unwrap(), 0..1);
    assert_eq!(component.handler_range(24, 32).unwrap(), 1..2);
    for (index, value) in [(1, 19), (1, 27), (3, 5), (5, 24)] {
        let mut invalid = entries;
        invalid[1][index] = value;
        let component = MethodComponent {
            body: &body,
            handlers: &invalid,
        };
        assert!(matches!(
            component.handler_range(24, 32),
            Err(Error::Encoding)
        ));
    }
}

#[test]
fn exception_table_checks_component_ranges_order_and_class_references() {
    let pool = [[2, 0, 0, 0], [1, 0x80, 7, 0]];
    let mut methods = alloc::vec![2, 0, 19, 0, 1, 0, 20, 0, 1, 0, 19, 0x80, 1, 0, 21, 0, 0];
    methods.extend([1, 0x10, 0x7a, 0x7a, 0x7a]);
    assert_eq!(exception_handlers(&methods, &pool).unwrap().len(), 2);
    for (index, replacement) in [(2, 1), (4, 0), (4, 4), (6, 22), (8, 2), (14, 19)] {
        let saved = core::mem::replace(&mut methods[index], replacement);
        assert!(matches!(
            exception_handlers(&methods, &pool),
            Err(Error::Encoding)
        ));
        methods[index] = saved;
    }
    assert!(matches!(
        exception_handlers(&methods[..16], &pool),
        Err(Error::Encoding)
    ));
}

#[test]
fn split_catch_regions_check_every_overlapping_handler() {
    let mut methods = alloc::vec![4];
    for (start, handler, catch) in [(40, 50, 1), (44, 50, 1), (40, 52, 0), (44, 52, 0)] {
        methods.extend([0, start, 0x80, 3, 0, handler, 0, catch]);
    }
    methods.resize(56, 0);
    let pool = [[0; 4], [1, 0x80, 2, 0]];
    // Also omit the last hint. All three corrections are uniquely determined.
    methods[27] = 0;
    let mut expected = methods.clone();
    expected[3] = 0;
    expected[11] = 0;
    expected[27] = 0x80;
    let corrected = exception_handlers(&methods, &pool).unwrap();
    assert_eq!(corrected.as_ref().as_flattened(), &expected[1..33]);
    assert!(matches!(corrected, Cow::Owned(_)));
    assert!(matches!(
        exception_handlers(&expected, &pool),
        Ok(Cow::Borrowed(_))
    ));
    // A partial intersection is not an enclosing try block.
    methods[18] += 1;
    assert_eq!(exception_handlers(&methods, &pool), Err(Error::Encoding));
}

#[test]
fn location_deltas_require_a_terminator_even_for_exact_multiples() {
    let mut data = &[0, 6, 10, 55, 255, 255, 5, 255][..];
    let mut locations = Locations::read(&mut data).unwrap();
    for position in [10, 65, 580] {
        locations.consume(position).unwrap();
    }
    assert!(matches!(locations.consume(835), Err(Error::Encoding)));
    let mut data = &[0, 3, 255, 0, 8][..];
    let mut locations = Locations::read(&mut data).unwrap();
    locations.consume(255).unwrap();
    locations.consume(263).unwrap();
}

#[test]
fn globalplatform_imports_link_compatible_minor_versions() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/echo.der"
    ));
    let mut parsed = parse_components(block).unwrap();
    let mut imports = parsed.standard[4].unwrap().to_vec();
    imports[0] += 1;
    let version = imports.len();
    imports.extend([5, 1, 6, 0xa0, 0, 0, 1, 0x51, 0]);
    let mut directory = parsed.standard[2].unwrap().to_vec();
    directory[6..8].copy_from_slice(&(imports.len() as u16).to_be_bytes());
    let count = directory.len() - 3;
    directory[count] = imports[0];
    parsed.standard[2] = Some(&directory);
    for (major, minor, compatible) in [(1, 5, true), (1, 6, true), (1, 7, false), (2, 0, false)] {
        let mut candidate = imports.clone();
        candidate[version..version + 2].copy_from_slice(&[minor, major]);
        let mut package = parsed.clone();
        package.standard[4] = Some(&candidate);
        assert_eq!(Package::link_against(&package, &[]).is_ok(), compatible);
    }
}

#[test]
fn unused_descriptor_reference_must_name_an_imported_package() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/basic-service.der"
    ));
    let mut parsed = parse_components(block).unwrap();
    Package::link_against(&parsed, &[]).unwrap();
    let mut descriptor = parsed.standard[11].unwrap().to_vec();
    // Five nibbles: reference, external package token 127, class token zero.
    descriptor.extend([5, 0x6f, 0xf0, 0]);
    let mut directory = parsed.standard[2].unwrap().to_vec();
    directory[20..22].copy_from_slice(&(descriptor.len() as u16).to_be_bytes());
    parsed.standard[2] = Some(&directory);
    parsed.standard[11] = Some(&descriptor);
    assert!(matches!(
        Package::link_against(&parsed, &[]),
        Err(Error::Encoding)
    ));
}

#[test]
fn external_class_tokens_stop_at_254() {
    for tag in 1..=6 {
        let mut pool = [0, 1, tag, 0x80, 254, 0];
        assert!(constant_pool(&pool, 1).is_ok());
        pool[4] = 255;
        assert!(matches!(constant_pool(&pool, 1), Err(Error::Encoding)));
    }
    for prefix in [0x68, 0xe8] {
        assert!(read_signature(&mut &[5, prefix, 0x0f, 0xe0][..]).is_ok());
        assert!(matches!(
            read_signature(&mut &[5, prefix, 0x0f, 0xf0][..]),
            Err(Error::Encoding)
        ));
    }
}

#[test]
fn compact23_reorders_inherited_virtual_tokens() {
    let mut input: &[u8] = &[0, 0xff, 1, 2];
    let (mapping, legacy_count) = read_token_mapping(&mut input, 3, 2).unwrap();
    assert!(input.is_empty());
    assert_eq!(legacy_count, 2);
    assert_eq!(mapping.parent_token(2), Some(1));
    assert_eq!(mapping.child_token(1), Some(2));
    assert_eq!(mapping.parent_token(1), None);
    let mut descending: &[u8] = &[0, 2, 1, 3];
    assert!(matches!(
        read_token_mapping(&mut descending, 3, 3),
        Err(Error::Encoding)
    ));
}

#[test]
fn compact_library_accepts_resources_and_checks_their_payload_lengths() {
    let base = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/virtual-token-mapping/base.der"
    ));
    assert!(PackageCode::link(base, &[]).is_ok());
    let mut block = base.to_vec();
    let size = component_range(base, 2).start + 24;
    block[size..size + 4].copy_from_slice(&10u32.to_be_bytes());
    block.extend([13, 0, 0, 0, 10, 0, 1, 0, 7, 0, 0, 0, 2, 0xaa, 0x55]);
    let (_, _, library) = PackageCode::link(&block, &[]).unwrap();
    assert_eq!(
        library.exports().library_resources.as_ref().unwrap()[&7].as_ref(),
        &[0xaa, 0x55]
    );
    let length = block.len() - 3;
    block[length] = 3;
    assert!(matches!(
        PackageCode::link(&block, &[]),
        Err(Error::Encoding)
    ));
}

#[test]
fn cap_header_distinguishes_bad_magic_from_unavailable_runtime() {
    let sample = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/echo.der"
    ));
    Package::link(sample).unwrap();
    let header = component_range(sample, 1).start;
    let mut wrong_magic = sample.to_vec();
    wrong_magic[header] = 0;
    assert!(matches!(Package::link(&wrong_magic), Err(Error::Encoding)));
    for version in [[0, 2], [4, 2], [1, 3]] {
        let mut other_version = sample.to_vec();
        other_version[header + 4..header + 6].copy_from_slice(&version);
        assert!(matches!(
            Package::link(&other_version),
            Err(Error::RequiredRuntime)
        ));
    }
}

#[test]
fn stripped_helper_records_its_constant_interfaces() {
    let block = load_block(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/compact-counter.der"
    ));
    let mut parsed = parse_components(block).unwrap();
    let mut imports = parsed.standard[4].unwrap().to_vec();
    let package = 0x80 | imports[0];
    let sim = package + 1;
    imports[0] += 2;
    imports.extend([
        2, 1, 16, 0xa0, 0, 0, 0, 9, 0, 5, 255, 255, 255, 255, 0x89, 0x11, 0, 0, 0,
    ]);
    imports.extend([
        6, 2, 16, 0xa0, 0, 0, 0, 9, 0, 3, 255, 255, 255, 255, 0x89, 0x10, 0x71, 0, 2,
    ]);
    let mut class = parsed.standard[6].unwrap().to_vec();
    let helper = 28;
    class[helper] += 3;
    class.extend([package, 1, 0, 0x81, 0, 0, sim, 0, 0]);
    let mut directory = parsed.standard[2].unwrap().to_vec();
    let count = directory.len() - 3;
    directory[count] = imports[0];
    for (tag, data) in [(4, &imports), (6, &class)] {
        directory[2 * tag - 2..2 * tag].copy_from_slice(&(data.len() as u16).to_be_bytes());
        parsed.standard[tag] = Some(data);
    }
    parsed.standard[2] = Some(&directory);
    let modules = Package::link_against(&parsed, &[]).unwrap();
    for id in [
        u16::from_be_bytes([package, 1]),
        0x8100,
        u16::from_be_bytes([sim, 0]),
    ] {
        assert_eq!(
            modules[0]
                .interfaces
                .implementations
                .get(&(Some(helper as u16), id))
                .map(Vec::as_slice),
            Some([].as_slice())
        );
    }
}
