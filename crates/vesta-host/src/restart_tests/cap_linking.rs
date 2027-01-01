use super::*;
use crate::storage::access::registry as registry_records;
#[cfg(test)]
use crate::storage::testing::{Fault, Write};

const OBJECT_CALL_PACKAGES: [&[u8]; 3] = [
    include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/library-static-dependencies/object-signatures/base.der"
    ),
    include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/library-static-dependencies/object-signatures/bridge.der"
    ),
    include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/library-static-dependencies/object-signatures/client.der"
    ),
];

const STATIC_CALL_PACKAGES: [&[u8]; 3] = [
    include_bytes!("../../../vesta-testkit/fixtures/javacard/library-static-dependencies/base.der"),
    include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/library-static-dependencies/bridge.der"
    ),
    include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/library-static-dependencies/client.der"
    ),
];

#[test]
#[ignore = "requires the TS.48 UPP in VESTA_TS48_DER"]
fn custom_cap_components_preserve_optional_packages_on_reopen() {
    let base = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    let mut fields = der::single(
        include_bytes!("../../../vesta-testkit/fixtures/javacard/echo.der"),
        0xa8,
    )
    .unwrap();
    let header = der::next(&mut fields, 0xa0).unwrap().raw;
    let mut load = der::next(&mut fields, 0xa1).unwrap().value;
    let aid = der::next(&mut load, 0x4f).unwrap().raw;
    let mut cap = der::single(load, 0xc4).unwrap().to_vec();
    // This compact 2.1 fixture starts with the Header and Directory.
    assert_eq!(cap[0], 1);
    let dir = 3 + usize::from(u16::from_be_bytes([cap[1], cap[2]]));
    assert_eq!(cap[dir], 2);
    let size = u16::from_be_bytes([cap[dir + 1], cap[dir + 2]]);
    let end = dir + 3 + usize::from(size);
    assert_eq!(cap[end - 1], 0);
    let entry = [254, 0, 1, 5, 0xf0, 1, 2, 3, 4];
    let new_size = (size + entry.len() as u16).to_be_bytes();
    cap[dir + 1..dir + 3].copy_from_slice(&new_size);
    cap[dir + 5..dir + 7].copy_from_slice(&new_size);
    cap[end - 1] = 1;
    cap.splice(end..end, entry);
    cap.extend([254, 0, 1, 0x42]);
    let load = der::wrap(0xa1, &[aid, &der::wrap(0xc4, &cap)].concat());
    let optional = der::wrap(0xa8, &[header, &load, fields].concat());
    let (prefix, end) = base.split_at(base.len() - 9);
    let mut upp = prefix.to_vec();
    append_optional_packages(&mut upp, &optional);
    upp.extend(end);

    let path = database_with_upp("custom-components", &upp, None);
    let host = Host::open(&path, None).unwrap();
    assert_eq!(host.card.profiles()[0].image.applets.len(), 1);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn static_array_reference_writes_preserve_optional_packages_on_reopen() {
    check_optional_package_replay(
        include_bytes!("../../../vesta-testkit/fixtures/javacard/static-array-reassignment.der"),
        "static-array-reference",
        2,
    );
}

#[test]
fn stripped_compact_counter_relinks_both_instances_on_reopen() {
    check_optional_package_replay(
        include_bytes!("../../../vesta-testkit/fixtures/javacard/compact-counter.der"),
        "compact-counter",
        2,
    );
}

#[test]
fn stripped_marker_interfaces_preserve_optional_packages_on_reopen() {
    let library =
        include_bytes!("../../../vesta-testkit/fixtures/javacard/stripped-marker/base.der");
    let client =
        include_bytes!("../../../vesta-testkit/fixtures/javacard/stripped-marker/client.der");
    check_optional_package_replay(
        &[library.as_slice(), client.as_slice()].concat(),
        "stripped-marker-interfaces",
        1,
    );
}

#[test]
fn ordinary_library_interfaces_preserve_optional_packages_on_reopen() {
    let library =
        include_bytes!("../../../vesta-testkit/fixtures/javacard/ordinary-interface/api.der");
    let client =
        include_bytes!("../../../vesta-testkit/fixtures/javacard/ordinary-interface/client.der");
    check_optional_package_replay(
        &[library.as_slice(), client.as_slice()].concat(),
        "ordinary-interfaces",
        1,
    );
}

#[test]
fn descriptorless_arrays_preserve_optional_packages_on_reopen() {
    check_optional_package_replay(
        include_bytes!("../../../vesta-testkit/fixtures/javacard/stripped-array-image.der"),
        "descriptorless-arrays",
        2,
    );
}

#[test]
fn library_classes_preserve_optional_packages_on_reopen() {
    let base = include_bytes!("../../../vesta-testkit/fixtures/javacard/inheritance/base.der");
    let client = include_bytes!("../../../vesta-testkit/fixtures/javacard/inheritance/client.der");
    check_optional_package_replay(
        &[base.as_slice(), client.as_slice()].concat(),
        "library-classes",
        1,
    );
}

#[test]
fn protected_library_methods_preserve_optional_packages_on_reopen() {
    let api = include_bytes!("../../../vesta-testkit/fixtures/javacard/protected-methods/base.der");
    let client =
        include_bytes!("../../../vesta-testkit/fixtures/javacard/protected-methods/client.der");
    check_optional_package_replay(
        &[api.as_slice(), client.as_slice()].concat(),
        "protected-library-methods",
        1,
    );
}

#[test]
fn protected_library_statics_preserve_optional_packages_on_reopen() {
    let api = include_bytes!("../../../vesta-testkit/fixtures/javacard/protected-statics/base.der");
    let client =
        include_bytes!("../../../vesta-testkit/fixtures/javacard/protected-statics/client.der");
    check_optional_package_replay(
        &[api.as_slice(), client.as_slice()].concat(),
        "protected-library-statics",
        1,
    );
}

#[test]
fn library_array_methods_preserve_optional_packages_on_reopen() {
    let api =
        include_bytes!("../../../vesta-testkit/fixtures/javacard/library-array-methods/base.der");
    let client =
        include_bytes!("../../../vesta-testkit/fixtures/javacard/library-array-methods/client.der");
    check_optional_package_replay(
        &[api.as_slice(), client.as_slice()].concat(),
        "library-array-methods",
        1,
    );
}

#[test]
fn library_class_signatures_preserve_optional_packages_on_reopen() {
    let api = include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/library-class-signatures/base.der"
    );
    let client = include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/library-class-signatures/client.der"
    );
    check_optional_package_replay(
        &[api.as_slice(), client.as_slice()].concat(),
        "library-class-signatures",
        1,
    );
}

#[test]
fn stripped_local_reference_fields_preserve_optional_packages_on_reopen() {
    check_optional_package_replay(
        include_bytes!("../../../vesta-testkit/fixtures/javacard/stripped-local-references.der"),
        "stripped-local-reference-fields",
        1,
    );
}

#[test]
fn stripped_client_restores_imported_reference_fields() {
    let base = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.6.5-v3.der");
    let provider = include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/library-reference-fields/base.der"
    );
    let client = include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/library-reference-fields/stripped-client.der"
    );
    let (prefix, end) = base.split_at(base.len() - 10);
    let mut prefix = prefix.to_vec();
    append_optional_packages(&mut prefix, provider);
    append_optional_packages(&mut prefix, client);
    prefix.extend(end);

    let path = database_with_upp("stripped-imported-fields", &prefix, None);
    let mut host = open_ota_terminal(&path, None);
    assert_eq!(host.transmit(&hex("00a4040c07f0564553f20101")), hex("9000"));
    assert_eq!(host.transmit(&hex("804080ff04")), hex("0180ff019000"));
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn library_covariant_array_return_keeps_its_type_on_reopen() {
    let base = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.6.5-v3.der");
    let (prefix, end) = base.split_at(base.len() - 10);
    let mut prefix = prefix.to_vec();
    macro_rules! fixture {
        ($name:literal) => {
            include_bytes!(concat!(
                "../../../vesta-testkit/fixtures/javacard/library-indirect-types/",
                $name,
                ".der"
            ))
        };
    }
    append_optional_packages(&mut prefix, fixture!("cross-interfaces/base"));
    append_optional_packages(&mut prefix, fixture!("cross-interfaces/child"));
    for (name, bridge, client) in [
        (
            "covariant-array-return",
            fixture!("covariant-return/bridge").as_slice(),
            fixture!("covariant-return/client").as_slice(),
        ),
        (
            "object-array-return",
            fixture!("cross-interfaces/bridge").as_slice(),
            fixture!("client").as_slice(),
        ),
    ] {
        let mut upp = prefix.clone();
        append_optional_packages(&mut upp, bridge);
        append_optional_packages(&mut upp, client);
        upp.extend(end);
        let path = database_with_upp(name, &upp, None);
        for ins in [0x40, 0x41] {
            let mut host = open_ota_terminal(&path, None);
            assert_eq!(host.transmit(&hex("00a4040c06f0564553e901")), hex("9000"));
            assert_eq!(host.transmit(&[0x80, ins, 0, 0, 2]), hex("03019000"));
        }
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
fn external_object_signatures_survive_database_reopen() {
    let base = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.6.5-v3.der");
    let (prefix, end) = base.split_at(base.len() - 10);
    let [provider, bridge, client] = OBJECT_CALL_PACKAGES;
    let mut upp = prefix.to_vec();
    for scalar in &STATIC_CALL_PACKAGES[..2] {
        append_optional_packages(&mut upp, scalar);
    }
    append_optional_packages(&mut upp, provider);
    append_optional_packages(&mut upp, bridge);
    append_optional_packages(&mut upp, client);
    upp.extend(end);

    let path = database_with_upp("external-object-signatures", &upp, None);
    for ins in [0x40, 0x41] {
        let mut host = open_ota_terminal(&path, None);
        assert_eq!(host.transmit(&hex("00a4040c07f0564553c30101")), hex("9000"));
        assert_eq!(host.transmit(&[0x80, ins, 0, 0, 2]), hex("07019000"));
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
fn external_static_library_call_survives_database_reopen() {
    let base = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.6.5-v3.der");
    let (prefix, end) = base.split_at(base.len() - 10);
    let [scalar_provider, bridge, client] = STATIC_CALL_PACKAGES;
    let reference_provider = include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/library-static-dependencies/null-array/base.der"
    );
    for provider in [scalar_provider, reference_provider] {
        let mut upp = prefix.to_vec();
        for package in [provider, bridge, client] {
            append_optional_packages(&mut upp, package);
        }
        upp.extend(end);
        let path = database_with_upp("external-static-call", &upp, None);
        for (command, response) in [
            ("8040110502", "030c9000"),
            ("8041000002", "030c9000"),
            ("8040030202", "03019000"),
        ] {
            let mut host = open_ota_terminal(&path, None);
            assert_eq!(host.transmit(&hex("00a4040c07f0564553ec0101")), hex("9000"));
            assert_eq!(host.transmit(&hex(command)), hex(response));
        }
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
fn mutable_library_array_rolls_back_failed_writes_and_reopens() {
    let [_, bridge, client] = STATIC_CALL_PACKAGES;
    let provider = include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/library-static-dependencies/mutable-array/base.der"
    );
    let base = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.6.5-v3.der");
    let (prefix, end) = base.split_at(base.len() - 10);
    let mut upp = prefix.to_vec();
    for package in [provider.as_slice(), bridge, client] {
        append_optional_packages(&mut upp, package);
    }
    upp.extend(end);
    let path = database_with_upp("mutable-library-array", &upp, None);
    let open = || {
        let mut host = open_ota_terminal(&path, None);
        assert_eq!(host.transmit(&hex("00a4040c07f0564553ec0101")), hex("9000"));
        host
    };
    let mut host = open();
    assert_eq!(host.transmit(&hex("8040070602")), hex("02fa9000"));
    drop(host);
    let mut host = open();
    host.db
        .fail_write(Fault::new(Write::Insert, "package_static_fields"));
    assert_eq!(host.transmit(&hex("8040090102")), hex("6581"));
    drop(host);
    let mut host = open();
    assert_eq!(host.transmit(&hex("8040080102")), hex("03069000"));
    drop(host);
    std::fs::remove_file(path).unwrap();
}

fn database_with_dynamic_packages(name: &str, packages: &[&[u8]]) -> std::path::PathBuf {
    let base = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.6.5-v3.der");
    let path = database_with_upp(name, base, None);
    let mut image = profile_image(base).unwrap();
    for fixture in packages {
        let mut fields = der::single(fixture, 0xa8).unwrap();
        der::next(&mut fields, 0xa0).unwrap();
        while !fields.is_empty() {
            image
                .apply_gp_record(der::take(&mut fields).unwrap().raw, ApduTransport::T0)
                .unwrap();
        }
    }
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.add_profile(CardProfile {
        image: image.into(),
        details: Default::default(),
        isdp_aid: vesta_card::FIRST_ISDP_AID.to_vec(),
        provider: Some(String::new()),
        name: Some(String::new()),
        nickname: Default::default(),
        class: 2,
        enabled: true,
    })
    .unwrap();
    let db = Store::open(&path).unwrap();
    let tx = db.transaction().unwrap();
    crate::storage::sync(&card, &tx, &crate::storage::enabled_profiles(&card), None).unwrap();
    tx.commit().unwrap();
    drop(db);
    path
}

#[test]
fn hidden_owner_static_field_survives_upp_and_gp_reopen() {
    let provider = include_bytes!("../../../vesta-testkit/fixtures/javacard/library-protected-static-fields/local-owner/base.der");
    let client = include_bytes!("../../../vesta-testkit/fixtures/javacard/library-protected-static-fields/local-owner/client.der");
    check_static_field_reopen(
        provider,
        client,
        "00a4040c08f0564553c0020101",
        "8040000002",
        ["00019000", "00029000"],
    );
}

#[test]
fn exported_static_field_survives_upp_and_gp_reopen() {
    let provider = include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/library-protected-static-fields/base.der"
    );
    let client = include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/library-protected-static-fields/client.der"
    );
    check_static_field_reopen(
        provider,
        client,
        "00a4040c08f0564553d5020101",
        "8040000004",
        ["000100019000", "000200029000"],
    );
}

fn check_static_field_reopen(
    provider: &[u8],
    client: &[u8],
    select: &str,
    command: &str,
    responses: [&str; 2],
) {
    let base = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.6.5-v3.der");
    let (prefix, end) = base.split_at(base.len() - 10);
    let mut upp = prefix.to_vec();
    append_optional_packages(&mut upp, provider);
    append_optional_packages(&mut upp, client);
    upp.extend(end);
    let select = hex(select);
    let command = hex(command);
    for path in [
        database_with_upp("protected-static-upp", &upp, None),
        database_with_dynamic_packages("protected-static-dynamic", &[provider, client]),
    ] {
        for response in responses {
            let mut host = open_ota_terminal(&path, None);
            assert_eq!(host.transmit(&select), hex("9000"));
            assert_eq!(host.transmit(&command), hex(response));
        }
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
fn library_static_field_dependencies_reopen_after_upp_and_gp_install() {
    let packages: [&[u8]; 3] = [
        include_bytes!(
            "../../../vesta-testkit/fixtures/javacard/library-static-field-dependencies/base.der"
        ),
        include_bytes!(
            "../../../vesta-testkit/fixtures/javacard/library-static-field-dependencies/bridge.der"
        ),
        include_bytes!(
            "../../../vesta-testkit/fixtures/javacard/library-static-field-dependencies/client.der"
        ),
    ];
    let base = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.6.5-v3.der");
    let (prefix, end) = base.split_at(base.len() - 10);
    let mut upp = prefix.to_vec();
    for package in packages {
        append_optional_packages(&mut upp, package);
    }
    upp.extend(end);
    let select = hex("00a4040c08f0564553c5030101");
    for path in [
        database_with_upp("bridge-field-upp", &upp, None),
        database_with_dynamic_packages("bridge-field-gp", &packages),
    ] {
        for (instruction, expected) in [(0x40, 1), (0x42, 1), (0x41, 1), (0x40, 2)] {
            let mut host = open_ota_terminal(&path, None);
            assert_eq!(host.transmit(&select), hex("9000"));
            assert_eq!(
                host.transmit(&[0x80, instruction, 0, 0, 4]),
                [0, expected, 0, expected, 0x90, 0]
            );
        }
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
fn library_virtual_dependencies_reopen_after_upp_and_gp_install() {
    let packages: [&[u8]; 3] = [
        include_bytes!(
            "../../../vesta-testkit/fixtures/javacard/library-virtual-dependencies/base.der"
        ),
        include_bytes!(
            "../../../vesta-testkit/fixtures/javacard/library-virtual-dependencies/bridge.der"
        ),
        include_bytes!(
            "../../../vesta-testkit/fixtures/javacard/library-virtual-dependencies/client.der"
        ),
    ];
    let base = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.6.5-v3.der");
    let (prefix, end) = base.split_at(base.len() - 10);
    let mut upp = prefix.to_vec();
    append_optional_packages(&mut upp, packages[0]);
    for package in &packages[1..] {
        append_optional_packages(&mut upp, package);
    }
    upp.extend(end);
    let select = hex("00a4040c08f0564553c7030101");
    for path in [
        database_with_upp("bridge-virtual-upp", &upp, None),
        database_with_dynamic_packages("bridge-virtual-gp", &packages),
    ] {
        for _ in 0..2 {
            let mut host = open_ota_terminal(&path, None);
            assert_eq!(host.transmit(&select), hex("9000"));
            assert_eq!(
                host.transmit(&[0x80, 0x40, 0, 0, 4]),
                [0, 42, 0, 73, 0x90, 0]
            );
        }
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
fn constructed_indirect_library_object_survives_reopen() {
    let packages: [&[u8]; 3] = [
        include_bytes!("../../../vesta-testkit/fixtures/javacard/library-construction-dependency/hidden/item.der"),
        include_bytes!("../../../vesta-testkit/fixtures/javacard/library-construction-dependency/hidden/factory.der"),
        include_bytes!("../../../vesta-testkit/fixtures/javacard/library-construction-dependency/hidden/client.der"),
    ];
    let base = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.6.5-v3.der");
    let (prefix, end) = base.split_at(base.len() - 10);
    let mut upp = prefix.to_vec();
    for package in packages {
        append_optional_packages(&mut upp, package);
    }
    upp.extend(end);
    let select = hex("00a4040c08f0564553d8030101");
    for path in [
        database_with_upp("factory-object-upp", &upp, None),
        database_with_dynamic_packages("factory-object-gp", &packages),
    ] {
        // The first command creates and saves an instance of a class outside
        // the applet's imports. The second command reads its field after reopen.
        for instruction in [0x40, 0x41] {
            let mut host = open_ota_terminal(&path, None);
            assert_eq!(host.transmit(&select), hex("9000"));
            assert_eq!(
                host.transmit(&[0x80, instruction, 0, 0, 2]),
                hex("12349000")
            );
        }
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
fn independent_library_inheritance_survives_reopen() {
    let packages: [&[u8]; 3] = [
        include_bytes!(
            "../../../vesta-testkit/fixtures/javacard/library-subclass-dependency/base.der"
        ),
        include_bytes!(
            "../../../vesta-testkit/fixtures/javacard/library-subclass-dependency/derived.der"
        ),
        include_bytes!(
            "../../../vesta-testkit/fixtures/javacard/library-subclass-dependency/client.der"
        ),
    ];
    let base = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.6.5-v3.der");
    let (prefix, end) = base.split_at(base.len() - 10);
    let mut upp = prefix.to_vec();
    append_optional_packages(&mut upp, packages[0]);
    for package in &packages[1..] {
        append_optional_packages(&mut upp, package);
    }
    upp.extend(end);
    let select = hex("00a4040c08f0564553db030101");
    for path in [
        database_with_upp("inherited-object-upp", &upp, None),
        database_with_dynamic_packages("inherited-object-gp", &packages),
    ] {
        // The client retains the derived object through its base type.
        // INS 41 reads the inherited field without constructing a new object.
        for instruction in [0x40, 0x41] {
            let mut host = open_ota_terminal(&path, None);
            assert_eq!(host.transmit(&select), hex("9000"));
            assert_eq!(
                host.transmit(&[0x80, instruction, 0, 0, 2]),
                hex("002a9000")
            );
        }
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
fn protected_library_constructors_reopen_after_upp_and_gp_install() {
    let base = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.6.5-v3.der");
    let provider = include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/library-protected-constructors/base.der"
    );
    let client = include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/library-protected-constructors/client.der"
    );
    let control =
        include_bytes!("../../../vesta-testkit/fixtures/javacard/library-constructors/base.der");
    let (prefix, end) = base.split_at(base.len() - 10);
    let mut upp = prefix.to_vec();
    append_optional_packages(&mut upp, control);
    append_optional_packages(&mut upp, provider);
    append_optional_packages(&mut upp, client);
    upp.extend(end);
    let select = hex("00a4040c08f0564553d4020101");
    for path in [
        database_with_upp("protected-ctor-upp", &upp, None),
        database_with_dynamic_packages("protected-ctor-gp", &[provider, client]),
    ] {
        for increment in [1, 0] {
            let mut host = open_ota_terminal(&path, None);
            assert_eq!(host.transmit(&select), hex("9000"));
            assert_eq!(
                host.transmit(&[0x80, 0x40, increment, 0, 4]),
                hex("000000269000")
            );
        }
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
fn type_only_library_class_reopens_after_upp_or_gp_install() {
    let base = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.6.5-v3.der");
    let (prefix, end) = base.split_at(base.len() - 10);
    let provider = include_bytes!("../../../vesta-testkit/fixtures/javacard/library-private-constructor/consumer-only/tokens.der");
    let client = include_bytes!("../../../vesta-testkit/fixtures/javacard/library-private-constructor/consumer-only/privateclient.der");
    let mut upp = prefix.to_vec();
    append_optional_packages(&mut upp, provider);
    append_optional_packages(&mut upp, client);
    upp.extend(end);
    let select = hex("00a4040c08f0564553b7020101");
    for path in [
        database_with_upp("type-only-upp", &upp, None),
        database_with_dynamic_packages("type-only-gp", &[provider, client]),
    ] {
        for ins in [0x40, 0x41] {
            let mut host = open_ota_terminal(&path, None);
            assert_eq!(host.transmit(&select), hex("9000"));
            assert_eq!(host.transmit(&[0x80, ins, 0, 0, 2]), hex("01029000"));
        }
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
fn dynamic_external_object_signatures_survive_journal_replay() {
    let path = database_with_dynamic_packages("dynamic-object-signatures", &OBJECT_CALL_PACKAGES);
    let mut host = open_ota_terminal(&path, None);
    let records: u32 = host
        .db
        .query_row(registry_records::COUNT_GP_RECORDS, [], |row| row.get(0))
        .unwrap();
    assert_eq!(records, 4);
    assert_eq!(host.transmit(&hex("00a4040c07f0564553c30101")), hex("9000"));
    assert_eq!(host.transmit(&hex("8040000002")), hex("07019000"));
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn dynamic_external_static_library_call_survives_journal_replay() {
    let path =
        database_with_dynamic_packages("dynamic-external-static-call", &STATIC_CALL_PACKAGES);
    let mut host = open_ota_terminal(&path, None);
    let records: u32 = host
        .db
        .query_row(registry_records::COUNT_GP_RECORDS, [], |row| row.get(0))
        .unwrap();
    assert_eq!(records, 4);
    assert_eq!(host.transmit(&hex("00a4040c07f0564553ec0101")), hex("9000"));
    assert_eq!(host.transmit(&hex("8040110502")), hex("030c9000"));
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn indirect_library_array_and_optional_inventory_survive_redb_reopen() {
    let base = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.6.5-v3.der");
    let (prefix, end) = base.split_at(base.len() - 10);
    let mut upp = prefix.to_vec();
    append_optional_packages(
        &mut upp,
        include_bytes!("../../../vesta-testkit/fixtures/javacard/library-external-types/base.der"),
    );
    append_optional_packages(
        &mut upp,
        include_bytes!(
            "../../../vesta-testkit/fixtures/javacard/library-indirect-types/bridge.der"
        ),
    );
    append_optional_packages(
        &mut upp,
        include_bytes!(
            "../../../vesta-testkit/fixtures/javacard/library-indirect-types/client.der"
        ),
    );
    upp.extend(end);

    let path = database_with_upp("indirect-library-array", &upp, None);
    let select = hex("00a4040c06f0564553e901");
    for ins in [0x40, 0x41] {
        let mut host = open_ota_terminal(&path, None);
        assert_eq!(host.transmit(&select), hex("9000"));
        // The first command creates the array, the second reads it after reopening.
        assert_eq!(host.transmit(&[0x80, ins, 0, 0, 2]), hex("03019000"));
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
fn external_library_types_preserve_linked_packages_on_reopen() {
    let base = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.6.5-v3.der");
    let items =
        include_bytes!("../../../vesta-testkit/fixtures/javacard/library-external-types/base.der");
    let bridge = include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/library-external-types/bridge.der"
    );
    let client = include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/library-external-types/client.der"
    );
    let (prefix, end) = base.split_at(base.len() - 10);
    let mut upp = prefix.to_vec();
    append_optional_packages(&mut upp, items);
    append_optional_packages(&mut upp, bridge);
    append_optional_packages(&mut upp, client);
    upp.extend(end);

    let path = database_with_upp("external-library-types", &upp, None);
    let mut host = open_ota_terminal(&path, None);
    assert_eq!(host.transmit(&hex("00a4040c07f0564553b50101")), hex("9000"));
    assert_eq!(host.transmit(&hex("8040000002")), hex("01019000"));
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn library_reference_fields_preserve_optional_packages_on_reopen() {
    let api = include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/library-reference-fields/base.der"
    );
    let client = include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/library-reference-fields/client.der"
    );
    check_optional_package_replay(
        &[api.as_slice(), client.as_slice()].concat(),
        "library-reference-fields",
        1,
    );
}

#[test]
fn library_interface_signatures_preserve_optional_packages_on_reopen() {
    let api = include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/library-interface-signatures/base.der"
    );
    let client = include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/library-interface-signatures/client.der"
    );
    check_optional_package_replay(
        &[api.as_slice(), client.as_slice()].concat(),
        "library-interface-signatures",
        1,
    );
}

#[test]
fn library_typed_fields_preserve_optional_packages_on_reopen() {
    let api =
        include_bytes!("../../../vesta-testkit/fixtures/javacard/library-typed-fields/base.der");
    let client =
        include_bytes!("../../../vesta-testkit/fixtures/javacard/library-typed-fields/client.der");
    check_optional_package_replay(
        &[api.as_slice(), client.as_slice()].concat(),
        "library-typed-fields",
        1,
    );
}

#[test]
fn imported_exception_and_platform_exception_dispatch_after_redb_reopen() {
    let base = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.6.5-v3.der");
    let (prefix, end) = base.split_at(base.len() - 10);
    let mut upp = prefix.to_vec();
    append_optional_packages(
        &mut upp,
        include_bytes!(
            "../../../vesta-testkit/fixtures/javacard/library-exception-classes/base.der"
        ),
    );
    append_optional_packages(
        &mut upp,
        include_bytes!(
            "../../../vesta-testkit/fixtures/javacard/library-exception-classes/match/client.der"
        ),
    );
    upp.extend(end);
    let path = database_with_upp("imported-exception-dispatch", &upp, None);
    for _ in 0..2 {
        let mut host = open_ota_terminal(&path, None);
        assert_eq!(host.transmit(&hex("00a4040c07f0564553b90101")), hex("9000"));
        assert_eq!(host.transmit(&hex("8040000002")), hex("00029000"));
        assert_eq!(host.transmit(&hex("8041000002")), hex("01019000"));
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
fn library_exception_classes_preserve_optional_packages_on_reopen() {
    let api = include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/library-exception-classes/base.der"
    );
    let client = include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/library-exception-classes/client.der"
    );
    check_optional_package_replay(
        &[api.as_slice(), client.as_slice()].concat(),
        "library-exception-classes",
        1,
    );
}

#[test]
fn library_class_array_signatures_preserve_optional_packages_on_reopen() {
    let api =
        include_bytes!("../../../vesta-testkit/fixtures/javacard/library-class-arrays/base.der");
    let client =
        include_bytes!("../../../vesta-testkit/fixtures/javacard/library-class-arrays/client.der");
    check_optional_package_replay(
        &[api.as_slice(), client.as_slice()].concat(),
        "library-class-arrays",
        1,
    );
}

#[test]
fn library_exception_handlers_preserve_optional_packages_on_reopen() {
    let api = include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/library-exception-handlers/base.der"
    );
    let client = include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/library-exception-handlers/client.der"
    );
    check_optional_package_replay(
        &[api.as_slice(), client.as_slice()].concat(),
        "library-exception-handlers",
        1,
    );
}

#[test]
fn library_field_access_preserve_optional_packages_on_reopen() {
    let api =
        include_bytes!("../../../vesta-testkit/fixtures/javacard/library-field-access/base.der");
    let client =
        include_bytes!("../../../vesta-testkit/fixtures/javacard/library-field-access/client.der");
    check_optional_package_replay(
        &[api.as_slice(), client.as_slice()].concat(),
        "library-field-access",
        1,
    );
}

#[test]
fn library_object_methods_preserve_optional_packages_on_reopen() {
    let api =
        include_bytes!("../../../vesta-testkit/fixtures/javacard/library-object-methods/base.der");
    let client = include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/library-object-methods/client.der"
    );
    check_optional_package_replay(
        &[api.as_slice(), client.as_slice()].concat(),
        "library-object-methods",
        1,
    );
}

#[test]
fn library_constructor_delegation_preserve_optional_packages_on_reopen() {
    let api =
        include_bytes!("../../../vesta-testkit/fixtures/javacard/library-delegation/base.der");
    let client =
        include_bytes!("../../../vesta-testkit/fixtures/javacard/library-constructors/client.der");
    check_optional_package_replay(
        &[api.as_slice(), client.as_slice()].concat(),
        "library-constructor-delegation",
        1,
    );
}

#[test]
fn protected_library_fields_preserve_optional_packages_on_reopen() {
    let api = include_bytes!("../../../vesta-testkit/fixtures/javacard/protected-fields/base.der");
    let client =
        include_bytes!("../../../vesta-testkit/fixtures/javacard/protected-fields/client.der");
    check_optional_package_replay(
        &[api.as_slice(), client.as_slice()].concat(),
        "protected-library-fields",
        1,
    );
}

#[test]
fn library_constructors_preserve_optional_packages_on_reopen() {
    let api =
        include_bytes!("../../../vesta-testkit/fixtures/javacard/library-constructors/base.der");
    let client =
        include_bytes!("../../../vesta-testkit/fixtures/javacard/library-constructors/client.der");
    check_optional_package_replay(
        &[api.as_slice(), client.as_slice()].concat(),
        "library-constructors",
        1,
    );
}

#[test]
fn library_instance_fields_preserve_optional_packages_on_reopen() {
    let base = include_bytes!("../../../vesta-testkit/fixtures/javacard/library-fields/base.der");
    let client =
        include_bytes!("../../../vesta-testkit/fixtures/javacard/library-fields/client.der");
    check_optional_package_replay(
        &[base.as_slice(), client.as_slice()].concat(),
        "library-instance-fields",
        1,
    );
}

#[test]
fn lang_exception_objects_preserve_optional_packages_on_reopen() {
    check_optional_package_replay(
        include_bytes!("../../../vesta-testkit/fixtures/javacard/lang-exception-objects.der"),
        "lang-exception-objects",
        1,
    );
}

#[test]
fn io_exception_objects_preserve_optional_packages_on_reopen() {
    check_optional_package_replay(
        include_bytes!("../../../vesta-testkit/fixtures/javacard/io-exception.der"),
        "io-exception",
        1,
    );
}

#[test]
fn dynamic_toolkit_exception_survives_journal_replay() {
    let fixture = include_bytes!("../../../vesta-testkit/fixtures/javacard/toolkit-exception.der");
    let path = database_with_dynamic_packages("dynamic-toolkit-exception", &[fixture]);
    let mut host = open_ota_terminal(&path, None);
    assert_eq!(host.transmit(&hex("00a4040c07f0564553540101")), hex("9000"));
    assert_eq!(host.transmit(&hex("8040000006")), hex("135724687e019000"));
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn toolkit_exception_reasons_survive_redb_reopen() {
    let base = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.6.5-v3.der");
    let (prefix, end) = base.split_at(base.len() - 10);
    let mut upp = prefix.to_vec();
    append_optional_packages(
        &mut upp,
        include_bytes!("../../../vesta-testkit/fixtures/javacard/toolkit-exception.der"),
    );
    upp.extend(end);
    let select = hex("00a4040c07f0564553540101");
    for mode in PORT_MODES {
        let path = database_with_upp("toolkit-reasons", &upp, mode.map(|m| (1, m)));
        let mut host = open_ota_terminal(&path, mode);
        assert_eq!(host.transmit(&select), hex("9000"));
        assert_eq!(host.transmit(&hex("8041fedc06")), hex("fedc24687e019000"));
        assert_eq!(host.transmit(&hex("8042800006")), hex("fedc80007e019000"));
        drop(host);

        let mut host = open_ota_terminal(&path, mode);
        assert_eq!(host.transmit(&select), hex("9000"));
        assert_eq!(host.transmit(&hex("8040000006")), hex("fedc80007e019000"));
        drop(host);
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
fn toolkit_exception_objects_preserve_optional_packages_on_reopen() {
    check_optional_package_replay(
        include_bytes!("../../../vesta-testkit/fixtures/javacard/toolkit-exception.der"),
        "toolkit-exception",
        1,
    );
}

#[test]
fn uicc_exception_objects_preserve_optional_packages_on_reopen() {
    check_optional_package_replay(
        include_bytes!("../../../vesta-testkit/fixtures/javacard/uicc-exception.der"),
        "uicc-exception",
        1,
    );
}

#[test]
fn typed_arrays_preserve_optional_packages_on_reopen() {
    check_optional_package_replay(
        include_bytes!("../../../vesta-testkit/fixtures/javacard/typed-arrays.der"),
        "typed-arrays",
        1,
    );
}

#[test]
fn short_group_swap_replays_without_an_int_declaration() {
    let mut fixture =
        include_bytes!("../../../vesta-testkit/fixtures/javacard/word-stack.der").to_vec();
    // Replace the int computation with two groups of short values. Keep all
    // original branch targets and constant-pool operand locations.
    let start = fixture
        .windows(8)
        .position(|w| w == [11, 12, 13, 14, 0x3f, 0x48, 0x40, 0x22])
        .unwrap();
    let end = start
        + fixture[start..]
            .windows(3)
            .position(|w| w == [0x11, 0x6a, 0x21])
            .unwrap();
    fixture[start..end].fill(0);
    fixture[start..start + 8].copy_from_slice(&[4, 5, 6, 7, 0x40, 0x22, 0x3c, 0x3c]);
    let header = fixture
        .windows(4)
        .position(|w| w == [0xde, 0xca, 0xff, 0xed])
        .unwrap();
    fixture[header + 6] &= !1; // The package no longer uses int.
    check_optional_package_replay(&fixture, "short-group-swap", 1);
}

#[test]
fn shared_ordinary_object_survives_redb_reopen() {
    let base = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.6.5-v3.der");
    let (prefix, end) = base.split_at(base.len() - 10);
    let mut upp = prefix.to_vec();
    append_optional_packages(
        &mut upp,
        include_bytes!("../../../vesta-testkit/fixtures/javacard/package-object-graph.der"),
    );
    upp.extend(end);
    let path = database_with_upp("shared-object-reopen", &upp, None);
    let writer = hex("00a4040c07f0564553f60101");
    let reader = hex("00a4040c07f0564553f60102");

    let mut host = open_ota_terminal(&path, None);
    assert_eq!(host.transmit(&writer), hex("9000"));
    for command in ["80400b00", "80410000", "80440000"] {
        assert_eq!(host.transmit(&hex(command)), hex("9000"));
    }
    assert_eq!(host.transmit(&reader), hex("9000"));
    for command in ["80401600", "80440000", "80452100", "80462c00"] {
        assert_eq!(host.transmit(&hex(command)), hex("9000"));
    }
    drop(host);

    let mut host = open_ota_terminal(&path, None);
    for (select, expected) in [(writer, "212101019000"), (reader, "162100019000")] {
        assert_eq!(host.transmit(&select), hex("9000"));
        assert_eq!(host.transmit(&hex("8047000004")), hex(expected));
    }
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the TS.48 UPP in VESTA_TS48_DER"]
fn mixed_word_stack_reopens_in_all_port_layouts() {
    let base = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    let (prefix, end) = base.split_at(base.len() - 9);
    let mut upp = prefix.to_vec();
    append_optional_packages(
        &mut upp,
        include_bytes!("../../../vesta-testkit/fixtures/javacard/word-stack.der"),
    );
    upp.extend(end);
    for ports in [
        None,
        Some((1, MepMode::B)),
        Some((1, MepMode::A2)),
        Some((1, MepMode::A1)),
    ] {
        let path = database_with_upp("mixed-stack", &upp, ports);
        let mut host = open_ota_terminal(&path, ports.map(|(_, mode)| mode));
        assert_eq!(host.transmit(&hex("00a4040c07f0564553540101")), hex("9000"));
        assert_eq!(host.transmit(&hex("80400000")), hex("6a21"));
        drop(host);
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
#[ignore = "requires the TS.48 UPP in VESTA_TS48_DER"]
fn static_library_reopen_restores_the_installed_client() {
    let base = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    let (prefix, end) = base.split_at(base.len() - 9);
    let mut upp = prefix.to_vec();
    append_optional_packages(
        &mut upp,
        include_bytes!("../../../vesta-testkit/fixtures/javacard/scalar-library.der"),
    );
    upp.extend(end);
    let instance = hex("f0564553540101");
    for ports in [
        None,
        Some((1, MepMode::B)),
        Some((1, MepMode::A2)),
        Some((1, MepMode::A1)),
    ] {
        let path = database_with_upp("static-library", &upp, ports);
        let host = Host::open(&path, None).unwrap();
        let image = &host.card.profiles()[0].image;
        assert!(image.applets.iter().any(|a| a.aid() == instance));
        drop(host);
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
#[ignore = "requires the TS.48 UPP in VESTA_TS48_DER"]
fn scalar_library_fields_reopen_with_and_without_a_client() {
    let base = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    let (prefix, end) = base.split_at(base.len() - 9);
    let fixture =
        include_bytes!("../../../vesta-testkit/fixtures/javacard/scalar-field-library.der");
    let library = hex("f056455355");
    let mut client = fixture.as_slice();
    der::next(&mut client, 0xa8).unwrap();
    let library_pe = &fixture[..fixture.len() - client.len()];

    for ports in [
        None,
        Some((1, MepMode::B)),
        Some((1, MepMode::A2)),
        Some((1, MepMode::A1)),
    ] {
        for with_client in [false, true] {
            let mut upp = prefix.to_vec();
            append_optional_packages(&mut upp, if with_client { fixture } else { library_pe });
            upp.extend(end);
            let path = database_with_upp("scalar-field-reopen", &upp, ports);
            let mut host = open_ota_terminal(&path, ports.map(|(_, mode)| mode));
            let image = &host.card.profiles()[0].image;
            assert_eq!(!image.applets.is_empty(), with_client);
            let words: Vec<u8> = host
                .db
                .query_row(
                    registry_records::PACKAGE_STATIC_FIELDS_FIELDS_BY_AID,
                    [&library],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(words.len(), 6);
            if with_client {
                assert_eq!(host.transmit(&hex("00a4040c07f0564553540101")), hex("9000"));
                assert_eq!(host.transmit(&hex("8040000006")), hex("1234010203049000"));
                assert_eq!(host.transmit(&hex("80410300")), hex("9000"));
            }
            drop(host);

            let mut host = open_ota_terminal(&path, ports.map(|(_, mode)| mode));
            assert_eq!(
                host.card.profiles()[0]
                    .image
                    .modified_package_fields()
                    .count(),
                0
            );
            if with_client {
                assert_eq!(host.transmit(&hex("00a4040c07f0564553540102")), hex("9000"));
                assert_eq!(host.transmit(&hex("8040000006")), hex("1237010303059000"));
            }
            host.db
                .execute(
                    registry_records::REMOVE_PACKAGE_STATIC_FIELDS_BY_AID,
                    [&library],
                )
                .unwrap();
            drop(host);
            assert!(Host::open(&path, None).is_err());
            std::fs::remove_file(path).unwrap();
        }
    }
}

#[test]
#[ignore = "requires the TS.48 UPP in VESTA_TS48_DER"]
fn nested_library_reopen_preserves_mixed_optional_packages() {
    let base = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    let (prefix, end) = base.split_at(base.len() - 9);
    let scalar = include_bytes!("../../../vesta-testkit/fixtures/javacard/scalar-library.der");
    let scalar_aid = hex("f056455355");
    let distinct_aid = hex("f056455356");
    let mut scalar_pe = der::next(&mut scalar.as_slice(), 0xa8)
        .unwrap()
        .value
        .to_vec();
    // Give the ordinary scalar library its own package AID and PE identification.
    for index in 0..=scalar_pe.len() - scalar_aid.len() {
        if scalar_pe[index..].starts_with(&scalar_aid) {
            scalar_pe[index..index + distinct_aid.len()].copy_from_slice(&distinct_aid);
        }
    }
    assert_eq!(&scalar_pe[..7], &[0xa0, 5, 0x80, 0, 0x81, 1, 42]);
    scalar_pe[6] = 44;
    let mut mixed = [prefix, &der::wrap(0xa8, &scalar_pe)].concat();
    append_optional_packages(
        &mut mixed,
        include_bytes!("../../../vesta-testkit/fixtures/javacard/nested-library.der"),
    );
    mixed.extend(end);
    let client = hex("f0564553540101");
    for ports in [
        None,
        Some((1, MepMode::B)),
        Some((1, MepMode::A2)),
        Some((1, MepMode::A1)),
    ] {
        let path = database_with_upp("nested-static-library", &mixed, ports);
        let host = Host::open(&path, None).unwrap();
        let image = &host.card.profiles()[0].image;
        assert!(image.load_files().any(|load| load.aid == distinct_aid));
        assert!(image.load_files().any(|load| load.aid == scalar_aid));
        assert!(image.applets.iter().any(|a| a.aid() == client));
        drop(host);
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
fn stripped_array_bindings_preserve_optional_packages_on_reopen() {
    check_optional_package_replay(
        include_bytes!("../../../vesta-testkit/fixtures/javacard/stripped-array-binding.der"),
        "stripped-array-writes",
        2,
    );
}

#[test]
fn stripped_shareable_getter_reopens_with_verified_dispatch() {
    let base = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.6.5-v3.der");
    let fixture = include_bytes!("../../../vesta-testkit/fixtures/javacard/stripped-shareable.der");
    let (prefix, end) = base.split_at(base.len() - 10);
    let mut upp = prefix.to_vec();
    append_optional_packages(&mut upp, fixture);
    upp.extend(end);
    let path = database_with_upp("stripped-shareable-getter", &upp, None);
    let host = Host::open(&path, None).unwrap();
    let image = &host.card.profiles()[0].image;
    assert_eq!(image.applets.len(), 1);
    assert_eq!(
        image.applets[0].process(&[0x80, 0x40, 7, 0, 1], false),
        Ok(vec![1])
    );
    drop(host);
    std::fs::remove_file(path).unwrap();
}

fn with_application_pe(pe: &[u8]) -> Vec<u8> {
    let base = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.6.5-v3.der");
    let (prefix, end) = base.split_at(base.len() - 10);
    assert_eq!(end[0], 0xaa);
    [prefix, pe, end].concat()
}

#[test]
fn saip_load_block_requires_c4() {
    let aid = der::wrap(0x4f, b"abcde");
    for flag in [&[][..], &[0x80, 0]] {
        let head = der::wrap(0xa0, &[flag, &[0x81, 1, 42]].concat());
        let pe = der::wrap(0xa8, &[head, der::wrap(0xa1, &aid)].concat());
        let mut reports = Vec::new();
        let result = vesta_profile::interpret_with_entropy(
            &with_application_pe(&pe),
            ApduTransport::T0,
            platform_entropy,
            |s| reports.push(s),
        );
        assert_eq!(result.err(), Some(vesta_profile::Error::Encoding));
        let report = reports.last().unwrap();
        assert_eq!((report.status, report.identification), (5, Some(42)));
        assert!(report.offset.is_some());
    }
}

#[test]
fn saip_domain_lists_require_an_entry_when_present() {
    let aid = der::wrap(0x4f, b"abcde");
    let instance = der::wrap(
        0xa1,
        &[aid.as_slice(), &aid, &aid, &[0x82, 1, 0x80, 0xc9, 0]].concat(),
    );
    for list in [&[][..], &[0xa2, 0], &[0xa3, 0]] {
        let pe = der::wrap(
            0xa6,
            &[&[0xa0, 5, 0x80, 0, 0x81, 1, 42], instance.as_slice(), list].concat(),
        );
        let mut reports = Vec::new();
        let result = vesta_profile::interpret_with_entropy(
            &with_application_pe(&pe),
            ApduTransport::T0,
            platform_entropy,
            |s| reports.push(s),
        );
        if list.is_empty() {
            result.unwrap();
        } else {
            assert_eq!(result.err(), Some(vesta_profile::Error::Encoding));
            let report = reports.last().unwrap();
            assert_eq!(
                (report.status, report.identification, report.offset),
                (5, Some(42), Some(pe.len() as u32 - 2))
            );
        }
    }
}

fn add_instance_crt(pe: &[u8], identification: u8, crt: &[u8]) -> Vec<u8> {
    let mut input = pe;
    let element = der::take(&mut input).unwrap();
    assert!(input.is_empty());
    let mut fields = element.value;
    der::next(&mut fields, 0xa0).unwrap();
    let mut result = der::wrap(0xa0, &[0x80, 0, 0x81, 1, identification]);
    match element.tag {
        0xa8 => {
            if fields.first() == Some(&0xa1) {
                result.extend(der::next(&mut fields, 0xa1).unwrap().raw);
            }
            let instance = der::single(der::single(fields, 0xa2).unwrap(), 0x30).unwrap();
            result.extend(der::wrap(0xa2, &der::wrap(0x30, &[instance, crt].concat())));
        }
        0xa6 => {
            let instance = der::next(&mut fields, 0xa1).unwrap().value;
            result.extend(der::wrap(0xa1, &[instance, crt].concat()));
            result.extend(fields);
        }
        _ => panic!("expected an application or security domain PE"),
    }
    der::wrap(element.tag, &result)
}

#[test]
fn saip_application_provider_survives_cold_reopen() {
    let echo = include_bytes!("../../../vesta-testkit/fixtures/javacard/echo.der");
    let ara = include_bytes!("../../../vesta-testkit/fixtures/ara-store-data.der");
    let ssd = include_bytes!("../../../vesta-testkit/fixtures/security-domain.der");
    let provider = |id: &[u8]| der::wrap(0xb0, &der::wrap(0x5f20, id));
    let elements = [
        add_instance_crt(echo, 42, &provider(b"echo")),
        add_instance_crt(ara, 43, &provider(b"ara")),
        add_instance_crt(ssd, 44, &provider(b"ssd")),
    ]
    .concat();
    let package = with_application_pe(&elements);
    let path = database_with_upp("saip-app-provider", &package, None);
    let mut host = open_ota_terminal(&path, None);
    for id in [b"echo".as_slice(), b"ara", b"ssd"] {
        let identifier = der::wrap(0x5f20, id);
        let filter = [&[0x4f, 0][..], &identifier, &[0x5c, 2, 0x5f, 0x20]].concat();
        let script = [
            &[0x80, 0xf2, 0x40, 2, filter.len() as u8][..],
            &filter,
            &[0, 0xc0, 0, 0, 0],
        ]
        .concat();
        let response = host
            .card_transaction(|card, backend| {
                card.execute_ota_script_with([0xb2, 1, 0], &script, 32, backend)
                    .unwrap()
            })
            .unwrap();
        assert_eq!(
            response,
            [&[2, 0x90, 0][..], &der::wrap(0xe3, &identifier)].concat()
        );
    }
    drop(host);
    std::fs::remove_file(path).unwrap();

    for crt in [
        provider(b""),
        der::wrap(0xb0, &[]),
        [provider(b"one"), provider(b"two")].concat(),
    ] {
        for pe in [echo.as_slice(), ara.as_slice(), ssd.as_slice()] {
            let package = with_application_pe(&add_instance_crt(pe, 42, &crt));
            assert_eq!(
                vesta_profile::install(&package).err(),
                Some(vesta_profile::Error::Encoding)
            );
        }
    }
}
