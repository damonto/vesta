use super::*;
use crate::storage::access::profiles as profile_records;
use crate::storage::access::registry as registry_records;

#[test]
#[ignore = "requires the controlled PPR2 order from prepare-lab.py"]
fn legacy_pol_in_profile_header_is_ignored_on_install_and_reopen() {
    let path = ota_database("ignored-m2m-pol", "VESTA-PPR2.der", None);
    let host = Host::open(&path, None).unwrap();
    let profile = host.card.active_profile().unwrap();
    assert_eq!(profile.details.policy.mask(), 0);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the TS.48 UPP in VESTA_TS48_DER"]
fn saip_implicit_selection_and_optional_inventory_survive_reopen() {
    use crate::der::{next, wrap};

    let build = |domain_cf: u8, app_cf: u8| {
        let mut package = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
        let end = package.split_off(package.len() - 9);
        let system = |cf| wrap(0xef, &[0xcf, 1, cf]);
        let mut sd =
            include_bytes!("../../../vesta-testkit/fixtures/security-domain.der").as_slice();
        let mut fields = next(&mut sd, 0xa6).unwrap().value;
        let header = next(&mut fields, 0xa0).unwrap().raw;
        let mut instance = next(&mut fields, 0xa1).unwrap().value;
        let mut configured = Vec::new();
        for _ in 0..3 {
            configured.extend(next(&mut instance, 0x4f).unwrap().raw);
        }
        assert_eq!(next(&mut instance, 0x82).unwrap().value, [0x80]);
        configured.extend(wrap(0x82, &[0x80, 0, 0]));
        configured.extend(instance);
        configured.extend(system(domain_cf));
        let instance = wrap(0xa1, &configured);
        package.extend(wrap(0xa6, &[header, &instance, fields].concat()));
        let mut app =
            include_bytes!("../../../vesta-testkit/fixtures/javacard/associated-echo.der")
                .as_slice();
        let mut fields = next(&mut app, 0xa8).unwrap().value;
        let header = wrap(0xa0, &next(&mut fields, 0xa0).unwrap().value[2..]);
        let load = next(&mut fields, 0xa1).unwrap().raw;
        let mut instances = next(&mut fields, 0xa2).unwrap().value;
        let instance = next(&mut instances, 0x30).unwrap().value;
        let instance = wrap(0xa2, &wrap(0x30, &[instance, &system(app_cf)].concat()));
        package.extend(wrap(0xa8, &[&header, load, &instance].concat()));
        package.extend(end);
        package
    };
    assert!(matches!(
        vesta_profile::install(&build(0x41, 0x41)),
        Err(vesta_profile::Error::Conflict)
    ));
    assert!(matches!(
        vesta_profile::install(&build(0x54, 0x41)),
        Err(vesta_profile::Error::Encoding)
    ));
    let path =
        std::env::temp_dir().join(format!("vesta-saip-implicit-{}.redb", std::process::id()));
    let upp = path.with_extension("der");
    std::fs::write(&upp, build(0x42, 0x41)).unwrap();
    let sd = hex("f056455354d0");
    let app = hex("f0564553540101");
    for (ports, mode) in [
        (0, MepMode::B),
        (1, MepMode::B),
        (1, MepMode::A2),
        (1, MepMode::A1),
    ] {
        personalise(
            &path,
            vesta_card::Eid::EXAMPLE.into_bytes(),
            Personalisation {
                factory_tests: &[&upp],
                ports: Some((ports, mode)),
                ..Personalisation::for_test()
            },
        )
        .unwrap();
        let host = Host::open(&path, None).unwrap();
        let image = &host.card.profiles()[0].image;
        assert_eq!(host.card.port_states().count(), usize::from(ports) + 1);
        assert_eq!(image.implicit_application(1), Some(app.as_slice()));
        assert_eq!(image.implicit_application(2), Some(sd.as_slice()));
        host.db
            .execute(registry_records::REMOVE_APPLET_FIELDS_BY_AID, [&app])
            .unwrap();
        drop(host);
        assert!(Host::open(&path, None).is_err());
        std::fs::remove_file(&path).unwrap();
    }
    std::fs::remove_file(upp).unwrap();
}

#[test]
#[ignore = "requires the TS.48 UPP in VESTA_TS48_DER"]
fn csim_template_revisions_preserve_access_rules_and_replay() {
    use crate::der::{take, wrap};

    let base = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    let aid = hex("a0000003431002f310ffff89020000ff");
    // Give EF.SP only fillFileContent so its rule comes from the template. Replace the
    // optional CSIM PE with a non-mandated one that contains just EF.MAXPUZL.
    let build = |sp_v2: bool, maxpuzl_suffix: &[u8]| {
        let mut package = Vec::new();
        let mut input = base.as_slice();
        while !input.is_empty() {
            let pe = take(&mut input).unwrap();
            if pe.tag == 0xb9 {
                let mut fields = Vec::new();
                let mut body = pe.value;
                while !body.is_empty() {
                    let field = take(&mut body).unwrap();
                    match field.tag {
                        0x81 if sp_v2 => fields.extend(wrap(0x81, &[field.value, &[2]].concat())),
                        0xb9 => fields.extend(wrap(0xb9, &wrap(0x83, &[1]))), // EF.SP
                        _ => fields.extend(field.raw),
                    }
                }
                package.extend(wrap(pe.tag, &fields));
            } else if pe.tag == 0xba {
                let oid = [&[0x67, 0x81, 0x0f, 1, 2, 11][..], maxpuzl_suffix].concat();
                let fields = [
                    wrap(0xa0, &[0x81, 1, 42]),
                    wrap(0x81, &oid),
                    wrap(0xb5, &wrap(0x83, &[1, 2, 3, 4, 5])),
                ]
                .concat();
                package.extend(wrap(0xba, &fields));
            } else {
                package.extend(pe.raw);
            }
        }
        package
    };
    let rule = |image: &InstalledProfile, fid| {
        image
            .lookup(&aid, fid)
            .map(|file| *file.arr.last().unwrap())
    };
    for (suffix, expected) in [(&[][..], Some(5)), (&[2], Some(2)), (&[3], None)] {
        let image = profile_image(&build(false, suffix)).unwrap();
        assert_eq!(rule(&image, 0x6f37), Some(2));
        assert_eq!(rule(&image, 0x6f54), expected);
    }
    assert_eq!(
        rule(&profile_image(&build(true, &[])).unwrap(), 0x6f37),
        Some(5)
    );

    let path = std::env::temp_dir().join(format!("vesta-csim-v2-{}.redb", std::process::id()));
    let upp = path.with_extension("der");
    std::fs::write(&upp, build(false, &[2])).unwrap();
    for (ports, mode) in [
        (0, MepMode::B),
        (1, MepMode::B),
        (1, MepMode::A2),
        (1, MepMode::A1),
    ] {
        personalise(
            &path,
            vesta_card::Eid::EXAMPLE.into_bytes(),
            Personalisation {
                factory_tests: &[&upp],
                ports: Some((ports, mode)),
                ..Personalisation::for_test()
            },
        )
        .unwrap();
        let host = Host::open(&path, None).unwrap();
        assert_eq!(rule(&host.card.profiles()[0].image, 0x6f54), Some(2));
        assert_eq!(host.card.port_states().count(), usize::from(ports) + 1);
        drop(host);
        std::fs::remove_file(&path).unwrap();
    }
    std::fs::remove_file(upp).unwrap();
}

#[test]
#[ignore = "requires the TS.48 UPP in VESTA_TS48_DER"]
fn df5gs_versions_preserve_geometry_and_replay() {
    use crate::der::{take, wrap};

    let base = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    let df_path = hex("7fd05fc0"); // TS.48 USIM temporary FID and DF.5GS.
    let build = |version: u8, single_record: bool| {
        let mut oid = vec![0x67, 0x81, 0x0f, 1, 2, 13];
        if version != 1 {
            oid.push(version);
        }
        let mut fields = [
            wrap(0xa0, &[0x81, 1, 42]), // optional PE
            wrap(0x81, &oid),
            wrap(0xa2, &wrap(0xa1, &[0xc6, 3, 0x81, 1, 10])),
        ]
        .concat();
        let file_size = wrap(0xa1, &[0x80, 1, 62]);
        for tag in [0xa5, 0xa6] {
            fields.extend(wrap(tag, if single_record { &file_size } else { &[] }));
        }
        if version >= 2 {
            fields.extend(wrap(0xad, &wrap(0xa1, &[0x80, 1, 96])));
            fields.extend(wrap(0xae, &[]));
        }
        let mut input = base.as_slice();
        let mut package = Vec::new();
        while !input.is_empty() {
            let pe = take(&mut input).unwrap();
            // Replace the generic 5GS tree from PE 22 and omit its dependent PE 23.
            if pe.tag == 0xa1 && matches!(pe.value, [0xa0, 5, 0x80, 0, 0x81, 1, 22 | 23, ..]) {
                continue;
            }
            package.extend(pe.raw);
            if pe.tag == 0xb8 {
                package.extend(wrap(0xbc, &fields));
            }
        }
        package
    };

    for (revision, single, width, count) in [
        (1, false, 57, 1),
        (2, false, 57, 1),
        (3, false, 62, 2),
        (3, true, 62, 1),
    ] {
        let image = profile_image(&build(revision, single)).unwrap();
        for (fid, sfi) in [(0x4f03, 3), (0x4f04, 4)] {
            let nsc = image.lookup(&df_path, fid).unwrap();
            assert_eq!(nsc.data, vec![0xff; usize::from(width) * count]);
            assert_eq!(nsc.descriptor, [0x42, 0x21, 0, width]);
            assert_eq!(nsc.sfi, Some(sfi));
            assert_eq!(nsc.arr.last(), Some(&5));
        }
        let ursp = image.lookup(&df_path, 0x4f0b);
        let tnn = image.lookup(&df_path, 0x4f0c);
        if revision >= 2 {
            let ursp = ursp.unwrap();
            assert_eq!(ursp.descriptor, [0x79, 0x21]);
            assert_eq!(ursp.data, [0xff; 96]);
            assert_eq!(ursp.sfi, None);
            assert_eq!(ursp.arr.last(), Some(&2));
            let tnn = tnn.unwrap();
            assert_eq!(tnn.sfi, Some(12));
            assert_eq!(tnn.data, [0]);
            assert_eq!(tnn.arr.last(), Some(&2));
        } else {
            assert!(ursp.is_none() && tnn.is_none());
        }
    }

    let path = std::env::temp_dir().join(format!("vesta-df5gs-{}.redb", std::process::id()));
    let upp = path.with_extension("der");
    std::fs::write(&upp, build(3, false)).unwrap();
    for (ports, mode) in [
        (0, MepMode::B),
        (1, MepMode::B),
        (1, MepMode::A2),
        (1, MepMode::A1),
    ] {
        personalise(
            &path,
            vesta_card::Eid::EXAMPLE.into_bytes(),
            Personalisation {
                factory_tests: &[&upp],
                ports: Some((ports, mode)),
                ..Personalisation::for_test()
            },
        )
        .unwrap();
        let host = Host::open(&path, None).unwrap();
        assert_eq!(
            host.card.profiles()[0]
                .image
                .lookup(&df_path, 0x4f03)
                .unwrap()
                .data
                .len(),
            124
        );
        assert_eq!(host.card.port_states().count(), usize::from(ports) + 1);

        drop(host);
        std::fs::remove_file(&path).unwrap();
    }
    std::fs::remove_file(upp).unwrap();
}

#[test]
fn iot_explicit_pins_override_global_administrative_and_local_defaults() {
    // TCA 3.3.1.2 §8.2.5.13. Global PIN/PUK precede PE-IoT, local PIN follows it.
    let package = include_bytes!("../../../vesta-testkit/fixtures/tca/iot-pin.der");
    let path = std::env::temp_dir().join(format!("vesta-iot-pin-{}.redb", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Store::open(&path).unwrap();
    insert_profile(&db, package, 2, true, &vesta_card::FIRST_ISDP_AID);
    drop(db);
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    for (command, expected) in [
        ("00a4040c10a0000000871002ff33ff018900000100", "9000"),
        ("00a4000c026f56", "9000"),
        ("00b0000001", "6982"),
        ("002000010831313131ffffffff", "63c2"),
        ("00200001083132333435363738", "9000"),
        ("00b0000001", "009000"),
        ("00d600000101", "6982"),
        ("002000810831313131ffffffff", "63c1"),
        ("00200081083132333435363738", "9000"),
        ("00d600000101", "9000"),
        ("00b0000001", "019000"),
        ("00a4000c026f07", "9000"),
        ("00d6000009080910101032540636", "6982"),
        ("0020000a083132333435363738", "9000"),
        ("00d6000009080910101032540636", "9000"),
        ("002000010831313131ffffffff", "63c2"),
        ("002000010831313131ffffffff", "63c1"),
        ("002000010831313131ffffffff", "63c0"),
        ("002c000110313233343536373834333231ffffffff", "9000"),
        ("002000010834333231ffffffff", "9000"),
    ] {
        assert_eq!(host.transmit(&hex(command)), hex(expected), "{command}");
    }
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the TS.48 UPP in VESTA_TS48_DER"]
fn mf_do_not_create_preserves_default_ef_on_reopen() {
    let base = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    let mut input = base.as_slice();
    let mut upp = Vec::new();
    while !input.is_empty() {
        let pe = der::take(&mut input).unwrap();
        if pe.tag != 0xb0 {
            upp.extend(pe.raw);
            continue;
        }
        let mut body = pe.value;
        let mut fields = Vec::new();
        while !body.is_empty() {
            let field = der::take(&mut body).unwrap();
            if field.tag == 0xa3 {
                fields.extend(der::wrap(0xa3, &[0x80, 0])); // EF.PL
            } else {
                fields.extend(field.raw);
            }
        }
        upp.extend(der::wrap(pe.tag, &fields));
    }
    let path = std::env::temp_dir().join(format!("vesta-mf-defaults-{}.redb", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let open_fixture = || Store::open(&path).unwrap();
    insert_profile(&open_fixture(), &upp, 2, true, &vesta_card::FIRST_ISDP_AID);
    let image = profile_image(&upp).unwrap();
    assert_eq!(image.content(&[], 0x2f05), Some(&[0xff, 0xff][..]));
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    let select = hex("00a4080c022f05");
    assert_eq!(host.transmit(&select), hex("9000"));
    assert_eq!(host.transmit(&hex("00b0850002")), hex("6982"));
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn non_imsi_usim_selects_its_own_supi_and_rechecks_pin_after_reopen() {
    let upp = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.12.6-v3.der");
    let path =
        std::env::temp_dir().join(format!("vesta-non-imsi-supi-{}.redb", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Store::open(&path).unwrap();
    insert_profile(&db, upp, 2, true, &vesta_card::FIRST_ISDP_AID);
    drop(db);
    let mut expected = der::wrap(0xa1, b"\x11type1.rid0.schid0.useriduser17@example.com");
    expected.extend([0x90, 0]);
    for _ in 0..2 {
        let mut host = Host::open(&path, None).unwrap();
        host.power_on();
        assert_eq!(
            host.transmit(&hex("00a4040c10a0000000871002ff33ff018900000100")),
            hex("6a82")
        );
        assert_eq!(
            host.transmit(&hex("00a4040c10a000000087100bff33ff018900000100")),
            hex("9000")
        );
        assert_eq!(host.transmit(&hex("8078000100")), hex("6982"));
        assert_eq!(
            host.transmit(&hex("00200001083132333435363738")),
            hex("9000")
        );
        assert_eq!(host.transmit(&hex("8078000100")), expected);
        assert_eq!(host.transmit(&hex("8078000200")), hex("6985"));
        assert_eq!(host.transmit(&hex("00a4000c026f07")), hex("6a82"));
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
fn nswo_uses_the_non_imsi_suci_after_pin_verification() {
    // Derive a service 142 control without changing the public Annex K package.
    let mut input =
        include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.12.6-v3.der").as_slice();
    let mut upp = Vec::new();
    while !input.is_empty() {
        let pe = der::take(&mut input).unwrap();
        let mut body = Vec::new();
        if pe.tag == 0xb3 {
            let mut fields = pe.value;
            while !fields.is_empty() {
                let item = der::take(&mut fields).unwrap();
                if item.tag == 0xa8 {
                    let mut ust = field(item.value, 0x83).to_vec();
                    assert_eq!(ust.len(), 17);
                    ust.push(0x20);
                    let mut file = der::wrap(0xa1, &[0x80, 1, 18]);
                    file.extend(der::wrap(0x83, &ust));
                    body.extend(der::wrap(item.tag, &file));
                } else {
                    body.extend(item.raw);
                }
            }
        } else {
            body.extend(pe.value);
            if pe.tag == 0xbc {
                body.extend(der::wrap(0xb3, &[0x83, 1, 1])); // EF.5GNSWO_CONF
            }
        }
        // EF.5GNSWO_CONF first appears in DF.5GS template revision 4.
        if matches!(pe.tag, 0xa0 | 0xbc) {
            let oid = hex("67810f01020d03");
            let offset = body.windows(oid.len()).position(|w| w == oid).unwrap();
            body[offset + oid.len() - 1] = 4;
        }
        upp.extend(der::wrap(pe.tag, &body));
    }
    let path = database_with_upp("nswo-nai", &upp, None);
    let aid = hex("a000000087100bff33ff018900000100");
    let nai = der::wrap(0xa1, b"\x11type1.rid0.schid0.useriduser17@example.com");
    for _ in 0..2 {
        let mut host = Host::open(&path, None).unwrap();
        host.power_on();
        assert_eq!(
            host.transmit(&[&hex("00a4040c10")[..], &aid].concat()),
            hex("9000")
        );
        assert_eq!(host.transmit(&hex("8078000200")), hex("6982"));
        assert_eq!(
            host.transmit(&hex("00200001083132333435363738")),
            hex("9000")
        );
        for request in ["8078000100", "8078000200", "8078008200"] {
            assert_eq!(
                host.transmit(&hex(request)),
                [&nai[..], &[0x90, 0]].concat()
            );
        }
        let image = &host.card.active_profile().unwrap().image;
        assert_eq!(
            crate::suci::applet_identity(image, &aid, 2, nai.clone()),
            Ok(nai.clone())
        );
        for invalid in [
            b"\x01type0.rid0.schid0.userid123@example.com".as_slice(),
            b"\x11type1.rid0.schid0.useriduser17",
            b"\x11type2.rid0.schid0.useriduser17@example.com",
        ] {
            assert_eq!(
                crate::suci::applet_identity(image, &aid, 2, der::wrap(0xa1, invalid)),
                Err(vesta_card::Sw::DATA)
            );
        }
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
fn iot_minimal_profile_preserves_pin_state_and_file_updates() {
    let package = include_bytes!("../../../vesta-testkit/fixtures/tca/iot-5gs.der");
    let image = profile_image(package).unwrap();
    vesta_card::Card::validate_pin_personalization(&image).unwrap();
    assert_eq!(image.iccid.as_slice(), hex("89019990001234567893"));
    let path = std::env::temp_dir().join(format!("vesta-iot-5gs-{}.redb", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Store::open(&path).unwrap();
    insert_profile(&db, package, 2, true, &vesta_card::FIRST_ISDP_AID);
    drop(db);
    let run = |host: &mut Host, command: &str, expected: &str| {
        assert_eq!(host.transmit(&hex(command)), hex(expected), "{command}");
    };
    for reopened in [false, true] {
        let mut host = Host::open(&path, None).unwrap();
        host.power_on();
        run(&mut host, "00a4000c022fe2", "9000");
        run(&mut host, "00b000000a", "981099090021436587399000");
        run(&mut host, "00a4000c022f00", "9000");
        run(
            &mut host,
            "00b2010414",
            "61124f10a0000000871002ff33ff0189000001009000",
        );
        run(
            &mut host,
            "00a4040c10a0000000871002ff33ff018900000100",
            "9000",
        );
        if reopened {
            run(&mut host, "00b0870009", "6982");
            run(&mut host, "002000010831313131ffffffff", "9000");
        } else {
            run(&mut host, "002000010831313131ffffffff", "6985");
            run(&mut host, "002800010831313131ffffffff", "9000");
        }
        run(&mut host, "002000810831313131ffffffff", "9000");
        run(&mut host, "0020000a0831313131ffffffff", "6983");
        run(&mut host, "00b0870009", "0829430191348767659000");
        run(&mut host, "00b0860002", "00019000");
        run(&mut host, "00a4000c026f46", "9000");
        run(&mut host, "00b0000004", "025443419000");
        run(&mut host, "00a4000c026f7b", "9000");
        if !reopened {
            run(&mut host, "00b0000003", "ffffff9000");
            run(&mut host, "00d600000321f354", "9000");
        }
        run(&mut host, "00b0000003", "21f3549000");
        run(&mut host, "00a4000c025fc0", "9000");
        run(&mut host, "00b08a0004", "f0ff00009000");
        run(
            &mut host,
            "00b0810014",
            "ffffffffffffffffffffffffff42f618000000019000",
        );
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the TS.48 UPP in VESTA_TS48_DER"]
fn usim_33_template_revisions_replay_only_when_installed() {
    let base = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    let mut input = base.as_slice();
    let mut package = Vec::new();
    while !input.is_empty() {
        let pe = der::take(&mut input).unwrap();
        match pe.tag {
            0xa0 => {
                let mut header = pe.value.to_vec();
                assert_eq!(&header[..6], &[0x80, 1, 2, 0x81, 1, 1]);
                header[2] = 3;
                header[5] = 3;
                package.extend(der::wrap(pe.tag, &header));
            }
            // The TS.48 optional CSIM links reference its original optional USIM
            // geometry; two late GFM elements also create a competing DF.5GS.
            0xba => (),
            0xa1 if matches!(pe.value, [0xa0, 5, 0x80, 0, 0x81, 1, 22 | 23, ..]) => (),
            0xb4 | 0xb8 => {
                let mut vector = if pe.tag == 0xb4 {
                    &include_bytes!("../../../vesta-testkit/fixtures/tca/opt-usim-v3.der")[..]
                } else {
                    package.extend(pe.raw);
                    &include_bytes!("../../../vesta-testkit/fixtures/tca/df5gs-v4.der")[..]
                };
                let template = der::take(&mut vector).unwrap();
                let mut fields = template.value;
                let header = der::take(&mut fields).unwrap();
                let id = header.value.strip_prefix(&[0x80, 0]).unwrap();
                package.extend(der::wrap(
                    template.tag,
                    &[&der::wrap(0xa0, id), fields].concat(),
                ));
            }
            _ => package.extend(pe.raw),
        }
    }
    let path = std::env::temp_dir().join(format!("vesta-usim-33-{}.redb", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Store::open(&path).unwrap();
    insert_profile(&db, &package, 2, true, &vesta_card::FIRST_ISDP_AID);
    let usim = &[0x7f, 0xd0];
    let df = &[0x7f, 0xd0, 0x5f, 0xc0];
    drop(db);
    let mut host = Host::open(&path, None).unwrap();
    let image = &host.card.profiles()[0].image;
    let eaka = image.lookup(usim, 0x6f01).unwrap();
    assert_eq!(
        (eaka.data.as_slice(), eaka.sfi, eaka.arr.as_slice()),
        (&[0xfe][..], None, &[0x6f, 6, 3][..])
    );
    assert_eq!(
        image.lookup(usim, 0x6fc6).unwrap().descriptor,
        [0x42, 0x21, 0, 8]
    );
    assert_eq!(image.content(df, 0x4f0a), Some(&[0xf0, 0xff, 0, 0][..]));
    assert_eq!(image.lookup(df, 0x4f03).unwrap().data.len(), 124);
    for (sfi, len) in [
        (13, 2),
        (14, 20),
        (15, 7),
        (16, 2),
        (17, 1),
        (21, 1),
        (22, 1),
    ] {
        let file = image.lookup(df, 0x4f00 | u16::from(sfi)).unwrap();
        assert_eq!(file.descriptor, [0x41, 0x21]);
        assert_eq!(file.arr, [0x6f, 6, 2]);
        assert_eq!(file.sfi, Some(sfi));
        assert_eq!(file.data, vec![if sfi == 17 { 0 } else { 0xff }; len]);
    }
    host.power_on();
    for (command, expected) in [
        ("00a4040c0ca0000000871002ff49ff0589", "9000"),
        ("0020000a083535353535353535", "9000"),
        ("00a4000c026f01", "9000"),
        ("00b0000001", "fe9000"),
        ("00a4000c025fc0", "9000"),
        ("00b08a0004", "f0ff00009000"),
        ("00b0960001", "ff9000"),
    ] {
        assert_eq!(host.transmit(&hex(command)), hex(expected), "{command}");
    }
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the TS.48 UPP in VESTA_TS48_DER"]
fn snpn_and_prose_optional_files_survive_reopen() {
    let base = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    let mut input = base.as_slice();
    let mut package = Vec::new();
    while !input.is_empty() {
        let pe = der::take(&mut input).unwrap();
        if pe.tag == 0xa0 {
            let mut header = pe.value.to_vec();
            assert_eq!(&header[..6], &[0x80, 1, 2, 0x81, 1, 1]);
            header[2] = 3;
            header[5] = 3;
            package.extend(der::wrap(pe.tag, &header));
        } else {
            package.extend(pe.raw);
        }
        if pe.tag == 0xb8 {
            for mut vector in [
                &include_bytes!("../../../vesta-testkit/fixtures/tca/df-snpn.der")[..],
                &include_bytes!("../../../vesta-testkit/fixtures/tca/df-5gprose.der")[..],
            ] {
                let template = der::take(&mut vector).unwrap();
                let mut fields = template.value;
                let header = der::take(&mut fields).unwrap();
                let id = header.value.strip_prefix(&[0x80, 0]).unwrap();
                package.extend(der::wrap(
                    template.tag,
                    &[&der::wrap(0xa0, id), fields].concat(),
                ));
            }
        }
    }
    let path = std::env::temp_dir().join(format!("vesta-snpn-prose-{}.redb", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Store::open(&path).unwrap();
    insert_profile(&db, &package, 2, true, &vesta_card::FIRST_ISDP_AID);
    drop(db);
    let host = Host::open(&path, None).unwrap();
    let image = &host.card.profiles()[0].image;
    let pws = image.lookup(&[0x7f, 0xd0, 0x5f, 0xe0], 0x4f01).unwrap();
    assert_eq!(pws.data, [0]);
    assert_eq!(pws.sfi, Some(1));
    assert_eq!(pws.arr.last(), Some(&10));
    for (index, length) in [1, 26, 12, 32, 29, 32].into_iter().enumerate() {
        let file = image
            .lookup(&[0x7f, 0xd0, 0x5f, 0xf0], 0x4f01 + index as u16)
            .unwrap();
        assert_eq!(
            file.data,
            vec![if index == 0 { 0x1f } else { 0xff }; length]
        );
        assert_eq!(file.sfi, Some(1 + index as u8));
        assert_eq!(file.arr.last(), Some(&2));
    }
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn iot_adm_is_generated_only_at_installation() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    let upp = include_bytes!("../../../vesta-testkit/fixtures/tca/iot-5gs.der");
    let image = vesta_profile::install_with_entropy(upp, vesta_card::ApduTransport::T0, |out| {
        CALLS.fetch_add(1, Ordering::Relaxed);
        out.fill(0x35);
        Ok(())
    })
    .unwrap();
    vesta_card::Card::validate_pin_personalization(&image).unwrap();
    assert_eq!(CALLS.load(Ordering::Relaxed), 0);
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    let iccid = wire_iccid(&image);
    let profile = |image| vesta_card::CardProfile {
        image,
        details: Default::default(),
        isdp_aid: vesta_card::FIRST_ISDP_AID.to_vec(),
        provider: Some(String::new()),
        name: Some(String::new()),
        nickname: String::new(),
        class: 0,
        enabled: false,
    };
    card.add_profile(profile(image)).unwrap();
    assert_eq!(CALLS.load(Ordering::Relaxed), 1);
    let pins = card.pin_state(iccid).unwrap();
    assert!(pins.windows(8).any(|v| v == [0x35; 8]));
    let restored = vesta_profile::relink_profile(upp, ApduTransport::T0.into(), |_| {
        panic!("reopening the installed IoT Profile requested entropy")
    })
    .unwrap();
    let mut reopened = Card::new(vesta_card::Eid::EXAMPLE);
    reopened
        .add_profile_with_pin_state(profile(restored), &pins)
        .unwrap();
    assert_eq!(reopened.pin_state(iccid).unwrap(), pins);
}

#[test]
fn cold_open_requires_committed_iot_pin_state() {
    let upp = include_bytes!("../../../vesta-testkit/fixtures/tca/iot-5gs.der");
    let path =
        std::env::temp_dir().join(format!("vesta05-pin-snapshot-{}.redb", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let open_fixture = || Store::open(&path).unwrap();
    insert_profile(&open_fixture(), upp, 2, false, &vesta_card::FIRST_ISDP_AID);
    let committed: Vec<u8> = open_fixture()
        .query_one(profile_records::PIN_STATE_STATE_BY_ALL, [], |r| r.get(0))
        .unwrap();
    for _ in 0..2 {
        let host = Host::open(&path, None).unwrap();
        let profile = &host.card.profiles()[0];
        assert_eq!(
            host.card.pin_state(profile.wire_iccid()).unwrap(),
            committed
        );
    }
    open_fixture()
        .execute(profile_records::REMOVE_PIN_STATE, [])
        .unwrap();
    assert!(Host::open(&path, None).is_err());
    std::fs::remove_file(path).unwrap();
}
