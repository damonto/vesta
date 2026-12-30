use super::*;

#[test]
fn previous_database_format_is_rejected_without_checkpointing_the_wal() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("card.db");
    let wal = dir.path().join("card.db-wal");
    let previous = crate::storage::schema::VERSION - 1;
    let db = Connection::open(&path).unwrap();
    db.set_db_config(
        rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
        true,
    )
    .unwrap();
    db.execute_batch("PRAGMA journal_mode=WAL").unwrap();
    db.pragma_update(None, "user_version", previous).unwrap();
    drop(db);
    let database_bytes = std::fs::read(&path).unwrap();
    let wal_bytes = std::fs::read(&wal).unwrap();
    let err = Host::open(&path, None).err().expect("old card must fail");
    assert!(err
        .to_string()
        .contains(&format!("unsupported card database version {previous}")));
    assert!(
        std::fs::read(path).unwrap() == database_bytes,
        "rejected card changed"
    );
    assert!(
        std::fs::read(wal).is_ok_and(|bytes| bytes == wal_bytes),
        "rejected card's WAL changed"
    );
}

#[test]
fn factory_protection_profile_is_stable_across_reopen_with_identity() {
    for pp_version in [None, Some([1, 2, 3])] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("card.db");
        personalise(
            &path,
            parse_eid("89049032123451234512345678901235").unwrap(),
            Personalisation {
                pp_version,
                ..Personalisation::for_test()
            },
        )
        .unwrap();
        for _ in 0..2 {
            let mut host = host_with_test_identity(&path);
            open_isdr(&mut host);
            let reply = command(&mut host, 0xbf22, &[]);
            let mut data = reply.as_slice();
            let info = der::next(&mut data, 0xbf22).unwrap();
            assert_eq!(data, [0x90, 0]);
            assert_eq!(field(info.value, 0x04), pp_version.unwrap_or([0xff; 3]));
            assert_eq!(info.raw, host.card.info2().unwrap());
        }
    }
}

#[test]
fn environmental_classes_survive_reopen_in_each_port_layout() {
    for mode in PORT_MODES {
        let path = std::env::temp_dir().join(format!(
            "vesta-env-classes-{mode:?}-{}.db",
            std::process::id()
        ));
        personalise(
            &path,
            vesta_card::Eid::EXAMPLE.into_bytes(),
            Personalisation {
                ports: mode.map(|m| (1, m)),
                factory_env_classes: Some(b"TA-HA"),
                ..Personalisation::for_test()
            },
        )
        .unwrap();
        for _ in 0..2 {
            let mut host = open_ota_terminal(&path, mode);
            assert_eq!(host.transmit(&hex("00a4000c023f00")), hex("9000"));
            assert_eq!(host.transmit(&hex("00b0870005")), hex("54412d48419000"));
        }
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
fn factory_umpc_reserves_the_last_two_bytes_across_reopen() {
    let path = std::env::temp_dir().join(format!("vesta-umpc-rfu-{}.db", std::process::id()));
    for value in [[30, 10, 1, 1, 0], [30, 10, 1, 0, 1]] {
        assert!(personalise(
            &path,
            vesta_card::Eid::EXAMPLE.into_bytes(),
            Personalisation {
                factory_umpc: Some(value),
                ..Personalisation::for_test()
            }
        )
        .is_err());
    }
    personalise(
        &path,
        vesta_card::Eid::EXAMPLE.into_bytes(),
        Personalisation {
            factory_umpc: Some([30, 10, 1, 0, 0]),
            ..Personalisation::for_test()
        },
    )
    .unwrap();
    Connection::open(&path)
        .unwrap()
        .execute("UPDATE factory_umpc SET value=x'1e0a01ffff'", [])
        .unwrap();
    assert!(Host::open(&path, None).is_err());
    std::fs::remove_file(path).unwrap();
}

#[test]
fn factory_umpc_survives_reopen_in_each_port_layout() {
    for mode in PORT_MODES {
        for factory in [None, Some([30, 10, 1, 0, 0])] {
            let path =
                std::env::temp_dir().join(format!("vesta-umpc-{mode:?}-{}.db", std::process::id()));
            personalise(
                &path,
                vesta_card::Eid::EXAMPLE.into_bytes(),
                Personalisation {
                    ports: mode.map(|m| (1, m)),
                    factory_umpc: factory,
                    ..Personalisation::for_test()
                },
            )
            .unwrap();
            for _ in 0..2 {
                let mut host = open_ota_terminal(&path, mode);
                assert_eq!(host.transmit(&hex("00a4000c023f00")), hex("9000"));
                if let Some(data) = factory {
                    assert_eq!(host.transmit(&hex("00a4000c022f08")), hex("9000"));
                    assert_eq!(
                        host.transmit(&hex("00b0000005")),
                        [data.as_slice(), &[0x90, 0]].concat()
                    );
                } else {
                    assert_eq!(host.transmit(&hex("00a4000c022f08")), hex("6a82"));
                }
            }
            std::fs::remove_file(path).unwrap();
        }
    }
}

#[test]
#[ignore = "requires the TS.48 UPP in VESTA_TS48_DER"]
fn factory_umpc_combines_only_the_selected_ports_timeout() {
    let upp = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    for timeout in [10, 90] {
        let path = std::env::temp_dir().join(format!(
            "vesta-port-umpc-{timeout}-{}.db",
            std::process::id()
        ));
        personalise(
            &path,
            vesta_card::Eid::EXAMPLE.into_bytes(),
            Personalisation {
                ports: Some((1, MepMode::B)),
                factory_umpc: Some([30, timeout, 1, 0, 0]),
                ..Personalisation::for_test()
            },
        )
        .unwrap();
        let db = Connection::open(&path).unwrap();
        insert_profile(&db, &upp, 2, true, &vesta_card::FIRST_ISDP_AID);
        db.execute("UPDATE profiles SET esim_port=1", []).unwrap();
        drop(db);
        let mut host = open_ota_terminal(&path, None);
        assert_eq!(
            host.transmit(&hex("807c04000980010190010391010200")),
            hex("800101900203039101029000")
        );
        for port in [1, 0, 1] {
            assert_eq!(host.transmit(&[0x80, 0x7c, 0, port]), hex("9000"));
            assert_eq!(host.transmit(&hex("00a4000c023f00")), hex("9000"));
            // TS.48 declares a timeout of 60 on port 1; port 0 has no Profile.
            let effective = if port == 1 { timeout.max(60) } else { timeout };
            assert_eq!(
                host.transmit(&hex("00b0880005")),
                [30, effective, 1, 0, 0, 0x90, 0]
            );
        }
        drop(host);
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
#[cfg(feature = "rsp-v3")]
#[ignore = "requires the SGP.26 Variant C laboratory"]
fn annex_m_values_on_the_isdr_interface() {
    let lab = std::env::var_os("VESTA_TEST_LAB").unwrap();
    let identity = Path::new(&lab).join("variant-c-card/identity");
    let path = std::env::temp_dir().join(format!("vesta-annex-m-{}.db", std::process::id()));
    init(
        &path,
        parse_eid("89049032123451234512345678901235").unwrap(),
    )
    .unwrap();
    let pinned = path.with_extension("pins");
    std::fs::create_dir(&pinned).unwrap();
    for name in [
        "ci.der",
        "eum.der",
        "euicc.der",
        "euicc-key.pem",
        "dpauth.der",
        "dppb.der",
    ] {
        std::fs::copy(
            Path::new(&lab).join("identity").join(name),
            pinned.join(name),
        )
        .unwrap();
    }
    for dir in [&pinned, &identity] {
        let mut host = Host::open(&path, Some((dir, "localhost:18443"))).unwrap();
        assert_eq!(host.power_on(), vesta_card::ATR);
        assert_eq!(host.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
        let mut select = vec![1, 0xa4, 4, 0, 16];
        select.extend(vesta_card::ISDR);
        select.push(0);
        let response = host.transmit(&select);
        let mut data = response.as_slice();
        let fci = der::next(&mut data, 0x6f).unwrap();
        assert_eq!(data, [0x90, 0]);
        assert_eq!(field(field(fci.value, 0xe0), 0x82), [2, 1, 0]);

        for tag in [0xbf20, 0xbf22] {
            let response = command(&mut host, tag, &[]);
            let mut data = response.as_slice();
            let info = der::next(&mut data, tag).unwrap().value;
            assert_eq!(data, [0x90, 0]);
            assert_eq!(field(info, 0x82), [2, 1, 0]);
            assert_eq!(field(info, 0x93), [3, 1, 0]);
            let bits = field(info, 0x88);
            let is_set = |bit: usize| bits[1 + bit / 8] & (0x80 >> (bit % 8)) != 0;
            assert!(!is_set(1));
            for bit in [4, 7, 15, 16, 17, 18, 20, 21, 22, 23] {
                assert!(is_set(bit), "missing Annex M bit {bit} in {tag:04x}");
            }
            if tag == 0xbf22 {
                assert_eq!(field(info, 0x81), [2, 3, 1]);
                assert_eq!(field(info, 0xaf), [4, 3, 3, 3, 1]);
                assert_eq!(field(info, 0x85), [0, 0x7f, 0xbe, 0xff, 0xff]);
                assert_eq!(field(info, 0x90), [0]);
            }
        }
    }
    std::fs::remove_dir_all(pinned).unwrap();
    std::fs::remove_file(path).unwrap();
}

#[test]
fn factory_tre_survives_reopen_and_is_only_reported_in_info2() {
    let path = std::env::temp_dir().join(format!("vesta-tre-{}.db", std::process::id()));
    let label = "1.3.6.1.4.1.32473/TRE rev B";
    for (tre, bits, reference) in [
        (None, None, None),
        (Some(TreInfo::default()), Some([7, 0x80]), None),
        (
            Some(TreInfo::new(Some(label), false).unwrap()),
            Some([6, 0x40]),
            Some(label),
        ),
        (
            Some(TreInfo::new(Some(label), true).unwrap()),
            Some([5, 0x60]),
            Some(label),
        ),
    ] {
        personalise(
            &path,
            parse_eid("89049032123451234512345678901235").unwrap(),
            Personalisation {
                tre: tre.as_ref(),
                ..Personalisation::for_test()
            },
        )
        .unwrap();
        for _ in 0..2 {
            let mut host = host_with_test_identity(&path);
            open_isdr(&mut host);
            for tag in [0xbf20, 0xbf22] {
                let reply = command(&mut host, tag, &[]);
                let mut data = reply.as_slice();
                let outer = der::next(&mut data, tag).unwrap();
                assert_eq!(data, [0x90, 0]);
                let mut fields = outer.value;
                let mut actual = Vec::new();
                while !fields.is_empty() {
                    let field = der::take(&mut fields).unwrap();
                    if matches!(field.tag, 0x8d | 0x8e | 0x90) {
                        actual.push((field.tag, field.value));
                    }
                }
                if tag == 0xbf20 {
                    assert!(actual.is_empty());
                } else {
                    let mut expected = Vec::new();
                    if let Some(bits) = &bits {
                        expected.push((0x8d, bits.as_slice()));
                    }
                    if let Some(reference) = reference {
                        expected.push((0x8e, reference.as_bytes()));
                    }
                    if vesta_card::RSP_V3 {
                        expected.push((0x90, &[0][..]));
                    }
                    assert_eq!(actual, expected);
                    assert_eq!(outer.raw, host.card.info2().unwrap());
                }
            }
        }
        std::fs::remove_file(&path).unwrap();
    }
}

#[test]
fn factory_certification_data_survives_each_layout_and_validates_on_reopen() {
    let label = "1.3.6.1.4.1.32473/Lab eUICC v1";
    let url = "https://registrar.example/dloa?type=card";
    for mode in PORT_MODES {
        let path = std::env::temp_dir().join(format!(
            "vesta-certification-{mode:?}-{}.db",
            std::process::id()
        ));
        let init = |label, url| {
            personalise(
                &path,
                parse_eid("89049032123451234512345678901235").unwrap(),
                Personalisation {
                    ports: mode.map(|mode| (1, mode)),
                    certification_data: Some((label, url)),
                    ..Default::default()
                },
            )
        };
        assert!(init("invalid", url).is_err());
        assert!(!path.exists());
        init(label, url).unwrap();
        for _ in 0..2 {
            let mut host = host_with_test_identity(&path);
            let signed_info = host.card.info2().unwrap();
            let mut fields = der::next(&mut signed_info.as_slice(), 0xbf22)
                .unwrap()
                .value;
            let mut cert = None;
            while !fields.is_empty() {
                let field = der::take(&mut fields).unwrap();
                if field.tag == 0xac {
                    assert!(cert.replace(field.value).is_none());
                }
            }
            let mut cert = cert.unwrap();
            assert_eq!(der::next(&mut cert, 0x80).unwrap().value, label.as_bytes());
            assert_eq!(der::next(&mut cert, 0x81).unwrap().value, url.as_bytes());
            der::end(cert).unwrap();
            if mode.is_none() {
                open_isdr(&mut host);
                let reply = command(&mut host, 0xbf22, &[]);
                assert_eq!(reply, [signed_info.as_slice(), &[0x90, 0]].concat());
            }
        }
        let db = Connection::open(&path).unwrap();
        db.execute(
            "UPDATE factory_certification SET discovery_url='unknown'",
            [],
        )
        .unwrap();
        drop(db);
        assert!(Host::open(&path, None).is_err());
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
fn missing_factory_certification_is_checked_at_creation_and_reopen_by_edition() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("card.db");
    let eid = vesta_card::Eid::EXAMPLE.into_bytes();
    let result = personalise(&path, eid, Personalisation::default());
    if vesta_card::RSP_V3 {
        assert!(result.unwrap_err().to_string().contains("DLOA"));
        assert_eq!(dir.path().read_dir().unwrap().count(), 0);
        init(&path, eid).unwrap();
        let db = Connection::open(&path).unwrap();
        db.execute_batch("PRAGMA journal_mode=WAL").unwrap();
        assert_eq!(
            db.execute("DELETE FROM factory_certification", []).unwrap(),
            1
        );
        drop(db);
        let before = std::fs::read(&path).unwrap();
        let err = Host::open(&path, None).err().unwrap();
        assert!(err.to_string().contains("DLOA"));
        assert!(
            std::fs::read(path).unwrap() == before,
            "rejected card changed"
        );
    } else {
        result.unwrap();
        Host::open(&path, None).unwrap();
    }
}

#[test]
fn tre_product_reference_uses_dloa_platform_label_syntax() {
    assert!(TreInfo::new(None, true).is_err());
    for invalid in [
        "",
        "1.2",
        "1.2/",
        "1.2/ x",
        "1..2/x",
        "1.40/x",
        "0.01/x",
        "1.2.3/x\ny",
        "1.2/é",
        "1.2/x'y",
        "1.2/x\"y",
    ] {
        assert!(TreInfo::new(Some(invalid), false).is_err(), "{invalid}");
    }
    let maximum = format!("2.1000/{}", "x".repeat(112));
    assert!(TreInfo::new(Some(&maximum), true).is_ok());
    assert!(TreInfo::new(Some(&(maximum + "x")), false).is_err());
}

#[test]
fn sas_number_round_trips_unicode_and_empty_values() {
    let path = std::env::temp_dir().join(format!("vesta-sas-{}.db", std::process::id()));
    let number = "测".repeat(64);
    let create = |number, ports| {
        personalise(
            &path,
            parse_eid("89049032123451234512345678901235").unwrap(),
            Personalisation {
                sas_accreditation_number: number,
                ports,
                ..Personalisation::for_test()
            },
        )
    };
    let too_long = format!("{number}x");
    assert!(create(&too_long, None).is_err());
    assert!(!path.exists());
    for expected in [number.as_str(), ""] {
        create(expected, None).unwrap();
        let mut host = host_with_test_identity(&path);
        open_isdr(&mut host);
        let mut reply = command(&mut host, 0xbf22, &[]);
        while let [.., 0x61, le] = reply.as_slice() {
            let more = host.transmit(&[1, 0xc0, 0, 0, *le]);
            reply.truncate(reply.len() - 2);
            reply.extend(more);
        }
        let mut raw = reply.as_slice();
        let mut fields = der::next(&mut raw, 0xbf22).unwrap().value;
        assert_eq!(raw, [0x90, 0]);
        let mut sas = None;
        while !fields.is_empty() {
            let field = der::take(&mut fields).unwrap();
            if field.tag == 0x0c {
                assert!(sas.replace(field.value).is_none());
            }
        }
        assert_eq!(sas, Some(expected.as_bytes()));
        drop(host);
        std::fs::remove_file(&path).unwrap();
    }
}

#[test]
fn euicc_info2_advertises_csim_and_java_card() {
    let path = std::env::temp_dir().join(format!("vesta-uicc-cap-{}.db", std::process::id()));
    init(
        &path,
        parse_eid("89049032123451234512345678901235").unwrap(),
    )
    .unwrap();
    let mut host = host_with_test_identity(&path);
    open_isdr(&mut host);
    let response = command(&mut host, 0xbf22, &[]);
    let mut response = response.as_slice();
    let mut fields = der::next(&mut response, 0xbf22).unwrap().value;
    assert_eq!(response, [0x90, 0]);
    for tag in 0x81..=0x84 {
        der::next(&mut fields, tag).unwrap();
    }
    let capabilities = der::next(&mut fields, 0x85).unwrap().value;
    assert_eq!(capabilities.len(), 5);
    assert_eq!(capabilities[0], 0); // iotMinimal(31) uses the final bit.
    assert_eq!(capabilities[4] & 0x1f, 0x1f);
    assert_ne!(capabilities[1] & 0x10, 0); // csimSupport(3)
    assert_ne!(capabilities[2] & 0x02, 0); // javacard(14)
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn additional_euicc_info_survives_reopen_and_only_appears_in_info2() {
    let path = std::env::temp_dir().join(format!("vesta-eum-info-{}.db", std::process::id()));
    let create = |info| {
        personalise(
            &path,
            parse_eid("89049032123451234512345678901235").unwrap(),
            Personalisation {
                additional_euicc_info: info,
                ..Personalisation::for_test()
            },
        )
    };
    assert!(create(Some(&[0; 33])).is_err());
    assert!(!path.exists());
    let maximum: [u8; 32] = core::array::from_fn(|i| 0xff - i as u8);
    for info in [None, Some(&[][..]), Some(&maximum[..])] {
        create(info).unwrap();
        for _ in 0..2 {
            let mut host = host_with_test_identity(&path);
            open_isdr(&mut host);
            for tag in [0xbf20, 0xbf22] {
                let reply = command(&mut host, tag, &[]);
                let mut data = reply.as_slice();
                let outer = der::next(&mut data, tag).unwrap();
                assert_eq!(data, [0x90, 0]);
                let mut fields = outer.value;
                let mut additional = None;
                while !fields.is_empty() {
                    let field = der::take(&mut fields).unwrap();
                    if field.tag == 0x92 {
                        assert!(additional.replace(field.value).is_none());
                        assert_eq!(der::next(&mut fields, 0x93).unwrap().value, [3, 1, 0]);
                    }
                }
                let expected = if tag == 0xbf22 && vesta_card::RSP_V3 {
                    info
                } else {
                    None
                };
                assert_eq!(additional, expected);
                if tag == 0xbf22 {
                    assert_eq!(outer.raw, host.card.info2().unwrap());
                }
            }
        }
        std::fs::remove_file(&path).unwrap();
    }
}

#[test]
fn factory_default_dp_and_ci_restore_after_clear_and_restart() {
    let path = std::env::temp_dir().join(format!("vesta-factory-dp-{}.db", std::process::id()));
    let key = [0x42; 20];
    let server = "factory.example";
    personalise(
        &path,
        vesta_card::Eid::EXAMPLE.into_bytes(),
        Personalisation {
            roots: &["discovery.example"],
            factory_dp: Some((server, Some(key))),
            ..Personalisation::for_test()
        },
    )
    .unwrap();
    let configured = |mut fields: Vec<u8>| {
        fields.extend(der::wrap(0x81, b"discovery.example"));
        fields
    };
    let mut factory = configured(der::wrap(0x80, server.as_bytes()));
    if vesta_card::RSP_V3 {
        factory.extend(der::wrap(0x83, &key));
    }
    let query = |host: &mut Host, fields: &[u8]| {
        assert_eq!(
            command(host, 0xbf3c, &[]),
            [der::wrap(0xbf3c, fields), vec![0x90, 0]].concat()
        );
    };
    for (trigger, new_name) in [
        ("BEFORE DELETE ON configured_dp BEGIN SELECT RAISE(IGNORE); END", ""),
        ("BEFORE UPDATE ON configured_dp BEGIN SELECT RAISE(IGNORE); END", "user.example"),
        ("AFTER DELETE ON configured_dp BEGIN INSERT INTO configured_dp VALUES(OLD.slot, OLD.address, OLD.allowed_ci); END", ""),
        ("AFTER UPDATE OF address ON configured_dp BEGIN UPDATE configured_dp SET allowed_ci=OLD.allowed_ci WHERE slot=NEW.slot; END", "user.example"),
    ] {
        let mut host = Host::open(&path, None).unwrap();
        open_isdr(&mut host);
        host.db.execute_batch(&format!(
            "CREATE TEMP TRIGGER fail_address_change {trigger}"
        )).unwrap();
        assert_eq!(
            command(&mut host, 0xbf3f, &der::wrap(0x80, new_name.as_bytes())),
            hex("6581")
        );
        drop(host);
        let mut host = Host::open(&path, None).unwrap();
        open_isdr(&mut host);
        query(&mut host, &factory);
    }
    for new_name in ["", "user.example", server] {
        let mut host = Host::open(&path, None).unwrap();
        open_isdr(&mut host);
        query(&mut host, &factory);
        assert_eq!(
            command(&mut host, 0xbf3f, &der::wrap(0x80, new_name.as_bytes())),
            [0xbf, 0x3f, 3, 0x80, 1, 0, 0x90, 0]
        );
        drop(host);

        let mut host = Host::open(&path, None).unwrap();
        open_isdr(&mut host);
        let current = configured(if new_name.is_empty() {
            vec![]
        } else {
            der::wrap(0x80, new_name.as_bytes())
        });
        query(&mut host, &current);
        // Resetting a different subset leaves the user's choice in force.
        assert_eq!(
            command(&mut host, 0xbf34, &[0x82, 2, 6, 0x40]),
            [0xbf, 0x34, 3, 0x80, 1, 1, 0x90, 0]
        );
        query(&mut host, &current);
        assert_eq!(
            command(&mut host, 0xbf34, &[0x82, 2, 5, 0x20]),
            [0xbf, 0x34, 3, 0x80, 1, 0, 0x90, 0]
        );
        query(&mut host, &factory);
        assert_eq!(
            command(&mut host, 0xbf34, &[0x82, 2, 5, 0x20]),
            [0xbf, 0x34, 3, 0x80, 1, 1, 0x90, 0]
        );
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the generated VESTA-FILE-VIEW UPP"]
fn factory_preload_file_view_captures_the_configured_mf() {
    let lab = std::env::var_os("VESTA_TEST_LAB").unwrap();
    let source = Path::new(&lab).join("smdpp-data/upp/VESTA-FILE-VIEW.der");
    let db =
        std::env::temp_dir().join(format!("vesta-factory-file-view-{}.db", std::process::id()));
    personalise(
        &db,
        vesta_card::Eid::EXAMPLE.into_bytes(),
        Personalisation {
            factory_tests: &[&source],
            factory_env_classes: Some(b"TA-HA"),
            ..Personalisation::for_test()
        },
    )
    .unwrap();
    let mut host = Host::open(&db, None).unwrap();
    let aid = host.card.profiles()[0].isdp_aid.clone();
    open_isdr(&mut host);
    assert_eq!(
        switch(&mut host, 0xbf31, &aid, false),
        hex("bf31038001009000")
    );
    drop(host);
    let mut host = Host::open(&db, None).unwrap();
    host.power_on();
    host.set_protocol(vesta_ccid::Protocol::T1 {
        ifsc: 32,
        ifsd: 32,
        nad: 0,
    });
    let mf = host.transmit(&hex("00a40004023f0000"));
    assert!(mf.ends_with(&hex("9000")) && mf.windows(3).any(|v| v == [0x88, 1, 9]));
    assert_eq!(host.transmit(&hex("00a4040c07f0564553540101")), hex("9000"));
    assert_eq!(host.transmit(&hex("804d000000")), mf);
    drop(host);
    std::fs::remove_file(db).unwrap();
}

#[test]
#[ignore = "requires the generated VESTA-STRUCTURE-FILE-VIEW UPP"]
fn factory_preload_is_atomic_and_has_its_own_memory_reset_option() {
    let lab = std::env::var_os("VESTA_TEST_LAB").expect("run prepare-lab.py");
    let source = Path::new(&lab).join("smdpp-data/upp/VESTA-STRUCTURE-FILE-VIEW.der");
    let package = std::fs::read(&source).unwrap();
    let path = std::env::temp_dir().join(format!("vesta-factory-test-{}.db", std::process::id()));
    assert!(personalise(
        &path,
        vesta_card::Eid::EXAMPLE.into_bytes(),
        Personalisation {
            factory_tests: &[&source, &source],
            ..Personalisation::for_test()
        }
    )
    .is_err());
    assert!(!path.exists());
    personalise(
        &path,
        vesta_card::Eid::EXAMPLE.into_bytes(),
        Personalisation {
            factory_tests: &[&source],
            factory_dp: Some(("factory.example", Some([0x42; 20]))),
            ..Personalisation::for_test()
        },
    )
    .unwrap();

    let db = Connection::open(&path).unwrap();
    let saved_applets: u32 = db
        .query_row("SELECT count(*) FROM applet_fields", [], |r| r.get(0))
        .unwrap();
    assert_eq!(saved_applets, 2);
    let operational = with_iccid_suffix(&package, 0x58);
    let field_test = with_iccid_suffix(&package, 0x33);
    insert_profile(
        &db,
        &operational,
        2,
        true,
        &vesta_card::isdp_aid(0x11).unwrap(),
    );
    insert_profile(
        &db,
        &field_test,
        0,
        false,
        &vesta_card::isdp_aid(0x12).unwrap(),
    );
    drop(db);

    let mut host = Host::open(&path, None).unwrap();
    assert_eq!(host.card.addresses.default_dp(), Some("factory.example"));
    assert_eq!(host.card.addresses.allowed_ci(), Some(&[0x42; 20]));
    let factory = &host.card.profiles()[0];
    assert!(factory.details.preloaded_test);
    assert_eq!(factory.class, 0);
    assert!(!factory.enabled);
    let aid = factory.isdp_aid.clone();
    assert_eq!(aid, hex("a0000005591010ffffffff8900001000"));
    open_isdr(&mut host);
    assert_eq!(
        switch(&mut host, 0xbf31, &aid, false),
        [0xbf, 0x31, 3, 0x80, 1, 0, 0x90, 0]
    );
    assert_eq!(
        command(&mut host, 0xbf34, &[0x82, 2, 6, 0x40]),
        [0xbf, 0x34, 3, 0x80, 1, 0, 0x90, 0]
    );
    drop(host);

    let mut host = Host::open(&path, None).unwrap();
    assert_eq!(host.card.profiles().len(), 2);
    assert!(host.card.profiles()[0].enabled);
    assert!(!host.card.profiles()[1].enabled);
    open_isdr(&mut host);
    if !vesta_card::RSP_V3 {
        assert_eq!(
            command(&mut host, 0xbf34, &[0x82, 2, 4, 0x10]),
            [0x6a, 0x80]
        );
        drop(host);
        assert_eq!(Host::open(&path, None).unwrap().card.profiles().len(), 2);
        std::fs::remove_file(path).unwrap();
        return;
    }
    assert_eq!(
        command(&mut host, 0xbf34, &[0x82, 2, 4, 0x10]),
        [0xbf, 0x34, 3, 0x80, 1, 0, 0x91, 11]
    );
    drop(host);

    let host = Host::open(&path, None).unwrap();
    assert_eq!(host.card.profiles().len(), 1);
    assert_eq!(host.card.profiles()[0].class, 2);
    assert!(host.card.profiles()[0].enabled);
    assert_eq!(host.card.prior_operational_iccid(), None);
    let preloaded: usize = host
        .db
        .query_row("SELECT count(*) FROM factory_test_profiles", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(preloaded, 0);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn environment_classes_are_platform_owned_across_install_and_reopen() {
    let archive = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../vesta-testkit/fixtures/standards/GSMA_TS48_eSIM_GTP_Profile_Package-v2.0.zip");
    let fixture = std::process::Command::new("unzip")
        .arg("-p")
        .arg(archive)
        .arg("TS48 V2 eSIM_GTP_SAIP2.1_NoBERTLV.rename2der")
        .output()
        .unwrap();
    assert!(fixture.status.success());
    let mut upp = fixture.stdout;
    let iccid = wire_iccid(&profile_image(&upp).unwrap());
    let end = upp.split_off(upp.len() - 9);
    let operations = [
        // MF/2F07 points at EF.ICCID. Its offset and content must be discarded.
        0x62, 15, 0x82, 2, 0x41, 0x21, 0x83, 2, 0x2f, 7, 0x8b, 1, 1, 0xc7, 2, 0x2f, 0xe2, 2, 1, 1,
        0x81, 1, 0xff, // The same FID in DF.TELECOM is an ordinary Profile EF.
        0x80, 2, 0x7f, 0x10, 0x62, 14, 0x82, 2, 0x41, 0x21, 0x83, 2, 0x2f, 7, 0x8b, 1, 1, 0x80, 1,
        2, 2, 1, 1, 0x81, 1, 0x42,
    ];
    let mut fields = vec![0xa0, 5, 0x80, 0, 0x81, 1, 126];
    fields.extend(der::wrap(0xa1, &der::wrap(0x30, &operations)));
    upp.extend(der::wrap(0xa1, &fields));
    upp.extend(end);
    let image = profile_image(&upp).unwrap();
    assert_eq!(image.content(&[], 0x2fe2), Some(iccid.as_slice()));
    assert!(image.entry(&[], 0x2f07).is_none());
    assert_eq!(
        image.content(&[0x7f, 0x10], 0x2f07),
        Some([0xff, 0x42].as_slice())
    );

    let path = std::env::temp_dir().join(format!("vesta-env-classes-{}.db", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Connection::open(&path).unwrap();
    insert_profile(&db, &upp, 2, true, &vesta_card::FIRST_ISDP_AID);
    drop(Host::open(&path, None).unwrap());
    db.execute_batch(
        "INSERT INTO profile_files SELECT iccid,x'',0x2f07,x'ff' FROM profiles;
        INSERT INTO profile_file_status SELECT iccid,x'',0x2f07,0 FROM profiles;
        INSERT INTO profile_files SELECT iccid,x'7f10',0x2f07,x'1213' FROM profiles;",
    )
    .unwrap();
    assert!(Host::open(&path, None).is_err());
    db.execute(
        "DELETE FROM profile_files WHERE parent=x'' AND fid=0x2f07",
        [],
    )
    .unwrap();
    assert!(Host::open(&path, None).is_err());
    db.execute(
        "DELETE FROM profile_file_status WHERE parent=x'' AND fid=0x2f07",
        [],
    )
    .unwrap();
    drop(db);
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    assert_eq!(host.transmit(&[0, 0xa4, 0, 12, 2, 0x2f, 7]), [0x6a, 0x82]);
    assert_eq!(
        host.transmit(&[0, 0xa4, 8, 12, 4, 0x7f, 0x10, 0x2f, 7]),
        [0x90, 0]
    );
    assert_eq!(
        host.card.profiles()[0].image.content(&[0x7f, 0x10], 0x2f07),
        Some([0x12, 0x13].as_slice())
    );
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn configured_root_ds_order_survives_reopen() {
    let path = std::env::temp_dir().join(format!("vesta-ds-{}.db", std::process::id()));
    assert!(personalise(
        &path,
        vesta_card::Eid::EXAMPLE.into_bytes(),
        Personalisation {
            roots: &["ds.test", "DS.TEST."],
            ..Personalisation::for_test()
        }
    )
    .is_err());
    assert!(!path.exists());
    personalise(
        &path,
        vesta_card::Eid::EXAMPLE.into_bytes(),
        Personalisation {
            roots: &["first.test", "second.test", "third.test"],
            ..Personalisation::for_test()
        },
    )
    .unwrap();
    let additional = [
        der::wrap(0x0c, b"second.test"),
        der::wrap(0x0c, b"third.test"),
    ]
    .concat();
    let mut fields = der::wrap(0x81, b"first.test");
    if vesta_card::RSP_V3 {
        fields.extend(der::wrap(0xa2, &additional));
    }
    let expected = der::wrap(0xbf3c, &fields);
    for _ in 0..2 {
        let mut host = Host::open(&path, None).unwrap();
        open_isdr(&mut host);
        assert_eq!(
            host.transmit(&[0x81, 0xe2, 0x91, 0, 3, 0xbf, 0x3c, 0, 0]),
            [expected.as_slice(), &[0x90, 0]].concat()
        );
    }
    std::fs::remove_file(path).unwrap();
}
