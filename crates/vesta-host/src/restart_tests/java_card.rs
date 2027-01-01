use super::*;
use crate::storage::access::profiles as profile_records;
use crate::storage::access::registry as registry_records;
#[cfg(test)]
use crate::storage::testing::{Fault, Write};

fn assert_corrupt_snapshot_rejected(path: &Path) {
    for port in [Some(0u8), None] {
        Store::open(path)
            .unwrap()
            .execute(profile_records::ASSIGN_ALL_PROFILES_TO_PORT, [port])
            .unwrap();
        assert!(
            matches!(Host::open(path, None), Err(e) if e.to_string() == "invalid stored applet state: Encoding"),
            "accepted a corrupt snapshot or returned the wrong error for port {port:?}"
        );
    }
}

#[test]
fn an_applet_status_of_6581_commits_its_selection_fields() {
    let base = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.6.5-v3.der");
    let (prefix, end) = base.split_at(base.len() - 10);
    let mut multi = include_bytes!("../../../vesta-testkit/fixtures/javacard/multi.der").to_vec();
    // Multi records its selection before throwing 6281. Give that ISOException
    // the same reason as a host write failure, keeping the rest of the CAP intact.
    let reason = multi
        .windows(4)
        .position(|ins| ins == [0x11, 0x62, 0x81, 0x8d])
        .unwrap();
    multi[reason + 1..reason + 3].copy_from_slice(&0x6581u16.to_be_bytes());
    let path = database_with_upp("applet-status", &[prefix, &multi, end].concat(), None);
    let mut host = open_ota_terminal(&path, None);
    let iccid = host.card.active_profile().unwrap().wire_iccid();
    let aid = hex("f0564553540101");
    let fields = |host: &Host| -> Vec<u8> {
        host.db
            .query_one(
                registry_records::APPLET_FIELDS_FIELDS,
                fields![iccid, aid],
                |row| row.get(0),
            )
            .unwrap()
    };
    let before = fields(&host);
    assert_eq!(
        host.command(&hex("01a4040007f0564553540101")).unwrap(),
        [0x65, 0x81]
    );
    assert!(host.check_ready().is_ok());
    drop(host);
    let reopened = Host::open(&path, None).unwrap();
    assert_ne!(fields(&reopened), before);
    drop(reopened);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn disabled_applet_lock_survives_reopen_after_shared_access() {
    let upp = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.7.11-v3.der");
    let path = database_with_upp("disabled-vm", upp, None);
    Store::open(&path)
        .unwrap()
        .execute(profile_records::ASSIGN_ALL_PROFILES_TO_PORT, [None::<i64>])
        .unwrap();
    let mut host = Host::open(&path, None).unwrap();
    assert!(!host.card.profiles()[0].image.is_resident());
    assert_eq!(host.power_on(), vesta_card::ATR);
    assert!(!host.card.profiles()[0].image.is_resident());
    assert!(host.card.touched_profiles().next().is_none());
    assert!(host.card.profiles()[0].image.applets[0].set_locked(true));
    assert!(host.card.profiles()[0].image.is_resident());
    assert_eq!(host.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    assert!(host.card.touched_profiles().next().is_none());
    drop(host);
    let host = Host::open(&path, None).unwrap();
    assert!(!host.card.profiles()[0].image.is_resident());
    assert!(host.card.profiles()[0].image.applets[0].is_locked());
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn global_service_changes_commit_with_the_applet_snapshot() {
    let base = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.6.5-v3.der");
    let (prefix, end) = base.split_at(base.len() - 10);
    let mut upp = prefix.to_vec();
    upp.extend(include_bytes!(
        "../../../vesta-profile/tests/fixtures/global-provider.der"
    ));
    upp.extend(end);
    let path = database_with_upp("global-service", &upp, None);
    let mut host = open_ota_terminal(&path, None);
    applet_trace(&mut host, "00A4040C07F0371711220101 9000\n80010211 9000");
    drop(host);
    let mut host = open_ota_terminal(&path, None);
    applet_trace(
        &mut host,
        "00A4040C07F0371711220102 9000\n80040211 9000\n00A4040C07F0371711220101 9000",
    );
    host.db
        .fail_write(Fault::new(Write::Insert, "applet_fields"));
    applet_trace(&mut host, "80020211 6581");
    drop(host);
    let mut host = open_ota_terminal(&path, None);
    applet_trace(&mut host, "00A4040C07F0371711220102 9000\n80040211 9000");
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn persisted_instance_reservations_keep_the_port_layout_and_both_budgets() {
    let mut upp = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.7.11-v3.der").to_vec();
    let pos = upp
        .windows(8)
        .position(|w| w == [0xc7, 2, 2, 0, 0xc8, 2, 2, 0])
        .unwrap();
    upp[pos] = 0xd7;
    upp[pos + 4] = 0xd8;
    for ports in [
        None,
        Some((1, MepMode::B)),
        Some((1, MepMode::A2)),
        Some((1, MepMode::A1)),
    ] {
        let path = database_with_upp("instance-reservations", &upp, ports);
        let host = Host::open(&path, None).unwrap();
        assert_eq!(
            host.card.port_states().count(),
            if ports.is_some() { 2 } else { 1 }
        );
        assert_eq!(host.card.free_ram_bytes, RAM_CAPACITY - 512);
        assert_eq!(
            host.card.free_nvm_bytes,
            free_profile_space(&host.db).unwrap() - 512
        );
        drop(host);
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
#[ignore = "requires the TS.48 UPP in VESTA_TS48_DER"]
fn reference_arguments_relink_and_keep_their_owner_across_calls() {
    let mut upp = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    let end = upp.split_off(upp.len() - 9);
    upp.extend(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/identity-server.der"
    ));
    upp.extend(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/identity-client.der"
    ));
    upp.extend(end);
    let path =
        std::env::temp_dir().join(format!("vesta-peer-identity-{}.redb", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Store::open(&path).unwrap();
    insert_profile(&db, &upp, 2, true, &vesta_card::FIRST_ISDP_AID);
    drop(db);
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    host.set_protocol(vesta_ccid::Protocol::T1 {
        ifsc: 32,
        ifsd: 32,
        nad: 0,
    });
    applet_trace(
        &mut host,
        include_str!("../../../vesta-testkit/fixtures/javacard/peer-identity.apdus"),
    );
    drop(host);
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    applet_trace(
        &mut host,
        "00A4040C07F0564553690101 9000\n80400A000EF0564553680101F056455368010200 12349000",
    );
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the TS.48 UPP in VESTA_TS48_DER"]
fn registered_install_keeps_committed_peer_package_statics_after_throw() {
    let mut upp = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    let end = upp.split_off(upp.len() - 9);
    upp.extend(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/identity-server.der"
    ));
    upp.extend(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/identity-client.der"
    ));
    upp.extend(end);
    let mut image = profile_image(&upp).unwrap();
    let install = {
        let mut body = der::wrap(0x4f, &hex("f056455369"));
        body.extend(der::wrap(0x4f, &hex("f05645536901")));
        body.extend(der::wrap(0x4f, &hex("f0564553690103")));
        body.extend([0x82, 1, 0]);
        let mut params = hex("f0564553680101");
        params.push(1); // ISOException after registration and commit
        body.extend(der::wrap(0xc9, &params));
        der::wrap(0xa2, &der::wrap(0x30, &body))
    };
    image.clear_modified_package_fields();
    let count = image.applets.len();
    image.apply_gp_record(&install, ApduTransport::T0).unwrap();
    assert_eq!(image.applets.len(), count + 1);
    assert_eq!(
        image
            .modified_package_fields()
            .map(|(aid, _)| aid)
            .collect::<Vec<_>>(),
        [hex("f056455368")]
    );
}

#[test]
#[ignore = "requires the TS.48 UPP in VESTA_TS48_DER"]
fn installer_peer_writes_follow_install_outcome_even_after_transaction_commit() {
    let mut upp = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    let end = upp.split_off(upp.len() - 9);
    upp.extend(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/applet-counter.der"
    ));
    upp.extend(end);
    let mut image = profile_image(&upp).unwrap();

    let client =
        include_bytes!("../../../vesta-testkit/fixtures/javacard/stored-counter-client.der");
    let mut fields = der::next(&mut client.as_slice(), 0xa8).unwrap().value;
    der::next(&mut fields, 0xa0).unwrap();
    let load = der::next(&mut fields, 0xa1).unwrap().raw;
    image.apply_gp_record(load, ApduTransport::T0).unwrap();

    let server = hex("f0564553660101");
    let index = image
        .applets
        .iter()
        .position(|app| app.aid() == server)
        .unwrap();
    let install = |instance, expected, fail| {
        let mut body = der::wrap(0x4f, &hex("f056455367"));
        body.extend(der::wrap(0x4f, &hex("f05645536701")));
        body.extend(der::wrap(
            0x4f,
            &[0xf0, 0x56, 0x45, 0x53, 0x67, 1, instance],
        ));
        body.extend([0x82, 1, 0]);
        let mut params = server.clone();
        params.extend([expected, u8::from(fail)]);
        body.extend(der::wrap(0xc9, &params));
        der::wrap(0xa2, &der::wrap(0x30, &body))
    };
    image
        .apply_gp_record(&install(2, 1, false), ApduTransport::T0)
        .unwrap();
    image.applets[index].clear_modified();
    let count = image.applets.len();
    image
        .apply_gp_record(&install(3, 2, true), ApduTransport::T0)
        .unwrap();
    assert_eq!(image.applets.len(), count + 1);
    assert!(image.applets[index].modified_fields().is_some());
}

#[test]
#[ignore = "requires the TS.48 UPP in VESTA_TS48_DER"]
fn persisted_peer_reference_commits_with_the_client_snapshot() {
    let mut upp = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    let end = upp.split_off(upp.len() - 9);
    upp.extend(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/applet-counter.der"
    ));
    upp.extend(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/stored-counter-client.der"
    ));
    upp.extend(end);
    let path =
        std::env::temp_dir().join(format!("vesta-stored-counter-{}.redb", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Store::open(&path).unwrap();
    insert_profile(&db, &upp, 2, true, &vesta_card::FIRST_ISDP_AID);
    drop(db);
    let select = hex("00a4040c07f0564553670101");
    let increment = hex("8041010002");
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    assert_eq!(host.transmit(&select), hex("9000"));
    assert_eq!(host.transmit(&hex("8040000007f0564553660101")), hex("9000"));
    assert_eq!(host.transmit(&increment), hex("6a88"));
    assert_eq!(host.transmit(&hex("8040000107f0564553660101")), hex("9000"));
    assert_eq!(host.transmit(&increment), hex("00019000"));
    drop(host);
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    assert_eq!(host.transmit(&select), hex("9000"));
    assert_eq!(host.transmit(&increment), hex("00029000"));
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the TS.48 UPP in VESTA_TS48_DER"]
fn imported_cap_requires_complete_instance_snapshots_on_reopen() {
    use crate::der::{take, wrap};

    let mut package = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    let end = package.split_off(package.len() - 9);
    package.extend(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/shareable.der"
    ));
    let mut client =
        include_bytes!("../../../vesta-testkit/fixtures/javacard/counter-client.der").as_slice();
    let mut fields = take(&mut client).unwrap().value;
    let header = take(&mut fields).unwrap();
    let optional = wrap(header.tag, &header.value[2..]); // Remove mandated NULL.
    package.extend(wrap(0xa8, &[optional.as_slice(), fields].concat()));
    package.extend(end);
    let path = std::env::temp_dir().join(format!("vesta-imported-cap-{}.redb", std::process::id()));
    let upp = path.with_extension("der");
    std::fs::write(&upp, &package).unwrap();
    for mode in PORT_MODES {
        personalise(
            &path,
            &FactoryConfig {
                factory_test_profiles: vec![upp.clone()],
                ports: mode.map(|mode| MepPorts { total: 2, mode }),
                ..FactoryConfig::for_test(Eid::EXAMPLE)
            },
        )
        .unwrap();
        let host = Host::open(&path, None).unwrap();
        assert_eq!(
            host.card.port_states().count(),
            usize::from(mode.is_some()) + 1
        );
        let image = &host.card.profiles()[0].image;
        assert_eq!(image.applets.len(), 3);

        host.db
            .execute(
                registry_records::REMOVE_APPLET_FIELDS_BY_AID,
                [image.applets[2].aid()],
            )
            .unwrap();
        drop(host);
        assert!(Host::open(&path, None).is_err());
        std::fs::remove_file(&path).unwrap();
    }
    std::fs::remove_file(upp).unwrap();
}

#[test]
#[ignore = "requires the TS.48 UPP in VESTA_TS48_DER"]
fn optional_applet_event_package_keeps_its_committed_inventory_on_reopen() {
    let mut upp = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    let end = upp.split_off(upp.len() - 9);
    let mut pe =
        include_bytes!("../../../vesta-testkit/fixtures/javacard/uninstall.der").as_slice();
    let mut fields = der::take(&mut pe).unwrap().value;
    let header = der::take(&mut fields).unwrap();
    let optional = der::wrap(header.tag, &header.value[2..]);
    upp.extend(der::wrap(0xa8, &[optional.as_slice(), fields].concat()));
    upp.extend(end);
    let path = std::env::temp_dir().join(format!("vesta-uninstall-{}.redb", std::process::id()));
    let source = path.with_extension("der");
    std::fs::write(&source, upp).unwrap();
    personalise(
        &path,
        &FactoryConfig {
            factory_test_profiles: vec![source.clone()],
            ..FactoryConfig::for_test(Eid::EXAMPLE)
        },
    )
    .unwrap();
    let host = Host::open(&path, None).unwrap();
    assert_eq!(host.card.profiles()[0].image.applets.len(), 2);
    drop(host);
    std::fs::remove_file(path).unwrap();
    std::fs::remove_file(source).unwrap();
}

#[test]
#[ignore = "set VESTA_TEST_LAB to the output of prepare-lab.py"]
fn random_applet_keeps_its_installation_nonce_across_restarts() {
    let lab = std::path::PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
    let upp = std::fs::read(lab.join("smdpp-data/upp/VESTA-RANDOM.der")).unwrap();
    let path = std::env::temp_dir().join(format!("vesta-random-nonce-{}.redb", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    drop(Host::open(&path, None).unwrap());
    let open_fixture = || Store::open(&path).unwrap();
    insert_profile(&open_fixture(), &upp, 0, true, &vesta_card::FIRST_ISDP_AID);
    let read_nonce = |host: &mut Host| {
        assert_eq!(host.power_on(), vesta_card::ATR);
        assert_eq!(
            host.transmit(&[0, 0xa4, 4, 12, 7, 0xf0, 0x56, 0x45, 0x53, 0x54, 1, 1]),
            [0x90, 0]
        );
        let nonce = host.transmit(&[0x80, 0x41, 0, 0, 16]);
        assert_eq!(nonce.len(), 18);
        assert_eq!(nonce[16..], [0x90, 0]);
        nonce
    };
    let saved = read_nonce(&mut Host::open(&path, None).unwrap());

    assert_eq!(read_nonce(&mut Host::open(&path, None).unwrap()), saved);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires VESTA_TS48_DER from prepare-lab.py"]
fn java_card_instances_are_scoped_and_recover_independent_fields() {
    let mut upp = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    let end = upp.split_off(upp.len() - 9);
    let pe = include_bytes!("../../../vesta-testkit/fixtures/javacard/echo.der");
    let mut fields = der::next(&mut pe.as_slice(), 0xa8).unwrap().value;
    der::next(&mut fields, 0xa0).unwrap();
    der::next(&mut fields, 0xa1).unwrap();
    let mut second = fields.to_vec();
    let first_aid = [0xf0, 0x56, 0x45, 0x53, 0x54, 1, 1];
    let pos = second
        .windows(7)
        .position(|bytes| bytes == first_aid)
        .unwrap();
    second[pos + 6] = 2;
    let mut second_aid = first_aid;
    second_aid[6] = 2;
    let header = der::wrap(0xa0, &[0x80, 0, 0x81, 1, 43]);
    upp.extend(pe);
    upp.extend(der::wrap(0xa8, &[header, second].concat()));
    upp.extend(end);
    let path = std::env::temp_dir().join(format!("vesta-jc-{}.redb", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Store::open(&path).unwrap();
    let isdp = vesta_card::FIRST_ISDP_AID;
    insert_profile(&db, &upp, 2, true, &isdp);
    drop(db);
    let select = |channel, aid: &[u8]| [&[channel, 0xa4, 4, 12, 7], aid].concat();
    for (round, expected) in [9, 123].into_iter().enumerate() {
        let mut host = Host::open(&path, None).unwrap();
        host.power_on();
        assert_eq!(host.transmit(&select(0, &first_aid)), [0x90, 0]);
        // Unmatched AID is delivered to Echo as an ordinary SELECT APDU.
        assert_eq!(host.transmit(&select(0, &[0xf1; 7])), [0x6d, 0]);
        assert_eq!(host.transmit(&[0x80, 0x45, 0, 0, 1]), [expected, 0x90, 0]);
        assert_eq!(host.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
        assert_eq!(host.transmit(&select(1, &first_aid)), [0x69, 0x85]);
        assert_eq!(host.transmit(&select(1, &second_aid)), [0x69, 0x85]);
        // Release the non-multiselectable package context on the basic channel.
        assert_eq!(host.transmit(&[0, 0xa4, 0, 12, 2, 0x3f, 0]), [0x90, 0]);
        assert_eq!(host.transmit(&select(1, &second_aid)), [0x90, 0]);
        assert_eq!(host.transmit(&[1, 0x70, 0, 0, 1]), [0x69, 0x85]);
        // Exact Java Card SELECT opens channel 2 before testing the package context.
        assert_eq!(host.transmit(&select(2, &first_aid)), [0x69, 0x85]);
        assert_eq!(host.transmit(&[0, 0x70, 0x80, 2]), [0x90, 0]);
        assert_eq!(host.transmit(&select(0x40, &first_aid)), [0x68, 0x81]);
        assert_eq!(host.transmit(&[0x81, 0x45, 0, 0, 1]), [9, 0x90, 0]);
        assert_eq!(host.transmit(&select(0, &first_aid)), [0x69, 0x85]);
        if round == 1 {
            assert_eq!(host.transmit(&[0x81, 0x44, 0xff, 0]), [0x90, 0]);
            assert_eq!(host.transmit(&select(1, &second_aid)), [0x69, 0x99]);
            assert_eq!(host.transmit(&[0x81, 0x45, 0, 0, 1]), [0x6d, 0]);
        }
        assert_eq!(host.transmit(&[0, 0x70, 0x80, 1]), [0x90, 0]);
        assert_eq!(host.transmit(&select(0, &first_aid)), [0x90, 0]);
        if round == 0 {
            assert_eq!(host.transmit(&[0x80, 0x44, 123, 0]), [0x90, 0]);
        } else {
            open_isdr(&mut host);
            assert_eq!(host.transmit(&select(0, &first_aid)), [0x90, 0]);
            assert_eq!(
                switch(&mut host, 0xbf32, &isdp, false),
                [0xbf, 0x32, 3, 0x80, 1, 0, 0x90, 0]
            );
            assert_eq!(host.transmit(&select(0, &first_aid)), [0x6a, 0x82]);
        }
    }
    let db = Store::open(&path).unwrap();
    assert_eq!(
        db.execute(
            registry_records::SET_APPLET_FIELDS_FIELDS,
            [first_aid.as_slice()]
        )
        .unwrap(),
        1
    );
    drop(db);
    assert_corrupt_snapshot_rejected(&path);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires VESTA_TS48_DER from prepare-lab.py"]
fn package_static_image_commits_once_and_recovers_after_failed_write() {
    let mut upp = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    let end = upp.split_off(upp.len() - 9);
    upp.extend(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/static-fields.der"
    ));
    upp.extend(end);
    let path =
        std::env::temp_dir().join(format!("vesta-static-recovery-{}.redb", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Store::open(&path).unwrap();
    insert_profile(&db, &upp, 2, true, &vesta_card::FIRST_ISDP_AID);
    drop(db);

    let first = [0, 0xa4, 4, 12, 7, 0xf0, 0x56, 0x45, 0x53, 0x54, 1, 1];
    let mut second = first;
    second[11] = 2;
    let read = [0x80, 0x45, 0, 0, 7];
    let mut host = Host::open(&path, None).unwrap();
    assert_eq!(host.power_on(), vesta_card::ATR);
    assert_eq!(host.transmit(&first), [0x90, 0]);
    assert_eq!(host.transmit(&[0x80, 0x46, 0x12, 0xa5]), [0x90, 0]);
    let count: usize = host
        .db
        .query_row(registry_records::COUNT_PACKAGE_STATIC_FIELDS, [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(count, 1);
    host.db
        .fail_write(Fault::new(Write::Update, "package_static_fields"));
    assert_eq!(host.transmit(&second), [0x90, 0]);
    assert_eq!(host.transmit(&[0x80, 0x46, 0x33, 0x77]), [0x65, 0x81]);
    drop(host);

    let mut host = Host::open(&path, None).unwrap();
    assert_eq!(host.power_on(), vesta_card::ATR);
    assert_eq!(host.transmit(&second), [0x90, 0]);
    assert_eq!(
        host.transmit(&read),
        [0x12, 0xa5, 0xff, 0xa5, 0, 2, 2, 0x90, 0]
    );
    // The byte and boolean slots must all fit in a sign-extended byte.
    host.db
        .execute(registry_records::SET_PACKAGE_STATIC_FIELDS_FIELDS, [])
        .unwrap();
    drop(host);
    assert_corrupt_snapshot_rejected(&path);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn gp_card_lifecycle_calls_preserve_optional_packages_on_reopen() {
    check_optional_package_replay(
        include_bytes!("../../../vesta-testkit/fixtures/javacard/gp-card-lifecycle.der"),
        "gp-card-lifecycle",
        1,
    );
}

#[test]
#[ignore = "requires the TS.48 UPP in VESTA_TS48_DER"]
fn manage_lsi_persists_the_interrupted_java_send_before_returning() {
    let mut upp = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    let end = upp.split_off(upp.len() - 9);
    upp.extend(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/transmission.der"
    ));
    upp.extend(end);
    let mode = Some(MepMode::B);
    for refuse_write in [false, true] {
        let path = database_with_upp("lsi-java-send", &upp, Some((1, MepMode::B)));
        let mut host = open_ota_terminal(&path, mode);
        host.set_protocol(vesta_ccid::Protocol::T0);
        applet_trace(
            &mut host,
            "00A4040C08F056455354010101 9000\n8040000004 6103",
        );
        if refuse_write {
            host.db
                .fail_write(Fault::new(Write::Insert, "applet_fields"));
            applet_trace(&mut host, "807C0000 6581");
        } else {
            applet_trace(&mut host, "807C0000 9000");
        }
        drop(host);
        let mut host = open_ota_terminal(&path, mode);
        applet_trace(&mut host, "00A4040C08F056455354010101 9000");
        assert_eq!(
            host.transmit(&hex("8041000002")),
            [0, if refuse_write { 0 } else { 170 }, 0x90, 0]
        );
        drop(host);
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
#[ignore = "requires the TS.48 UPP in VESTA_TS48_DER"]
fn transactional_java_send_exposes_only_committed_state_between_tpdus() {
    let mut upp = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    let end = upp.split_off(upp.len() - 9);
    upp.extend(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/transactional-send.der"
    ));
    upp.extend(end);
    let path = database_with_upp("transactional-java-send", &upp, None);
    let open = || {
        let mut host = open_ota_terminal(&path, None);
        host.set_protocol(vesta_ccid::Protocol::T0);
        applet_trace(&mut host, "00A4040C08F056455354010101 9000");
        host
    };
    let mut host = open();
    // Establish the committed value 1, then start the identical operation.
    applet_trace(
        &mut host,
        "8040000004 6103\n00C0000003 8040009000\n8041000002 00019000\n8040000004 6103",
    );
    // The app wrote 0 before beginTransaction() and 2 inside it.
    drop(host);
    let mut host = open();
    applet_trace(&mut host, "8041000002 00009000\n8040000004 6103\n8041000002 00AA9000\n8040000004 6103\n00C0000004 6C03\n8041000002 00AC9000");
    drop(host);
    let mut host = open();
    applet_trace(&mut host, "8041000002 00AC9000\n8040000004 6103");
    host.power_off();
    host.power_on();
    applet_trace(
        &mut host,
        "00A4040C08F056455354010101 9000\n8041000002 00009000",
    );
    applet_trace(&mut host, "8040000004 6103");
    host.db
        .fail_write(Fault::new(Write::Insert, "applet_fields"));
    applet_trace(&mut host, "00C0000003 6581");
    drop(host);
    let mut host = open();
    applet_trace(&mut host, "8041000002 00009000");
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the TS.48 UPP in VESTA_TS48_DER"]
fn interrupted_transactional_peer_promotion_can_reopen() {
    let mut upp = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    let end = upp.split_off(upp.len() - 9);
    upp.extend(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/transactional-promotion.der"
    ));
    upp.extend(end);
    let path = database_with_upp("peer-promotion-send", &upp, None);
    let mut host = open_ota_terminal(&path, None);
    host.set_protocol(vesta_ccid::Protocol::T0);
    applet_trace(
        &mut host,
        "00A4040C07F0564553540101 9000\n8040000007F0564553540102 6102",
    );
    drop(host);
    let mut host = open_ota_terminal(&path, None);
    applet_trace(
        &mut host,
        "00A4040C07F0564553540102 9000\n8041000002 02009000",
    );
    drop(host);
    std::fs::remove_file(path).unwrap();
}
