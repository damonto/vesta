use super::*;

#[test]
fn java_heap_charge_is_restored_to_its_domain_grant_after_reopen() {
    let upp = include_bytes!("../../../vesta-testkit/fixtures/javacard/echo-domain-grant.der");
    let path = database_with_upp("echo-domain-grant", upp, None);
    for _ in 0..2 {
        let host = Host::open(&path, None).unwrap();
        let image = &host.card.profiles()[0].image;
        let owner = image.applets[0].security_domain().unwrap();
        let used = image.instance_memory_charge().nonvolatile;
        assert!(used > 0);
        let entry = image
            .provisioning
            .iter()
            .find(|pe| pe.identification == 1112)
            .unwrap();
        let grant = image.domain_grant(owner).unwrap().nonvolatile.unwrap();
        assert_eq!(
            image.remaining_domain_grant(owner).unwrap().nonvolatile,
            Some(grant - entry.encoded_fields.len() as u32 - used)
        );
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
fn domain_grants_reserve_only_unconsumed_memory_after_reopen() {
    let upp = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.6.22-v3.der");
    let path = database_with_upp("domain-grants", upp, Some((1, MepMode::B)));
    let host = Host::open(&path, None).unwrap();
    let profile = &host.card.profiles()[0].image;
    let ssd = profile.security_domains().nth(1).unwrap();
    let record = profile
        .provisioning
        .iter()
        .find(|p| p.identification == 1112)
        .unwrap();
    let nvm = 4096 - record.encoded_fields.len() as u32;
    assert_eq!(
        profile.domain_grant(ssd.aid).and_then(|g| g.volatile),
        Some(4096)
    );
    assert_eq!(
        host.card.free_nvm_bytes,
        free_profile_space(&host.db).unwrap() - nvm
    );
    assert_eq!(host.card.free_ram_bytes, RAM_CAPACITY - 4096);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the controlled domain owner order from prepare-lab.py"]
fn domain_process_data_restores_capabilities_and_identifiers() {
    let path = ota_database("domain-process-data", "VESTA-DOMAIN-OWNER.der", None);
    let host = Host::open(&path, None).unwrap();
    let image = &host.card.active_profile().unwrap().image;
    let sd = image.security_domains().next().unwrap();
    let objects = image.management_data(&sd).unwrap();
    assert!(objects.capabilities.is_some());
    assert_eq!(objects.provider_id, Some(&[1, 2, 3, 4, 5, 6][..]));
    assert_eq!(objects.image_number, Some(&[6, 5, 4, 3, 2, 1][..]));
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the TS.48 UPP in VESTA_TS48_DER"]
fn ara_clients_registration_conflicts_and_restart() {
    use crate::der::wrap;
    let path = std::env::temp_dir().join(format!("vesta-ara-clients-{}.db", std::process::id()));
    let input = path.with_extension("ber");
    let package = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    let image = profile_image(&package).unwrap();
    let id = wire_iccid(&image);
    let digits = image
        .iccid
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<String>();
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Connection::open(&path).unwrap();
    insert_profile(&db, &package, 2, true, &vesta_card::FIRST_ISDP_AID);
    drop(db);
    let master = hex("e20be1044f00c100e303d00101");
    std::fs::write(&input, wrap(0xff40, &master)).unwrap();
    ara::provision(&path, &digits, &input).unwrap();
    let aid = hex("f056455354ce");
    let aid_tlv = wrap(0x4f, &aid);
    assert!(ara::provision_client(&path, &digits, "F056455354CE", &input, None).is_err());
    let target = [hex("4f00c114"), vec![0x35; 20]].concat();
    let client = wrap(0xe2, &[wrap(0xe1, &target), hex("e303d00100")].concat());
    std::fs::write(&input, wrap(0xff40, &client)).unwrap();
    ara::provision_client(&path, &digits, "F056455354CE", &input, None).unwrap();
    let keyfile = path.with_extension("keys");
    std::fs::write(&keyfile, [0x21; 48]).unwrap();
    ara::provision_keys(&path, &digits, None, &keyfile).unwrap();
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    assert_eq!(host.transmit(&hex("00a4040c06f056455354ce")), [0x90, 0]);
    assert_eq!(
        host.transmit(&hex("8050300008000102030405060700")),
        [0x69, 0x82]
    );
    let profile = &host.card.profiles()[0];
    assert!(!profile.gp_aid_available(&aid));
    let charged = (aid.len() + client.len() + 1 + package.len()) as u32;
    assert_eq!(profile.details.size, charged);
    assert_eq!(host.card.free_nvm_bytes, PROFILE_CAPACITY - charged);
    let before = profile.details.ara.as_ref().unwrap();
    assert_eq!(before.all(), master);
    let tx = host.db.transaction().unwrap();
    assert_eq!(
        ara::update(&tx, &id, before, &wrap(0xf0, &client)).err(),
        Some(vesta_card::Sw(0x6a89))
    );
    assert_eq!(
        ara::update_client(&tx, &id, &aid, before, &wrap(0xf0, &client), 0).err(),
        Some(vesta_card::Sw::CONDITIONS)
    );
    let malformed = wrap(0xf7, &[aid_tlv.as_slice(), &[0x4f, 1, 0]].concat());
    assert_eq!(
        ara::update(&tx, &id, before, &malformed).err(),
        Some(vesta_card::Sw::DATA)
    );
    let unknown = wrap(0xf7, &wrap(0x4f, &[0xa0; 5]));
    assert_eq!(
        ara::update(&tx, &id, before, &unknown).unwrap().0.refresh,
        before.refresh
    );
    let register = wrap(0xf7, &aid_tlv);
    tx.execute_batch(
        "CREATE TEMP TRIGGER skip_registration BEFORE UPDATE ON ara_clients
        BEGIN SELECT RAISE(IGNORE); END",
    )
    .unwrap();
    assert_eq!(
        ara::update(&tx, &id, before, &register).err(),
        Some(vesta_card::Sw(0x6581))
    );
    tx.execute_batch("DROP TRIGGER skip_registration").unwrap();
    let (active, _) = ara::update(&tx, &id, before, &register).unwrap();
    assert_ne!(active.refresh, before.refresh);
    assert_eq!(
        ara::update(&tx, &id, &active, &register).unwrap().0.refresh,
        active.refresh
    );
    let (empty, _) = ara::update_client(&tx, &id, &aid, &active, &[0xf1, 0], 0).unwrap();
    assert_eq!(empty.all(), master);
    assert_ne!(empty.refresh, active.refresh);
    assert_eq!(
        ara::update_client(&tx, &id, &aid, &empty, &wrap(0xf0, &master), u32::MAX).err(),
        Some(vesta_card::Sw(0x6a89))
    );
    assert_eq!(
        ara::update_client(
            &tx,
            &id,
            &aid,
            &empty,
            &wrap(0xf0, &client),
            client.len() as u32 - 1
        )
        .err(),
        Some(vesta_card::Sw(0x6a84))
    );
    let persisted = ara::load(&tx, &id).unwrap().unwrap();
    assert_eq!(persisted.refresh, empty.refresh);
    assert_eq!(persisted.all(), master);
    let free_after_delete = PROFILE_CAPACITY - charged + client.len() as u32;
    assert_eq!(free_profile_space(&tx).unwrap(), free_after_delete);
    let (active, _) = ara::update_client(
        &tx,
        &id,
        &aid,
        &empty,
        &wrap(0xf0, &client),
        client.len() as u32,
    )
    .unwrap();
    assert_eq!(free_profile_space(&tx).unwrap(), PROFILE_CAPACITY - charged);
    tx.commit().unwrap();
    drop(host);
    let mut host = Host::open(&path, None).unwrap();
    assert_eq!(
        host.card.profiles()[0]
            .details
            .ara
            .as_ref()
            .unwrap()
            .refresh,
        active.refresh
    );
    host.power_on();
    assert_eq!(
        host.transmit(&hex("00a4040c09a00000015141434c00")),
        [0x90, 0]
    );
    let combined = wrap(0xff40, &[master.as_slice(), client.as_slice()].concat());
    assert_eq!(
        host.transmit(&hex("80caff4000")),
        [combined, vec![0x90, 0]].concat()
    );
    // A more specific rule in the client suppresses the master's generic allow.
    assert_eq!(
        host.transmit(&hex("80caff5006e1044f00c10000")),
        hex("ff5008e306d00100d101009000")
    );
    drop(host);
    std::fs::remove_file(&path).unwrap();
    for mode in [MepMode::B, MepMode::A2, MepMode::A1] {
        personalise(
            &path,
            vesta_card::Eid::EXAMPLE.into_bytes(),
            crate::runtime::personalisation::Personalisation {
                ports: Some((1, mode)),
                ..Default::default()
            },
        )
        .unwrap();
        let db = Connection::open(&path).unwrap();
        insert_profile(&db, &package, 2, false, &vesta_card::FIRST_ISDP_AID);
        drop(db);
        std::fs::write(&input, wrap(0xff40, &master)).unwrap();
        ara::provision(&path, &digits, &input).unwrap();
        std::fs::write(&input, wrap(0xff40, &client)).unwrap();
        ara::provision_client(&path, &digits, "F056455354CE", &input, None).unwrap();
        assert!(ara::provision_keys(&path, &digits, Some("F056455354CF"), &keyfile).is_err());
        ara::provision_keys(&path, &digits, Some("F056455354CE"), &keyfile).unwrap();
        let host = Host::open(&path, None).unwrap();
        assert_eq!(host.card.port_states().count(), 2);
        assert!(ara::start(&host.db, &id, Some(&aid), &[0; 8]).is_ok());
        assert_eq!(
            ara::start(&host.db, &id, None, &[0; 8]).err(),
            Some(vesta_card::Sw(0x6982))
        );
        host.db
            .execute("DELETE FROM profiles WHERE iccid=?", [id])
            .unwrap();
        assert_eq!(
            host.db
                .query_row("SELECT count(*) FROM ara_clients", [], |row| row
                    .get::<_, usize>(0))
                .unwrap(),
            0
        );
        assert_eq!(
            host.db
                .query_row("SELECT count(*) FROM ara_client_keys", [], |row| row
                    .get::<_, usize>(0))
                .unwrap(),
            0
        );
        drop(host);
        std::fs::remove_file(&path).unwrap();
    }
    std::fs::remove_file(keyfile).unwrap();
    std::fs::remove_file(input).unwrap();
}

#[test]
fn offline_card_ara_import_is_atomic_and_survives_reopen() {
    let path = std::env::temp_dir().join(format!("vesta-card-ara-{}.db", std::process::id()));
    let input = path.with_extension("ber");
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let policy = include_bytes!("../../../vesta-testkit/fixtures/ara-omapi-policy.ber");
    let read = |expected: &[u8]| {
        let mut host = open_ota_terminal(&path, None);
        assert_eq!(
            host.transmit(&hex("00a4040c09a00000015141434c00")),
            hex("9000")
        );
        assert_eq!(
            host.transmit(&hex("80caff4000")),
            [expected, &[0x90, 0]].concat(),
        );
        let tag = host.transmit(&hex("80cadf2000"));
        assert_eq!(tag.len(), 13);
        assert_eq!(&tag[..3], &hex("df2008"));
        assert_eq!(&tag[11..], &hex("9000"));
        tag
    };

    std::fs::write(&input, policy).unwrap();
    ara::provision_card(&path, Some(&input)).unwrap();
    let first_tag = read(policy);
    ara::provision_card(&path, Some(&input)).unwrap();
    assert_eq!(first_tag, read(policy));
    std::fs::write(&input, hex("ff4001ff")).unwrap();
    assert!(ara::provision_card(&path, Some(&input)).is_err());
    assert_eq!(first_tag, read(policy));

    let empty = hex("ff4000");
    std::fs::write(&input, &empty).unwrap();
    // Force a commit-time failure after SQLite has replaced both records and tag.
    let db = Connection::open(&path).unwrap();
    db.execute_batch(
        "CREATE TABLE abort_ara_commit(slot INTEGER REFERENCES card_ara_policy(slot)
             DEFERRABLE INITIALLY DEFERRED);
         CREATE TRIGGER abort_ara_update AFTER UPDATE ON card_ara_policy
             BEGIN INSERT INTO abort_ara_commit VALUES(2); END;",
    )
    .unwrap();
    assert!(ara::provision_card(&path, Some(&input)).is_err());
    assert_eq!(first_tag, read(policy));
    db.execute_batch("DROP TRIGGER abort_ara_update").unwrap();
    ara::provision_card(&path, Some(&input)).unwrap();
    assert_ne!(first_tag, read(&empty));

    db.execute_batch(
        "CREATE TRIGGER ignore_ara_delete BEFORE DELETE ON card_ara_policy
             BEGIN SELECT RAISE(IGNORE); END;",
    )
    .unwrap();
    assert!(ara::provision_card(&path, None).is_err());
    read(&empty);
    db.execute_batch("DROP TRIGGER ignore_ara_delete").unwrap();
    drop(db);
    ara::provision_card(&path, None).unwrap();
    ara::provision_card(&path, None).unwrap();
    let mut host = open_ota_terminal(&path, None);
    assert_eq!(
        host.transmit(&hex("00a4040c09a00000015141434c00")),
        hex("6a82")
    );
    host.db
        .execute(
            "INSERT INTO card_ara_policy VALUES(1,x'ff',zeroblob(8))",
            [],
        )
        .unwrap();
    drop(host);
    assert!(
        matches!(Host::open(&path, None), Err(e) if e.to_string().contains("invalid stored card ARA policy"))
    );
    std::fs::remove_file(path).unwrap();
    std::fs::remove_file(input).unwrap();
}

#[test]
#[ignore = "requires the generated VESTA-ARA UPP"]
fn factory_ara_refresh_survives_reopen_and_identical_offline_import() {
    let lab = std::env::var_os("VESTA_TEST_LAB").unwrap();
    let source = Path::new(&lab).join("smdpp-data/upp/VESTA-ARA.der");
    let policy =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../vesta-testkit/fixtures/ara-policy.ber");
    let path = std::env::temp_dir().join(format!("vesta-factory-ara-{}.db", std::process::id()));
    personalise(
        &path,
        vesta_card::Eid::EXAMPLE.into_bytes(),
        Personalisation {
            factory_tests: &[&source],
            ..Default::default()
        },
    )
    .unwrap();
    let host = Host::open(&path, None).unwrap();
    let profile = &host.card.profiles()[0];
    let refresh = profile.details.ara.as_ref().unwrap().refresh;
    assert_ne!(refresh, [0; 8]);
    let digits = profile
        .image
        .iccid
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<String>();
    let digits = digits.trim_end_matches('F');
    let aid = profile.isdp_aid.clone();
    drop(host);
    ara::provision(&path, digits, &policy).unwrap();
    let mut host = Host::open(&path, None).unwrap();
    open_isdr(&mut host);
    assert_eq!(
        switch(&mut host, 0xbf31, &aid, false),
        hex("bf31038001009000")
    );
    assert_eq!(
        host.transmit(&hex("00a4040c09a00000015141434c00")),
        hex("9000")
    );
    assert_eq!(
        host.transmit(&hex("80cadf2000")),
        [hex("df2008"), refresh.to_vec(), hex("9000")].concat()
    );

    host.db.execute("DELETE FROM ara_policy", []).unwrap();
    drop(host);
    assert!(
        matches!(Host::open(&path, None), Err(e) if e.to_string() == "missing stored ARA-M policy")
    );
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "set VESTA_TS48_DER to the unpacked TS.48 profile"]
fn gp_records_commit_with_snapshots_and_survive_reopen() {
    let mut upp = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    let end = upp.split_off(upp.len() - 9);
    upp.extend(include_bytes!(
        "../../../vesta-testkit/fixtures/security-domain.der"
    ));
    upp.extend(end);
    let path = std::env::temp_dir().join(format!("vesta-gp-records-{}.db", std::process::id()));
    let isdp = vesta_card::FIRST_ISDP_AID;
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let mut host = Host::open(&path, None).unwrap();
    insert_profile(&host.db, &upp, 0, true, &isdp);

    let mut image = profile_image(&upp).unwrap();
    let pe = include_bytes!("../../../vesta-testkit/fixtures/javacard/associated-echo.der");
    let mut fields = der::next(&mut pe.as_slice(), 0xa8).unwrap().value;
    der::next(&mut fields, 0xa0).unwrap();
    let provider_tlv = [0x5f, 0x20, 2, 0xa1, 0xb2];
    let load = der::next(&mut fields, 0xa1).unwrap().raw;
    image.apply_gp_record(load, ApduTransport::T0).unwrap();
    let mut install = der::next(&mut fields, 0xa2).unwrap().value;
    let definition = der::next(&mut install, 0x30).unwrap().value;
    let prefix = definition.strip_suffix(&[0xc9, 0]).unwrap();
    let installed = der::wrap(
        0xa2,
        &der::wrap(0x30, &[prefix, &[0x83, 1, 3, 0xc9, 0]].concat()),
    );
    image
        .apply_gp_record(
            &[installed.as_slice(), &provider_tlv].concat(),
            ApduTransport::T0,
        )
        .unwrap();
    let select = [0, 0xa4, 4, 12, 7, 0xf0, 0x56, 0x45, 0x53, 0x54, 1, 1];
    let updated = [0x5f, 0x20, 1, 0xb3];
    let mut promotion = der::wrap(0x4f, &select[5..]);
    promotion.extend(updated);
    promotion.extend([0xcf, 1, 0x42]);
    image
        .apply_gp_record(
            &der::wrap(
                u16::from(vesta_profile::security_domain::MAKE_SELECTABLE_RECORD),
                &promotion,
            ),
            ApduTransport::T0,
        )
        .unwrap();
    image
        .apply_gp_record(
            &[
                vesta_profile::security_domain::RESTRICT_OPEN_RECORD,
                1,
                0x40,
            ],
            ApduTransport::T0,
        )
        .unwrap();
    let sd_aid = [0xf0, 0x56, 0x45, 0x53, 0x54, 0xd0];
    image
        .apply_gp_record(
            &der::wrap(
                u16::from(vesta_profile::security_domain::RESTRICT_DOMAIN_RECORD),
                &[sd_aid.as_slice(), &[0x20]].concat(),
            ),
            ApduTransport::T0,
        )
        .unwrap();
    image
        .apply_gp_record(
            &der::wrap(
                u16::from(vesta_profile::security_domain::IMPLICIT_CHANNEL_RECORD),
                &[&[1], &select[5..]].concat(),
            ),
            ApduTransport::T0,
        )
        .unwrap();
    let records_len = image
        .pending_gp_records()
        .iter()
        .map(|r| r.len() as u32)
        .sum::<u32>();
    assert!(fields.is_empty());
    let iccid = wire_iccid(&image);
    host.card
        .add_profile(CardProfile {
            image,
            details: Default::default(),
            isdp_aid: isdp.to_vec(),
            provider: Default::default(),
            name: Default::default(),
            nickname: Default::default(),
            class: 0,
            enabled: true,
        })
        .unwrap();
    let counts = |db: &Connection| {
        db.query_row(
            "SELECT (SELECT count(*) FROM gp_records), (SELECT count(*) FROM applet_fields)",
            [],
            |r| Ok((r.get::<_, usize>(0)?, r.get::<_, usize>(1)?)),
        )
        .unwrap()
    };
    // The first GP journal and its instance snapshot must survive or roll back together.
    for table in ["gp_records", "applet_fields"] {
        host.db
            .execute_batch(&format!(
                "CREATE TEMP TRIGGER reject_snapshot BEFORE INSERT ON {table}
                 BEGIN SELECT RAISE(IGNORE); END"
            ))
            .unwrap();
        {
            let tx = host.db.transaction().unwrap();
            assert!(crate::storage::sync(&host.card, &tx, &[(0, iccid, 0)], None).is_err());
        }
        assert_eq!(counts(&host.db), (0, 0));
        host.db
            .execute_batch("DROP TRIGGER reject_snapshot")
            .unwrap();
    }
    assert_eq!(host.power_on(), vesta_card::ATR);
    assert_eq!(counts(&host.db), (6, 1));
    assert_eq!(host.transmit(&select), [0x90, 0]);
    assert_eq!(host.transmit(&[0x80, 0x44, 0x65, 0]), [0x90, 0]);
    drop(host);

    let mut host = Host::open(&path, None).unwrap();
    let image = &host.card.profiles()[0].image;
    assert_eq!(image.implicit_application(1), Some(&select[5..]));
    assert_eq!(image.implicit_application(2), Some(&select[5..]));
    assert_ne!(image.open_restrictions() & 0x40, 0);
    assert_eq!(image.domain_restrictions(&sd_aid), 0x20);
    assert_eq!(
        image.management_restrictions(&sd_aid),
        image.open_restrictions() | 0x20
    );
    assert_eq!(
        host.card.free_nvm_bytes,
        PROFILE_CAPACITY - upp.len() as u32 - records_len
    );
    let instance = host.card.profiles()[0]
        .image
        .applets
        .iter()
        .find(|app| app.aid() == &select[5..])
        .unwrap();
    assert_eq!(instance.provider(), Some(&updated[3..]));
    assert_eq!(host.power_on(), vesta_card::ATR);
    assert_eq!(host.transmit(&select), [0x90, 0]);
    assert_eq!(host.transmit(&[0x80, 0x45, 0, 0, 1]), [0x65, 0x90, 0]);
    assert_eq!(counts(&host.db), (6, 1));
    assert_eq!(
        host.card.profiles()[0].details.size,
        upp.len() as u32 + records_len
    );
    host.db
        .execute("DELETE FROM profiles WHERE iccid=?", [iccid.as_slice()])
        .unwrap();
    assert_eq!(counts(&host.db), (0, 0));
    assert_eq!(free_profile_space(&host.db).unwrap(), PROFILE_CAPACITY);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the controlled RAM order from prepare-lab.py"]
fn domain_store_replaces_one_record_and_rolls_back_failed_replacement() {
    let tar = [0xc0, 0, 3];
    for mode in PORT_MODES {
        let path = ota_database(
            "domain-objects",
            "VESTA-RAM.der",
            mode.map(|mode| (1, mode)),
        );
        let open = || open_ota_terminal(&path, mode);
        let mut host = open();
        let run = |host: &mut Host, command: &str, origin: vesta_card::OtaOrigin| {
            host.card.select_port(u8::from(mode.is_some())).unwrap();
            host.card_transaction(|card, backend| {
                card.execute_ota_script_with(origin, &hex(command), 32, backend)
                    .unwrap()
            })
        };
        let write = |host: &mut Host, command: &str| run(host, command, tar.into());
        let authenticated = vesta_card::OtaOrigin::authenticated(tar, 1).unwrap();
        let aid = host.card.profiles()[0].ota_target(tar).unwrap().domain.aid;
        let select = [&[0, 0xa4, 4, 12, aid.len() as u8][..], aid].concat();
        let succeeded = [1, 0x90, 0];
        assert_eq!(
            write(&mut host, "80e28e0009007006420101450102").unwrap(),
            succeeded
        );
        let free = host.card.free_nvm_bytes;
        assert_eq!(write(&mut host, "80e296000442020304").unwrap(), succeeded);
        let check = |host: &mut Host| {
            let count: usize = host
                .db
                .query_row("SELECT count(*) FROM gp_records", [], |r| r.get(0))
                .unwrap();
            assert_eq!(count, 1);
            assert_eq!(host.card.free_nvm_bytes, free - 1);
            assert_eq!(host.transmit(&select), hex("9000"));
            assert_eq!(host.transmit(&hex("00ca004200")), hex("03049000"));
            assert_eq!(host.transmit(&hex("80ca004500")), hex("4501029000"));
        };
        check(&mut host);
        drop(host);
        let mut host = open();
        check(&mut host);
        let dns = "80e2900005f403d00101";
        assert_eq!(write(&mut host, dns).unwrap(), hex("016982"));
        let first_block = "80e2100003f403d0";
        let last_block = "80e29001020101";
        for (first, last) in [(tar.into(), authenticated), (authenticated, tar.into())] {
            assert_eq!(run(&mut host, first_block, first).unwrap(), succeeded);
            assert_eq!(run(&mut host, last_block, last).unwrap(), hex("016982"));
        }
        host.db
            .execute_batch(
                "CREATE TEMP TRIGGER fail_replace BEFORE INSERT ON gp_records
             BEGIN SELECT RAISE(ABORT,'test replacement rollback'); END;",
            )
            .unwrap();
        // A failed DNS parameter write must preserve the existing public objects.
        assert!(run(&mut host, dns, authenticated).is_err());
        drop(host);
        let mut host = open();
        check(&mut host);
        assert_eq!(run(&mut host, dns, authenticated).unwrap(), succeeded);
        drop(host);
        let mut host = open();
        assert_eq!(
            run(&mut host, "80ca00f400", authenticated).unwrap(),
            hex("019000f403d00101")
        );
        drop(host);
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
#[ignore = "requires the controlled RAM-CONTENT order from prepare-lab.py"]
fn ram_forbidden_list_controls_future_imports_after_reopen() {
    let lab = std::env::var_os("VESTA_TEST_LAB").unwrap();
    let mut upp =
        std::fs::read(Path::new(&lab).join("smdpp-data/upp/VESTA-RAM-CONTENT.der")).unwrap();
    let end = upp.split_off(upp.len() - 9);
    assert_eq!(end[0], 0xaa);
    let server = include_bytes!("../../../vesta-testkit/fixtures/javacard/shareable.der");
    upp.extend(server);
    upp.extend(end);
    let path = database_with_upp("forbidden-loads", &upp, None);
    let open = || open_ota_terminal(&path, None);
    let mut host = open();
    let issuer = [0; 3];
    let manager = [0xc0, 0, 3];
    let target = host.card.profiles()[0]
        .ota_target(manager)
        .unwrap()
        .domain
        .aid
        .to_vec();
    let package = host.card.profiles()[0]
        .image
        .load_files()
        .next()
        .unwrap()
        .aid
        .to_vec();
    let gp = |ins, p1, p2, data: &[u8]| {
        let mut command = vec![0x80, ins, p1, p2, data.len().try_into().unwrap()];
        command.extend(data);
        command
    };
    let run = |host: &mut Host, tar, command: &[u8]| {
        host.card_transaction(|card, backend| {
            card.execute_ota_script_with(tar, command, 32, backend)
                .unwrap()
        })
        .unwrap()
    };
    let ids = der::wrap(0x4f, &target);
    let forbid = der::wrap(0xbe, &[ids.as_slice(), &der::wrap(0x4f, &package)].concat());
    let clear = der::wrap(0xbe, &ids);
    let free = host.card.free_nvm_bytes;
    let pass = [1, 0x90, 0];
    assert_eq!(
        run(&mut host, issuer, &gp(0xe2, 0x10, 0, &forbid[..3])),
        pass
    );
    assert_eq!(
        run(&mut host, issuer, &gp(0xe2, 0x90, 1, &forbid[3..])),
        pass
    );
    assert!(host.card.free_nvm_bytes < free);
    drop(host);

    let mut host = open();
    let fixture = include_bytes!("../../../vesta-testkit/fixtures/javacard/counter-client.der");
    let mut fields = der::next(&mut fixture.as_slice(), 0xa8).unwrap().value;
    der::next(&mut fields, 0xa0).unwrap();
    let mut load = der::next(&mut fields, 0xa1).unwrap().value;
    let client = der::next(&mut load, 0x4f).unwrap().value;
    let block = der::next(&mut load, 0xc4).unwrap().raw;
    let load_client = |host: &mut Host| {
        let prepare = [&[client.len() as u8][..], client, &[0; 4]].concat();
        let prepared = [1, 0x61, 1];
        assert_eq!(run(host, manager, &gp(0xe6, 2, 0, &prepare)), prepared);
        let chunks = block.chunks(200);
        let last = chunks.len() - 1;
        for (i, data) in chunks.enumerate() {
            let reply = run(
                host,
                manager,
                &gp(0xe8, if i == last { 0x80 } else { 0 }, i as u8, data),
            );
            if i == last {
                return reply;
            }
            assert_eq!(reply, prepared);
        }
        unreachable!()
    };
    assert_eq!(load_client(&mut host), [1, 0x69, 0x85]);
    assert_eq!(run(&mut host, issuer, &gp(0xe2, 0x90, 0, &clear)), pass);
    assert_eq!(host.card.free_nvm_bytes, free);
    drop(host);
    let mut host = open();
    assert_eq!(load_client(&mut host), [1, 0x61, 1]);
    // Restrictions do not retroactively remove a successfully linked CAP.
    assert_eq!(run(&mut host, issuer, &gp(0xe2, 0x90, 0, &forbid)), pass);
    drop(host);
    let host = open();
    assert!(host.card.profiles()[0]
        .image
        .load_files()
        .any(|f| f.aid == client));
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the controlled RFM-TRANSFER order from prepare-lab.py"]
fn ara_transfer_rolls_back_ignored_registry_write_and_retains_lock_after_reopen() {
    let path = ota_database("ara-transfer-registry", "VESTA-RFM-TRANSFER.der", None);
    let open = || open_ota_terminal(&path, None);
    let digits: String = open().card.profiles()[0]
        .image
        .iccid
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let policy =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../vesta-testkit/fixtures/ara-policy.ber");
    ara::provision(&path, &digits, &policy).unwrap();
    let aid = "F056455354CE";
    let old = "F056455354D0";
    let new = "F056455354D1";
    ara::provision_client(
        &path,
        &digits,
        aid,
        &policy.with_file_name("ara-client-policy.ber"),
        Some(old),
    )
    .unwrap();
    let run = |host: &mut Host, command: &str| {
        host.card_transaction(|card, backend| {
            card.execute_ota_script_with([0xc0, 0, 3], &hex(command), 32, backend)
                .unwrap()
        })
    };
    let mut host = open();
    assert_eq!(
        run(&mut host, "80f0408006f056455354ce").unwrap(),
        hex("019000")
    );
    let free = host.card.free_nvm_bytes;
    let check = |host: &Host, expected: &str| {
        assert_eq!(host.card.free_nvm_bytes, free);
        let registry = &host.card.profiles()[0].details.ara_client_registry;
        assert_eq!(registry.owner(&hex(aid)), Some(hex(expected).as_slice()));
        assert!(host
            .db
            .query_row(
                "SELECT locked FROM ara_client_registry WHERE aid=?",
                [hex(aid)],
                |r| r.get::<_, bool>(0)
            )
            .unwrap());
    };
    host.db.execute_batch("CREATE TEMP TRIGGER ignore_move BEFORE UPDATE OF domain ON ara_client_registry BEGIN SELECT RAISE(IGNORE); END").unwrap();
    let transfer = "80e610001206f056455354d10006f056455354ce00000000c0000000";
    assert!(run(&mut host, transfer).is_err());
    drop(host);
    let mut host = open();
    check(&host, old);
    assert_eq!(run(&mut host, transfer).unwrap(), hex("02900000"));
    check(&host, new);
    drop(host);
    let mut host = open();
    check(&host, new);
    assert_eq!(host.transmit(&hex("00a4040c06f056455354ce")), hex("6985"));
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the controlled ARA-DELETE order from prepare-lab.py"]
fn imported_ara_client_lock_persists_with_its_association() {
    let aid = "F056455354CE";
    let owner = "F056455354D0";
    for mode in PORT_MODES {
        let path = ota_database("client-lock", "VESTA-ARA-DELETE.der", mode.map(|m| (1, m)));
        let open = || {
            let mut host = open_ota_terminal(&path, mode);
            host.card.select_port(u8::from(mode.is_some())).unwrap();
            host
        };
        let host = open();
        let profile = &host.card.profiles()[0];
        let digits: String = profile
            .image
            .iccid
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let free = host.card.free_nvm_bytes;
        drop(host);
        let policy = path.with_extension("ber");
        let rules = include_bytes!("../../../vesta-testkit/fixtures/ara-client-policy.ber");
        std::fs::write(&policy, rules).unwrap();
        assert!(ara::provision_client(&path, &digits, aid, &policy, Some("FF01020304")).is_err());
        if mode.is_none() {
            let db = Connection::open(&path).unwrap();
            for table in ["ara_clients", "ara_client_registry"] {
                db.execute_batch(&format!(
                    "CREATE TRIGGER ignore_import BEFORE INSERT ON {table}
                     BEGIN SELECT RAISE(IGNORE); END"
                ))
                .unwrap();
                assert!(ara::provision_client(&path, &digits, aid, &policy, Some(owner)).is_err());
                db.execute_batch("DROP TRIGGER ignore_import").unwrap();
                assert_eq!(open().card.free_nvm_bytes, free);
                assert_eq!(
                    db.query_row(
                        "SELECT count(*) FROM ara_clients WHERE aid=?",
                        [hex(aid)],
                        |row| row.get::<_, usize>(0)
                    )
                    .unwrap(),
                    0
                );
            }
        }
        ara::provision_client(&path, &digits, aid, &policy, Some(owner)).unwrap();
        assert!(
            ara::provision_client(&path, &digits, aid, &policy, Some("A000000151000000")).is_err()
        );

        let select = hex("00a4040c06f056455354ce");
        let lock = hex("80f0408006f056455354ce");
        let unlock = hex("80f0400006f056455354ce");
        let set_status = |host: &mut Host, command: &[u8]| {
            host.card_transaction(|card, backend| {
                card.execute_ota_script_with([0xc0, 0, 3], command, 32, backend)
                    .unwrap()
            })
        };
        let host = open();
        // Register the provider before exercising the lock through an authenticated RAM script.
        let profile = &host.card.profiles()[0];
        ara::update(
            &host.db,
            &profile.wire_iccid(),
            profile.details.ara.as_ref().unwrap(),
            &hex("f7084f06f056455354ce"),
        )
        .unwrap();
        drop(host);
        let mut host = open();
        let refresh = |host: &Host| {
            host.card.profiles()[0]
                .details
                .ara
                .as_ref()
                .unwrap()
                .refresh
        };
        let previous = refresh(&host);
        let charged = (6 + 6 + rules.len() - 3 + 1) as u32;
        assert_eq!(host.card.free_nvm_bytes, free - charged);
        assert_eq!(host.transmit(&select), hex("9000"));
        host.db
            .execute_batch(
                "CREATE TEMP TRIGGER fail_client BEFORE INSERT ON ara_client_registry
            BEGIN SELECT RAISE(IGNORE); END",
            )
            .unwrap();
        assert!(set_status(&mut host, &lock).is_err());
        drop(host);
        let mut host = open();
        assert_eq!(host.transmit(&select), hex("9000"));
        assert_eq!(refresh(&host), previous);
        assert_eq!(set_status(&mut host, &lock).unwrap(), hex("019000"));
        assert_eq!(host.transmit(&select), hex("6985"));
        let locked_tag = refresh(&host);
        assert_ne!(locked_tag, previous);
        drop(host);

        ara::provision_client(&path, &digits, aid, &policy, None).unwrap();
        let mut host = open();
        assert_eq!(refresh(&host), locked_tag);
        assert_eq!(host.transmit(&select), hex("6985"));
        assert_eq!(host.card.free_nvm_bytes, free - charged);
        assert_eq!(set_status(&mut host, &unlock).unwrap(), hex("019000"));
        let unlocked_tag = refresh(&host);
        assert_ne!(locked_tag, unlocked_tag);
        drop(host);
        let mut reopened = open();
        assert_eq!(refresh(&reopened), unlocked_tag);
        assert_eq!(reopened.transmit(&select), hex("9000"));
        let delete = hex("80e40000084f06f056455354ce");
        assert_eq!(set_status(&mut reopened, &delete).unwrap(), hex("016985"));
        assert_eq!(
            reopened.transmit(&hex("00a4040c09a00000015141434c00")),
            hex("9000")
        );
        reopened
            .db
            .execute_batch(
                "CREATE TEMP TRIGGER reject_refresh BEFORE UPDATE ON ara_policy
            BEGIN SELECT RAISE(IGNORE); END",
            )
            .unwrap();
        assert!(set_status(&mut reopened, &delete).is_err());
        drop(reopened);
        let mut reopened = open();
        assert_eq!(refresh(&reopened), unlocked_tag);
        assert_eq!(reopened.transmit(&select), hex("9000"));
        assert_eq!(
            reopened.transmit(&hex("00a4040c09a00000015141434c00")),
            hex("9000")
        );
        assert_eq!(set_status(&mut reopened, &delete).unwrap(), hex("016101"));
        drop(reopened);
        let mut reopened = open();
        assert_ne!(refresh(&reopened), unlocked_tag);
        assert_eq!(reopened.transmit(&select), hex("6a82"));
        assert_eq!(reopened.card.free_nvm_bytes, free);
        assert_eq!(set_status(&mut reopened, &delete).unwrap(), hex("016a88"));
        drop(reopened);
        std::fs::remove_file(path).unwrap();
        std::fs::remove_file(policy).unwrap();
    }
}

#[test]
#[ignore = "requires the controlled ARA-DELETE order from prepare-lab.py"]
fn ara_master_deletion_preserves_providers_and_releases_pe_channels() {
    let aid = vesta_card::ARA_M_AID;
    let delete = content_apdu(0xe4, 0, 0, &der::wrap(0x4f, aid));
    let app = hex("f056455354ce");
    let provider = include_bytes!("../../../vesta-testkit/fixtures/ara-client-policy.ber");
    let master = include_bytes!("../../../vesta-testkit/fixtures/ara-policy.ber");
    let select = hex("00a4040c09a00000015141434c00");
    for mode in PORT_MODES {
        let path = ota_database("ara-delete", "VESTA-ARA-DELETE.der", mode.map(|m| (1, m)));
        let open = || {
            let mut host = open_ota_terminal(&path, mode);
            host.card.select_port(u8::from(mode.is_some())).unwrap();
            host
        };
        let host = open();
        let image = &host.card.profiles()[0].image;
        let digits: String = image.iccid.iter().map(|b| format!("{b:02x}")).collect();
        let id = wire_iccid(image);
        drop(host);
        let policy = path.with_extension("ber");
        let key = path.with_extension("keys");
        std::fs::write(&policy, provider).unwrap();
        std::fs::write(&key, [0x21; 48]).unwrap();
        ara::provision_client(&path, &digits, "F056455354CE", &policy, None).unwrap();
        ara::provision_keys(&path, &digits, None, &key).unwrap();
        ara::provision_keys(&path, &digits, Some("F056455354CE"), &key).unwrap();
        let register = der::wrap(0xf7, &der::wrap(0x4f, &app));
        let mut host = open();
        let tx = host.db.transaction().unwrap();
        let fresh = ara::load(&tx, &id).unwrap().unwrap();
        ara::update(&tx, &id, &fresh, &register).unwrap();
        tx.commit().unwrap();
        drop(host);

        let mut host = open();
        let free = host.card.free_nvm_bytes;
        assert_eq!(host.transmit(&select), hex("9000"));
        assert_eq!(run_ram_content(&mut host, &delete).unwrap(), hex("016985"));
        assert_eq!(host.transmit(&hex("00a4000c023f00")), hex("9000"));
        host.db
            .execute_batch(
                "CREATE TEMP TRIGGER fail_ara_delete BEFORE INSERT ON gp_records
            BEGIN SELECT RAISE(ABORT,'test'); END",
            )
            .unwrap();
        assert!(run_ram_content(&mut host, &delete).is_err());
        drop(host);

        if mode.is_none() {
            for event in [
                "UPDATE ON ara_policy",
                "UPDATE ON ara_clients",
                "DELETE ON ara_keys",
                "INSERT ON ara_absent_masters",
            ] {
                let mut host = open();
                host.db.execute_batch(&format!(
                    "CREATE TEMP TRIGGER skip_removal BEFORE {event} BEGIN SELECT RAISE(IGNORE); END"
                )).unwrap();
                assert!(run_ram_content(&mut host, &delete).is_err());
                drop(host);
                let host = open();
                let rules = host.card.profiles()[0].details.ara.as_ref().unwrap();
                assert_eq!(rules.client(&app), Some(&provider[3..]));
                assert_eq!(rules.master(), &master[3..]);
                assert!(ara::start(&host.db, &id, None, &[0; 8]).is_ok());
            }
        }

        let mut host = open();
        let rules = host.card.profiles()[0].details.ara.as_ref().unwrap();
        assert_eq!(rules.client(&app), Some(&provider[3..]));
        assert_eq!(rules.master(), &master[3..]);
        // Deleting the shadowed Profile master must leave a card-wide reader's page intact.
        let card_policy = include_bytes!("../../../vesta-testkit/fixtures/ara-omapi-policy.ber");
        host.card.set_card_ara(Some(
            vesta_card::CardAraPolicy::parse(&card_policy[3..], [5; 8]).unwrap(),
        ));
        assert_eq!(host.transmit(&select), hex("9000"));
        assert_eq!(host.transmit(&hex("80caff4002")), hex("ff409000"));
        assert_eq!(
            run_ram_content(&mut host, &delete).unwrap(),
            hex("02900000")
        );
        assert_eq!(
            host.transmit(&hex("80caff6000")),
            [&card_policy[2..], &[0x90, 0]].concat()
        );
        drop(host);
        let mut host = open();
        let profile = &host.card.profiles()[0];
        assert!(!profile.has_ara_master());
        let rules = profile.details.ara.as_ref().unwrap();
        assert!(rules.client(&app).is_none());
        assert_eq!(rules.provider_rules(&app), Some(&provider[3..]));
        assert_eq!(
            profile.image.implicit_application(2),
            Some(profile.image.security_domains().next().unwrap().aid)
        );
        assert_eq!(host.card.free_nvm_bytes, free - 2);
        assert_eq!(host.transmit(&select), hex("6a82"));
        assert_eq!(run_ram_content(&mut host, &delete).unwrap(), hex("016a88"));
        assert!(ara::start(&host.db, &id, None, &[0; 8]).is_err());
        assert!(ara::start(&host.db, &id, Some(&app), &[0; 8]).is_ok());
        drop(host);

        std::fs::write(&policy, master).unwrap();
        if mode.is_none() {
            let db = Connection::open(&path).unwrap();
            for event in ["INSERT ON ara_policy", "DELETE ON ara_absent_masters"] {
                db.execute_batch(&format!(
                    "CREATE TRIGGER skip_restore BEFORE {event} BEGIN SELECT RAISE(IGNORE); END"
                ))
                .unwrap();
                assert!(ara::provision(&path, &digits, &policy).is_err());
                db.execute_batch("DROP TRIGGER skip_restore").unwrap();
                assert!(!open().card.profiles()[0].has_ara_master());
            }
        }
        ara::provision(&path, &digits, &policy).unwrap();
        let host = open();
        let profile = &host.card.profiles()[0];
        assert!(profile.has_ara_master());
        let rules = profile.details.ara.as_ref().unwrap();
        assert_eq!(rules.all(), &master[3..]);
        let (updated, _) = ara::update(&host.db, &id, rules, &register).unwrap();
        assert_eq!(updated.client(&app), Some(&provider[3..]));
        drop(host);
        for file in [path, key, policy] {
            std::fs::remove_file(file).unwrap();
        }
    }
}

#[test]
#[ignore = "requires the controlled RAM-CONTENT order from prepare-lab.py"]
fn ram_deletes_native_rfm_reassigns_implicit_channel_and_retires_its_tars() {
    let aid = hex("f056455354d001");
    let delete = content_apdu(0xe4, 0, 0, &der::wrap(0x4f, &aid));
    let assign = hex("80e6400012000007f056455354d0010005ef03cf014400");
    let lock = hex("80f0408007f056455354d001");
    for mode in PORT_MODES {
        let path = ota_database("rfm-delete", "VESTA-RAM-CONTENT.der", mode.map(|m| (1, m)));
        let open = || {
            let mut host = open_ota_terminal(&path, mode);
            host.card.select_port(u8::from(mode.is_some())).unwrap();
            host
        };
        let mut host = open();
        let free = host.card.free_nvm_bytes;
        host.card.free_nvm_bytes = aid.len() as u32 + 1;
        assert_eq!(
            run_ram_content(&mut host, &delete).unwrap(),
            [1, 0x6a, 0x84]
        );
        host.card.free_nvm_bytes = free;
        let tar = [0xb0, 0xff, 1];
        for (kind, deleting) in [(1, true), (3, false)] {
            let reply = host
                .card
                .execute_rfm_script(tar, &[0xaa, 3, 0x83, 1, kind], 32)
                .unwrap();
            assert_eq!(reply, [0xab, 3, 0x80, 1, 1]);
            if deleting {
                assert_eq!(
                    run_ram_content(&mut host, &delete).unwrap(),
                    [1, 0x69, 0x85]
                );
            }
        }

        let not_owned = content_apdu(0xe4, 0, 0, &der::wrap(0x4f, &hex("a00000055910100001")));
        assert_eq!(
            run_ram_content(&mut host, &not_owned).unwrap(),
            [1, 0x69, 0x82]
        );
        assert_eq!(
            run_ram_content(&mut host, &assign).unwrap(),
            [2, 0x90, 0, 0]
        );
        let result = host
            .card_transaction(|card, backend| {
                card.execute_ota_script_with([0xc0, 0, 3], &lock, 32, backend)
                    .unwrap()
            })
            .unwrap();
        assert_eq!(result, [1, 0x90, 0]);
        drop(host);

        let mut host = open();
        host.db
            .execute_batch(
                "CREATE TEMP TRIGGER reject_marker BEFORE INSERT ON gp_records
            BEGIN SELECT RAISE(ABORT,'simulated write failure'); END;",
            )
            .unwrap();
        assert!(run_ram_content(&mut host, &delete).is_err());
        drop(host);

        let mut host = open();
        let image = &host.card.profiles()[0].image;
        assert_eq!(image.native_application_state(&aid), Some(0x83));
        assert_eq!(image.implicit_application(4), Some(aid.as_slice()));
        assert_eq!(
            run_ram_content(&mut host, &delete).unwrap(),
            [2, 0x90, 0, 0]
        );
        drop(host);

        let mut host = open();
        let profile = &host.card.profiles()[0];
        assert_eq!(profile.image.native_application_state(&aid), None);
        let issuer = profile.image.security_domains().next().unwrap().aid;
        assert_eq!(profile.image.implicit_application(4), Some(issuer));
        for tar in [[0xb0, 0xff, 1], [0xb0, 0xff, 2]] {
            assert!(matches!(
                profile.rfm_target(tar),
                Err(vesta_card::Sw::NOT_FOUND)
            ));
        }
        assert_eq!(host.card.free_nvm_bytes, free - (aid.len() as u32 + 2) - 3);
        assert_eq!(
            run_ram_content(&mut host, &delete).unwrap(),
            [1, 0x6a, 0x88]
        );
        assert_eq!(host.transmit(&hex("00a4040c06f056455354d0")), [0x90, 0]);
        assert_eq!(host.transmit(&hex("80ca2f00025c0000")), [0x90, 0]);
        drop(host);
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
#[ignore = "requires the controlled RAM-CONTENT order from prepare-lab.py"]
fn ram_deletes_a_profile_instance_and_can_reuse_its_aid_after_restart() {
    let lab = std::env::var_os("VESTA_TEST_LAB").unwrap();
    let mut upp =
        std::fs::read(Path::new(&lab).join("smdpp-data/upp/VESTA-RAM-CONTENT.der")).unwrap();
    let end = upp.split_off(upp.len() - 9);
    let echo = include_bytes!("../../../vesta-testkit/fixtures/javacard/associated-echo.der");
    let mut pe = der::next(&mut echo.as_slice(), 0xa8).unwrap().value;
    let header = der::next(&mut pe, 0xa0).unwrap();
    let load = der::next(&mut pe, 0xa1).unwrap();
    let mut instances = der::next(&mut pe, 0xa2).unwrap().value;
    let instance = der::next(&mut instances, 0x30).unwrap().value;
    let registered = der::wrap(0x30, &[instance, &hex("ef03cf0143")].concat());
    upp.extend(der::wrap(
        0xa8,
        &[header.raw, load.raw, &der::wrap(0xa2, &registered)].concat(),
    ));
    upp.extend(end);
    for mode in PORT_MODES {
        check_ram_profile_instance_deletion(&upp, mode);
    }
}

fn check_ram_profile_instance_deletion(upp: &[u8], mode: Option<MepMode>) {
    let path = database_with_upp("ram-delete-profile-instance", upp, mode.map(|m| (1, m)));
    let open = || open_ota_terminal(&path, mode);
    let run = |host: &mut Host, script: &[u8]| {
        host.card.select_port(u8::from(mode.is_some())).unwrap();
        run_ram_content(host, script)
    };
    let select = hex("00a4040c07f0564553540101");
    let aid = &select[5..];
    let assign = hex("80e6400012000007f05645535401010005ef03cf014400");
    let delete = hex("80e40000094f07f0564553540101");
    let install = hex("80e60c001b05f05645535406f0564553540107f0564553540101010002c90000");
    let passed = [2, 0x90, 0, 0];

    let mut host = open();
    let free = host.card.free_nvm_bytes;
    assert_eq!(
        host.card.profiles()[0].image.implicit_application(3),
        Some(aid)
    );
    // The original UPP remains charged. Deletion needs room for its journal entry.
    host.card.free_nvm_bytes = aid.len() as u32 + 1;
    assert_eq!(run(&mut host, &delete).unwrap(), [1, 0x6a, 0x84]);
    host.card.free_nvm_bytes = free;
    assert_eq!(run(&mut host, &assign).unwrap(), passed);
    assert_eq!(host.transmit(&select), hex("9000"));
    assert_eq!(run(&mut host, &delete).unwrap(), [1, 0x69, 0x85]);
    drop(host);

    let mut host = open();
    host.db
        .execute_batch(
            "CREATE TEMP TRIGGER reject_marker BEFORE INSERT ON gp_records
        BEGIN SELECT RAISE(ABORT,'simulated deletion failure'); END;",
        )
        .unwrap();
    assert!(run(&mut host, &delete).is_err());
    drop(host);

    let mut host = open();
    assert_eq!(host.transmit(&select), hex("9000"));
    assert_eq!(host.transmit(&hex("00a4000c023f00")), hex("9000"));
    assert_eq!(
        host.card.profiles()[0].image.implicit_application(4),
        Some(aid)
    );
    assert_eq!(run(&mut host, &delete).unwrap(), passed);
    drop(host);

    let mut host = open();
    assert_eq!(host.transmit(&select), hex("6a82"));
    let image = &host.card.profiles()[0].image;
    let issuer = image.security_domains().next().unwrap().aid;
    for ch in [3, 4] {
        assert_eq!(image.implicit_application(ch), Some(issuer));
    }
    // One marker for the original AID and one ISD assignment for channel four.
    assert_eq!(host.card.free_nvm_bytes, free - (aid.len() as u32 + 2) - 3);
    assert_eq!(run(&mut host, &install).unwrap(), passed);
    assert_eq!(run(&mut host, &assign).unwrap(), passed);
    drop(host);

    let mut host = open();
    assert_eq!(host.transmit(&select), hex("9000"));
    assert_eq!(host.transmit(&hex("00a4000c023f00")), hex("9000"));
    assert_eq!(run(&mut host, &delete).unwrap(), passed);
    drop(host);
    let mut host = open();
    assert_eq!(host.transmit(&select), hex("6a82"));
    let after_instance = free - (aid.len() as u32 + 2) - 3;
    assert_eq!(host.card.free_nvm_bytes, after_instance);
    let delete_load = hex("80e40000074f05f056455354");
    host.card.free_nvm_bytes = 6;
    assert_eq!(run(&mut host, &delete_load).unwrap(), [1, 0x6a, 0x84]);
    host.card.free_nvm_bytes = after_instance;
    assert_eq!(run(&mut host, &delete_load).unwrap(), passed);
    drop(host);
    let mut host = open();
    assert_eq!(host.card.free_nvm_bytes, after_instance - 7);
    assert!(host.card.profiles()[0]
        .image
        .load_files()
        .all(|file| file.aid != &delete_load[7..]));
    assert_eq!(run(&mut host, &delete_load).unwrap(), [1, 0x6a, 0x88]);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

fn content_apdu(ins: u8, p1: u8, p2: u8, data: &[u8]) -> Vec<u8> {
    let mut command = vec![0x80, ins, p1, p2, data.len().try_into().unwrap()];
    command.extend(data);
    command
}

fn run_ram_content(host: &mut Host, commands: &[u8]) -> Result<Vec<u8>, Error> {
    let script = [commands, &[0, 0xc0, 0, 0, 0]].concat();
    host.card_transaction(|card, backend| {
        card.execute_ota_script_with([0xc0, 0, 3], &script, 32, backend)
            .unwrap()
    })
}

#[test]
fn provisioned_ssd_default_privileges_survive_reopen() {
    let mut base = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.6.15-v2.der").as_slice();
    let ssd = include_bytes!("../../../vesta-testkit/fixtures/security-domain.der");
    let mut package = Vec::new();
    while !base.is_empty() {
        let field = der::take(&mut base).unwrap();
        if field.tag == 0xaa {
            package.extend(ssd);
        }
        package.extend(field.raw);
    }
    let path = database_with_upp("profile-ssd-default-privileges", &package, None);
    let query = content_apdu(0xf2, 0x40, 2, &hex("4f06f056455354d05c01c5"));
    let script = [query.as_slice(), &[0, 0xc0, 0, 0, 0]].concat();
    let mut host = open_ota_terminal(&path, None);
    let reply = host
        .card_transaction(|card, backend| {
            card.execute_ota_script_with([0xb2, 1, 0], &script, 32, backend)
                .unwrap()
        })
        .unwrap();
    assert_eq!(reply, hex("029000e305c503808000"));
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn online_ssd_privileges_and_provider_survive_database_reopen() {
    let package = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.6.15-v2.der");
    let path = database_with_upp("ssd-default-privileges", package, None);
    let run = |host: &mut Host, command: &[u8]| {
        let script = [command, &[0, 0xc0, 0, 0, 0]].concat();
        host.card_transaction(|card, backend| {
            card.execute_ota_script_with([0xb2, 1, 0], &script, 32, backend)
                .unwrap()
        })
        .unwrap()
    };
    let mut host = open_ota_terminal(&path, None);
    let install = content_apdu(
        0xe6,
        12,
        0,
        &hex(
            "07a000000151535008a00000015153504108a00000015153504101800cc900b6085f20056f776e657200",
        ),
    );
    let query = content_apdu(0xf2, 0x40, 2, &hex("4f08a0000001515350415c01c5"));
    let provider = content_apdu(0xf2, 0x40, 2, &hex("4f08a0000001515350415c025f20"));
    assert_eq!(run(&mut host, &install), hex("02900000"));
    assert_eq!(run(&mut host, &query), hex("029000e305c503808000"));
    assert_eq!(run(&mut host, &provider), hex("029000e3085f20056f776e6572"));
    drop(host);
    let mut reopened = open_ota_terminal(&path, None);
    assert_eq!(run(&mut reopened, &query), hex("029000e305c503808000"));
    assert_eq!(
        run(&mut reopened, &provider),
        hex("029000e3085f20056f776e6572")
    );
    drop(reopened);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn online_card_reset_transfer_rolls_back_and_survives_reopen() {
    let mut package =
        include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.6.15-v2.der").to_vec();
    let privileges = hex("820382dc00");
    let offset = package
        .windows(privileges.len())
        .position(|v| v == privileges)
        .unwrap();
    package[offset + 2] |= 4;
    let fixture = include_bytes!("../../../vesta-testkit/fixtures/javacard/cold-atr.der");
    let mut fields = der::next(&mut fixture.as_slice(), 0xa8).unwrap().value;
    der::next(&mut fields, 0xa0).unwrap();
    let load = der::next(&mut fields, 0xa1).unwrap();
    let mut application = hex("a006800081027ffe");
    application.extend_from_slice(load.raw);
    let mut source = package.as_slice();
    let mut order = Vec::new();
    while !source.is_empty() {
        let element = der::take(&mut source).unwrap();
        if element.tag == 0xaa {
            order.extend(der::wrap(0xa8, &application));
        }
        order.extend_from_slice(element.raw);
    }
    let path = database_with_upp("online-card-reset", &order, None);
    let open = || open_ota_terminal(&path, None);
    let run = |host: &mut Host, command: &[u8]| {
        let script = [command, &[0, 0xc0, 0, 0, 0]].concat();
        host.card_transaction(|card, backend| {
            card.execute_ota_script_with([0xb2, 1, 0], &script, 32, backend)
                .unwrap()
        })
    };
    let aid = hex("f00102030405");
    let install = content_apdu(
        0xe6,
        12,
        0,
        &hex("07a000000151535008a00000015153504106f00102030405018402c90000"),
    );
    let delete = content_apdu(0xe4, 0, 0, &der::wrap(0x4f, &aid));
    let mut host = open();
    host.db.execute_batch("CREATE TEMP TRIGGER reject_reset BEFORE INSERT ON gp_records BEGIN SELECT RAISE(ABORT,'simulated write failure'); END;").unwrap();
    assert!(run(&mut host, &install).is_err());
    drop(host);
    let mut host = open();
    let image = &host.card.profiles()[0].image;
    assert_ne!(
        image.security_domains().next().unwrap().privileges[0] & 4,
        0
    );
    assert!(image.security_domains().all(|d| d.aid != aid));
    assert_eq!(run(&mut host, &install).unwrap(), [2, 0x90, 0, 0]);
    drop(host);
    let mut host = open();
    let image = &host.card.profiles()[0].image;
    assert_eq!(
        image.security_domains().next().unwrap().privileges[0] & 4,
        0
    );
    assert_ne!(
        image
            .security_domains()
            .find(|d| d.aid == aid)
            .unwrap()
            .privileges[0]
            & 4,
        0
    );
    assert_eq!(host.transmit(&hex("00a4000c023f00")), [0x90, 0]);
    assert_eq!(run(&mut host, &delete).unwrap(), [2, 0x90, 0, 0]);
    drop(host);
    let mut host = open();
    let image = &host.card.profiles()[0].image;
    assert_ne!(
        image.security_domains().next().unwrap().privileges[0] & 4,
        0
    );
    assert!(image.security_domains().all(|d| d.aid != aid));
    let app = hex("f0564553540102");
    let install_app = content_apdu(
        0xe6,
        12,
        0,
        &hex("05f05645535406f0564553540107f0564553540102010402c90000"),
    );
    assert_eq!(run(&mut host, &install_app).unwrap(), [2, 0x90, 0, 0]);
    drop(host);
    let mut host = open();
    let image = &host.card.profiles()[0].image;
    assert!(image
        .applets
        .iter()
        .find(|a| a.aid() == app)
        .unwrap()
        .has_card_reset());
    assert_eq!(image.implicit_application(0), Some(app.as_slice()));
    let select = hex("00a4040c07f0564553540102");
    assert_eq!(host.transmit(&select), [0x90, 0]);
    assert_eq!(host.transmit(&hex("8040000003800102")), [0x90, 0]);
    assert_eq!(host.transmit(&hex("804001000180")), [0x90, 0]);
    assert_eq!(host.power_on(), vesta_card::ATR);
    host.set_protocol(vesta_ccid::Protocol::T1 {
        ifsc: 32,
        ifsd: 32,
        nad: 0,
    });
    assert_eq!(host.transmit(&select), [0x90, 0]);
    host.db
        .execute_batch(
            "CREATE TEMP TRIGGER reject_atr BEFORE UPDATE OF cold_atr_history ON card
         BEGIN SELECT RAISE(ABORT,'simulated ATR write failure'); END;",
        )
        .unwrap();
    assert_eq!(host.transmit(&hex("80400000028003")), [0x65, 0x81]);
    drop(host);
    let mut host = Host::open(&path, None).unwrap();
    let mut cold = vesta_card::ATR[..9].to_vec();
    cold[1] = (cold[1] & 0xf0) | 3;
    cold.extend([0x80, 1, 2]);
    cold.push(cold[1..].iter().fold(0, |a, b| a ^ b));
    assert_eq!(host.power_on(), cold);
    assert_eq!(host.power_on(), vesta_card::ATR);
    host.set_protocol(vesta_ccid::Protocol::T1 {
        ifsc: 32,
        ifsd: 32,
        nad: 0,
    });
    assert_eq!(host.transmit(&hex("00a4000c023f00")), [0x90, 0]);
    let delete_app = content_apdu(0xe4, 0, 0, &der::wrap(0x4f, &app));
    assert_eq!(run(&mut host, &delete_app).unwrap(), [2, 0x90, 0, 0]);
    drop(host);
    let host = open();
    let image = &host.card.profiles()[0].image;
    assert_ne!(
        image.security_domains().next().unwrap().privileges[0] & 4,
        0
    );
    assert!(image.applets.iter().all(|a| a.aid() != app));
    drop(host);
    std::fs::remove_file(path).unwrap();
}

fn ram_load_static_fields(host: &mut Host) {
    let fixture = include_bytes!("../../../vesta-testkit/fixtures/javacard/static-fields.der");
    let mut fields = der::next(&mut fixture.as_slice(), 0xa8).unwrap().value;
    der::next(&mut fields, 0xa0).unwrap();
    let mut load = der::next(&mut fields, 0xa1).unwrap().value;
    let package = der::next(&mut load, 0x4f).unwrap().value;
    let block = der::next(&mut load, 0xc4).unwrap().raw;
    let request = [&[package.len() as u8], package, &[0; 4]].concat();
    let pass = [2, 0x90, 0, 0];
    assert_eq!(
        run_ram_content(host, &content_apdu(0xe6, 2, 0, &request)).unwrap(),
        pass
    );
    let chunks = block.chunks(200);
    let last = chunks.len() - 1;
    for (i, chunk) in chunks.enumerate() {
        let command = content_apdu(0xe8, if i == last { 0x80 } else { 0 }, i as u8, chunk);
        assert_eq!(run_ram_content(host, &command).unwrap(), pass);
    }
}

#[test]
#[ignore = "requires the controlled RAM-CONTENT order from prepare-lab.py"]
fn ram_cascade_of_provisioned_load_rolls_back_and_allows_reloading_different_code() {
    let lab = std::env::var_os("VESTA_TEST_LAB").unwrap();
    let mut upp =
        std::fs::read(Path::new(&lab).join("smdpp-data/upp/VESTA-RAM-CONTENT.der")).unwrap();
    let end = upp.split_off(upp.len() - 9);
    upp.extend(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/associated-echo.der"
    ));
    upp.extend(end);
    let path = database_with_upp("ram-delete-provisioned-load", &upp, None);
    let open = || open_ota_terminal(&path, None);
    let select = hex("00a4040c07f0564553540101");
    let cascade = hex("80e40080074f05f056455354");
    let pass = [2, 0x90, 0, 0];
    let mut host = open();
    let free = host.card.free_nvm_bytes;
    // Abort on the load marker, after the instance marker was written.
    host.db
        .execute_batch(
            "CREATE TEMP TRIGGER reject_load_marker BEFORE INSERT ON gp_records
         WHEN substr(NEW.fields,1,1)=X'8A'
         BEGIN SELECT RAISE(ABORT,'simulated package deletion failure'); END;",
        )
        .unwrap();
    assert!(run_ram_content(&mut host, &cascade).is_err());
    drop(host);

    let mut host = open();
    assert_eq!(host.card.free_nvm_bytes, free);
    assert_eq!(
        host.db
            .query_row("SELECT count(*) FROM gp_records", [], |r| r.get::<_, u8>(0))
            .unwrap(),
        0
    );
    assert_eq!(host.transmit(&select), hex("9000"));
    assert_eq!(
        run_ram_content(&mut host, &cascade).unwrap(),
        [1, 0x69, 0x85]
    );
    assert_eq!(host.transmit(&hex("00a4000c023f00")), hex("9000"));
    assert_eq!(run_ram_content(&mut host, &cascade).unwrap(), pass);
    drop(host);

    let mut host = open();
    assert_eq!(host.transmit(&select), hex("6a82"));
    assert_eq!(host.card.free_nvm_bytes, free - 16);
    ram_load_static_fields(&mut host);
    let install = hex("80e60c001b05f05645535406f0564553540107f0564553540101010002c90000");
    assert_eq!(run_ram_content(&mut host, &install).unwrap(), pass);
    assert_eq!(host.transmit(&select), hex("9000"));
    assert_eq!(host.transmit(&hex("804612a5")), hex("9000"));
    drop(host);

    let mut host = open();
    assert_eq!(host.transmit(&select), hex("9000"));
    assert_eq!(host.transmit(&hex("8045000007")), hex("12a5ffa50001019000"));
    assert_eq!(host.transmit(&hex("00a4000c023f00")), hex("9000"));
    assert_eq!(run_ram_content(&mut host, &cascade).unwrap(), pass);
    drop(host);
    let mut host = open();
    assert_eq!(host.transmit(&select), hex("6a82"));
    assert_eq!(host.card.free_nvm_bytes, free - 16);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the controlled RAM-CONTENT order from prepare-lab.py"]
fn ram_online_install_reserves_memory_across_reopen_and_refunds_on_delete() {
    let path = ota_database("ram-online-reservation", "VESTA-RAM-CONTENT.der", None);
    let mut host = open_ota_terminal(&path, None);
    ram_load_static_fields(&mut host);
    let initial_ram = host.card.free_ram_bytes;
    let initial_nvm = host.card.free_nvm_bytes;
    let install = |parameters: &[u8]| {
        let mut fields = hex("05f05645535406f0564553540107f05645535401010100");
        fields.push(parameters.len() as u8);
        fields.extend(parameters);
        fields.push(0);
        content_apdu(0xe6, 12, 0, &fields)
    };
    let over_capacity = install(
        &[
            hex("c900ef06d704"),
            (RAM_CAPACITY + 1).to_be_bytes().to_vec(),
        ]
        .concat(),
    );
    assert_eq!(
        run_ram_content(&mut host, &over_capacity).unwrap(),
        [1, 0x6a, 0x84]
    );
    assert_eq!(
        (host.card.free_ram_bytes, host.card.free_nvm_bytes),
        (initial_ram, initial_nvm)
    );
    let reserved = install(&hex("c900ef08d7020200d8020200"));
    assert_eq!(
        run_ram_content(&mut host, &reserved).unwrap(),
        [2, 0x90, 0, 0]
    );
    let nvm = host.card.free_nvm_bytes;
    assert!(initial_nvm - nvm > 512);
    drop(host);
    let mut host = open_ota_terminal(&path, None);
    assert_eq!(
        (host.card.free_ram_bytes, host.card.free_nvm_bytes),
        (initial_ram - 512, nvm)
    );
    let delete = hex("80e40000094f07f0564553540101");
    assert_eq!(
        run_ram_content(&mut host, &delete).unwrap(),
        [2, 0x90, 0, 0]
    );
    assert_eq!(
        (host.card.free_ram_bytes, host.card.free_nvm_bytes),
        (initial_ram, initial_nvm)
    );
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the controlled RAM-CONTENT order from prepare-lab.py"]
fn ram_instance_deletion_preserves_surviving_package_statics() {
    let path = ota_database("ram-delete-instance", "VESTA-RAM-CONTENT.der", None);
    let open = || open_ota_terminal(&path, None);
    let mut host = open();
    let passed = [2, 0x90, 0, 0];
    let package = &hex("f056455354");
    let initial_free = host.card.free_nvm_bytes;
    ram_load_static_fields(&mut host);
    let install = |id| {
        let mut fields = hex("05f05645535406f0564553540107f0564553540101");
        *fields.last_mut().unwrap() = id;
        fields.extend(hex("010002c90000"));
        content_apdu(0xe6, 12, 0, &fields)
    };
    assert_eq!(run_ram_content(&mut host, &install(1)).unwrap(), passed);
    let after_first = host.card.free_nvm_bytes;
    assert_eq!(run_ram_content(&mut host, &install(2)).unwrap(), passed);
    let first = hex("00a4040c07f0564553540101");
    let second = hex("00a4040c07f0564553540102");
    assert_eq!(host.transmit(&first), hex("9000"));
    assert_eq!(host.transmit(&hex("804612a5")), hex("9000"));
    drop(host);

    let mut host = open();
    let delete = content_apdu(0xe4, 0, 0, &der::wrap(0x4f, &first[5..]));
    // Both instances have a Ks_local derived by the same NAA. One older
    // identifier is retired, but must disappear when its instance is deleted.
    let iccid = host.card.profiles()[0].wire_iccid();
    for (parent, endpoint) in [(1, &first[5..]), (2, &first[5..]), (3, &second[5..])] {
        let identifier = [
            der::wrap(0x83, b"naf.example"),
            der::wrap(0x84, b"term"),
            der::wrap(0x85, b"client"),
            der::wrap(0x86, endpoint),
            der::wrap(0x87, &[parent]),
        ]
        .concat();
        host.db
            .execute(
                "INSERT INTO gba_local_key VALUES(?,?,?,?,zeroblob(32),zeroblob(16))",
                params![parent, iccid, hex("a0000000871002ff49ff0589"), identifier],
            )
            .unwrap();
    }
    // Only keys explicitly bound to an installed applet are endpoints.
    assert!(
        aka::gba::local::master::endpoints(&host.db, &host.card.profiles()[0])
            .unwrap()
            .is_empty()
    );
    for (parent, endpoint) in [(1, &first[5..]), (2, &first[5..]), (3, &second[5..])] {
        host.db
            .execute(
                "INSERT INTO gba_applet_key VALUES(?,?)",
                params![parent, endpoint],
            )
            .unwrap();
    }
    host.db
        .execute("INSERT INTO gba_retired_endpoint_key VALUES(1)", [])
        .unwrap();
    host.db
        .execute(
            "INSERT INTO gba_master_sa VALUES(zeroblob(16),2,?,1)",
            [&first[5..]],
        )
        .unwrap();
    let key_counts = |host: &Host| -> (u8, u8, u8) {
        host.db
            .query_row(
                "SELECT (SELECT count(*) FROM gba_local_key),
            (SELECT count(*) FROM gba_retired_endpoint_key), (SELECT count(*) FROM gba_master_sa)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap()
    };
    host.db
        .execute_batch(
            "CREATE TEMP TRIGGER skip_key_delete BEFORE DELETE ON gba_local_key
        WHEN old.last_use=2 BEGIN SELECT RAISE(IGNORE); END;",
        )
        .unwrap();
    assert!(run_ram_content(&mut host, &delete).is_err());
    drop(host);
    let mut host = open();
    assert_eq!(key_counts(&host), (3, 1, 1));
    host.db
        .execute_batch(
            "CREATE TEMP TRIGGER reject_instance_delete BEFORE DELETE ON applet_fields
         BEGIN SELECT RAISE(IGNORE); END;",
        )
        .unwrap();
    assert!(run_ram_content(&mut host, &delete).is_err());
    drop(host);
    let mut host = open();
    assert_eq!(host.transmit(&first), hex("9000"));
    assert_eq!(host.transmit(&hex("8045000007")), hex("12a5ffa50002019000"));
    assert_eq!(host.transmit(&hex("00a4000c023f00")), hex("9000"));
    // Reuse the AID in the same transaction. Its new instance ordinal is 3.
    assert_eq!(
        run_ram_content(&mut host, &[delete.as_slice(), &install(1)].concat()).unwrap(),
        [3, 0x90, 0, 0]
    );
    drop(host);
    let mut host = open();
    assert_eq!(key_counts(&host), (1, 0, 0));
    let surviving_parent: i64 = host
        .db
        .query_row("SELECT last_use FROM gba_local_key", [], |r| r.get(0))
        .unwrap();
    assert_eq!(surviving_parent, 3);
    assert_eq!(host.transmit(&first), hex("9000"));
    assert_eq!(host.transmit(&hex("8045000007")), hex("12a5ffa50003039000"));
    assert_eq!(host.transmit(&hex("00a4000c023f00")), hex("9000"));
    assert_eq!(run_ram_content(&mut host, &delete).unwrap(), passed);
    drop(host);
    let mut host = open();
    assert_eq!(host.transmit(&first), hex("6a82"));
    assert_eq!(host.transmit(&second), hex("9000"));
    // Each install incremented the shared counter. The surviving instance
    // retains its ordinal and the static value written before deletion.
    assert_eq!(host.transmit(&hex("8045000007")), hex("12a5ffa50003029000"));
    assert_eq!(host.card.free_nvm_bytes, after_first);
    assert_eq!(
        host.db
            .query_row(
                "SELECT count(*) FROM package_static_fields WHERE aid=?",
                [package],
                |row| row.get::<_, u8>(0)
            )
            .unwrap(),
        1
    );
    // After the last instance is removed, the load file still owns its
    // primitive statics. A new instance must see them even after cold restart.
    assert_eq!(host.transmit(&hex("00a4000c023f00")), hex("9000"));
    let delete_last = content_apdu(0xe4, 0, 0, &der::wrap(0x4f, &second[5..]));
    assert_eq!(run_ram_content(&mut host, &delete_last).unwrap(), passed);
    drop(host);
    let mut host = open();
    assert_eq!(host.transmit(&second), hex("6a82"));
    assert_eq!(run_ram_content(&mut host, &install(2)).unwrap(), passed);
    drop(host);
    let mut host = open();
    assert_eq!(host.transmit(&second), hex("9000"));
    assert_eq!(host.transmit(&hex("8045000007")), hex("12a5ffa50004049000"));
    assert_eq!(host.transmit(&hex("00a4000c023f00")), hex("9000"));
    let delete_load = content_apdu(0xe4, 0, 0, &der::wrap(0x4f, package));
    assert_eq!(
        run_ram_content(&mut host, &[delete_last.as_slice(), &delete_load].concat()).unwrap(),
        [3, 0x90, 0, 0]
    );
    drop(host);
    let mut host = open();
    assert!(host.card.profiles()[0]
        .image
        .dynamic_load_size(package)
        .is_none());
    assert_eq!(
        host.db
            .query_row(
                "SELECT count(*) FROM package_static_fields WHERE aid=?",
                [package],
                |row| row.get::<_, u8>(0)
            )
            .unwrap(),
        0
    );
    assert_eq!(host.card.free_nvm_bytes, initial_free);
    ram_load_static_fields(&mut host);
    for id in [1, 2] {
        assert_eq!(run_ram_content(&mut host, &install(id)).unwrap(), passed);
    }
    // Register the second instance for contact channel 3. Removing the entire
    // package must leave one three-byte journal record assigning it to the ISD.
    let assign = content_apdu(0xe6, 0x40, 0, &hex("000007f05645535401020005ef03cf014300"));
    assert_eq!(run_ram_content(&mut host, &assign).unwrap(), passed);
    assert_eq!(host.transmit(&second), hex("9000"));
    assert_eq!(host.transmit(&hex("8046318b")), hex("9000"));
    assert_eq!(host.transmit(&hex("00a4000c023f00")), hex("9000"));
    let before_cascade = host.card.free_nvm_bytes;
    let cascade = content_apdu(0xe4, 0, 0x80, &der::wrap(0x4f, package));
    host.db
        .execute_batch(
            "CREATE TEMP TRIGGER reject_package_delete BEFORE DELETE ON package_static_fields
         BEGIN SELECT RAISE(IGNORE); END;",
        )
        .unwrap();
    assert!(run_ram_content(&mut host, &cascade).is_err());
    drop(host);
    let mut host = open();
    assert_eq!(host.card.free_nvm_bytes, before_cascade);
    assert_eq!(
        host.card.profiles()[0].image.implicit_application(3),
        Some(&second[5..])
    );
    for (select, expected) in [
        (&first, "318bff8b0002019000"),
        (&second, "318bff8b0002029000"),
    ] {
        assert_eq!(host.transmit(select), hex("9000"));
        assert_eq!(host.transmit(&hex("8045000007")), hex(expected));
    }
    assert_eq!(host.transmit(&hex("00a4000c023f00")), hex("9000"));
    assert_eq!(run_ram_content(&mut host, &cascade).unwrap(), passed);
    drop(host);
    let mut host = open();
    let image = &host.card.profiles()[0].image;
    assert!(image.dynamic_load_size(package).is_none());
    assert_eq!(
        image.implicit_application(3),
        Some(image.security_domains().next().unwrap().aid)
    );
    assert_eq!(host.card.free_nvm_bytes, initial_free - 3);
    for select in [&first, &second] {
        assert_eq!(host.transmit(select), hex("6a82"));
    }
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "set VESTA_TS48_DER to the unpacked TS.48 profile"]
fn deleting_a_managed_load_reclaims_its_record_atomically() {
    let upp = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    let aid = [0xf0, 0x56, 0x45, 0x53, 0x54];
    let isdp = vesta_card::FIRST_ISDP_AID;
    let pe = include_bytes!("../../../vesta-testkit/fixtures/javacard/echo.der");
    let mut fields = der::next(&mut pe.as_slice(), 0xa8).unwrap().value;
    der::next(&mut fields, 0xa0).unwrap();
    let load = [
        der::next(&mut fields, 0xa1).unwrap().raw,
        &[0x5f, 0x20, 3, b'V', b'S', b'T'],
    ]
    .concat();
    let path = std::env::temp_dir().join(format!("vesta-gp-remove-{}.db", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    drop(Host::open(&path, None).unwrap());
    let mut db = Connection::open(&path).unwrap();
    insert_profile(&db, &upp, 0, true, &isdp);
    let mut image = profile_image(&upp).unwrap();
    let iccid = wire_iccid(&image);
    image.apply_gp_record(&load, ApduTransport::T0).unwrap();
    db.execute(
        "INSERT INTO gp_records VALUES(?,7,?)",
        params![iccid.as_slice(), load],
    )
    .unwrap();
    image.clear_modified();
    image.delete_gp_load(&aid).unwrap();
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.add_profile(CardProfile {
        image,
        details: Default::default(),
        isdp_aid: isdp.to_vec(),
        provider: Default::default(),
        name: Default::default(),
        nickname: Default::default(),
        class: 0,
        enabled: true,
    })
    .unwrap();

    let available = PROFILE_CAPACITY - upp.len() as u32;
    // Fail a later write, after sync has removed the record in its transaction.
    db.execute_batch(
        "CREATE TEMP TRIGGER reject_pin BEFORE INSERT ON pin_state
        BEGIN SELECT RAISE(ABORT,'test failure'); END;",
    )
    .unwrap();
    {
        let tx = db.transaction().unwrap();
        tx.execute("DELETE FROM pin_state WHERE iccid=?", [iccid.as_slice()])
            .unwrap();
        assert!(crate::storage::sync(&card, &tx, &[(0, iccid, 0)], None).is_err());
    }
    let host = Host::open(&path, None).unwrap();
    assert_eq!(host.card.free_nvm_bytes, available - load.len() as u32);
    assert_eq!(
        host.card.profiles()[0]
            .image
            .load_files()
            .find(|file| file.aid == aid)
            .unwrap()
            .provider,
        Some(&b"VST"[..])
    );
    assert_eq!(
        host.card.profiles()[0].image.dynamic_load_size(&aid),
        Some(load.len() as u32)
    );
    drop(host);

    db.execute_batch("DROP TRIGGER reject_pin").unwrap();
    let tx = db.transaction().unwrap();
    crate::storage::sync(&card, &tx, &[(0, iccid, 0)], None).unwrap();
    tx.commit().unwrap();
    drop(db);
    let host = Host::open(&path, None).unwrap();
    assert_eq!(host.card.free_nvm_bytes, available);
    let profile = &host.card.profiles()[0];
    assert_eq!(profile.details.size, upp.len() as u32);
    assert!(profile.image.load_files().all(|file| file.aid != aid));
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the generated VESTA-RAM-METADATA UPP"]
fn ram_ara_store_commits_the_rule_and_counter_together() {
    let path = ota_database("ram-ara-rollback", "VESTA-RAM-METADATA.der", None);
    let host = Host::open(&path, None).unwrap();
    let id = host.card.profiles()[0].wire_iccid();
    let initial = vesta_card::AraRules::default();
    ara::insert_policy(&host.db, &id, &initial).unwrap();
    drop(host);

    // pySim counter 4: INSTALL [for personalization] for ARA-M, followed
    // by two STORE DATA commands containing a single F0 rule.
    let envelope = hex(concat!(
        "80c2000063d161820283818b5b400291217ff6622191000000004d0270000048151e191212000000",
        "0c87a633c0888bb4bf6f9c615b4922aac5072e17d34ef96160d8a062758b35aada7d2b6d11f76122",
        "0d0d9d6a28ecf9ceb80a710fb8f4f3303ccf71928051881000"
    ));
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    host.db
        .execute_batch(
            "CREATE TEMP TRIGGER fail_rule BEFORE UPDATE ON ara_policy
        BEGIN SELECT RAISE(ABORT,'simulated rule write failure'); END;",
        )
        .unwrap();
    assert_eq!(host.transmit(&envelope), hex("6581"));
    drop(host);

    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    assert_eq!(
        ara::load(&host.db, &id).unwrap().unwrap().refresh,
        initial.refresh
    );
    let counter = |host: &Host| {
        host.db
            .query_row("SELECT max(value) FROM scp80_counters", [], |r| {
                r.get::<_, Option<u64>>(0)
            })
            .unwrap()
    };
    assert_eq!(counter(&host), None);
    let receipt = host.transmit(&envelope);
    assert!(receipt.len() > 2 && receipt.ends_with(&[0x90, 0]));
    drop(host);

    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    assert_eq!(counter(&host), Some(4));
    assert_ne!(
        ara::load(&host.db, &id).unwrap().unwrap().refresh,
        initial.refresh
    );
    assert_eq!(
        host.transmit(&hex("00a4040c09a00000015141434c00")),
        hex("9000")
    );
    assert_eq!(
        host.transmit(&hex("80caff4000")),
        hex("ff400de20be1044f00c100e303d001019000")
    );
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn scp11c_pending_domain_recovery_retries_atomically() {
    use vesta_profile::security_domain::INSTALL_DOMAIN_RECORD;
    let upp = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.6.15-v2.der");
    let path = database_with_upp("scp11c-content-recovery", upp, None);
    let host = Host::open(&path, None).unwrap();
    let image = &host.card.profiles()[0].image;
    let issuer = image.security_domains().next().unwrap();
    let iccid = wire_iccid(image);
    let aid = [0xf0, 1, 2, 3, 4, 3];
    let mut fields = Vec::new();
    for id in [issuer.package, issuer.module, &aid, issuer.aid] {
        fields.extend(der::wrap(0x4f, id));
    }
    fields.extend([0x82, 3, 0x80, 0x80, 0, 0x83, 1, 7, 0xc9, 0]);
    let record = der::wrap(INSTALL_DOMAIN_RECORD.into(), &der::wrap(0xa1, &fields));
    host.db
        .execute(
            "INSERT INTO gp_records VALUES(?,0,?)",
            params![iccid, record],
        )
        .unwrap();
    host.db
        .execute(
            "INSERT INTO scp11_pending_content VALUES(0,?,?)",
            params![iccid, aid],
        )
        .unwrap();
    host.db
        .execute(
            "INSERT INTO scp03_domain_allocations VALUES(?,?,48)",
            params![iccid, aid],
        )
        .unwrap();
    host.db
        .execute(
            "INSERT INTO scp03_keysets VALUES(?,?,48,zeroblob(48))",
            params![iccid, aid],
        )
        .unwrap();
    host.db
        .execute(
            "INSERT INTO scp11_peers(iccid,aid) VALUES(?,?)",
            params![iccid, aid],
        )
        .unwrap();
    host.db.execute_batch("CREATE TRIGGER fail_content_cleanup BEFORE DELETE ON scp11_pending_content BEGIN SELECT RAISE(ABORT,'simulated storage failure'); END;").unwrap();
    drop(host);
    assert!(Host::open(&path, None).is_err());
    let db = Connection::open(&path).unwrap();
    let counts = |db: &Connection| {
        db.query_one(
        "SELECT (SELECT count(*) FROM gp_records), (SELECT count(*) FROM scp11_pending_content)",
        [], |r| Ok((r.get::<_, usize>(0)?, r.get::<_, usize>(1)?))
    ).unwrap()
    };
    assert_eq!(counts(&db), (1, 1));
    db.execute_batch("DROP TRIGGER fail_content_cleanup")
        .unwrap();
    drop(db);
    for _ in 0..2 {
        let host = Host::open(&path, None).unwrap();
        let remaining: usize = host.db.query_one("SELECT (SELECT count(*) FROM scp03_keysets) + (SELECT count(*) FROM scp03_domain_allocations) + (SELECT count(*) FROM scp11_peers)", [], |r| r.get(0)).unwrap();
        assert_eq!(remaining, 0);
        assert_eq!(counts(&host.db), (2, 0));
        assert!(host.card.profiles()[0]
            .image
            .security_domains()
            .all(|domain| domain.aid != aid));
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
fn offline_ara_import_preserves_an_installed_java_master() {
    let base = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.6.5-v3.der");
    let (prefix, end) = base.split_at(base.len() - 10);
    let app = include_bytes!("../../../vesta-testkit/fixtures/javacard/lifecycle.der");
    let mut fields = der::single(app, 0xa8).unwrap();
    let header = der::next(&mut fields, 0xa0).unwrap().raw;
    let load = der::next(&mut fields, 0xa1).unwrap().raw;
    let mut instance = der::single(der::single(fields, 0xa2).unwrap(), 0x30).unwrap();
    let package = der::next(&mut instance, 0x4f).unwrap().raw;
    let class = der::next(&mut instance, 0x4f).unwrap().raw;
    der::next(&mut instance, 0x4f).unwrap();
    let aid = der::wrap(0x4f, vesta_card::ARA_M_AID);
    let body = [package, class, &aid, instance].concat();
    let instances = der::wrap(0xa2, &der::wrap(0x30, &body));
    let pe = der::wrap(0xa8, &[header, load, &instances].concat());
    let path = database_with_upp("java-ara-master", &[prefix, &pe, end].concat(), None);
    let host = Host::open(&path, None).unwrap();
    let digits: String = host.card.profiles()[0]
        .image
        .iccid
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    drop(host);

    let policy =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../vesta-testkit/fixtures/ara-policy.ber");
    let error = ara::provision(&path, digits.trim_end_matches('f'), &policy).unwrap_err();
    assert!(error.to_string().contains("Java Card applet"));
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    assert!(!host.card.profiles()[0].has_ara_master());
    assert_eq!(
        host.transmit(&hex("00a4040c09a00000015141434c00")),
        hex("9000")
    );
    drop(host);
    std::fs::remove_file(path).unwrap();
}
