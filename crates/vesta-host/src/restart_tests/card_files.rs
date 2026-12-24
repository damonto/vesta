use super::*;

#[test]
#[ignore = "set VESTA_TS48_DER to the unpacked GSMA TS.48 v2.0 fixture"]
fn pin_counters_and_replacement_survive_restart_but_verification_expires() {
    let package = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    let path = std::env::temp_dir().join(format!("vesta-pins-{}.db", std::process::id()));
    let usim = [0xa0, 0, 0, 0, 0x87, 0x10, 2, 0xff, 0x49, 0xff, 5, 0x89];
    fn select(host: &mut Host, aid: &[u8]) {
        let mut c = vec![0, 0xa4, 4, 12, aid.len() as u8];
        c.extend(aid);
        assert_eq!(host.transmit(&c), [0x90, 0]);
        assert_eq!(host.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, 7]), [0x90, 0]);
    }
    fn cmd(ins: u8, key: u8, data: &[u8]) -> Vec<u8> {
        let mut c = vec![0, ins, 0, key];
        if !data.is_empty() {
            c.push(data.len() as u8);
            c.extend(data);
        }
        c
    }
    let old = [b'0', b'0', b'0', b'0', 255, 255, 255, 255];
    let changed = [b'1', b'2', b'3', b'4', 255, 255, 255, 255];
    let imsi = [0, 0xb0, 0, 0, 9];
    let value = [8, 9, 16, 16, 16, 50, 84, 6, 54, 0x90, 0];
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Connection::open(&path).unwrap();
    insert_profile(&db, &package, 2, true, &vesta_card::FIRST_ISDP_AID);
    drop(db);
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    select(&mut host, &usim);
    assert_eq!(host.transmit(&imsi), value); // PIN1 initially disabled.
    assert_eq!(host.transmit(&cmd(0x28, 1, &old)), [0x90, 0]);
    assert_eq!(
        host.transmit(&cmd(0x24, 1, &[old, changed].concat())),
        [0x90, 0]
    );
    assert_eq!(host.transmit(&cmd(0x20, 1, &old)), [0x63, 0xc2]);
    drop(host);
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    select(&mut host, &usim);
    assert_eq!(host.transmit(&imsi), [0x69, 0x82]);
    assert_eq!(host.transmit(&cmd(0x20, 1, &[])), [0x63, 0xc2]);
    assert_eq!(host.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    let mut verify = cmd(0x20, 1, &changed);
    verify[0] = 1;
    assert_eq!(host.transmit(&verify), [0x90, 0]);
    assert_eq!(host.transmit(&imsi), value);
    for retries in [2, 1, 0] {
        assert_eq!(host.transmit(&cmd(0x20, 1, &old)), [0x63, 0xc0 + retries]);
    }
    assert_eq!(host.transmit(&cmd(0x20, 1, &changed)), [0x69, 0x83]);
    assert_eq!(
        host.transmit(&cmd(0x2c, 1, &[old, changed].concat())),
        [0x63, 0xc9]
    );
    drop(host);
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    select(&mut host, &usim);
    assert_eq!(host.transmit(&cmd(0x2c, 1, &[])), [0x63, 0xc9]);
    assert_eq!(
        host.transmit(&cmd(0x2c, 1, &[*b"11111111", old].concat())),
        [0x90, 0]
    );
    assert_eq!(host.transmit(&cmd(0x20, 1, &[])), [0x63, 0xc3]);
    assert_eq!(host.transmit(&cmd(0x2c, 1, &[])), [0x63, 0xca]);
    assert_eq!(host.transmit(&imsi), value);
    assert_eq!(host.transmit(&cmd(0x26, 1, &old)), [0x90, 0]);
    host.power_on();
    select(&mut host, &usim);
    assert_eq!(host.transmit(&imsi), value);
    let second = [b'9', b'9', b'9', b'9', 255, 255, 255, 255];
    assert_eq!(
        host.transmit(&cmd(0x24, 0x81, &[second, changed].concat())),
        [0x90, 0]
    );
    let mut isim = usim;
    isim[6] = 4;
    select(&mut host, &isim);
    assert_eq!(host.transmit(&cmd(0x20, 0x81, &second)), [0x90, 0]); // Independent local key.
    for retries in (0..10).rev() {
        assert_eq!(
            host.transmit(&cmd(0x2c, 0x81, &[*b"00000000", changed].concat())),
            [0x63, 0xc0 + retries]
        );
    }
    assert_eq!(
        host.transmit(&cmd(0x2c, 0x81, &[*b"22222222", changed].concat())),
        [0x69, 0x83]
    );
    drop(host);
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    select(&mut host, &usim);
    assert_eq!(host.transmit(&cmd(0x2c, 0x81, &[])), [0x63, 0xc0]); // Both applications reference PUK 0x81.
    host.db.execute_batch("CREATE TRIGGER fail_pin_update BEFORE UPDATE ON pin_state BEGIN SELECT RAISE(IGNORE); END;").unwrap();
    assert_eq!(host.transmit(&cmd(0x20, 0x81, &old)), [0x65, 0x81]);
    drop(host);
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    select(&mut host, &usim);
    assert_eq!(host.transmit(&cmd(0x20, 0x81, &[])), [0x63, 0xc3]); // Atomic rollback of failed attempt.
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn ber_tlv_completed_writes_survive_reopen_and_interrupted_objects_disappear() {
    let archive = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../vesta-testkit/fixtures/standards/GSMA_TS48_eSIM_GTP_Profile_Package-v2.0.zip");
    let fixture = std::process::Command::new("unzip")
        .arg("-p")
        .arg(archive)
        .arg("TS48 V2 eSIM_GTP_SAIP2.3_BERTLV.rename2der")
        .output()
        .unwrap();
    assert!(fixture.status.success());
    let path = std::env::temp_dir().join(format!("vesta-ber-reopen-{}.db", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Connection::open(&path).unwrap();
    let mut package = fixture.stdout;
    let end = package.split_off(package.len() - 9);
    package.extend(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/file-event.der"
    ));
    package.extend(end);
    insert_profile(&db, &package, 2, true, &vesta_card::FIRST_ISDP_AID);
    drop(db);
    let select = [0, 0xa4, 8, 12, 6, 0x7f, 0x10, 0x5f, 0x3e, 0x4f, 0x02];
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    let select_applet = hex("01a4040c07f0564553540101");
    let read_event = hex("8146000009");
    assert_eq!(host.transmit(&select_applet), [0x90, 0]);
    assert_eq!(
        host.transmit(&hex("8140000009013f007f105f3e4f02")),
        [0x90, 0]
    );
    assert_eq!(host.transmit(&select), [0x90, 0]);
    let mut adm = vec![0, 0x20, 0, 10, 8];
    adm.extend([b'5'; 8]);
    assert_eq!(host.transmit(&adm), [0x90, 0]);
    assert_eq!(
        host.transmit(&[0x80, 0xdb, 0, 0x80, 3, 0x82, 1, 0x42]),
        [0x90, 0]
    );
    assert_eq!(
        host.transmit(&[0x80, 0xdb, 0, 0x80, 3, 0x83, 3, 1]),
        [0x63, 0xf1]
    );
    assert_eq!(host.transmit(&read_event), hex("01014f0200820001009000"));
    drop(host); // abrupt host stop before the final SET DATA segment
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    assert_eq!(host.transmit(&select), [0x90, 0]);
    assert_eq!(host.transmit(&select_applet), [0x90, 0]);
    assert_eq!(host.transmit(&read_event), hex("02014f020083ffff009000"));
    host.power_on();
    assert_eq!(host.transmit(&select_applet), [0x90, 0]);
    assert_eq!(host.transmit(&read_event), hex("02014f020083ffff009000"));
    assert_eq!(host.transmit(&select), [0x90, 0]);
    assert_eq!(
        host.transmit(&[0x80, 0xcb, 0, 0x80, 1, 0x5c, 0]),
        [0x5c, 1, 0x82, 0x90, 0]
    );
    assert_eq!(
        host.transmit(&[0x80, 0xcb, 0, 0x80, 1, 0x82, 0]),
        [0x82, 1, 0x42, 0x90, 0]
    );
    assert_eq!(host.transmit(&adm), [0x90, 0]);
    let partial = hex("80db008003830301");
    assert_eq!(host.transmit(&partial), [0x63, 0xf1]);
    // A first block replacing an incomplete transfer of the same tag is silent.
    assert_eq!(host.transmit(&partial), [0x63, 0xf1]);
    assert_eq!(host.transmit(&read_event), hex("02014f020083ffff009000"));
    // A complete write aborting a different tag gives one callback with three TLVs.
    assert_eq!(host.transmit(&hex("80db008003840142")), [0x90, 0]);
    assert_eq!(host.transmit(&read_event), hex("03014f0200840001009000"));
    assert_eq!(host.transmit(&hex("8147000001")), [0x83, 0x90, 0]);
    // Losing the durable marker must not acknowledge a partial SET DATA.
    host.db
        .execute_batch(
            "CREATE TEMP TRIGGER skip_marker BEFORE INSERT ON cat_file_updates
             BEGIN SELECT RAISE(IGNORE); END",
        )
        .unwrap();
    assert_eq!(host.transmit(&partial), [0x65, 0x81]);
    drop(host);
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    assert_eq!(host.transmit(&select), [0x90, 0]);
    assert_eq!(host.transmit(&adm), [0x90, 0]);
    assert_eq!(host.transmit(&partial), [0x63, 0xf1]);
    host.db
        .execute_batch(
            "CREATE TEMP TRIGGER keep_marker BEFORE DELETE ON cat_file_updates
             BEGIN SELECT RAISE(IGNORE); END",
        )
        .unwrap();
    // Object 84 and the callback count must roll back with the skipped removal.
    assert_eq!(host.transmit(&hex("80db008003840143")), [0x65, 0x81]);
    drop(host);
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    assert_eq!(host.transmit(&select), [0x90, 0]);
    assert_eq!(host.transmit(&hex("80cb0080018400")), hex("8401429000"));
    assert_eq!(host.transmit(&select_applet), [0x90, 0]);
    assert_eq!(host.transmit(&read_event), hex("04014f020083ffff009000"));
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires VESTA_TS48_DER from prepare-lab.py"]
fn reopen_checks_resize_metadata_before_accepting_changed_record_counts() {
    let upp = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    let image = profile_image(&upp).unwrap();
    let dir = image.entry(&[], 0x2f00).unwrap();
    let width = usize::from(dir.descriptor[3]);
    let resized = vec![0xff; dir.data.len() + width];
    let path = std::env::temp_dir().join(format!("vesta-ef-size-{}.db", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Connection::open(&path).unwrap();
    insert_profile(&db, &upp, 2, true, &vesta_card::FIRST_ISDP_AID);
    drop(Host::open(&path, None).unwrap());
    db.execute(
        "INSERT INTO profile_files SELECT iccid,x'',0x2f00,? FROM profiles",
        [&resized],
    )
    .unwrap();
    assert!(Host::open(&path, None).is_err());
    db.execute(
        "INSERT INTO profile_file_sizes SELECT iccid,x'',0x2f00,? FROM profiles",
        [resized.len()],
    )
    .unwrap();
    let host = Host::open(&path, None).unwrap();
    assert_eq!(
        host.card.profiles()[0].image.content(&[], 0x2f00),
        Some(resized.as_slice())
    );
    assert_eq!(
        host.card.profiles()[0].details.size as usize,
        upp.len() + width
    );
    assert_eq!(
        host.card.free_nvm_bytes as usize,
        PROFILE_CAPACITY as usize - upp.len() - width
    );
    drop(host);
    db.execute("UPDATE profile_file_sizes SET size=size-1", [])
        .unwrap();
    assert!(Host::open(&path, None).is_err());
    db.execute(
        "UPDATE profile_files SET content=substr(content,1,length(content)-1)",
        [],
    )
    .unwrap();
    assert!(Host::open(&path, None).is_err());
    drop(db);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn uicc_get_challenge_uses_host_rng_on_open_channels() {
    let path = std::env::temp_dir().join(format!("vesta-get-challenge-{}.db", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    assert_eq!(host.transmit(&[1, 0x84, 0, 0, 16]), [0x68, 0x81]);
    assert_eq!(host.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    let a = host.transmit(&[0, 0x84, 0, 0, 32]);
    let b = host.transmit(&[1, 0x84, 0, 0, 32]);
    for reply in [&a, &b] {
        assert_eq!(reply.len(), 34);
        assert_eq!(&reply[32..], [0x90, 0]);
    }
    assert_ne!(a, b);
    let full = host.transmit(&[0, 0x84, 0, 0, 0]);
    assert_eq!(full.len(), 258);
    assert_eq!(&full[256..], [0x90, 0]);
    assert_eq!(host.transmit(&[0, 0x84, 0, 0]), [0x67, 0]);
    assert_eq!(host.transmit(&[0, 0x84, 0, 1, 1]), [0x6a, 0x86]);
    assert_eq!(host.transmit(&[0, 0x84, 0, 0, 1, 0, 1]), [0x67, 0]);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "set VESTA_TS48_DER to the unpacked TS.48 profile"]
fn partial_adf_selection_uses_channel_cursor_and_persistent_last_activation() {
    let package = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    let path = std::env::temp_dir().join(format!("vesta-occurrences-{}.db", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Connection::open(&path).unwrap();
    insert_profile(&db, &package, 2, true, &vesta_card::FIRST_ISDP_AID);
    drop(db);
    fn select(host: &mut Host, channel: u8, occurrence: u8) -> Vec<u8> {
        host.transmit(&[
            channel,
            0xa4,
            4,
            0x0c | occurrence,
            6,
            0xa0,
            0,
            0,
            0,
            0x87,
            0x10,
        ])
    }
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    assert_eq!(select(&mut host, 0, 0), [0x6a, 0x82]);
    assert_eq!(select(&mut host, 0, 1), [0x90, 0]);
    let status = [0x80, 0xf2, 0, 1, 14];
    let first = host.transmit(&status);
    assert_eq!(first[0], 0x84);
    assert_eq!(select(&mut host, 0, 3), [0x6a, 0x82]);
    assert_eq!(host.transmit(&status), first);
    assert_eq!(select(&mut host, 0, 2), [0x90, 0]);
    let second = host.transmit(&status);
    assert_ne!(first, second);
    assert_eq!(select(&mut host, 0, 3), [0x90, 0]);
    assert_eq!(host.transmit(&status), first);
    assert_eq!(host.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    assert_eq!(select(&mut host, 1, 2), [0x6a, 0x82]);
    assert_eq!(select(&mut host, 0, 2), [0x90, 0]);
    assert_eq!(select(&mut host, 1, 1), [0x90, 0]);
    assert_eq!(host.transmit(&[0x81, 0xf2, 0, 1, 14]), second);
    drop(host);
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    assert_eq!(select(&mut host, 0, 1), [0x90, 0]);
    assert_eq!(host.transmit(&status), second);
    host.db
        .execute_batch(
            "CREATE TEMP TRIGGER skip_history BEFORE INSERT ON application_history
             WHEN NEW.position=1 BEGIN SELECT RAISE(IGNORE); END",
        )
        .unwrap();
    assert_eq!(select(&mut host, 0, 0), [0x65, 0x81]);
    drop(host);
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    assert_eq!(select(&mut host, 0, 1), [0x90, 0]);
    assert_eq!(host.transmit(&status), second);
    assert_eq!(select(&mut host, 0, 0), [0x90, 0]);
    assert_eq!(host.transmit(&status), first);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the generated VESTA-STRUCTURE-FILE-VIEW UPP"]
fn restart_preserves_created_ef_and_reusing_its_fid_discards_old_overlays() {
    let lab = std::env::var_os("VESTA_TEST_LAB").expect("run prepare-lab.py");
    let upp = std::fs::read(Path::new(&lab).join("smdpp-data/upp/VESTA-STRUCTURE-FILE-VIEW.der"))
        .unwrap();
    let run = std::time::UNIX_EPOCH.elapsed().unwrap().as_nanos();
    let path =
        std::env::temp_dir().join(format!("vesta-create-ef-{}-{run}.db", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Connection::open(&path).unwrap();
    insert_profile(&db, &upp, 2, true, &vesta_card::FIRST_ISDP_AID);
    drop(db);
    let reopen = || {
        let mut host = Host::open(&path, None).unwrap();
        host.power_on();
        assert_eq!(
            host.transmit(&[1, 0xa4, 4, 12, 7, 0xf0, 0x56, 0x45, 0x53, 0x54, 1, 1]),
            [0x90, 0]
        );
        host
    };
    let mut host = reopen();
    let initial_free = host.card.free_nvm_bytes;
    let create = [
        0x81, 0x42, 0, 0, 22, 0x82, 2, 0x41, 0x21, 0x83, 2, 0x4f, 0x71, 0x8a, 1, 5, 0x8b, 3, 0x2f,
        0x38, 1, 0x80, 2, 0, 4, 0x88, 0,
    ];
    let select_path = [0, 0xa4, 8, 12, 4, 0x7f, 0x78, 0x4f, 0x71];
    let select_peer = [1, 0xa4, 4, 12, 7, 0xf0, 0x56, 0x45, 0x53, 0x54, 1, 2];
    let read = [0, 0xb0, 0, 0, 4];
    assert_eq!(host.transmit(&[0x81, 0x40, 0, 0]), [0x90, 0]);
    assert_eq!(host.transmit(&[0x81, 0x41, 0x7f, 0x78]), [0x90, 0]);
    assert_eq!(host.transmit(&create), [0x90, 0]);
    assert_eq!(host.transmit(&select_path), [0x90, 0]);
    assert_eq!(host.transmit(&[0, 0xd6, 0, 0, 4, 1, 2, 3, 4]), [0x90, 0]);
    assert_eq!(host.transmit(&select_peer), [0x90, 0]);
    assert_eq!(host.transmit(&[0x81, 0x40, 0, 0]), [0x90, 0]);
    assert_eq!(host.transmit(&[0x81, 0x41, 0x7f, 0x78]), [0x90, 0]);
    assert_eq!(host.transmit(&[0x81, 0x41, 0x4f, 0x71]), [0x90, 0]);
    let created_free = host.card.free_nvm_bytes;
    assert_eq!(created_free, initial_free - 4);
    drop(host);

    let mut host = reopen();
    assert_eq!(host.card.free_nvm_bytes, created_free);
    assert_eq!(host.transmit(&select_path), [0x90, 0]);
    assert_eq!(host.transmit(&read), [1, 2, 3, 4, 0x90, 0]);
    // The persistent application view also retains its original selection.
    assert_eq!(host.transmit(&[0x81, 0x44, 0, 4, 4]), [1, 2, 3, 4, 0x90, 0]);
    assert_eq!(host.transmit(&[0x81, 0x43, 0, 0, 2, 0x4f, 0x71]), [0x90, 0]);
    drop(host);

    let mut host = reopen();
    assert_eq!(host.card.free_nvm_bytes, initial_free);
    assert_eq!(host.transmit(&select_path), [0x6a, 0x82]);
    assert_eq!(host.transmit(&create), [0x90, 0]);
    drop(host);
    let mut host = reopen();
    assert_eq!(host.card.free_nvm_bytes, created_free);
    assert_eq!(host.transmit(&select_path), [0x90, 0]);
    assert_eq!(host.transmit(&read), [0xff, 0xff, 0xff, 0xff, 0x90, 0]);
    assert_eq!(host.transmit(&select_peer), [0x90, 0]);
    assert_eq!(host.transmit(&[0x81, 0x44, 0, 4, 4]), [0x6f, 1]);
    let mut select_owner = select_peer;
    select_owner[11] = 1;
    assert_eq!(host.transmit(&select_owner), [0x90, 0]);
    // A cyclic EF can be created and restored even though it cannot be resized.
    let cyclic = [
        0x81, 0x42, 0, 0, 25, 0x82, 4, 0x46, 0x21, 0, 2, 0x83, 2, 0x4f, 0x72, 0x8a, 1, 5, 0x8b, 3,
        0x2f, 0x38, 1, 0x80, 2, 0, 4, 0x88, 1, 0x10,
    ];
    assert_eq!(host.transmit(&cyclic), [0x90, 0]);
    drop(host);
    let mut host = reopen();
    assert_eq!(host.transmit(&[0, 0xa4, 8, 12, 2, 0x7f, 0x78]), [0x90, 0]);
    assert_eq!(host.transmit(&[0, 0xb2, 2, 0x14, 2]), [0xff, 0xff, 0x90, 0]);
    // Delete a provisioned DF containing a runtime EF. Both disappear across restart.
    assert_eq!(host.transmit(&[0x81, 0x41, 0x3f, 0]), [0x90, 0]);
    assert_eq!(host.transmit(&[0x81, 0x43, 0, 0, 2, 0x7f, 0x78]), [0x90, 0]);
    drop(host);
    let mut host = reopen();
    let select_df = [0, 0xa4, 8, 12, 2, 0x7f, 0x78];
    assert_eq!(host.transmit(&select_df), [0x6a, 0x82]);
    assert_eq!(host.transmit(&select_path), [0x6a, 0x82]);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the generated VESTA-STRUCTURE-FILE-VIEW UPP"]
fn terminal_file_administration_checks_access_and_persists_recursive_deletion() {
    let lab = std::env::var_os("VESTA_TEST_LAB").expect("run prepare-lab.py");
    let upp = std::fs::read(Path::new(&lab).join("smdpp-data/upp/VESTA-STRUCTURE-FILE-VIEW.der"))
        .unwrap();
    let path = std::env::temp_dir().join(format!("vesta-terminal-admin-{}.db", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Connection::open(&path).unwrap();
    insert_profile(&db, &upp, 2, true, &vesta_card::FIRST_ISDP_AID);
    drop(db);
    let reopen = || {
        let mut host = Host::open(&path, None).unwrap();
        assert_eq!(host.power_on(), vesta_card::ATR);
        host
    };
    let create = |host: &mut Host, fields: &[u8]| {
        let mut cmd = vec![
            0,
            0xe0,
            0,
            0,
            fields.len() as u8 + 2,
            0x62,
            fields.len() as u8,
        ];
        cmd.extend(fields);
        host.transmit(&cmd)
    };
    let directory = [
        0x82, 2, 0x78, 0x21, 0x83, 2, 0x5f, 0x70, 0x8a, 1, 5, 0x8b, 3, 0x2f, 0x38, 1, 0x81, 2, 0,
        0, 0xc6, 6, 0x90, 1, 0, 0x83, 1, 1,
    ];
    let ef = [
        0x82, 2, 0x41, 0x21, 0x83, 2, 0x4f, 0x71, 0x8a, 1, 5, 0x8b, 3, 0x2f, 0x38, 1, 0x80, 1, 4,
        0x88, 0,
    ];
    let select_parent = [0, 0xa4, 8, 12, 2, 0x7f, 0x78];
    let select_file = [1, 0xa4, 8, 12, 6, 0x7f, 0x78, 0x5f, 0x70, 0x4f, 0x71];
    let mut host = reopen();
    let initial_free = host.card.free_nvm_bytes;
    assert_eq!(host.transmit(&[0, 0xa4, 8, 12, 2, 0x7f, 0x79]), [0x90, 0]);
    assert_eq!(create(&mut host, &ef), [0x69, 0x82]);
    assert_eq!(host.transmit(&select_parent), [0x90, 0]);
    assert_eq!(create(&mut host, &directory), [0x90, 0]);
    assert_eq!(create(&mut host, &ef), [0x90, 0]);
    assert_eq!(create(&mut host, &ef), [0x6a, 0x89]);
    let resize = [
        0x80, 0xd4, 0, 0, 9, 0x62, 7, 0x83, 2, 0x4f, 0x71, 0x80, 1, 8,
    ];
    assert_eq!(host.transmit(&resize), [0x69, 0x82]);
    assert_eq!(host.transmit(&[0, 0xd6, 0, 0, 4, 1, 2, 3, 4]), [0x90, 0]);
    assert_eq!(host.card.free_nvm_bytes, initial_free - 4);
    drop(host);

    let mut host = reopen();
    assert_eq!(host.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    assert_eq!(host.transmit(&select_file), [0x90, 0]);
    assert_eq!(host.transmit(&[1, 0xb0, 0, 0, 4]), [1, 2, 3, 4, 0x90, 0]);
    assert_eq!(host.transmit(&select_parent), [0x90, 0]);
    host.db
        .execute_batch(
            "CREATE TEMP TRIGGER keep_contents BEFORE DELETE ON profile_files
         WHEN OLD.fid=0x4f71 BEGIN SELECT RAISE(IGNORE); END",
        )
        .unwrap();
    assert_eq!(host.transmit(&[0, 0xe4, 0, 0, 2, 0x5f, 0x70]), [0x65, 0x81]);
    drop(host);
    let mut host = reopen();
    assert_eq!(host.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    assert_eq!(host.transmit(&select_file), [0x90, 0]);
    assert_eq!(host.transmit(&[1, 0xb0, 0, 0, 4]), [1, 2, 3, 4, 0x90, 0]);
    assert_eq!(host.transmit(&select_parent), [0x90, 0]);
    assert_eq!(host.transmit(&[0, 0xe4, 0, 0, 2, 0x5f, 0x70]), [0x90, 0]);
    assert_eq!(host.transmit(&[1, 0xb0, 0, 0, 4]), [0x69, 0x86]);
    assert_eq!(host.transmit(&select_file), [0x6a, 0x82]);
    assert_eq!(host.card.free_nvm_bytes, initial_free);
    drop(host);

    let mut host = reopen();
    assert_eq!(host.card.free_nvm_bytes, initial_free);
    assert_eq!(host.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    assert_eq!(host.transmit(&select_file), [0x6a, 0x82]);
    assert_eq!(host.transmit(&select_parent), [0x90, 0]);
    assert_eq!(create(&mut host, &directory), [0x90, 0]);
    assert_eq!(create(&mut host, &ef), [0x90, 0]);
    assert_eq!(
        host.transmit(&[0, 0xb0, 0, 0, 4]),
        [0xff, 0xff, 0xff, 0xff, 0x90, 0]
    );
    // From an EF inside the DF, name the current DF by its own FID.
    let remove = |host: &mut Host, low| host.transmit(&[0, 0xe4, 0, 0, 2, 0x5f, low]);
    assert_eq!(remove(&mut host, 0x70), [0x90, 0]);
    assert_eq!(host.transmit(&[0, 0xb0, 0, 0, 4]), [0x69, 0x86]);
    assert_eq!(host.transmit(&select_file), [0x6a, 0x82]);

    // Delete a sibling DF, then the parent from its child. Each DELETE
    // selects the deleted DF's parent, which is checked by SELECT child DF.
    assert_eq!(create(&mut host, &directory), [0x90, 0]);
    assert_eq!(host.transmit(&select_parent), [0x90, 0]);
    let mut sibling = directory;
    sibling[7] = 0x72;
    assert_eq!(create(&mut host, &sibling), [0x90, 0]);
    assert_eq!(remove(&mut host, 0x70), [0x90, 0]);
    assert_eq!(host.transmit(&[0, 0xa4, 1, 12, 2, 0x5f, 0x72]), [0x90, 0]);
    assert_eq!(create(&mut host, &directory), [0x90, 0]);
    assert_eq!(remove(&mut host, 0x72), [0x90, 0]);
    assert_eq!(
        host.transmit(&[0, 0xa4, 1, 12, 2, 0x5f, 0x72]),
        [0x6a, 0x82]
    );
    assert_eq!(host.card.free_nvm_bytes, initial_free);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the generated VESTA-ADMIN-FILE-VIEW UPP"]
fn terminal_resize_respects_sharing_and_persists_the_new_size() {
    let lab = std::env::var_os("VESTA_TEST_LAB").expect("run prepare-lab.py");
    let upp =
        std::fs::read(Path::new(&lab).join("smdpp-data/upp/VESTA-ADMIN-FILE-VIEW.der")).unwrap();
    let path =
        std::env::temp_dir().join(format!("vesta-terminal-resize-{}.db", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Connection::open(&path).unwrap();
    insert_profile(&db, &upp, 2, true, &vesta_card::FIRST_ISDP_AID);
    drop(db);
    let reopen = || {
        let mut host = Host::open(&path, None).unwrap();
        assert_eq!(host.power_on(), vesta_card::ATR);
        host
    };
    let resize = |host: &mut Host, fid, size| {
        host.transmit(&[
            0x80, 0xd4, 0, 0, 9, 0x62, 7, 0x83, 2, 0x2f, fid, 0x80, 1, size,
        ])
    };
    let check_profile_size = |host: &mut Host, expected: u32| {
        let mut select = vec![1, 0xa4, 4, 12, 16];
        select.extend(vesta_card::ISDR);
        assert_eq!(host.transmit(&select), [0x90, 0]);
        let reply = command(host, 0xbf2d, &[0x5c, 2, 0x9f, 0x25]);
        let info = der::single(reply.strip_suffix(&[0x90, 0]).unwrap(), 0xbf2d).unwrap();
        let entries = der::single(info, 0xa0).unwrap();
        assert_eq!(
            der::single(entries, 0xe3).unwrap(),
            if vesta_card::RSP_V3 {
                der::uint(0x9f25, expected)
            } else {
                Vec::new()
            }
        );
    };
    let mut host = reopen();
    let initial_free = host.card.free_nvm_bytes;
    assert_eq!(host.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    assert_eq!(host.transmit(&[1, 0xa4, 0, 12, 2, 0x2f, 0x32]), [0x90, 0]);
    assert_eq!(resize(&mut host, 0x32, 12), [0x69, 0x85]);
    assert_eq!(host.transmit(&[1, 0xa4, 0, 12, 2, 0x2f, 0x33]), [0x90, 0]);
    let next_record = [1, 0xb2, 0, 2, 4];
    assert_eq!(host.transmit(&next_record), [0, 1, 2, 3, 0x90, 0]);
    assert_eq!(host.transmit(&next_record), [4, 5, 6, 7, 0x90, 0]);
    assert_eq!(resize(&mut host, 0x33, 5), [0x6a, 0x80]);
    host.db
        .execute_batch(
            "CREATE TEMP TRIGGER skip_size BEFORE INSERT ON profile_file_sizes
         BEGIN SELECT RAISE(IGNORE); END",
        )
        .unwrap();
    assert_eq!(resize(&mut host, 0x33, 4), [0x65, 0x81]);
    drop(host);
    let mut host = reopen();
    assert_eq!(host.card.free_nvm_bytes, initial_free);
    assert_eq!(host.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    let initial_size = PROFILE_CAPACITY - initial_free;
    check_profile_size(&mut host, initial_size);
    // Leave the ISD-R application before reselecting an EF relative to the MF.
    assert_eq!(host.transmit(&[1, 0xa4, 0, 12, 2, 0x3f, 0]), [0x90, 0]);
    assert_eq!(host.transmit(&[1, 0xa4, 0, 12, 2, 0x2f, 0x33]), [0x90, 0]);
    assert_eq!(host.transmit(&next_record), [0, 1, 2, 3, 0x90, 0]);
    assert_eq!(host.transmit(&next_record), [4, 5, 6, 7, 0x90, 0]);
    assert_eq!(resize(&mut host, 0x33, 4), [0x90, 0]);
    assert_eq!(resize(&mut host, 0x33, 12), [0x90, 0]);
    assert_eq!(host.transmit(&next_record), [0, 1, 2, 3, 0x90, 0]);
    assert_eq!(
        host.transmit(&next_record),
        [0xff, 0xff, 0xff, 0xff, 0x90, 0]
    );
    assert_eq!(host.card.free_nvm_bytes, initial_free - 4);
    check_profile_size(&mut host, initial_size + 4);
    drop(host);

    let mut host = reopen();
    assert_eq!(host.card.free_nvm_bytes, initial_free - 4);
    assert_eq!(host.transmit(&[0, 0xa4, 0, 12, 2, 0x2f, 0x33]), [0x90, 0]);
    assert_eq!(
        host.transmit(&[0, 0xb2, 3, 4, 4]),
        [0xff, 0xff, 0xff, 0xff, 0x90, 0]
    );
    assert_eq!(host.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    check_profile_size(&mut host, initial_size + 4);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

fn file_admin_command(host: &mut Host, cla: u8, ins: u8, p1: u8, fcp: &[u8]) -> Vec<u8> {
    let body = der::wrap(0x62, fcp);
    let mut command = vec![cla, ins, p1, 0, body.len().try_into().unwrap()];
    command.extend(body);
    host.transmit(&command)
}

#[test]
#[ignore = "requires the generated VESTA-ADF-LIFECYCLE UPP"]
fn terminal_adf_deletion_recreation_and_recovery() {
    let lab = std::env::var_os("VESTA_TEST_LAB").expect("run prepare-lab.py");
    let upp =
        std::fs::read(Path::new(&lab).join("smdpp-data/upp/VESTA-ADF-LIFECYCLE.der")).unwrap();
    let path = std::env::temp_dir().join(format!("vesta-terminal-adf-{}.db", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Connection::open(&path).unwrap();
    let isdp = vesta_card::FIRST_ISDP_AID;
    insert_profile(&db, &upp, 2, true, &isdp);
    drop(db);
    let reopen = || {
        let mut host = Host::open(&path, None).unwrap();
        assert_eq!(host.power_on(), vesta_card::ATR);
        host
    };
    let usim = hex("a0000000871002ff49ff0589");
    let isim = hex("a0000000871004ff49ff0589");
    let select =
        |cla, option, aid: &[u8]| [&[cla, 0xa4, 4, option, aid.len() as u8][..], aid].concat();
    let create = |host: &mut Host, fid: u16, aid: &[u8]| {
        let fcp = [
            &[0x82, 2, 0x78, 0x21, 0x83, 2][..],
            &fid.to_be_bytes(),
            &der::wrap(0x84, aid),
            &hex("8a01058b032f060181020001c606900100830101"),
        ]
        .concat();
        file_admin_command(host, 0, 0xe0, 0, &fcp)
    };
    let admin = hex("0020000a083535353535353535");
    let select_mf = hex("00a4000c023f00");
    let view_applet = hex("01a4040c07f0564553540101");
    let old_view = hex("8145000001");
    let open_view = [&hex("8140000c0c")[..], usim.as_slice()].concat();
    let select_imsi = hex("81446f07");
    let mut host = reopen();
    assert_eq!(create(&mut host, 0x7f40, &[0xf0]), hex("6982"));
    assert_eq!(host.transmit(&admin), hex("9000"));
    for name in [&usim[..], &isdp, &hex("f0564553540101"), &vesta_card::ISDR] {
        assert_eq!(create(&mut host, 0x7f40, name), hex("6a8a"));
    }
    assert_eq!(create(&mut host, 0x7fd0, &[0xf0]), hex("6a89"));
    assert_eq!(create(&mut host, 0x7f40, &[0xf0]), hex("9000"));
    assert_eq!(host.transmit(&select(0, 0x0c, &[0xf0])), hex("9000"));
    assert_eq!(create(&mut host, 0x5f40, &[0xf1]), hex("6a80"));
    let object = hex("8202792183024f738a0105ab0580017f90008001088800a50686010c840101");
    assert_eq!(
        file_admin_command(&mut host, 0, 0xe0, 0, &object),
        hex("9000")
    );
    assert_eq!(host.transmit(&hex("80db008003810201")), hex("63f1"));
    drop(host);
    let mut host = reopen();
    assert_eq!(host.transmit(&select(0, 0x0c, &[0xf0])), hex("9000"));
    assert_eq!(host.transmit(&hex("00a4000c024f73")), hex("9000"));
    assert_eq!(host.transmit(&hex("80cb0080015c00")), hex("5c009000"));
    assert_eq!(host.transmit(&admin), hex("9000"));
    assert_eq!(host.transmit(&select_mf), hex("9000"));
    host.db
        .execute_batch(
            "CREATE TEMP TRIGGER retain_history BEFORE DELETE ON application_history
             WHEN OLD.aid=x'f0' BEGIN SELECT RAISE(IGNORE); END",
        )
        .unwrap();
    assert_eq!(host.transmit(&hex("00e40000027f40")), hex("6581"));
    drop(host);
    let mut host = reopen();
    assert_eq!(host.transmit(&select(0, 0x0c, &[0xf0])), hex("9000"));
    assert_eq!(host.transmit(&select_mf), hex("9000"));
    assert_eq!(host.transmit(&admin), hex("9000"));
    assert_eq!(host.transmit(&hex("00e40000027f40")), hex("9000"));
    assert_eq!(host.transmit(&select(0, 0x0c, &[0xf0])), hex("6a82"));
    assert_eq!(host.transmit(&hex("0070000001")), hex("019000"));
    assert_eq!(host.transmit(&view_applet), hex("9000"));
    assert_eq!(host.transmit(&open_view), hex("9000"));
    assert_eq!(host.transmit(&select_imsi), hex("9000"));
    assert_eq!(host.transmit(&old_view), hex("089000"));
    assert_eq!(host.transmit(&select(0, 0x0c, &isim)), hex("9000"));
    assert_eq!(host.transmit(&hex("0070000001")), hex("029000"));
    assert_eq!(host.transmit(&select(2, 0x0c, &usim)), hex("9000"));
    assert_eq!(host.transmit(&hex("02a4000c023f00")), hex("9000"));
    assert_eq!(host.transmit(&select_mf), hex("9000"));
    assert_eq!(host.transmit(&hex("00e40000027fd0")), hex("6900"));
    assert_eq!(host.transmit(&hex("00708002")), hex("9000"));
    assert_eq!(host.transmit(&select(0, 0x0c, &usim)), hex("9000"));
    assert_eq!(host.transmit(&hex("00e40000027fff")), hex("9000"));
    assert_eq!(host.transmit(&hex("80f2000100")), hex("6a82"));
    assert_eq!(host.transmit(&select(0, 0x0c, &usim)), hex("6a82"));
    assert_eq!(host.transmit(&old_view), hex("6f03"));
    assert_eq!(create(&mut host, 0x7fd0, &usim), hex("9000"));
    assert_eq!(host.transmit(&hex("00a4000c026f07")), hex("6a82"));
    let arr = hex(
        "82044221001083026f068a01058b036f06018001108800a512c2108001019000800102a40683010a950108",
    );
    assert_eq!(file_admin_command(&mut host, 0, 0xe0, 0, &arr), hex("9000"));
    let imsi = hex("8202412183026f078a01058b036f06018001018800");
    assert_eq!(
        file_admin_command(&mut host, 0, 0xe0, 0, &imsi),
        hex("9000")
    );
    assert_eq!(host.transmit(&hex("00d600000142")), hex("9000"));
    assert_eq!(host.transmit(&old_view), hex("6f03"));
    drop(host);

    let mut host = reopen();
    // The same FID and name refer to a new ADF. The old session and applet view are gone.
    assert_eq!(host.transmit(&select(0, 0x0d, &usim[..6])), hex("9000"));
    assert_eq!(
        host.transmit(&hex("80f200010e")),
        [der::wrap(0x84, &isim), hex("9000")].concat()
    );
    assert_eq!(host.transmit(&hex("00200081")), hex("63c3"));
    assert_eq!(host.transmit(&hex("0070000001")), hex("019000"));
    assert_eq!(host.transmit(&view_applet), hex("9000"));
    assert_eq!(host.transmit(&old_view), hex("6f03"));
    assert_eq!(host.transmit(&select(0, 0x0c, &usim)), hex("9000"));
    assert_eq!(host.transmit(&hex("00200081")), hex("6a88"));
    assert_eq!(
        host.transmit(&hex("00880080110000000000000000000000000000000000")),
        hex("6985")
    );
    assert_eq!(host.transmit(&hex("00a4000c026f07")), hex("9000"));
    assert_eq!(host.transmit(&hex("00b0000001")), hex("429000"));
    assert_eq!(host.transmit(&open_view), hex("9000"));
    assert_eq!(host.transmit(&select_imsi), hex("9000"));
    assert_eq!(host.transmit(&old_view), hex("429000"));

    // A later ADF can have a complete name that is a prefix of the earlier USIM.
    let long = [usim.as_slice(), &[1, 2]].concat();
    let short = &long[..long.len() - 1];
    assert_eq!(host.transmit(&select_mf), hex("9000"));
    assert_eq!(host.transmit(&admin), hex("9000"));
    assert_eq!(create(&mut host, 0x7f41, &long), hex("9000"));
    assert_eq!(host.transmit(&select_mf), hex("9000"));
    assert_eq!(create(&mut host, 0x7f42, short), hex("9000"));
    drop(host);
    let mut host = reopen();
    assert_eq!(host.transmit(&select(0, 0x0c, short)), hex("9000"));
    let expected = [der::wrap(0x84, short), hex("9000")].concat();
    assert_eq!(host.transmit(&hex("80f200010f")), expected);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the generated VESTA-TERMINATION UPP"]
fn inline_file_rules_survive_reopen_and_require_fresh_adm() {
    let lab = std::env::var_os("VESTA_TEST_LAB").expect("run prepare-lab.py");
    let upp = std::fs::read(Path::new(&lab).join("smdpp-data/upp/VESTA-TERMINATION.der")).unwrap();
    let path = std::env::temp_dir().join(format!("vesta-inline-rules-{}.db", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Connection::open(&path).unwrap();
    insert_profile(&db, &upp, 2, true, &vesta_card::FIRST_ISDP_AID);
    drop(db);
    let reopen = || {
        let mut host = Host::open(&path, None).unwrap();
        assert_eq!(host.power_on(), vesta_card::ATR);
        host.set_protocol(vesta_ccid::Protocol::T1 {
            ifsc: 255,
            ifsd: 255,
            nad: 0,
        });
        host
    };
    let create = |host: &mut Host, fields: &str| file_admin_command(host, 0, 0xe0, 0, &hex(fields));
    let admin = hex("0020000a083535353535353535");
    let directory_rule = "ab0b800102a40683010a950108"; // ADM for CREATE EF
    let compact = "8c0303ff00"; // Never update, always read
    let directory = format!("8202782183027f528a0105{directory_rule}81020001c606900100830101");
    let ef = |fid, rule: &str| format!("820241218302{fid:04x}8a0105{rule}8001018800");
    let select = |host: &mut Host, fid, rule: &str| {
        let response = host.transmit(&hex(&format!("00a4000402{fid:04x}00")));
        assert!(
            response.ends_with(&hex("9000")),
            "SELECT {fid:04x}: {response:02x?}"
        );
        let rule = hex(rule);
        assert!(response.windows(rule.len()).any(|field| field == rule));
    };
    let mut host = reopen();
    assert_eq!(host.transmit(&admin), hex("9000"));
    assert_eq!(create(&mut host, &directory), hex("9000"));
    for malformed in [
        "ab03800102",               // mode without a condition
        "ab058001029701",           // truncated condition
        "ab0580010190008b032f0601", // expanded and referenced
        "8c0201008c0202ff",         // two compact objects
    ] {
        assert_eq!(create(&mut host, &ef(0x4f50, malformed)), hex("6a80"));
        assert_eq!(host.transmit(&hex("00a4000c024f50")), hex("6a82"));
    }
    assert_eq!(create(&mut host, &ef(0x4f50, compact)), hex("9000"));
    select(&mut host, 0x4f50, compact);
    assert_eq!(host.transmit(&hex("00d600000141")), hex("6982"));
    assert_eq!(host.transmit(&hex("00b0000001")), hex("ff9000"));
    drop(host);

    let mut host = reopen();
    select(&mut host, 0x7f52, directory_rule);
    let second = ef(0x4f51, "ab058001039000");
    assert_eq!(create(&mut host, &second), hex("6982"));
    select(&mut host, 0x4f50, compact);
    assert_eq!(host.transmit(&hex("00b0000001")), hex("ff9000"));
    assert_eq!(host.transmit(&admin), hex("9000"));
    assert_eq!(host.transmit(&hex("00d600000141")), hex("6982"));
    assert_eq!(create(&mut host, &second), hex("9000"));
    assert_eq!(host.transmit(&hex("00d600000141")), hex("9000"));
    assert_eq!(host.transmit(&hex("00b0000001")), hex("419000"));
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the generated VESTA-TERMINATION UPP"]
fn termination_persists_and_blocks_using_old_selections() {
    let lab = std::env::var_os("VESTA_TEST_LAB").expect("run prepare-lab.py");
    let upp = std::fs::read(Path::new(&lab).join("smdpp-data/upp/VESTA-TERMINATION.der")).unwrap();
    let path = std::env::temp_dir().join(format!("vesta-termination-{}.db", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Connection::open(&path).unwrap();
    insert_profile(&db, &upp, 2, true, &vesta_card::FIRST_ISDP_AID);
    drop(db);
    let reopen = || {
        let mut host = Host::open(&path, None).unwrap();
        assert_eq!(host.power_on(), vesta_card::ATR);
        host.set_protocol(vesta_ccid::Protocol::T1 {
            ifsc: 255,
            ifsd: 255,
            nad: 0,
        });
        host
    };
    let run = |host: &mut Host, trace: &[(&str, &str)]| {
        for (command, status) in trace {
            assert_eq!(host.transmit(&hex(command)), hex(status), "{command}");
        }
    };
    let mut host = reopen();
    let create_ef = hex("8202412183022f708a01058b032f3801800104880108");
    run(
        &mut host,
        &[
            ("00fe0000", "6982"),
            ("00e60000", "6900"),
            ("00e80000", "6986"),
            ("00a4000c027f79", "9000"),
            ("00e60000", "6982"),
            ("00a4000c023f00", "9000"),
            ("0020000a083535353535353535", "9000"),
        ],
    );
    assert_eq!(
        file_admin_command(&mut host, 0, 0xe0, 0, &create_ef),
        hex("9000")
    );
    run(
        &mut host,
        &[
            ("00d600000442424242", "9000"),
            ("0070000001", "019000"),
            ("01a4000c022f70", "9000"),
            ("00e80100", "6b00"),
            ("00e8000000", "6700"),
        ],
    );
    // T=1 returns the selected file parameters in this response.
    let selected = host.transmit(&hex("01a40004022f7000"));
    assert!(selected.starts_with(&[0x62]));
    assert!(selected.ends_with(&hex("9000")));
    run(
        &mut host,
        &[
            ("00e80000", "9000"),
            ("01c0000000", "6985"),
            ("01b0000004", "6900"),
            ("00b0810004", "6900"),
            ("00440000", "6900"),
            ("01a4000c022f70", "6285"),
        ],
    );
    let terminated_fcp = host.transmit(&hex("00a40004022f7000"));
    assert!(terminated_fcp.windows(3).any(|p| p == [0x8a, 1, 0x0c]));
    assert!(terminated_fcp.ends_with(&hex("6285")));
    let exclusive = hex("8202012183022f728a01058b032f38018001048800");
    assert_eq!(
        file_admin_command(&mut host, 0, 0xe0, 0, &exclusive),
        hex("9000")
    );
    run(
        &mut host,
        &[
            ("01a4040c07f0564553540101", "9000"),
            ("81400000", "9000"),
            ("81412f72", "9000"),
            ("00e80000", "6985"),
            ("81413f00", "9000"),
            ("00e80000", "9000"),
            ("00a4000c027f78", "9000"),
        ],
    );
    let child = hex("8202412183024f708a01058b032f38018001048800");
    assert_eq!(
        file_admin_command(&mut host, 0, 0xe0, 0, &child),
        hex("9000")
    );
    run(
        &mut host,
        &[
            ("81417f78", "9000"),
            ("81414f70", "9000"),
            ("8144000404", "ffffffff9000"),
            ("0070000001", "029000"),
            ("02a4080c047f7b4f70", "9000"),
            ("00e60000", "9000"),
            ("02b0000004", "6900"),
            ("8144000404", "6f0b"),
            ("00a4000c024f70", "6900"),
            ("00e40000024f70", "6900"),
            ("80f2000c00", "6900"),
            ("00a4000c023f00", "9000"),
            ("00a4080c047f784f70", "6900"),
            ("00a4000c027f78", "6285"),
        ],
    );
    drop(host);

    let mut host = reopen();
    run(
        &mut host,
        &[
            ("00a4000c022f70", "6285"),
            ("00b0000004", "6900"),
            ("00e40000022f70", "9000"),
            ("00a4000c027f78", "6285"),
            ("00a4000c023f00", "9000"),
            ("00e40000027f7b", "9000"),
            ("00a4000c027f78", "6285"),
            ("00e40000027f78", "9000"),
            ("00a4000c027f78", "6a82"),
            ("0020000a083535353535353535", "9000"),
        ],
    );
    assert_eq!(
        file_admin_command(&mut host, 0, 0xe0, 0, &create_ef),
        hex("9000")
    );
    run(
        &mut host,
        &[
            ("00b0000004", "ffffffff9000"),
            ("00a4040c0ca0000000871002ff49ff0589", "9000"),
            ("00e60000", "9000"),
            ("00a4040c0ca0000000871002ff49ff0589", "6285"),
            ("00a4000c027fff", "6285"),
            ("00a4000c026f07", "6900"),
            ("00a4000c023f00", "9000"),
        ],
    );
    drop(host);

    let mut host = reopen();
    run(
        &mut host,
        &[
            ("00a4000c022f70", "9000"),
            ("00b0000004", "ffffffff9000"),
            ("00a4040c0ca0000000871002ff49ff0589", "6285"),
            ("00a4000c026f07", "6900"),
            ("00a4000c023f00", "9000"),
            ("0020000a083535353535353535", "9000"),
            ("00a4040c0ca0000000871004ff49ff0589", "9000"),
        ],
    );
    host.db
        .execute_batch(
            "CREATE TEMP TRIGGER fail_termination BEFORE UPDATE OF terminated ON card_ports WHEN NEW.terminated != OLD.terminated
         BEGIN SELECT RAISE(IGNORE); END;",
        )
        .unwrap();
    assert_eq!(host.transmit(&hex("00fe0000")), hex("6581"));
    drop(host);

    let mut host = reopen();
    run(
        &mut host,
        &[
            ("0020000a083535353535353535", "9000"),
            ("00fe0000", "9000"),
            ("00a4000c023f00", "6900"),
            ("00fe0000", "6900"),
            ("80f2000100", "6a82"),
            ("80f2000c00", "9000"),
        ],
    );
    drop(host);

    let mut host = Host::open(&path, None).unwrap();
    let atr = host.power_on();
    assert_eq!(
        atr[atr.len() - 1 - usize::from(atr[1] & 15)..atr.len() - 1],
        hex("8031e073f62157810c")
    );
    assert_eq!(atr[1..].iter().fold(0, |crc, byte| crc ^ byte), 0);
    let correction = host.transmit(&hex("80f2000000"));
    let &[0x6c, len] = correction.as_slice() else {
        panic!("expected STATUS length correction, received {correction:02x?}");
    };
    let mf = host.transmit(&[0x80, 0xf2, 0, 0, len]);
    assert!(mf.starts_with(&[0x62]));
    assert!(mf.windows(3).any(|p| p == [0x8a, 1, 0x0c]));
    assert!(mf.ends_with(&hex("9000")));
    let select_isdr = [&hex("00a4040c10")[..], &vesta_card::ISDR].concat();
    assert_eq!(host.transmit(&select_isdr), hex("6900"));
    assert_eq!(host.transmit(&hex("0070000001")), hex("6900"));
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the generated VESTA-STRUCTURE-FILE-VIEW UPP"]
fn ber_file_limits_reserve_space_across_channels_and_survive_reopen() {
    let lab = std::env::var_os("VESTA_TEST_LAB").expect("run prepare-lab.py");
    let upp = std::fs::read(Path::new(&lab).join("smdpp-data/upp/VESTA-STRUCTURE-FILE-VIEW.der"))
        .unwrap();
    let path = std::env::temp_dir().join(format!("vesta-terminal-ber-{}.db", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Connection::open(&path).unwrap();
    insert_profile(&db, &upp, 2, true, &vesta_card::FIRST_ISDP_AID);
    drop(db);
    let reopen = || {
        let mut host = Host::open(&path, None).unwrap();
        assert_eq!(host.power_on(), vesta_card::ATR);
        assert_eq!(host.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
        host
    };
    let select = |host: &mut Host, channel| {
        let reply = host.transmit(&[channel, 0xa4, 8, 4, 4, 0x7f, 0x78, 0x4f, 0x73, 0]);
        assert!(reply.ends_with(&[0x90, 0]), "{reply:02x?}");
        reply
    };
    let parent = [0, 0xa4, 8, 12, 2, 0x7f, 0x78];
    let create = [
        0x82, 2, 0x79, 0x21, 0x83, 2, 0x4f, 0x73, 0x8a, 1, 5, 0x8b, 3, 0x2f, 0x38, 4, 0x80, 1, 4,
        0x88, 0, 0xa5, 6, 0x86, 1, 12, 0x84, 1, 1,
    ];
    let mut host = reopen();
    let initial_free = host.card.free_nvm_bytes;
    assert_eq!(host.transmit(&parent), [0x90, 0]);
    assert_eq!(
        file_admin_command(&mut host, 0, 0xe0, 0, &create),
        [0x90, 0]
    );
    assert_eq!(host.card.free_nvm_bytes, initial_free - 4);
    select(&mut host, 1);
    assert_eq!(
        host.transmit(&[0x80, 0xdb, 0, 0x80, 5, 0x80, 6, 1, 2, 3]),
        [0x63, 0xf1]
    );
    assert_eq!(host.card.free_nvm_bytes, initial_free - 8);
    assert_eq!(
        host.transmit(&[0x81, 0xdb, 0, 0x80, 5, 0x81, 3, 1, 2, 3]),
        [0x6a, 0x84]
    );
    assert_eq!(
        host.transmit(&[0x81, 0xdb, 0, 0x80, 3, 0x81, 2, 1]),
        [0x63, 0xf1]
    );
    assert_eq!(host.card.free_nvm_bytes, initial_free - 12);
    assert_eq!(host.transmit(&[0x80, 0xdb, 0, 0, 3, 4, 5, 6]), [0x90, 0]);
    assert_eq!(host.card.free_nvm_bytes, initial_free - 12);
    drop(host);

    let mut host = reopen();
    assert_eq!(host.card.free_nvm_bytes, initial_free - 8);
    let fcp = select(&mut host, 0);
    assert!(fcp.windows(4).any(|field| field == [0x80, 2, 0, 8]));
    assert!(fcp.windows(4).any(|field| field == [0x85, 2, 0, 4]));
    assert!(fcp.windows(4).any(|field| field == [0x86, 2, 0, 12]));
    assert!(fcp.windows(4).any(|field| field == [0x83, 2, 0, 4]));
    assert_eq!(
        host.transmit(&[0x80, 0xcb, 0, 0x80, 1, 0x5c, 0]),
        [0x5c, 1, 0x80, 0x90, 0]
    );
    select(&mut host, 1);
    let maximum = [0x83, 2, 0x4f, 0x73, 0xa5, 3, 0x86, 1, 7];
    assert_eq!(
        host.transmit(&[0x80, 0xcb, 0, 0x80, 1, 0x80, 3]),
        [0x80, 6, 1, 0x62, 0xf1]
    );
    assert_eq!(
        file_admin_command(&mut host, 0x81, 0xd4, 1, &maximum),
        [0x69, 0x85]
    );
    assert_eq!(
        host.transmit(&[0x80, 0xcb, 0, 0, 5]),
        [2, 3, 4, 5, 6, 0x90, 0]
    );
    assert_eq!(
        file_admin_command(&mut host, 0x81, 0xd4, 0, &maximum),
        [0x90, 0]
    );
    assert_eq!(host.transmit(&[0x80, 0xcb, 0, 0x40, 5]), [0x6a, 0x86]);
    assert_eq!(host.card.free_nvm_bytes, initial_free - 4);
    assert_eq!(
        host.transmit(&[0x81, 0xdb, 0, 0x80, 4, 0x82, 2, 1, 2]),
        [0x90, 0]
    );
    let reserve = [0x83, 2, 0x4f, 0x73, 0x80, 1, 1];
    assert_eq!(
        file_admin_command(&mut host, 0x81, 0xd4, 0, &reserve),
        [0x90, 0]
    );
    assert_eq!(host.card.free_nvm_bytes, initial_free - 4);
    drop(host);

    let mut host = reopen();
    let fcp = select(&mut host, 0);
    assert!(fcp.windows(4).any(|field| field == [0x85, 2, 0, 1]));
    assert!(fcp.windows(4).any(|field| field == [0x86, 2, 0, 7]));
    assert_eq!(
        host.transmit(&[0x80, 0xcb, 0, 0x80, 1, 0x82, 0]),
        [0x82, 2, 1, 2, 0x90, 0]
    );
    assert_eq!(host.transmit(&[0, 0xe4, 0, 0, 2, 0x4f, 0x73]), [0x90, 0]);
    let without_maximum = [&create[..create.len() - 8], &[0xa5, 3, 0x84, 1, 1]].concat();
    assert_eq!(
        file_admin_command(&mut host, 0, 0xe0, 0, &without_maximum),
        [0x90, 0]
    );
    drop(host);

    let mut host = reopen();
    let fcp = select(&mut host, 0);
    assert!(!fcp.windows(2).any(|field| field == [0x86, 2]));
    assert_eq!(
        host.transmit(&[0x80, 0xcb, 0, 0x80, 1, 0x5c, 0]),
        [0x5c, 0, 0x90, 0]
    );
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the generated VESTA-ADMIN-FILE-VIEW UPP"]
fn admin_view_ber_resize_restores_objects_on_abort_and_persists_on_commit() {
    let lab = std::env::var_os("VESTA_TEST_LAB").expect("run prepare-lab.py");
    let upp =
        std::fs::read(Path::new(&lab).join("smdpp-data/upp/VESTA-ADMIN-FILE-VIEW.der")).unwrap();
    let path = std::env::temp_dir().join(format!("vesta-admin-ber-{}.db", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Connection::open(&path).unwrap();
    insert_profile(&db, &upp, 2, true, &vesta_card::FIRST_ISDP_AID);
    drop(db);
    let mut host = Host::open(&path, None).unwrap();
    assert_eq!(host.power_on(), vesta_card::ATR);
    assert_eq!(
        host.transmit(&[1, 0xa4, 4, 12, 7, 0xf0, 0x56, 0x45, 0x53, 0x54, 1, 1]),
        [0x90, 0]
    );
    assert_eq!(host.transmit(&[0x81, 0x40, 0, 0]), [0x90, 0]);
    assert_eq!(host.transmit(&[0, 0xa4, 0, 12, 2, 0x2f, 0x34]), [0x90, 0]);
    assert_eq!(
        host.transmit(&[0x80, 0xdb, 0, 0x80, 2, 0x81, 1]),
        [0x63, 0xf1]
    );
    let maximum = [0x83, 2, 0x2f, 0x34, 0xa5, 3, 0x86, 1, 7];
    assert_eq!(
        file_admin_command(&mut host, 0x80, 0xd4, 1, &maximum),
        [0x69, 0x85]
    );
    assert_eq!(host.transmit(&[0x80, 0xdb, 0, 0, 1, 7]), [0x90, 0]);
    let mut resize = [
        0x81, 0x48, 0, 1, 9, 0x83, 2, 0x2f, 0x34, 0xa5, 3, 0x86, 1, 4,
    ];
    let read = [0x80, 0xcb, 0, 0x80, 1, 0x80, 0];
    assert_eq!(host.transmit(&resize), [0x90, 0]);
    assert_eq!(host.transmit(&read), [0x80, 3, 1, 2, 3, 0x90, 0]);
    assert_eq!(
        host.transmit(&[0x80, 0xcb, 0, 0x80, 1, 0x81, 0]),
        [0x81, 1, 7, 0x90, 0]
    );
    resize[3] = 0;
    assert_eq!(host.transmit(&resize), [0x90, 0]);
    assert_eq!(host.transmit(&read), [0x6a, 0x88]);
    drop(host);

    let mut host = Host::open(&path, None).unwrap();
    assert_eq!(host.power_on(), vesta_card::ATR);
    let fcp = host.transmit(&[0, 0xa4, 0, 4, 2, 0x2f, 0x34, 0]);
    assert!(fcp.windows(4).any(|field| field == [0x86, 2, 0, 4]));
    assert_eq!(host.transmit(&read), [0x6a, 0x88]);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the generated VESTA-TERMINATION UPP"]
fn applet_delete_adf_respects_sessions_and_restores_views_on_abort() {
    let lab = std::env::var_os("VESTA_TEST_LAB").expect("run prepare-lab.py");
    let upp = std::fs::read(Path::new(&lab).join("smdpp-data/upp/VESTA-TERMINATION.der")).unwrap();
    let path =
        std::env::temp_dir().join(format!("vesta-applet-delete-adf-{}.db", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Connection::open(&path).unwrap();
    insert_profile(&db, &upp, 2, true, &vesta_card::FIRST_ISDP_AID);
    drop(db);
    let reopen = || {
        let mut host = Host::open(&path, None).unwrap();
        assert_eq!(host.power_on(), vesta_card::ATR);
        host
    };
    let run = |host: &mut Host, apdu: &str, expected: &str| {
        assert_eq!(host.transmit(&hex(apdu)), hex(expected), "{apdu}");
    };
    let mut host = reopen();
    let adf = hex("8202782183027f408405f0766573748a01058b032f380181020001c606900100830101");
    run(&mut host, "0020000a083535353535353535", "9000");
    assert_eq!(file_admin_command(&mut host, 0, 0xe0, 0, &adf), hex("9000"));
    run(&mut host, "00a4040c05f076657374", "9000");
    run(&mut host, "00a4000c023f00", "9000");
    run(&mut host, "0070000001", "019000");
    let first = "01a4040c07f0564553540101";
    let second = "01a4040c07f0564553540102";
    let acquire = "8146000005f076657374";
    run(&mut host, second, "9000");
    run(&mut host, acquire, "9000");
    run(&mut host, first, "9000");
    run(&mut host, acquire, "9000");
    // Channel zero still has the named ADF active after selecting MF.
    run(&mut host, "81430002027fff", "6f03");
    run(&mut host, "00a4040c0ca0000000871002ff49ff0589", "9000");
    run(&mut host, "81430001027fff", "9000");
    run(&mut host, "81417fff", "9000");
    run(&mut host, second, "9000");
    run(&mut host, "81417fff", "9000");
    run(&mut host, "81430000027fff", "9000");
    run(&mut host, "81417fff", "6f03");
    run(&mut host, "00a4040c05f076657374", "6a82");
    drop(host);

    let mut host = reopen();
    run(&mut host, "0020000a083535353535353535", "9000");
    assert_eq!(file_admin_command(&mut host, 0, 0xe0, 0, &adf), hex("9000"));
    run(&mut host, "0070000001", "019000");
    for applet in [first, second] {
        run(&mut host, applet, "9000");
        run(&mut host, "81417fff", "6f03");
        run(&mut host, acquire, "9000");
        run(&mut host, "81417fff", "9000");
    }
    run(&mut host, "00a4040c05f076657374", "9000");
    run(&mut host, "00e60000", "9000");
    run(&mut host, "00a4040c0ca0000000871002ff49ff0589", "9000");
    run(&mut host, "81430002027fff", "9000");
    run(&mut host, "00a4040c05f076657374", "6a82");
    drop(host);
    std::fs::remove_file(path).unwrap();
}
