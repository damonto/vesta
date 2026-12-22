use super::*;

#[test]
fn tca_extended_tuak_checks_the_whole_mac_and_restores_sequence_numbers() {
    for (name, package, install, reopen) in [
        (
            "tuak-mac128",
            include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.4.5-v2.der").as_slice(),
            include_str!("../../../vesta-testkit/fixtures/tca/aka-5.apdus"),
            include_str!("../../../vesta-testkit/fixtures/tca/aka-5-reopen.apdus"),
        ),
        (
            "tuak-mac256",
            include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.4.7-v3.der").as_slice(),
            include_str!("../../../vesta-testkit/fixtures/tca/aka-7.apdus"),
            include_str!("../../../vesta-testkit/fixtures/tca/aka-7-reopen.apdus"),
        ),
    ] {
        let image = profile_image(package).unwrap();
        assert_eq!(aka::validate_profile(&image, 2), Ok(()));
        assert_eq!(
            aka::validate_profile(&image, 0),
            Err(aka::ValidationError::InvalidTestKey)
        );
        let path = database_with_upp(name, package, None);
        for (trace, uses) in [(install, 2), (reopen, 3)] {
            let mut host = Host::open(&path, None).unwrap();
            host.power_on();
            applet_trace(&mut host, trace);
            assert_eq!(
                host.db
                    .query_row("SELECT uses FROM aka_uses", [], |row| row.get::<_, u32>(0))
                    .unwrap(),
                uses
            );
        }
        std::fs::remove_file(path).unwrap();
    }
}

fn check_multiple_naa(naa: &str, capability: u8, traces: [&str; 2]) {
    let name = format!("multiple-{naa}");
    let package = format!("VESTA-{}.der", name.to_ascii_uppercase());
    let path = ota_database(&name, &package, None);
    for trace in traces {
        let mut host = Host::open(&path, None).unwrap();
        host.power_on();
        assert_ne!(host.card.uicc_capabilities()[2] & capability, 0);
        applet_trace(&mut host, trace);
        if matches!(naa, "usim" | "isim") {
            assert_eq!(
                host.db
                    .query_row("SELECT count(DISTINCT aid) FROM aka_sequence", [], |r| r
                        .get::<_, u8>(0))
                    .unwrap(),
                2
            );
        }
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the controlled multiple-USIM order from prepare-lab.py"]
fn multiple_usim_instances_survive_reopen() {
    check_multiple_naa(
        "usim",
        0x80,
        [
            include_str!("../../../vesta-testkit/fixtures/tca/multiple-usim.apdus"),
            include_str!("../../../vesta-testkit/fixtures/tca/multiple-usim-reopen.apdus"),
        ],
    );
}

#[test]
#[ignore = "requires the controlled multiple-ISIM order from prepare-lab.py"]
fn multiple_isim_instances_survive_reopen() {
    check_multiple_naa(
        "isim",
        0x40,
        [
            include_str!("../../../vesta-testkit/fixtures/tca/multiple-isim.apdus"),
            include_str!("../../../vesta-testkit/fixtures/tca/multiple-isim-reopen.apdus"),
        ],
    );
}

#[test]
#[ignore = "requires the controlled multiple-CSIM order from prepare-lab.py"]
fn multiple_csim_instances_survive_reopen() {
    check_multiple_naa(
        "csim",
        0x20,
        [
            include_str!("../../../vesta-testkit/fixtures/tca/multiple-csim.apdus"),
            include_str!("../../../vesta-testkit/fixtures/tca/multiple-csim-reopen.apdus"),
        ],
    );
}

#[test]
#[ignore = "requires the TS.48 UPP in VESTA_TS48_DER"]
fn csim_equipment_id_is_scoped_to_the_verified_application_and_survives_restart() {
    let package = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    let path = std::env::temp_dir().join(format!("vesta-csim-equipment-{}.db", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Connection::open(&path).unwrap();
    insert_profile(&db, &package, 2, true, &vesta_card::FIRST_ISDP_AID);
    drop(db);
    let mut host = Host::open(&path, None).unwrap();
    let csim = hex("00a4040c10a0000003431002f310ffff89020000ff");
    let esn = hex("80de0000081456341200ffffff01");
    let meid = hex("80de010008070102030405060701");
    host.power_on();
    assert_eq!(host.transmit(&csim), [0x90, 0]);
    assert_eq!(host.transmit(&hex("002800010830303030ffffffff")), [0x90, 0]);
    host.power_on();
    assert_eq!(host.transmit(&csim), [0x90, 0]);
    assert_eq!(host.transmit(&esn), [0x69, 0x82]);
    assert_eq!(host.transmit(&hex("002000010830303030ffffffff")), [0x90, 0]);
    assert_eq!(host.transmit(&hex("00a4000c026f38")), [0x90, 0]);
    host.set_protocol(vesta_ccid::Protocol::T1 {
        ifsc: 32,
        ifsd: 32,
        nad: 0,
    });
    assert_eq!(host.transmit(&esn[..esn.len() - 1]), [0x67, 0]);
    assert_eq!(
        host.transmit(&hex("80de0001070102030405060701")),
        [0x6a, 0x86]
    );
    assert_eq!(host.transmit(&esn), [0x11, 0x90, 0]);
    assert_eq!(host.transmit(&esn), [0x10, 0x90, 0]);
    assert_eq!(
        host.transmit(&hex("00b0000008")),
        hex("04563412000000009000")
    );
    assert_eq!(host.transmit(&meid), [0x31, 0x90, 0]);
    assert_eq!(host.transmit(&hex("00a4000c023f00")), [0x90, 0]);
    assert_eq!(host.transmit(&esn), [0x69, 0x85]);
    drop(host);
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    assert_eq!(host.transmit(&csim), [0x90, 0]);
    assert_eq!(host.transmit(&hex("002000010830303030ffffffff")), [0x90, 0]);
    // The T=0 TPDU omits Le, and the status is collected separately.
    assert_eq!(host.transmit(&meid[..meid.len() - 1]), [0x61, 1]);
    assert_eq!(host.transmit(&hex("80c0000001")), [0x30, 0x90, 0]);
    assert_eq!(
        host.transmit(&hex("80de010008040102030405060701")),
        [0x6a, 0x80]
    );
    assert_eq!(host.transmit(&hex("00a4000c026f38")), [0x90, 0]);
    assert_eq!(
        host.transmit(&hex("00b0000008")),
        hex("07010203040506079000")
    );
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the controlled CSIM-MMSS order from prepare-lab.py"]
fn csim_mmss_and_packet_parameters_share_one_durable_commit() {
    let path = ota_database("mmss-commit", "VESTA-CSIM-MMSS.der", None);
    let open = || {
        let mut host = Host::open(&path, None).unwrap();
        host.power_on();
        host.set_protocol(vesta_ccid::Protocol::T1 {
            ifsc: 32,
            ifsd: 32,
            nad: 0,
        });
        applet_trace(
            &mut host,
            "00a4040c10a0000003431002f310ffff89020000ff 9000\n0020000a083535353535353535 9000",
        );
        host
    };
    let start = "00a4000c026f35 9000\n00d600000100 9000";
    let stage = "805600060300010405 00000000009000\n\
        80560006070105000601000105 01000006039000\n\
        805600060a0108000000090100020105 01000000069000\n\
        805600060f020d0000000b01000201010107100005 020000000b9000\n\
        805600030306013002 06009000";
    let initial = "80540006040100000100 010001019000\n80540003010600 060100109000\n\
        80540006040200001200 0200090009010001010100019000\n\
        80540006040300001200 03000f000f0100010101030708020c003e009000";
    let committed = "80540006040100000100 010001049000\n80540003010600 060100309000\n\
        80540006040200001200 0200090009010002010100019000\n\
        80540006040300001200 03000b000b0100020101010710009000";
    let mut host = open();
    // EF.OTA advertises MMSS and 3GPD. Permit six SIP indexes and set active index 1.
    applet_trace(
        &mut host,
        "00a4000c026f36 9000\n00d6000005020b010603 9000\n\
        00a4000c026f4a 9000\n00d600000160 9000\n00a4000c026f4e 9000\n00d600000110 9000",
    );
    applet_trace(&mut host, start);
    applet_trace(&mut host, initial);
    applet_trace(&mut host, stage);
    // Abort the later CSIM file write after the three TELECOM files.
    host.db
        .execute_batch(
            "CREATE TEMP TRIGGER fail_packet_update BEFORE INSERT ON profile_files
         WHEN NEW.fid=0x6f4e BEGIN SELECT RAISE(ABORT,'interrupted'); END",
        )
        .unwrap();
    applet_trace(&mut host, "80cc000001 6581");
    drop(host);
    let mut host = open();
    applet_trace(&mut host, start);
    applet_trace(&mut host, initial);
    applet_trace(&mut host, stage);
    applet_trace(&mut host, "80cc000001 009000");
    drop(host);
    let mut host = open();
    applet_trace(&mut host, start);
    applet_trace(&mut host, committed);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the TS.48 order from prepare-lab.py"]
fn csim_spc_and_status_commit_together_and_survive_reopen() {
    check_csim_atomic_commit(
        "csim-spc-commit",
        "VESTA.der",
        include_str!("../../../vesta-testkit/fixtures/tca/csim-spc-set.apdus"),
        include_str!("../../../vesta-testkit/fixtures/tca/csim-spc-clear.apdus"),
        0x6f46,
    );
}

#[test]
#[ignore = "requires the TS.48 order from prepare-lab.py"]
fn csim_radio_nam_and_imsi_t_commit_together_and_survive_reopen() {
    check_csim_atomic_commit(
        "csim-radio-nam-commit",
        "VESTA.der",
        include_str!("../../../vesta-testkit/fixtures/tca/csim-nam-set.apdus"),
        include_str!("../../../vesta-testkit/fixtures/tca/csim-nam-clear.apdus"),
        0x6f55,
    );
}

#[test]
#[ignore = "requires the TS.48 order from prepare-lab.py"]
fn csim_system_tags_share_the_nam_commit_and_survive_reopen() {
    check_csim_atomic_commit(
        "csim-system-tag-commit",
        "VESTA.der",
        include_str!("../../../vesta-testkit/fixtures/tca/csim-system-tag-set.apdus"),
        include_str!("../../../vesta-testkit/fixtures/tca/csim-system-tag-reopen.apdus"),
        0x6f70,
    );
}

#[test]
#[ignore = "requires the TS.48 order from prepare-lab.py"]
fn csim_mms_and_directory_number_commit_together_and_survive_reopen() {
    check_csim_atomic_commit(
        "csim-mms-commit",
        "VESTA.der",
        include_str!("../../../vesta-testkit/fixtures/tca/csim-mms-set.apdus"),
        include_str!("../../../vesta-testkit/fixtures/tca/csim-mms-reopen.apdus"),
        0x6f44,
    );
}

#[test]
#[ignore = "requires the controlled CSIM-PUZL order from prepare-lab.py"]
fn csim_user_zone_flags_share_a_durable_commit_and_preserve_zone_records() {
    check_csim_atomic_commit(
        "csim-puzl-commit",
        "VESTA-CSIM-PUZL.der",
        include_str!("../../../vesta-testkit/fixtures/tca/csim-puzl-set.apdus"),
        include_str!("../../../vesta-testkit/fixtures/tca/csim-puzl-reopen.apdus"),
        0x6f53,
    );
}

fn check_csim_atomic_commit(
    name: &str,
    package: &str,
    set: &str,
    clear: &str,
    interrupted_fid: u16,
) {
    let path = ota_database(name, package, None);
    let open = || {
        let mut host = Host::open(&path, None).unwrap();
        host.power_on();
        host.set_protocol(vesta_ccid::Protocol::T1 {
            ifsc: 32,
            ifsd: 32,
            nad: 0,
        });
        host
    };
    let mut host = open();
    applet_trace(&mut host, set.split_once("80CC000001 ").unwrap().0);
    host.db
        .execute_batch(&format!(
            "CREATE TEMP TABLE before_commit AS SELECT * FROM profile_files;
             CREATE TEMP TRIGGER interrupt_commit BEFORE INSERT ON profile_files
             WHEN NEW.fid={interrupted_fid} BEGIN SELECT RAISE(ABORT,'interrupted'); END"
        ))
        .unwrap();
    applet_trace(&mut host, "80CC000001 6581");
    let unchanged: bool = host
        .db
        .query_row(
            "SELECT NOT EXISTS (SELECT * FROM profile_files EXCEPT SELECT * FROM before_commit)
         AND NOT EXISTS (SELECT * FROM before_commit EXCEPT SELECT * FROM profile_files)",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(
        unchanged,
        "an interrupted CSIM COMMIT changed persistent EF contents"
    );
    drop(host);
    let mut host = open();
    applet_trace(&mut host, set);
    drop(host);
    let mut host = open();
    applet_trace(&mut host, clear);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

fn add_csim_file_alias(package: &mut Vec<u8>, fid: u16, target: u16, arr: u8) {
    use crate::der::{take, wrap};

    // A GFM directory entry with its own CSIM ARR and the target EF's contents.
    let [fh, fl] = fid.to_be_bytes();
    let [th, tl] = target.to_be_bytes();
    let alias_fcp = wrap(
        0x62,
        &[
            0x82, 2, 0x41, 0x21, 0x83, 2, fh, fl, 0x8b, 3, 0x6f, 0x06, arr, 0xc7, 4, 0x7f, 0xc0,
            th, tl,
        ],
    );
    let operations = [wrap(0x80, &hex("7fc0")), alias_fcp].concat();
    let alias = wrap(
        0xa1,
        &[
            wrap(0xa0, &hex("800081012a")),
            wrap(0xa1, &wrap(0x30, &operations)),
        ]
        .concat(),
    );
    let mut remaining = package.as_slice();
    let end_offset = loop {
        let offset = package.len() - remaining.len();
        if take(&mut remaining).unwrap().tag == 0xaa {
            break offset;
        }
    };
    package.splice(end_offset..end_offset, alias);
}

#[test]
#[ignore = "requires the TS.48 UPP in VESTA_TS48_DER"]
fn csim_user_zone_and_system_tag_reject_writing_one_linked_ef() {
    let mut package = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    add_csim_file_alias(&mut package, 0x6f53, 0x6f70, 5);
    let path = database_with_upp("csim-puzl-link", &package, None);
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    host.set_protocol(vesta_ccid::Protocol::T1 {
        ifsc: 32,
        ifsd: 32,
        nad: 0,
    });
    applet_trace(
        &mut host,
        "00a4040c10a0000003431002f310ffff89020000ff 9000
0020000a083535353535353535 9000
00a4000c026f35 9000
00d600000100 9000
00a4000c026f36 9000
00d60000050205020901 9000
00a4000c026f53 9000
00d600000700000200000000 9000
80560002070405123402351205 0400009000
8056000505000300014105 00000000009000
80cc000001 019000
00b0000007 000002000000009000
00a4000c026f70 9000
00b0000007 000002000000009000",
    );
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the TS.48 UPP in VESTA_TS48_DER"]
fn csim_nam_lock_masks_terminal_writes_and_survives_reopen() {
    let mut package = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    // Start with both card-maintained lock bits set. TS.48 provisions them cleared.
    let initial = hex("83026f358b036f060c8800a503c00140830100");
    let mut matches = package
        .windows(initial.len())
        .enumerate()
        .filter(|(_, data)| *data == initial);
    let (offset, _) = matches.next().unwrap();
    assert!(matches.next().is_none());
    package[offset + initial.len() - 1] = 3;
    add_csim_file_alias(&mut package, 0x6ffe, 0x6f35, 12);
    let path = std::env::temp_dir().join(format!("vesta-csim-namlock-{}.db", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Connection::open(&path).unwrap();
    insert_profile(&db, &package, 2, true, &vesta_card::FIRST_ISDP_AID);
    drop(db);
    let select = |host: &mut Host| {
        host.power_on();
        assert_eq!(
            host.transmit(&hex("00a4040c10a0000003431002f310ffff89020000ff")),
            [0x90, 0]
        );
        assert_eq!(host.transmit(&hex("00a4000c026f35")), [0x90, 0]);
    };
    let mut host = Host::open(&path, None).unwrap();
    select(&mut host);
    assert_eq!(host.transmit(&hex("00b0000001")), [3, 0x90, 0]);
    let write = |host: &mut Host, value: u8, expected: u8| {
        assert_eq!(host.transmit(&[0, 0xd6, 0, 0, 1, value]), [0x90, 0]);
        assert_eq!(host.transmit(&hex("00b0000001")), [expected, 0x90, 0]);
    };
    write(&mut host, 0x44, 0x47);
    assert_eq!(host.transmit(&hex("00a4000c026ffe")), [0x90, 0]);
    write(&mut host, 0x83, 0x82);
    drop(host);
    let mut host = Host::open(&path, None).unwrap();
    select(&mut host);
    assert_eq!(host.transmit(&hex("00b0000001")), [0x82, 0x90, 0]);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the native DF.GSM order from prepare-lab.py"]
fn classic_file_update_reports_storage_failure_and_rolls_back() {
    let path = ota_database("classic-write-failure", "VESTA-NATIVE-SIM.der", None);
    let select_language = |host: &mut Host| {
        assert_eq!(host.power_on(), vesta_card::ATR);
        assert_eq!(
            host.transmit(&[0xa0, 0xa4, 0, 0, 2, 0x7f, 0x20]),
            [0x9f, 22]
        );
        assert_eq!(host.transmit(&[0xa0, 0xa4, 0, 0, 2, 0x6f, 5]), [0x9f, 15]);
    };
    let read = [0xa0, 0xb0, 0, 0, 1];
    let mut host = Host::open(&path, None).unwrap();
    select_language(&mut host);
    let original = host.transmit(&read);
    assert_eq!(original, [1, 0x90, 0]);
    host.db
        .execute_batch(
            "CREATE TEMP TRIGGER reject_language BEFORE INSERT ON profile_files
         WHEN NEW.fid=0x6f05 BEGIN SELECT RAISE(ABORT,'interrupted'); END",
        )
        .unwrap();
    assert_eq!(host.transmit(&[0xa0, 0xd6, 0, 0, 1, 2]), [0x92, 0x40]);
    drop(host);
    let mut host = Host::open(&path, None).unwrap();
    select_language(&mut host);
    assert_eq!(host.transmit(&read), original);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the generated native DF.GSM order"]
fn same_naa_aids_keep_files_separate_across_profile_switch_and_reopen() {
    let package = lab_package("VESTA-NATIVE-SIM.der");
    let path = database_with_upp("naa-iccid-scope", &package, None);
    let second_isdp = vesta_card::isdp_aid(0x11).unwrap();
    let db = Connection::open(&path).unwrap();
    insert_profile(
        &db,
        &with_iccid_suffix(&package, 0x58),
        0,
        false,
        &second_isdp,
    );
    drop(db);

    let image = profile_image(&package).unwrap();
    let applications = [
        (vesta_profile::IMSI_USIM_PREFIX, 0x6fad_u16),
        (vesta_profile::ISIM_PREFIX, 0x6fad),
        (&[0xa0, 0, 0, 3, 0x43, 0x10, 2], 0x6f43),
    ];
    let files = |host: &mut Host, replacement: Option<u8>| {
        let mut values = Vec::new();
        for (prefix, fid) in applications {
            let aid = image
                .application_aids()
                .find(|a| a.starts_with(prefix))
                .unwrap();
            let mut select = vec![0, 0xa4, 4, 12, aid.len() as u8];
            select.extend(aid);
            assert_eq!(host.transmit(&select), [0x90, 0]);
            assert_eq!(host.transmit(&hex("0020000a083535353535353535")), [0x90, 0]);
            let [hi, lo] = fid.to_be_bytes();
            assert_eq!(host.transmit(&[0, 0xa4, 0, 12, 2, hi, lo]), [0x90, 0]);
            let reply = host.transmit(&[0, 0xb0, 0, 0, 1]);
            assert_eq!(reply.len(), 3);
            assert_eq!(&reply[1..], &[0x90, 0]);
            values.push(reply[0]);
            if let Some(value) = replacement {
                assert_eq!(host.transmit(&[0, 0xd6, 0, 0, 1, value]), [0x90, 0]);
            }
        }
        open_isdr(host);
        assert_eq!(host.transmit(&hex("a0a40000027f20")), [0x9f, 22]);
        assert_eq!(host.transmit(&hex("a0a40000026f05")), [0x9f, 15]);
        let reply = host.transmit(&hex("a0b0000001"));
        assert_eq!(&reply[1..], &[0x90, 0]);
        values.push(reply[0]);
        if let Some(value) = replacement {
            assert_eq!(host.transmit(&[0xa0, 0xd6, 0, 0, 1, value]), [0x90, 0]);
        }
        values
    };
    let mut host = Host::open(&path, None).unwrap();
    open_isdr(&mut host);
    let original = files(&mut host, Some(2));
    assert_eq!(files(&mut host, None), [2; 4]);
    assert_eq!(
        switch(&mut host, 0xbf31, &second_isdp, false),
        hex("bf31038001009000")
    );
    drop(host);

    let mut host = Host::open(&path, None).unwrap();
    open_isdr(&mut host);
    assert_eq!(files(&mut host, None), original);
    files(&mut host, Some(1));
    assert_eq!(
        switch(&mut host, 0xbf31, &vesta_card::FIRST_ISDP_AID, false),
        hex("bf31038001009000")
    );
    drop(host);

    let mut host = Host::open(&path, None).unwrap();
    open_isdr(&mut host);
    assert_eq!(files(&mut host, None), [2; 4]);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the two generated multiple-NAA public vector orders"]
fn identical_naa_vectors_are_independent_across_profiles_after_reopen() {
    for (order, trace) in [
        (
            "VESTA-MULTIPLE-USIM.der",
            include_str!("../../../vesta-testkit/fixtures/tca/multiple-usim.apdus"),
        ),
        (
            "VESTA-MULTIPLE-ISIM.der",
            include_str!("../../../vesta-testkit/fixtures/tca/multiple-isim.apdus"),
        ),
    ] {
        let package = lab_package(order);
        let path = database_with_upp("naa-vector-scope", &package, None);
        let second_isdp = vesta_card::isdp_aid(0x11).unwrap();
        let db = Connection::open(&path).unwrap();
        insert_profile(
            &db,
            &with_iccid_suffix(&package, 0x58),
            2,
            false,
            &second_isdp,
        );
        drop(db);
        let mut first = Host::open(&path, None).unwrap();
        first.power_on();
        applet_trace(&mut first, trace);
        open_isdr(&mut first);
        assert_eq!(
            switch(&mut first, 0xbf31, &second_isdp, false),
            hex("bf31038001009000")
        );
        drop(first);
        let mut second = Host::open(&path, None).unwrap();
        second.power_on();
        applet_trace(&mut second, trace);
        let counts: (u8, u8, u8) = second
            .db
            .query_row(
                "SELECT count(DISTINCT iccid), count(DISTINCT aid), count(*) FROM aka_sequence",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(counts, (2, 2, 4));
        drop(second);
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
#[ignore = "requires TS.48-derived CSIM subscriptions from prepare-lab.py"]
fn csim_pin2_can_be_disabled_and_enabled_after_reopen() {
    for order in [
        "VESTA-NATIVE-SIM.der",
        "VESTA-SUCI.der",
        "VESTA-FILE-EVENT.der",
    ] {
        let path = ota_database("csim-pin2", order, None);
        let csim = hex("00a4040c10a0000003431002f310ffff89020000ff");
        let usim = hex("00a4040c0ca0000000871002ff49ff0589");
        let disable = hex("002600810839393939ffffffff");
        let mut host = Host::open(&path, None).unwrap();
        host.power_on();
        assert_eq!(host.transmit(&usim), [0x90, 0]);
        assert_eq!(host.transmit(&disable), [0x69, 0x85]);
        assert_eq!(host.transmit(&csim), [0x90, 0]);
        assert_eq!(host.transmit(&disable), [0x90, 0], "{order}");
        drop(host);
        let mut host = Host::open(&path, None).unwrap();
        host.power_on();
        assert_eq!(host.transmit(&csim), [0x90, 0]);
        assert_eq!(host.transmit(&disable), [0x69, 0x85]);
        assert_eq!(host.transmit(&hex("002800810839393939ffffffff")), [0x90, 0]);
        assert_eq!(host.transmit(&hex("002000810839393939ffffffff")), [0x90, 0]);
        drop(host);
        std::fs::remove_file(path).unwrap();
    }
}
