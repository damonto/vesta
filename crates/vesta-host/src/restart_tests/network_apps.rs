use super::*;

#[test]
fn repeated_pe_labels_keep_deferred_personalization_error_offsets() {
    let package = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.4.1-v3.der");
    for tag in [0xa2, 0xa4] {
        let mut image = profile_image(package).unwrap();
        let index = image
            .provisioning
            .iter()
            .position(|p| p.tag == tag)
            .unwrap();
        let offset = image.provisioning[index].personalization_offset();
        assert!(index > 0);
        let label = image.provisioning[0].identification;
        let record = &mut image.provisioning[index];
        record.identification = label;
        // An invalid deferred payload must identify this record, not the
        // earlier record with the same diagnostic label.
        record.encoded_fields = vec![0xff];
        let status = if tag == 0xa2 {
            vesta_card::Card::initial_pin_state(&image).unwrap_err()
        } else {
            match aka::validate_profile(&image, 2).unwrap_err() {
                aka::ValidationError::Interpreter(status) => status,
                error => panic!("unexpected validation failure: {error:?}"),
            }
        };
        assert_eq!(status.identification, Some(label));
        assert_eq!(status.offset, Some(offset));
        assert_eq!(image.locate_personalization(status), status);
        assert_eq!(status.locate_personalization(package), status);
        let precise = vesta_profile::PeStatus {
            offset: Some(offset + 1),
            ..status
        };
        assert_eq!(image.locate_personalization(precise), precise);
        assert_eq!(precise.locate_personalization(package), precise);
    }
}

#[test]
fn tca_csim_original_packages_authenticate_after_reopen() {
    let fixtures =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../vesta-testkit/fixtures/tca");
    for version in [2, 3] {
        for case in [13, 14, 15, 20] {
            let name = format!("8.2.4.{case}-v{version}");
            let package = std::fs::read(fixtures.join(format!("{name}.der"))).unwrap();
            let trace =
                std::fs::read_to_string(fixtures.join(format!("aka-{case}.apdus"))).unwrap();
            // Use the published packages byte for byte, including repeated PE
            // diagnostic labels in v3. No unique-ID control replaces the input.
            let path = database_with_upp(&name, &package, None);
            for _ in 0..2 {
                let mut host = Host::open(&path, None).unwrap();
                host.power_on();
                applet_trace(&mut host, &trace);
            }
            std::fs::remove_file(path).unwrap();
        }
    }
}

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

pub(crate) fn issuer_directory() -> std::path::PathBuf {
    let lab = std::path::PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
    let mut random = [0; 8];
    platform_entropy(&mut random).unwrap();
    let dir =
        std::env::temp_dir().join(format!("vesta-issuer-{:016x}", u64::from_ne_bytes(random)));
    crate::private_fs::create_private_directory(&dir).unwrap();
    for file in [
        "ci.der",
        "eum.der",
        "euicc.der",
        "euicc-key.pem",
        "dpauth.der",
        "dppb.der",
    ] {
        std::fs::copy(lab.join("identity").join(file), dir.join(file)).unwrap();
    }
    let path = dir.join("card.db");
    init(
        &path,
        parse_eid("89049032123451234512345678901235").unwrap(),
    )
    .unwrap();
    dir
}

fn issuer_card(package: &[u8]) -> std::path::PathBuf {
    let dir = issuer_directory();
    let db = Connection::open(dir.join("card.db")).unwrap();
    insert_profile(&db, package, 2, true, &vesta_card::FIRST_ISDP_AID);
    bind_download_signers(&db, (&dir, "localhost"));
    drop(db);

    dir
}

#[test]
#[ignore = "requires the SGP.26 identity and VESTA-ISIM-DIGEST order from prepare-lab.py"]
fn isim_digest_uses_issuer_credentials_on_each_open() {
    let dir = issuer_card(&lab_package("VESTA-ISIM-DIGEST.der"));
    let identity = (dir.as_path(), "localhost");
    let path = dir.join("card.db");
    let file = dir.join("isim-digest.tsv");
    let mut request = hex("008800823f");
    request.extend(b"\x12testrealm@host.com\x22dcd98b7102dd2f0e8b11d0f600bfb0c093\x080a4f113b\x00");
    let mut wrong_realm = request.clone();
    wrong_realm[6] = b'X';
    let mut expected = vec![0xdb, 32];
    expected.extend(b"8e3825c57e897f5a0dec6c2d4e5059d0");
    expected.extend(hex("105edb191b66dce1584c16cb7e7346fcee9000"));
    let check = |result: &[u8]| {
        let mut host = Host::open(&path, Some(identity)).unwrap();
        host.power_on();
        assert_eq!(
            host.transmit(&hex("00a4040c0ca0000000871004ff49ff0589")),
            [0x90, 0]
        );
        assert_eq!(host.transmit(&wrong_realm), [0x98, 0x64]);
        assert_eq!(host.transmit(&request), result);
    };
    check(&[0x98, 0x64]);
    std::fs::write(&file, "89000123456789012341\ta0000000871004ff49ff0589\ttestrealm@host.com\tGET\t/dir/index.html\t939e7578ed9e3c518a452acee763bce9\n").unwrap();
    check(&expected);
    check(&expected);
    std::fs::write(&file, "invalid").unwrap();
    assert!(Host::open(&path, Some(identity)).is_err());
    std::fs::remove_file(file).unwrap();
    check(&[0x98, 0x64]);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
#[ignore = "requires the SGP.26 identity and VESTA-NATIVE-BDN order from prepare-lab.py"]
fn bdn_uses_issuer_comparison_on_each_open() {
    // Set TEL/EF.CMI record 1 to issuer method 42 for the +12 BDN record.
    let mut package = lab_package("VESTA-NATIVE-BDN.der");
    let cmi = hex("83026f588b032f750580010188008101ff");
    let pos = package.windows(cmi.len()).position(|w| w == cmi).unwrap();
    package[pos + cmi.len() - 1] = 0x42;
    let dir = issuer_card(&package);
    let identity = (dir.as_path(), "localhost");
    let path = dir.join("card.db");
    let file = dir.join("bdn.tsv");
    let check = |call_reply, ss_reply| {
        let mut host = Host::open(&path, Some(identity)).unwrap();
        host.power_on();
        let mut call = hex("a0c2000014d4128202828186039121f3130700f11000010002");
        for (item, reply) in [(0x86, call_reply), (0x89, ss_reply)] {
            call[11] = item;
            assert_eq!(host.transmit(&call), reply);
            if reply == [0x9f, 2] {
                assert_eq!(host.transmit(&hex("a0c0000002")), [1, 0, 0x90, 0]);
            }
        }
    };
    let allowed = [0x90, 0];
    let barred = [0x9f, 2];
    check([0x6f, 0], [0x6f, 0]);
    std::fs::write(&file, "89000123456789012341\tgsm\t42\tprefix\texact\n").unwrap();
    check(barred, allowed);
    check(barred, allowed);
    std::fs::write(&file, "89000123456789012341\tgsm\t42\texact\tprefix\n").unwrap();
    check(allowed, barred);
    std::fs::write(&file, "invalid").unwrap();
    assert!(Host::open(&path, Some(identity)).is_err());
    std::fs::remove_dir_all(dir).unwrap();
}

pub(crate) fn eap_package(method: u8) -> Vec<u8> {
    // Extend the public TS.48 USIM's EF.DIR record and add a DF.EAP template.
    let upp = lab_package("VESTA.der");
    let mut elements = upp.as_slice();
    let mut package = Vec::new();
    while !elements.is_empty() {
        let pe = der::take(&mut elements).unwrap();
        match pe.tag {
            0xb0 => {
                let mut fields = pe.value;
                while fields.first() != Some(&0xa5) {
                    der::take(&mut fields).unwrap();
                }
                let mut mf = pe.value[..pe.value.len() - fields.len()].to_vec();
                let mut dir = der::next(&mut fields, 0xa5).unwrap().value;
                let mut file = der::next(&mut dir, 0xa1).unwrap().raw.to_vec();
                let record = der::next(&mut dir, 0x83).unwrap().value;
                assert_eq!(record, hex("61144f0ca0000000871002ff49ff058950045553494d"));
                assert_eq!(der::next(&mut dir, 0x82).unwrap().value, [11]);
                file.extend(hex("831e611c4f0ca0000000871002ff49ff0589730ca00a8001"));
                file.push(method);
                file.extend(hex("81026d34820145820103"));
                file.extend(dir);
                mf.extend(der::wrap(0xa5, &file));
                mf.extend(fields);
                package.extend(der::wrap(0xb0, &mf));
            }
            0xb8 => {
                let mut eap = hex("a005800081011e810667810f01020ca209a10783026d34c60101a400");
                eap.extend(hex("a705a103800114"));
                package.extend(der::wrap(0xbb, &eap));
                package.extend(pe.raw);
            }
            _ => package.extend(pe.raw),
        }
    }
    package
}

#[test]
#[ignore = "requires the SGP.26 identity and VESTA.der from prepare-lab.py"]
fn eap_md5_status_follows_issuer_session_and_resets_on_application_selection() {
    let package = eap_package(4);
    let dir = issuer_card(&package);
    let path = dir.join("card.db");
    let file = dir.join("eap-md5.tsv");
    let open = || {
        let mut host = Host::open(&path, Some((&dir, "localhost"))).unwrap();
        host.power_on();
        host
    };
    let select = |host: &mut Host| {
        for cmd in [
            "00a4040c0ca0000000871002ff49ff0589",
            "00a4000c026d34",
            "00a4000c024f02",
        ] {
            assert_eq!(host.transmit(&hex(cmd)), [0x90, 0], "{cmd}");
        }
        assert_eq!(host.transmit(&hex("00b0000001")), [0, 0x90, 0]);
    };
    let identify = hex("0088000005012a00050100");
    let challenge = hex("0088000016012b00160410000102030405060708090a0b0c0d0e0f00");
    let success = hex("0088000004032b000400");
    let mut host = open();
    select(&mut host);
    assert_eq!(host.transmit(&identify), [0x6a, 0x81]);
    drop(host);
    std::fs::write(
        &file,
        "89000123456789012341\ta0000000871002ff49ff0589\t6d34\t00\tlab@example.org\t736563726574\n",
    )
    .unwrap();
    let mut host = open();
    select(&mut host);
    assert_eq!(
        host.transmit(&identify),
        b"\x02\x2a\x00\x14\x01lab@example.org\x90\x00"
    );
    assert_eq!(host.transmit(&hex("00b0000001")), [1, 0x90, 0]);
    assert_eq!(host.transmit(&hex("0088000004032a000400")), [0x62, 0]);
    let mut response = hex("022b002504108da5f75b07cc04d8d31ef325d97bfc71");
    response.extend(b"lab@example.org\x90\x00");
    assert_eq!(host.transmit(&challenge), response);
    assert_eq!(host.transmit(&challenge), response);
    let mut conflicting = challenge.clone();
    conflicting[11] ^= 1;
    assert_eq!(host.transmit(&conflicting), [0x62, 0]);
    assert_eq!(host.transmit(&hex("0088000004032a000400")), [0x62, 0]);
    assert_eq!(host.transmit(&success), [0x90, 0]);
    assert_eq!(host.transmit(&hex("00b0000001")), [2, 0x90, 0]);
    assert_eq!(host.transmit(&hex("00a4000c024f20")), [0x90, 0]);
    assert_eq!(
        host.transmit(&hex("00b0000011")),
        b"\x00\x0flab@example.org\x90\x00"
    );
    select(&mut host);
    assert_eq!(host.transmit(&success), [0x62, 0]);
    assert_eq!(host.transmit(&challenge), response);
    assert_eq!(host.transmit(&hex("0088000004042b000400")), [0x98, 0x62]);
    assert_eq!(host.transmit(&hex("00b0000001")), [3, 0x90, 0]);
    drop(host);
    let mut host = open();
    select(&mut host);
    assert_eq!(host.transmit(&success), [0x62, 0]);
    // TS 102 310 §6.1.1. Reuse the same method through the odd INS.
    let mut framed = hex("00898000185316");
    framed.extend(&challenge[5..27]);
    assert_eq!(host.transmit(&framed), [0x62, 0xf3]);
    let mut wrapped = hex("5325");
    wrapped.extend(response);
    assert_eq!(host.transmit(&hex("0089a00027")), wrapped);
    assert_eq!(host.transmit(&hex("0089600027")), wrapped);
    assert_eq!(host.transmit(&hex("00898000065304032b0004")), [0x62, 0xf3]);
    assert_eq!(host.transmit(&hex("0089a00000")), [0x90, 0]);
    assert_eq!(host.transmit(&hex("00b0000001")), [2, 0x90, 0]);

    // RFC 3748 §5.7. IETF expanded types select the same client and
    // carry the same MD5 value. The vendor namespace remains separate.
    select(&mut host);
    for ignored in [
        "008800000b012a000bfe00000000000000",
        "008800000c012a000cfe0000010000000100",
        "008800000c012a000cfe0000000000010100",
    ] {
        assert_eq!(host.transmit(&hex(ignored)), [0x62, 0]);
    }
    assert_eq!(host.transmit(&hex("00b0000001")), [0, 0x90, 0]);
    let mut expanded_identity = hex("022a001bfe00000000000001");
    expanded_identity.extend(b"lab@example.org");
    let identity_request = hex("008800000c012a000cfe0000000000000100");
    assert_eq!(
        host.transmit(&identity_request),
        [expanded_identity.as_slice(), &[0x90, 0]].concat()
    );
    select(&mut host);
    let mut external = hex("008800001b");
    external.extend(expanded_identity);
    external.push(0);
    assert_eq!(host.transmit(&external), [0x90, 0]);
    let expanded = hex("008800001d012b001dfe0000000000000410000102030405060708090a0b0c0d0e0f00");
    let mut reply = hex("022b002cfe00000000000004108da5f75b07cc04d8d31ef325d97bfc71");
    reply.extend(b"lab@example.org\x90\x00");
    assert_eq!(host.transmit(&expanded), reply);
    assert_eq!(host.transmit(&expanded), reply);
    assert_eq!(
        host.transmit(&hex("008800000c012c000cfe0000000000000200")),
        hex("022c000cfe000000000000029000")
    );
    assert_eq!(host.transmit(&hex("0088000004032c000400")), [0x90, 0]);
    assert_eq!(host.transmit(&hex("00b0000001")), [2, 0x90, 0]);
    assert_eq!(host.transmit(&hex("00a4000c024f20")), [0x90, 0]);
    assert_eq!(
        host.transmit(&hex("00b0000011")),
        b"\x00\x0flab@example.org\x90\x00"
    );
    drop(host);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
#[ignore = "requires the SGP.26 identity and VESTA.der from prepare-lab.py"]
fn eap_sim_linux_uses_profile_triplets_and_discards_failed_sessions_on_reopen() {
    let dir = issuer_card(&eap_package(18));
    std::fs::write(
        dir.join("eap-sim.tsv"),
        "89000123456789012341\ta0000000871002ff49ff0589\t6d34\t81\t1244070100000001@example.org\n",
    )
    .unwrap();
    let start = hex("008800811001010010120a00000f0200020001000000");
    let mut previous = Vec::new();
    for _ in 0..2 {
        let mut host = Host::open(&dir.join("card.db"), Some((&dir, "localhost"))).unwrap();
        host.power_on();
        for cmd in [
            "00a4040c0ca0000000871002ff49ff0589",
            "00a4000c026d34",
            "00a4000c024f02",
        ] {
            assert_eq!(host.transmit(&hex(cmd)), [0x90, 0]);
        }
        assert_eq!(host.transmit(&hex("00b0000001")), [0, 0x90, 0]);
        assert_eq!(host.transmit(&hex("0088008205010000050100")), [0x6a, 0x81]);
        assert_eq!(
            host.transmit(&hex("0088008105010000050100")),
            b"\x02\x00\x00\x21\x011244070100000001@example.org\x90\x00"
        );
        let reply = host.transmit(&start);
        assert_eq!(&reply[..12], hex("02010020120a000007050000"));
        assert_eq!(&reply[28..], hex("100100019000"));
        assert_ne!(reply, previous);
        assert_eq!(host.transmit(&start), reply);
        previous = reply;
        // Real GSM authentication must complete for both RANDs before AT_MAC verification.
        let mut challenge = hex("008800814001020040120b000001090000");
        challenge.extend(0u8..32);
        challenge.extend(hex("0b050000"));
        challenge.extend([0; 17]);
        assert_eq!(
            host.transmit(&challenge),
            hex("0202000c120e0000160100009000")
        );
        assert_eq!(host.transmit(&hex("00880081040302000400")), [0x62, 0]);
        assert_eq!(host.transmit(&hex("00880081040402000400")), [0x98, 0x62]);
        assert_eq!(host.transmit(&hex("00b0000001")), [3, 0x90, 0]);
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
#[ignore = "requires the SGP.26 identity and TS.48 USIM from prepare-lab.py"]
fn eap_sim_reauth_state_is_bound_to_the_subscription_and_transaction() {
    use vesta_card::{EapSimReauth, EapSimState, NetworkBackend};

    let dir = issuer_card(&eap_package(18));
    let db = dir.join("card.db");
    let identity = dir.join("eap-sim.tsv");
    let binding = "89000123456789012341\ta0000000871002ff49ff0589\t6d34\t81\t";
    let bind = |name| std::fs::write(&identity, format!("{binding}{name}\n")).unwrap();
    bind("1244070100000001@example.org");
    let aid = hex("a0000000871002ff49ff0589");
    let expected = EapSimState {
        pseudonym: Some(b"alias".to_vec()),
        reauth: Some(EapSimReauth {
            identity: b"next@example.org".to_vec(),
            mk: [0x45; 20],
            counter: 7,
        }),
    };
    let open = || Host::open(&db, Some((&dir, "localhost"))).unwrap();
    let read = |host: &mut Host| {
        host.card_transaction(|card, h| h.eap_sim_state(&card.profiles()[0], &aid, 0x6d34, 0x81))
            .unwrap()
            .unwrap()
    };
    let write = |host: &mut Host, state: &EapSimState| {
        host.card_transaction(|card, h| {
            h.save_eap_sim_state(&card.profiles()[0], &aid, 0x6d34, 0x81, state)
        })
    };
    write(&mut open(), &expected).unwrap().unwrap();
    let mut host = open();
    assert!(read(&mut host) == expected);
    host.db.execute_batch(
        "CREATE TEMP TRIGGER skip_identity BEFORE UPDATE ON eap_sim_state BEGIN SELECT RAISE(IGNORE); END;"
    ).unwrap();
    assert!(write(&mut host, &EapSimState::default()).is_err());
    drop(host);
    assert!(read(&mut open()) == expected);
    bind("1244070100000002@example.org");
    assert!(read(&mut open()) == EapSimState::default());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
#[ignore = "requires the SGP.26 identity and VESTA.der from prepare-lab.py"]
fn mandatory_eap_aka_uses_the_usim_with_generic_files_after_restart() {
    let aid = hex("a0000000871002ff49ff0589");
    let package = eap_package(23);
    let image = profile_image(&package).unwrap();
    let usim = image.adf(&aid).unwrap();
    let identity = image.eap_aka_identity(&aid).unwrap();
    // Use the public TS.48 subscription and put the same files under
    // the advertised DF using Generic File Management instead of PE-EAP.
    let build = |fid: u16, status: u8| {
        let mut upp = Vec::new();
        let mut elements = package.as_slice();
        while !elements.is_empty() {
            let pe = der::take(&mut elements).unwrap();
            if pe.tag != 0xbb {
                upp.extend(pe.raw);
                continue;
            }
            let mut ops = der::wrap(0x80, &usim.path);
            let mut df = hex("820278218302");
            df.extend(fid.to_be_bytes());
            df.extend(hex("8b010ec60101"));
            ops.extend(der::wrap(0x62, &df));
            ops.extend(der::wrap(0x62, &hex("8202412183024f028b0102800101")));
            ops.extend([0x81, 1, status]);
            let mut fields = hex("a005800081011e");
            fields.extend(der::wrap(0xa1, &der::wrap(0x30, &ops)));
            upp.extend(der::wrap(0xa1, &fields));
        }
        assert_eq!(&upp[54..56], &[0xa5, 8]);
        upp[2] += 2;
        upp[55] += 2;
        upp.splice(62..62, [0x8a, 0]);
        upp
    };
    let valid = build(0x6d34, 0);
    // The original binding remains usable, but a second advertised
    // EAP service names an application absent from this Profile.
    let mut missing = valid.clone();
    let second = missing
        .windows(4)
        .position(|w| w == [0x83, 22, 0x61, 20])
        .unwrap();
    missing[second + 2..second + 24]
        .copy_from_slice(&hex("61144f05f0000000aa730ba00980011781026d348200"));
    for invalid in [build(0x6d35, 0), build(0x6d34, 4), missing] {
        let mut statuses = Vec::new();
        let actual = vesta_profile::interpret_with_entropy(
            &invalid,
            vesta_profile::ApduTransport::T0,
            crate::runtime::platform_entropy,
            |s| statuses.push(s),
        );
        assert_eq!(actual.err(), Some(vesta_profile::Error::RequiredService));
        let last = statuses.last().unwrap();
        assert_eq!(
            (last.status, last.identification, last.offset),
            (10, None, Some(62))
        );
    }
    let dir = issuer_card(&valid);
    for _ in 0..2 {
        let mut host = Host::open(&dir.join("card.db"), Some((&dir, "localhost"))).unwrap();
        host.power_on();
        assert_ne!(host.card.uicc_capabilities()[1] & 4, 0);
        for cmd in ["00a4040c0ca0000000871002ff49ff0589", "00a4000c026d34"] {
            assert_eq!(host.transmit(&hex(cmd)), [0x90, 0]);
        }
        let mut expected = vec![2, 42, 0, 5 + identity.len() as u8, 1];
        expected.extend(&identity);
        expected.extend([0x90, 0]);
        assert_eq!(host.transmit(&hex("0088000005012a00050100")), expected);
        // Same zero RAND and TS.48 test AUTN as the direct USIM test in
        // aka/tests.rs. The peer uses check-eap-sim.py's PRF with IK then CK.
        let challenge = hex(concat!(
            "0088000044012b00441701000001050000000000000000000000000000000000",
            "0002050000030405060628800000010203052586070b05000087cb62611acd1e",
            "601fd9795ffec5e28900",
        ));
        let answer = hex(concat!(
            "022b00301701000003050080000102030405060708090a0b0c0d0e0f0b050000",
            "58c562462fc54ed82949892bf5425e669000",
        ));
        assert_eq!(host.transmit(&challenge), answer);
        assert_eq!(host.transmit(&hex("0088000004032b000400")), [0x90, 0]);
        assert_eq!(host.transmit(&hex("00a4000c024f02")), [0x90, 0]);
        assert_eq!(host.transmit(&hex("00b0000001")), [2, 0x90, 0]);
    }
    std::fs::remove_dir_all(dir).unwrap();
}
