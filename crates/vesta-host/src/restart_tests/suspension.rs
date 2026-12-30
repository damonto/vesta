use super::*;
mod applets;
mod isdr;
mod terminal;

const CAPABILITY: &str = "80aa000007a9058100830107";

fn database(name: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("vesta-suspend-{name}-{}.db", std::process::id()));
    personalise(
        &path,
        vesta_card::Eid::EXAMPLE.into_bytes(),
        Personalisation {
            factory_umpc: Some([30, 10, 2, 0, 0]),
            ..Personalisation::for_test()
        },
    )
    .unwrap();
    path
}

fn suspend(host: &mut Host) -> Vec<u8> {
    let reply = host.transmit(&hex("8076000004000101050a"));
    assert_eq!(
        reply.len(),
        12,
        "suspend status {:02x?}",
        reply.last_chunk::<2>()
    );
    assert_eq!(&reply[..2], &[1, 5]);
    assert_eq!(&reply[10..], [0x90, 0]);
    let mut resume = hex("8076010008");
    resume.extend_from_slice(&reply[2..10]);
    resume
}

#[test]
fn cold_resume_restores_native_channels_record_pointer_and_pin() {
    let path = database("channels");
    let upp = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.12.3-v3.der");
    let db = Connection::open(&path).unwrap();
    insert_profile(&db, upp, 2, true, &vesta_card::FIRST_ISDP_AID);
    drop(db);
    let mut host = open_ota_terminal(&path, None);
    for (command, expected) in [
        (CAPABILITY, "9000"),
        ("00a4000c022f00", "9000"),
        ("0070000001", "019000"),
        ("01a4040c10a0000000871002ff33ff018900000100", "9000"),
        ("8178000100", "6982"),
        ("01200001083132333435363738", "9000"),
    ] {
        assert_eq!(host.transmit(&hex(command)), hex(expected), "{command}");
    }
    let identity = host.transmit(&hex("8178000100"));
    assert_eq!(&identity[..2], [0xa1, 13]);
    assert_eq!(host.transmit(&hex("01a4000c026f07")), hex("9000"));
    let imsi_tail = host.transmit(&hex("01b0000801"));
    assert_eq!(imsi_tail.len(), 3);
    let record = host.transmit(&hex("00b2000226"));
    assert_eq!(&record[..2], [0x61, 0x18]);
    let resume = suspend(&mut host);
    drop(host);

    let mut host = open_ota_terminal(&path, None);
    assert_eq!(host.transmit(&hex("00a4000c022fe2")), hex("9000"));
    assert_eq!(host.transmit(&hex("00b000000a")).len(), 12);
    assert_eq!(host.transmit(&hex(CAPABILITY)), hex("9000"));
    assert_eq!(host.transmit(&resume), hex("9000"));
    assert_eq!(host.transmit(&hex("00b2000426")), record);
    assert_eq!(host.transmit(&hex("01b0000801")), imsi_tail);
    assert_eq!(host.transmit(&hex("8178000100")), identity);
    drop(host);
    let mut host = open_ota_terminal(&path, None);
    assert_eq!(host.transmit(&resume), hex("6985"));
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn failed_resume_or_unrelated_command_consumes_checkpoint() {
    let path = database("lifetime");
    for (reason, expected) in [
        ("wrong-token", "6982"),
        ("expired", "6985"),
        ("select-by-name", "6985"),
        ("missing-capability", "6985"),
        ("short-token", "6700"),
    ] {
        let mut host = open_ota_terminal(&path, None);
        assert_eq!(host.transmit(&hex(CAPABILITY)), hex("9000"));
        let resume = suspend(&mut host);
        if reason == "expired" {
            host.db
                .execute("UPDATE uicc_suspension SET issued_ms=0,expires_ms=1", [])
                .unwrap();
        }
        drop(host);
        let mut host = open_ota_terminal(&path, None);
        if reason != "missing-capability" {
            assert_eq!(host.transmit(&hex(CAPABILITY)), hex("9000"));
        }
        let mut attempt = resume.clone();
        match reason {
            "wrong-token" => attempt[5] ^= 1,
            "select-by-name" => {
                assert_eq!(
                    host.transmit(&hex("00a4040c10a0000005591010ffffffff8900000100")),
                    hex("9000")
                );
            }
            "short-token" => {
                attempt[4] -= 1;
                attempt.pop();
            }
            _ => {}
        }
        assert_eq!(host.transmit(&attempt), hex(expected), "{reason}");
        drop(host);
        let mut host = open_ota_terminal(&path, None);
        assert_eq!(host.transmit(&hex(CAPABILITY)), hex("9000"));
        assert_eq!(host.transmit(&resume), hex("6985"), "{reason}");
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
fn cold_resume_preserves_two_ber_object_transfers_on_the_same_ef() {
    let archive = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../vesta-testkit/fixtures/standards/GSMA_TS48_eSIM_GTP_Profile_Package-v2.0.zip");
    let fixture = std::process::Command::new("unzip")
        .arg("-p")
        .arg(archive)
        .arg("TS48 V2 eSIM_GTP_SAIP2.3_BERTLV.rename2der")
        .output()
        .unwrap();
    assert!(fixture.status.success());
    let path = database("ber-cursors");
    let db = Connection::open(&path).unwrap();
    insert_profile(&db, &fixture.stdout, 2, true, &vesta_card::FIRST_ISDP_AID);
    drop(db);
    let mut host = open_ota_terminal(&path, None);
    for (command, expected) in [
        ("0070000001", "019000"),
        ("00a4080c067f105f3e4f02", "9000"),
        ("01a4080c067f105f3e4f02", "9000"),
        ("0020000a083535353535353535", "9000"),
        ("80db008003830501", "63f1"),
        ("81db008003840502", "63f1"),
        ("80db00000103", "63f1"),
    ] {
        assert_eq!(host.transmit(&hex(command)), hex(expected), "{command}");
    }
    let resume = suspend(&mut host);
    drop(host);
    let mut host = open_ota_terminal(&path, None);
    assert_eq!(host.transmit(&resume), hex("9000"));
    for (command, expected) in [
        // Retransmit the last block of tag 83, then finish both objects.
        ("80db00400104", "63f1"),
        ("80db000003050607", "9000"),
        ("81db00000408090a0b", "9000"),
        ("80cb0080018303", "83050162f1"),
    ] {
        assert_eq!(host.transmit(&hex(command)), hex(expected), "{command}");
    }
    let resume = suspend(&mut host);
    drop(host);
    let mut host = open_ota_terminal(&path, None);
    assert_eq!(host.transmit(&resume), hex("9000"));
    assert_eq!(host.transmit(&hex("80cb000004")), hex("040506079000"));
    assert_eq!(
        host.transmit(&hex("81cb0080018400")),
        hex("84050208090a0b9000")
    );
    drop(host);
    std::fs::remove_file(path).unwrap();
}

fn profile_database(name: &str, profile: &str) -> std::path::PathBuf {
    let path = database(name);
    let lab = std::env::var_os("VESTA_TEST_LAB").unwrap();
    let upp = std::fs::read(Path::new(&lab).join("smdpp-data/upp").join(profile)).unwrap();
    let db = Connection::open(&path).unwrap();
    insert_profile(&db, &upp, 2, true, &vesta_card::FIRST_ISDP_AID);
    path
}

fn exchange(host: &mut Host, command: &str, expected: &str) {
    assert_eq!(host.transmit(&hex(command)), hex(expected), "{command}");
}

const APPLET: &str = "01a4040c07f0564553540101";

#[test]
#[ignore = "requires the SIM Toolkit selection order from prepare-lab.py"]
fn cold_resume_preserves_the_pending_first_gsm_command() {
    let path = profile_database("gsm-selection", "VESTA-SIM-SELECTION.der");
    let mut host = open_ota_terminal(&path, None);
    // Continuing after SUSPEND without a reset keeps the UICC session.
    suspend(&mut host);
    exchange(&mut host, "a040000002", "6e00");
    exchange(&mut host, "00a4040c0ca00000000900010001890101", "9000");
    // The first resume restores a pending event. The second restores a
    // selection that has already received its first application command.
    for _ in 0..2 {
        let resume = suspend(&mut host);
        drop(host);
        host = open_ota_terminal(&path, None);
        assert_eq!(host.transmit(&resume), hex("9000"));
        exchange(&mut host, "a040000002", "01009000");
    }
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the Java Card orders from prepare-lab.py"]
fn cold_resume_keeps_transient_graph_and_pin_presentation() {
    for (order, setup, read, resumed, ordinary) in [
        (
            "VESTA-ARRAY.der",
            &[("816b0000", "9000"), ("816da5c3", "9000")][..],
            "816c000004",
            "0102a5c39000",
            "010200009000",
        ),
        (
            "VESTA-REFERENCE-GRAPH.der",
            &[("8140b600", "9000"), ("8141000001", "b69000")],
            "8144000001",
            "019000",
            "009000",
        ),
        (
            "VESTA-OWNER-PIN.der",
            &[
                ("814000000431323334", "9000"),
                ("81420000043132333401", "019000"),
            ],
            "8144000002",
            "03019000",
            "03009000",
        ),
    ] {
        let path = profile_database(order, order);
        let mut host = open_ota_terminal(&path, None);
        exchange(&mut host, APPLET, "9000");
        for &(command, expected) in setup {
            exchange(&mut host, command, expected);
        }
        let resume = suspend(&mut host);
        drop(host);
        let mut host = open_ota_terminal(&path, None);
        assert_eq!(host.transmit(&resume), hex("9000"));
        exchange(&mut host, read, resumed);
        if order == "VESTA-REFERENCE-GRAPH.der" {
            exchange(&mut host, "8141000001", "b69000");
        }
        drop(host);
        let mut host = open_ota_terminal(&path, None);
        exchange(&mut host, APPLET, "9000");
        exchange(&mut host, read, ordinary);
        drop(host);
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
#[ignore = "requires the MultiSelectable order from prepare-lab.py"]
fn cold_resume_preserves_two_selected_instances_and_rejects_partial_heaps() {
    let path = profile_database("multi", "VESTA-MULTI.der");
    let mut host = open_ota_terminal(&path, None);
    exchange(&mut host, APPLET, "9000");
    exchange(&mut host, "8111a500", "9000");
    exchange(&mut host, "02a4040c07f0564553540102", "9000");
    exchange(&mut host, "82115a00", "9000");
    let first = host.transmit(&hex("8110000006"));
    let second = host.transmit(&hex("8210000006"));
    assert_eq!(first[5..], [0xa5, 0x90, 0]);
    assert_eq!(second[5..], [0x5a, 0x90, 0]);
    let resume = suspend(&mut host);
    drop(host);
    let mut host = open_ota_terminal(&path, None);
    assert_eq!(host.transmit(&resume), hex("9000"));
    assert_eq!(host.transmit(&hex("8110000006")), first);
    assert_eq!(host.transmit(&hex("8210000006")), second);
    let resume = suspend(&mut host);
    let mut context: Vec<u8> = host
        .db
        .query_row("SELECT context FROM uicc_suspension", [], |r| r.get(0))
        .unwrap();
    let last = context
        .windows(4)
        .rposition(|window| window == b"JCS1")
        .unwrap();
    context[last] = 0;
    host.db
        .execute("UPDATE uicc_suspension SET context=?1", [&context])
        .unwrap();
    drop(host);
    let mut host = open_ota_terminal(&path, None);
    assert_eq!(host.transmit(&resume), hex("6a80"));
    assert_eq!(host.transmit(&resume), hex("6985"));
    exchange(&mut host, APPLET, "9000");
    assert_eq!(host.transmit(&hex("8110000006"))[5..], [0, 0x90, 0]);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires VESTA-TERMINAL-CAPABILITY from prepare-lab.py"]
fn rel17_resume_discards_or_replays_terminal_capability_events() {
    // Each host power-on sends its own TERMINAL CAPABILITY before these APDUs.
    let path = profile_database("rel17", "VESTA-TERMINAL-CAPABILITY.der");
    let mut host = open_ota_terminal(&path, None);
    exchange(&mut host, CAPABILITY, "9000");
    exchange(&mut host, APPLET, "9000");
    exchange(&mut host, "8141000007", "008300020700009000");
    let resume = suspend(&mut host);
    drop(host);

    let mut host = open_ota_terminal(&path, None);
    exchange(&mut host, CAPABILITY, "9000");
    assert_eq!(host.transmit(&resume), hex("9000"));
    exchange(&mut host, "8141000007", "008300020700009000");
    let mut invalid = suspend(&mut host);
    drop(host);

    let mut host = open_ota_terminal(&path, None);
    exchange(&mut host, CAPABILITY, "9000");
    exchange(&mut host, "80aa000005a903830103", "9000");
    invalid[5] ^= 1;
    assert_eq!(host.transmit(&invalid), hex("6982"));
    exchange(&mut host, APPLET, "9000");
    exchange(&mut host, "8141000007", "008300050300009000");
    // Replaying the last A9 three times would give 03 03 instead of 07 03.
    exchange(&mut host, "8147000002", "07039000");
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the ATR event order from prepare-lab.py"]
fn resumed_applet_keeps_registrations_without_an_extra_atr_event() {
    let path = profile_database("events", "VESTA-ATR-EVENT.der");
    let mut host = open_ota_terminal(&path, None);
    exchange(&mut host, CAPABILITY, "9000");
    exchange(&mut host, APPLET, "9000");
    exchange(&mut host, "81415a00", "9000");
    let counters = "0000005a01019000";
    exchange(&mut host, "8140000006", counters);
    let resume = suspend(&mut host);
    drop(host);
    let mut host = open_ota_terminal(&path, None);
    exchange(&mut host, "00a4000c022fe2", "9000");
    exchange(&mut host, CAPABILITY, "9000");
    assert_eq!(host.transmit(&resume), hex("9000"));
    exchange(&mut host, "8140000006", counters);
    drop(host);
    let mut host = open_ota_terminal(&path, None);
    exchange(&mut host, APPLET, "9000");
    let reply = host.transmit(&hex("8140000006"));
    assert_eq!(&reply[2..], [1, 0x5a, 1, 1, 0x90, 0]);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the Toolkit orders from prepare-lab.py"]
fn cold_resume_preserves_terminal_event_polling_and_menu_negotiation() {
    for (order, trace, stop, command, expected) in [
        (
            "VESTA-ACTIVITY-EVENTS.der",
            include_str!("../../../vesta-testkit/fixtures/javacard/activity-events.apdus"),
            "# Idle screen must be reported",
            "80c2000009d60799010582020281",
            "9000",
        ),
        (
            "VESTA-POLLING.der",
            include_str!("../../../vesta-testkit/fixtures/javacard/polling.apdus"),
            "# The shortest request",
            "8140000007",
            "003c00000000019000",
        ),
        (
            "VESTA-MENU.der",
            include_str!("../../../vesta-testkit/fixtures/javacard/menu.apdus"),
            "80C200000BD309820201819001809500",
            "80c2000009d30782020181900180",
            "9000",
        ),
    ] {
        let path = profile_database(order, order);
        let mut host = open_ota_terminal(&path, None);
        applet_trace(&mut host, trace.split_once(stop).unwrap().0);
        let resume = suspend(&mut host);
        drop(host);
        let mut host = open_ota_terminal(&path, None);
        assert_eq!(host.transmit(&resume), hex("9000"), "{order}");
        exchange(&mut host, command, expected);
        drop(host);
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
#[ignore = "requires the BIP order from prepare-lab.py"]
fn active_proactive_exchange_and_open_bip_channel_refuse_suspension() {
    let path = profile_database("live-bip", "VESTA-BIP.der");
    let mut host = open_ota_terminal(&path, None);
    let trace = include_str!("../../../vesta-testkit/fixtures/javacard/bip.apdus");
    let (start, fetch) = trace.split_once("8012000000").unwrap();
    applet_trace(&mut host, start);
    exchange(&mut host, "8076000004000101050a", "6985");
    let (open, _) = fetch.split_once("# Opening beyond").unwrap();
    applet_trace(&mut host, &format!("8012000000{open}"));
    exchange(&mut host, "8076000004000101050a", "6985");
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the OwnerPIN order from prepare-lab.py"]
fn stale_heap_cannot_restore_an_earlier_pin_retry_count() {
    let path = profile_database("pin-tries", "VESTA-OWNER-PIN.der");
    let mut host = open_ota_terminal(&path, None);
    exchange(&mut host, APPLET, "9000");
    exchange(&mut host, "814000000431323334", "9000");
    exchange(&mut host, "81420000043132333401", "019000");
    let resume = suspend(&mut host);
    let previous: Vec<u8> = host
        .db
        .query_row("SELECT context FROM uicc_suspension", [], |r| r.get(0))
        .unwrap();
    drop(host);
    let mut host = open_ota_terminal(&path, None);
    assert_eq!(host.transmit(&resume), hex("9000"));
    exchange(&mut host, "81420000010001", "009000");
    exchange(&mut host, "8144000002", "02009000");
    let resume = suspend(&mut host);
    host.db
        .execute("UPDATE uicc_suspension SET context=?1", [&previous])
        .unwrap();
    drop(host);
    let mut host = open_ota_terminal(&path, None);
    assert_eq!(host.transmit(&resume), hex("6a80"));
    exchange(&mut host, APPLET, "9000");
    exchange(&mut host, "8144000002", "02009000");
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the checksum and digest orders from prepare-lab.py"]
fn checksum_continues_after_resume_and_incomplete_digest_stays_live_on_refusal() {
    for (order, setup, finish, result) in [
        (
            "VESTA-CHECKSUM.der",
            &[
                ("81400200", "9000"),
                ("8142000004ffffffff", "9000"),
                ("814501000431323334", "9000"),
            ][..],
            "8144000005353637383904",
            "cbf439269000",
        ),
        (
            "VESTA-DIGEST-FIELDS.der",
            &[
                ("8161000003616263", "9000"),
                ("8076000004000101050a", "6985"),
                (
                    "8162000020",
                    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad9000",
                ),
            ],
            "8160000003",
            "0104209000",
        ),
    ] {
        let path = profile_database(order, order);
        let mut host = open_ota_terminal(&path, None);
        exchange(&mut host, APPLET, "9000");
        for &(command, expected) in setup {
            exchange(&mut host, command, expected);
        }
        let resume = suspend(&mut host);
        drop(host);
        let mut host = open_ota_terminal(&path, None);
        assert_eq!(host.transmit(&resume), hex("9000"));
        exchange(&mut host, finish, result);
        drop(host);
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
fn skipped_suspension_write_or_consumption_fails_the_apdu_transaction() {
    for operation in ["insert", "discard", "resume"] {
        let path = database(operation);
        let mut host = open_ota_terminal(&path, None);
        let (action, command) = if operation == "insert" {
            ("INSERT", hex("8076000004000101050a"))
        } else {
            let resume = suspend(&mut host);
            drop(host);
            host = open_ota_terminal(&path, None);
            (
                "DELETE",
                if operation == "resume" {
                    resume
                } else {
                    hex("00a4040c10a0000005591010ffffffff8900000100")
                },
            )
        };
        host.db.execute_batch(&format!(
            "CREATE TEMP TRIGGER omit_write BEFORE {action} ON uicc_suspension BEGIN SELECT RAISE(IGNORE); END;"
        )).unwrap();
        assert_eq!(host.transmit(&command), hex("6581"), "{operation}");
        assert!(host.failed);
        assert_eq!(
            host.db
                .query_row("SELECT count(*) FROM uicc_suspension", [], |r| r
                    .get::<_, usize>(0))
                .unwrap(),
            usize::from(operation != "insert")
        );
        drop(host);
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
#[ignore = "requires the ARA and security domain order from prepare-lab.py"]
fn changed_ara_rules_invalidate_legacy_and_modern_pages_across_suspension() {
    let path = profile_database("ara-pages", "VESTA-ARA-DELETE.der");
    let mut host = open_ota_terminal(&path, None);
    let profile = &host.card.profiles()[0];
    let id = profile.wire_iccid();
    for (command, expected) in [
        ("0070000001", "019000"),
        ("0070000001", "029000"),
        ("0070000001", "039000"),
        ("01a4040c06f056455354d0", "9000"),
        ("02a4040c09a00000015141434c00", "9000"),
        ("82cadf2107e405e60301010000", "df2107e505e6030101009000"),
        ("82caff4002", "ff409000"),
        ("03a4040c09a00000015141434c00", "9000"),
        ("83caff4004", "ff4026e29000"),
    ] {
        exchange(&mut host, command, expected);
    }
    let resume = suspend(&mut host);
    let configs = hex("8c0ee405e603010100e405e603010000");
    let saved: Vec<u8> = host
        .db
        .query_row("SELECT context FROM uicc_suspension", [], |r| r.get(0))
        .unwrap();
    assert!(saved.windows(configs.len()).any(|field| field == configs));
    drop(host);
    // A changed effective policy must also be detected when its refresh tag is unchanged.
    let db = Connection::open(&path).unwrap();
    assert_eq!(
        db.execute("UPDATE ara_policy SET records=x'' WHERE iccid=?", [id])
            .unwrap(),
        1
    );
    drop(db);
    let mut host = open_ota_terminal(&path, None);
    assert_eq!(host.transmit(&resume), hex("9000"));
    exchange(&mut host, "81ca00d300", "d301009000");
    // Suspend once more before fetching the stale-page statuses.
    let resume = suspend(&mut host);
    drop(host);
    let mut host = open_ota_terminal(&path, None);
    assert_eq!(host.transmit(&resume), hex("9000"));
    exchange(&mut host, "82caff6000", "6984");
    exchange(&mut host, "82caff6000", "6985");
    exchange(&mut host, "83caff6000", "6985");
    exchange(&mut host, "82caff4000", "ff40009000");
    let response = host.transmit(&hex("8150300008000102030405060700"));
    assert_eq!(response.last_chunk::<2>(), Some(&[0x90, 0]));
    exchange(&mut host, "8076000004000101050a", "6985");
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the ARA and security domain order from prepare-lab.py"]
fn ara_client_selection_resumes_only_while_the_provider_is_selectable() {
    let path = profile_database("ara-client", "VESTA-ARA-DELETE.der");
    let policy = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../vesta-testkit/fixtures/ara-client-policy.ber");
    ara::provision_client(
        &path,
        "89000123456789012341",
        "F056455354CE",
        &policy,
        Some("F056455354D0"),
    )
    .unwrap();
    let mut host = open_ota_terminal(&path, None);
    exchange(&mut host, "0070000001", "019000");
    exchange(&mut host, "01a4040c06f056455354ce", "9000");
    let resume = suspend(&mut host);
    drop(host);
    let mut host = open_ota_terminal(&path, None);
    assert_eq!(host.transmit(&resume), hex("9000"));
    // The client's device-access interface is reserved for ARA-M.
    exchange(&mut host, "81caff4000", "6d00");
    let resume = suspend(&mut host);
    assert_eq!(
        host.db
            .execute("UPDATE ara_client_registry SET locked=1", [])
            .unwrap(),
        1
    );
    drop(host);
    let mut host = open_ota_terminal(&path, None);
    assert_eq!(host.transmit(&resume), hex("6985"));
    exchange(&mut host, "81caff4000", "6881");
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn cold_resume_preserves_completed_usim_pairing() {
    let path = database("usim-pairing");
    let upp = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.3.33-v3.der");
    let db = Connection::open(&path).unwrap();
    insert_profile(&db, upp, 2, true, &vesta_card::FIRST_ISDP_AID);
    drop(db);

    let mut host = open_ota_terminal(&path, None);
    for (command, expected) in [
        ("00a4040c10a0000000871002ff33ff018900000100", "9000"),
        ("0020000a083132333435363738", "9000"),
        ("00a4000c026ff0", "9000"),
        ("00dc010412801011111111111111f111111111111111f1", "9000"),
        ("8010000004ffffffff", "910b"),
        ("801200000b", "d0098103012601820281829000"),
        (
            "801400001681030126018202828183010094081a11111111111111",
            "9000",
        ),
        ("00a4000c026ff1", "9000"),
        ("00b2010404", "4f4b01ff9000"),
    ] {
        assert_eq!(host.transmit(&hex(command)), hex(expected), "{command}");
    }
    let resume = suspend(&mut host);
    drop(host);
    let mut host = open_ota_terminal(&path, None);
    assert_eq!(host.transmit(&resume), hex("9000"));
    assert_eq!(host.transmit(&hex("00b2010404")), hex("4f4b01ff9000"));
    suspend(&mut host);
    let prefix: Vec<u8> = host
        .db
        .query_row("SELECT substr(context,1,4) FROM uicc_suspension", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(prefix, b"UCSN");
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn card_ara_pages_resume_only_for_the_saved_policy_source() {
    let path = database("card-ara-source");
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../vesta-testkit/fixtures");
    let first = fixtures.join("ara-omapi-policy.ber");
    let replacement = fixtures.join("ara-policy.ber");
    ara::provision_card(&path, Some(&first)).unwrap();

    let mut host = open_ota_terminal(&path, None);
    exchange(&mut host, "0070000001", "019000");
    exchange(&mut host, "01a4040c09a00000015141434c00", "9000");
    exchange(
        &mut host,
        "81cadf2107e405e60301010000",
        "df2107e505e6030101009000",
    );
    exchange(&mut host, "81caff4002", "ff409000");
    let resume = suspend(&mut host);
    drop(host);

    let mut host = open_ota_terminal(&path, None);
    assert_eq!(host.transmit(&resume), hex("9000"));
    let policy = std::fs::read(first).unwrap();
    assert_eq!(
        host.transmit(&hex("81caff6002")),
        [&policy[2..4], &[0x90, 0]].concat()
    );
    let resume = suspend(&mut host);
    drop(host);

    ara::provision_card(&path, Some(&replacement)).unwrap();
    let mut host = open_ota_terminal(&path, None);
    assert_eq!(host.transmit(&resume), hex("9000"));
    exchange(&mut host, "81caff6000", "6984");
    exchange(&mut host, "81caff4002", "ff409000");
    let resume = suspend(&mut host);
    drop(host);

    ara::provision_card(&path, None).unwrap();
    let mut host = open_ota_terminal(&path, None);
    assert_eq!(host.transmit(&resume), hex("6985"));
    exchange(&mut host, "81caff6000", "6881");
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn card_ara_resume_rejects_an_identical_profile_policy() {
    let path = database("card-ara-profile");
    let input = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../vesta-testkit/fixtures/ara-omapi-policy.ber");
    ara::provision_card(&path, Some(&input)).unwrap();
    let db = Connection::open(&path).unwrap();
    insert_profile(
        &db,
        OPERATIONAL_PROFILE_1,
        2,
        true,
        &vesta_card::FIRST_ISDP_AID,
    );
    // Identical rule bytes and refresh tags leave only ownership to distinguish these policies.
    db.execute(
        "INSERT OR REPLACE INTO ara_policy(iccid,records,refresh)
         SELECT p.iccid,a.records,a.refresh FROM profiles p CROSS JOIN card_ara_policy a",
        [],
    )
    .unwrap();
    drop(db);

    let mut host = open_ota_terminal(&path, None);
    exchange(&mut host, "0070000001", "019000");
    exchange(&mut host, "01a4040c09a00000015141434c00", "9000");
    exchange(&mut host, "81caff4002", "ff409000");
    let resume = suspend(&mut host);
    drop(host);
    ara::provision_card(&path, None).unwrap();
    let mut host = open_ota_terminal(&path, None);
    assert_eq!(host.transmit(&resume), hex("6985"));
    exchange(&mut host, "81caff6000", "6881");
    exchange(&mut host, "00a4040c09a00000015141434c00", "9000");
    assert_eq!(
        host.transmit(&hex("80caff4000")),
        [std::fs::read(input).unwrap(), hex("9000")].concat()
    );
    drop(host);
    std::fs::remove_file(path).unwrap();
}
