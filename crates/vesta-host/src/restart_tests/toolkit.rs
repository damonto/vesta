use super::*;
use crate::storage::access::profiles as profile_records;
use crate::storage::access::registry as registry_records;
#[cfg(test)]
use crate::storage::testing::{Fault, Write};
use crate::{
    messaging::{sms_pp, ussd_submit},
    scp::scp81,
};

#[test]
fn scp81_reopen_only_charges_an_attempt_when_bip_is_ready() {
    let path = database_with_upp(
        "scp81-recovery",
        include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.6.5-v3.der"),
        None,
    );
    let terminal = hex("801000001100000102010c00000000000f2000000003");
    let retries = |host: &Host| {
        host.db
            .query_row(registry_records::SUM_SCP81_SESSIONS, [], |r| {
                r.get::<_, Option<u16>>(0)
            })
            .unwrap()
    };
    let mut host = open_ota_terminal(&path, None);
    assert_ne!(host.transmit(&terminal), [0x65, 0x81]);
    host.card_transaction(|card, _| {
        let raw = hex("810b830986070003a503000000");
        assert_eq!(scp81::trigger(card, [0xb2, 1, 0], &raw), Ok(Vec::new()));
    })
    .unwrap();
    assert_eq!(retries(&host), Some(3));
    drop(host);

    let mut host = open_ota_terminal(&path, None);
    assert_eq!(retries(&host), Some(3));
    host.transmit(&hex("801000000100"));
    assert_eq!(retries(&host), Some(3));
    host.db
        .fail_write(Fault::new(Write::Insert, "scp81_sessions"));
    assert_eq!(host.transmit(&terminal), [0x65, 0x81]);
    assert_eq!(retries(&host), Some(3));
    drop(host);

    for expected in [Some(2), Some(1), None] {
        let mut host = open_ota_terminal(&path, None);
        host.transmit(&terminal);
        assert_eq!(retries(&host), expected);
        host.transmit(&terminal);
        assert_eq!(retries(&host), expected);
    }

    let mut host = open_ota_terminal(&path, None);
    host.transmit(&terminal);
    assert!(host.card.scp81_checkpoints().is_empty());
    // Replacing the SD's stored RAS parameters invalidates a previously
    // authenticated trigger, even when ICCID, TAR, and key references match.
    host.card_transaction(|card, _| {
        assert_eq!(
            scp81::trigger(card, [0xb2, 1, 0], &hex("810b830986070003a503000000")),
            Ok(Vec::new())
        );
    })
    .unwrap();
    assert_eq!(retries(&host), Some(3));
    let mut upp: Vec<u8> = host
        .db
        .query_row(profile_records::PROFILES_UPP, [], |r| r.get(0))
        .unwrap();
    let pos = upp.windows(9).position(|s| s == b"localhost").unwrap();
    upp[pos..pos + 9].copy_from_slice(b"new.local");
    host.db
        .execute(profile_records::SET_PROFILES_UPP, [upp])
        .unwrap();
    drop(host);
    let mut host = open_ota_terminal(&path, None);
    host.transmit(&terminal);
    assert_eq!(retries(&host), None);
    assert!(host.card.scp81_checkpoints().is_empty());
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn persisted_sim_toolkit_menu_keeps_the_port_layout() {
    let upp = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.7.16-v3.der");
    for ports in [
        None,
        Some((1, MepMode::B)),
        Some((1, MepMode::A2)),
        Some((1, MepMode::A1)),
    ] {
        let path = database_with_upp("sim-toolkit", upp, ports);
        let host = Host::open(&path, None).unwrap();
        let profile = &host.card.profiles()[0].image;
        assert_eq!(profile.applets[0].menu_entries().len(), 3);
        drop(host);
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
#[ignore = "requires the controlled OTA-RFM order from prepare-lab.py"]
fn t0_case_four_envelope_keeps_the_fetch_notice_without_response_data() {
    let path = ota_rfm_database("t0-empty-fetch-notice");
    let host = Host::open(&path, None).unwrap();
    let iccid = host.card.profiles()[0].wire_iccid();
    ussd_submit::queue(
        &host.db,
        &iccid,
        &hex("a0000000871002ff49ff0589"),
        &[0xab; 160],
    )
    .unwrap();
    let mut reader = vesta_ccid::Reader::new(host);
    let mut exchange = |op: u8, data: &[u8]| {
        let mut frame = vec![op];
        frame.extend((data.len() as u32).to_le_bytes());
        frame.extend([0; 5]);
        frame.extend(data);
        let response = reader.exchange(&frame).unwrap();
        assert_eq!(&response[7..9], &[0, 0]);
        response[10..].to_vec()
    };
    exchange(0x62, &[]);
    exchange(0x61, &[0x11, 0, 0, 10, 0]); // negotiate T=0
    let mut profile = vec![0x80, 0x10, 0, 0, 23];
    profile.resize(28, 0);
    profile[8] = 8;
    profile[27] = 0x80;
    let notice = exchange(0x6f, &profile);
    assert_eq!(notice[0], 0x91);
    let envelope = hex("80c200000ad908820283818a02f64100");
    assert_eq!(exchange(0x6f, &envelope), notice);
    // The reader already collected the empty optional response. Only FETCH
    // may now obtain the proactive command.
    // A second GET RESPONSE is out of sequence (TS 102 221 §12.1.1.1).
    assert_eq!(exchange(0x6f, &hex("00c0000000")), hex("6f00"));
    // A case 3 call leaves its optional GET RESPONSE uncollected. A
    // command on a different channel must invalidate that continuation.
    assert_eq!(exchange(0x6f, &envelope[..envelope.len() - 1]), notice);
    assert_eq!(exchange(0x6f, &hex("01c0000000")), hex("6881"));
    assert_eq!(exchange(0x6f, &hex("00c0000000")), hex("6f00"));
    let fetched = exchange(0x6f, &[0x80, 0x12, 0, 0, notice[1]]);
    assert_eq!(fetched[0], 0xd0);
    assert_eq!(fetched.len(), usize::from(notice[1]) + 2);
    assert!(fetched.ends_with(&[0x90, 0]));
    drop(reader);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the controlled OTA-RFM order from prepare-lab.py"]
fn cat_tp_requires_the_opening_application_and_room_for_its_receipt() {
    use vesta_card::Sw;
    struct Backend;
    impl vesta_card::RspBackend for Backend {
        fn exchange(&mut self, _: &[u8]) -> vesta_card::Result<Vec<u8>> {
            Err(Sw::CONDITIONS)
        }
    }

    impl vesta_card::SecurityDomainBackend for Backend {}

    impl vesta_card::MessagingBackend for Backend {}

    impl vesta_card::CsimBackend for Backend {}

    impl vesta_card::NetworkBackend for Backend {}

    impl vesta_card::CardBackend for Backend {}
    let path = ota_rfm_database("cat-tp-rfm");
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    let iccid = host.card.profiles()[0].wire_iccid();
    let owner = hex("f056455354d001");
    // OtaDialectCatTp.encode_cmd: select 2F71, write AA55, require an encrypted PoR.
    let packet =
        hex("0128151e191212b0ff019dcbc52dbbd470527c8eac4b5dd024afd6db1d2fd4d4cc5ad1559b804588d797");
    let receipt =
        hex("022412b0ff01df5c0e34e5500934780314624b3f60f743808103300d227e4ef19600c02e11ca");
    let tx = host.db.transaction().unwrap();
    let mut execute = |aid: &[u8], limit| {
        sms_pp::secured_cat_tp(
            &tx,
            &mut Backend,
            &mut host.card,
            iccid,
            aid,
            &packet,
            limit,
        )
    };
    assert_eq!(execute(&hex("f056455354d002"), 255), Err(Sw::CONDITIONS));
    assert_eq!(execute(&owner, receipt.len() - 1), Err(Sw::LENGTH));
    assert_eq!(execute(&owner, receipt.len()).unwrap(), receipt);
    assert_eq!(
        host.card.profiles()[0].image.content(&[], 0x2f71),
        Some(&[0xaa, 0x55][..])
    );
    // Each expanded script is a single SELECT, with a MAC-only PoR. The SDU
    // boundary differs by one byte between definite and indefinite templates.
    for (counter, minimum, packet) in [
        (
            5,
            30,
            "0128151e091212b0ff014a079fb7047d62b0e3349005abc8cb9ecaad20bdd6ff0f8f611a573e868bb088",
        ),
        (
            6,
            29,
            "0128151e091212b0ff010dbc25717cadaf3aa7c7f978cea1fd2df80c302f1584fefe57d950a52dd679a9",
        ),
    ] {
        let packet = hex(packet);
        assert_eq!(
            sms_pp::secured_cat_tp(
                &tx,
                &mut Backend,
                &mut host.card,
                iccid,
                &owner,
                &packet,
                minimum - 1
            ),
            Err(Sw::LENGTH)
        );
        let stored: u64 = tx
            .query_row(registry_records::SCP80_COUNTERS_VALUE_BY_ALL, [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(stored, counter - 1);
        let reply = sms_pp::secured_cat_tp(
            &tx,
            &mut Backend,
            &mut host.card,
            iccid,
            &owner,
            &packet,
            minimum,
        )
        .unwrap();
        assert_eq!(reply.len(), minimum);
        assert_eq!(reply[12], 0);
    }
    // Error-only PoR requires room for the error status, even though the
    // successful write returns no application data to the peer.
    let packet =
        hex("0128151e021212b0ff010faa6d16bf6d1c0a4db5c26a2a9efcf21c1d11ef47465da5af3514c33bd0b736");
    let error = hex("020b0ab0ff0100000000070002");
    let mut execute = |limit| {
        sms_pp::secured_cat_tp(
            &tx,
            &mut Backend,
            &mut host.card,
            iccid,
            &owner,
            &packet,
            limit,
        )
    };
    assert_eq!(execute(error.len() - 1), Err(Sw::LENGTH));
    assert!(execute(error.len()).unwrap().is_empty());
    assert_eq!(execute(error.len()).unwrap(), error);
    assert_eq!(
        host.card.profiles()[0].image.content(&[], 0x2f71),
        Some(&[0xab, 0xcd][..])
    );
    tx.commit().unwrap();
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the TS.48 UPP in VESTA_TS48_DER"]
fn cat_tp_operational_limits_survive_reopen_and_reject_invalid_sizes() {
    use vesta_profile::security_domain::CatTpParameters;

    let base = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    let mut remaining = base.as_slice();
    let mut package = Vec::new();
    let domain = loop {
        let field = der::take(&mut remaining).unwrap();
        if field.tag == 0xa6 {
            break field;
        }
        package.extend(field.raw);
    };
    let sizes = der::wrap(0xa5, &[0x80, 2, 8, 0, 0x81, 2, 2, 0]);
    package.extend(der::wrap(domain.tag, &[domain.value, &sizes].concat()));
    let size_offset = package.len() - 2;
    package.extend(remaining);

    let path = std::env::temp_dir().join(format!("vesta-cat-tp-{}.redb", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let open_fixture = || Store::open(&path).unwrap();
    insert_profile(
        &open_fixture(),
        &package,
        2,
        true,
        &vesta_card::FIRST_ISDP_AID,
    );
    let host = Host::open(&path, None).unwrap();
    assert_eq!(
        host.card.cat_tp_parameters(),
        Some(CatTpParameters {
            max_sdu_size: 2048,
            max_pdu_size: 512
        })
    );
    drop(host);

    // A negative PDU size must also be rejected when reading a stored PE.
    package[size_offset] = 0xff;
    assert!(profile_image(&package).is_err());
    open_fixture()
        .execute(profile_records::SET_PROFILES_UPP, [&package])
        .unwrap();
    assert!(
        matches!(Host::open(&path, None), Err(e) if e.to_string() == "invalid stored profile: Encoding")
    );
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires VESTA_TS48_DER from prepare-lab.py"]
fn toolkit_busy_on_first_command_allows_terminal_capability_retry() {
    let mut upp = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    let end = upp.split_off(upp.len() - 9);
    upp.extend(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/atr-event.der"
    ));
    upp.extend(end);
    let path = std::env::temp_dir().join(format!("vesta-atr-busy-{}.redb", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Store::open(&path).unwrap();
    insert_profile(&db, &upp, 2, true, &vesta_card::FIRST_ISDP_AID);
    drop(db);
    let select = [0, 0xa4, 4, 12, 7, 0xf0, 0x56, 0x45, 0x53, 0x54, 1, 1];
    let mut host = Host::open(&path, None).unwrap();
    assert_eq!(host.power_on(), vesta_card::ATR);
    assert_eq!(host.transmit(&select), [0x90, 0]);
    assert_eq!(host.transmit(&[0x80, 0x41, 0x93, 0]), [0x90, 0]);
    open_isdr(&mut host); // includes a warm reset
    assert_eq!(&command(&mut host, 0xbf2d, &[])[..2], [0xbf, 0x2d]);
    assert_eq!(host.transmit(&select), [0x90, 0]);
    assert_eq!(
        host.transmit(&[0x80, 0x40, 0, 0, 6]),
        [0, 127, 1, 0x93, 1, 1, 0x90, 0]
    );
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the generated VESTA-HANDLER UPP"]
fn edit_handler_cursor_survives_host_restart() {
    toolkit_restart_traces(
        "VESTA-HANDLER",
        [
            include_str!("../../../vesta-testkit/fixtures/javacard/handler.apdus"),
            include_str!("../../../vesta-testkit/fixtures/javacard/handler-reopen.apdus"),
        ],
    );
}

#[test]
#[ignore = "requires the generated VESTA-FILE-EVENT UPP"]
fn toolkit_file_event_traces_survive_host_restart() {
    toolkit_restart_traces(
        "VESTA-FILE-EVENT",
        [
            include_str!("../../../vesta-testkit/fixtures/javacard/file-event.apdus"),
            include_str!("../../../vesta-testkit/fixtures/javacard/file-event-reopen.apdus"),
        ],
    );
}

#[test]
#[ignore = "requires the generated VESTA-ACTIVITY-EVENTS UPP"]
fn event_list_negotiation_and_downloads_survive_host_restart() {
    toolkit_restart_traces(
        "VESTA-ACTIVITY-EVENTS",
        [
            include_str!("../../../vesta-testkit/fixtures/javacard/activity-events.apdus"),
            include_str!("../../../vesta-testkit/fixtures/javacard/activity-events-reopen.apdus"),
        ],
    );
}

#[test]
#[ignore = "requires the generated VESTA-POLLING UPP"]
fn polling_negotiation_and_registrations_survive_host_restart() {
    toolkit_restart_traces(
        "VESTA-POLLING",
        [
            include_str!("../../../vesta-testkit/fixtures/javacard/polling.apdus"),
            include_str!("../../../vesta-testkit/fixtures/javacard/polling-reopen.apdus"),
        ],
    );
}

#[test]
#[ignore = "requires the generated VESTA-TERMINAL-CAPABILITY UPP"]
fn rel17_negotiation_commits_the_interval_with_the_callback() {
    let lab = std::env::var_os("VESTA_TEST_LAB").unwrap();
    let upp = std::fs::read(Path::new(&lab).join("smdpp-data/upp/VESTA-TERMINAL-CAPABILITY.der"))
        .unwrap();
    let path = database_with_upp("rel17-poll", &upp, None);
    let mut host = open_ota_terminal(&path, None);
    applet_trace(
        &mut host,
        "01A4040C07F0564553540101 9000\n\
         8010000021000060000100000000000000000000000000000000000000000000000000000004 910E\n\
         801200000E D00C81030105008202818299011C9000\n\
         801400000C810301050082028281830100 9000\n\
         8142000F 9000\n\
         80C200000DD60B99011C820282818402011E00 9101028402010F9000\n\
         80C200000DD60B99011C820282818402010A00 9000\n\
         8141000007 00240003D6000A9000",
    );
    host.db
        .fail_write(Fault::new(Write::Insert, "applet_fields"));
    applet_trace(&mut host, "80C200000DD60B99011C820282818402010500 6581");
    drop(host);
    // The power-on capability event is the fourth committed callback. The
    // first poll command must still use the last committed interval (10 s).
    let mut host = open_ota_terminal(&path, None);
    applet_trace(
        &mut host,
        "01A4040C07F0564553540101 9000\n\
         8141000007 0083000407000A9000\n\
         8010000003000060 910F\n\
         801200000F D00D8103010300820281828402010A9000",
    );
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the generated VESTA-TIMER UPP"]
fn timer_expirations_reach_the_same_owner_after_host_restart() {
    toolkit_restart_traces(
        "VESTA-TIMER",
        [
            concat!(
                include_str!("../../../vesta-testkit/fixtures/javacard/timer.apdus"),
                include_str!("../../../vesta-testkit/fixtures/javacard/ecat-timer-start.apdus"),
                include_str!("../../../vesta-testkit/fixtures/javacard/ecat-timer-expire.apdus")
            ),
            include_str!("../../../vesta-testkit/fixtures/javacard/timer-reopen.apdus"),
        ],
    );
}

#[test]
#[ignore = "requires the generated VESTA-PROACTIVE UPP"]
fn proactive_send_returns_the_terminal_result_to_the_waiting_method() {
    toolkit_restart_traces(
        "VESTA-PROACTIVE",
        [
            include_str!("../../../vesta-testkit/fixtures/javacard/proactive.apdus"),
            include_str!("../../../vesta-testkit/fixtures/javacard/proactive-reopen.apdus"),
        ],
    );
}

#[test]
#[ignore = "requires the generated VESTA-AVAILABLE UPP"]
fn handler_available_uses_priority_and_rotates_peers_until_they_return() {
    toolkit_restart_traces(
        "VESTA-AVAILABLE",
        [
            include_str!("../../../vesta-testkit/fixtures/javacard/available.apdus"),
            include_str!("../../../vesta-testkit/fixtures/javacard/available-reopen.apdus"),
        ],
    );
}

#[test]
#[ignore = "requires the generated VESTA-CALL-EVENT UPP"]
fn exclusive_call_control_registration_survives_host_restart() {
    toolkit_restart_traces(
        "VESTA-CALL-EVENT",
        [
            include_str!("../../../vesta-testkit/fixtures/javacard/call-event.apdus"),
            include_str!("../../../vesta-testkit/fixtures/javacard/call-event-reopen.apdus"),
        ],
    );
}

#[test]
#[ignore = "requires the generated VESTA-CALL-EVENT UPP"]
fn csim_call_and_sms_control_use_their_own_service_table_after_restart() {
    let path = ota_database("csim-control", "VESTA-CALL-EVENT.der", None);
    for trace in [
        include_str!("../../../vesta-testkit/fixtures/javacard/csim-control.apdus"),
        include_str!("../../../vesta-testkit/fixtures/javacard/csim-control-reopen.apdus"),
    ] {
        applet_trace(&mut open_ota_terminal(&path, None), trace);
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the generated VESTA-MMS-TRANSFER UPP"]
fn mms_transfer_status_survives_host_restart() {
    toolkit_restart_traces(
        "VESTA-MMS-TRANSFER",
        [
            include_str!("../../../vesta-testkit/fixtures/javacard/mms-transfer.apdus"),
            include_str!("../../../vesta-testkit/fixtures/javacard/mms-transfer-reopen.apdus"),
        ],
    );
}

fn toolkit_restart_traces(order: &str, traces: [&str; 2]) {
    let lab = std::env::var_os("VESTA_TEST_LAB").expect("run prepare-lab.py");
    let upp = std::fs::read(Path::new(&lab).join(format!("smdpp-data/upp/{order}.der"))).unwrap();
    let path = std::env::temp_dir().join(format!("vesta-{order}-{}.redb", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Store::open(&path).unwrap();
    insert_profile(&db, &upp, 2, true, &vesta_card::FIRST_ISDP_AID);
    drop(db);
    for trace in traces {
        let mut host = Host::open(&path, None).unwrap();
        assert_eq!(host.power_on(), vesta_card::ATR);
        applet_trace(&mut host, trace);
    }
    std::fs::remove_file(path).unwrap();
}
