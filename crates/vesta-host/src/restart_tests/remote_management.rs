use super::*;
use crate::storage::access::card as card_records;
use crate::storage::access::profiles as profile_records;
use crate::storage::access::registry as registry_records;
#[cfg(test)]
use crate::storage::testing::{Fault, Write};

#[test]
#[ignore = "requires the controlled RAM-only order from prepare-lab.py"]
fn ram_without_rfm_accepts_broadcast_and_sms_record_after_reopen() {
    let path = ota_database("ram-bearers", "VESTA-RAM-RECORD.der", None);
    let mut host = open_ota_terminal(&path, None);
    assert!(host
        .card
        .active_profile()
        .unwrap()
        .image
        .rfm_instances()
        .next()
        .is_none());

    // Two pySim SCP80 packets for GET DATA FF21 on the same RAM domain.
    let mut broadcast = hex("80c2000060d25e820283818c58000110804411");
    broadcast.extend(hex(
        "0028151e001212c00003dc5d2f8e31fb5ac0fb1e9c9da32c9f47715b4b978f59067ff5ff79dc050c44a8",
    ));
    broadcast.resize(101, 0);
    assert_eq!(host.transmit(&broadcast), hex("9000"));
    let counter = |host: &Host| -> u64 {
        host.db
            .query_row(registry_records::SCP80_COUNTERS_VALUE_BY_ALL, [], |r| {
                r.get(0)
            })
            .unwrap()
    };
    assert_eq!(counter(&host), 4);
    drop(host);

    let mut host = open_ota_terminal(&path, None);
    assert_eq!(
        host.transmit(&hex("00a4040c0ca0000000871002ff49ff0589")),
        hex("9000")
    );
    assert_eq!(host.transmit(&hex("00a4000c026f3c")), hex("9000"));
    let mut update = hex("00dc0104b003029132400291217ff6622191000000002d027000");
    update.extend(hex(
        "0028151e001212c00003fd19525133f9402bf4630d7ad3fec4e5fabe27e5aaf7f7041ff251ceb12eb686",
    ));
    update.resize(5 + 176, 0xff);
    assert_eq!(host.transmit(&update), hex("9000"));
    assert_eq!(counter(&host), 5);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

fn early_direct_download() -> Vec<u8> {
    // pySim SCP80, counter 4: request an early SMS-DELIVER-REPORT, then lock RFM.
    hex(concat!(
        "80c2000053d151820283818b4b400291217ff6622191000000003d0270000038151e191212c00003",
        "44d33e4aa616bf62e49dbfcc87ceb4fdb7754044d615c168ba95d77c8f31b67263104788486792ac704bf922005be1f1"
    ))
}

#[test]
#[ignore = "requires the controlled RAM order from prepare-lab.py"]
fn ram_early_sms_runs_the_tail_only_after_final_delivery() {
    // pySim SCP80: nine GET DATA 0066 commands, 81 01 82, then lock the RFM.
    // The prefix produces a multipart SMS-SUBMIT response.
    let envelope = hex(concat!(
        "80c2000084d18181820283818b7b400291217ff6622191000000006d0270000068151e391212c000",
        "036591819419b161500bf5532a3e4c1d18f035826b4ec411d770d90be383842db1255f9f86596354",
        "a70af7a733cc68d4f7be87bc4c23276c4d909df7a4ea696aa06eec7f77253e6660ec8cd3bde504f5",
        "9b3a23be356ae03246f6630a13551e4b1c00"
    ));
    let profile = hex("801000000400000002");
    let success = hex("801400000c810301130082028281830100");
    let refused = hex("801400000d81030113008202828183022100");
    let state = |host: &Host| {
        host.card
            .active_profile()
            .unwrap()
            .image
            .native_application_state(&hex("f056455354d001"))
    };
    for outcome in ["performed", "refused", "reset"] {
        let path = ota_database(&format!("early-sms-{outcome}"), "VESTA-RAM.der", None);
        let mut host = Host::open(&path, None).unwrap();
        host.power_on();
        assert_eq!(host.transmit(&profile), hex("9000"));
        let mut notice = host.transmit(&envelope);
        let mut parts = 0;
        loop {
            assert_eq!(notice[0], 0x91);
            let fetched = host.transmit(&hex("8012000000"));
            assert_eq!(fetched[0], 0xd0);
            assert_eq!(state(&host), Some(3));
            parts += 1;
            if outcome == "reset" && parts == 1 {
                drop(host);
                host = Host::open(&path, None).unwrap();
                host.power_on();
                notice = host.transmit(&profile);
                assert_eq!(host.transmit(&hex("8012000000")), fetched);
                assert_eq!(notice[0], 0x91);
            }
            notice = host.transmit(if outcome == "refused" {
                &refused
            } else {
                &success
            });
            if notice == hex("9000") {
                break;
            }
        }
        if outcome != "refused" {
            assert!(parts > 1);
        }
        assert_eq!(host.transmit(&hex("8012000000")), hex("6985"));
        let expected = if outcome == "performed" { 0x83 } else { 3 };
        assert_eq!(state(&host), Some(expected));
        drop(host);
        let mut host = Host::open(&path, None).unwrap();
        host.power_on();
        assert_eq!(state(&host), Some(expected));
        let counter: u64 = host
            .db
            .query_row(registry_records::SCP80_COUNTERS_VALUE_BY_ALL, [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(counter, 4);
        drop(host);
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
#[ignore = "requires the controlled RAM order from prepare-lab.py"]
fn direct_ram_tail_waits_for_receipt_delivery_across_t0_and_t1() {
    let download = early_direct_download();
    let state = |host: &Host| {
        host.card
            .active_profile()
            .unwrap()
            .image
            .native_application_state(&hex("f056455354d001"))
    };
    for (name, t0, interrupted) in [
        ("t1", false, false),
        ("t0", true, false),
        ("interleave", true, true),
        ("power-loss", false, true),
        ("pipe-reset", false, true),
    ] {
        let path = ota_database(&format!("early-direct-{name}"), "VESTA-RAM.der", None);
        let mut host = Host::open(&path, None).unwrap();
        host.power_on();
        let mut cmd = download.clone();
        if t0 {
            host.set_protocol(vesta_ccid::Protocol::T0);
        } else {
            cmd.push(0);
        }
        let mut response = host.transmit(&cmd);
        if t0 {
            assert_eq!(response[0], 0x61);
            host.response_delivered(&response);
            let prefix = host.transmit(&hex("80c0000007"));
            assert_eq!(prefix.len(), 9);
            assert_eq!(prefix[7], 0x61);
            host.response_delivered(&prefix);
            assert_eq!(state(&host), Some(3));
            if interrupted {
                host.transmit(&hex("00a4000c023f00"));
            }
            response = host.transmit(&[0x80, 0xc0, 0, 0, prefix[8]]);
        }
        assert_eq!(state(&host), Some(3));
        if !interrupted {
            assert!(response.len() > 2 && response.ends_with(&[0x90, 0]));
            host.response_delivered(&response);
            assert_eq!(state(&host), Some(0x83));
        } else if name == "pipe-reset" {
            host.response_abandoned();
            host.response_delivered(&response);
            assert_eq!(state(&host), Some(3));
        } else if t0 {
            assert_eq!(response.len(), 2);
            host.response_delivered(&response);
        }
        drop(host);
        let mut host = Host::open(&path, None).unwrap();
        host.power_on();
        assert_eq!(state(&host), Some(if interrupted { 3 } else { 0x83 }));
        let counter: u64 = host
            .db
            .query_row(registry_records::SCP80_COUNTERS_VALUE_BY_ALL, [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(counter, 4);
        drop(host);
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
#[ignore = "requires the controlled RAM order from prepare-lab.py"]
fn sdk_reports_committed_response_when_ota_delivery_fails() {
    let mut download = early_direct_download();
    download.push(0);
    for protocol in [crate::Protocol::T0, crate::Protocol::T1] {
        for fail_delivery in [false, true] {
            let path = ota_database(
                &format!("sdk-delivery-{protocol:?}-{fail_delivery}"),
                "VESTA-RAM.der",
                None,
            );
            let mut card = crate::Card::open(&path, Default::default()).unwrap();
            if fail_delivery {
                card.host
                    .db
                    .fail_write(Fault::new(Write::Insert, "gp_records"));
            }
            let mut session = card.power_on(protocol).unwrap();
            let result = session.transmit(&download);
            let reply = if fail_delivery {
                let Err(crate::HostError::AfterResponse { response, .. }) = result else {
                    panic!("expected a committed response, got {result:?}");
                };
                assert!(matches!(
                    session.reset(),
                    Err(crate::HostError::RequiresReopen)
                ));
                response
            } else {
                result.unwrap()
            };
            assert!(!reply.data().is_empty());
            assert_eq!(reply.status_word(), 0x9000);
            session.power_off();
            drop(card);
            let host = Host::open(&path, None).unwrap();
            let state = host
                .card
                .active_profile()
                .unwrap()
                .image
                .native_application_state(&hex("f056455354d001"));
            assert_eq!(state, Some(if fail_delivery { 3 } else { 0x83 }));
            let counter: u64 = host
                .db
                .query_row(registry_records::SCP80_COUNTERS_VALUE_BY_ALL, [], |r| {
                    r.get(0)
                })
                .unwrap();
            assert_eq!(counter, 4);
            drop(host);
            std::fs::remove_file(path).unwrap();
        }
    }
}

#[test]
#[ignore = "requires the controlled RFM-TRANSFER order from prepare-lab.py"]
fn rfm_transfer_rolls_back_its_owner_and_ota_counter_on_interrupted_commit() {
    let path = ota_database("rfm-extradition", "VESTA-RFM-TRANSFER.der", None);
    // Independent pySim SMS-PP, counter 4, INSTALL [for extradition] then GET RESPONSE.
    let envelope = hex(concat!(
        "80c2000053d151820283818b4b400291217ff6622191000000003d027000003815",
        "1e191212c00003804903f062fe2ed9047f54c2305bcd1433125ae8ba1d2bf44b0ba330dc85a244457e6e9fb61ab445ce90bb4ae648e75b00",
    ));
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    let before = host.card.free_nvm_bytes;
    host.db
        .fail_write(Fault::new(Write::Insert, "gp_records").prefix("fields", &[170u8]));
    assert_eq!(host.transmit(&envelope), hex("6581"));
    drop(host);
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    let owner = |host: &Host| {
        let profile = host.card.active_profile().unwrap();
        profile.rfm_target([0xb0, 0xff, 1]).unwrap().1.aid.to_vec()
    };
    assert_eq!(owner(&host), hex("f056455354d0"));
    assert_eq!(host.card.free_nvm_bytes, before);
    assert!(host.transmit(&envelope).ends_with(&[0x90, 0]));
    drop(host);
    let host = Host::open(&path, None).unwrap();
    assert_eq!(owner(&host), hex("f056455354d1"));
    assert!(host.card.free_nvm_bytes < before);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the controlled RAM order from prepare-lab.py"]
fn ram_lock_and_counter_roll_back_together_when_registry_write_fails() {
    let path = ota_database("ram-rollback", "VESTA-RAM.der", None);
    // pySim SCP80: counter 4, SET STATUS to lock the SSD's associated RFM.
    let envelope = hex(concat!(
        "80c2000043d141820283818b3b400291217ff6622191000000002d027000",
        "0028151e191212c00003b212d6c23c46789efbdd788c10ad797fbc3d8953addf106324802a0fa7a91ab300"
    ));
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    host.db.fail_write(Fault::new(Write::Insert, "gp_records"));
    assert_eq!(host.transmit(&envelope), hex("6581"));
    drop(host);

    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    let aid = hex("f056455354d001");
    let state = |host: &Host| {
        host.card
            .active_profile()
            .unwrap()
            .image
            .native_application_state(&aid)
    };
    assert_eq!(state(&host), Some(3));
    let counters: usize = host
        .db
        .query_row(registry_records::COUNT_SCP80_COUNTERS, [], |r| r.get(0))
        .unwrap();
    assert_eq!(counters, 0);
    let receipt = host.transmit(&envelope);
    assert!(receipt.len() > 2 && receipt.ends_with(&[0x90, 0]));
    drop(host);
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    assert_eq!(state(&host), Some(0x83));
    let counter: u64 = host
        .db
        .query_row(registry_records::SCP80_COUNTERS_VALUE_BY_ALL, [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(counter, 4);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the controlled OTA-RFM order from prepare-lab.py"]
fn multipart_rfm_keeps_routing_across_reopen() {
    let path = ota_rfm_database("multipart");
    let packet = hex(include_str!("../../../vesta-testkit/fixtures/ota-rfm-multipart.hex").trim());
    let segment = |seq, marked, data: &[u8]| {
        let mut header = vec![8, 4, 0x12, 0x34, 3, seq];
        if marked {
            header.extend([0x70, 0]);
        }
        let mut tpdu = hex("400291217ff662219100000000");
        tpdu.extend([(1 + header.len() + data.len()) as u8, header.len() as u8]);
        tpdu.extend(header);
        tpdu.extend(data);
        let mut fields = hex("82028381");
        fields.extend(der::wrap(0x8b, &tpdu));
        let body = der::wrap(0xd1, &fields);
        let mut apdu = vec![0x80, 0xc2, 0, 0, body.len() as u8];
        apdu.extend(body);
        apdu.push(0);
        apdu
    };
    let open = || {
        let mut host = Host::open(&path, None).unwrap();
        host.power_on();
        host
    };
    let mut host = open();
    let first = segment(1, true, &packet[..131]);
    assert_eq!(host.transmit(&first), hex("9000"));
    assert_eq!(host.transmit(&first), hex("9000"));
    drop(host);
    let mut host = open();
    // The same bytes without the CPI cannot overwrite the stored first segment.
    assert_eq!(
        host.transmit(&segment(1, false, &packet[..131])),
        hex("6a80")
    );
    assert_eq!(
        host.transmit(&segment(3, true, &packet[264..])),
        hex("6a80")
    );
    assert_eq!(
        host.transmit(&segment(3, false, &packet[264..])),
        hex("9000")
    );
    assert_eq!(
        host.card.profiles()[0].image.content(&[], 0x2f71).unwrap(),
        hex("1234")
    );
    let receipt = host.transmit(&segment(2, false, &packet[131..264]));
    assert!(receipt.starts_with(&[2, 0x71, 0]) && receipt.ends_with(&[0x90, 0]));
    drop(host);
    let host = open();
    assert_eq!(
        host.card.profiles()[0].image.content(&[], 0x2f71).unwrap(),
        hex("89ab")
    );
    assert_eq!(
        host.db
            .query_row(registry_records::SCP80_COUNTERS_VALUE_BY_ALL, [], |r| r
                .get::<_, u64>(0))
            .unwrap(),
        9
    );
    for table in ["cat_sms_parts", "cat_sms_assembled", "cat_sms_pp"] {
        let count = host.db.record_count(table);
        assert_eq!(count, 0, "{table}");
    }
    drop(host);
    std::fs::remove_file(path).unwrap();
}

fn rfm_write_envelope() -> Vec<u8> {
    // pySim envelope with counter 4, selecting 2F71, writing ABCD and reading it back.
    hex(concat!(
        "80c2000053d151820283818b4b400291217ff6622191000000003d0270000038151e191212b0ff01",
        "d9e98163214277776cd555e19e07379c6b3bf0682ce9d9697ee56bfa42941fcfc",
        "d065db5a2bd6b5fb10053269438c90b00"
    ))
}

#[test]
#[ignore = "requires the controlled OTA-RFM order from prepare-lab.py"]
fn rfm_replay_state_preserves_mep_mode_and_profile_port() {
    for mode in [MepMode::B, MepMode::A2, MepMode::A1] {
        let path = ota_database("port", "VESTA-OTA-RFM.der", Some((1, mode)));
        let open = || open_ota_terminal(&path, Some(mode));
        let mut host = open();
        let request = rfm_write_envelope();
        let receipt = host.transmit(&request);
        assert!(receipt.starts_with(&[2, 0x71, 0]) && receipt.ends_with(&[0x90, 0]));
        drop(host);
        let mut host = open();
        assert_eq!(host.card.profiles()[0].assigned_port(), Some(1));
        assert_eq!(
            host.card.profiles()[0].image.content(&[], 0x2f71).unwrap(),
            hex("abcd")
        );
        let replay = host.transmit(&request);
        assert!(replay.starts_with(&[2, 0x71, 0]) && replay.ends_with(&[0x90, 0]));
        assert_ne!(replay, receipt);
        assert_eq!(
            host.db
                .query_row(registry_records::SCP80_COUNTERS_VALUE_BY_ALL, [], |r| r
                    .get::<_, u64>(0))
                .unwrap(),
            4
        );
        drop(host);
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
#[ignore = "requires the controlled OTA-RFM order from prepare-lab.py"]
fn rfm_counter_and_file_commit_together_after_reopen() {
    let path = ota_database("atomic", "VESTA-OTA-RFM.der", None);
    let request = rfm_write_envelope();
    let open = || {
        let mut host = Host::open(&path, None).unwrap();
        assert_eq!(host.power_on(), vesta_card::ATR);
        host
    };
    let mut host = open();
    host.db
        .fail_write(Fault::new(Write::Insert, "profile_files").field("fid", 0x2f71));
    assert_eq!(host.transmit(&request), hex("6581"));
    drop(host);
    let mut host = open();
    let file = |host: &Host| {
        host.card.profiles()[0]
            .image
            .content(&[], 0x2f71)
            .unwrap()
            .to_vec()
    };
    let count = |host: &Host| {
        host.db
            .query_row(registry_records::COUNT_SCP80_COUNTERS, [], |r| {
                r.get::<_, u32>(0)
            })
            .unwrap()
    };
    assert_eq!(file(&host), hex("1234"));
    assert_eq!(count(&host), 0);
    let receipt = host.transmit(&request);
    assert!(receipt.starts_with(&[2, 0x71, 0]) && receipt.ends_with(&[0x90, 0]));
    drop(host);
    let host = open();
    assert_eq!(file(&host), hex("abcd"));
    assert_eq!(count(&host), 1);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the controlled OTA-RFM order from prepare-lab.py"]
fn rfm_pin_retry_and_replay_counter_commit_together() {
    let path = ota_rfm_database("pin-retry");
    let open = || {
        let mut host = Host::open(&path, None).unwrap();
        host.power_on();
        host
    };
    // pySim-generated SMS-PP for an incorrect ADM1 VERIFY, counter 4, no PoR.
    let request = hex(concat!(
        "80c2000043d141820283818b3b400291217ff6622191000000002d0270000028151e001212b0ff01",
        "31d651c4cb54b98be58ae5c2c09be3c188c59a35c60c0c4113801a835538538c00"
    ));
    let query = hex("0020000a");
    let mut host = open();
    assert_eq!(host.transmit(&query), hex("63ca"));
    host.db.fail_write(Fault::new(Write::Update, "pin_state"));
    assert_eq!(host.transmit(&request), hex("6581"));
    drop(host);

    let mut host = open();
    assert_eq!(host.transmit(&query), hex("63ca"));
    assert_eq!(host.transmit(&request), hex("9000"));
    drop(host);

    let mut host = open();
    assert_eq!(host.transmit(&query), hex("63c9"));
    assert_eq!(host.transmit(&request), hex("9000"));
    assert_eq!(host.transmit(&query), hex("63c9"));
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the TS.48 UPP in VESTA_TS48_DER"]
fn reopen_rejects_rfm_referencing_an_absent_adf() {
    let path =
        std::env::temp_dir().join(format!("vesta-rfm-absent-adf-{}.redb", std::process::id()));
    let mut upp = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Store::open(&path).unwrap();
    insert_profile(&db, &upp, 2, true, &vesta_card::FIRST_ISDP_AID);
    // Make the RFM refer to an absent ADF without changing its DER framing.
    let link = hex("30188010a0000003431002f310ffff89020000ff");
    let offset = upp.windows(link.len()).position(|v| v == link).unwrap();
    upp[offset + 4] = 0xfe;
    assert!(profile_image(&upp).is_err());
    db.execute(profile_records::SET_PROFILES_UPP, [&upp])
        .unwrap();
    drop(db);
    assert!(Host::open(&path, None).is_err());
    std::fs::remove_file(path).unwrap();
}

#[test]
fn remote_file_watches_survive_reopen_before_any_ota_message() {
    let archive = Path::new(
        "../vesta-testkit/fixtures/standards/GSMA_TS48_eSIM_GTP_Profile_Package-v2.0.zip",
    );
    let fixture = std::process::Command::new("unzip")
        .arg("-p")
        .arg(archive)
        .arg("TS48 V2 eSIM_GTP_SAIP2.1_NoBERTLV.rename2der")
        .output()
        .unwrap();
    assert!(fixture.status.success());
    let mut package = fixture.stdout;
    let end = package.split_off(package.len() - 9);
    package.extend(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/remote-file-event.der"
    ));
    package.extend(end);
    let path = std::env::temp_dir().join(format!("vesta-remote-watch-{}.redb", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Store::open(&path).unwrap();
    insert_profile(&db, &package, 2, true, &vesta_card::FIRST_ISDP_AID);
    drop(db);
    let open = || {
        let mut host = Host::open(&path, None).unwrap();
        host.power_on();
        assert_eq!(host.transmit(&hex("01a4040c07f0564553540101")), [0x90, 0]);
        host
    };
    let mut host = open();
    assert_eq!(host.transmit(&hex("8140000103013f00")), [0x90, 0]);
    assert_eq!(host.transmit(&hex("8140000003013f00")), [0x90, 0]);
    drop(host);
    let mut host = open();
    assert_eq!(host.transmit(&hex("814200000b"))[0], 1);
    assert_eq!(host.transmit(&hex("814200010b"))[0], 1);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the controlled OTA-RFM order from prepare-lab.py"]
fn authenticated_sms_record_commits_only_supported_rfm_and_preserves_tpdu() {
    let lab = std::env::var_os("VESTA_TEST_LAB").unwrap();
    let package = std::fs::read(Path::new(&lab).join("smdpp-data/upp/VESTA-OTA-RFM.der")).unwrap();
    let path = std::env::temp_dir().join(format!("vesta-ota-record-{}.redb", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Store::open(&path).unwrap();
    insert_profile(&db, &package, 2, true, &vesta_card::FIRST_ISDP_AID);
    drop(db);
    let open_sms = || {
        let mut host = Host::open(&path, None).unwrap();
        assert_eq!(host.power_on(), vesta_card::ATR);
        for select in ["00a4040c0ca0000000871002ff49ff0589", "00a4000c026f3c"] {
            assert_eq!(host.transmit(&hex(select)), hex("9000"));
        }
        host
    };
    let update = |header: &[u8], data: &[u8]| {
        let mut cmd = hex("00dc0104b003029132400291217ff662219100000000");
        cmd.push((header.len() + data.len()) as u8);
        cmd.extend_from_slice(header);
        cmd.extend_from_slice(data);
        cmd.resize(5 + 176, 0xff);
        cmd
    };
    let write = |host: &mut Host, header: &[u8], data: &[u8]| {
        let cmd = update(header, data);
        assert_eq!(host.transmit(&cmd), hex("9000"));
        assert_eq!(
            host.transmit(&hex("00b20104b0")),
            [&cmd[5..], &[0x90, 0]].concat()
        );
    };
    let check = |host: &Host, value: [u8; 2], counter: Option<u64>| {
        assert_eq!(
            host.card.profiles()[0].image.content(&[], 0x2f71),
            Some(value.as_slice())
        );
        assert_eq!(
            host.db
                .query_row(registry_records::MAX_SCP80_COUNTERS, [], |row| row
                    .get::<_, Option<u64>>(0))
                .unwrap(),
            counter
        );
    };
    // Public pySim fixtures: SELECT 2F71, UPDATE BINARY with the counter repeated.
    let needs_report =
        hex("0028151e191212b0ff01af3828472f54ca692df066205d0ddac641cd77ed3254f2d03f6ab45a5b1ea405");
    let fourth =
        hex("0028151e001212b0ff011fb5998172248b948b990ed23d9c967f047bf41f91d404b18ad72a95d188634e");
    let fifth =
        hex("0028151e001212b0ff010544f396ab22c680ea73652139b85356a590afdaee938f4d5ca27b6945ebe68a");
    let mut host = open_sms();
    let single = [2, 0x70, 0];
    write(&mut host, &single, &needs_report);
    check(&host, [0x12, 0x34], None);
    let mut corrupted = fourth.clone();
    *corrupted.last_mut().unwrap() ^= 1;
    write(&mut host, &single, &corrupted);
    check(&host, [0x12, 0x34], None);
    write(&mut host, &single, &fourth);
    check(&host, [4, 4], Some(4));
    let (first, last) = fifth.split_at(27);
    write(&mut host, &[5, 0, 3, 1, 2, 2], last);
    drop(host);
    let mut host = open_sms();
    check(&host, [4, 4], Some(4));
    let first_header = [7, 0, 3, 1, 2, 1, 0x70, 0];
    let previous = host.transmit(&hex("00b20104b0"));
    host.db
        .fail_write(Fault::new(Write::Insert, "profile_files").field("fid", 0x6f3c));
    assert_eq!(host.transmit(&update(&first_header, first)), hex("6581"));
    drop(host);
    let mut host = open_sms();
    assert_eq!(host.transmit(&hex("00b20104b0")), previous);
    check(&host, [4, 4], Some(4));
    write(&mut host, &first_header, first);
    check(&host, [5, 5], Some(5));
    write(&mut host, &single, &fourth);
    check(&host, [5, 5], Some(5));
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the controlled OTA-RFM order from prepare-lab.py"]
fn durable_rfm_ber_chain_survives_restart_and_rolls_back_with_the_packet_counter() {
    let path = ota_rfm_database("durable-chain");
    // pySim SMS-PP download vectors. Counter 4 selects a BER EF and begins
    // a write under 83 01 11. Counter 5 finishes through an alias of the same instance.
    let first = hex(concat!(
        "80c2000053d151820283818b4b400291217ff6622191000000003d0270000038151e001212b0ff01",
        "3fe651fb6ffd86c57b8d045c91d9fdb2280c3862233d9b03d7ffdc069c54552a",
        "76cc8b938e57f4c87ec1c9a12968df6600"
    ));
    let last = hex(concat!(
        "80c2000043d141820283818b3b400291217ff6622191000000002d0270000028151e001212b0ff02",
        "37ef43a0207d363c807c60ba81118df87ebf06fa3c13e79f2e343e19e50bce1b00"
    ));
    let open = || {
        let mut host = Host::open(&path, None).unwrap();
        assert_eq!(host.power_on(), vesta_card::ATR);
        host
    };
    let select = hex("00a4000c022f72");
    let get = hex("80cb0080018100");
    let mut host = open();
    // A skipped checkpoint write must roll back the packet counter too.
    host.db.fail_write(Fault::new(Write::Insert, "rfm_chains"));
    assert_eq!(host.transmit(&first), hex("6581"));
    drop(host);
    let mut host = open();
    assert_eq!(host.transmit(&first), hex("9000"));
    drop(host);

    let mut host = open();
    assert_eq!(host.transmit(&select), hex("9000"));
    assert_eq!(host.transmit(&get), hex("6985"));
    host.db.fail_write(Fault::new(Write::Delete, "rfm_chains"));
    assert_eq!(host.transmit(&last), hex("6581"));
    drop(host);

    let mut host = open();
    assert_eq!(host.transmit(&select), hex("9000"));
    assert_eq!(host.transmit(&get), hex("6985"));
    assert_eq!(host.transmit(&last), hex("9000"));
    assert_eq!(host.transmit(&get), hex("8103a1b2c39000"));
    drop(host);
    let mut host = open();
    assert_eq!(
        host.db
            .query_row(card_records::COUNT_RFM_CHAINS, [], |r| r.get::<_, usize>(0))
            .unwrap(),
        0
    );
    assert_eq!(host.transmit(&select), hex("9000"));
    assert_eq!(host.transmit(&get), hex("8103a1b2c39000"));
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn es6_profile_names_survive_redb_rollback_and_reopen() {
    let upp = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.6.15-v2.der");
    let path = database_with_upp("es6-profile-names", upp, None);
    let open = || {
        let mut host = Host::open(&path, None).unwrap();
        open_isdr(&mut host);
        host
    };
    let update = |host: &mut Host, names: &[u8]| {
        let mut script = hex("80e6200016000010a0000005591010ffffffff8900000f00000000");
        let body = der::wrap(0xbf2a, names);
        script.extend([0x80, 0xe2, 0x90, 0, body.len() as u8]);
        script.extend(body);
        host.card_transaction(|card, backend| {
            card.execute_ota_script_with([0xb2, 1, 0], &script, 32, backend)
                .unwrap()
        })
    };
    let query = |host: &mut Host| command(host, 0xbf2d, &[0x5c, 2, 0x91, 0x92]);
    let mut host = open();
    let original = query(&mut host);
    let empty = [0x91, 0, 0x92, 0];
    host.db.fail_next_commit();
    let error = update(&mut host, &empty).unwrap_err();
    assert!(
        error.to_string().contains("injected card commit failure"),
        "{error}"
    );
    drop(host);
    let mut host = open();
    assert_eq!(query(&mut host), original);
    assert_eq!(update(&mut host, &empty).unwrap(), [2, 0x90, 0]);
    drop(host);
    let mut host = open();
    let expected = if vesta_card::RSP_V3 {
        "bf2d08a006e304910092009000"
    } else {
        "bf2d04a002e3009000"
    };
    assert_eq!(query(&mut host), hex(expected));
    assert_eq!(update(&mut host, &[0x92, 1, b'N']).unwrap(), [2, 0x90, 0]);
    drop(host);
    let host = open();
    let profile = &host.card.profiles()[0];
    assert_eq!(profile.name.as_deref(), Some("N"));
    assert_eq!(
        profile.provider.as_deref(),
        vesta_card::RSP_V3.then_some("")
    );
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the generated VESTA-RAM-METADATA UPP"]
fn ram_metadata_and_counter_commit_or_roll_back_together() {
    let path = ota_database("ram-metadata-rollback", "VESTA-RAM-METADATA.der", None);
    // pySim's controlled-ram-metadata install packet, including both STORE DATA blocks.
    let envelope = hex(concat!(
        "80c2000063d161820283818b5b400291217ff6622191000000004d0270000048151e191212000000",
        "b9a8ceb71a5dbf3f396db968eeb8381981aa4ef531653c69240a49736573683a79005c52bab8f99",
        "c055f98af4fcc999b457734395227abed99e962f3c5cca82000"
    ));
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    let original = host.card.profiles()[0].name.clone();
    host.db
        .fail_write(Fault::new(Write::Update, "profiles").changed("name"));
    let (wire_status, error) = host.command(&envelope).unwrap_err();
    assert_eq!(wire_status.0, 0x6581);
    assert!(matches!(error, HostError::Runtime(cause)
        if cause.to_string() == "injected Update failure in profiles"));
    assert!(matches!(host.check_ready(), Err(HostError::RequiresReopen)));
    drop(host);
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    assert_eq!(host.card.profiles()[0].name, original);
    let counter = |host: &Host| {
        host.db
            .query_row(registry_records::MAX_SCP80_COUNTERS, [], |r| {
                r.get::<_, Option<u64>>(0)
            })
            .unwrap()
    };
    assert_eq!(counter(&host), None);
    let receipt = host.transmit(&envelope);
    assert!(receipt.len() > 2 && receipt.ends_with(&[0x90, 0]));
    drop(host);
    let host = Host::open(&path, None).unwrap();
    assert_eq!(host.card.profiles()[0].name.as_deref(), Some("OK"));
    assert_eq!(counter(&host), Some(4));
    drop(host);
    std::fs::remove_file(path).unwrap();
}
