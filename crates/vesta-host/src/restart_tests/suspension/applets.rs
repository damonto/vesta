//! TS 102 241 §10.2 callbacks across APDU transactions and cold restarts.
use super::*;
use crate::storage::access::card as card_records;
use crate::storage::access::registry as registry_records;
#[cfg(test)]
use crate::storage::testing::{Fault, Write};

const SECOND: &str = "01a4040c07f0564553540102";
const COUNTERS: &str = "814000000a";
const ORDER: &str = "VESTA-SUSPENSION.der";

#[test]
#[ignore = "requires VESTA-SUSPENSION from prepare-lab.py"]
fn rel17_both_instances_receive_the_original_bounds_and_the_lower_limit() {
    let path = profile_database("applet-limits", ORDER);
    let mut host = open_ota_terminal(&path, None);
    exchange(&mut host, APPLET, "9000");
    exchange(&mut host, "814100fa", "9000"); // 250 s
    exchange(&mut host, "81420600", "9000"); // throw in both notifications
    exchange(&mut host, SECOND, "9000");
    exchange(&mut host, "81410103", "9000"); // 3 min
    let reply = host.transmit(&hex("8076000004008001050a"));
    assert_eq!(reply.len(), 12, "{reply:02x?}");
    assert_eq!(&reply[..2], [1, 3]);
    assert_eq!(&reply[10..], [0x90, 0]);
    let lifetime: u32 = host
        .db
        .query_row(
            card_records::REL17_BOTH_INSTANCES_RECEIVE_THE_ORIGINAL_BOUNDS_AND_THE_LOWER_LIMIT_UICC_SUSPENSION,
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(lifetime, 180_000);
    let mut resume = hex("8076010008");
    resume.extend_from_slice(&reply[2..10]);
    drop(host);

    let mut host = open_ota_terminal(&path, None);
    assert_eq!(host.transmit(&resume), hex("9000"));
    // The second instance is still selected. Both resumed with the volatile
    // marker written by suspendOperation and observed the original 5 min.
    for aid in [None, Some(APPLET)] {
        if let Some(aid) = aid {
            exchange(&mut host, aid, "9000");
        }
        exchange(&mut host, COUNTERS, "0101012b0080010501039000");
    }
    assert_eq!(host.transmit(&resume), hex("6985"));
    drop(host);
    let mut host = open_ota_terminal(&path, None);
    exchange(&mut host, APPLET, "9000");
    exchange(&mut host, COUNTERS, "010101000080010501039000");
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires VESTA-SUSPENSION from prepare-lab.py"]
fn rel17_applet_veto_stops_at_the_first_rejection_and_issues_no_token() {
    let path = profile_database("applet-veto", ORDER);
    let mut host = open_ota_terminal(&path, None);
    exchange(&mut host, APPLET, "9000");
    exchange(&mut host, "8076000004050101050a", "6a80");
    exchange(&mut host, "8076000004010601050a", "6a80");
    exchange(&mut host, "80760000040001010509", "6c0a");
    exchange(&mut host, COUNTERS, "000000000000000000009000");
    for setup in [
        "81420100", // uncaught ISOException with a valid limit
        "81420800", // return with an open transaction
        "8141ffff", // explicit rejection
        "81410501", // invalid time unit
        "81410000", // below one second
    ] {
        exchange(&mut host, "81420000", "9000");
        exchange(&mut host, setup, "9000");
        exchange(&mut host, "8076000004000101050a", "9864");
    }
    exchange(&mut host, COUNTERS, "050000000001010500009000");
    exchange(&mut host, SECOND, "9000");
    exchange(&mut host, COUNTERS, "000000000000000000009000");
    assert_eq!(
        host.db
            .query_row(card_records::COUNT_UICC_SUSPENSION, [], |r| r
                .get::<_, usize>(0))
            .unwrap(),
        0
    );
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires VESTA-SUSPENSION from prepare-lab.py"]
fn rel17_t0_get_response_preserves_the_negotiated_token() {
    let path = profile_database("applet-t0", ORDER);
    let mut host = open_ota_terminal(&path, None);
    exchange(&mut host, APPLET, "9000");
    exchange(&mut host, "814100ff", "9000");
    host.set_protocol(vesta_ccid::Protocol::T0);
    exchange(&mut host, "807600000400010105", "610a");
    let reply = host.transmit(&hex("80c000000a"));
    assert_eq!(reply.len(), 12, "{reply:02x?}");
    assert_eq!(&reply[..2], [0, 255]);
    assert_eq!(&reply[10..], [0x90, 0]);
    let mut resume = hex("8076010008");
    resume.extend_from_slice(&reply[2..10]);
    drop(host);

    let mut host = open_ota_terminal(&path, None);
    host.set_protocol(vesta_ccid::Protocol::T0);
    assert_eq!(host.transmit(&resume), hex("9000"));
    exchange(&mut host, COUNTERS, "0101012b0001010500ff9000");
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires VESTA-SUSPENSION from prepare-lab.py"]
fn rel17_suspension_and_resume_rollback_callback_writes_with_the_token() {
    let path = profile_database("applet-rollback", ORDER);
    let fail_write = |host: &Host| {
        host.db
            .fail_write(Fault::new(Write::Insert, "applet_fields"));
    };
    let mut host = open_ota_terminal(&path, None);
    exchange(&mut host, APPLET, "9000");
    fail_write(&host);
    exchange(&mut host, "8076000004000101050a", "6581");
    drop(host);

    let mut host = open_ota_terminal(&path, None);
    assert_eq!(
        host.db
            .query_row(card_records::COUNT_UICC_SUSPENSION, [], |r| r
                .get::<_, usize>(0))
            .unwrap(),
        0
    );
    exchange(&mut host, APPLET, "9000");
    exchange(&mut host, COUNTERS, "000000000000000000009000");
    let resume = suspend(&mut host); // both applets propose more than the terminal maximum
    drop(host);
    let mut host = open_ota_terminal(&path, None);
    fail_write(&host);
    assert_eq!(host.transmit(&resume), hex("6581"));
    drop(host);

    let mut host = open_ota_terminal(&path, None);
    assert_eq!(host.transmit(&resume), hex("9000"));
    exchange(&mut host, COUNTERS, "0101012b0001010501059000");
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires VESTA-TERMINAL-CAPABILITY from prepare-lab.py"]
fn rel17_cancelled_resume_replays_every_capability_before_the_next_reset() {
    for (reason, apdu, status) in [
        ("truncated", "807601000801", "6700"),
        ("parameter", "80760200", "6a86"),
        ("token-length", "807601000101", "6700"),
        (
            "unrelated",
            "00a4040c10a0000005591010ffffffff8900000100",
            "9000",
        ),
    ] {
        let path = profile_database(reason, "VESTA-TERMINAL-CAPABILITY.der");
        let mut host = open_ota_terminal(&path, None);
        exchange(&mut host, APPLET, "9000");
        exchange(&mut host, "814a9300", "9000");
        let resume = suspend(&mut host);
        drop(host);
        let mut host = open_ota_terminal(&path, None);
        exchange(&mut host, "80aa000005a903830103", "9000");
        let fields = |host: &Host| {
            host.db
                .query_row(registry_records::APPLET_FIELDS_FIELDS_BY_AID, [], |r| {
                    r.get::<_, Vec<u8>>(0)
                })
                .unwrap()
        };
        let before = fields(&host);
        exchange(&mut host, apdu, status);
        assert_ne!(
            fields(&host),
            before,
            "callbacks were deferred after {reason}"
        );
        // No other APDU may be needed to flush the queue. Each callback
        // reports REPLY_BUSY, including the one for the power-on capability.
        assert_eq!(
            host.db
                .query_row(card_records::COUNT_UICC_SUSPENSION, [], |r| r
                    .get::<_, usize>(0))
                .unwrap(),
            0
        );
        assert_eq!(host.transmit(&resume), hex("6985"));
        exchange(&mut host, APPLET, "9000");
        exchange(&mut host, "8141000007", "008300030700009000");
        drop(host);
        std::fs::remove_file(path).unwrap();
    }
}
