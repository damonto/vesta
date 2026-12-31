use crate::input::parse_eid;
use crate::runtime::personalisation::init;
use crate::runtime::Host;
use crate::storage::access::card as card_records;
use crate::storage::Store;
use vesta_ccid::ReaderCard;

pub(crate) fn child_test(name: &str) -> std::process::Command {
    // On Linux a concurrent build may replace the executable's directory entry.
    #[cfg(target_os = "linux")]
    let executable = "/proc/self/exe";
    #[cfg(not(target_os = "linux"))]
    let executable = std::env::current_exe().unwrap();
    let mut command = std::process::Command::new(executable);
    command.args(["--exact", name, "--ignored", "--test-threads=1"]);
    command
}

#[test]
fn eid_checksum_accepts_leading_zeroes_and_rejects_transposed_digits() {
    let eid = parse_eid("00909231222999923581290365443008").unwrap();
    assert_eq!(&eid[..3], &[0x00, 0x90, 0x92]);
    assert!(parse_eid("00909231222999923581290365443080").is_err());
}

#[test]
fn invalid_eids_are_rejected_at_personalisation_and_reopen() {
    let path = std::env::temp_dir().join(format!("vesta-invalid-eid-{}.redb", std::process::id()));
    let valid = parse_eid("00909231222999923581290365443008").unwrap();
    let mut non_decimal = valid;
    non_decimal[0] = 0xf0;
    let mut wrong_checksum = valid;
    wrong_checksum[15] = 0x80;
    for invalid in [non_decimal, wrong_checksum] {
        assert!(init(&path, invalid).is_err());
        assert!(!path.exists());
    }
    init(&path, valid).unwrap();
    for invalid in [non_decimal, wrong_checksum] {
        let db = Store::open(&path).unwrap();
        db.execute(card_records::SET_CARD_EID, [invalid.as_slice()])
            .unwrap();
        drop(db);
        assert!(Host::open(&path, None).is_err());
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
fn database_reopens_and_rejects_concurrent_cards() {
    let path = std::env::temp_dir().join(format!("vesta-reopen-{}.redb", std::process::id()));
    let eid = parse_eid("89001012012341234012345678901224").unwrap();
    init(&path, eid).unwrap();
    assert!(init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).is_err());
    let mut host = Host::open(&path, None).unwrap();
    assert!(Host::open(&path, None).is_err());
    assert_eq!(host.power_on(), vesta_card::ATR);
    drop(host);
    assert_eq!(Host::open(&path, None).unwrap().eid, eid);
    let db = Store::open(&path).unwrap();
    db.execute(card_records::INSERT_CARD_BY_EID, [[0; 16].as_slice()])
        .unwrap();
    drop(db);
    let error = Host::open(&path, None)
        .err()
        .expect("ambiguous card identity");
    assert_eq!(error.to_string(), "multiple matching card records");
    std::fs::remove_file(path).unwrap();
}
