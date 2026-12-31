use super::*;
use crate::storage::access::credentials as credential_records;
use crate::storage::access::profiles as profile_records;
#[cfg(test)]
use crate::storage::testing::{Fault, Write};

const ICCID: &str = "89000123456789012341";
const AID: &str = "a0000000871002ff49ff0589";
const GROUP: &str = "008800820d04abe5929f010105123456789012";
const EXPECTED: &str = "db109a5982e09c423c7867b8e4fb8cd264579000";

#[test]
fn group_key_rotation_subscription_checks_and_profile_deletion() {
    let path = temp("voice-group");
    let input = path.with_extension("key");
    let slot = |service, group, input| {
        voice_group::provision(&path, ICCID, AID, service, group, "1", input)
    };
    let hex = |s| crate::input::parse_hex_octets(s).unwrap();
    let send = |host: &mut Host, s| host.transmit(&hex(s));
    let mut host = card(&path, &archived());
    select(&mut host);
    assert_eq!(send(&mut host, GROUP), [0x6a, 0x88]);
    drop(host);
    std::fs::write(&input, (0..16).collect::<Vec<u8>>()).unwrap();
    let file = Some(input.as_path());
    assert!(slot("vgcs", "54321", file).is_err());
    slot("vgcs", "12", file).unwrap();

    let mut host = Host::open(&path, None).unwrap();
    select(&mut host);
    assert_eq!(send(&mut host, GROUP), hex(EXPECTED));
    // The same key ID and group number in the other service have their own credentials.
    assert_eq!(
        send(&mut host, "008800820d04abe5928f010105123456789012"),
        [0x6a, 0x88]
    );
    // A disabled group list or security service prevents using the retained credential.
    assert_eq!(send(&mut host, "0020000a083535353535353535"), [0x90, 0]);
    assert_eq!(send(&mut host, "00a4000c026f38"), [0x90, 0]);
    let ust = send(&mut host, "00b0000701");
    assert_eq!(&ust[1..], &[0x90, 0]);
    for mask in [1, 0x80] {
        assert_eq!(
            host.transmit(&[0, 0xd6, 0, 7, 1, ust[0] & !mask]),
            [0x90, 0]
        );
        assert_eq!(send(&mut host, GROUP), [0x98, 0x64]);
        assert_eq!(host.transmit(&[0, 0xd6, 0, 7, 1, ust[0]]), [0x90, 0]);
    }
    assert_eq!(send(&mut host, "00a4000c026fb1"), [0x90, 0]);
    assert_eq!(send(&mut host, "00d6000004ffffffff"), [0x90, 0]);
    assert_eq!(send(&mut host, GROUP), [0x6a, 0x88]);
    assert_eq!(send(&mut host, "00d600000421ffffff"), [0x90, 0]);
    host.db
        .fail_write_across_reopen(Fault::new(Write::Update, "usim_group_cmac"));
    drop(host);

    std::fs::write(&input, [0x42; 17]).unwrap();
    assert!(slot("vgcs", "12", file).is_err());
    std::fs::write(&input, (16..32).collect::<Vec<u8>>()).unwrap();
    assert!(slot("vgcs", "12", file).is_err());
    let mut host = Host::open(&path, None).unwrap();
    select(&mut host);
    assert_eq!(send(&mut host, GROUP), hex(EXPECTED));
    host.db.clear_fault();
    drop(host);
    slot("vgcs", "12", file).unwrap();
    slot("vbs", "12", file).unwrap();
    slot("vbs", "12", None).unwrap();
    let mut host = Host::open(&path, None).unwrap();
    select(&mut host);
    assert_eq!(
        send(&mut host, GROUP),
        hex("db10648f3339cfcbbe5f562ae7a3f29e21b09000")
    );
    assert_eq!(
        send(&mut host, "008800820d04abe5928f010105123456789012"),
        [0x6a, 0x88]
    );
    host.db
        .execute(profile_records::REMOVE_PROFILES_BY_ALL, [])
        .unwrap();
    let remaining: usize = host
        .db
        .query_row(credential_records::COUNT_USIM_GROUP_CMAC, [], |r| r.get(0))
        .unwrap();
    assert_eq!(remaining, 0);
    drop(host);
    std::fs::remove_file(path).unwrap();
    std::fs::remove_file(input).unwrap();
}
