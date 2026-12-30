use super::*;
use crate::storage::access::card as card_records;

fn select_isdr(host: &mut Host) {
    exchange(host, "0070000001", "019000");
    exchange(host, "01a4040c10a0000005591010ffffffff8900000100", "9000");
}

#[test]
fn cold_resume_keeps_the_isdr_prefix_on_its_original_channel() {
    let path = database("isdr-sequences");
    let mut host = open_ota_terminal(&path, None);
    exchange(&mut host, CAPABILITY, "9000");
    select_isdr(&mut host);
    exchange(&mut host, "0070000001", "029000");
    let eid = host.transmit(&hex("81e2910006bf3e035c015a00"));
    assert_eq!(
        eid,
        [
            hex("bf3e125a10"),
            vesta_card::Eid::EXAMPLE.into_bytes().to_vec(),
            hex("9000")
        ]
        .concat()
    );
    exchange(&mut host, "81e2110001bf00", "9000");
    exchange(&mut host, "81e21101023e0300", "9000");
    let resume = suspend(&mut host);
    drop(host);

    let mut host = open_ota_terminal(&path, None);
    exchange(&mut host, CAPABILITY, "9000");
    assert_eq!(host.transmit(&resume), hex("9000"));
    exchange(
        &mut host,
        "02a4040c10a0000005591010ffffffff8900000100",
        "6985",
    );
    assert_eq!(host.transmit(&hex("81e29102035c015a00")), eid);
    exchange(&mut host, "81e29102035c015a00", "6a86");
    exchange(&mut host, "81e2110002bf4300", "9000");
    exchange(&mut host, "81e29102010000", "6a86");
    exchange(&mut host, "81e29101010000", "6a86");
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn cold_resume_accepts_wrapped_isdr_block_numbers_only_after_enough_data() {
    let path = database("isdr-p2-wrap");
    let mut host = open_ota_terminal(&path, None);
    select_isdr(&mut host);
    let mut object = hex("9f7081fd"); // A well-formed, unassigned ES10 request.
    object.resize(257, 0);
    for (p2, &byte) in object[..256].iter().enumerate() {
        assert_eq!(
            host.transmit(&[0x81, 0xe2, 0x11, p2 as u8, 1, byte, 0]),
            hex("9000")
        );
    }
    let resume = suspend(&mut host);
    drop(host);
    let mut host = open_ota_terminal(&path, None);
    assert_eq!(host.transmit(&resume), hex("9000"));
    exchange(&mut host, "81e29100010000", "6a88");

    exchange(&mut host, "81e2110001bf00", "9000");
    let resume = suspend(&mut host);
    let mut saved: Vec<u8> = host
        .db
        .query_row(card_records::UICC_SUSPENSION_CONTEXT, [], |r| r.get(0))
        .unwrap();
    let prefix = saved.strip_suffix(&hex("8d01018e01bf")[..]).unwrap().len();
    saved[prefix + 2] = 0;
    host.db
        .execute(card_records::SET_UICC_SUSPENSION_CONTEXT, [saved])
        .unwrap();
    drop(host);
    let mut host = open_ota_terminal(&path, None);
    assert_eq!(host.transmit(&resume), hex("6a80"));
    assert_eq!(host.transmit(&resume), hex("6985"));
    drop(host);
    std::fs::remove_file(path).unwrap();
}
