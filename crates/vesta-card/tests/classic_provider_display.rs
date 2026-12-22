//! TS 51.011 §§10.3.11, 10.3.50, 11.5.9 and 11.5.27.
#[allow(dead_code)]
mod common;

use vesta_card::Card;
use vesta_profile::gsm_files::DF_GSM;

const OK: [u8; 2] = [0x90, 0];
const DENIED: [u8; 2] = [0x98, 4];
const PIN: [u8; 13] = [
    0xa0, 0x20, 0, 1, 8, b'0', b'0', b'0', b'0', 255, 255, 255, 255,
];
const SPN: u16 = 0x6f46;
const SPDI: u16 = 0x6fcd;
// PLMNs 001-01 and 310-260, followed by an unused slot.
const PROVIDERS: [u8; 13] = [
    0xa3, 11, 0x80, 9, 0, 0xf1, 0x10, 0x13, 0, 0x62, 255, 255, 255,
];

fn subscription() -> Card {
    common::card_with_usim(|image, _| {
        let directory = [
            0x82, 2, 0x78, 0x21, 0x83, 2, 0x7f, 0x20, 0x8a, 1, 5, 0x8b, 3, 0x2f, 6, 1, 0x81, 2, 0,
            0, 0xc6, 6, 0x90, 1, 0, 0x83, 1, 1,
        ];
        image
            .create_file(&[], &directory, 1024, |_| false, |_, _| true)
            .unwrap();
        let mut sst = [0; 14];
        sst[4] = 3; // Service 17
        sst[13] = 0xc0; // Service 56
        let mut spn = [0xff; 17];
        spn[0] = 0;
        spn[1..5].copy_from_slice(b"TEST");
        for (fid, arr, content) in [
            (0x6f38, 8, sst.as_slice()),
            (SPN, 2, &spn),
            (SPDI, 8, &PROVIDERS),
        ] {
            let [hi, lo] = fid.to_be_bytes();
            let fcp = [
                0x82,
                2,
                0x41,
                0x21,
                0x83,
                2,
                hi,
                lo,
                0x8a,
                1,
                5,
                0x8b,
                3,
                0x2f,
                6,
                arr,
                0x80,
                1,
                content.len() as u8,
                0x88,
                0,
            ];
            image
                .create_file(DF_GSM, &fcp, 1024, |_| false, |_, _| true)
                .unwrap();
            image
                .contents_mut(DF_GSM, fid)
                .unwrap()
                .copy_from_slice(content);
        }
    })
}

fn select(card: &mut Card, fid: u16) -> Vec<u8> {
    let [hi, lo] = fid.to_be_bytes();
    let response = card.transmit(&[0xa0, 0xa4, 0, 0, 2, hi, lo]);
    let &[0x9f, len] = response.as_slice() else {
        panic!("SELECT {fid:04X}: {response:02X?}")
    };
    let fci = card.transmit(&[0xa0, 0xc0, 0, 0, len]);
    assert_eq!(fci.last_chunk(), Some(&OK));
    assert_eq!(fci[4..6], [hi, lo]);
    fci
}

fn read(card: &mut Card, len: u8) -> Vec<u8> {
    let response = card.transmit(&[0xa0, 0xb0, 0, 0, len]);
    response.strip_suffix(&OK).unwrap().to_vec()
}

#[test]
fn provider_name_and_display_list_follow_their_own_access_rules() {
    let mut card = subscription();
    let mut enable = PIN;
    enable[1] = 0x28;
    assert_eq!(card.transmit(&enable), OK);
    card.reset_port();
    select(&mut card, 0x7f20);
    let fci = select(&mut card, SPN);
    assert_eq!(fci[2..4], [0, 17]);
    assert_eq!(fci[8..11], [0x05, 0xf0, 0x55]);
    assert_eq!(fci[13], 0);
    let name = read(&mut card, 17);
    assert_eq!(&name[..5], b"\0TEST");
    assert_eq!(name[5..], [0xff; 12]);
    let fci = select(&mut card, SPDI);
    assert_eq!(fci[2..4], [0, 13]);
    assert_eq!(fci[8..11], [0x15, 0xf0, 0x55]);
    assert_eq!(fci[13], 0);
    assert_eq!(card.transmit(&[0xa0, 0xb0, 0, 0, 13]), DENIED);
    assert_eq!(card.transmit(&PIN), OK);
    select(&mut card, 0x6f38);
    let services = read(&mut card, 14);
    assert_eq!(services[4] & 3, 3);
    assert_eq!(services[13] & 0xc0, 0xc0);
    select(&mut card, SPDI);
    assert_eq!(read(&mut card, 13), PROVIDERS);
    let add_plmn = [0xa0, 0xd6, 0, 10, 3, 0, 0xf1, 0x20]; // 001-02 in the unused slot
    assert_eq!(card.transmit(&add_plmn), DENIED);
    select(&mut card, SPN);
    let mut set_condition = [0xa0, 0xd6, 0, 0, 1, 1];
    assert_eq!(card.transmit(&set_condition), DENIED);
    let mut adm = vec![0, 0x20, 0, 10, 8];
    adm.extend([b'5'; 8]);
    assert_eq!(card.transmit(&adm), OK);
    for flags in 0..=3 {
        set_condition[5] = flags;
        assert_eq!(card.transmit(&set_condition), OK);
        let updated = read(&mut card, 17);
        assert_eq!(updated[0], flags);
        assert_eq!(updated[1..], name[1..]);
    }
    select(&mut card, SPDI);
    assert_eq!(card.transmit(&add_plmn), OK);
    card.reset_port();
    select(&mut card, 0x7f20);
    select(&mut card, SPN);
    assert_eq!(read(&mut card, 1), [3]);
    select(&mut card, SPDI);
    assert_eq!(card.transmit(&PIN), OK);
    let list = read(&mut card, 13);
    assert_eq!(list[..10], PROVIDERS[..10]);
    assert_eq!(list[10..], add_plmn[5..]);
}
