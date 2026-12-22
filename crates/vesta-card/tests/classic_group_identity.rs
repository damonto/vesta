//! TS 51.011 §§10.3.9–10, 10.3.29–30 and 11.5.7–8, 11.5.14.
#[allow(dead_code)]
mod common;

use vesta_card::Card;
use vesta_profile::gsm_files::DF_GSM;

const OK: [u8; 2] = [0x90, 0];
const DENIED: [u8; 2] = [0x98, 4];
const VERIFY_CHV1: [u8; 13] = [
    0xa0, 0x20, 0, 1, 8, b'0', b'0', b'0', b'0', 255, 255, 255, 255,
];
const GID1: u16 = 0x6f3e;
const GID2: u16 = 0x6f3f;
const DCK: u16 = 0x6f2c;
const CNL: u16 = 0x6f32;
const FIRST: [u8; 6] = [0x00, 0xf1, 0x10, 0x21, 0x43, 0x65]; // 001-01
const SECOND: [u8; 6] = [0x13, 0x00, 0x62, 0xff, 0xff, 0xff]; // 310-260

fn subscription() -> Card {
    common::card_with_usim(|image, _| {
        let directory = [
            0x82, 2, 0x78, 0x21, 0x83, 2, 0x7f, 0x20, 0x8a, 1, 5, 0x8b, 3, 0x2f, 6, 1, 0x81, 2, 0,
            0, 0xc6, 6, 0x90, 1, 0, 0x83, 1, 1,
        ];
        image
            .create_file(&[], &directory, 1024, |_| false, |_, _| true)
            .unwrap();
        let mut sst = [0; 9];
        sst[3] = 0xf0; // Services 15 and 16
        sst[8] = 0x0f; // Services 33 and 34
        let list = [FIRST, SECOND, [0xff; 6]].concat();
        for (fid, data) in [
            (0x6f38, sst.as_slice()),
            (GID1, &[0x43]),
            (GID2, &[0x65, 0x87]),
            (CNL, &list),
            (DCK, &[255; 16]),
        ] {
            let [hi, lo] = fid.to_be_bytes();
            let size = u8::try_from(data.len()).unwrap();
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
                if fid == DCK { 11 } else { 8 },
                0x80,
                1,
                size,
                0x88,
                0,
            ];
            image
                .create_file(DF_GSM, &fcp, 1024, |_| false, |_, _| true)
                .unwrap();
            image
                .contents_mut(DF_GSM, fid)
                .unwrap()
                .copy_from_slice(data);
        }
    })
}

fn select(card: &mut Card, fid: u16) -> Vec<u8> {
    let [hi, lo] = fid.to_be_bytes();
    let selected = card.transmit(&[0xa0, 0xa4, 0, 0, 2, hi, lo]);
    let &[0x9f, len] = selected.as_slice() else {
        panic!("SELECT {fid:04X}: {selected:02X?}")
    };
    let info = card.transmit(&[0xa0, 0xc0, 0, 0, len]);
    assert_eq!(info.last_chunk(), Some(&OK));
    assert_eq!(info[4..6], [hi, lo]);
    info
}

fn read(card: &mut Card, len: u8) -> Vec<u8> {
    let response = card.transmit(&[0xa0, 0xb0, 0, 0, len]);
    response.strip_suffix(&OK).unwrap().to_vec()
}

#[test]
fn group_identifiers_and_cooperative_network_entries() {
    let mut card = subscription();
    let mut enable = VERIFY_CHV1;
    enable[1] = 0x28;
    assert_eq!(card.transmit(&enable), OK);
    card.reset_port();
    select(&mut card, 0x7f20);
    for (fid, size) in [(GID1, 1), (GID2, 2), (CNL, 18), (DCK, 16)] {
        let info = select(&mut card, fid);
        assert_eq!(info[2..4], [0, size]);
        assert_eq!(
            info[8..11],
            [if fid == DCK { 0x11 } else { 0x15 }, 0xf0, 0x55]
        );
        assert_eq!(info[13], 0); // transparent
        assert_eq!(card.transmit(&[0xa0, 0xb0, 0, 0, size]), DENIED);
    }
    assert_eq!(card.transmit(&VERIFY_CHV1), OK);
    select(&mut card, 0x6f38);
    let sst = read(&mut card, 9);
    assert_eq!(sst[3] & 0xf0, 0xf0);
    assert_eq!(sst[8] & 0x0f, 0x0f);
    for (fid, data) in [(GID1, &[0x43][..]), (GID2, &[0x65, 0x87])] {
        select(&mut card, fid);
        assert_eq!(read(&mut card, data.len().try_into().unwrap()), data);
    }
    select(&mut card, CNL);
    let entries = read(&mut card, 18);
    assert_eq!(entries[..6], FIRST);
    assert_eq!(entries[6..12], SECOND);
    assert_eq!(entries[12..], [255; 6]);
    let replace_subset = [0xa0, 0xd6, 0, 9, 1, 0x32];
    let replace_group = [0xa0, 0xd6, 0, 0, 1, 0x54];
    assert_eq!(card.transmit(&replace_subset), DENIED);
    for fid in [GID1, GID2] {
        select(&mut card, fid);
        assert_eq!(card.transmit(&replace_group), DENIED);
    }

    let mut admin = vec![0, 0x20, 0, 10, 8];
    admin.extend([b'5'; 8]);
    assert_eq!(card.transmit(&admin), OK);
    select(&mut card, GID1);
    assert_eq!(card.transmit(&replace_group), OK);
    select(&mut card, CNL);
    assert_eq!(card.transmit(&replace_subset), OK);
    card.reset_port();
    select(&mut card, 0x7f20);
    assert_eq!(card.transmit(&VERIFY_CHV1), OK);
    select(&mut card, GID1);
    assert_eq!(read(&mut card, 1), [0x54]);
    select(&mut card, GID2);
    assert_eq!(read(&mut card, 2), [0x65, 0x87]);
    select(&mut card, CNL);
    let mut expected = entries;
    expected[9] = 0x32;
    assert_eq!(read(&mut card, 18), expected);
}

#[test]
fn dck_slots_are_independently_writable_and_erasable() {
    let mut card = subscription();
    let mut enable = VERIFY_CHV1;
    enable[1] = 0x28;
    assert_eq!(card.transmit(&enable), OK);
    card.reset_port();
    select(&mut card, 0x7f20);
    select(&mut card, DCK);
    assert_eq!(card.transmit(&VERIFY_CHV1), OK);
    assert_eq!(read(&mut card, 16), [255; 16]);
    // Only exercise card storage, using synthetic values for the four categories.
    for slot in 0..4 {
        let data = 0x11 * (slot + 1);
        assert_eq!(
            card.transmit(&[0xa0, 0xd6, 0, slot * 4, 4, data, data, data, data]),
            OK
        );
    }
    assert_eq!(
        card.transmit(&[0xa0, 0xd6, 0, 8, 4, 255, 255, 255, 255]),
        OK
    );
    card.reset_port();
    select(&mut card, 0x7f20);
    select(&mut card, DCK);
    assert_eq!(card.transmit(&[0xa0, 0xb0, 0, 0, 16]), DENIED);
    assert_eq!(card.transmit(&VERIFY_CHV1), OK);
    assert_eq!(
        read(&mut card, 16),
        [[0x11; 4], [0x22; 4], [255; 4], [0x44; 4]].concat()
    );
}
