//! TS 51.011 §§10.3.4, 10.3.35–37, 11.5.5 and 11.5.17–19.
#[allow(dead_code)]
mod common;

use vesta_card::Card;
use vesta_profile::gsm_files::DF_GSM;

const OK: [u8; 2] = [0x90, 0];
const DENIED: [u8; 2] = [0x98, 4];
const CHV1: [u8; 13] = [
    0xa0, 0x20, 0, 1, 8, b'0', b'0', b'0', b'0', 255, 255, 255, 255,
];
const USER: u16 = 0x6f60;
const OPERATOR: u16 = 0x6f61;
const HOME: u16 = 0x6f62;
const LEGACY: u16 = 0x6f30;
// TS 51.011 §10.3.4 example MCC 246/MNC 81; the second PLMN uses a 3-digit MNC.
const FIRST: [u8; 3] = [0x42, 0xf6, 0x18];
const SECOND: [u8; 3] = [0x13, 0x00, 0x62]; // 310-260
const GSM: u8 = 0x80;
const GSM_COMPACT: u8 = 0x40;
const UNUSED: [u8; 5] = [255, 255, 255, 0, 0];

fn subscription() -> Card {
    common::card_with_usim(|image, _| {
        let directory = [
            0x82, 2, 0x78, 0x21, 0x83, 2, 0x7f, 0x20, 0x8a, 1, 5, 0x8b, 3, 0x2f, 6, 1, 0x81, 2, 0,
            0, 0xc6, 6, 0x90, 1, 0, 0x83, 1, 1,
        ];
        image
            .create_file(&[], &directory, 1024, |_| false, |_, _| true)
            .unwrap();
        let mut services = [0; 12];
        services[1] = 0x30; // 7
        services[10] = 0xf0; // 43, 44
        services[11] = 0x03; // 45
        let mut legacy = [255; 24];
        legacy[..3].copy_from_slice(&FIRST);
        let mut user = UNUSED.repeat(8);
        user[..5].copy_from_slice(&[FIRST[0], FIRST[1], FIRST[2], 0, GSM]);
        user[5..10].copy_from_slice(&[SECOND[0], SECOND[1], SECOND[2], 0, GSM_COMPACT]);
        let mut operator = user.clone();
        operator[..10].rotate_left(5);
        let home = [0, 0xf1, 0x10, 0, GSM | GSM_COMPACT]; // TS.48 home PLMN 001-01
        for (fid, arr, data) in [
            (0x6f38u16, 8, services.as_slice()),
            (LEGACY, 11, &legacy),
            (USER, 11, &user),
            (OPERATOR, 8, &operator),
            (HOME, 8, &home),
        ] {
            let [hi, lo] = fid.to_be_bytes();
            let fields = [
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
                u8::try_from(data.len()).unwrap(),
                0x88,
                0,
            ];
            image
                .create_file(DF_GSM, &fields, 1024, |_| false, |_, _| true)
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
    assert_eq!(&info[4..6], &[hi, lo]);
    info
}

#[test]
fn classic_plmn_priority_access_technology_and_update_authority() {
    let mut card = subscription();
    let mut enable = CHV1;
    enable[1] = 0x28;
    assert_eq!(card.transmit(&enable), OK);
    card.reset_port();
    select(&mut card, 0x7f20);
    for (fid, size, access) in [
        (LEGACY, 24, 0x11),
        (USER, 40, 0x11),
        (OPERATOR, 40, 0x15),
        (HOME, 5, 0x15),
    ] {
        let fci = select(&mut card, fid);
        assert_eq!(fci[2..4], [0, size]);
        assert_eq!(fci[8..11], [access, 0xf0, 0x55]);
        assert_eq!(fci[13], 0);
        assert_eq!(card.transmit(&[0xa0, 0xb0, 0, 0, size]), DENIED);
    }
    assert_eq!(card.transmit(&CHV1), OK);
    select(&mut card, 0x6f38);
    assert_eq!(card.transmit(&[0xa0, 0xb0, 0, 1, 1]), [0x30, 0x90, 0]);
    assert_eq!(card.transmit(&[0xa0, 0xb0, 0, 10, 2]), [0xf0, 3, 0x90, 0]);
    select(&mut card, LEGACY);
    let legacy = card.transmit(&[0xa0, 0xb0, 0, 0, 24]);
    assert_eq!(legacy.last_chunk(), Some(&OK));
    assert_eq!(&legacy[..3], &FIRST);
    assert_eq!(&legacy[3..24], &[255; 21]);
    assert_eq!(card.transmit(&[0xa0, 0xd6, 0, 3, 3, 0x13, 0, 0x62]), OK);

    for (fid, first, second, first_act, second_act) in [
        (USER, FIRST, SECOND, GSM, GSM_COMPACT),
        (OPERATOR, SECOND, FIRST, GSM_COMPACT, GSM),
    ] {
        select(&mut card, fid);
        let data = card.transmit(&[0xa0, 0xb0, 0, 0, 40]);
        assert_eq!(data.last_chunk(), Some(&OK));
        assert_eq!(&data[..3], &first);
        assert_eq!(data[3..5], [0, first_act]);
        assert_eq!(&data[5..8], &second);
        assert_eq!(data[8..10], [0, second_act]);
        assert_eq!(&data[10..40], UNUSED.repeat(6));
        let update = [0xa0, 0xd6, 0, 3, 2, 0, GSM | GSM_COMPACT];
        assert_eq!(
            card.transmit(&update),
            if fid == USER { OK } else { DENIED }
        );
    }
    select(&mut card, HOME);
    assert_eq!(
        card.transmit(&[0xa0, 0xb0, 0, 0, 5]),
        [0, 0xf1, 0x10, 0, 0xc0, 0x90, 0]
    );
    let set_gsm = [0xa0, 0xd6, 0, 3, 2, 0, GSM];
    assert_eq!(card.transmit(&set_gsm), DENIED);
    assert_eq!(
        card.transmit(&[0, 0x20, 0, 10, 8, b'5', b'5', b'5', b'5', b'5', b'5', b'5', b'5']),
        OK
    );
    assert_eq!(card.transmit(&set_gsm), OK);
    select(&mut card, OPERATOR);
    assert_eq!(card.transmit(&set_gsm), OK);
    card.reset_port();
    select(&mut card, 0x7f20);
    assert_eq!(card.transmit(&CHV1), OK);
    select(&mut card, LEGACY);
    assert_eq!(
        card.transmit(&[0xa0, 0xb0, 0, 3, 3]),
        [0x13, 0, 0x62, 0x90, 0]
    );
    for (fid, expected) in [(USER, GSM | GSM_COMPACT), (OPERATOR, GSM), (HOME, GSM)] {
        select(&mut card, fid);
        assert_eq!(
            card.transmit(&[0xa0, 0xb0, 0, 3, 2]),
            [0, expected, 0x90, 0]
        );
    }
}
