//! C.S0016-D §§3.5.2, 4.5.2 and C.S0065-C §5.2.35.
mod common;

use common::card_with_usim;
use vesta_profile::ber_file::ResizeMode;

const SELECT_CSIM: [u8; 12] = [0, 0xa4, 4, 13, 7, 0xa0, 0, 0, 3, 0x43, 0x10, 2];

fn start(card: &mut vesta_card::Card) {
    assert_eq!(card.transmit(&SELECT_CSIM), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, 0x35]), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xd6, 0, 0, 1, 0]), [0x90, 0]);
}

#[test]
fn otapa_honors_terminal_mode_user_consent_and_commit_boundaries() {
    const LOCK: &[u8] = &[0, 0xa4, 0, 12, 2, 0x6f, 0x35];
    const POLICY: &[u8] = &[0, 0xa4, 0, 12, 2, 0x6f, 0x34];
    const COMMIT: &[u8] = &[0x80, 0xcc, 0, 0, 1];
    const READ: &[u8] = &[0, 0xb0, 0, 0, 1];
    let mut card = card_with_usim(|image, _| {
        let aid = image
            .application_aids()
            .find(|aid| aid.starts_with(&SELECT_CSIM[5..]))
            .unwrap();
        let path = image.adf(aid).unwrap().path.clone();
        image.contents_mut(&path, 0x6f35).unwrap()[0] = 0x80;
        image.contents_mut(&path, 0x6f34).unwrap()[0] = 0;
    });
    card.set_transport(vesta_card::ApduTransport::T1 {
        ifsc: 32,
        ifsd: 32,
        nad: 0,
    });
    let otapa = |card: &mut vesta_card::Card, action, le| {
        card.transmit(&[
            0x80, 0xee, 0, 0, 12, action, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, le,
        ])
    };
    let validate = |card: &mut vesta_card::Card, data: &[u8]| {
        let mut apdu = vec![0x80, 0xce, 0, 0, data.len() as u8 + 2, 2, data.len() as u8];
        apdu.extend_from_slice(data);
        apdu.push(2);
        card.transmit(&apdu)
    };
    let write = |card: &mut vesta_card::Card, value| card.transmit(&[0, 0xd6, 0, 0, 1, value]);
    start(&mut card);
    assert_eq!(otapa(&mut card, 0x80, 6), [6, 0, 0x90, 0]);
    assert_eq!(validate(&mut card, &[0x40]), [2, 14, 0x90, 0]);
    assert_eq!(write(&mut card, 0x87), [0x90, 0]);
    assert_eq!(card.transmit(READ), [0x84, 0x90, 0]);
    assert_eq!(otapa(&mut card, 1, 6), [0x6a, 0x80]);
    assert_eq!(otapa(&mut card, 0x80, 1), [0x6c, 2]);
    assert_eq!(otapa(&mut card, 0x80, 2), [0, 0, 0x90, 0]);
    assert_eq!(validate(&mut card, &[0x40, 0]), [2, 2, 0x90, 0]);
    assert_eq!(validate(&mut card, &[0x41]), [2, 4, 0x90, 0]);
    assert_eq!(validate(&mut card, &[0x40]), [2, 0, 0x90, 0]);
    assert_eq!(card.transmit(READ), [0x84, 0x90, 0]);
    assert_eq!(otapa(&mut card, 0, 2), [0, 0, 0x90, 0]);
    assert_eq!(card.transmit(COMMIT), [0x69, 0x85]);
    assert_eq!(otapa(&mut card, 0x80, 2), [0, 0, 0x90, 0]);
    assert_eq!(validate(&mut card, &[0x40]), [2, 0, 0x90, 0]);
    assert_eq!(card.transmit(POLICY), [0x90, 0]);
    assert_eq!(write(&mut card, 1), [0x90, 0]);
    assert_eq!(otapa(&mut card, 0x80, 6), [6, 0, 0x90, 0]);
    assert_eq!(write(&mut card, 0), [0x90, 0]);
    assert_eq!(card.transmit(COMMIT), [0x69, 0x85]);
    assert_eq!(otapa(&mut card, 0x80, 2), [0, 0, 0x90, 0]);
    assert_eq!(validate(&mut card, &[0x40]), [2, 0, 0x90, 0]);
    assert_eq!(card.transmit(COMMIT), [0, 0x90, 0]);
    assert_eq!(card.transmit(LOCK), [0x90, 0]);
    assert_eq!(card.transmit(READ), [0x86, 0x90, 0]);
    assert_eq!(otapa(&mut card, 0, 2), [0, 0, 0x90, 0]);
    assert_eq!(card.transmit(READ), [0x87, 0x90, 0]);
    assert_eq!(otapa(&mut card, 0x80, 2), [0x6c, 6]);
    assert_eq!(card.transmit(COMMIT), [0x69, 0x85]);
}

#[test]
fn csim_mdn_programs_zero_or_fifteen_digits_in_only_the_first_record() {
    let second = [
        0x02, 0x21, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x21, 0x02,
    ];
    let mut card = card_with_usim(|image, _| {
        let aid = image
            .application_aids()
            .find(|aid| aid.starts_with(&SELECT_CSIM[5..]))
            .unwrap();
        let path = image.adf(aid).unwrap().path.clone();
        image
            .resize_file(
                &path,
                &[0x83, 2, 0x6f, 0x44, 0x80, 1, 22],
                1024,
                ResizeMode::RejectIfTooSmall,
            )
            .unwrap();
        let records = image.contents_mut(&path, 0x6f44).unwrap();
        records[9..11].copy_from_slice(&[0x35, 0x01]);
        records[11..].copy_from_slice(&second);
    });
    start(&mut card);
    assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, 0x44]), [0x90, 0]);
    let empty = [0];
    let maximum = [0xf1, 0x23, 0x45, 0x67, 0x89, 0xab, 0xc1, 0x23];
    let fifteen_digits = [0x21, 0x43, 0x65, 0x87, 0xa9, 0xcb, 0x21, 0xf3];
    for (block, digits) in [(maximum.as_slice(), fifteen_digits), (&empty, [0xff; 8])] {
        let length = block.len() as u8;
        let download = [&[0x80, 0x56, 0, 0, length + 2, 1, length], block, &[2]].concat();
        assert_eq!(card.transmit(&download), [1, 0, 0x90, 0]);
        assert_eq!(card.transmit(&[0x80, 0xcc, 0, 0, 1]), [0, 0x90, 0]);
        assert_eq!(
            card.transmit(&[0x80, 0x54, 0, 0, 1, 1, 0]),
            [&[1, length, 0], block, &[0x90, 0]].concat()
        );
        let record = [&[block[0] >> 4][..], &digits, &[0x35, 0x01, 0x90, 0]].concat();
        assert_eq!(card.transmit(&[0, 0xb2, 1, 4, 11]), record);
        assert_eq!(
            card.transmit(&[0, 0xb2, 2, 4, 11]),
            [&second[..], &[0x90, 0]].concat()
        );
    }
}

#[test]
fn unprogrammed_imsi_t_uses_the_selected_serial_number_without_writing_the_ef() {
    // UIMID 128, ESN 1234 and MEID FF000001123456 (pESN 800737E1).
    for (usage, equipment, suffix) in [
        (1, [0; 8], [0xd0, 0x22]),
        (0, [4, 0xd2, 4, 0, 0, 0, 0, 0], [0x88, 0xf6]),
        (0, [7, 0x56, 0x34, 0x12, 1, 0, 0, 0xff], [0xb5, 0x6c]),
    ] {
        let mut card = card_with_usim(|image, _| {
            let aid = image
                .application_aids()
                .find(|aid| aid.starts_with(&SELECT_CSIM[5..]))
                .unwrap();
            let path = image.adf(aid).unwrap().path.clone();
            image.contents_mut(&path, 0x6f23).unwrap().fill(0);
            image.contents_mut(&path, 0x6f42).unwrap()[0] = usage;
            image
                .contents_mut(&path, 0x6f38)
                .unwrap()
                .copy_from_slice(&equipment);
        });
        start(&mut card);
        assert_eq!(
            card.transmit(&[0x80, 0x54, 0, 0, 1, 3, 0]),
            [3, 7, 0, 0x0f, 0x9f, 0x1f, 0xcf, 0xf3, suffix[0], suffix[1], 0x90, 0]
        );
        assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, 0x23]), [0x90, 0]);
        assert_eq!(
            card.transmit(&[0, 0xb0, 0, 0, 10]),
            [&[0; 10][..], &[0x90, 0]].concat()
        );
    }
}

#[test]
fn cdma_only_nam_enforces_record_capacity_and_preserves_untransmitted_fields() {
    let mut card = card_with_usim(|image, _| {
        let aid = image
            .application_aids()
            .find(|aid| aid.starts_with(&SELECT_CSIM[5..]))
            .unwrap();
        let path = image.adf(aid).unwrap().path.clone();
        image.delete_file(&path, 0x6f25).unwrap();
        image
            .resize_file(
                &path,
                &[0x83, 2, 0x6f, 0x28, 0x80, 1, 5],
                1024,
                ResizeMode::RejectIfTooSmall,
            )
            .unwrap();
        image
            .contents_mut(&path, 0x6f28)
            .unwrap()
            .copy_from_slice(&[1, 0x80, 0, 0, 17]);
        image
            .contents_mut(&path, 0x6f55)
            .unwrap()
            .copy_from_slice(&[0x20, 9, 0xf1]);
        image.contents_mut(&path, 0x6f2c).unwrap()[0] = 0xa0;
    });
    start(&mut card);
    assert_eq!(
        card.transmit(&[0x80, 0x54, 0, 0, 1, 0, 0]),
        [0, 0, 7, 0x90, 0]
    );
    assert_eq!(
        card.transmit(&[0x80, 0x56, 0, 0, 2, 0, 0, 2]),
        [0, 7, 0x90, 0]
    );
    assert_eq!(card.transmit(b"\x00\x20\x00\x0a\x0855555555"), [0x90, 0]);
    // IMSI_M from TS.48; overload 9, local control enabled, term 2 and one SID/NID.
    let download = [
        0x80, 0x56, 0, 0, 15, 2, 13, 0x0f, 0x79, 0xa7, 0x1a, 6, 0x23, 0x97, 0x34, 2, 0x0a, 0x0c, 0,
        0, 2,
    ];
    assert_eq!(card.transmit(&download), [2, 0, 0x90, 0]);
    let too_many = [
        0x80, 0x56, 0, 0, 19, 2, 17, 0xaf, 0x9f, 0x1f, 0x0a, 0x75, 0x35, 0x4d, 0xb6, 4, 0, 0xab,
        0xff, 0xfc, 6, 0xa8, 0, 0x18, 2,
    ];
    assert_eq!(card.transmit(&too_many), [2, 5, 0x90, 0]);
    assert_eq!(card.transmit(&[0x80, 0xcc, 0, 0, 1]), [0, 0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, 0x28]), [0x90, 0]);
    assert_eq!(
        card.transmit(&[0, 0xb2, 1, 4, 5]),
        [0x83, 0x82, 0, 0, 17, 0x90, 0]
    );
    assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, 0x55]), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xb0, 0, 0, 3]), [0x20, 9, 0xf3, 0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, 0x2c]), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xb0, 0, 0, 1]), [0xa9, 0x90, 0]);
}
