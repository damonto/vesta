//! ETSI TS 102 230-2 §6.9.1.5, using the UICC command class and a USIM ADF.
mod common;

use vesta_card::Card;

const OK: [u8; 2] = [0x90, 0];
const VERIFY: [u8; 13] = [0, 0x20, 0, 1, 8, b'0', b'0', b'0', b'0', 255, 255, 255, 255];
const NEXT: u8 = 2;
const PREVIOUS: u8 = 3;
const ABSOLUTE: u8 = 4; // With P1 = 0 this addresses CURRENT.
const LINEAR: u16 = 0x6fee;

fn select_usim(card: &mut Card) {
    assert_eq!(
        card.transmit(&[0, 0xa4, 4, 13, 7, 0xa0, 0, 0, 0, 0x87, 0x10, 2]),
        OK
    );
}

fn select(card: &mut Card, fid: u16) {
    let [hi, lo] = fid.to_be_bytes();
    assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, hi, lo]), OK);
}

fn row(start: u8) -> [u8; 15] {
    std::array::from_fn(|i| start + i as u8)
}

fn read(card: &mut Card, p1: u8, mode: u8, expected: &[u8]) {
    let command = [0, 0xb2, p1, mode, expected.len().try_into().unwrap()];
    let reply = card.transmit(&command);
    assert_eq!(
        reply.strip_suffix(&OK),
        Some(expected),
        "{command:02x?}: {reply:02x?}"
    );
}

#[test]
fn usim_read_record_procedures() {
    let mut sfi = 0;
    let mut cyclic = 0;
    let mut last = 0;
    let mut card = common::card_with_usim(|image, path| {
        sfi = (1..=30)
            .find(|&i| image.file_by_sfi(path, i).is_none())
            .unwrap();
        // Four 15-byte records; EF.ARR record 2 supplies PIN read access.
        image
            .create_file(
                path,
                &[
                    0x82,
                    4,
                    0x42,
                    0x21,
                    0,
                    15,
                    0x83,
                    2,
                    0x6f,
                    0xee,
                    0x8a,
                    1,
                    5,
                    0x8b,
                    3,
                    0x6f,
                    6,
                    2,
                    0x80,
                    1,
                    60,
                    0x88,
                    1,
                    sfi << 3,
                ],
                512,
                |_| false,
                |_, _| true,
            )
            .unwrap();
        let linear = image.contents_mut(path, LINEAR).unwrap();
        let (records, rest) = linear.as_chunks_mut::<15>();
        assert!(rest.is_empty());
        assert_eq!(records.len(), 4);
        for (record, start) in records.iter_mut().zip([0x10, 0x20, 0xe0, 0xf0]) {
            *record = row(start);
        }
        cyclic = image.file_by_sfi(path, 28).unwrap().fid;
        let bytes = image.contents_mut(path, cyclic).unwrap();
        let (records, rest) = bytes.as_chunks_mut::<3>();
        assert!(rest.is_empty() && records.len() >= 3);
        last = records.len().try_into().unwrap();
        for (i, record) in records.iter_mut().enumerate() {
            *record = [0, 0, (i + 1).try_into().unwrap()];
        }
    });
    select_usim(&mut card);
    let mut enable = VERIFY;
    enable[1] = 0x28;
    assert_eq!(card.transmit(&enable), OK);

    // §6.9.1.5.3 – absolute addressing preserves the current record.
    card.reset_port();
    select_usim(&mut card);
    select(&mut card, LINEAR);
    assert_eq!(card.transmit(&[0, 0xb2, 1, ABSOLUTE, 15]), [0x69, 0x82]);
    assert_eq!(card.transmit(&VERIFY), OK);
    read(&mut card, 1, ABSOLUTE, &row(0x10));
    select(&mut card, LINEAR);
    read(&mut card, 0, NEXT, &row(0x10));
    read(&mut card, 2, ABSOLUTE, &row(0x20));
    read(&mut card, 0, ABSOLUTE, &row(0x10));
    read(&mut card, 0, NEXT, &row(0x20));
    read(&mut card, 4, ABSOLUTE, &row(0xf0));
    assert_eq!(card.transmit(&[0, 0xb2, 5, ABSOLUTE, 15]), [0x6a, 0x83]);
    read(&mut card, 0, ABSOLUTE, &row(0x20));
    select(&mut card, cyclic);
    read(&mut card, 0, NEXT, &[0, 0, 1]);
    read(&mut card, 0, ABSOLUTE, &[0, 0, 1]);
    read(&mut card, 3, ABSOLUTE, &[0, 0, 3]);
    assert_eq!(
        card.transmit(&[0, 0xb2, last + 1, ABSOLUTE, 3]),
        [0x6a, 0x83]
    );
    read(&mut card, 0, ABSOLUTE, &[0, 0, 1]);

    // §6.9.1.5.4 – only the cyclic EF wraps at its boundaries.
    card.reset_port();
    select_usim(&mut card);
    select(&mut card, LINEAR);
    assert_eq!(card.transmit(&VERIFY), OK);
    read(&mut card, 0, NEXT, &row(0x10));
    read(&mut card, 0, ABSOLUTE, &row(0x10));
    read(&mut card, 0, NEXT, &row(0x20));
    read(&mut card, 0, ABSOLUTE, &row(0x20));
    select(&mut card, LINEAR);
    read(&mut card, 0, PREVIOUS, &row(0xf0));
    assert_eq!(card.transmit(&[0, 0xb2, 0, NEXT, 15]), [0x6a, 0x83]);
    read(&mut card, 0, ABSOLUTE, &row(0xf0));
    read(&mut card, 0, PREVIOUS, &row(0xe0));
    select(&mut card, LINEAR);
    read(&mut card, 0, NEXT, &row(0x10));
    assert_eq!(card.transmit(&[0, 0xb2, 0, PREVIOUS, 15]), [0x6a, 0x83]);
    read(&mut card, 0, ABSOLUTE, &row(0x10));
    select(&mut card, cyclic);
    read(&mut card, 0, PREVIOUS, &[0, 0, last]);
    read(&mut card, 0, ABSOLUTE, &[0, 0, last]);
    read(&mut card, 0, NEXT, &[0, 0, 1]);
    read(&mut card, 0, PREVIOUS, &[0, 0, last]);

    // §6.9.1.5.5 – repeat once to cover an already selected EF with a current record.
    card.reset_port();
    select_usim(&mut card);
    assert_eq!(card.transmit(&VERIFY), OK);
    for _ in 0..2 {
        read(&mut card, 1, (sfi << 3) | ABSOLUTE, &row(0x10));
        assert_eq!(card.transmit(&[0, 0xb2, 0, ABSOLUTE, 15]), [0x6a, 0x83]);
        read(&mut card, 0, NEXT, &row(0x10));
    }
}

#[path = "uicc_read_record/update.rs"]
mod update;
