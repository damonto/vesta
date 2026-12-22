//! TS 51.017 §§6.6.2.5–6: linear fixed and cyclic records on the A0 interface.
#[allow(dead_code)]
mod common;

use vesta_card::Card;
use vesta_profile::gsm_files::{DF_GSM, DF_TELECOM};

const NEXT: u8 = 2;
const PREVIOUS: u8 = 3;
const ABSOLUTE: u8 = 4; // Record zero addresses CURRENT.
const OK: [u8; 2] = [0x90, 0];
const VERIFY: [u8; 13] = [
    0xa0, 0x20, 0, 1, 8, b'0', b'0', b'0', b'0', 255, 255, 255, 255,
];

fn adn_record(prefix: u8) -> [u8; 28] {
    let mut record = [0xff; 28];
    for (offset, byte) in record[..16].iter_mut().enumerate() {
        *byte = prefix + offset as u8;
    }
    record
}

fn fixture() -> (Card, u8) {
    let mut count = 0;
    let mut card = common::card_with_usim(|image, _| {
        image
            .create_file(
                &[],
                &[
                    0x82, 2, 0x78, 0x21, 0x83, 2, 0x7f, 0x20, 0x8a, 1, 5, 0x8b, 3, 0x2f, 6, 1,
                    0x81, 2, 0, 0, 0xc6, 6, 0x90, 1, 0, 0x83, 1, 1,
                ],
                512,
                |_| false,
                |_, _| true,
            )
            .unwrap();
        image
            .create_file(
                DF_GSM,
                &[
                    0x82, 4, 0x46, 0x21, 0, 3, 0x83, 2, 0x6f, 0x39, 0x8a, 1, 5, 0x8b, 3, 0x2f, 6,
                    5, 0x80, 1, 9, 0x88, 0,
                ],
                512,
                |_| false,
                |_, _| true,
            )
            .unwrap();
        image
            .contents_mut(DF_GSM, 0x6f39)
            .unwrap()
            .copy_from_slice(&[1, 1, 1, 2, 2, 2, 3, 3, 3]);
        let records = image
            .contents_mut(DF_TELECOM, 0x6f3a)
            .unwrap()
            .as_chunks_mut::<28>()
            .0;
        count = u8::try_from(records.len()).unwrap();
        assert!(count >= 4);
        records.fill([0xff; 28]);
        for (i, prefix) in [
            (0, 0x10),
            (1, 0x20),
            (records.len() - 2, 0xe0),
            (records.len() - 1, 0xf0),
        ] {
            records[i] = adn_record(prefix);
        }
    });
    let mut enable = VERIFY;
    enable[1] = 0x28;
    assert_eq!(card.transmit(&enable), OK);
    card.reset_port();
    (card, count)
}

fn select(card: &mut Card, dir: u8, ef: u8) {
    assert_eq!(card.transmit(&[0xa0, 0xa4, 0, 0, 2, 0x7f, dir]), [0x9f, 22]);
    assert_eq!(card.transmit(&[0xa0, 0xa4, 0, 0, 2, 0x6f, ef]), [0x9f, 15]);
}

fn read(card: &mut Card, p1: u8, mode: u8, expected: &[u8]) {
    let cmd = [0xa0, 0xb2, p1, mode, u8::try_from(expected.len()).unwrap()];
    let reply = card.transmit(&cmd);
    assert_eq!(
        reply.strip_suffix(&OK),
        Some(expected),
        "{cmd:02X?}: {reply:02X?}"
    );
}

fn write(card: &mut Card, p1: u8, mode: u8, size: u8, value: u8, sw: [u8; 2]) {
    let mut cmd = vec![0xa0, 0xdc, p1, mode, size];
    cmd.resize(5 + usize::from(size), value);
    assert_eq!(card.transmit(&cmd), sw, "{cmd:02X?}");
}

#[test]
fn read_record_procedures() {
    let (mut c, last) = fixture();
    select(&mut c, 0x10, 0x3a);
    assert_eq!(c.transmit(&[0xa0, 0xb2, 1, ABSOLUTE, 28]), [0x98, 4]);
    assert_eq!(c.transmit(&VERIFY), OK);
    let first = adn_record(0x10);
    let second = adn_record(0x20);
    let final_record = adn_record(0xf0);
    read(&mut c, 1, ABSOLUTE, &first);
    select(&mut c, 0x10, 0x3a);
    read(&mut c, 0, NEXT, &first);
    // A known P3 must address a complete record. A failed NEXT keeps CURRENT.
    for length in [27, 29] {
        assert_eq!(c.transmit(&[0xa0, 0xb2, 0, NEXT, length]), [0x67, 0]);
        read(&mut c, 0, ABSOLUTE, &first);
    }
    assert_eq!(c.transmit(&[0xa0, 0xb2, 0, ABSOLUTE, 0]), [0x9f, 28]);
    let response = c.transmit(&[0xa0, 0xc0, 0, 0, 28]);
    assert_eq!(response.strip_suffix(&OK), Some(first.as_slice()));
    read(&mut c, 2, ABSOLUTE, &second);
    read(&mut c, 0, ABSOLUTE, &first);
    read(&mut c, 0, NEXT, &second);
    read(&mut c, last, ABSOLUTE, &final_record);
    assert_eq!(c.transmit(&[0xa0, 0xb2, last + 1, ABSOLUTE, 28]), [0x94, 2]);
    read(&mut c, 0, ABSOLUTE, &second);
    select(&mut c, 0x20, 0x39);
    read(&mut c, 0, ABSOLUTE, &[1; 3]);
    read(&mut c, 3, ABSOLUTE, &[3; 3]);
    assert_eq!(c.transmit(&[0xa0, 0xb2, 4, ABSOLUTE, 3]), [0x94, 2]);
    read(&mut c, 0, ABSOLUTE, &[1; 3]);

    c.reset_port();
    assert_eq!(c.transmit(&VERIFY), OK);
    select(&mut c, 0x10, 0x3a);
    read(&mut c, 0, NEXT, &first);
    read(&mut c, 0, ABSOLUTE, &first);
    read(&mut c, 255, NEXT, &second);
    read(&mut c, 0, ABSOLUTE, &second);
    select(&mut c, 0x10, 0x3a);
    read(&mut c, 0, PREVIOUS, &final_record);
    assert_eq!(c.transmit(&[0xa0, 0xb2, 0, NEXT, 28]), [0x94, 2]);
    read(&mut c, 0, ABSOLUTE, &final_record);
    read(&mut c, 255, PREVIOUS, &adn_record(0xe0));
    select(&mut c, 0x10, 0x3a);
    read(&mut c, 0, NEXT, &first);
    assert_eq!(c.transmit(&[0xa0, 0xb2, 0, PREVIOUS, 28]), [0x94, 2]);
    read(&mut c, 0, ABSOLUTE, &first);
    select(&mut c, 0x20, 0x39);
    read(&mut c, 0, PREVIOUS, &[3; 3]);
    read(&mut c, 0, ABSOLUTE, &[3; 3]);
    read(&mut c, 0, NEXT, &[1; 3]);
    read(&mut c, 0, ABSOLUTE, &[1; 3]);
}

#[test]
fn update_record_procedures() {
    let (mut c, last) = fixture();
    select(&mut c, 0x10, 0x3a);
    write(&mut c, 1, ABSOLUTE, 28, 0xc1, [0x98, 4]);
    assert_eq!(c.transmit(&VERIFY), OK);
    write(&mut c, 1, ABSOLUTE, 28, 0xc2, OK);
    read(&mut c, 1, ABSOLUTE, &[0xc2; 28]);
    select(&mut c, 0x10, 0x3a);
    write(&mut c, 0, NEXT, 28, 0xd0, OK);
    write(&mut c, 2, ABSOLUTE, 28, 0xc3, OK);
    read(&mut c, 2, ABSOLUTE, &[0xc3; 28]);
    write(&mut c, 0, ABSOLUTE, 28, 0xc4, OK);
    read(&mut c, 1, ABSOLUTE, &[0xc4; 28]);
    write(&mut c, 0, NEXT, 28, 0xc5, OK);
    read(&mut c, 2, ABSOLUTE, &[0xc5; 28]);
    write(&mut c, last, ABSOLUTE, 28, 0xc7, OK);
    read(&mut c, last, ABSOLUTE, &[0xc7; 28]);
    write(&mut c, last + 1, ABSOLUTE, 28, 0xc8, [0x94, 2]);
    write(&mut c, 0, ABSOLUTE, 28, 0xc9, OK);
    read(&mut c, 2, ABSOLUTE, &[0xc9; 28]);
    select(&mut c, 0x20, 0x39);
    write(&mut c, 0, ABSOLUTE, 3, 0xca, [0x6b, 0]);
    write(&mut c, 3, ABSOLUTE, 3, 0xcb, [0x6b, 0]);

    c.reset_port();
    assert_eq!(c.transmit(&VERIFY), OK);
    select(&mut c, 0x10, 0x3a);
    write(&mut c, 0, NEXT, 28, 0xc2, OK);
    read(&mut c, 1, ABSOLUTE, &[0xc2; 28]);
    write(&mut c, 0, ABSOLUTE, 28, 0xc3, OK);
    read(&mut c, 1, ABSOLUTE, &[0xc3; 28]);
    write(&mut c, 255, NEXT, 28, 0xc4, OK);
    read(&mut c, 2, ABSOLUTE, &[0xc4; 28]);
    write(&mut c, 0, ABSOLUTE, 28, 0xc5, OK);
    read(&mut c, 2, ABSOLUTE, &[0xc5; 28]);
    select(&mut c, 0x10, 0x3a);
    write(&mut c, 0, PREVIOUS, 28, 0xc6, OK);
    read(&mut c, last, ABSOLUTE, &[0xc6; 28]);
    write(&mut c, 0, NEXT, 28, 0xc7, [0x94, 2]);
    write(&mut c, 0, ABSOLUTE, 28, 0xc8, OK);
    read(&mut c, last, ABSOLUTE, &[0xc8; 28]);
    write(&mut c, 255, PREVIOUS, 28, 0xc9, OK);
    read(&mut c, last - 1, ABSOLUTE, &[0xc9; 28]);
    select(&mut c, 0x10, 0x3a);
    write(&mut c, 0, NEXT, 28, 0xca, OK);
    write(&mut c, 0, PREVIOUS, 28, 0xcb, [0x94, 2]);
    write(&mut c, 0, ABSOLUTE, 28, 0xcc, OK);
    read(&mut c, 1, ABSOLUTE, &[0xcc; 28]);
    select(&mut c, 0x20, 0x39);
    write(&mut c, 0, PREVIOUS, 3, 0xcd, OK);
    read(&mut c, 1, ABSOLUTE, &[0xcd; 3]);
    write(&mut c, 0, NEXT, 3, 0xc2, [0x6b, 0]);
    read(&mut c, 0, ABSOLUTE, &[0xcd; 3]);
}

#[test]
fn uicc_record_parameter_checks_are_independent_of_classic_sim() {
    let (mut card, _) = fixture();
    assert_eq!(card.transmit(&VERIFY), OK);
    select(&mut card, 0x10, 0x3a);
    assert_eq!(card.transmit(&[0, 0xb2, 255, NEXT, 28]), [0x6a, 0x86]);
    let mut update = vec![0, 0xdc, 255, PREVIOUS, 28];
    update.extend([0xee; 28]);
    assert_eq!(card.transmit(&update), [0x6a, 0x86]);
    select(&mut card, 0x20, 0x39);
    assert_eq!(
        card.transmit(&[0, 0xdc, 0, ABSOLUTE, 3, 9, 9, 9]),
        [0x69, 0x81]
    );
    read(&mut card, 0, ABSOLUTE, &[1; 3]);
}
