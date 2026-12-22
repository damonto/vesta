//! TS 102 230-2 §6.9.1.6 on the TS.48 USIM.
use super::{common, read, select, select_usim, Card, ABSOLUTE, NEXT, OK, PREVIOUS, VERIFY};

const CCP2: u16 = 0x6f4f;
const ACM: u16 = 0x6f39;
const MISSING: [u8; 2] = [0x6a, 0x83];

fn update(card: &mut Card, p1: u8, mode: u8, data: &[u8], status: [u8; 2]) {
    let mut command = vec![0, 0xdc, p1, mode, data.len().try_into().unwrap()];
    command.extend_from_slice(data);
    assert_eq!(card.transmit(&command), status, "{command:02x?}");
}

fn write_and_read(card: &mut Card, p1: u8, mode: u8, record: u8, value: u8) {
    let data = [value; 15];
    update(card, p1, mode, &data, OK);
    read(card, record, ABSOLUTE, &data);
}

#[test]
fn usim_update_record_procedures() {
    let mut last = 0;
    let mut card = common::card_with_usim(|image, path| {
        let ccp2 = image.file_by_sfi(path, 0x16).unwrap();
        assert_eq!(ccp2.fid, CCP2);
        assert_eq!(ccp2.descriptor[..4], [0x42, 0x21, 0, 15]);
        last = u8::try_from(ccp2.data.len() / 15).unwrap();
        assert!((4..=254).contains(&last));
    });
    select_usim(&mut card);
    let mut enable = VERIFY;
    enable[1] = 0x28;
    assert_eq!(card.transmit(&enable), OK);

    // §6.9.1.6.3, CURRENT and ABSOLUTE.
    card.reset_port();
    select_usim(&mut card);
    select(&mut card, CCP2);
    update(&mut card, 1, ABSOLUTE, &[0xc1; 15], [0x69, 0x82]);
    assert_eq!(card.transmit(&VERIFY), OK);
    write_and_read(&mut card, 1, ABSOLUTE, 1, 0xc2);
    select(&mut card, CCP2);
    write_and_read(&mut card, 0, NEXT, 1, 0xff);
    write_and_read(&mut card, 2, ABSOLUTE, 2, 0xc3);
    write_and_read(&mut card, 0, ABSOLUTE, 1, 0xc4);
    write_and_read(&mut card, 0, NEXT, 2, 0xc5);
    write_and_read(&mut card, last, ABSOLUTE, last, 0xc6);
    update(&mut card, last + 1, ABSOLUTE, &[0xc7; 15], MISSING);
    write_and_read(&mut card, 0, ABSOLUTE, 2, 0xc8);
    select(&mut card, ACM);
    assert_eq!(
        card.transmit(b"\x00\x20\x00\x81\x089999\xff\xff\xff\xff"),
        OK
    );
    for (p1, mode, value) in [(0, ABSOLUTE, 0xc9), (3, ABSOLUTE, 0xca), (0, NEXT, 0xcb)] {
        update(&mut card, p1, mode, &[value; 3], [0x69, 0x81]);
    }
    update(&mut card, 0, PREVIOUS, &[0xcc; 3], OK);
    read(&mut card, 1, ABSOLUTE, &[0xcc; 3]);
    update(&mut card, 0, PREVIOUS, &[0, 0, 1], OK);

    // §6.9.1.6.4, NEXT and PREVIOUS.
    card.reset_port();
    select_usim(&mut card);
    select(&mut card, CCP2);
    assert_eq!(card.transmit(&VERIFY), OK);
    write_and_read(&mut card, 0, NEXT, 1, 0xc2);
    write_and_read(&mut card, 0, ABSOLUTE, 1, 0xc3);
    write_and_read(&mut card, 0, NEXT, 2, 0xc4);
    write_and_read(&mut card, 0, ABSOLUTE, 2, 0xc5);
    select(&mut card, CCP2);
    write_and_read(&mut card, 0, PREVIOUS, last, 0xc6);
    update(&mut card, 0, NEXT, &[0xc7; 15], MISSING);
    write_and_read(&mut card, 0, ABSOLUTE, last, 0xc8);
    write_and_read(&mut card, 0, PREVIOUS, last - 1, 0xc9);
    select(&mut card, CCP2);
    update(&mut card, 0, NEXT, &[0xca; 15], OK);
    update(&mut card, 0, PREVIOUS, &[0xcb; 15], MISSING);
    write_and_read(&mut card, 0, ABSOLUTE, 1, 0xcc);

    // §6.9.1.6.5, SFI selection. Repeat with an existing current record.
    card.reset_port();
    select_usim(&mut card);
    assert_eq!(card.transmit(&VERIFY), OK);
    for value in [0xc0, 0xc1] {
        update(&mut card, 1, (0x16 << 3) | ABSOLUTE, &[value; 15], OK);
        assert_eq!(card.transmit(&[0, 0xb2, 0, ABSOLUTE, 15]), MISSING);
        read(&mut card, 0, NEXT, &[value; 15]);
    }
}
