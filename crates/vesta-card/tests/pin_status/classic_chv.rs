//! TS 51.017 §§6.6.2.9–13. Each procedure runs on a fresh in-memory card.
use super::{card_with, native_lab_image, Card};

const VERIFY: u8 = 0x20;
const CHANGE: u8 = 0x24;
const DISABLE: u8 = 0x26;
const ENABLE: u8 = 0x28;
const UNBLOCK: u8 = 0x2c;
const GOOD: &[u8; 8] = b"00000000";
const BAD: &[u8; 8] = b"88888888";
const PUK: &[u8; 8] = b"11111111";
const OK: [u8; 2] = [0x90, 0];
const WRONG: [u8; 2] = [0x98, 4];
const BLOCKED: [u8; 2] = [0x98, 0x40];
const STATE: [u8; 2] = [0x98, 8];
const READ: [u8; 5] = [0xa0, 0xb0, 0, 0, 2];

fn present(card: &mut Card, ins: u8, value: &[u8; 8], new: Option<&[u8; 8]>) -> Vec<u8> {
    let mut command = vec![
        0xa0,
        ins,
        0,
        u8::from(ins != UNBLOCK),
        if new.is_some() { 16 } else { 8 },
    ];
    command.extend_from_slice(value);
    if let Some(new) = new {
        command.extend_from_slice(new);
    }
    card.transmit(&command)
}

fn setup(enabled: bool) -> Card {
    let mut card = card_with(native_lab_image());
    let initial = b"0000\xff\xff\xff\xff";
    assert_eq!(present(&mut card, ENABLE, initial, None), OK);
    assert_eq!(present(&mut card, CHANGE, initial, Some(GOOD)), OK);
    if !enabled {
        assert_eq!(present(&mut card, DISABLE, GOOD, None), OK);
    }
    card.reset_port();
    card
}

fn select_protected(card: &mut Card, fid: u8) {
    assert_eq!(
        card.transmit(&[0xa0, 0xa4, 0, 0, 2, 0x7f, 0x20]),
        [0x9f, 22]
    );
    assert_eq!(card.transmit(&[0xa0, 0xa4, 0, 0, 2, 0x6f, fid]), [0x9f, 15]);
}

fn status(card: &mut Card, enabled: bool, retries: u8, unblock_retries: u8) {
    let reply = card.transmit(&[0xa0, 0xf2, 0, 0, 22]);
    assert_eq!(reply.last_chunk(), Some(&OK));
    assert_eq!(reply[13] & 0x80 == 0, enabled);
    assert_eq!(&reply[18..20], &[0x80 | retries, 0x80 | unblock_retries]);
}

fn exhaust(card: &mut Card, ins: u8) {
    for _ in 0..2 {
        assert_eq!(present(card, ins, BAD, None), WRONG);
    }
    card.reset_port();
    assert_eq!(present(card, ins, BAD, None), BLOCKED);
    card.reset_port();
    assert_eq!(present(card, ins, GOOD, None), BLOCKED);
}

#[test]
#[ignore = "requires the generated native DF.GSM order"]
fn verify() {
    let mut card = setup(true);
    select_protected(&mut card, 0x20);
    assert_eq!(card.transmit(&READ), WRONG);
    assert_eq!(present(&mut card, VERIFY, GOOD, None), OK);
    assert_eq!(card.transmit(&READ), [255, 255, 0x90, 0]);
    assert_eq!(present(&mut card, VERIFY, BAD, None), WRONG);
    status(&mut card, true, 2, 10);
    assert_eq!(present(&mut card, VERIFY, GOOD, None), OK);
    status(&mut card, true, 3, 10);
    exhaust(&mut card, VERIFY);
    select_protected(&mut card, 0x20);
    assert_eq!(card.transmit(&READ), WRONG);
    assert_eq!(present(&mut card, UNBLOCK, PUK, Some(GOOD)), OK);
    assert_eq!(present(&mut card, DISABLE, GOOD, None), OK);
    card.reset_port();
    select_protected(&mut card, 0x20);
    assert_eq!(card.transmit(&READ), [255, 255, 0x90, 0]);
    assert_eq!(present(&mut card, VERIFY, GOOD, None), STATE);
}

#[test]
#[ignore = "requires the generated native DF.GSM order"]
fn change() {
    let mut card = setup(true);
    let new = b"33333333";
    let next = b"55555555";
    assert_eq!(present(&mut card, CHANGE, b"11111111", Some(new)), WRONG);
    status(&mut card, true, 2, 10);
    assert_eq!(present(&mut card, CHANGE, GOOD, Some(new)), OK);
    status(&mut card, true, 3, 10);
    assert_eq!(present(&mut card, CHANGE, GOOD, Some(next)), WRONG);
    assert_eq!(present(&mut card, CHANGE, next, Some(new)), WRONG);
    card.reset_port();
    assert_eq!(present(&mut card, CHANGE, GOOD, Some(next)), BLOCKED);
    card.reset_port();
    assert_eq!(present(&mut card, CHANGE, new, Some(next)), BLOCKED);
    assert_eq!(present(&mut card, UNBLOCK, PUK, Some(next)), OK);
    assert_eq!(present(&mut card, DISABLE, next, None), OK);
    card.reset_port();
    assert_eq!(present(&mut card, CHANGE, next, Some(b"77777777")), STATE);
    assert_eq!(present(&mut card, ENABLE, next, None), OK);
}

#[test]
#[ignore = "requires the generated native DF.GSM order"]
fn disable() {
    let mut card = setup(true);
    select_protected(&mut card, 0x7e);
    assert_eq!(card.transmit(&READ), WRONG);
    assert_eq!(present(&mut card, DISABLE, BAD, None), WRONG);
    assert_eq!(card.transmit(&READ), WRONG);
    status(&mut card, true, 2, 10);
    assert_eq!(present(&mut card, DISABLE, GOOD, None), OK);
    status(&mut card, false, 3, 10);
    assert_eq!(present(&mut card, ENABLE, GOOD, None), OK);
    assert_eq!(card.transmit(&READ), [255, 255, 0x90, 0]);
    exhaust(&mut card, DISABLE);
    assert_eq!(present(&mut card, UNBLOCK, PUK, Some(GOOD)), OK);
    assert_eq!(present(&mut card, DISABLE, GOOD, None), OK);
    assert_eq!(present(&mut card, DISABLE, GOOD, None), STATE);
}

#[test]
#[ignore = "requires the generated native DF.GSM order"]
fn enable() {
    let mut card = setup(false);
    select_protected(&mut card, 0x7e);
    assert_eq!(card.transmit(&READ), [255, 255, 0x90, 0]);
    assert_eq!(present(&mut card, ENABLE, BAD, None), WRONG);
    assert_eq!(card.transmit(&READ), [255, 255, 0x90, 0]);
    status(&mut card, false, 2, 10);
    assert_eq!(present(&mut card, ENABLE, GOOD, None), OK);
    status(&mut card, true, 3, 10);
    card.reset_port();
    select_protected(&mut card, 0x7e);
    assert_eq!(card.transmit(&READ), WRONG);
    assert_eq!(present(&mut card, DISABLE, GOOD, None), OK);
    exhaust(&mut card, ENABLE);
    assert_eq!(present(&mut card, UNBLOCK, PUK, Some(GOOD)), OK);
    assert_eq!(present(&mut card, ENABLE, GOOD, None), STATE);
}

#[test]
#[ignore = "requires the generated native DF.GSM order"]
fn unblock() {
    let mut card = setup(true);
    select_protected(&mut card, 0x20);
    assert_eq!(present(&mut card, VERIFY, GOOD, None), OK);
    assert_eq!(present(&mut card, UNBLOCK, BAD, Some(GOOD)), WRONG);
    status(&mut card, true, 3, 9);
    assert_eq!(present(&mut card, DISABLE, GOOD, None), OK);
    assert_eq!(present(&mut card, UNBLOCK, BAD, Some(GOOD)), WRONG);
    status(&mut card, false, 3, 8);
    assert_eq!(present(&mut card, UNBLOCK, PUK, Some(GOOD)), OK);
    status(&mut card, true, 3, 10);
    assert_eq!(present(&mut card, VERIFY, BAD, None), WRONG);
    card.reset_port();
    assert_eq!(present(&mut card, UNBLOCK, PUK, Some(GOOD)), OK);
    status(&mut card, true, 3, 10);
    select_protected(&mut card, 0x20);
    assert_eq!(card.transmit(&READ), [255, 255, 0x90, 0]);
    card.reset_port();
    for _ in 0..9 {
        assert_eq!(present(&mut card, UNBLOCK, BAD, Some(GOOD)), WRONG);
    }
    card.reset_port();
    assert_eq!(present(&mut card, UNBLOCK, BAD, Some(GOOD)), BLOCKED);
    assert_eq!(present(&mut card, UNBLOCK, PUK, Some(GOOD)), BLOCKED);
}
