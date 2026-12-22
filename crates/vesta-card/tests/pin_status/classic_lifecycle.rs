//! TS 51.017 §§6.6.2.14–15: TPR_SIM_FN_INVAL and TPR_SIM_FN_REHAB.
use super::{card_with, native_lab_image, Card, CLASSIC_VERIFY_CHV1};

const SELECT_LOCI: [u8; 7] = [0xa0, 0xa4, 0, 0, 2, 0x6f, 0x7e];
const INVALIDATE: [u8; 5] = [0xa0, 0x04, 0, 0, 0];
const REHABILITATE: [u8; 5] = [0xa0, 0x44, 0, 0, 0];
const READ: [u8; 5] = [0xa0, 0xb0, 0, 0, 1];
const OK: [u8; 2] = [0x90, 0];

fn card_at_loci() -> Card {
    let mut card = card_with(native_lab_image());
    let mut enable = CLASSIC_VERIFY_CHV1;
    enable[1] = 0x28;
    assert_eq!(card.transmit(&enable), OK);
    reset_and_select(&mut card);
    card
}

fn reset_and_select(card: &mut Card) {
    card.reset_port();
    assert_eq!(
        card.transmit(&[0xa0, 0xa4, 0, 0, 2, 0x7f, 0x20]),
        [0x9f, 22]
    );
    assert_eq!(card.transmit(&SELECT_LOCI), [0x9f, 15]);
}

fn grant_access(card: &mut Card) {
    // EF.LOCI in this order uses ADM1 for INVALIDATE and CHV1 for REHABILITATE.
    let mut adm = vec![0, 0x20, 0, 10, 8];
    adm.extend([b'5'; 8]);
    assert_eq!(card.transmit(&adm), OK);
    assert_eq!(card.transmit(&CLASSIC_VERIFY_CHV1), OK);
}

fn expect_status(card: &mut Card, active: bool) {
    assert_eq!(card.transmit(&SELECT_LOCI), [0x9f, 15]);
    let reply = card.transmit(&[0xa0, 0xc0, 0, 0, 15]);
    assert_eq!(reply.len(), 17);
    assert_eq!(reply.last_chunk(), Some(&OK));
    assert_eq!(&reply[4..6], &[0x6f, 0x7e]);
    assert_eq!(reply[11] & 1, u8::from(active));
}

#[test]
#[ignore = "requires the generated native DF.GSM order"]
fn invalidate() {
    let mut card = card_at_loci();
    assert_eq!(card.transmit(&INVALIDATE), [0x98, 4]);
    grant_access(&mut card);
    expect_status(&mut card, true);
    assert_eq!(card.transmit(&INVALIDATE), OK);
    expect_status(&mut card, false);
    assert_eq!(card.transmit(&CLASSIC_VERIFY_CHV1), OK);
    assert_eq!(card.transmit(&[0xa0, 0xd6, 0, 0, 1, 0xc1]), [0x98, 0x10]);
    assert_eq!(card.transmit(&READ), [0x98, 0x10]);
    assert_eq!(card.transmit(&REHABILITATE), OK);
    assert_eq!(card.transmit(&READ), [0xff, 0x90, 0]);
}

#[test]
#[ignore = "requires the generated native DF.GSM order"]
fn rehabilitate() {
    let mut card = card_at_loci();
    grant_access(&mut card);
    assert_eq!(card.transmit(&INVALIDATE), OK);
    reset_and_select(&mut card);
    assert_eq!(card.transmit(&REHABILITATE), [0x98, 4]);
    grant_access(&mut card);
    expect_status(&mut card, false);
    assert_eq!(card.transmit(&REHABILITATE), OK);
    expect_status(&mut card, true);
    assert_eq!(card.transmit(&CLASSIC_VERIFY_CHV1), OK);
    assert_eq!(card.transmit(&[0xa0, 0xd6, 0, 0, 1, 0xd1]), OK);
    assert_eq!(card.transmit(&READ), [0xd1, 0x90, 0]);
}

#[test]
#[ignore = "requires the generated native DF.GSM order"]
fn command_mapping_ts_51017() {
    // TS 51.017 §6.6.1.4, TPR_SIM_CMD_MAP.
    let mut card = card_at_loci();
    card.reset_port();
    grant_access(&mut card);
    assert_eq!(
        card.transmit(&[0xa0, 0xa4, 0, 0, 2, 0x7f, 0x20]),
        [0x9f, 22]
    );
    assert_eq!(card.transmit(&CLASSIC_VERIFY_CHV1), OK);
    let select = card.transmit(&SELECT_LOCI);
    let &[0x9f, len] = select.as_slice() else {
        panic!("SELECT EF.LOCI: {select:02X?}");
    };
    let fci = card.transmit(&[0xa0, 0xc0, 0, 0, len]);
    assert_eq!(fci.len(), usize::from(len) + 2);
    assert_eq!(fci.last_chunk(), Some(&OK));
    assert_eq!(card.transmit(&[0xa0, 0xb0, 0, 0, 2]), [0xff, 0xff, 0x90, 0]);
    assert_eq!(card.transmit(&INVALIDATE), OK);
    assert_eq!(card.transmit(&REHABILITATE), OK);
}
