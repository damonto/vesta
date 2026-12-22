//! TS 51.017 §6.4.2.4, TPR_SIM_SEC_FAC.
use super::{card_with, classic_select_len as select, native_lab_image, CLASSIC_VERIFY_CHV1};

const OK: [u8; 2] = [0x90, 0];

#[test]
#[ignore = "requires the generated native DF.GSM order"]
fn ts_51017_file_access_conditions() {
    let mut card = card_with(native_lab_image());
    let mut enable = CLASSIC_VERIFY_CHV1;
    enable[1] = 0x28;
    assert_eq!(card.transmit(&enable), OK);
    card.reset_port();

    select(&mut card, 0x2fe2);
    let iccid = card.transmit(&[0xa0, 0xb0, 0, 0, 1]);
    assert_eq!(iccid.len(), 3);
    assert_eq!(iccid.last_chunk(), Some(&OK));

    select(&mut card, 0x7f10);
    select(&mut card, 0x6f3a);
    let read_adn = [0xa0, 0xb2, 1, 4, 28];
    assert_eq!(card.transmit(&read_adn), [0x98, 4]);
    assert_eq!(card.transmit(&CLASSIC_VERIFY_CHV1), OK);
    let adn = card.transmit(&read_adn);
    assert_eq!(adn.len(), 30);
    assert_eq!(adn.last_chunk(), Some(&OK));
    let invalidate = [0xa0, 4, 0, 0, 0];
    assert_eq!(card.transmit(&invalidate), [0x98, 4]);
    let mut chv2 = CLASSIC_VERIFY_CHV1;
    chv2[3] = 2;
    chv2[5..9].fill(b'9');
    assert_eq!(card.transmit(&chv2), OK);
    assert_eq!(card.transmit(&invalidate), OK);

    select(&mut card, 0x3f00);
    select(&mut card, 0x2fe2);
    assert_eq!(card.transmit(&[0xa0, 0xd6, 0, 0, 1, iccid[0]]), [0x98, 4]);
}
