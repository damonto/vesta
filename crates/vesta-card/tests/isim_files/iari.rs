//! TS 31.103 §§4.2.16 and 5.3.3. The terminal reads the list before IMS registration.
use super::{common, file_control, select_application, VERIFY_ADM1, VERIFY_PIN};

const READ_FIRST: [u8; 5] = [0, 0xb2, 1, 4, 64];
const READ_SECOND: [u8; 5] = [0, 0xb2, 2, 4, 64];
const SELECT_IARI: [u8; 7] = [0, 0xa4, 0, 0x0c, 2, 0x6f, 0xe7];

fn iari_record(urn: &[u8]) -> [u8; 64] {
    let mut record = [255; 64];
    record[0] = 0x80;
    record[1] = urn.len().try_into().unwrap();
    record[2..2 + urn.len()].copy_from_slice(urn);
    record
}

#[test]
fn isim_application_references_are_read_before_registration() {
    // GFM PE creates EF.UICCIARI under the TS.48 ISIM. Two 64-byte records
    // use rule 1 of this ADF's EF.ARR (PIN read, ADM update and lifecycle).
    let order = [
        0xa1, 0x23, 0xa0, 3, 0x81, 1, 43, 0xa1, 0x1c, 0x30, 0x1a, 0x80, 2, 0x7f, 0xb0, 0x62, 0x14,
        0x82, 4, 0x42, 0x21, 0, 64, 0x83, 2, 0x6f, 0xe7, 0x8b, 3, 0x6f, 6, 1, 0x80, 1, 128, 0x88,
        0,
    ];
    // TS 24.229 §7.2A.9.2 gives the game-v1 example. Percent encoding applies
    // when the URN is placed in a SIP media feature tag.
    let game = iari_record(b"urn:urn-7:3gpp-application.ims.iari.game-v1");
    let file_transfer = iari_record(b"urn:urn-7:3gpp-application.ims.iari.rcs.fthttp");
    let mut select_isim = Vec::new();
    let mut select_usim = Vec::new();
    let mut card = common::card_with_usim_elements(&order, |image, usim_path| {
        let aid = image
            .application_aids()
            .find(|aid| aid.starts_with(vesta_profile::ISIM_PREFIX))
            .unwrap();
        select_isim = select_application(aid);
        select_usim =
            select_application(&image.file_tree().directory(usim_path).unwrap().application);
        let path = image.adf(aid).unwrap().path.clone();
        image.contents_mut(&path, 0x6f07).unwrap()[1] |= 2;
        image.contents_mut(&path, 0x6fe7).unwrap()[..64].copy_from_slice(&game);
    });
    assert_eq!(card.transmit(&select_usim), [0x90, 0]);
    assert_eq!(card.transmit(&SELECT_IARI), [0x6a, 0x82]);
    assert_eq!(card.transmit(&select_isim), [0x90, 0]);
    let mut enable = VERIFY_PIN;
    enable[1] = 0x28;
    assert_eq!(card.transmit(&enable), [0x90, 0]);
    card.reset_port();
    assert_eq!(card.transmit(&select_isim), [0x90, 0]);
    let fields = card.transmit(&[0, 0xa4, 0, 4, 2, 0x6f, 0xe7, 0]);
    let fcp = file_control::fields(&fields);
    assert_eq!(fcp[&0x83], [0x6f, 0xe7]);
    assert_eq!(fcp[&0x82], [0x42, 0x21, 0, 64, 2]);
    assert_eq!(card.transmit(&READ_FIRST), [0x69, 0x82]);
    assert_eq!(card.transmit(&VERIFY_PIN), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xa4, 0, 0x0c, 2, 0x6f, 7]), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xb0, 0, 1, 1]), [2, 0x90, 0]);
    assert_eq!(card.transmit(&SELECT_IARI), [0x90, 0]);
    let write = [&[0, 0xdc, 2, 4, 64], file_transfer.as_slice()].concat();
    assert_eq!(card.transmit(&write), [0x69, 0x82]);
    assert_eq!(card.transmit(VERIFY_ADM1), [0x90, 0]);
    assert_eq!(card.transmit(&write), [0x90, 0]);
    card.reset_port();
    assert_eq!(card.transmit(&select_isim), [0x90, 0]);
    assert_eq!(card.transmit(&SELECT_IARI), [0x90, 0]);
    assert_eq!(card.transmit(&VERIFY_PIN), [0x90, 0]);
    for (read, expected) in [(READ_FIRST, game), (READ_SECOND, file_transfer)] {
        let response = card.transmit(&read);
        assert_eq!(response.strip_suffix(&[0x90, 0]), Some(expected.as_slice()));
    }
}
