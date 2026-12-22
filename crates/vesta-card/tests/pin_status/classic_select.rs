//! TS 51.017 §6.6.2.1.4 (TPR_SIM_FN_SEL), steps a–y.
use super::{card_with, classic_select_len as select, native_lab_image, Card, CLASSIC_VERIFY_CHV1};
use vesta_profile::gsm_files::DF_GSM;

const OK: [u8; 2] = [0x90, 0];

fn fci(card: &mut Card, fid: u16) -> Vec<u8> {
    let len = select(card, fid);
    let mut response = card.transmit(&[0xa0, 0xc0, 0, 0, len]);
    assert_eq!(response.len(), usize::from(len) + 2);
    assert_eq!(response.last_chunk(), Some(&OK));
    response.truncate(usize::from(len));
    assert_eq!(response[4..6], fid.to_be_bytes());
    assert!(13 + usize::from(response[12]) <= response.len());
    response
}

#[test]
#[ignore = "requires the generated native DF.GSM order"]
fn select_ts_51017() {
    let mut image = native_lab_image();
    image
        .create_file(
            DF_GSM,
            &[
                0x82, 4, 0x46, 0x21, 0, 3, 0x83, 2, 0x6f, 0x39, 0x8a, 1, 5, 0x8b, 3, 0x2f, 0x75, 4,
                0x80, 1, 9, 0x88, 0,
            ],
            512,
            |_| false,
            |_, _| true,
        )
        .unwrap();
    image
        .contents_mut(DF_GSM, 0x6f39)
        .unwrap()
        .copy_from_slice(&[0x11, 0x11, 0x11, 0x22, 0x22, 0x22, 0x33, 0x33, 0x33]);
    let mut card = card_with(image);
    let mut toggle = CLASSIC_VERIFY_CHV1;
    toggle[1] = 0x28;
    assert_eq!(card.transmit(&toggle), OK);
    card.reset_port();
    let gsm = fci(&mut card, 0x7f20);
    assert_eq!(gsm[6], 2);
    assert_eq!(gsm[13] & 0x80, 0);
    assert_eq!(&gsm[14..16], &[0, 14]);
    assert_eq!(&gsm[18..22], &[0x83, 0x8a, 0x83, 0x8a]);
    let mf = fci(&mut card, 0x3f00);
    assert_eq!(mf[6], 1);
    assert_eq!(&mf[14..16], &[3, 7]);
    let mut wrong = CLASSIC_VERIFY_CHV1;
    wrong[5] = b'1';
    assert_eq!(card.transmit(&wrong), [0x98, 4]);
    assert_eq!(fci(&mut card, 0x7f20)[18], 0x82);
    toggle[1] = 0x26;
    assert_eq!(card.transmit(&toggle), OK);
    let gsm = fci(&mut card, 0x7f20);
    assert_eq!(gsm[13] & 0x80, 0x80);
    assert_eq!(gsm[18], 0x83);
    select(&mut card, 0x3f00);
    select(&mut card, 0x7f10);
    toggle[1] = 0x28;
    assert_eq!(card.transmit(&toggle), OK);
    let adn = fci(&mut card, 0x6f3a);
    assert_eq!(&adn[8..11], &[0x11, 0xf0, 0x22]);
    assert_eq!(adn[11] & 1, 1);
    assert_eq!(&adn[13..15], &[1, 28]);
    let verify_chv2 = [
        0xa0, 0x20, 0, 2, 8, b'9', b'9', b'9', b'9', 255, 255, 255, 255,
    ];
    assert_eq!(card.transmit(&verify_chv2), OK);
    assert_eq!(card.transmit(&[0xa0, 4, 0, 0, 0]), OK);
    assert_eq!(fci(&mut card, 0x6f3a)[11] & 1, 0);
    assert_eq!(card.transmit(&[0xa0, 0x44, 0, 0, 0]), OK);
    select(&mut card, 0x7f20);
    assert_eq!(fci(&mut card, 0x6f39)[13], 3);
    assert_eq!(
        card.transmit(&[0xa0, 0xb2, 0, 4, 3]),
        [0x11, 0x11, 0x11, 0x90, 0]
    );
}

#[test]
#[ignore = "requires the generated native DF.GSM order"]
fn dedicated_files_ts_51017() {
    let mut card = card_with(native_lab_image());
    for directory in [0x7f20, 0x7f10] {
        card.reset_port();
        assert_eq!(fci(&mut card, directory)[6], 2);
    }
}
