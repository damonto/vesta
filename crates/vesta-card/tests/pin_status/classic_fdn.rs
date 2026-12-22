//! TS 51.017 §6.8.1.4, TPR_SIM_APP_FDN.
use super::{card_with, classic_select_len as select, native_lab_image, Card, CLASSIC_VERIFY_CHV1};
use vesta_profile::gsm_files::{DF_GSM, DF_TELECOM};

const OK: [u8; 2] = [0x90, 0];
const VERIFY_CHV2: [u8; 13] = [
    0xa0, 0x20, 0, 2, 8, b'9', b'9', b'9', b'9', 255, 255, 255, 255,
];

fn identities(card: &mut Card, fids: [u16; 2], active: bool) {
    select(card, 0x7f20);
    for fid in fids {
        let len = select(card, fid);
        let fci = card.transmit(&[0xa0, 0xc0, 0, 0, len]);
        assert_eq!(fci.last_chunk(), Some(&OK));
        assert_eq!(fci[4..6], fid.to_be_bytes());
        assert_eq!(fci[11] & 1, u8::from(active), "EF {fid:04X}");
        if !active {
            assert_eq!(card.transmit(&[0xa0, 0x44, 0, 0, 0]), OK);
        }
    }
}

fn update_services(card: &mut Card, bits: u8) {
    select(card, 0x7f20);
    select(card, 0x6f38);
    let mut adm = vec![0, 0x20, 0, 10, 8];
    adm.extend([b'5'; 8]);
    assert_eq!(card.transmit(&adm), OK);
    assert_eq!(card.transmit(&[0xa0, 0xd6, 0, 0, 1, bits]), OK);
}

#[test]
#[ignore = "requires the generated native DF.GSM order"]
fn fdn_across_gsm_sessions() {
    let mut image = native_lab_image();
    image.contents_mut(DF_GSM, 0x6f38).unwrap()[0] = 0x3f;
    image.set_active(DF_TELECOM, 0x6f3a, false).unwrap();
    let mut card = card_with(image);
    let mut enable = CLASSIC_VERIFY_CHV1;
    enable[1] = 0x28;
    assert_eq!(card.transmit(&enable), OK);
    card.reset_port();
    assert_eq!(card.transmit(&CLASSIC_VERIFY_CHV1), OK);
    identities(&mut card, [0x6f07, 0x6f7e], false);
    select(&mut card, 0x7f10);
    select(&mut card, 0x6f3a);
    assert_eq!(card.transmit(&VERIFY_CHV2), OK);
    assert_eq!(card.transmit(&[0xa0, 0x44, 0, 0, 0]), OK);
    // ADN allocated but inactive, then unallocated. FDN stays active.
    for bits in [0x37, 0x33] {
        update_services(&mut card, bits);
        card.reset_port();
        assert_eq!(card.transmit(&CLASSIC_VERIFY_CHV1), OK);
        identities(&mut card, [0x6f7e, 0x6f07], false);
    }
    update_services(&mut card, 0x3f);
    card.reset_port();
    identities(&mut card, [0x6f7e, 0x6f07], true);
    update_services(&mut card, 0x1f);
    select(&mut card, 0x7f10);
    select(&mut card, 0x6f3a);
    assert_eq!(card.transmit(&VERIFY_CHV2), OK);
    assert_eq!(card.transmit(&[0xa0, 4, 0, 0, 0]), OK);
    card.reset_port();
    identities(&mut card, [0x6f7e, 0x6f07], true);
}

#[test]
#[ignore = "requires the generated native BDN order"]
fn bdn_order_requests_profile_download_before_identity_rehabilitation() {
    let mut card = card_with(super::lab_image("VESTA-NATIVE-BDN.der"));
    let read = [0xa0, 0xb0, 0, 0, 1];
    let rehabilitate = [0xa0, 0x44, 0, 0, 0];

    for _ in 0..2 {
        card.reset_port();
        select(&mut card, 0x7f20);
        select(&mut card, 0x6fae);
        assert_eq!(card.transmit(&read), [3, 0x90, 0]);
        select(&mut card, 0x6f38);
        assert_eq!(card.transmit(&[0xa0, 0xb0, 0, 6, 2]), [0xc0, 0x30, 0x90, 0]);
        for fid in [0x6f07, 0x6f7e] {
            select(&mut card, fid);
            assert_eq!(card.transmit(&read), [0x98, 0x10]);
            assert_eq!(card.transmit(&rehabilitate), [0x98, 4]);
        }
        assert_eq!(card.transmit(&[0xa0, 0x10, 0, 0, 2, 0, 2]), OK);
        for fid in [0x6f07, 0x6f7e] {
            select(&mut card, fid);
            assert_eq!(card.transmit(&rehabilitate), OK);
            assert_eq!(card.transmit(&read).last_chunk(), Some(&OK));
        }
        select(&mut card, 0x7f10);
        for (fid, width, access) in [(0x6f4d, 15, 0x12), (0x6f58, 1, 0x15)] {
            let len = select(&mut card, fid);
            let fci = card.transmit(&[0xa0, 0xc0, 0, 0, len]);
            assert_eq!(fci.last_chunk(), Some(&OK));
            assert_eq!(fci[8..11], [access, 0xf0, 0x55]);
            assert_eq!(fci[13..15], [1, width]);
            let record = card.transmit(&[0xa0, 0xb2, 1, 4, width]);
            assert_eq!(record.last_chunk(), Some(&OK));
            if fid == 0x6f4d {
                assert_eq!(record[..3], [2, 0x91, 0x21]);
                assert_eq!(record[14], 1);
            } else {
                assert_eq!(record[0], 0xff);
            }
        }
        let mut call = [
            0xa0, 0xc2, 0, 0, 19, 0xd4, 17, 0x82, 2, 0x82, 0x81, 0x86, 2, 0x91, 0x21, 0x13, 7, 0,
            0xf1, 0x10, 0, 1, 0, 2,
        ];
        assert_eq!(card.transmit(&call), [0x9f, 2]);
        assert_eq!(card.transmit(&[0xa0, 0xc0, 0, 0, 2]), [1, 0, 0x90, 0]);
        call[14] = 0x43;
        assert_eq!(card.transmit(&call), OK);
    }
}
