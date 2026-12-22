//! TS 31.102 §§4.4.12.2–3, EF.PWS_SNPN and EF.NID.
use super::{card_with, effective_sfi, file_control::fields, lab_image, select_with_fcp};

const USIM: &[u8] = &[0xa0, 0, 0, 0, 0x87, 0x10, 2, 0xff, 0x49, 0xff, 5, 0x89];
const PIN: &[u8; 13] = b"\x00\x20\x00\x01\x080000\xff\xff\xff\xff";
const ADM: &[u8] = b"\x00\x20\x00\x0a\x0855555555";
const OK: [u8; 2] = [0x90, 0];
const DENIED: [u8; 2] = [0x69, 0x82];

#[test]
#[ignore = "requires the generated SNPN orders"]
fn public_warning_settings_are_publicly_readable_and_administratively_managed() {
    for order in ["VESTA-SNPN-PROSE.der", "VESTA-USIM33.der"] {
        let mut card = card_with(lab_image(order));
        select_with_fcp(&mut card, 4, USIM);
        let mut enable = *PIN;
        enable[1] = 0x28;
        assert_eq!(card.transmit(&enable), OK);
        card.reset_port();
        select_with_fcp(&mut card, 4, USIM);
        select_with_fcp(&mut card, 0, &[0x5f, 0xe0]);
        let fcp = select_with_fcp(&mut card, 0, &[0x4f, 1]);
        let attrs = fields(&fcp);
        assert_eq!(effective_sfi(0x4f01, attrs.get(&0x88).copied()), Some(1));
        let read = [0, 0xb0, 0x81, 0, 1];
        assert_eq!(card.transmit(&read), [0, 0x90, 0], "{order}");
        assert_eq!(card.transmit(PIN), OK);
        let mut write = [0, 0xd6, 0x81, 0, 1, 0];
        assert_eq!(card.transmit(&write), DENIED);
        assert_eq!(card.transmit(&[0, 4, 0, 0]), DENIED);
        assert_eq!(card.transmit(ADM), OK);
        for setting in 0..4 {
            write[5] = setting;
            assert_eq!(card.transmit(&write), OK);
            assert_eq!(card.transmit(&read), [setting, 0x90, 0]);
        }
        assert_eq!(card.transmit(&[0, 4, 0, 0]), OK);
        card.reset_port();
        select_with_fcp(&mut card, 4, USIM);
        select_with_fcp(&mut card, 0, &[0x5f, 0xe0]);
        let activate = [0, 0x44, 0, 0, 2, 0x4f, 1];
        assert_eq!(card.transmit(&activate), DENIED);
        assert_eq!(card.transmit(ADM), OK);
        assert_eq!(card.transmit(&activate), OK);
        assert_eq!(card.transmit(&read), [3, 0x90, 0]);
    }
}

#[test]
#[ignore = "requires USIM33 with UST 146 and the SNPN-PROSE control"]
fn network_identifier_records_follow_the_ust() {
    for (order, available) in [("VESTA-SNPN-PROSE.der", false), ("VESTA-USIM33.der", true)] {
        let mut card = card_with(lab_image(order));
        select_with_fcp(&mut card, 4, USIM);
        select_with_fcp(&mut card, 0, &[0x6f, 0x38]);
        let table = card.transmit(&[0, 0xb0, 0, 0, if available { 19 } else { 18 }]);
        let table = table.strip_suffix(&OK).unwrap();
        assert_ne!(table[17] & 0x40, 0);
        assert_eq!(table.get(18).is_some_and(|b| b & 2 != 0), available);
        let mut enable = *PIN;
        enable[1] = 0x28;
        assert_eq!(card.transmit(&enable), OK);
        card.reset_port();
        select_with_fcp(&mut card, 4, USIM);
        select_with_fcp(&mut card, 0, &[0x5f, 0xe0]);
        if !available {
            assert_eq!(card.transmit(&[0, 0xa4, 0, 4, 2, 0x4f, 2, 0]), [0x6a, 0x82]);
            continue;
        }
        let fcp = select_with_fcp(&mut card, 0, &[0x4f, 2]);
        assert_eq!(fields(&fcp)[&0x82], [0x42, 0x21, 0, 6, 1]);
        let read = [0, 0xb2, 1, 0x14, 6];
        // The NID digits 123456789A occupy the low nibble first.
        assert_eq!(
            card.transmit(&read),
            [1, 0x21, 0x43, 0x65, 0x87, 0xa9, 0x90, 0]
        );
        assert_eq!(card.transmit(PIN), OK);
        let mut write = [0, 0xdc, 1, 0x14, 6, 0, 0x21, 0x43, 0x65, 0x87, 0xa9];
        assert_eq!(card.transmit(&write), DENIED);
        assert_eq!(card.transmit(ADM), OK);
        for mode in 0..=2 {
            write[5] = mode;
            assert_eq!(card.transmit(&write), OK);
            assert_eq!(card.transmit(&read).strip_suffix(&OK), Some(&write[5..]));
        }
        card.reset_port();
        select_with_fcp(&mut card, 4, USIM);
        select_with_fcp(&mut card, 0, &[0x5f, 0xe0]);
        assert_eq!(card.transmit(&read).strip_suffix(&OK), Some(&write[5..]));
    }
}
