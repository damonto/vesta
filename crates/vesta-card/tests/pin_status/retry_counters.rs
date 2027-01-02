//! TCA §8.5 and RQ8.1.5.17. Zero attempts left and a zero maximum are distinct.
use super::{card_with, fixture, Card};
use vesta_card::der::{uint, wrap};
use vesta_profile::swap_iccid_nibbles;

fn retry_fixture(pin: u8, adm: u8, puk: u8) -> vesta_profile::InstalledProfile {
    fn entry(key: u32, value: &[u8; 8], options: &[u8]) -> Vec<u8> {
        let mut fields = uint(0x80, key);
        fields.extend(wrap(0x81, value));
        fields.extend(options);
        wrap(0x30, &fields)
    }

    // Keep the TS.48 PIN1/PUK1 association and both public ADM values.
    let mut image = fixture();
    let mut replace = |tag, fields: &[u8]| {
        let pe = image
            .provisioning
            .iter_mut()
            .find(|p| p.tag == tag && p.scope.is_empty())
            .unwrap();
        pe.encoded_fields = wrap(0xa1, fields);
    };
    let pin_options = [0x82, 1, 1, 0x83, 1, 6, 0x84, 1, pin];
    let adm_options = [0x83, 1, 1, 0x84, 1, adm];
    let pins = [
        entry(1, b"0000\xff\xff\xff\xff", &pin_options),
        entry(10, b"55555555", &adm_options),
        entry(11, b"66666666", &adm_options),
    ]
    .concat();
    replace(0xa2, &wrap(0xa0, &pins));
    let puks = [
        entry(1, b"11111111", &uint(0x82, puk.into())),
        entry(0x81, b"22222222", &[]),
    ]
    .concat();
    replace(0xa3, &puks);
    image
}

#[test]
fn explicitly_blocked_adms_keep_their_values_and_have_no_retries() {
    let image = retry_fixture(0x33, 0, 0x33);
    let iccid = swap_iccid_nibbles(image.iccid);
    let state = Card::initial_pin_state(&image).unwrap();
    let mut card = card_with(image);
    card.power_off();
    card.restore_pin_state(iccid, &state).unwrap();
    card.power_on();
    for (key, value) in [(10, b'5'), (11, b'6')] {
        assert!(state.windows(8).any(|v| v == [value; 8]));
        assert_eq!(card.transmit(&[0, 0x20, 0, key]), [0x63, 0xc0]);
        let mut verify = vec![0, 0x20, 0, key, 8];
        verify.extend([value; 8]);
        assert_eq!(card.transmit(&verify), [0x69, 0x83]);
    }
    assert_eq!(card.pin_state(iccid).unwrap(), *state);
}

#[test]
fn zero_maximum_never_grants_verification_through_unblock() {
    let mut unblock = vec![0, 0x2c, 0, 1, 16];
    unblock.extend(b"11111111");
    unblock.extend(b"12345678");
    for (pin, puk) in [(0, 0x33), (0x30, 0)] {
        let mut card = card_with(retry_fixture(pin, 0x33, puk));
        assert_eq!(card.transmit(&unblock), [0x69, 0x83]);
        assert_eq!(card.transmit(&[0, 0x20, 0, 1]), [0x63, 0xc0]);
        assert_eq!(card.transmit(&[0, 0x2c, 0, 1]), [0x63, 0xc0 | (puk & 15)]);
    }
}

#[test]
fn permanently_blocked_pin_cannot_change_state_on_restore() {
    let image = retry_fixture(0, 0x33, 0x33);
    let iccid = swap_iccid_nibbles(image.iccid);
    let original = Card::initial_pin_state(&image).unwrap();
    Card::validate_pin_state(&image, &original).unwrap();

    // Produce a snapshot with the same remaining tries but PIN1 enabled.
    let mut card = card_with(retry_fixture(0x11, 0x33, 0x33));
    assert_eq!(
        card.transmit(b"\x00\x28\x00\x01\x080000\xff\xff\xff\xff"),
        [0x90, 0]
    );
    assert_eq!(card.transmit(b"\x00\x20\x00\x01\x0812345678"), [0x63, 0xc0]);
    let enabled = card.pin_state(iccid).unwrap();
    assert_eq!(
        Card::validate_pin_state(&image, &enabled),
        Err(vesta_card::Sw::DATA)
    );
}

#[test]
fn retry_counts_above_the_maximum_still_report_the_source_pe() {
    for (pin, adm, puk, id) in [(1, 0, 0, 2), (0, 1, 0, 2), (0, 0, 0x23, 5)] {
        let image = retry_fixture(pin, adm, puk);
        let error = Card::validate_pin_personalization(&image).unwrap_err();
        assert_eq!(
            (error.status, error.identification, error.offset),
            (3, Some(id), Some(9))
        );
    }
}
