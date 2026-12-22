//! TS 31.102 §4.2.55 and TS 102 221 §§9.2.7, 11.1.14–15.
#[allow(dead_code)]
mod common;

const SELECT_USIM: &[u8] = &[0, 0xa4, 4, 13, 7, 0xa0, 0, 0, 0, 0x87, 0x10, 2];
const OK: [u8; 2] = [0x90, 0];
const DENIED: [u8; 2] = [0x69, 0x82];
const READ_AD: &[u8] = &[0, 0xb0, 0x83, 0, 1];
const ADM: &[u8] = b"\x00\x20\x00\x0a\x0855555555";
const DEACTIVATE_ARR: &[u8] = &[0, 4, 0, 0, 2, 0x6f, 6];
const ACTIVATE_ARR: &[u8] = &[0, 0x44, 0, 0, 2, 0x6f, 6];

#[test]
fn dependent_file_follows_the_availability_of_its_access_rule_record() {
    for readable_when_deactivated in [false, true] {
        let mut card = common::card_with_usim(|image, path| {
            let index = image.file_tree().entry_index(path, 0x6f06).unwrap();
            image.files[index].accessible_when_deactivated = readable_when_deactivated;
            assert_eq!(&image.entry(path, 0x6fad).unwrap().arr[..2], &[0x6f, 6]);
            assert_eq!(&image.entry(path, 0x6f06).unwrap().arr[..2], &[0x6f, 6]);
        });
        assert_eq!(card.transmit(SELECT_USIM), OK);
        let original = card.transmit(READ_AD);
        assert_eq!(original.last_chunk(), Some(&OK));
        assert_eq!(card.transmit(ADM), OK);
        assert_eq!(card.transmit(DEACTIVATE_ARR), OK);
        if readable_when_deactivated {
            assert_eq!(card.transmit(READ_AD), original);
        } else {
            assert_eq!(card.transmit(READ_AD), DENIED);
        }
        card.reset_port();
        assert_eq!(card.transmit(SELECT_USIM), OK);
        assert_eq!(card.transmit(ACTIVATE_ARR), DENIED);
        assert_eq!(card.transmit(ADM), OK);
        assert_eq!(card.transmit(ACTIVATE_ARR), OK);
        assert_eq!(card.transmit(READ_AD), original);
    }
}

#[test]
fn terminated_arr_supplies_no_record_even_with_special_file_information() {
    let mut card = common::card_with_usim(|image, path| {
        let index = image.file_tree().entry_index(path, 0x6f06).unwrap();
        image.files[index].accessible_when_deactivated = true;
        image.terminate_entry(path, Some(0x6f06)).unwrap();
    });
    assert_eq!(card.transmit(SELECT_USIM), OK);
    assert_eq!(card.transmit(READ_AD), DENIED);
    assert_eq!(card.transmit(ADM), OK);
    assert_eq!(card.transmit(READ_AD), DENIED);
}
