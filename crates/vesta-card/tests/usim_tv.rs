//! TS 31.102 §§4.2.108 and 4.4.10.1: service 116 with a PLMN-only TV configuration.
mod common;
#[path = "common/file_control.rs"]
mod file_control;

const OK: [u8; 2] = [0x90, 0];
const DENIED: [u8; 2] = [0x69, 0x82];
const ADM: &[u8] = b"\x00\x20\x00\x0a\x0855555555";
const PIN: &[u8; 13] = b"\x00\x20\x00\x01\x080000\xff\xff\xff\xff";

#[test]
fn tv_service_provides_a_public_plmn_record_and_a_tv_directory() {
    let mut select_usim = Vec::new();
    let mut card = common::card_with_usim(|image, path| {
        let aid = &image.directory(path).unwrap().application;
        select_usim.extend([0, 0xa4, 4, 12, u8::try_from(aid.len()).unwrap()]);
        select_usim.extend(aid);
        image.contents_mut(path, 0x6f38).unwrap()[14] |= 8;

        let df = [
            0x82, 2, 0x78, 0x21, 0x83, 2, 0x5f, 0xb0, 0x8a, 1, 5, 0x8b, 3, 0x6f, 6, 1, 0x81, 2, 0,
            0, 0xc6, 6, 0x90, 1, 0, 0x83, 1, 1,
        ];
        image
            .create_file(path, &df, 1024, |_| false, |_, _| true)
            .unwrap();
        // READ ALWAYS; ADM1 for UPDATE, ACTIVATE and DEACTIVATE.
        let ef = [
            0x82, 4, 0x42, 0x21, 0, 3, 0x83, 2, 0x6f, 0xfb, 0x8a, 1, 5, 0xab, 16, 0x80, 1, 1, 0x90,
            0, 0x80, 1, 0x1a, 0xa4, 6, 0x83, 1, 0x0a, 0x95, 1, 8, 0x80, 1, 3, 0x88, 0,
        ];
        image
            .create_file(path, &ef, 1024, |_| false, |_, _| true)
            .unwrap();
        image
            .contents_mut(path, 0x6ffb)
            .unwrap()
            .copy_from_slice(&[0x00, 0xf1, 0x10]);
    });

    assert_eq!(card.transmit(&select_usim), OK);
    let mut enable = *PIN;
    enable[1] = 0x28;
    assert_eq!(card.transmit(&enable), OK);
    card.reset_port();
    assert_eq!(card.transmit(&select_usim), OK);
    let tv = card.transmit(&[0, 0xa4, 0, 4, 2, 0x5f, 0xb0, 0]);
    let fields = file_control::fields(&tv);
    assert_eq!(fields[&0x83], [0x5f, 0xb0]);
    assert_eq!(fields[&0x82][0] & 0x38, 0x38);
    assert_eq!(card.transmit(&select_usim), OK);
    let select = [0, 0xa4, 0, 4, 2, 0x6f, 0xfb, 0];
    let response = card.transmit(&select);
    let fields = file_control::fields(&response);
    assert_eq!(fields[&0x83], [0x6f, 0xfb]);
    assert_eq!(fields[&0x82], [0x42, 0x21, 0, 3, 1]);
    let read = [0, 0xb2, 1, 4, 3];
    assert_eq!(card.transmit(&read), [0, 0xf1, 0x10, 0x90, 0]);
    assert_eq!(card.transmit(PIN), OK);
    assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, 0x38]), OK);
    let ust = card.transmit(&[0, 0xb0, 0, 14, 1]);
    assert_eq!(ust.strip_suffix(&OK).unwrap()[0] & 8, 8);
    assert!(card.transmit(&select).ends_with(&OK));
    let update = [0, 0xdc, 1, 4, 3, 0x13, 0, 0x62];
    assert_eq!(card.transmit(&update), DENIED);
    assert_eq!(card.transmit(&[0, 4, 0, 0]), DENIED);
    assert_eq!(card.transmit(ADM), OK);
    assert_eq!(card.transmit(&update), OK);
    assert_eq!(card.transmit(&[0, 4, 0, 0]), OK);
    card.reset_port();
    assert_eq!(card.transmit(&select_usim), OK);
    assert!(card.transmit(&select).ends_with(&[0x62, 0x83]));
    assert_eq!(card.transmit(&[0, 0x44, 0, 0]), DENIED);
    assert_eq!(card.transmit(ADM), OK);
    assert_eq!(card.transmit(&[0, 0x44, 0, 0]), OK);
    assert_eq!(card.transmit(&read), [0x13, 0, 0x62, 0x90, 0]);
}
