//! TS 31.102 §§4.2.14, 4.2.20 and 4.2.22.
use super::{card_with, file_control, fixture_variant, select_with_fcp};

#[test]
fn user_broadcast_lists_and_administrative_download_list() {
    const OK: [u8; 2] = [0x90, 0];
    const DENIED: [u8; 2] = [0x69, 0x82];
    const PIN: [u8; 13] = *b"\x00\x20\x00\x01\x080000\xff\xff\xff\xff";
    const ADM: &[u8] = b"\x00\x20\x00\x0a\x0855555555";
    for version in [
        "2.1_NoBERTLV",
        "2.1_BERTLV_v2",
        "2.3_NoBERTLV",
        "2.3_BERTLV",
    ] {
        let image = fixture_variant(version);
        let aid = image
            .application_aids()
            .find(|aid| vesta_profile::is_usim_aid(aid))
            .unwrap()
            .to_vec();
        let mut card = card_with(image);
        select_with_fcp(&mut card, 4, &aid);
        let ust = card.transmit(&[0, 0xb0, 0x84, 0, 4]);
        let ust = ust.strip_suffix(&OK).unwrap();
        assert_eq!(ust[1] & 0xc0, 0xc0); // Services 15 and 16
        assert_ne!(ust[3] & 0x10, 0); // Service 29
        let mut enable = PIN;
        enable[1] = 0x28;
        assert_eq!(card.transmit(&enable), OK);
        let lists = [
            (0x6f45u16, 2, &[0, 25, 0xff, 0xff][..]),
            (0x6f50, 4, &[0, 33, 0, 48, 0xff, 0xff, 0xff, 0xff][..]),
            (0x6f48, 2, &[0x10, 1, 0xff, 0xff][..]),
        ];
        for (fid, width, value) in lists {
            card.reset_port();
            select_with_fcp(&mut card, 4, &aid);
            let fcp = select_with_fcp(&mut card, 0, &fid.to_be_bytes());
            let fields = file_control::fields(&fcp);
            let size = usize::from(u16::from_be_bytes(fields[&0x80].try_into().unwrap()));
            assert_eq!(fields[&0x82][0] & 7, 1);
            assert!(
                size.is_multiple_of(width) && size >= value.len(),
                "{version} {fid:04X}: {size}"
            );
            let p1 = if fid == 0x6f48 { 0x8e } else { 0 };
            let len = u8::try_from(value.len()).unwrap();
            let read = [0, 0xb0, p1, 0, len];
            let mut update = vec![0, 0xd6, p1, 0, len];
            update.extend_from_slice(value);
            assert_eq!(card.transmit(&read), DENIED, "{version} {fid:04X} read");
            assert_eq!(card.transmit(&update), DENIED, "{version} {fid:04X} update");
            assert_eq!(card.transmit(&PIN), OK);
            assert!(card.transmit(&read).ends_with(&OK));
            assert_eq!(card.transmit(&[0, 4, 0, 0]), DENIED);
            if fid == 0x6f48 {
                assert_eq!(card.transmit(&update), DENIED, "{version} CBMID PIN update");
                assert_eq!(card.transmit(ADM), OK);
            }
            assert_eq!(card.transmit(&update), OK, "{version} {fid:04X} update");
            assert_eq!(card.transmit(ADM), OK);
            assert_eq!(card.transmit(&[0, 4, 0, 0]), OK);
            card.reset_port();
            select_with_fcp(&mut card, 4, &aid);
            let [hi, lo] = fid.to_be_bytes();
            let selected = card.transmit(&[0, 0xa4, 0, 4, 2, hi, lo, 0]);
            assert!(selected.ends_with(&[0x62, 0x83]));
            assert_eq!(card.transmit(&PIN), OK);
            assert_eq!(card.transmit(&[0, 0x44, 0, 0]), DENIED);
            assert_eq!(card.transmit(ADM), OK);
            assert_eq!(card.transmit(&[0, 0x44, 0, 0]), OK);
        }
        card.reset_port();
        select_with_fcp(&mut card, 4, &aid);
        assert_eq!(card.transmit(&PIN), OK);
        for (fid, _, expected) in lists {
            select_with_fcp(&mut card, 0, &fid.to_be_bytes());
            let response = card.transmit(&[0, 0xb0, 0, 0, expected.len().try_into().unwrap()]);
            assert_eq!(response.strip_suffix(&OK), Some(expected));
        }
    }
}
