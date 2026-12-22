//! TS 51.011 §§10.3.6, 10.3.8, 10.3.12 and 11.5.3.
#[allow(dead_code)]
mod common;

use vesta_card::Card;
use vesta_profile::gsm_files::DF_GSM;

fn aoc_card(update_key: u8) -> Card {
    // GFM creates DF.GSM; PE-PINCodes shares its CHV2 with the fixture USIM.
    let elements = [
        0xa1, 0x20, 0xa0, 5, 0x80, 0, 0x81, 1, 43, 0xa1, 0x17, 0x30, 0x15, 0x80, 0, 0x62, 0x11,
        0x82, 2, 0x78, 0x21, 0x83, 2, 0x7f, 0x20, 0x8b, 3, 0x2f, 6, 1, 0xc6, 2, 1, 0x81, 0xa2, 13,
        0xa0, 5, 0x80, 0, 0x81, 1, 44, 0xa1, 4, 0x81, 2, 0x7f, 0xd0,
    ];
    common::card_with_usim_elements(&elements, |image, _| {
        let chv1 = [0xa4, 6, 0x83, 1, 1, 0x95, 1, 8];
        let adm = [0xa4, 6, 0x83, 1, 0x0a, 0x95, 1, 8];
        for (fid, content) in [
            (0x38, &[0, 3][..]),             // SST service 5 allocated and active
            (0xae, &[2][..]),                // Phase 2
            (0x39, &[0, 0, 1, 0, 0, 0][..]), // ACM, newest entry first
            (0x37, &[0, 0x10, 0][..]),       // ACMmax
            (0x41, &b"EUR\x01\x00"[..]),     // PUCT
        ] {
            let mut fields = if fid == 0x39 {
                vec![0x82, 4, 0x46, 0x21, 0, 3]
            } else {
                vec![0x82, 2, 0x41, 0x21]
            };
            fields.extend([0x83, 2, 0x6f, fid, 0x8a, 1, 5]);
            let mut rule = Vec::new();
            let admin_update = matches!(fid, 0x38 | 0xae);
            rule.extend([0x80, 1, 1]);
            if fid == 0xae {
                rule.extend([0x90, 0]);
            } else {
                rule.extend(chv1);
            }
            if !admin_update {
                rule.extend([0x80, 1, 2, 0xa4, 6, 0x83, 1, update_key, 0x95, 1, 8]);
            }
            rule.extend([0x80, 1, if admin_update { 0x1a } else { 0x18 }]);
            rule.extend(adm);
            if fid == 0x39 {
                rule.extend([0x84, 1, 0x32]);
                rule.extend(chv1);
            }
            fields.extend([0xab, rule.len() as u8]);
            fields.extend(rule);
            fields.extend([0x80, 1, content.len() as u8, 0x88, 0]);
            image
                .create_file(DF_GSM, &fields, 512, |_| false, |_, _| true)
                .unwrap();
            image
                .contents_mut(DF_GSM, 0x6f00 | u16::from(fid))
                .unwrap()
                .copy_from_slice(content);
        }
    })
}

fn select(card: &mut Card, fid: u16) -> Vec<u8> {
    let [hi, lo] = fid.to_be_bytes();
    let reply = card.transmit(&[0xa0, 0xa4, 0, 0, 2, hi, lo]);
    assert_eq!(reply[0], 0x9f, "SELECT {fid:04X}: {reply:02X?}");
    card.transmit(&[0xa0, 0xc0, 0, 0, reply[1]])
}

#[test]
fn classic_aoc_initialization_pricing_and_counter_overflow() {
    let mut card = aoc_card(1);
    select(&mut card, 0x7f20);
    select(&mut card, 0x6f38);
    assert_eq!(card.transmit(&[0xa0, 0xb0, 0, 0, 2]), [0, 3, 0x90, 0]);
    select(&mut card, 0x6fae);
    assert_eq!(card.transmit(&[0xa0, 0xb0, 0, 0, 1]), [2, 0x90, 0]);
    let mut pin = [
        0xa0, 0x28, 0, 1, 8, b'0', b'0', b'0', b'0', 255, 255, 255, 255,
    ];
    assert_eq!(card.transmit(&pin), [0x90, 0]);
    card.reset_port();
    select(&mut card, 0x7f20);
    let fci = select(&mut card, 0x6f39);
    assert_eq!(&fci[7..11], &[0x40, 0x11, 0x10, 0x55]);
    let read_current = [0xa0, 0xb2, 0, 4, 3];
    let increment = [0xa0, 0x32, 0, 0, 3, 0, 0, 1];
    assert_eq!(card.transmit(&read_current), [0x98, 4]);
    assert_eq!(card.transmit(&increment), [0x98, 4]);
    pin[1] = 0x20;
    assert_eq!(card.transmit(&pin), [0x90, 0]);
    assert_eq!(card.transmit(&read_current), [0, 0, 1, 0x90, 0]);
    // TS 22.024 §4.2.2: the ME handles a charge limit. The SIM
    // records the new total even when one charge crosses ACMmax (0x1000).
    assert_eq!(
        card.transmit(&[0xa0, 0xdc, 0, 3, 3, 0, 0x0f, 0xff]),
        [0x90, 0]
    );
    assert_eq!(card.transmit(&[0xa0, 0x32, 0, 0, 3, 0, 0, 2]), [0x9f, 6]);
    assert_eq!(
        card.transmit(&[0xa0, 0xc0, 0, 0, 6]),
        [0, 0x10, 1, 0, 0, 2, 0x90, 0]
    );
    assert_eq!(
        card.transmit(&[0xa0, 0xdc, 0, 3, 3, 0xff, 0xff, 0xfe]),
        [0x90, 0]
    );
    assert_eq!(card.transmit(&increment), [0x9f, 6]);
    assert_eq!(
        card.transmit(&[0xa0, 0xc0, 0, 0, 6]),
        [255, 255, 255, 0, 0, 1, 0x90, 0]
    );
    assert_eq!(card.transmit(&increment), [0x98, 0x50]);
    assert_eq!(card.transmit(&read_current), [255, 255, 255, 0x90, 0]);
    assert_eq!(
        card.transmit(&[0xa0, 0xb2, 0, 3, 3]),
        [255, 255, 254, 0x90, 0]
    );
    for (fid, initial, updated) in [
        (0x6f37, &[0, 0x10, 0][..], &[0, 0x20, 0][..]),
        (0x6f41, &b"EUR\x01\x00"[..], &b"USD\x02\x00"[..]),
    ] {
        let fci = select(&mut card, fid);
        assert_eq!(&fci[8..11], &[0x11, 0xf0, 0x55]);
        let read = [0xa0, 0xb0, 0, 0, initial.len() as u8];
        assert_eq!(card.transmit(&read), [initial, &[0x90, 0]].concat());
        let mut update = vec![0xa0, 0xd6, 0, 0, updated.len() as u8];
        update.extend_from_slice(updated);
        assert_eq!(card.transmit(&update), [0x90, 0]);
        assert_eq!(card.transmit(&read), [updated, &[0x90, 0]].concat());
    }
}

#[test]
fn classic_aoc_chv2_updates_are_independent_of_chv1_increases() {
    let mut card = aoc_card(0x81);
    select(&mut card, 0x7f20);
    for (fid, update) in [
        (0x6f37, &[0xa0, 0xd6, 0, 0, 3, 0, 0, 0][..]),
        (0x6f41, &[0xa0, 0xd6, 0, 0, 5, b'E', b'U', b'R', 2, 0][..]),
        (0x6f39, &[0xa0, 0xdc, 0, 3, 3, 0, 0, 1][..]),
    ] {
        assert_eq!(select(&mut card, fid)[8], 0x12);
        assert_eq!(card.transmit(update), [0x98, 4]);
    }
    // The fixture's CHV1 is disabled. INCREASE checks CHV1 even if the
    // issuer chose CHV2 for initialization of all three charging files.
    assert_eq!(card.transmit(&[0xa0, 0x32, 0, 0, 3, 0, 0, 1]), [0x9f, 6]);
    assert_eq!(
        card.transmit(&[0xa0, 0xc0, 0, 0, 6]),
        [0, 0, 2, 0, 0, 1, 0x90, 0]
    );
    assert_eq!(
        card.transmit(&[0xa0, 0x20, 0, 2, 8, b'9', b'9', b'9', b'9', 255, 255, 255, 255]),
        [0x90, 0]
    );
    assert_eq!(card.transmit(&[0xa0, 0xdc, 0, 3, 3, 0, 0, 1]), [0x90, 0]);
    select(&mut card, 0x6f37);
    assert_eq!(card.transmit(&[0xa0, 0xd6, 0, 0, 3, 0, 0, 0]), [0x90, 0]);
    select(&mut card, 0x6f41);
    assert_eq!(
        card.transmit(&[0xa0, 0xd6, 0, 0, 5, b'E', b'U', b'R', 2, 0]),
        [0x90, 0]
    );
}

#[test]
fn classic_increase_ts_51017_procedure() {
    // TS 51.017 §6.6.2.8.4, TPR_SIM_FN_INCREASE. Seed both cyclic records.
    let mut card = aoc_card(1);
    select(&mut card, 0x7f20);
    select(&mut card, 0x6f39);
    for _ in 0..2 {
        assert_eq!(card.transmit(&[0xa0, 0xdc, 0, 3, 3, 0, 0, 1]), [0x90, 0]);
    }
    let mut chv1 = [
        0xa0, 0x28, 0, 1, 8, b'0', b'0', b'0', b'0', 255, 255, 255, 255,
    ];
    assert_eq!(card.transmit(&chv1), [0x90, 0]);
    card.reset_port();
    select(&mut card, 0x7f20);
    select(&mut card, 0x6f39);
    assert_eq!(card.transmit(&[0xa0, 0x32, 0, 0, 3, 0, 0, 2]), [0x98, 4]);
    chv1[1] = 0x20;
    assert_eq!(card.transmit(&chv1), [0x90, 0]);
    for (delta, total) in [
        ([0, 0, 3], [0, 0, 4]),
        ([1, 2, 0], [1, 2, 4]),
        ([0, 255, 253], [2, 2, 1]),
    ] {
        let cmd = [&[0xa0, 0x32, 0, 0, 3][..], &delta].concat();
        assert_eq!(card.transmit(&cmd), [0x9f, 6]);
        assert_eq!(
            card.transmit(&[0xa0, 0xc0, 0, 0, 6]),
            [&total[..], &delta, &[0x90, 0]].concat()
        );
        if total == [1, 2, 4] {
            assert_eq!(card.transmit(&[0xa0, 0xb2, 1, 4, 3]), [1, 2, 4, 0x90, 0]);
            assert_eq!(
                card.transmit(&[0xa0, 0x32, 0, 0, 3, 255, 0, 0]),
                [0x98, 0x50]
            );
        }
    }
}
