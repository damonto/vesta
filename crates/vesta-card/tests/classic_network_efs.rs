//! TS 51.011 §§10.3.31, 10.3.38–39 and 11.5.16, 11.5.20–21.
#[allow(dead_code)]
mod common;

use vesta_card::Card;
use vesta_profile::gsm_files::DF_GSM;

const NIA: u16 = 0x6f51;
const CPBCCH: u16 = 0x6f63;
const INV_SCAN: u16 = 0x6f64;
const OK: [u8; 2] = [0x90, 0];
const DENIED: [u8; 2] = [0x98, 4];
const CHV1: [u8; 13] = [
    0xa0, 0x20, 0, 1, 8, b'0', b'0', b'0', b'0', 255, 255, 255, 255,
];
const ADM: [u8; 13] = [
    0, 0x20, 0, 10, 8, b'5', b'5', b'5', b'5', b'5', b'5', b'5', b'5',
];

fn subscription() -> Card {
    common::card_with_usim(|image, _| {
        let directory = [
            0x82, 2, 0x78, 0x21, 0x83, 2, 0x7f, 0x20, 0x8a, 1, 5, 0x8b, 3, 0x2f, 6, 1, 0x81, 2, 0,
            0, 0xc6, 6, 0x90, 1, 0, 0x83, 1, 1,
        ];
        image
            .create_file(&[], &directory, 1024, |_| false, |_, _| true)
            .unwrap();
        let mut services = [0; 12];
        services[8] = 0xc0; // service 36
        services[11] = 0x3c; // services 46 and 47
        let mut alerts = [255; 12];
        // TS 24.008 §10.5.4.26: pattern 5 denotes category 1.
        alerts[..5].copy_from_slice(&[4, b'H', b'o', b'm', b'e']);
        // ARFCN 62, ARFCN 600 in the higher band, then an empty slot.
        let carriers = [62, 0, 0x58, 6, 0, 0x80];
        for (fid, width, arr, data) in [
            (0x6f38u16, 0, 8, services.as_slice()),
            (NIA, 6, 8, &alerts),
            (CPBCCH, 0, 11, &carriers),
            (INV_SCAN, 0, 8, &[2]),
        ] {
            let mut fields = if width == 0 {
                vec![0x82, 2, 0x41, 0x21]
            } else {
                vec![0x82, 4, 0x42, 0x21, 0, width]
            };
            let [hi, lo] = fid.to_be_bytes();
            fields.extend([
                0x83,
                2,
                hi,
                lo,
                0x8a,
                1,
                5,
                0x8b,
                3,
                0x2f,
                6,
                arr,
                0x80,
                1,
                u8::try_from(data.len()).unwrap(),
                0x88,
                0,
            ]);
            image
                .create_file(DF_GSM, &fields, 1024, |_| false, |_, _| true)
                .unwrap();
            image
                .contents_mut(DF_GSM, fid)
                .unwrap()
                .copy_from_slice(data);
        }
    })
}

fn select(card: &mut Card, fid: u16) -> Vec<u8> {
    let [hi, lo] = fid.to_be_bytes();
    let selected = card.transmit(&[0xa0, 0xa4, 0, 0, 2, hi, lo]);
    let &[0x9f, len] = selected.as_slice() else {
        panic!("SELECT {fid:04X}: {selected:02X?}")
    };
    let info = card.transmit(&[0xa0, 0xc0, 0, 0, len]);
    assert_eq!(info.last_chunk(), Some(&OK));
    assert_eq!(info[4..6], [hi, lo]);
    info
}

#[test]
fn network_alert_and_carrier_scan_files() {
    let mut card = subscription();
    let mut enable = CHV1;
    enable[1] = 0x28;
    assert_eq!(card.transmit(&enable), OK);
    card.reset_port();
    select(&mut card, 0x7f20);
    for (fid, size, width, rights, read) in [
        (NIA, 12, 6, 0x15, [0xa0, 0xb2, 1, 4, 6]),
        (CPBCCH, 6, 0, 0x11, [0xa0, 0xb0, 0, 0, 6]),
        (INV_SCAN, 1, 0, 0x15, [0xa0, 0xb0, 0, 0, 1]),
    ] {
        let info = select(&mut card, fid);
        assert_eq!(info[2..4], [0, size]);
        assert_eq!(info[8..11], [rights, 0xf0, 0x55]);
        assert_eq!(info[13..15], [u8::from(width != 0), width]);
        assert_eq!(card.transmit(&read), DENIED);
    }
    assert_eq!(card.transmit(&CHV1), OK);
    select(&mut card, 0x6f38);
    assert_eq!(
        card.transmit(&[0xa0, 0xb0, 0, 8, 4]),
        [0xc0, 0, 0, 0x3c, 0x90, 0]
    );
    select(&mut card, NIA);
    let read_alert = [0xa0, 0xb2, 2, 4, 6];
    assert_eq!(
        card.transmit(&[0xa0, 0xb2, 1, 4, 6]),
        [4, b'H', b'o', b'm', b'e', 255, 0x90, 0]
    );
    assert_eq!(
        card.transmit(&read_alert),
        [255, 255, 255, 255, 255, 255, 0x90, 0]
    );
    let write_alert = [0xa0, 0xdc, 2, 4, 6, 5, b'W', b'o', b'r', b'k', 255];
    assert_eq!(card.transmit(&write_alert), DENIED);
    select(&mut card, CPBCCH);
    let read_carriers = [0xa0, 0xb0, 0, 0, 6];
    assert_eq!(
        card.transmit(&read_carriers),
        [62, 0, 0x58, 6, 0, 0x80, 0x90, 0]
    );
    assert_eq!(card.transmit(&[0xa0, 0xd6, 0, 4, 2, 0x59, 2]), OK);
    select(&mut card, INV_SCAN);
    let read_scan = [0xa0, 0xb0, 0, 0, 1];
    assert_eq!(card.transmit(&read_scan), [2, 0x90, 0]);
    assert_eq!(card.transmit(&[0xa0, 0xd6, 0, 0, 1, 1]), DENIED);
    assert_eq!(card.transmit(&ADM), OK);
    for flags in 0..4 {
        assert_eq!(card.transmit(&[0xa0, 0xd6, 0, 0, 1, flags]), OK);
        assert_eq!(card.transmit(&read_scan), [flags, 0x90, 0]);
    }
    select(&mut card, NIA);
    assert_eq!(card.transmit(&write_alert), OK);
    card.reset_port();
    select(&mut card, 0x7f20);
    assert_eq!(card.transmit(&CHV1), OK);
    select(&mut card, NIA);
    assert_eq!(
        card.transmit(&read_alert),
        [5, b'W', b'o', b'r', b'k', 255, 0x90, 0]
    );
    select(&mut card, CPBCCH);
    assert_eq!(
        card.transmit(&read_carriers),
        [62, 0, 0x58, 6, 0x59, 2, 0x90, 0]
    );
    select(&mut card, INV_SCAN);
    assert_eq!(card.transmit(&read_scan), [3, 0x90, 0]);
}
