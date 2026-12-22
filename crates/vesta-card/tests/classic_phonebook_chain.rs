//! TS 51.011 §§10.5.1, 10.5.10 and 11.5.1: the terminal owns allocation and purge.
#[allow(dead_code)]
mod common;

use vesta_card::Card;
use vesta_profile::gsm_files::{DF_GSM, DF_TELECOM};

const ADN: u16 = 0x6f3a;
const EXT1: u16 = 0x6f4a;
const OK: [u8; 2] = [0x90, 0];
const CHV1: [u8; 13] = [
    0xa0, 0x20, 0, 1, 8, b'0', b'0', b'0', b'0', 255, 255, 255, 255,
];

fn select(card: &mut Card, fid: u16) -> Vec<u8> {
    let [hi, lo] = fid.to_be_bytes();
    let response = card.transmit(&[0xa0, 0xa4, 0, 0, 2, hi, lo]);
    let &[0x9f, len] = response.as_slice() else {
        panic!("SELECT {fid:04x}: {response:02x?}")
    };
    let fci = card.transmit(&[0xa0, 0xc0, 0, 0, len]);
    assert_eq!(fci.last_chunk(), Some(&OK));
    assert_eq!(fci[4..6], [hi, lo]);
    fci
}

fn read(card: &mut Card, n: u8, width: u8) -> Vec<u8> {
    let response = card.transmit(&[0xa0, 0xb2, n, 4, width]);
    response.strip_suffix(&OK).unwrap().to_vec()
}

fn update_command(n: u8, record: &[u8]) -> Vec<u8> {
    let mut cmd = vec![0xa0, 0xdc, n, 4, record.len().try_into().unwrap()];
    cmd.extend_from_slice(record);
    cmd
}

fn update(card: &mut Card, n: u8, record: &[u8]) {
    assert_eq!(card.transmit(&update_command(n, record)), OK);
}

fn contact(pointer: u8) -> [u8; 28] {
    let mut entry = [255; 28];
    entry[0] = b'A';
    entry[14..16].copy_from_slice(&[11, 0x91]);
    entry[16..26].fill(0x21);
    entry[27] = pointer;
    entry
}

fn subscription(services: &[u8]) -> Card {
    let mut card = common::card_with_usim(|image, _| {
        let df = [
            0x82, 2, 0x78, 0x21, 0x83, 2, 0x7f, 0x20, 0x8a, 1, 5, 0x8b, 3, 0x2f, 6, 1, 0x81, 2, 0,
            0, 0xc6, 6, 0x90, 1, 0, 0x83, 1, 1,
        ];
        image
            .create_file(&[], &df, 512, |_| false, |_, _| true)
            .unwrap();
        let sst = [
            0x82,
            2,
            0x41,
            0x21,
            0x83,
            2,
            0x6f,
            0x38,
            0x8a,
            1,
            5,
            0x8b,
            3,
            0x2f,
            6,
            8,
            0x80,
            1,
            u8::try_from(services.len()).unwrap(),
            0x88,
            0,
        ];
        image
            .create_file(DF_GSM, &sst, 512, |_| false, |_, _| true)
            .unwrap();
        image
            .contents_mut(DF_GSM, 0x6f38)
            .unwrap()
            .copy_from_slice(services);
        for fid in [ADN, EXT1, 0x6f3b, 0x6f4b, 0x6f49, 0x6f4c] {
            image.contents_mut(DF_TELECOM, fid).unwrap().fill(255);
        }
    });
    let mut enable = CHV1;
    enable[1] = 0x28;
    assert_eq!(card.transmit(&enable), OK);
    card.reset_port();
    select(&mut card, 0x7f20);
    select(&mut card, 0x6f38);
    assert_eq!(card.transmit(&CHV1), OK);
    let response = card.transmit(&[0xa0, 0xb0, 0, 0, services.len().try_into().unwrap()]);
    assert_eq!(response.strip_suffix(&OK), Some(services));
    card
}

#[test]
fn full_extension_file_and_shared_chain_survive_erasure_and_purge() {
    let mut card = subscription(&[0x0c, 0, 0x0c]); // ADN and EXT1
    select(&mut card, 0x7f10);
    let fci = select(&mut card, EXT1);
    assert_eq!(fci[13..15], [1, 13]);
    let size = u16::from_be_bytes([fci[2], fci[3]]);
    assert_eq!(size % 13, 0);
    let slots = u8::try_from(size / 13).unwrap();
    assert!((2..=254).contains(&slots));

    // The last two records form a chain. Earlier slots each belong to a separate ADN.
    let head = slots - 1;
    for n in 1..=slots {
        let mut extension = [255; 13];
        extension[..3].copy_from_slice(&[2, 1, if n == slots { 0xf5 } else { 0x43 }]);
        if n == head {
            extension[12] = slots;
        }
        update(&mut card, n, &extension);
    }
    let fci = select(&mut card, ADN);
    assert_eq!(fci[14], 28);
    assert!(u16::from_be_bytes([fci[2], fci[3]]) / 28 >= u16::from(slots));
    for n in 1..=slots {
        update(&mut card, n, &contact(n));
    }

    card.reset_port();
    select(&mut card, 0x7f10);
    select(&mut card, ADN);
    assert_eq!(card.transmit(&CHV1), OK);
    let primary = read(&mut card, head, 28);
    let shared = read(&mut card, slots, 28);
    select(&mut card, EXT1);
    let first = read(&mut card, primary[27], 13);
    assert_eq!(first[..3], [2, 1, 0x43]);
    assert_eq!(first[12], shared[27]);
    let tail = read(&mut card, first[12], 13);
    assert_eq!(tail[..3], [2, 1, 0xf5]);
    let mut digits = primary[16..16 + usize::from(primary[14] - 1)].to_vec();
    for extension in [&first, &tail] {
        digits.extend_from_slice(&extension[2..2 + usize::from(extension[1])]);
    }
    assert_eq!(
        digits,
        [0x21, 0x21, 0x21, 0x21, 0x21, 0x21, 0x21, 0x21, 0x21, 0x21, 0x43, 0xf5]
    );
    assert_eq!(tail[12], 255);
    // The terminal scans for an entirely FF record. Every slot is referenced.
    let mut seek = vec![0xa0, 0xa2, 0, 0x10, 13];
    seek.extend([255; 13]);
    assert_eq!(card.transmit(&seek), [0x94, 4]);
    assert_eq!(read(&mut card, head, 13), first);

    select(&mut card, ADN);
    update(&mut card, head, &[255; 28]);
    assert_eq!(read(&mut card, head, 28), [255; 28]);
    assert_eq!(read(&mut card, slots, 28), shared);
    select(&mut card, EXT1);
    assert_eq!(read(&mut card, head, 13), first);
    assert_eq!(read(&mut card, slots, 13), tail);
    // Only the former head became unreferenced. The ME can reclaim that slot.
    update(&mut card, head, &[255; 13]);
    assert_eq!(card.transmit(&seek), [0x9f, 1]);
    assert_eq!(card.transmit(&[0xa0, 0xc0, 0, 0, 1]), [head, 0x90, 0]);
    assert_eq!(read(&mut card, slots, 13), tail);
}

#[test]
fn fixed_and_service_numbers_follow_their_own_extension_files() {
    // Services 2, 3, 11, 18, 19. ADN remains enabled during this session.
    let mut card = subscription(&[0x3c, 0, 0x30, 0, 0x3c]);
    select(&mut card, 0x7f10);
    for (number_fid, extension_fid, extra_digit, required_update) in [
        (0x6f3b, 0x6f4b, 7, 0x12), // FDN/EXT2
        (0x6f49, 0x6f4c, 8, 0x15), // SDN/EXT3
    ] {
        let mut extension = [255; 13];
        extension[..3].copy_from_slice(&[2, 1, 0xf0 | extra_digit]);
        let number = contact(1);
        // The subscription PIN alone cannot change either file. For SDN, PIN2
        // from the preceding FDN update is still verified.
        for (fid, data) in [
            (extension_fid, extension.as_slice()),
            (number_fid, number.as_slice()),
        ] {
            let fci = select(&mut card, fid);
            assert_eq!(fci[8], required_update);
            assert_eq!(card.transmit(&update_command(1, data)), [0x98, 4]);
        }
        if number_fid == 0x6f3b {
            assert_eq!(
                card.transmit(&[0xa0, 0x20, 0, 2, 8, b'9', b'9', b'9', b'9', 255, 255, 255, 255]),
                OK
            );
        } else {
            let mut admin = vec![0, 0x20, 0, 10, 8];
            admin.extend([b'5'; 8]);
            assert_eq!(card.transmit(&admin), OK);
        }
        select(&mut card, extension_fid);
        update(&mut card, 1, &extension);
        select(&mut card, number_fid);
        update(&mut card, 1, &number);
    }
    card.reset_port();
    select(&mut card, 0x7f10);
    select(&mut card, 0x6f3b);
    assert_eq!(card.transmit(&[0xa0, 0xb2, 1, 4, 28]), [0x98, 4]);
    assert_eq!(card.transmit(&CHV1), OK);
    for (number_fid, extension_fid, last_digit) in [(0x6f3b, 0x6f4b, 7), (0x6f49, 0x6f4c, 8)] {
        select(&mut card, number_fid);
        let number = read(&mut card, 1, 28);
        assert_eq!(number, contact(1));
        select(&mut card, extension_fid);
        let extension = read(&mut card, number[27], 13);
        assert_eq!(extension[..3], [2, 1, 0xf0 | last_digit]);
        assert_eq!(extension[3..], [255; 10]);
    }
}
