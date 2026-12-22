//! TS 51.011 §§10.5.1, 10.5.4 and 11.5.4. The ME maintains both sets of records.
use super::{card_with, classic_select_len as select, lab_image, CLASSIC_VERIFY_CHV1};
use vesta_card::Card;
use vesta_profile::gsm_files::{DF_GSM, DF_TELECOM};

fn update(card: &mut Card, number: u8, record: &[u8]) -> Vec<u8> {
    let mut command = vec![0xa0, 0xdc, number, 4, record.len().try_into().unwrap()];
    command.extend_from_slice(record);
    card.transmit(&command)
}

#[test]
#[ignore = "requires the generated native operator-name order"]
fn phonebook_reference_to_matching_capability_records() {
    let mut image = lab_image("VESTA-NATIVE-PNN.der");
    let services = image.contents_mut(DF_GSM, 0x6f38).unwrap();
    services[0] |= 0x0c; // ADN, service 2
    services[1] |= 0x0c; // CCP, service 6
    services[11] |= 0xc0; // ECCP, service 48
    for (low, width) in [(0x3d, 14), (0x4f, 15)] {
        let fields = [
            0x82,
            4,
            0x42,
            0x21,
            0,
            width,
            0x83,
            2,
            0x6f,
            low,
            0x8a,
            1,
            5,
            0x8b,
            3,
            0x2f,
            0x75,
            4,
            0x80,
            1,
            2 * width,
            0x88,
            0,
        ];
        image
            .create_file(DF_TELECOM, &fields, 1024, |_| false, |_, _| true)
            .unwrap();
        image
            .contents_mut(DF_TELECOM, 0x6f00 | u16::from(low))
            .unwrap()
            .fill(255);
    }
    let mut card = card_with(image);
    let mut enable = CLASSIC_VERIFY_CHV1;
    enable[1] = 0x28;
    assert_eq!(card.transmit(&enable), [0x90, 0]);
    card.reset_port();
    select(&mut card, 0x7f10);
    for (fid, width) in [(0x6f3d, 14), (0x6f4f, 15)] {
        let len = select(&mut card, fid);
        let fci = card.transmit(&[0xa0, 0xc0, 0, 0, len]);
        assert_eq!(fci.last_chunk(), Some(&[0x90, 0]));
        assert_eq!(fci[2..4], [0, 2 * width]);
        assert_eq!(fci[8..11], [0x11, 0xf0, 0x55]);
        assert_eq!(fci[13..15], [1, width]);
        assert_eq!(card.transmit(&[0xa0, 0xb2, 2, 4, width]), [0x98, 4]);
    }
    assert_eq!(card.transmit(&CLASSIC_VERIFY_CHV1), [0x90, 0]);
    for (fid, width) in [(0x6f3d, 14), (0x6f4f, 15)] {
        select(&mut card, fid);
        let mut record = vec![255; width];
        record[..2].copy_from_slice(&[1, 0xa0]);
        assert_eq!(update(&mut card, 2, &record), [0x90, 0]);
    }
    select(&mut card, 0x6f3a);
    let mut adn = [255; 28];
    adn[14..17].copy_from_slice(&[2, 0x81, 0x21]);
    adn[26] = 2;
    assert_eq!(update(&mut card, 1, &adn), [0x90, 0]);
    card.reset_port();
    select(&mut card, 0x7f10);
    select(&mut card, 0x6f3a);
    assert_eq!(card.transmit(&CLASSIC_VERIFY_CHV1), [0x90, 0]);
    let contact = card.transmit(&[0xa0, 0xb2, 1, 4, 28]);
    assert_eq!(contact.strip_suffix(&[0x90, 0]), Some(adn.as_slice()));
    for (fid, width) in [(0x6f3d, 14), (0x6f4f, 15)] {
        select(&mut card, fid);
        let response = card.transmit(&[0xa0, 0xb2, contact[26], 4, width]);
        let record = response.strip_suffix(&[0x90, 0]).unwrap();
        assert_eq!(record.len(), usize::from(width));
        assert_eq!(&record[..2], &[1, 0xa0]);
        assert!(record[2..].iter().all(|b| *b == 255));
        let free = vec![255; usize::from(width)];
        assert_eq!(update(&mut card, contact[26], &free), [0x90, 0]);
        let cleared = card.transmit(&[0xa0, 0xb2, contact[26], 4, width]);
        assert_eq!(cleared.strip_suffix(&[0x90, 0]), Some(free.as_slice()));
    }
    select(&mut card, 0x6f3a);
    adn[26] = 255;
    assert_eq!(update(&mut card, 1, &adn), [0x90, 0]);
}
