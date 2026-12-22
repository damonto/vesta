//! Classic MExE file access and certificate retrieval, TS 51.011 §§10.4.2 and 11.7.
#[allow(dead_code)]
mod common;

use vesta_card::Card;
use vesta_profile::gsm_files::DF_GSM;

const MEXE: &[u8] = &[0x7f, 0x20, 0x5f, 0x3c];
const CERTIFICATE: &[u8] = include_bytes!("../../vesta-testkit/fixtures/crl/ci.der");
const KEY_ID: &[u8; 20] = &[
    0xf5, 0x41, 0x72, 0xbd, 0xf9, 0x8a, 0x95, 0xd6, 0x5c, 0xbe, 0xb8, 0x8a, 0x38, 0xa1, 0xc1, 0x1d,
    0x80, 0x0a, 0x85, 0xc3,
];
const OK: [u8; 2] = [0x90, 0];

fn mexe_card() -> Card {
    common::card_with_usim(|image, _| {
        for (parent, hi, lo) in [(&[][..], 0x7f, 0x20), (DF_GSM, 0x5f, 0x3c)] {
            let fields = [
                0x82, 2, 0x78, 0x21, 0x83, 2, hi, lo, 0x8a, 1, 5, 0x8b, 3, 0x2f, 6, 1, 0x81, 2, 0,
                0, 0xc6, 6, 0x90, 1, 0, 0x83, 1, 1,
            ];
            image
                .create_file(parent, &fields, 4096, |_| false, |_, _| true)
                .unwrap();
        }
        let mut create = |parent: &[u8], fid: u16, record_length: Option<u8>, content: &[u8]| {
            let mut fields = match record_length {
                None => vec![0x82, 2, 0x41, 0x21],
                Some(size) => vec![0x82, 4, 0x42, 0x21, 0, size],
            };
            let [hi, lo] = fid.to_be_bytes();
            // TS.48 MF ARR record 8 permits PIN1 read and ADM1 updates/lifecycle.
            fields.extend([0x83, 2, hi, lo, 0x8a, 1, 5, 0x8b, 3, 0x2f, 6, 8, 0x80, 2]);
            fields.extend(u16::try_from(content.len()).unwrap().to_be_bytes());
            fields.extend([0x88, 0]);
            image
                .create_file(parent, &fields, 4096, |_| false, |_, _| true)
                .unwrap();
            image
                .contents_mut(parent, fid)
                .unwrap()
                .copy_from_slice(content);
        };
        let mut sst = [0; 13];
        sst[12] = 3; // service 49 allocated and active
        create(DF_GSM, 0x6f38, None, &sst);
        create(MEXE, 0x4f40, None, &[0x3f]); // all three MExE services
        let mut certificate_file = vec![0xff; 4];
        certificate_file.extend_from_slice(CERTIFICATE);
        create(MEXE, 0x4f01, None, &certificate_file);
        for fid in [0x4f41, 0x4f42, 0x4f43] {
            let mut descriptor = vec![0xfe, 1, 1, 0x4f, 1, 0, 4];
            descriptor.extend(u16::try_from(CERTIFICATE.len()).unwrap().to_be_bytes());
            descriptor.push(KEY_ID.len() as u8);
            descriptor.extend(KEY_ID);
            if fid == 0x4f43 {
                descriptor.extend([7]);
                descriptor.extend(b"Test CI");
            }
            create(MEXE, fid, Some(descriptor.len() as u8), &descriptor);
        }
    })
}

fn select(card: &mut Card, fid: u16) -> Vec<u8> {
    let [hi, lo] = fid.to_be_bytes();
    let answer = card.transmit(&[0xa0, 0xa4, 0, 0, 2, hi, lo]);
    let &[0x9f, len] = answer.as_slice() else {
        panic!("SELECT {fid:04X}: {answer:02X?}");
    };
    let data = card.transmit(&[0xa0, 0xc0, 0, 0, len]);
    assert_eq!(data.last_chunk(), Some(&OK));
    assert_eq!(data[4..6], fid.to_be_bytes());
    data
}

#[test]
fn mexe_public_files_follow_chv1_and_adm_rules() {
    let mut card = mexe_card();
    let mut pin = [
        0xa0, 0x28, 0, 1, 8, b'0', b'0', b'0', b'0', 255, 255, 255, 255,
    ];
    assert_eq!(card.transmit(&pin), OK);
    card.reset_port();
    select(&mut card, 0x7f20);
    select(&mut card, 0x6f38);
    select(&mut card, 0x5f3c);
    for (fid, read) in [
        (0x4f40, [0xa0, 0xb0, 0, 0, 1]),
        (0x4f41, [0xa0, 0xb2, 1, 4, 30]),
        (0x4f42, [0xa0, 0xb2, 1, 4, 30]),
        (0x4f43, [0xa0, 0xb2, 1, 4, 38]),
        (0x4f01, [0xa0, 0xb0, 0, 0, 1]),
    ] {
        select(&mut card, fid);
        assert_eq!(card.transmit(&read), [0x98, 4]);
    }
    select(&mut card, 0x7f20);
    select(&mut card, 0x6f38);
    let read_service = [0xa0, 0xb0, 0, 12, 1];
    assert_eq!(card.transmit(&read_service), [0x98, 4]);
    pin[1] = 0x20;
    assert_eq!(card.transmit(&pin), OK);
    assert_eq!(card.transmit(&read_service), [3, 0x90, 0]);
    select(&mut card, 0x5f3c);
    let info = select(&mut card, 0x4f40);
    assert_eq!(&info[8..11], &[0x15, 0xf0, 0x55]);
    assert_eq!(info[13], 0);
    assert_eq!(card.transmit(&[0xa0, 0xb0, 0, 0, 1]), [0x3f, 0x90, 0]);
    for fid in [0x4f41, 0x4f42, 0x4f43] {
        let info = select(&mut card, fid);
        assert_eq!(&info[8..11], &[0x15, 0xf0, 0x55]);
        assert_eq!(info[13], 1);
        assert_eq!(u16::from_be_bytes([info[2], info[3]]), u16::from(info[14]));
        let record = card.transmit(&[0xa0, 0xb2, 1, 4, info[14]]);
        assert_eq!(record.last_chunk(), Some(&OK));
        assert_eq!(&record[10..30], KEY_ID);
        if fid == 0x4f43 {
            assert_eq!(&record[30..38], b"\x07Test CI");
        }
        let target = u16::from_be_bytes([record[3], record[4]]);
        let mut offset = u16::from_be_bytes([record[5], record[6]]);
        let length = usize::from(u16::from_be_bytes([record[7], record[8]]));
        let data_info = select(&mut card, target);
        assert_eq!(&data_info[8..11], &[0x15, 0xf0, 0x55]);
        assert_eq!(data_info[13], 0);
        let mut data = Vec::new();
        while data.len() < length {
            let count = (length - data.len()).min(255) as u8;
            let [hi, lo] = offset.to_be_bytes();
            let part = card.transmit(&[0xa0, 0xb0, hi, lo, count]);
            assert_eq!(part.len(), usize::from(count) + 2);
            data.extend_from_slice(part.strip_suffix(&OK).unwrap());
            offset += u16::from(count);
        }
        assert_eq!(data, CERTIFICATE);
    }
    select(&mut card, 0x4f40);
    let update = [0xa0, 0xd6, 0, 0, 1, 0x37]; // service 2 allocated but inactive
    assert_eq!(card.transmit(&update), [0x98, 4]);
    let mut adm = vec![0, 0x20, 0, 10, 8];
    adm.extend([b'5'; 8]);
    assert_eq!(card.transmit(&adm), OK);
    assert_eq!(card.transmit(&update), OK);
    assert_eq!(card.transmit(&[0xa0, 0xb0, 0, 0, 1]), [0x37, 0x90, 0]);
}
