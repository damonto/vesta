//! TS 51.011 §§10.3.43–49, 11.5.1 and 11.5.25–26.
#[allow(dead_code)]
mod common;

use vesta_card::Card;
use vesta_profile::gsm_files::DF_GSM;

const OK: [u8; 2] = [0x90, 0];
const DENIED: [u8; 2] = [0x98, 4];
const PIN: [u8; 13] = [
    0xa0, 0x20, 0, 1, 8, b'0', b'0', b'0', b'0', 255, 255, 255, 255,
];
const MBDN: u16 = 0x6fc7;
const EXT6: u16 = 0x6fc8;
const MBI: u16 = 0x6fc9;
const MWIS: u16 = 0x6fca;
const CFIS: u16 = 0x6fcb;
const EXT7: u16 = 0x6fcc;

fn subscription(mailbox_requires_adm: bool) -> Card {
    common::card_with_usim(|image, _| {
        let directory = [
            0x82, 2, 0x78, 0x21, 0x83, 2, 0x7f, 0x20, 0x8a, 1, 5, 0x8b, 3, 0x2f, 6, 1, 0x81, 2, 0,
            0, 0xc6, 6, 0x90, 1, 0, 0x83, 1, 1,
        ];
        image
            .create_file(&[], &directory, 1024, |_| false, |_, _| true)
            .unwrap();
        let mut sst = [0; 14];
        sst[13] = 0x3f; // Services 53, 54 and 55.
        let mut numbers = [0xff; 28];
        numbers[..4].copy_from_slice(&[2, 0x91, 0x21, 0xff]);
        numbers[14..26].copy_from_slice(&[
            11, 0x91, 0x21, 0x43, 0x65, 0x87, 0x09, 0x21, 0x43, 0x65, 0x87, 0x09,
        ]);
        numbers[27] = 1; // Continue record 2 in EXT6 record 1.
        let mut extension = [0xff; 13];
        extension[..3].copy_from_slice(&[2, 1, 0x21]);
        let mut forwarding = [0xff; 32];
        for (n, entry) in forwarding.as_chunks_mut::<16>().0.iter_mut().enumerate() {
            entry[..2].copy_from_slice(&[1 + n as u8, 0]);
        }
        let mailbox_arr = if mailbox_requires_adm { 8 } else { 11 };
        for (fid, width, arr, data) in [
            (0x6f38u16, 0, 8, sst.as_slice()),
            (MBDN, 14, mailbox_arr, &numbers),
            (EXT6, 13, mailbox_arr, &extension),
            (MBI, 4, mailbox_arr, &[2, 1, 0, 0, 1, 0, 0, 0]),
            (MWIS, 5, 11, &[0; 10]),
            (CFIS, 16, 11, &forwarding),
            (EXT7, 13, 11, &extension),
        ] {
            let mut fcp = if width == 0 {
                vec![0x82, 2, 0x41, 0x21]
            } else {
                vec![0x82, 4, 0x42, 0x21, 0, width]
            };
            fcp.extend([0x83, 2]);
            fcp.extend(fid.to_be_bytes());
            fcp.extend([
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
                data.len() as u8,
                0x88,
                0,
            ]);
            image
                .create_file(DF_GSM, &fcp, 1024, |_| false, |_, _| true)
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
    let selection = card.transmit(&[0xa0, 0xa4, 0, 0, 2, hi, lo]);
    let &[0x9f, len] = selection.as_slice() else {
        panic!("SELECT {fid:04X}: {selection:02X?}");
    };
    let reply = card.transmit(&[0xa0, 0xc0, 0, 0, len]);
    assert_eq!(reply.last_chunk(), Some(&OK));
    assert_eq!(reply[4..6], [hi, lo]);
    reply
}

fn read(card: &mut Card, fid: u16, record: u8, size: u8) -> Vec<u8> {
    select(card, fid);
    let data = card.transmit(&[0xa0, 0xb2, record, 4, size]);
    assert_eq!(data.len(), usize::from(size) + 2);
    data.strip_suffix(&OK).unwrap().to_vec()
}

fn write(card: &mut Card, fid: u16, record: u8, data: &[u8]) -> Vec<u8> {
    select(card, fid);
    let mut update = vec![0xa0, 0xdc, record, 4, data.len() as u8];
    update.extend(data);
    card.transmit(&update)
}

#[test]
fn message_waiting_and_call_forwarding_follow_subscriber_profile() {
    for admin_mailbox in [false, true] {
        let mut card = subscription(admin_mailbox);
        let mut enable = PIN;
        enable[1] = 0x28;
        assert_eq!(card.transmit(&enable), OK);
        card.reset_port();
        select(&mut card, 0x7f20);
        for (fid, width) in [
            (MBDN, 14),
            (EXT6, 13),
            (MBI, 4),
            (MWIS, 5),
            (CFIS, 16),
            (EXT7, 13),
        ] {
            let fci = select(&mut card, fid);
            let admin = admin_mailbox && matches!(fid, MBDN | EXT6 | MBI);
            assert_eq!(&fci[8..11], &[if admin { 0x15 } else { 0x11 }, 0xf0, 0x55]);
            assert_eq!(&fci[13..15], &[1, width]);
            assert_eq!(card.transmit(&[0xa0, 0xb2, 1, 4, width]), DENIED);
        }
        assert_eq!(card.transmit(&PIN), OK);
        select(&mut card, 0x6f38);
        assert_eq!(card.transmit(&[0xa0, 0xb0, 0, 13, 1]), [0x3f, 0x90, 0]);
        let refs = read(&mut card, MBI, 1, 4);
        assert_eq!(refs, [2, 1, 0, 0]);
        let mailbox = read(&mut card, MBDN, refs[0], 14);
        assert_eq!(mailbox[..2], [11, 0x91]);
        let extra = read(&mut card, EXT6, mailbox[13], 13);
        assert_eq!(extra[..3], [2, 1, 0x21]);
        assert_eq!(extra[12], 0xff);
        assert_eq!(read(&mut card, MBI, 2, 4), [1, 0, 0, 0]);
        for (fid, value) in [(MBI, &refs), (MBDN, &mailbox), (EXT6, &extra)] {
            assert_eq!(
                write(&mut card, fid, 1, value),
                if admin_mailbox { DENIED } else { OK }
            );
        }
        let notices = [0x0d, 2, 0, 3, 1]; // Voice, e-mail and other.
        assert_eq!(write(&mut card, MWIS, 2, &notices), OK);
        let mut redirect = read(&mut card, CFIS, 2, 16);
        redirect[1] = 5; // Voice and data.
        redirect[2..].copy_from_slice(&mailbox);
        assert_eq!(write(&mut card, CFIS, 2, &redirect), OK);
        assert_eq!(card.transmit(&[0xa0, 4, 0, 0, 0]), DENIED);
        card.reset_port();
        select(&mut card, 0x7f20);
        assert_eq!(card.transmit(&PIN), OK);
        assert_eq!(read(&mut card, MWIS, 1, 5), [0; 5]);
        assert_eq!(read(&mut card, MWIS, 2, 5), notices);
        assert_eq!(read(&mut card, CFIS, 1, 16)[..2], [1, 0]);
        assert_eq!(read(&mut card, CFIS, 2, 16), redirect);
        assert_eq!(read(&mut card, EXT7, redirect[15], 13), extra);
        let mut adm = vec![0, 0x20, 0, 10, 8];
        adm.extend([b'5'; 8]);
        assert_eq!(card.transmit(&adm), OK);
        assert_eq!(write(&mut card, MBI, 1, &[1, 2, 0, 0]), OK);
        assert_eq!(read(&mut card, MBI, 1, 4), [1, 2, 0, 0]);
    }
}
