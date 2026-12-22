//! TS 51.011 §§10.3.51–55 and 11.5.28–31. The terminal assembles MMS data from the EFs.
#[allow(dead_code)]
mod common;

use vesta_card::Card;
use vesta_profile::gsm_files::DF_GSM;

const OK: [u8; 2] = [0x90, 0];
const DENIED: [u8; 2] = [0x98, 4];
// The bearer and gateway fields use the WAP coding illustrated in Annex K.2.
const CONNECTION: &[u8] =
    b"\xab\x1d\x80\x01\x01\x81\x0c\x68ttp://m.test\x82\x02\x10\xaa\x83\x06\x23\x39\x32\x30\x33\x00";
const PREFERENCES: &[u8] = b"\x80\x01\x01\x81\x04Home\x82\x02\x06\x80";

fn card_with_mms(user_update: u8) -> Card {
    // Native DF.GSM and its CHV2 reference to the TS.48 subscription.
    let elements = [
        0xa1, 0x20, 0xa0, 5, 0x80, 0, 0x81, 1, 43, 0xa1, 0x17, 0x30, 0x15, 0x80, 0, 0x62, 0x11,
        0x82, 2, 0x78, 0x21, 0x83, 2, 0x7f, 0x20, 0x8b, 3, 0x2f, 6, 1, 0xc6, 2, 1, 0x81, 0xa2, 13,
        0xa0, 5, 0x80, 0, 0x81, 1, 44, 0xa1, 4, 0x81, 2, 0x7f, 0xd0,
    ];
    common::card_with_usim_elements(&elements, |image, _| {
        let mut sst = [0; 15];
        sst[14] = 0x3f;
        for (fid, width, data, update_key) in [
            (0x38, 0, sst.as_slice(), 10),
            (0xce, 8, &[0, 0, 255, 255, 255, 255, 255, 255][..], 1),
            (0xcf, 7, &[255; 14][..], 1),
            (0xd0, 0, CONNECTION, 10),
            (0xd1, PREFERENCES.len() as u8, PREFERENCES, 1),
            (0xd2, 0, &[255; 5 * CONNECTION.len()][..], user_update),
        ] {
            let mut fields = if width == 0 {
                vec![0x82, 2, 0x41, 0x21]
            } else {
                vec![0x82, 4, 0x42, 0x21, 0, width]
            };
            fields.extend([0x83, 2, 0x6f, fid, 0x8a, 1, 5, 0xab, 33]);
            for (operation, key) in [(1, 1), (2, update_key), (0x18, 10)] {
                fields.extend([0x80, 1, operation, 0xa4, 6, 0x83, 1, key, 0x95, 1, 8]);
            }
            fields.extend([0x80, 1, data.len() as u8, 0x88, 0]);
            image
                .create_file(DF_GSM, &fields, 512, |_| false, |_, _| true)
                .unwrap();
            image
                .contents_mut(DF_GSM, 0x6f00 | u16::from(fid))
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

fn write(card: &mut Card, record: Option<u8>, data: &[u8]) -> Vec<u8> {
    let mut command = match record {
        Some(n) => vec![0xa0, 0xdc, n, 4],
        None => vec![0xa0, 0xd6, 0, 0],
    };
    command.push(data.len() as u8);
    command.extend_from_slice(data);
    card.transmit(&command)
}

fn record(card: &mut Card, number: u8, size: u8) -> Vec<u8> {
    let result = card.transmit(&[0xa0, 0xb2, number, 4, size]);
    result.strip_suffix(&OK).unwrap().to_vec()
}

#[test]
fn mms_notification_and_connectivity_files() {
    for update_key in [1, 0x81] {
        let mut card = card_with_mms(update_key);
        let mut pin = [
            0xa0, 0x28, 0, 1, 8, b'0', b'0', b'0', b'0', 255, 255, 255, 255,
        ];
        assert_eq!(card.transmit(&pin), OK);
        card.reset_port();
        select(&mut card, 0x7f20);
        for (fid, width, size, rights) in [
            (0x6fce, 8, 8, 0x11),
            (0x6fcf, 7, 14, 0x11),
            (0x6fd0, 0, CONNECTION.len(), 0x15),
            (0x6fd1, PREFERENCES.len() as u8, PREFERENCES.len(), 0x11),
            (
                0x6fd2,
                0,
                CONNECTION.len() * 5,
                if update_key == 1 { 0x11 } else { 0x12 },
            ),
        ] {
            let fci = select(&mut card, fid);
            assert_eq!(fci[8..11], [rights, 0xf0, 0x55]);
            assert_eq!(fci[13..15], [u8::from(width != 0), width]);
            assert_eq!(usize::from(u16::from_be_bytes([fci[2], fci[3]])), size);
            let read = if width == 0 {
                [0xa0, 0xb0, 0, 0, 1]
            } else {
                [0xa0, 0xb2, 1, 4, width]
            };
            assert_eq!(card.transmit(&read), DENIED);
        }
        select(&mut card, 0x6f38);
        assert_eq!(card.transmit(&[0xa0, 0xb0, 0, 14, 1]), DENIED);
        pin[1] = 0x20;
        assert_eq!(card.transmit(&pin), OK);
        assert_eq!(card.transmit(&[0xa0, 0xb0, 0, 14, 1]), [0x3f, 0x90, 0]);
        select(&mut card, 0x6fce);
        assert_eq!(record(&mut card, 1, 8)[0] & 1, 0);
        select(&mut card, 0x6fcf);
        for n in [1, 2] {
            assert_eq!(record(&mut card, n, 7), [255; 7]);
        }
        // EF payload is opaque to the card. The terminal splits it between three records.
        let payload = b"abcdefghij";
        for (n, extension) in [
            (1, [2, 4, b'e', b'f', b'g', b'h', 2]),
            (2, [2, 2, b'i', b'j', 255, 255, 255]),
        ] {
            assert_eq!(write(&mut card, Some(n), &extension), OK);
        }
        select(&mut card, 0x6fce);
        assert_eq!(
            write(&mut card, Some(1), &[1, 0, 1, b'a', b'b', b'c', b'd', 1]),
            OK
        );
        let header = record(&mut card, 1, 8);
        let mut assembled = header[3..7].to_vec();
        let mut next = header[7];
        select(&mut card, 0x6fcf);
        for n in [1, 2] {
            assert_eq!(next, n);
            let ext = record(&mut card, next, 7);
            assert_eq!(ext[0], 2);
            assembled.extend_from_slice(&ext[2..2 + usize::from(ext[1])]);
            next = ext[6];
        }
        assert_eq!(next, 255);
        assert_eq!(assembled, payload);
        for n in [1, 2] {
            assert_eq!(write(&mut card, Some(n), &[255; 7]), OK);
            assert_eq!(record(&mut card, n, 7), [255; 7]);
        }
        select(&mut card, 0x6fce);
        let mut free = header;
        free[0] = 0;
        assert_eq!(write(&mut card, Some(1), &free), OK);
        assert_eq!(record(&mut card, 1, 8)[0] & 1, 0);

        select(&mut card, 0x6fd1);
        assert_eq!(record(&mut card, 1, PREFERENCES.len() as u8), PREFERENCES);
        let mut prefs = PREFERENCES.to_vec();
        prefs[5..9].copy_from_slice(b"Work");
        assert_eq!(write(&mut card, Some(1), &prefs), OK);
        assert_eq!(record(&mut card, 1, prefs.len() as u8), prefs);
        select(&mut card, 0x6fd0);
        let read = card.transmit(&[0xa0, 0xb0, 0, 0, CONNECTION.len() as u8]);
        assert_eq!(read.strip_suffix(&OK), Some(CONNECTION));
        assert_eq!(write(&mut card, None, CONNECTION), DENIED);
        select(&mut card, 0x6fd2);
        let five = CONNECTION.repeat(5);
        if update_key == 0x81 {
            assert_eq!(write(&mut card, None, &five), DENIED);
            let chv2 = [
                0xa0, 0x20, 0, 2, 8, b'9', b'9', b'9', b'9', 255, 255, 255, 255,
            ];
            assert_eq!(card.transmit(&chv2), OK);
        }
        assert_eq!(write(&mut card, None, &five), OK);
        let read = card.transmit(&[0xa0, 0xb0, 0, 0, five.len() as u8]);
        assert_eq!(read.strip_suffix(&OK), Some(five.as_slice()));
        let mut adm = vec![0, 0x20, 0, 10, 8];
        adm.extend([b'5'; 8]);
        assert_eq!(card.transmit(&adm), OK);
        select(&mut card, 0x6fd0);
        let mut updated = CONNECTION.to_vec();
        let hostname = updated.windows(6).position(|w| w == b"m.test").unwrap();
        updated[hostname] = b'p';
        assert_eq!(write(&mut card, None, &updated), OK);
        let data = card.transmit(&[0xa0, 0xb0, 0, 0, updated.len() as u8]);
        assert_eq!(data.strip_suffix(&OK), Some(updated.as_slice()));
    }
}
