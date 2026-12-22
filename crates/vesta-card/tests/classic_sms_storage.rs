//! TS 51.011 §§10.5.3, 10.5.6, 10.5.7, 10.5.15, 11.5.2 and 11.5.15.
#[allow(dead_code)]
mod common;

use vesta_card::Card;
use vesta_profile::gsm_files::{DF_GSM, DF_TELECOM};

const SMS: u16 = 0x6f3c;
const SMSP: u16 = 0x6f42;
const SMSS: u16 = 0x6f43;
const SMSR: u16 = 0x6f47;
const OK: [u8; 2] = [0x90, 0];

fn sms_card() -> Card {
    common::card_with_usim(|image, _| {
        // Add a native DF.GSM to the TS.48 subscription. The SMS files live under DF.TELECOM.
        image
            .create_file(
                &[],
                &[
                    0x82, 2, 0x78, 0x21, 0x83, 2, 0x7f, 0x20, 0x8a, 1, 5, 0x8b, 3, 0x2f, 6, 1,
                    0x81, 2, 0, 0, 0xc6, 6, 0x90, 1, 0, 0x83, 1, 1,
                ],
                4096,
                |_| false,
                |_, _| true,
            )
            .unwrap();
        image
            .create_file(
                DF_GSM,
                &[
                    0x82, 2, 0x41, 0x21, 0x83, 2, 0x6f, 0x38, 0x8a, 1, 5, 0x8b, 3, 0x2f, 6, 2,
                    0x80, 1, 9, 0x88, 0,
                ],
                4096,
                |_| false,
                |_, _| true,
            )
            .unwrap();
        let services = image.contents_mut(DF_GSM, 0x6f38).unwrap();
        services.fill(0);
        services[0] = 0xc0; // service 4
        services[2] = 0xc0; // service 12
        services[8] = 0x30; // service 35
        for (fid, record_len, size) in [
            (SMS, 176, 352_u16),
            (SMSP, 32, 64),
            (SMSS, 0, 2),
            (SMSR, 30, 60),
        ] {
            if image.entry(DF_TELECOM, fid).is_none() {
                let mut fields = if record_len == 0 {
                    vec![0x82, 2, 0x41, 0x21]
                } else {
                    vec![0x82, 4, 0x42, 0x21, 0, record_len]
                };
                fields.extend([0x83, 2]);
                fields.extend(fid.to_be_bytes());
                fields.extend([0x8a, 1, 5, 0x8b, 3, 0x2f, 6, 5, 0x80, 2]);
                fields.extend(size.to_be_bytes());
                fields.extend([0x88, 0]);
                image
                    .create_file(DF_TELECOM, &fields, 4096, |_| false, |_, _| true)
                    .unwrap();
            }
            let contents = image.contents_mut(DF_TELECOM, fid).unwrap();
            contents.fill(0xff);
            if matches!(fid, SMS | SMSR) {
                for record in contents.chunks_exact_mut(usize::from(record_len)) {
                    record[0] = 0;
                }
            }
        }
    })
}

fn select(card: &mut Card, fid: u16) -> Vec<u8> {
    let [hi, lo] = fid.to_be_bytes();
    let reply = card.transmit(&[0xa0, 0xa4, 0, 0, 2, hi, lo]);
    assert_eq!(reply[0], 0x9f, "SELECT {fid:04X}: {reply:02X?}");
    let fci = card.transmit(&[0xa0, 0xc0, 0, 0, reply[1]]);
    assert!(fci.ends_with(&OK));
    assert_eq!(fci[4..6], [hi, lo]);
    fci
}

// Classic type 2 SEEK returns the record number via GET RESPONSE.
fn seek(card: &mut Card, value: u8) -> Option<u8> {
    match card.transmit(&[0xa0, 0xa2, 0, 0x10, 1, value]).as_slice() {
        [0x94, 4] => None,
        [0x9f, 1] => {
            let reply = card.transmit(&[0xa0, 0xc0, 0, 0, 1]);
            assert_eq!(reply[1..], OK);
            Some(reply[0])
        }
        response => panic!("SEEK {value:02X}: {response:02X?}"),
    }
}

fn write_record(card: &mut Card, n: u8, data: &[u8]) {
    let mut cmd = vec![0xa0, 0xdc, n, 4, u8::try_from(data.len()).unwrap()];
    cmd.extend(data);
    assert_eq!(card.transmit(&cmd), OK);
}

fn read_record(card: &mut Card, n: u8, len: u8) -> Vec<u8> {
    let reply = card.transmit(&[0xa0, 0xb2, n, 4, len]);
    assert_eq!(reply.len(), usize::from(len) + 2);
    reply.strip_suffix(&OK).unwrap().to_vec()
}

#[test]
fn classic_sms_allocation_status_report_and_erasure() {
    let mut card = sms_card();
    select(&mut card, 0x7f20);
    let mut pin = [
        0xa0, 0x28, 0, 1, 8, b'0', b'0', b'0', b'0', 255, 255, 255, 255,
    ];
    assert_eq!(card.transmit(&pin), OK);
    card.reset_port();
    select(&mut card, 0x7f10);
    for (fid, record_len) in [(SMS, 176), (SMSS, 0), (SMSR, 30)] {
        let fci = select(&mut card, fid);
        assert_eq!(&fci[8..11], &[0x11, 0xf0, 0x55]);
        assert_eq!(fci[14], record_len);
        let read = if record_len == 0 {
            [0xa0, 0xb0, 0, 0, 2]
        } else {
            [0xa0, 0xb2, 1, 4, record_len]
        };
        assert_eq!(card.transmit(&read), [0x98, 4]);
    }
    pin[1] = 0x20;
    assert_eq!(card.transmit(&pin), OK);
    select(&mut card, 0x7f20);
    select(&mut card, 0x6f38);
    assert_eq!(
        card.transmit(&[0xa0, 0xb0, 0, 0, 9]),
        [0xc0, 0, 0xc0, 0, 0, 0, 0, 0, 0x30, 0x90, 0]
    );
    select(&mut card, 0x7f10);
    let fci = select(&mut card, SMS);
    let slots = u8::try_from(u16::from_be_bytes([fci[2], fci[3]]) / 176).unwrap();
    // Keep slot 1 occupied so the SMS and its report have different indices.
    let mut outgoing = [0xff; 176];
    // SMS-SUBMIT, TP-SRR set, MR=42, address +12, UCS2 payload "A".
    outgoing[..14].copy_from_slice(&[
        0x07, 2, 0x91, 0x21, 0x21, 42, 2, 0x91, 0x21, 0, 8, 2, 0, 0x41,
    ]);
    let first = seek(&mut card, 0).unwrap();
    write_record(&mut card, first, &outgoing);
    let message = seek(&mut card, 0).unwrap();
    assert_eq!((first, message), (1, 2));
    outgoing[0] = 0x0d; // sent; report outstanding
    write_record(&mut card, message, &outgoing);

    for slot in message + 1..=slots {
        assert_eq!(seek(&mut card, 0), Some(slot));
        write_record(&mut card, slot, &outgoing);
    }
    assert_eq!(seek(&mut card, 0), None);
    select(&mut card, SMSS);
    assert_eq!(card.transmit(&[0xa0, 0xd6, 0, 0, 2, 42, 0xfe]), OK);
    assert_eq!(card.transmit(&[0xa0, 0xb0, 0, 0, 2]), [42, 0xfe, 0x90, 0]);

    select(&mut card, SMSR);
    assert_eq!(seek(&mut card, message), None);
    let report = seek(&mut card, 0).unwrap();
    assert_eq!(report, 1);
    let mut receipt = [0xff; 30];
    // SMS-STATUS-REPORT: MR, recipient, service centre/discharge times and status.
    receipt[..21].copy_from_slice(&[
        message, 2, 42, 2, 0x91, 0x21, 0x52, 0x10, 0x10, 0, 0, 0, 0, 0x52, 0x10, 0x10, 0, 0, 0, 0,
        0,
    ]);
    write_record(&mut card, report, &receipt);
    select(&mut card, SMS);
    outgoing[0] = 0x1d;
    write_record(&mut card, message, &outgoing);
    assert_eq!(seek(&mut card, 0x1d), Some(message));
    assert_eq!(read_record(&mut card, message, 176), outgoing);
    select(&mut card, SMSR);
    assert_eq!(seek(&mut card, message), Some(report));
    assert_eq!(read_record(&mut card, report, 30), receipt);

    // A replacement report overwrites the record linked to this SMS even
    // while other slots are available. Its TP-ST changes to "forwarded".
    receipt[20] = 1;
    write_record(&mut card, report, &receipt);
    assert_eq!(seek(&mut card, message), Some(report));
    assert_eq!(read_record(&mut card, report, 30), receipt);

    // The ME releases both records by changing just their first bytes.
    receipt[0] = 0;
    write_record(&mut card, report, &receipt);
    assert_eq!(seek(&mut card, message), None);
    assert_eq!(seek(&mut card, 0), Some(report));
    select(&mut card, SMS);
    outgoing[0] = 0;
    write_record(&mut card, message, &outgoing);
    assert_eq!(seek(&mut card, 0x1d), None);
    assert_eq!(seek(&mut card, 0), Some(message));
    assert_eq!(read_record(&mut card, message, 176), outgoing);
    select(&mut card, SMSS);
    assert_eq!(card.transmit(&[0xa0, 0xd6, 0, 1, 1, 0xff]), OK);
    assert_eq!(card.transmit(&[0xa0, 0xb0, 0, 0, 2]), [42, 0xff, 0x90, 0]);
}

#[test]
fn classic_smsp_records_preserve_independent_default_parameters() {
    // TS 51.011 §10.5.6. The ME encodes the indicators and applies defaults.
    let mut card = sms_card();
    select(&mut card, 0x7f20);
    let mut chv1 = [
        0xa0, 0x28, 0, 1, 8, b'0', b'0', b'0', b'0', 255, 255, 255, 255,
    ];
    assert_eq!(card.transmit(&chv1), OK);
    card.reset_port();
    select(&mut card, 0x7f10);
    let fci = select(&mut card, SMSP);
    assert_eq!(&fci[8..11], &[0x11, 0xf0, 0x55]);
    assert_eq!(fci[13], 1); // linear fixed
    let len = fci[14];
    let alpha_len = usize::from(len).checked_sub(28).unwrap();
    let mut write = vec![0xa0, 0xdc, 1, 4, len];
    write.resize(5 + usize::from(len), 0xff);
    assert_eq!(card.transmit(&write), [0x98, 4]);
    assert_eq!(card.transmit(&[0xa0, 0xb2, 1, 4, len]), [0x98, 4]);
    chv1[1] = 0x20;
    assert_eq!(card.transmit(&chv1), OK);
    assert_eq!(read_record(&mut card, 1, len), vec![0xff; usize::from(len)]);
    assert_eq!(card.transmit(&[0xa0, 4, 0, 0, 0]), [0x98, 4]);
    for absent in 0..32 {
        let mut record = vec![0xff; usize::from(len)];
        let (alpha, params) = record.split_at_mut(alpha_len);
        if let Some(first) = alpha.first_mut() {
            *first = b'A';
        }
        params[0] = 0xe0 | absent;
        for (bit, offset, bytes) in [
            (0, 1, &[4, 0x91, 0x21, 0x43][..]),  // TP-DA has four digits
            (1, 13, &[3, 0x91, 0x65, 0x87][..]), // RP address has three octets
            (2, 25, &[0][..]),                   // TP-PID
            (3, 26, &[8][..]),                   // TP-DCS
            (4, 27, &[0xa7][..]),                // relative TP-VP
        ] {
            if absent & (1 << bit) == 0 {
                params[offset..offset + bytes.len()].copy_from_slice(bytes);
            }
        }
        write_record(&mut card, 1, &record);
        assert_eq!(read_record(&mut card, 1, len), record);
    }
    let mut admin = vec![0, 0x20, 0, 10, 8];
    admin.extend([b'5'; 8]);
    assert_eq!(card.transmit(&admin), OK);
    select(&mut card, 0x7f10);
    select(&mut card, SMSP);
    assert_eq!(card.transmit(&[0xa0, 4, 0, 0, 0]), OK);
    assert_eq!(select(&mut card, SMSP)[11] & 1, 0);
    assert_eq!(card.transmit(&[0xa0, 0x44, 0, 0, 0]), OK);
    assert_eq!(select(&mut card, SMSP)[11] & 1, 1);
}
