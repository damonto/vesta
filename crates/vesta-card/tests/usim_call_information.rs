//! TS 31.102 §§4.2.33–36. Read and update incoming and outgoing call data.
mod common;
#[path = "common/file_control.rs"]
mod file_control;

use vesta_card::{ApduTransport, Card};

const USIM: &[u8] = &[
    0, 0xa4, 4, 12, 12, 0xa0, 0, 0, 0, 0x87, 0x10, 2, 0xff, 0x49, 0xff, 5, 0x89,
];
const PIN: [u8; 13] = [0, 0x20, 0, 1, 8, b'0', b'0', b'0', b'0', 255, 255, 255, 255];
const ADM: [u8; 13] = [
    0, 0x20, 0, 10, 8, b'5', b'5', b'5', b'5', b'5', b'5', b'5', b'5',
];
const OK: [u8; 2] = [0x90, 0];
const DENIED: [u8; 2] = [0x69, 0x82];

fn usim_card() -> Card {
    let mut card = common::card_with_usim(|_, _| {});
    card.set_transport(ApduTransport::T1 {
        ifsc: 32,
        ifsd: 32,
        nad: 0,
    });
    assert_eq!(card.transmit(USIM), OK);
    assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, 0x38]), OK);
    let reply = card.transmit(&[0, 0xb0, 0, 0, 2]);
    let table = reply.strip_suffix(&OK).unwrap();
    assert_eq!(table[0] & 0x80, 0x80); // OCI and OCT
    assert_eq!(table[1] & 1, 1); // ICI and ICT
    let mut enable = PIN;
    enable[1] = 0x28;
    assert_eq!(card.transmit(&enable), OK);
    card
}

fn select_file(card: &mut Card, low: u8) -> Vec<u8> {
    card.transmit(&[0, 0xa4, 0, 4, 2, 0x6f, low, 0])
}

fn call_record(incoming: bool, width: u8, seconds: u8) -> Vec<u8> {
    let mut record = vec![255; usize::from(width)];
    let alpha_len = record.len() - if incoming { 28 } else { 27 };
    let fields = &mut record[alpha_len..];
    fields[..4].copy_from_slice(&[3, 0x91, 0x21, 0x43]); // +1234
    fields[14..21].copy_from_slice(&[0x42, 0x10, 0x20, 0x21, 0x43, 0x65, 0]);
    fields[21..24].copy_from_slice(&[0, 0, seconds]);
    if incoming {
        fields[24] = 0; // answered
    }
    record
}

#[test]
fn call_records_rotate_with_pin_and_remain_in_their_own_file_after_reset() {
    let mut card = usim_card();
    for (fid, sfi, incoming) in [(0x80, 0x14, true), (0x81, 0x15, false)] {
        card.reset_port();
        assert_eq!(card.transmit(USIM), OK);
        let response = select_file(&mut card, fid);
        let fcp = file_control::fields(&response);
        assert_eq!(fcp[&0x83], [0x6f, fid]);
        assert_eq!(fcp[&0x88], [sfi << 3]);
        let descriptor = fcp[&0x82];
        assert_eq!(descriptor[..3], [0x46, 0x21, 0]);
        let width = descriptor[3];
        assert!(descriptor[4] >= 2);
        let read = [0, 0xb2, 1, (sfi << 3) | 4, width];
        assert_eq!(card.transmit(&read), DENIED);
        let append = |seconds| {
            [
                &[0, 0xdc, 0, 3, width][..],
                &call_record(incoming, width, seconds),
            ]
            .concat()
        };
        assert_eq!(card.transmit(&append(47)), DENIED);
        assert_eq!(card.transmit(&PIN), OK);
        assert_eq!(card.transmit(&append(47)), OK);
        assert_eq!(card.transmit(&append(fid)), OK);
        assert_eq!(card.transmit(&[0, 4, 0, 0]), DENIED);
        assert_eq!(card.transmit(&ADM), OK);
        assert_eq!(card.transmit(&[0, 4, 0, 0]), OK);
        card.reset_port();
        assert_eq!(card.transmit(USIM), OK);
        assert_eq!(
            select_file(&mut card, fid).last_chunk(),
            Some(&[0x62, 0x83])
        );
        assert_eq!(card.transmit(&PIN), OK);
        assert_eq!(card.transmit(&[0, 0x44, 0, 0]), DENIED);
        assert_eq!(card.transmit(&ADM), OK);
        assert_eq!(card.transmit(&[0, 0x44, 0, 0]), OK);
        for (number, seconds) in [(1, fid), (2, 47)] {
            let result = card.transmit(&[0, 0xb2, number, (sfi << 3) | 4, width]);
            assert_eq!(
                result.strip_suffix(&OK),
                Some(call_record(incoming, width, seconds).as_slice())
            );
        }
    }
}

#[test]
fn incoming_and_outgoing_timers_accumulate_independent_24_bit_seconds() {
    let mut card = usim_card();
    let read = [0, 0xb2, 1, 4, 3];
    for (fid, seconds) in [(0x82, 47), (0x83, 52)] {
        card.reset_port();
        assert_eq!(card.transmit(USIM), OK);
        let response = select_file(&mut card, fid);
        let fcp = file_control::fields(&response);
        assert_eq!(fcp[&0x83], [0x6f, fid]);
        assert_eq!(fcp[&0x82][..4], [0x46, 0x21, 0, 3]);
        let increase = [0x80, 0x32, 0, 0, 3, 0, 0, seconds, 0];
        assert_eq!(card.transmit(&read), DENIED);
        let update = [0, 0xdc, 0, 3, 3, 0, 0, 1];
        assert_eq!(card.transmit(&update), DENIED);
        assert_eq!(card.transmit(&increase), DENIED);
        assert_eq!(card.transmit(&PIN), OK);
        assert_eq!(card.transmit(&read), [0, 0, 0, 0x90, 0]);
        assert_eq!(card.transmit(&update), OK);
        assert_eq!(
            card.transmit(&increase),
            [0, 0, seconds + 1, 0, 0, seconds, 0x90, 0]
        );
        assert_eq!(
            card.transmit(&[0x80, 0x32, 0, 0, 3, 0xff, 0xff, 0xff, 0]),
            [0x98, 0x50]
        );
    }
    card.reset_port();
    assert_eq!(card.transmit(USIM), OK);
    assert_eq!(card.transmit(&PIN), OK);
    for (fid, seconds) in [(0x82, 47), (0x83, 52)] {
        assert_eq!(select_file(&mut card, fid).last_chunk(), Some(&OK));
        assert_eq!(card.transmit(&read), [0, 0, seconds + 1, 0x90, 0]);
    }
}
