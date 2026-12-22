//! TS 31.102 §§4.2.25, 4.2.28, 4.2.32, 5.3.3 and 5.3.13.
use super::{card_with, file_control, fixture_variant, select_with_fcp, Card};

const OK: [u8; 2] = [0x90, 0];
const DENIED: [u8; 2] = [0x69, 0x82];
const PIN: [u8; 13] = *b"\x00\x20\x00\x01\x080000\xff\xff\xff\xff";
const ADM: &[u8] = b"\x00\x20\x00\x0a\x0855555555";
const SMS: u16 = 0x6f3c;
const SMSS: u16 = 0x6f43;
const SMSR: u16 = 0x6f47;

fn update_record(card: &mut Card, record: u8, bytes: &[u8]) {
    let mut cmd = vec![0, 0xdc, record, 4, bytes.len().try_into().unwrap()];
    cmd.extend_from_slice(bytes);
    assert_eq!(card.transmit(&cmd), OK);
}

#[test]
fn reports_link_to_sms_record_numbers_across_reset() {
    for version in [
        "2.1_NoBERTLV",
        "2.1_BERTLV_v2",
        "2.3_NoBERTLV",
        "2.3_BERTLV",
    ] {
        let image = fixture_variant(version);
        let aid = image
            .application_aids()
            .find(|a| vesta_profile::is_usim_aid(a))
            .unwrap()
            .to_vec();
        let mut card = card_with(image);
        select_with_fcp(&mut card, 4, &aid);
        let ust = card.transmit(&[0, 0xb0, 0x84, 0, 2]);
        assert_eq!(ust.strip_suffix(&OK).unwrap()[1] & 6, 6, "{version}");
        let mut enable = PIN;
        enable[1] = 0x28;
        assert_eq!(card.transmit(&enable), OK);

        for (fid, width) in [(SMS, 176), (SMSS, 0), (SMSR, 30)] {
            card.reset_port();
            select_with_fcp(&mut card, 4, &aid);
            let fcp = select_with_fcp(&mut card, 0, &fid.to_be_bytes());
            let fields = file_control::fields(&fcp);
            let descriptor = fields[&0x82];
            let (read, update_ins) = if width == 0 {
                assert_eq!(descriptor[0] & 7, 1);
                assert!(u16::from_be_bytes(fields[&0x80].try_into().unwrap()) >= 2);
                ([0, 0xb0, 0, 0, 2], 0xd6)
            } else {
                assert_eq!(descriptor[0] & 7, 2);
                assert_eq!(&descriptor[2..4], &[0, width]);
                assert!(descriptor[4] >= if fid == SMS { 2 } else { 1 });
                ([0, 0xb2, 1, 4, width], 0xdc)
            };
            assert_eq!(card.transmit(&read), DENIED);
            let mut update = read.to_vec();
            update[1] = update_ins;
            update.resize(5 + usize::from(read[4]), 0xff);
            assert_eq!(card.transmit(&update), DENIED);
            assert_eq!(card.transmit(&PIN), OK);
            assert_eq!(card.transmit(&[0, 4, 0, 0]), DENIED);
            assert_eq!(card.transmit(ADM), OK);
            assert_eq!(card.transmit(&[0, 4, 0, 0]), OK);
            card.reset_port();
            select_with_fcp(&mut card, 4, &aid);
            let [hi, lo] = fid.to_be_bytes();
            assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, hi, lo]), [0x62, 0x83]);
            assert_eq!(card.transmit(&PIN), OK);
            assert_eq!(card.transmit(&[0, 0x44, 0, 0]), DENIED);
            assert_eq!(card.transmit(ADM), OK);
            assert_eq!(card.transmit(&[0, 0x44, 0, 0]), OK);
        }

        card.reset_port();
        select_with_fcp(&mut card, 4, &aid);
        assert_eq!(card.transmit(&PIN), OK);
        select_with_fcp(&mut card, 0, &SMS.to_be_bytes());
        // SMS-SUBMIT, status report requested, message reference 42, recipient +12.
        let mut sms = [0xff; 176];
        sms[..14].copy_from_slice(&[
            0x0d, 2, 0x91, 0x21, 0x21, 42, 2, 0x91, 0x21, 0, 8, 2, 0, b'A',
        ]);
        update_record(&mut card, 2, &sms);
        select_with_fcp(&mut card, 0, &SMSS.to_be_bytes());
        assert_eq!(card.transmit(&[0, 0xd6, 0, 0, 2, 42, 0xfe]), OK);
        select_with_fcp(&mut card, 0, &SMSR.to_be_bytes());
        let empty = card.transmit(&[0, 0xb2, 1, 4, 30]);
        assert_eq!(empty.strip_suffix(&OK).unwrap()[0], 0);
        // Report record 1 links to SMS record 2. The TPDU also contains 02.
        let mut report = [0xff; 30];
        report[..21].copy_from_slice(&[
            2, 2, 42, 2, 0x91, 0x21, 0x52, 0x10, 0x10, 0, 0, 0, 0, 0x52, 0x10, 0x10, 0, 0, 0, 0, 0,
        ]);
        update_record(&mut card, 1, &report);
        select_with_fcp(&mut card, 0, &SMS.to_be_bytes());
        sms[0] = 0x1d;
        update_record(&mut card, 2, &sms);

        card.reset_port();
        select_with_fcp(&mut card, 4, &aid);
        assert_eq!(card.transmit(&PIN), OK);
        select_with_fcp(&mut card, 0, &SMSS.to_be_bytes());
        assert_eq!(card.transmit(&[0, 0xb0, 0, 0, 2]), [42, 0xfe, 0x90, 0]);
        assert_eq!(card.transmit(&[0, 0xd6, 0, 1, 1, 0xff]), OK);
        assert_eq!(card.transmit(&[0, 0xb0, 0, 0, 2]), [42, 0xff, 0x90, 0]);
        select_with_fcp(&mut card, 0, &SMSR.to_be_bytes());
        let stored = card.transmit(&[0, 0xb2, 1, 4, 30]);
        assert_eq!(stored.strip_suffix(&OK), Some(report.as_slice()));
        let linked_record = stored[0];
        select_with_fcp(&mut card, 0, &SMS.to_be_bytes());
        assert_eq!(
            card.transmit(&[0, 0xa2, 1, 4, 1, 0x1d, 1]),
            [linked_record, 0x90, 0]
        );
        assert_eq!(
            card.transmit(&[0, 0xb2, linked_record, 4, 176])
                .strip_suffix(&OK),
            Some(sms.as_slice())
        );

        // Erasure permits the ME to keep the old TPDU in both free records.
        sms[0] = 0;
        update_record(&mut card, linked_record, &sms);
        select_with_fcp(&mut card, 0, &SMSR.to_be_bytes());
        report[0] = 0;
        update_record(&mut card, 1, &report);
        assert_eq!(
            card.transmit(&[0, 0xb2, 1, 4, 30]).strip_suffix(&OK),
            Some(report.as_slice())
        );
    }
}
