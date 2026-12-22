//! TS 31.102 §§4.2.21, 4.2.24 and 4.2.29–31. USIM emergency and subscription dialling files.
mod common;
#[path = "common/file_control.rs"]
mod file_control;

use vesta_card::Card;

const OK: [u8; 2] = [0x90, 0];
const DENIED: [u8; 2] = [0x69, 0x82];
const PIN: &[u8; 13] = b"\x00\x20\x00\x01\x080000\xff\xff\xff\xff";
const PIN2: &[u8; 13] = b"\x00\x20\x00\x81\x089999\xff\xff\xff\xff";
const ADM: &[u8; 13] = b"\x00\x20\x00\x0a\x0855555555";

fn select(card: &mut Card, fid: u16) -> Vec<u8> {
    let [hi, lo] = fid.to_be_bytes();
    card.transmit(&[0, 0xa4, 0, 4, 2, hi, lo, 0])
}

fn ts48_card() -> (Card, Vec<u8>) {
    let mut select_usim = Vec::new();
    let card = common::card_with_usim(|image, path| {
        let aid = &image.directory(path).unwrap().application;
        select_usim.extend([0, 0xa4, 4, 0x0c, aid.len().try_into().unwrap()]);
        select_usim.extend(aid);
    });
    (card, select_usim)
}

#[test]
fn fdn_and_sdn_link_independent_extensions_under_the_selected_usim() {
    let (mut card, select_usim) = ts48_card();
    assert_eq!(card.transmit(&select_usim), OK);
    assert!(select(&mut card, 0x6f38).ends_with(&OK));
    let table = card.transmit(&[0, 0xb0, 0, 0, 1]);
    assert_eq!(&table[1..], OK);
    assert_eq!(table[0] & 0x1e, 0x1e);
    let mut enable = *PIN;
    enable[1] = 0x28;
    assert_eq!(card.transmit(&enable), OK);
    let mut number_records = Vec::new();

    for (number, extension, digit) in [(0x6f3b, 0x6f4b, 7), (0x6f49, 0x6f4c, 8)] {
        for fid in [extension, number] {
            card.reset_port();
            assert_eq!(card.transmit(&select_usim), OK);
            let fcp = select(&mut card, fid);
            let fields = file_control::fields(&fcp);
            assert_eq!(fields[&0x83], fid.to_be_bytes());
            let descriptor = fields[&0x82];
            assert_eq!(descriptor[..3], [0x42, 0x21, 0]);
            let len = descriptor[3];
            assert!(descriptor[4] > 0);
            let read = [0, 0xb2, 1, 4, len];
            assert_eq!(card.transmit(&read), DENIED);
            assert_eq!(card.transmit(PIN), OK);
            assert_eq!(
                card.transmit(&read).strip_suffix(&OK).unwrap().len(),
                usize::from(len)
            );
            let mut record = vec![0xff; usize::from(len)];
            if fid == extension {
                assert_eq!(len, 13);
                record[..3].copy_from_slice(&[2, 1, 0xf0 | digit]);
            } else {
                let tail = record.len().checked_sub(14).unwrap();
                record[tail..tail + 2].copy_from_slice(&[11, 0x81]);
                record[tail + 2..tail + 12].fill(0x21); // 20 digits before the extension
                *record.last_mut().unwrap() = 1;
                number_records.push((number, extension, digit, record.clone()));
            }
            let mut update = vec![0, 0xdc, 1, 4, len];
            update.extend(&record);
            assert_eq!(card.transmit(&update), DENIED);
            assert_eq!(card.transmit(PIN2), OK);
            assert_eq!(card.transmit(&[0, 4, 0, 0]), DENIED);
            if number == 0x6f49 {
                assert_eq!(card.transmit(&update), DENIED);
                assert_eq!(card.transmit(ADM), OK);
            }
            assert_eq!(card.transmit(&update), OK);
            if number == 0x6f3b {
                assert_eq!(card.transmit(ADM), OK);
            }
            assert_eq!(card.transmit(&[0, 4, 0, 0]), OK);
            card.reset_port();
            assert_eq!(card.transmit(&select_usim), OK);
            assert!(select(&mut card, fid).ends_with(&[0x62, 0x83]));
            assert_eq!(card.transmit(PIN), OK);
            assert_eq!(card.transmit(PIN2), OK);
            assert_eq!(card.transmit(&[0, 0x44, 0, 0]), DENIED);
            assert_eq!(card.transmit(ADM), OK);
            assert_eq!(card.transmit(&[0, 0x44, 0, 0]), OK);
        }
    }

    card.reset_port();
    assert_eq!(card.transmit(&select_usim), OK);
    assert_eq!(card.transmit(PIN), OK);
    for (number, extension, digit, record) in number_records {
        assert!(select(&mut card, number).ends_with(&OK));
        let result = card.transmit(&[0, 0xb2, 1, 4, record.len().try_into().unwrap()]);
        let data = result.strip_suffix(&OK).unwrap();
        assert_eq!(data, record);
        assert!(select(&mut card, extension).ends_with(&OK));
        let tail = card.transmit(&[0, 0xb2, *data.last().unwrap(), 4, 13]);
        let mut expected = [0xff; 13];
        expected[..3].copy_from_slice(&[2, 1, 0xf0 | digit]);
        assert_eq!(tail.strip_suffix(&OK), Some(expected.as_slice()));
    }
}

// TS 31.102 §§4.2.8, 4.2.44, 4.2.46–47 and 5.3.2. Personalize the
// original TS.48 files using their on-card access rules.
#[test]
fn ts48_bdn_personalization_controls_calls_across_reset() {
    let (mut card, select_usim) = ts48_card();
    assert_eq!(card.transmit(&select_usim), OK);
    assert!(select(&mut card, 0x6f38).ends_with(&OK));
    let read_ust = [0, 0xb0, 0, 0, 4];
    let ust = card.transmit(&read_ust);
    let mut update_ust = vec![0, 0xd6, 0, 0, 4];
    update_ust.extend_from_slice(ust.strip_suffix(&OK).unwrap());
    update_ust[5] |= 0x20; // BDN, without the optional EXT4 service.
    update_ust[8] |= 0x20; // Call control by USIM.
    assert_eq!(card.transmit(&update_ust), DENIED);
    assert_eq!(card.transmit(ADM), OK);
    assert_eq!(card.transmit(&update_ust), OK);

    let cmi = select(&mut card, 0x6f58);
    let cmi_len = file_control::fields(&cmi)[&0x82][3];
    let comparison = card.transmit(&[0, 0xb2, 1, 4, cmi_len]);
    assert_eq!(
        comparison.strip_suffix(&OK).unwrap().len(),
        usize::from(cmi_len)
    );

    card.reset_port();
    assert_eq!(card.transmit(&select_usim), OK);
    let bdn = select(&mut card, 0x6f4d);
    let record_len = file_control::fields(&bdn)[&0x82][3];
    let mut record = vec![0xff; usize::from(record_len)];
    let number = record.len().checked_sub(15).unwrap();
    record[number..number + 4].copy_from_slice(&[3, 0x91, 0x21, 0xf3]); // +123
    let mut update = vec![0, 0xdc, 1, 4, record_len];
    update.extend(&record);
    assert_eq!(card.transmit(&update), DENIED);
    assert_eq!(card.transmit(PIN2), OK);
    assert_eq!(card.transmit(&update), OK);
    let read = card.transmit(&[0, 0xb2, 1, 4, record_len]);
    assert_eq!(read.strip_suffix(&OK), Some(record.as_slice()));

    let est = card.transmit(&[0, 0xb0, 0x85, 0, 1]);
    let [initial] = *est.strip_suffix(&OK).unwrap() else {
        panic!("expected one EST byte")
    };
    let call = [
        0x80, 0xc2, 0, 0, 11, 0xd4, 9, 0x82, 2, 0x82, 0x81, 0x86, 3, 0x91, 0x21, 0xf3, 0,
    ];
    let mut other_call = call;
    other_call[15] = 0xf4; // +124
    for (state, decision) in [(initial | 2, &[1, 0, 0x90, 0][..]), (initial & !2, &OK[..])] {
        assert_eq!(card.transmit(PIN2), OK);
        assert_eq!(card.transmit(&[0, 0xd6, 0x85, 0, 1, state]), OK);
        card.reset_port();
        assert_eq!(card.transmit(&select_usim), OK);
        assert_eq!(card.transmit(&call), decision);
        assert_eq!(card.transmit(&other_call), OK);
    }
}

// TS 31.102 §5.3.40. International test numbers +1 202 555 0101 and 0102.
fn ecall_record(len: u8, reconfiguration: bool) -> Vec<u8> {
    let mut record = vec![0xff; usize::from(len)];
    let label: &[u8] = if reconfiguration {
        b"eCall cfg"
    } else {
        b"eCall test"
    };
    let number = [
        7,
        0x91,
        0x21,
        0x20,
        0x55,
        0x05,
        0x01,
        if reconfiguration { 0xf2 } else { 0xf1 },
    ];
    let tail = record.len() - 14;
    record[..label.len()].copy_from_slice(label);
    record[tail..tail + number.len()].copy_from_slice(&number);
    record
}

fn assert_ecall_services(card: &mut Card, fdn_enabled: bool) {
    let ust = card.transmit(&[0, 0xb0, 0x84, 0, 12]);
    let table = ust.strip_suffix(&OK).unwrap();
    assert_eq!(table[0] & 0x0a, 0x0a); // FDN and SDN are available
    assert_eq!(table[11] & 1, 1); // eCall
    let est = card.transmit(&[0, 0xb0, 0x85, 0, 1]);
    assert_eq!(est.strip_suffix(&OK).unwrap()[0] & 1, u8::from(fdn_enabled));
}

#[test]
#[ignore = "requires generated TS.48-derived orders"]
fn ecall_and_normal_orders_provide_test_and_reconfiguration_numbers_in_final_sdn_records() {
    let lab = std::path::PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
    for (name, width, count) in [
        ("VESTA-CALL-CONTROL.der", 28, 5),
        ("VESTA-SUCI.der", 28, 5),
        ("VESTA-DF5GS-V2.der", 28, 5),
        ("VESTA-USIM33.der", 24, 10),
    ] {
        let package = std::fs::read(lab.join("smdpp-data/upp").join(name)).unwrap();
        let image = vesta_profile::install(&package).unwrap();
        let aid = image
            .application_aids()
            .find(|aid| vesta_profile::is_usim_aid(aid))
            .unwrap();
        let mut select_usim = vec![0, 0xa4, 4, 0x0c, aid.len().try_into().unwrap()];
        select_usim.extend_from_slice(aid);
        let mut card = common::card_with_image(image);
        assert_eq!(card.transmit(&select_usim), OK);
        assert_ecall_services(&mut card, false);
        let fcp = select(&mut card, 0x6f49);
        assert_eq!(
            file_control::fields(&fcp)[&0x82],
            [0x42, 0x21, 0, width, count]
        );
        for index in [count - 1, count] {
            let response = card.transmit(&[0, 0xb2, index, 4, width]);
            assert_eq!(
                response.strip_suffix(&OK).unwrap(),
                ecall_record(width, index == count),
                "{name}"
            );
        }
    }
}

#[test]
fn personalized_ecall_only_subscription_has_only_two_fdn_entries_after_reset() {
    let (mut card, select_usim) = ts48_card();
    assert_eq!(card.transmit(&select_usim), OK);
    assert_eq!(card.transmit(PIN2), OK);
    let fcp = select(&mut card, 0x6f3b);
    let desc = file_control::fields(&fcp)[&0x82];
    let (width, count) = (desc[3], desc[4]);
    assert!(count >= 2);
    for index in [1, 2] {
        let mut update = vec![0, 0xdc, index, 4, width];
        update.extend(ecall_record(width, index == 2));
        assert_eq!(card.transmit(&update), OK);
    }
    let est = card.transmit(&[0, 0xb0, 0x85, 0, 1]);
    let enabled = est.strip_suffix(&OK).unwrap()[0] | 1;
    // TS 31.102 §5.3.40.3. Change mode using an expanded USIM RFM script
    // that requests a UICC Reset after updating EST. The terminal supports REFRESH.
    assert_eq!(card.transmit(&[0x80, 0x10, 0, 0, 3, 0, 0, 0x80]), OK);
    let script = [
        0xaa, 19, 0x22, 6, 0, 0xd6, 0x85, 0, 1, enabled, 0x81, 9, 0x81, 3, 1, 1, 4, 0x82, 2, 0x81,
        0x82,
    ];
    let receipt = card
        .execute_rfm_script([0xb0, 1, 0x40], &script, 40)
        .unwrap();
    assert_eq!(receipt, [0xab, 3, 0x80, 1, 2]);
    assert_eq!(
        card.transmit(&[0x80, 0x12, 0, 0, 0]),
        [0xd0, 9, 0x81, 3, 1, 1, 4, 0x82, 2, 0x81, 0x82, 0x90, 0]
    );
    card.reset_port();
    assert_eq!(card.transmit(&select_usim), OK);
    assert_ecall_services(&mut card, true);
    assert!(select(&mut card, 0x6f3b).ends_with(&OK));
    for index in 1..=count {
        let read = card.transmit(&[0, 0xb2, index, 4, width]);
        let data = read.strip_suffix(&OK).unwrap();
        if index <= 2 {
            assert_eq!(data, ecall_record(width, index == 2));
        } else {
            assert!(data.iter().all(|&b| b == 0xff));
        }
    }
}

#[test]
fn ims_ecall_reads_test_and_reconfiguration_uris_from_the_mode_specific_file() {
    // TS 31.102 §§4.2.97, 4.2.99 and 5.3.40. Personalize independent
    // USIM-only subscriptions so that advertising service 99 is applicable.
    const URIS: [&[u8]; 2] = [b"sip:t@test", b"sip:r@test"];
    for (fdn_enabled, fid, count) in [(false, 0x6fefu16, 4u8), (true, 0x6fed, 2)] {
        let mut image = vesta_profile::install(include_bytes!(
            "../../vesta-testkit/fixtures/tca/8.2.3.33-v3.der"
        ))
        .unwrap();
        assert!(!image
            .application_aids()
            .any(|aid| aid.starts_with(vesta_profile::ISIM_PREFIX)));
        let aid = image
            .application_aids()
            .find(|aid| vesta_profile::is_usim_aid(aid))
            .unwrap()
            .to_vec();
        let path = image.adf(&aid).unwrap().path.clone();
        let ust = image.contents_mut(&path, 0x6f38).unwrap();
        assert_eq!(ust[0] & 0x0a, 0x0a); // FDN and SDN are available.
        ust[12] |= 4; // URI dialling (99)
        ust[13] |= 0x80; // IMS eCall (112)
        image.contents_mut(&path, 0x6f56).unwrap()[0] = u8::from(fdn_enabled);
        let width = image.entry(&path, fid).unwrap().descriptor[3];
        let [hi, lo] = fid.to_be_bytes();
        image
            .resize_file(
                &path,
                &[0x83, 2, hi, lo, 0x80, 1, count * width],
                256,
                vesta_profile::ber_file::ResizeMode::ClearIfTooSmall,
            )
            .unwrap();
        let records = image.contents_mut(&path, fid).unwrap();
        records.fill(0xff);
        for (record, uri) in records
            .chunks_exact_mut(usize::from(width))
            .skip(usize::from(count - 2))
            .zip(URIS)
        {
            record[..2].copy_from_slice(&[0x80, uri.len() as u8]);
            record[2..2 + uri.len()].copy_from_slice(uri);
        }
        let mut card = common::card_with_image(image);
        let mut select_aid = vec![0, 0xa4, 4, 0x0c, aid.len().try_into().unwrap()];
        select_aid.extend_from_slice(&aid);
        assert_eq!(card.transmit(&select_aid), OK);
        assert_eq!(card.transmit(b"\x00\x20\x00\x01\x0812345678"), OK);
        assert!(select(&mut card, 0x6f38).ends_with(&OK));
        let available = card.transmit(&[0, 0xb0, 0, 12, 2]);
        let bits = available.strip_suffix(&OK).unwrap();
        assert_ne!(bits[0] & 4, 0);
        assert_ne!(bits[1] & 0x80, 0);
        assert!(select(&mut card, 0x6f56).ends_with(&OK));
        assert_eq!(
            card.transmit(&[0, 0xb0, 0, 0, 1]),
            [u8::from(fdn_enabled), 0x90, 0]
        );
        assert_eq!(
            file_control::fields(&select(&mut card, fid))[&0x82],
            [0x42, 0x21, 0, width, count]
        );
        for index in 1..=count {
            let reply = card.transmit(&[0, 0xb2, index, 4, width]);
            let record = reply.strip_suffix(&OK).unwrap();
            if index <= count - 2 {
                assert!(record.iter().all(|&b| b == 0xff));
            } else {
                let uri = URIS[usize::from(index - (count - 1))];
                assert_eq!(&record[..2], [0x80, uri.len() as u8]);
                assert_eq!(&record[2..2 + uri.len()], uri);
                assert!(record[2 + uri.len()..].iter().all(|&b| b == 0xff));
            }
        }
    }
}

#[test]
fn emergency_codes_are_public_and_preserve_each_records_label_and_categories() {
    let (mut card, app) = ts48_card();
    assert_eq!(card.transmit(&app), OK);
    let mut enable = *PIN;
    enable[1] = 0x28;
    assert_eq!(card.transmit(&enable), OK);
    card.reset_port();
    assert_eq!(card.transmit(&app), OK);
    let fcp = select(&mut card, 0x6fb7);
    let fields = file_control::fields(&fcp);
    // TS.48 provides ten bytes for the optional alpha identifier in each record.
    assert_eq!(fields[&0x82], [0x42, 0x21, 0, 14, 2]);
    let mut first = [0xff; 14];
    first[..3].copy_from_slice(&[0x21, 0xf3, 0xff]); // Three digits plus unused nibbles
    first[3..9].copy_from_slice(b"Test A");
    first[13] = 1;
    let mut second = [0xff; 14];
    second[..3].copy_from_slice(&[0x21, 0x43, 0x65]); // All six digits
    second[3..9].copy_from_slice(b"Test B");
    second[13] = 6; // TS 24.008 table 10.5.135d, ambulance and fire brigade
    let records = [(1, first), (2, second)];
    for (number, data) in records {
        card.reset_port();
        assert_eq!(card.transmit(&app), OK);
        let read = [0, 0xb2, number, 0x0c, 14]; // SFI 01, absolute record
        assert!(card.transmit(&read).ends_with(&OK));
        let mut update = vec![0, 0xdc, number, 0x0c, 14];
        update.extend(data);
        assert_eq!(card.transmit(&update), DENIED);
        assert_eq!(card.transmit(PIN), OK);
        assert_eq!(card.transmit(&update), DENIED);
        assert_eq!(card.transmit(ADM), OK);
        assert_eq!(card.transmit(&update), OK);
    }
    card.reset_port();
    assert_eq!(card.transmit(&app), OK);
    assert!(select(&mut card, 0x6fb7).ends_with(&OK));
    for (number, data) in records {
        let response = card.transmit(&[0, 0xb2, number, 4, 14]);
        assert_eq!(response.strip_suffix(&OK), Some(data.as_slice()));
    }
}
