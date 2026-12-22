//! TS 31.102 §§4.2.5–6, 4.2.15–16, 4.2.53–54, 4.2.58–59, 4.2.84–86 and 4.4.11.9 on the published TS.48 USIM.
mod common;
#[path = "common/file_control.rs"]
mod file_control;

use vesta_card::Card;

const OK: [u8; 2] = [0x90, 0];
const DENIED: [u8; 2] = [0x69, 0x82];
const PIN: [u8; 13] = [0, 0x20, 0, 1, 8, b'0', b'0', b'0', b'0', 255, 255, 255, 255];
const ADM: &[u8] = b"\x00\x20\x00\x0a\x0855555555";

fn select(card: &mut Card, fid: u16) -> Vec<u8> {
    let [hi, lo] = fid.to_be_bytes();
    card.transmit(&[0, 0xa4, 0, 4, 2, hi, lo, 0])
}

fn ts48_card() -> (Card, Vec<u8>) {
    let mut select_usim = Vec::new();
    let card = common::card_with_usim(|image, path| {
        let aid = &image.file_tree().directory(path).unwrap().application;
        select_usim.extend_from_slice(&[0, 0xa4, 4, 12, aid.len().try_into().unwrap()]);
        select_usim.extend_from_slice(aid);
    });
    (card, select_usim)
}

#[test]
fn access_classes_store_one_ordinary_class_and_optional_priority_classes() {
    let (mut card, select_usim) = ts48_card();
    assert_eq!(card.transmit(&select_usim), OK);
    let read = [0, 0xb0, 0x86, 0, 2];
    let mut enable = PIN;
    enable[1] = 0x28;
    assert_eq!(card.transmit(&enable), OK);
    card.reset_port();
    assert_eq!(card.transmit(&select_usim), OK);
    assert_eq!(card.transmit(&read), DENIED);
    assert_eq!(card.transmit(&PIN), OK);
    let original = card.transmit(&read);
    let &[hi, lo] = original.strip_suffix(&OK).unwrap() else {
        panic!("EF.ACC must contain two octets");
    };
    assert_eq!(hi & 4, 0);
    assert_eq!((u16::from_be_bytes([hi, lo]) & 0x03ff).count_ones(), 1);

    // TS 22.011 §4.2 and TS 31.102 §4.2.15. Class 10 has no assigned bit.
    // Exercise the octet boundary and configure several special classes together.
    for [hi, lo] in [[0, 1], [0, 0x80], [1, 0], [0xfa, 0]] {
        let update = [0, 0xd6, 0x86, 0, 2, hi, lo];
        assert_eq!(card.transmit(&update), DENIED);
        assert_eq!(card.transmit(ADM), OK);
        assert_eq!(card.transmit(&update), OK);
        card.reset_port();
        assert_eq!(card.transmit(&select_usim), OK);
        assert_eq!(card.transmit(&PIN), OK);
        assert_eq!(card.transmit(&read), [hi, lo, 0x90, 0]);
    }
}

#[test]
fn forbidden_plmns_preserve_empty_slots_and_pin_updates_across_reset() {
    let (mut card, select_usim) = ts48_card();
    assert_eq!(card.transmit(&select_usim), OK);
    let mut enable = PIN;
    enable[1] = 0x28;
    assert_eq!(card.transmit(&enable), OK);
    card.reset_port();
    assert_eq!(card.transmit(&select_usim), OK);
    let fcp = select(&mut card, 0x6f7b);
    let fields = file_control::fields(&fcp);
    let size = u16::from_be_bytes(fields[&0x80].try_into().unwrap());
    assert!(size >= 12 && size.is_multiple_of(3));
    let read = [0, 0xb0, 0x8d, 0, 12];
    // The ME supplies the positions. Slot three uses the 246-81 example
    // from §4.2.16 and remains valid even though slot two is empty.
    let mut data = [
        0x00, 0xf1, 0x10, 255, 255, 255, 0x42, 0xf6, 0x18, 255, 255, 255,
    ];
    let mut update = vec![0, 0xd6, 0x8d, 0, 12];
    update.extend(data);
    assert_eq!(card.transmit(&read), DENIED);
    assert_eq!(card.transmit(&update), DENIED);
    assert_eq!(card.transmit(&PIN), OK);
    assert_eq!(card.transmit(&update), OK);
    assert_eq!(card.transmit(&read).strip_suffix(&OK), Some(&data[..]));
    // Insert 310-260 in slot two by offset, leaving both neighbors intact.
    assert_eq!(card.transmit(&[0, 0xd6, 0x8d, 3, 3, 0x13, 0, 0x62]), OK);
    data[3..6].copy_from_slice(&[0x13, 0, 0x62]);
    card.reset_port();
    assert_eq!(card.transmit(&select_usim), OK);
    assert_eq!(card.transmit(&read), DENIED);
    assert_eq!(card.transmit(&PIN), OK);
    assert_eq!(card.transmit(&read).strip_suffix(&OK), Some(&data[..]));
}

#[test]
fn plmn_and_5gs_tracking_area_records_reference_the_same_network_name() {
    let (mut card, select_usim) = ts48_card();
    assert_eq!(card.transmit(&select_usim), OK);
    assert!(select(&mut card, 0x6f38).ends_with(&OK));
    let ust = card.transmit(&[0, 0xb0, 0, 0, 17]);
    let ust = ust.strip_suffix(&OK).unwrap();
    assert_eq!(ust[5] & 0x30, 0x30); // 45 and 46
    assert_eq!(ust[16] & 1, 1); // 129
    let mut enable = PIN;
    enable[1] = 0x28;
    assert_eq!(card.transmit(&enable), OK);

    // A full UCS2 name, and two representations of the entire LAC/TAC range.
    // The last mandatory octet of each OPL record selects PNN record one.
    let full_name = [0x43, 5, 0x90, 0, b'H', 0, b'N'];
    let opl = [0x00, 0xf1, 0x10, 0, 0, 0xff, 0xfe, 1];
    let opl5g = [0x00, 0xf1, 0x10, 0, 0, 0, 0xff, 0xff, 0xfe, 1];
    for (fid, sfi, value) in [
        (0x6fc5, 0x19, full_name.as_slice()),
        (0x6fc6, 0x1a, opl.as_slice()),
        (0x4f08, 8, opl5g.as_slice()),
    ] {
        card.reset_port();
        assert_eq!(card.transmit(&select_usim), OK);
        if fid == 0x4f08 {
            assert!(select(&mut card, 0x5fc0).ends_with(&OK));
        }
        let fcp = select(&mut card, fid);
        let fields = file_control::fields(&fcp);
        assert_eq!(fields[&0x83], fid.to_be_bytes());
        if let Some(encoded) = fields.get(&0x88) {
            assert_eq!(*encoded, [sfi << 3]);
        } else {
            assert_eq!(fid & 31, u16::from(sfi));
        }
        let desc = fields[&0x82];
        assert_eq!(&desc[..3], [0x42, 0x21, 0]);
        let len = desc[3];
        assert!(desc[4] > 0 && usize::from(len) >= value.len());
        let read = [0, 0xb2, 1, (sfi << 3) | 4, len];
        let initial = card.transmit(&read);
        assert_eq!(initial.strip_suffix(&OK).unwrap().len(), usize::from(len));
        let mut update = vec![0, 0xdc, 1, 4, len];
        update.extend_from_slice(value);
        update.resize(5 + usize::from(len), 0xff);
        assert_eq!(card.transmit(&PIN), OK);
        assert_eq!(card.transmit(&update), DENIED);
        assert_eq!(card.transmit(&[0, 4, 0, 0]), DENIED);
        assert_eq!(card.transmit(ADM), OK);
        assert_eq!(card.transmit(&update), OK);
        assert_eq!(card.transmit(&[0, 4, 0, 0]), OK);
        card.reset_port();
        assert_eq!(card.transmit(&select_usim), OK);
        if fid == 0x4f08 {
            assert!(select(&mut card, 0x5fc0).ends_with(&OK));
        }
        assert!(select(&mut card, fid).ends_with(&[0x62, 0x83]));
        assert_eq!(card.transmit(&[0, 0x44, 0, 0]), DENIED);
        assert_eq!(card.transmit(ADM), OK);
        assert_eq!(card.transmit(&[0, 0x44, 0, 0]), OK);
        let updated = card.transmit(&read);
        assert_eq!(updated.strip_suffix(&OK), Some(&update[5..]));
        if fid != 0x6fc5 {
            let pnn_record = updated[value.len() - 1];
            card.reset_port();
            assert_eq!(card.transmit(&select_usim), OK);
            let pnn_response = select(&mut card, 0x6fc5);
            let pnn_len = file_control::fields(&pnn_response)[&0x82][3];
            let name = card.transmit(&[0, 0xb2, pnn_record, 4, pnn_len]);
            assert!(name.strip_suffix(&OK).unwrap().starts_with(&full_name));
        }
    }
}

#[test]
fn equivalent_home_networks_retain_priority_and_separate_selection_preferences() {
    // TS 31.102 §§4.2.6 and 4.2.84–86. The terminal interprets these files.
    let (mut card, app) = ts48_card();
    assert_eq!(card.transmit(&app), OK);
    let service_octets = card.transmit(&[0, 0xb0, 0x84, 8, 2]);
    let &[ninth, tenth] = service_octets.strip_suffix(&OK).unwrap() else {
        panic!("expected two service table octets");
    };
    assert_ne!(ninth & 0x40, 0); // UST 71
    assert_eq!(tenth & 3, 3); // UST 73 and 74

    let mut enable = PIN;
    enable[1] = 0x28;
    assert_eq!(card.transmit(&enable), OK);

    // 310-260 precedes 001-01. Remaining entries are unused.
    let fcp = select(&mut card, 0x6fd9);
    let fields = file_control::fields(&fcp);
    let size = usize::from(u16::from_be_bytes(fields[&0x80].try_into().unwrap()));
    assert!(size >= 6 && size.is_multiple_of(3));
    let mut networks = vec![0xff; size];
    networks[..6].copy_from_slice(&[0x13, 0, 0x62, 0x00, 0xf1, 0x10]);
    let files = [
        (0x6fd9, 0x9d, networks.as_slice()), // EHPLMN, SFI 1D
        (0x6fdb, 0, &[2][..]),               // Display all available EHPLMNs
        (0x6fdc, 0, &[1][..]),               // Allow home or last registered PLMN
        (0x6f31, 0x92, &[0x29][..]),         // HPPLMN, SFI 12
    ];
    for (fid, addressing, value) in files {
        card.reset_port();
        assert_eq!(card.transmit(&app), OK);
        let fcp = select(&mut card, fid);
        let fields = file_control::fields(&fcp);
        assert_eq!(fields[&0x83], fid.to_be_bytes());
        assert_eq!(fields[&0x82][0] & 7, 1);
        assert_eq!(
            usize::from(u16::from_be_bytes(fields[&0x80].try_into().unwrap())),
            value.len()
        );
        let len = u8::try_from(value.len()).unwrap();
        let read = [0, 0xb0, addressing, 0, len];
        let mut update = vec![0, 0xd6, addressing, 0, len];
        update.extend_from_slice(value);
        assert_eq!(card.transmit(&read), DENIED);
        assert_eq!(card.transmit(&PIN), OK);
        assert!(card.transmit(&read).ends_with(&OK));
        assert_eq!(card.transmit(&update), DENIED);
        assert_eq!(card.transmit(ADM), OK);
        assert_eq!(card.transmit(&update), OK);
    }
    card.reset_port();
    assert_eq!(card.transmit(&app), OK);
    assert_eq!(card.transmit(&PIN), OK);
    for (fid, addressing, value) in files {
        assert!(select(&mut card, fid).ends_with(&OK));
        let response = card.transmit(&[0, 0xb0, addressing, 0, value.len().try_into().unwrap()]);
        assert_eq!(response.strip_suffix(&OK), Some(value));
    }
}

#[test]
fn access_technology_selectors_enforce_user_and_operator_update_rules() {
    let (mut card, app) = ts48_card();
    assert_eq!(card.transmit(&app), OK);
    let response = card.transmit(&[0, 0xb0, 0x84, 0, 6]);
    let ust = response.strip_suffix(&OK).unwrap();
    assert_eq!(ust[2] & 8, 8); // UST 20
    assert_eq!(ust[5] & 6, 6); // UST 42 and 43
    let mut enable = PIN;
    enable[1] = 0x28;
    assert_eq!(card.transmit(&enable), OK);

    for (fid, sfi, minimum_slots) in [(0x6f60, 10, 8), (0x6f61, 17, 8), (0x6f62, 19, 1)] {
        card.reset_port();
        assert_eq!(card.transmit(&app), OK);
        let fcp = select(&mut card, fid);
        let fields = file_control::fields(&fcp);
        let size = usize::from(u16::from_be_bytes(fields[&0x80].try_into().unwrap()));
        assert_eq!(fields[&0x82][0] & 7, 1);
        assert!(size.is_multiple_of(5) && size / 5 >= minimum_slots);
        // Table 4.2.5.1: 310-260 WB-S1 only, then 001-01 NB-S1 only.
        let entries = [0x13, 0, 0x62, 0x60, 0, 0, 0xf1, 0x10, 0x50, 0];
        let value = &entries[..size.min(entries.len())];
        let len = u8::try_from(value.len()).unwrap();
        let read = [0, 0xb0, 0x80 | sfi, 0, len];
        let mut update = vec![0, 0xd6, 0x80 | sfi, 0, len];
        update.extend_from_slice(value);
        assert_eq!(card.transmit(&read), DENIED);
        assert_eq!(card.transmit(&update), DENIED);
        assert_eq!(card.transmit(&PIN), OK);
        assert!(card.transmit(&read).ends_with(&OK));
        if fid != 0x6f60 {
            assert_eq!(card.transmit(&update), DENIED);
            assert_eq!(card.transmit(ADM), OK);
        }
        assert_eq!(card.transmit(&update), OK);
        card.reset_port();
        assert_eq!(card.transmit(&app), OK);
        assert_eq!(card.transmit(&PIN), OK);
        assert!(select(&mut card, fid).ends_with(&OK));
        // Read the current EF by FID to cross-check the SFI used for UPDATE.
        assert_eq!(
            card.transmit(&[0, 0xb0, 0, 0, len]).strip_suffix(&OK),
            Some(value)
        );
    }
}
