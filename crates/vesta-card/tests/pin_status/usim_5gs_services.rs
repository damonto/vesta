//! TS 31.102 DF.5GS and V2X files on published TS.48 and derived orders.
use super::{card_with, file_control::fields, fixture_variant, lab_image, select_with_fcp};

const USIM: &[u8] = &[0xa0, 0, 0, 0, 0x87, 0x10, 2, 0xff, 0x49, 0xff, 5, 0x89];
const OK: [u8; 2] = [0x90, 0];
const DENIED: [u8; 2] = [0x69, 0x82];
const PIN: &[u8; 13] = b"\x00\x20\x00\x01\x080000\xff\xff\xff\xff";
const ADM: &[u8] = b"\x00\x20\x00\x0a\x0855555555";

// TS 31.102 §4.4.11.6: exercise the optional extended file layout using
// ordinary personalization commands on an installed TS.48 profile.
#[test]
fn extended_5gs_storage_preserves_both_access_contexts_and_counters() {
    let mut card = card_with(fixture_variant("2.1_NoBERTLV"));
    select_with_fcp(&mut card, 4, USIM);
    select_with_fcp(&mut card, 0, &[0x6f, 0x38]);
    let mut enable_pin = *PIN;
    enable_pin[1] = 0x28;
    assert_eq!(card.transmit(&enable_pin), OK);
    assert_eq!(card.transmit(PIN), OK);
    let ust = card.transmit(&[0, 0xb0, 0, 15, 2]);
    let &[service_123, high] = ust.strip_suffix(&OK).unwrap() else {
        panic!("missing service-table octets");
    };
    assert_ne!(service_123 & 4, 0);
    assert_eq!(high & 0x10, 0);
    assert_eq!(card.transmit(ADM), OK);
    assert_eq!(card.transmit(&[0, 0xd6, 0, 16, 1, high | 0x10]), OK);

    card.reset_port();
    select_with_fcp(&mut card, 4, USIM);
    assert_eq!(card.transmit(PIN), OK);
    assert_eq!(
        card.transmit(&[0, 0xb0, 0x84, 16, 1]),
        [high | 0x10, 0x90, 0]
    );
    select_with_fcp(&mut card, 0, &[0x5f, 0xc0]);
    let fcp = select_with_fcp(&mut card, 0, &[0x4f, 5]);
    assert_eq!(fields(&fcp)[&0x80], [0, 110]);
    // Annex E suggests FF throughout before the ME has stored a context.
    let blank = card.transmit(&[0, 0xb0, 0x85, 0, 110]);
    assert_eq!(blank.strip_suffix(&OK), Some(&[0xff; 110][..]));

    // Distinct synthetic values identify each field on readback.
    let mut contents = Vec::new();
    for (tag, fill) in [(0x80, 0x11), (0x81, 0x22), (0x82, 0xff)] {
        contents.extend([tag, 32]);
        contents.extend([fill; 32]);
    }
    contents.extend([0x83, 2, 0x12, 0x34, 0x84, 2, 0xff, 0xff]);
    let mut update = vec![0, 0xd6, 0x85, 0, 110];
    update.extend(&contents);
    assert_eq!(card.transmit(&update), OK);
    // Update only the UE parameter update counter. SOR retains its own value.
    assert_eq!(card.transmit(&[0, 0xd6, 0x85, 108, 2, 0, 7]), OK);
    contents[108..].copy_from_slice(&[0, 7]);
    card.reset_port();
    select_with_fcp(&mut card, 4, USIM);
    select_with_fcp(&mut card, 0, &[0x5f, 0xc0]);
    let read = [0, 0xb0, 0x85, 0, 110];
    assert_eq!(card.transmit(&read), DENIED);
    assert_eq!(card.transmit(PIN), OK);
    assert_eq!(
        card.transmit(&read).strip_suffix(&OK),
        Some(contents.as_slice())
    );
}

#[test]
fn ursp_orders_store_a_plmn_policy_with_pin_and_adm_access() {
    for variant in ["2.1_BERTLV_v2", "2.3_BERTLV"] {
        check_ursp_policy(card_with(fixture_variant(variant)));
    }
}

#[test]
#[ignore = "requires the DF.5GS template orders from prepare-lab.py"]
fn template_ursp_orders_enforce_administrative_access() {
    for order in ["VESTA-DF5GS-V2.der", "VESTA-DF5GS-V3.der"] {
        check_ursp_policy(card_with(lab_image(order)));
    }
}

fn check_ursp_policy(mut card: vesta_card::Card) {
    // TS 31.102 §4.4.11.12, TS 24.526 §5.2. One default rule for PLMN 001-01.
    let policy = [
        0x80, 18, 0x00, 0xf1, 0x10, 14, // object, PLMN and rule list length
        0, 12, 255, 0, 1, 1, // default rule, match-all traffic descriptor
        0, 6, 0, 4, 1, 0, 1, 0x20, // one route: non-seamless non-3GPP offload
    ];
    let read = [0x80, 0xcb, 0, 0x80, 1, 0x80, 0];
    let mut write = vec![0x80, 0xdb, 0, 0x80, policy.len().try_into().unwrap()];
    write.extend(policy);
    let select = [0, 0xa4, 0, 4, 2, 0x4f, 0x0b, 0];
    select_with_fcp(&mut card, 4, USIM);
    select_with_fcp(&mut card, 0, &[0x6f, 0x38]);
    let services = card.transmit(&[0, 0xb0, 0, 16, 1]);
    let &[byte] = services.strip_suffix(&OK).unwrap() else {
        panic!("missing seventeenth UST byte");
    };
    assert_ne!(byte & 8, 0);
    let mut enable = *PIN;
    enable[1] = 0x28;
    assert_eq!(card.transmit(&enable), OK);
    card.reset_port();
    select_with_fcp(&mut card, 4, USIM);
    select_with_fcp(&mut card, 0, &[0x5f, 0xc0]);
    let fcp = card.transmit(&select);
    let params = fields(&fcp);
    assert_eq!(params[&0x83], [0x4f, 0x0b]);
    assert_eq!(params[&0x82], [0x79, 0x21]);
    assert_eq!(card.transmit(&read), DENIED);
    assert_eq!(card.transmit(PIN), OK);
    assert_eq!(card.transmit(&write), DENIED);
    assert_eq!(card.transmit(&[0, 4, 0, 0]), DENIED);
    assert_eq!(card.transmit(ADM), OK);
    assert_eq!(card.transmit(&write), OK);
    assert_eq!(card.transmit(&[0, 4, 0, 0]), OK);
    card.reset_port();
    select_with_fcp(&mut card, 4, USIM);
    select_with_fcp(&mut card, 0, &[0x5f, 0xc0]);
    assert_eq!(card.transmit(&select).last_chunk(), Some(&[0x62, 0x83]));
    assert_eq!(card.transmit(&[0, 0x44, 0, 0]), DENIED);
    assert_eq!(card.transmit(ADM), OK);
    assert_eq!(card.transmit(&[0, 0x44, 0, 0]), OK);
    assert_eq!(card.transmit(PIN), OK);
    assert_eq!(card.transmit(&read), [&policy[..], &OK].concat());
}

#[test]
fn advertised_5gs_and_v2x_files_on_published_orders() {
    for (variant, ber_order) in [
        ("2.1_NoBERTLV", false),
        ("2.1_BERTLV_v2", true),
        ("2.3_NoBERTLV", false),
        ("2.3_BERTLV", true),
    ] {
        let mut card = card_with(fixture_variant(variant));
        select_with_fcp(&mut card, 4, USIM);
        select_with_fcp(&mut card, 0, &[0x6f, 0x38]);
        let ust = card.transmit(&[0, 0xb0, 0, 14, 3]);
        let ust = ust.strip_suffix(&OK).unwrap();
        assert_ne!(ust[0] & 0x40, 0); // 119: V2X
        assert_eq!(ust[1] & 0x7e, 0x6e); // 122–127, including ME calculation (125 absent)
        assert_eq!(ust[2] & 0x90, 0); // 133 absent; 136 absent: one record per NAS context
        let mut enable = *PIN;
        enable[1] = 0x28;
        assert_eq!(card.transmit(&enable), OK);
        for (sfi, length) in [
            (1u8, 20),
            (2, 20),
            (3, 57),
            (4, 57),
            (5, 110),
            (6, 4),
            (7, 118),
            (10, 4),
        ] {
            card.reset_port();
            select_with_fcp(&mut card, 4, USIM);
            select_with_fcp(&mut card, 0, &[0x5f, 0xc0]);
            let fcp = select_with_fcp(&mut card, 0, &[0x4f, sfi]);
            let params = fields(&fcp);
            assert_eq!(params[&0x83], [0x4f, sfi]);
            assert_eq!(params[&0x80], [0, length]);
            let is_record = matches!(sfi, 3 | 4);
            let read = if is_record {
                assert_eq!(params[&0x82], [0x42, 0x21, 0, length, 1]);
                [0, 0xb2, 1, (sfi << 3) | 4, length]
            } else {
                assert_eq!(params[&0x82], [0x41, 0x21]);
                [0, 0xb0, 0x80 | sfi, 0, length]
            };
            assert_eq!(card.transmit(&read), DENIED);
            assert_eq!(card.transmit(PIN), OK);
            let data = card.transmit(&read);
            let data = data.strip_suffix(&OK).unwrap();
            assert_eq!(data.len(), usize::from(length));
            let mut write = read.to_vec();
            write[1] = if is_record { 0xdc } else { 0xd6 };
            write.extend_from_slice(data);
            match sfi {
                // Separate the update statuses for 3GPP/non-3GPP access.
                1 | 2 => write[24] = sfi,
                // TS.48 leaves the ME calculation-info file unpersonalized.
                // §4.4.11.8 requires an A0 list, which may have zero length.
                7 => {
                    assert!(data.iter().all(|&byte| byte == 0xff), "{variant}");
                    write[5..7].copy_from_slice(&[0xa0, 0]);
                }
                6 => write[5..].copy_from_slice(&[3, 0, 0, 0]),
                10 => write[5..7].copy_from_slice(&[0x21, 0xf3]),
                _ => (),
            }
            if sfi >= 6 {
                assert_eq!(card.transmit(&write), DENIED);
                assert_eq!(card.transmit(ADM), OK);
            }
            assert_eq!(card.transmit(&write), OK);
            assert_eq!(card.transmit(&read).strip_suffix(&OK), Some(&write[5..]));
        }
        card.reset_port();
        select_with_fcp(&mut card, 4, USIM);
        select_with_fcp(&mut card, 0, &[0x5f, 0xc0]);
        assert_eq!(card.transmit(PIN), OK);
        for sfi in [1, 2] {
            assert_eq!(card.transmit(&[0, 0xb0, 0x80 | sfi, 19, 1]), [sfi, 0x90, 0]);
        }
        assert_eq!(card.transmit(&[0, 0xb0, 0x87, 0, 2]), [0xa0, 0, 0x90, 0]);
        // UST 119 points into DF.TELECOM/DF.V2X, outside ADF.USIM.
        card.reset_port();
        select_with_fcp(&mut card, 0, &[0x7f, 0x10]);
        select_with_fcp(&mut card, 0, &[0x5f, 0x3e]);
        select_with_fcp(&mut card, 0, &[0x4f, 1]);
        let read = [0, 0xb0, 0x81, 0, 2];
        assert_eq!(card.transmit(&read), DENIED);
        assert_eq!(card.transmit(PIN), OK);
        let initial = card.transmit(&read);
        assert_eq!(initial, [u8::from(ber_order), 0, 0x90, 0]);
        let update = [0, 0xd6, 0x81, 0, 2, 0, 0];
        assert_eq!(card.transmit(&update), DENIED);
        assert_eq!(card.transmit(ADM), OK);
        assert_eq!(card.transmit(&update), OK);
        assert_eq!(card.transmit(&read), [0, 0, 0x90, 0]);
    }
}

#[test]
#[ignore = "requires the personalized ME-calculation orders from prepare-lab.py"]
fn me_calculation_orders_supply_the_advertised_scheme_and_key() {
    // TS 31.102 §4.4.11.8 and the public TS 33.501 C.4.3.1 test vector.
    let public_key = [
        0x5a, 0x8d, 0x38, 0x86, 0x48, 0x20, 0x19, 0x7c, 0x33, 0x94, 0xb9, 0x26, 0x13, 0xb2, 0x0b,
        0x91, 0x63, 0x3c, 0xbd, 0x89, 0x71, 0x19, 0x27, 0x3b, 0xf8, 0xe4, 0xa6, 0xf4, 0xee, 0xc0,
        0xa6, 0x50,
    ];
    let mut second_usim = USIM.to_vec();
    *second_usim.last_mut().unwrap() = 0x8a;
    for (order, aid) in [
        ("VESTA-GBA.der", USIM),
        ("VESTA-MMS.der", USIM),
        ("VESTA-DF5GS-V2.der", USIM),
        ("VESTA-DF5GS-V3.der", USIM),
        ("VESTA-USIM33.der", USIM),
        ("VESTA-MULTIPLE-USIM.der", USIM),
        ("VESTA-MULTIPLE-USIM.der", &second_usim),
    ] {
        let mut card = card_with(lab_image(order));
        select_with_fcp(&mut card, 4, aid);
        let mut enable = *PIN;
        enable[1] = 0x28;
        assert_eq!(card.transmit(&enable), OK);
        card.reset_port();
        select_with_fcp(&mut card, 4, aid);
        assert_eq!(card.transmit(PIN), OK);
        select_with_fcp(&mut card, 0, &[0x6f, 0x38]);
        let ust = card.transmit(&[0, 0xb0, 0, 15, 1]);
        assert_eq!(ust.strip_suffix(&OK).unwrap()[0] & 0x18, 0x08, "{order}");
        if order == "VESTA-MULTIPLE-USIM.der" {
            select_with_fcp(&mut card, 0, &[0x5f, 0x3b]); // DF.GSM-ACCESS
            select_with_fcp(&mut card, 0, &[0x4f, 0x20]); // EF.Kc
            select_with_fcp(&mut card, 4, aid);
        }
        select_with_fcp(&mut card, 0, &[0x5f, 0xc0]);
        assert_eq!(card.transmit(&[0, 0xa4, 0, 4, 2, 0x4f, 9, 0]), [0x6a, 0x82]);
        let reply = card.transmit(&[0, 0xb0, 0x87, 0, 118]);
        let value = reply.strip_suffix(&OK).unwrap();
        assert_eq!(value.len(), 118, "{order}");
        assert_eq!(
            &value[..11],
            &[0xa0, 2, 1, 1, 0xa1, 37, 0x80, 1, 27, 0x81, 32]
        );
        assert_eq!(&value[11..43], &public_key);
        assert!(value[43..].iter().all(|&byte| byte == 0xff));
    }
}

#[test]
#[ignore = "requires the TS.48-derived USIM-calculation orders from prepare-lab.py"]
fn usim_calculation_orders_omit_the_me_calculation_file() {
    let lab = std::env::var_os("VESTA_TEST_LAB").unwrap();
    for order in [
        "VESTA-SUCI",
        "VESTA-SUCI-A",
        "VESTA-SUCI-B",
        "VESTA-SUCI-NAI",
        "VESTA-SUCI-REGISTRY",
    ] {
        let der =
            std::fs::read(std::path::Path::new(&lab).join(format!("smdpp-data/upp/{order}.der")))
                .unwrap();
        let image = vesta_profile::install(&der).unwrap();
        let aid = image
            .application_aids()
            .find(|a| vesta_profile::is_usim_aid(a))
            .unwrap()
            .to_vec();
        let mut card = card_with(image);
        select_with_fcp(&mut card, 4, &aid);
        let mut enable = *PIN;
        enable[1] = 0x28;
        assert_eq!(card.transmit(&enable), OK);
        card.reset_port();
        select_with_fcp(&mut card, 4, &aid);
        assert_eq!(card.transmit(PIN), OK);
        select_with_fcp(&mut card, 0, &[0x6f, 0x38]);
        let service = card.transmit(&[0, 0xb0, 0, 15, 1]);
        assert_eq!(service.strip_suffix(&OK).unwrap()[0] & 0x18, 0x18);
        select_with_fcp(&mut card, 0, &[0x5f, 0xc0]);
        assert_eq!(
            card.transmit(&[0, 0xa4, 0, 4, 2, 0x4f, 7, 0]),
            [0x6a, 0x82],
            "{order}"
        );
        assert_eq!(
            card.transmit(&[0, 0xb0, 0x87, 0, 2]),
            [0x6a, 0x82],
            "{order}"
        );
        select_with_fcp(&mut card, 0, &[0x4f, 10]);
        assert_eq!(card.transmit(&[0, 0xb0, 0, 0, 2]), [0xf0, 0xff, 0x90, 0]);
    }
}

#[test]
#[ignore = "requires the DF.5GS template orders from prepare-lab.py"]
fn nsc_record_counts_follow_service_136() {
    for (order, count, length) in [
        ("VESTA-DF5GS-V2.der", 1, 57),
        ("VESTA-DF5GS-V3.der", 2, 62),
        ("VESTA-USIM33.der", 2, 62),
    ] {
        let mut card = card_with(lab_image(order));
        select_with_fcp(&mut card, 4, USIM);
        select_with_fcp(&mut card, 0, &[0x6f, 0x38]);
        let table = card.transmit(&[0, 0xb0, 0, 16, 1]);
        let &[services] = table.strip_suffix(&OK).unwrap() else {
            panic!("missing UST byte 17 in {order}");
        };
        assert_eq!(services & 0x80 != 0, count == 2);
        assert_eq!(services & 2, 0);
        select_with_fcp(&mut card, 0, &[0x6f, 7]);
        let imsi = card.transmit(&[0, 0xb0, 0, 0, 9]);
        assert_eq!(imsi.strip_suffix(&OK).unwrap()[0], 8);
        select_with_fcp(&mut card, 0, &[0x5f, 0xc0]);
        assert_eq!(card.transmit(&[0, 0xa4, 0, 4, 2, 0x4f, 9, 0]), [0x6a, 0x82]);
        for fid in [3, 4] {
            let fcp = select_with_fcp(&mut card, 0, &[0x4f, fid]);
            assert_eq!(&fields(&fcp)[&0x82][2..], [0, length, count], "{order}");
            let last = card.transmit(&[0, 0xb2, count, 4, length]);
            assert_eq!(last.strip_suffix(&OK).unwrap().len(), usize::from(length));
            assert_eq!(
                card.transmit(&[0, 0xb2, count + 1, 4, length]),
                [0x6a, 0x83]
            );
        }
    }
}

#[test]
#[ignore = "requires the 5G NSWO registry order from prepare-lab.py"]
fn nswo_configuration_requires_pin_for_read_and_adm_for_changes() {
    let mut card = card_with(lab_image("VESTA-SUCI-REGISTRY.der"));
    select_with_fcp(&mut card, 4, USIM);
    let mut enable = *PIN;
    enable[1] = 0x28;
    assert_eq!(card.transmit(&enable), OK);
    card.reset_port();
    select_with_fcp(&mut card, 4, USIM);
    select_with_fcp(&mut card, 0, &[0x5f, 0xc0]);
    let fcp = select_with_fcp(&mut card, 0, &[0x4f, 0x11]);
    assert_eq!(fields(&fcp)[&0x88], [0x88]);
    let read = [0, 0xb0, 0x91, 0, 1];
    let write = [0, 0xd6, 0x91, 0, 1, 0];
    assert_eq!(card.transmit(&read), DENIED);
    assert_eq!(card.transmit(PIN), OK);
    assert_eq!(card.transmit(&read), [1, 0x90, 0]);
    assert_eq!(card.transmit(&write), DENIED);
    assert_eq!(card.transmit(&[0, 4, 0, 0]), DENIED);
    assert_eq!(card.transmit(ADM), OK);
    assert_eq!(card.transmit(&write), OK);
    assert_eq!(card.transmit(&[0, 4, 0, 0]), OK);
    assert_eq!(card.transmit(&[0, 0x44, 0, 0]), OK);
    card.reset_port();
    select_with_fcp(&mut card, 4, USIM);
    assert_eq!(card.transmit(PIN), OK);
    select_with_fcp(&mut card, 0, &[0x6f, 0x38]);
    let table = card.transmit(&[0, 0xb0, 0, 17, 1]);
    assert_ne!(table.strip_suffix(&OK).unwrap()[0] & 0x20, 0);
    select_with_fcp(&mut card, 0, &[0x5f, 0xc0]);
    assert_eq!(card.transmit(&read), [0, 0x90, 0]);
}

#[test]
#[ignore = "requires the DF.5GS v2 and v3 orders from prepare-lab.py"]
fn trusted_network_name_indication_requires_administrative_changes() {
    // TS 31.102 §4.4.11.13, UST 135. Both template revisions use SFI 12.
    for order in ["VESTA-DF5GS-V2.der", "VESTA-DF5GS-V3.der"] {
        let mut card = card_with(lab_image(order));
        select_with_fcp(&mut card, 4, USIM);
        let mut enable = *PIN;
        enable[1] = 0x28;
        assert_eq!(card.transmit(&enable), OK);
        card.reset_port();
        select_with_fcp(&mut card, 4, USIM);
        select_with_fcp(&mut card, 0, &[0x5f, 0xc0]);
        select_with_fcp(&mut card, 0, &[0x4f, 12]);
        let original = b"\x01\x80\x205G:mnc001.mcc001.3gppnetwork.org";
        let updated = b"\x01\x80\x205G:mnc002.mcc001.3gppnetwork.org";
        let read = [0, 0xb0, 0x8c, 0, original.len() as u8];
        let mut write = vec![0, 0xd6, 0x8c, 0, updated.len() as u8];
        write.extend_from_slice(updated);
        assert_eq!(card.transmit(&read), DENIED, "{order} READ");
        assert_eq!(card.transmit(PIN), OK);
        assert_eq!(card.transmit(&read).strip_suffix(&OK), Some(&original[..]));
        assert_eq!(card.transmit(&write), DENIED, "{order} UPDATE with PIN");
        assert_eq!(
            card.transmit(&[0, 4, 0, 0]),
            DENIED,
            "{order} DEACTIVATE with PIN"
        );
        assert_eq!(card.transmit(ADM), OK);
        assert_eq!(card.transmit(&write), OK);
        assert_eq!(card.transmit(&[0, 4, 0, 0]), OK);
        card.reset_port();
        select_with_fcp(&mut card, 4, USIM);
        assert_eq!(card.transmit(PIN), OK);
        select_with_fcp(&mut card, 0, &[0x6f, 0x38]);
        let table = card.transmit(&[0, 0xb0, 0, 16, 1]);
        assert_ne!(table.strip_suffix(&OK).unwrap()[0] & 0x40, 0);
        select_with_fcp(&mut card, 0, &[0x5f, 0xc0]);
        // A deactivated EF can return a SELECT warning; address ACTIVATE by FID.
        let activate = [0, 0x44, 0, 0, 2, 0x4f, 12];
        assert_eq!(
            card.transmit(&activate),
            DENIED,
            "{order} ACTIVATE with PIN"
        );
        assert_eq!(card.transmit(ADM), OK);
        assert_eq!(card.transmit(&activate), OK);
        assert_eq!(card.transmit(&read).strip_suffix(&OK), Some(&updated[..]));
    }
}

#[test]
#[ignore = "requires the three derived DF.5GS template orders"]
fn personalized_template_files_enforce_their_access_conditions() {
    for order in [
        "VESTA-DF5GS-V2.der",
        "VESTA-DF5GS-V3.der",
        "VESTA-USIM33.der",
    ] {
        let mut card = card_with(lab_image(order));
        select_with_fcp(&mut card, 4, USIM);
        let mut enable = *PIN;
        enable[1] = 0x28;
        assert_eq!(card.transmit(&enable), OK);
        for sfi in [1, 2, 3, 4, 5, 6, 7, 8, 10] {
            card.reset_port();
            select_with_fcp(&mut card, 4, USIM);
            select_with_fcp(&mut card, 0, &[0x5f, 0xc0]);
            let fcp = select_with_fcp(&mut card, 0, &[0x4f, sfi]);
            let read = if matches!(sfi, 3 | 4 | 8) {
                [0, 0xb2, 1, 4, fields(&fcp)[&0x82][3]]
            } else {
                [0, 0xb0, 0, 0, 1]
            };
            let initial = card.transmit(&read);
            if sfi == 8 {
                assert!(initial.ends_with(&OK), "{order} EF.OPL5G");
            } else {
                assert_eq!(initial, DENIED, "{order} SFI {sfi}");
            }
            assert_eq!(card.transmit(PIN), OK);
            let reply = card.transmit(&read);
            let mut write = read.to_vec();
            write[1] = if read[1] == 0xb2 { 0xdc } else { 0xd6 };
            write.extend_from_slice(reply.strip_suffix(&OK).unwrap());
            let expected = if sfi > 5 { DENIED } else { OK };
            assert_eq!(card.transmit(&write), expected, "{order} SFI {sfi}");
            assert_eq!(card.transmit(&[0, 4, 0, 0]), DENIED);
            assert_eq!(card.transmit(ADM), OK);
            assert_eq!(card.transmit(&write), OK);
            assert_eq!(card.transmit(&[0, 4, 0, 0]), OK);
            assert_eq!(card.transmit(&[0, 0x44, 0, 0]), OK);
        }
    }
}

#[test]
#[ignore = "requires the personalized USIM33 5GS settings order"]
fn edrx_satellite_search_and_snpn_settings_require_administrative_updates() {
    let mut card = card_with(lab_image("VESTA-USIM33-5GS-SETTINGS.der"));
    select_with_fcp(&mut card, 4, USIM);
    select_with_fcp(&mut card, 0, &[0x6f, 0x38]);
    let table = card.transmit(&[0, 0xb0, 0, 17, 2]);
    let &[octet18, octet19] = table.strip_suffix(&OK).unwrap() else {
        panic!("missing UST service bytes");
    };
    assert_eq!(octet18 & 0x90, 0x90); // eDRX (141), satellite search multiplier (144)
    assert_ne!(octet19 & 1, 0);
    let mut enable = *PIN;
    enable[1] = 0x28;
    assert_eq!(card.transmit(&enable), OK);
    // TS 24.008 table 10.5.5.32: NR cycles of 20.48, 10.24 and 40.96 s.
    check_setting(&mut card, 0x10, [3, 3], [[3, 2], [3, 4]]);
    check_setting(&mut card, 0x15, [2], [[1], [255]]);
    check_setting(&mut card, 0x16, [0], [[1], [0]]);
}

#[test]
#[ignore = "requires the personalized USIM33 CAG and SOR-CMCI order"]
fn cag_list_and_connected_mode_roaming_rules_follow_the_subscription() {
    let mut card = card_with(lab_image("VESTA-USIM33-CAG-SOR.der"));
    select_with_fcp(&mut card, 4, USIM);
    select_with_fcp(&mut card, 0, &[0x6f, 0x38]);
    let table = card.transmit(&[0, 0xb0, 0, 17, 1]);
    let &[flags] = table.strip_suffix(&OK).unwrap() else {
        panic!("missing eighteenth UST byte");
    };
    assert_eq!(flags & 3, 3);
    let mut enable = *PIN;
    enable[1] = 0x28;
    assert_eq!(card.transmit(&enable), OK);

    let cag = [
        0, 22, // length of both entries
        12, 0x00, 0xf1, 0x10, 3, 0, 0, 0, 16, 0, 0, 0, 32, // CAG-only HPLMN range
        8, 0x42, 0xf6, 0x18, 0, 1, 2, 3, 4, // one individual ID
    ];
    let mut extended_range = cag;
    extended_range[14] = 48;
    let mut next_id = extended_range;
    next_id[23] = 5;
    check_setting(&mut card, 0x0d, cag, [extended_range, next_id]);

    let rules = [0x80, 8, 0, 2, 15, 5, 0, 2, 0x21, 0xff];
    let mut video = rules;
    video[5] = 6;
    let mut two_minutes = video;
    two_minutes[8] = 0x22;
    check_setting(&mut card, 0x0e, rules, [video, two_minutes]);
}

fn check_setting<const N: usize>(
    card: &mut vesta_card::Card,
    sfi: u8,
    initial: [u8; N],
    values: [[u8; N]; 2],
) {
    card.reset_port();
    select_with_fcp(card, 4, USIM);
    select_with_fcp(card, 0, &[0x5f, 0xc0]);
    let fcp = select_with_fcp(card, 0, &[0x4f, sfi]);
    let attrs = fields(&fcp);
    assert_eq!(attrs[&0x82], [0x41, 0x21]);
    let len = u8::try_from(initial.len()).unwrap();
    assert_eq!(attrs[&0x80], [0, len]);
    assert_eq!(
        super::effective_sfi(0x4f00 | u16::from(sfi), attrs.get(&0x88).copied()),
        Some(sfi)
    );
    let read = [0, 0xb0, 0x80 | sfi, 0, len];
    assert_eq!(card.transmit(&read), DENIED);
    assert_eq!(card.transmit(PIN), OK);
    assert_eq!(
        card.transmit(&read).strip_suffix(&OK),
        Some(initial.as_slice())
    );
    let mut update = vec![0, 0xd6, 0x80 | sfi, 0, len];
    update.extend_from_slice(&values[0]);
    assert_eq!(card.transmit(&update), DENIED);
    assert_eq!(card.transmit(&[0, 4, 0, 0]), DENIED);
    assert_eq!(card.transmit(ADM), OK);
    for value in &values {
        update[5..].copy_from_slice(value);
        assert_eq!(card.transmit(&update), OK);
        assert_eq!(
            card.transmit(&read).strip_suffix(&OK),
            Some(value.as_slice())
        );
    }
    assert_eq!(card.transmit(&[0, 4, 0, 0]), OK);
    card.reset_port();
    select_with_fcp(card, 4, USIM);
    select_with_fcp(card, 0, &[0x5f, 0xc0]);
    let activate = [0, 0x44, 0, 0, 2, 0x4f, sfi];
    assert_eq!(card.transmit(&activate), DENIED);
    assert_eq!(card.transmit(ADM), OK);
    assert_eq!(card.transmit(&activate), OK);
    assert_eq!(card.transmit(&read), DENIED);
    assert_eq!(card.transmit(PIN), OK);
    assert_eq!(
        card.transmit(&read).strip_suffix(&OK),
        Some(values[1].as_slice())
    );
}

#[test]
#[ignore = "requires the personalized disaster roaming order"]
fn disaster_roaming_records_policy_and_wait_ranges_across_reset() {
    let mut card = card_with(lab_image("VESTA-USIM33-DRI.der"));
    select_with_fcp(&mut card, 4, USIM);
    select_with_fcp(&mut card, 0, &[0x6f, 0x38]);
    let ust = card.transmit(&[0, 0xb0, 0, 17, 1]);
    assert_eq!(ust.last_chunk(), Some(&OK));
    assert_ne!(ust[0] & 8, 0); // UST 140
    let mut enable = *PIN;
    enable[1] = 0x28;
    assert_eq!(card.transmit(&enable), OK);
    card.reset_port();
    select_with_fcp(&mut card, 4, USIM);
    select_with_fcp(&mut card, 0, &[0x5f, 0xc0]);
    let fcp = select_with_fcp(&mut card, 0, &[0x4f, 0x0f]);
    let attrs = fields(&fcp);
    assert_eq!(attrs[&0x82], [0x41, 0x21]);
    assert_eq!(attrs[&0x80], [0, 15]);
    assert_eq!(
        super::effective_sfi(0x4f0f, attrs.get(&0x88).copied()),
        Some(15)
    );
    let read = [0, 0xb0, 0x8f, 0, 15];
    assert_eq!(card.transmit(&read), DENIED);
    assert_eq!(card.transmit(PIN), OK);
    let policy = [
        1, 0xf0, 1, 5, 0x21, 0x23, 0, // enabled, all parameters present
        0x80, 6, 0x00, 0xf1, 0x10, 0x42, 0xf6, 0x18, // HPLMN list in priority order
    ];
    assert_eq!(
        card.transmit(&read).strip_suffix(&OK),
        Some(policy.as_slice())
    );
    // Disable roaming and mark the optional parameters absent, padding their slots with FF.
    let mut empty = [0xff; 15];
    empty[0] = 0;
    let mut update = vec![0, 0xd6, 0x8f, 0, 15];
    update.extend(empty);
    assert_eq!(card.transmit(&update), DENIED);
    assert_eq!(card.transmit(&[0, 4, 0, 0]), DENIED);
    assert_eq!(card.transmit(ADM), OK);
    assert_eq!(card.transmit(&update), OK);
    assert_eq!(card.transmit(&[0, 4, 0, 0]), OK);
    card.reset_port();
    select_with_fcp(&mut card, 4, USIM);
    select_with_fcp(&mut card, 0, &[0x5f, 0xc0]);
    let activate = [0, 0x44, 0, 0, 2, 0x4f, 0x0f];
    assert_eq!(card.transmit(&activate), DENIED);
    assert_eq!(card.transmit(ADM), OK);
    assert_eq!(card.transmit(&activate), OK);
    assert_eq!(card.transmit(&read), DENIED);
    assert_eq!(card.transmit(PIN), OK);
    assert_eq!(
        card.transmit(&read).strip_suffix(&OK),
        Some(empty.as_slice())
    );
}
