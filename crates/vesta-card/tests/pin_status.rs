//! Use the ordered PIN references personalized in the GSMA TS.48 fixture.
#[path = "common/ber_config.rs"]
mod ber_config;
#[path = "common/file_control.rs"]
mod file_control;
use std::{path::Path, process::Command};
use vesta_card::{Card, CardProfile};

fn select_with_fcp(card: &mut Card, p1: u8, selector: &[u8]) -> Vec<u8> {
    let mut cmd = vec![0, 0xa4, p1, 4, selector.len() as u8];
    cmd.extend(selector);
    cmd.push(0);
    let reply = card.transmit(&cmd);
    assert_eq!(&reply[reply.len() - 2..], [0x90, 0]);
    assert_eq!(reply[0], 0x62);
    reply
}

fn status_fcp(card: &mut Card, cla: u8) -> Vec<u8> {
    let correction = card.transmit(&[cla, 0xf2, 0, 0, 0]);
    let &[0x6c, len] = correction.as_slice() else {
        panic!("expected STATUS length correction, received {correction:02x?}");
    };
    card.transmit(&[cla, 0xf2, 0, 0, len])
}

fn fixture() -> vesta_profile::InstalledProfile {
    fixture_variant("2.1_NoBERTLV")
}
fn fixture_variant(version: &str) -> vesta_profile::InstalledProfile {
    vesta_profile::install(&fixture_bytes(version)).unwrap()
}

fn fixture_bytes(version: &str) -> Vec<u8> {
    let archive = Path::new(
        "../vesta-testkit/fixtures/standards/GSMA_TS48_eSIM_GTP_Profile_Package-v2.0.zip",
    );
    let fixture = Command::new("unzip")
        .arg("-p")
        .arg(archive)
        .arg(format!("TS48 V2 eSIM_GTP_SAIP{version}.rename2der"))
        .output()
        .unwrap();
    assert!(fixture.status.success());
    fixture.stdout
}

fn card_with(image: vesta_profile::InstalledProfile) -> Card {
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.add_profile(CardProfile {
        details: Default::default(),
        image: image.into(),
        isdp_aid: vesta_card::FIRST_ISDP_AID.to_vec(),
        class: 0,
        name: Some("TS.48".into()),
        provider: Some(String::new()),
        nickname: String::new(),
        enabled: true,
    })
    .unwrap();
    card.power_on();
    card
}

fn add_classic_df(image: &mut vesta_profile::InstalledProfile, low_fid: u8) {
    // A shareable DF with an unconditional TERMINATE DF access rule.
    let fcp = [
        0x82, 2, 0x78, 0x21, 0x83, 2, 0x7f, low_fid, 0x8a, 1, 5, 0xab, 5, 0x80, 1, 0x20, 0x90, 0,
        0x81, 2, 0, 0, 0xc6, 6, 0x90, 1, 0, 0x83, 1, 1,
    ];
    image
        .create_file(&[], &fcp, 128, |_| false, |_, _| true)
        .unwrap();
}

#[test]
fn classic_reads_return_available_length_for_zero_p3() {
    let mut image = fixture();
    add_classic_df(&mut image, 0x20);
    let mut card = card_with(image);
    card.set_factory_env_classes(Some(b"TA-HA")).unwrap();
    // Profile EF.ICCID, platform EF.ENV-CLASSES and record 1 of EF.DIR.
    for (fid, ins, p1, p2) in [(0xe2, 0xb0, 0, 2), (7, 0xb0, 0, 1), (0, 0xb2, 1, 4)] {
        assert_eq!(card.transmit(&[0xa0, 0xa4, 0, 0, 2, 0x2f, fid]), [0x9f, 15]);
        let status = card.transmit(&[0xa0, 0xc0, 0, 0, 15]);
        let len = if ins == 0xb2 {
            status[14]
        } else {
            status[3] - p2
        };
        let expected = card.transmit(&[0xa0, ins, p1, p2, len]);
        assert_eq!(expected.len(), usize::from(len) + 2);
        assert!(expected.ends_with(&[0x90, 0]));
        assert_eq!(card.transmit(&[0xa0, ins, p1, p2, len + 1]), [0x67, 0]);
        assert_eq!(card.transmit(&[0xa0, ins, p1, p2, 0]), [0x9f, len]);
        assert_eq!(card.transmit(&[0xa0, 0xc0, 0, 0, len]), expected);
    }
}

#[test]
fn classic_status_observes_directory_termination_on_another_channel() {
    let mut image = fixture();
    add_classic_df(&mut image, 0x20);
    add_classic_df(&mut image, 0x79);
    let mut card = card_with(image);
    let status = [0xa0, 0xf2, 0, 0, 22];
    assert_eq!(
        card.transmit(&[0xa0, 0xa4, 0, 0, 2, 0x7f, 0x79]),
        [0x9f, 22]
    );
    let selected = card.transmit(&[0xa0, 0xc0, 0, 0, 22]);
    assert_eq!(&selected[4..6], [0x7f, 0x79]);
    // TS.48 disables CHV1. The other bits advertise 1.8 V and clock stop.
    assert_eq!(selected[13], 0xb1);
    assert_eq!(card.transmit(&status), selected);
    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    assert_eq!(card.transmit(&[1, 0xa4, 0, 12, 2, 0x7f, 0x79]), [0x90, 0]);
    assert_eq!(card.transmit(&[1, 0xe6, 0, 0]), [0x90, 0]);
    assert_eq!(card.transmit(&status), [0x98, 0x10]);
    assert_eq!(card.transmit(&[0xa0, 0xfa, 0, 0, 0]), [0x90, 0]);
    assert_eq!(card.transmit(&[0xa0, 0xfa, 0, 1, 0]), [0x6b, 0]);
    assert_eq!(card.transmit(&status), [0x98, 0x10]);
    assert_eq!(card.transmit(&[0xa0, 0xa4, 0, 0, 2, 0x3f, 0]), [0x9f, 22]);
    assert_eq!(&card.transmit(&status)[4..6], [0x3f, 0]);
}

#[test]
fn endpoint_discovery_returns_the_iccid_and_preserves_the_selected_ef() {
    let image = fixture();
    let mut expected = vec![0x73, 12, 0x81, 10];
    expected.extend_from_slice(image.content(&[], 0x2fe2).unwrap());
    expected.extend_from_slice(&[0x90, 0]);
    let mut card = card_with(image);
    select_with_fcp(&mut card, 0, &[0x2f, 0xe2]);
    let read = [0, 0xb0, 0, 0, 10];
    let iccid = card.transmit(&read);
    assert_eq!(card.transmit(&[0, 0x73, 0, 0xa0, 0]), [0x6c, 14]);
    assert_eq!(card.transmit(&[0, 0x73, 0xf0, 0xbf, 14]), expected);
    assert_eq!(card.transmit(&read), iccid);
    card.set_transport(vesta_card::ApduTransport::T1 {
        ifsc: 32,
        ifsd: 32,
        nad: 0,
    });
    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    assert_eq!(card.transmit(&[1, 0x73, 0, 0xa0, 0]), expected);
    assert_eq!(card.transmit(&[1, 0x73, 0, 0xa0, 1]), [0x6c, 14]);
    assert_eq!(card.transmit(&[1, 0x73, 0, 0xa0]), [0x67, 0]);
    assert_eq!(card.transmit(&[1, 0x73, 0, 0, 14]), [0x6a, 0x86]);
    assert_eq!(card.transmit(&read), iccid);
}

#[test]
fn transact_data_requires_an_active_connection_for_all_four_session_numbers() {
    let mut card = card_with(fixture());
    for protocol in [
        vesta_card::ApduTransport::T0,
        vesta_card::ApduTransport::T1 {
            ifsc: 32,
            ifsd: 32,
            nad: 0,
        },
    ] {
        card.set_transport(protocol);
        for session in [0, 0x40, 0x80, 0xc0] {
            assert_eq!(card.transmit(&[0, 0x75, session, 0, 0]), [0x98, 0x63]);
            assert_eq!(card.transmit(&[0, 0x75, session | 1, 0, 0]), [0x98, 0x63]);
            assert_eq!(card.transmit(&[0, 0x75, session | 2, 0]), [0x98, 0x63]);
            assert_eq!(
                card.transmit(&[0, 0x75, session | 4, 1, 3, 0x80, 1, 0]),
                [0x98, 0x63]
            );
        }
        assert_eq!(card.transmit(&[0, 0x75, 0, 1, 0]), [0x6a, 0x86]);
        assert_eq!(card.transmit(&[0, 0x75, 4, 0, 0]), [0x67, 0]);
        assert_eq!(card.transmit(&[0, 0x75, 4, 0, 3, 0x81, 1, 0]), [0x6a, 0x80]);
    }
    card.set_transport(vesta_card::ApduTransport::T0);
    assert_eq!(card.transmit(&[0, 0x75, 2, 0, 0]), [0x98, 0x63]);
}

#[test]
fn installer_and_terminal_report_the_same_factory_environment() {
    use vesta_profile::FileControl;

    let mut card = card_with(fixture());
    card.set_factory_env_classes(Some(b"TA-HA")).unwrap();
    let control = card.personalization_file_control();
    let tree = card.profiles()[0].image.file_tree();
    let mf = control.fcp(tree, &[], None).unwrap();
    let iccid = control.fcp(tree, &[], Some(0x2fe2)).unwrap();
    assert!(mf.windows(3).any(|v| v == [0x88, 1, 9]));
    assert!(!iccid.windows(3).any(|v| v == [0x88, 1, 9]));
    for (selector, expected) in [([0x3f, 0], mf), ([0x2f, 0xe2], iccid)] {
        let reply = select_with_fcp(&mut card, 0, &selector);
        assert_eq!(&reply[..reply.len() - 2], expected);
    }
}

#[test]
fn retry_queries_distinguish_t0_p3_from_t1_le() {
    let mut card = card_with(fixture());
    for (ins, remaining) in [(0x20, 0xc3), (0x2c, 0xca)] {
        card.set_transport(vesta_card::ApduTransport::T0);
        assert_eq!(card.transmit(&[0, ins, 0, 1, 0]), [0x63, remaining]);
        assert_eq!(card.transmit(&[0, ins, 0, 1, 1]), [0x67, 0]);
        card.set_transport(vesta_card::ApduTransport::T1 {
            ifsc: 32,
            ifsd: 32,
            nad: 0,
        });
        assert_eq!(card.transmit(&[0, ins, 0, 1, 0]), [0x67, 0]);
        assert_eq!(card.transmit(&[0, ins, 0, 1]), [0x63, remaining]);
    }
}

#[test]
fn select_reports_enabled_pin_bits_in_personalized_order() {
    let mut card = card_with(fixture());
    // MF lists disabled global PIN1 and enabled ADM1.
    let mf = select_with_fcp(&mut card, 0, &[0x3f, 0]);
    let expected = [0xc6, 9, 0x90, 1, 0x40, 0x83, 1, 1, 0x83, 1, 10];
    assert!(mf.windows(expected.len()).any(|v| v == expected));
    let aid = [0xa0, 0, 0, 0, 0x87, 0x10, 2, 0xff, 0x49, 0xff, 5, 0x89];
    let usim = select_with_fcp(&mut card, 4, &aid);
    let mut expected = [
        0xc6, 12, 0x90, 1, 0xa0, 0x83, 1, 0x81, 0x83, 1, 1, 0x83, 1, 10,
    ];
    assert!(usim.windows(expected.len()).any(|v| v == expected));
    let enable = [
        0, 0x28, 0, 1, 8, b'0', b'0', b'0', b'0', 0xff, 0xff, 0xff, 0xff,
    ];
    assert_eq!(card.transmit(&enable), [0x90, 0]);
    card.power_on();
    expected[4] = 0xe0;
    let usim = select_with_fcp(&mut card, 4, &aid);
    assert!(usim.windows(expected.len()).any(|v| v == expected));
}

fn directory_profile(c6: &[u8], remove_telecom_pin: bool) -> Vec<u8> {
    with_generic_directory(&vesta_card::der::wrap(0xc6, c6), remove_telecom_pin)
}

// Add a non-application DF with its own PIN list or a link to another DF.
fn with_generic_directory(attributes: &[u8], remove_telecom_pin: bool) -> Vec<u8> {
    use vesta_card::der::{take, wrap};
    let bytes = fixture_bytes("2.1_NoBERTLV");
    let mut input = bytes.as_slice();
    let mut profile = Vec::new();
    while !input.is_empty() {
        let pe = take(&mut input).unwrap();
        // TS.48 PE 3 defines PIN2 in DF.TELECOM.
        if remove_telecom_pin
            && pe.tag == 0xa2
            && pe.value.starts_with(&[0xa0, 5, 0x80, 0, 0x81, 1, 3])
        {
            continue;
        }
        if pe.tag == 0xaa {
            let mut fcp = vec![
                0x82, 2, 0x78, 0x21, 0x83, 2, 0x7f, 0x70, 0x8b, 3, 0x2f, 6, 1,
            ];
            fcp.extend_from_slice(attributes);
            let mut commands = vec![0x80, 0];
            commands.extend(wrap(0x62, &fcp));
            let mut gfm = vec![0xa0, 5, 0x80, 0, 0x81, 1, 42];
            gfm.extend(wrap(0xa1, &wrap(0x30, &commands)));
            profile.extend(wrap(0xa1, &gfm));
        }
        profile.extend(pe.raw);
    }
    profile
}

#[test]
fn legacy_encoded_pin_template_uses_live_status_and_checks_key_references() {
    let encoded = [0x90, 1, 0x80, 0x83, 1, 1];
    let mut card = card_with(vesta_profile::install(&directory_profile(&encoded, false)).unwrap());
    let selected = select_with_fcp(&mut card, 0, &[0x7f, 0x70]);
    // PIN1 is disabled despite the bitmap in the package.
    assert_eq!(
        file_control::fields(&selected)[&0xc6],
        [0x90, 1, 0, 0x83, 1, 1]
    );
    let mut invalid = encoded;
    invalid[2] = 1; // unused status bit
    assert!(matches!(
        vesta_profile::install(&directory_profile(&invalid, false)),
        Err(vesta_profile::Error::Encoding)
    ));
    let mut missing = encoded;
    missing[5] = 0x81;
    let image = vesta_profile::install(&directory_profile(&missing, false)).unwrap();
    let error = Card::validate_pin_personalization(&image).unwrap_err();
    assert_eq!((error.status, error.identification), (11, Some(42)));
}

#[test]
fn a_telecom_alias_is_not_an_independent_copy_of_the_usim_pin_list() {
    let package = with_generic_directory(&[0xc7, 2, 0x7f, 0x10], true);
    let image = vesta_profile::install(&package).unwrap();
    let telecom = image.directory_id(&[0x7f, 0x10]).unwrap();
    assert_eq!(image.directory_id(&[0x7f, 0x70]), Some(telecom));
    let error = Card::validate_pin_personalization(&image).unwrap_err();
    assert_eq!((error.status, error.identification), (11, Some(7)));
}

#[test]
fn legacy_copied_pin_list_never_grants_usim_pin2_outside_its_scope() {
    let mut bytes = directory_profile(&[0x81, 1, 10], true);
    let image = vesta_profile::install(&bytes).unwrap();
    let mut card = card_with(image);
    let aid = [0xa0, 0, 0, 0, 0x87, 0x10, 2, 0xff, 0x49, 0xff, 5, 0x89];
    let usim = select_with_fcp(&mut card, 4, &aid);
    assert_eq!(file_control::fields(&usim)[&0xc6][3..6], [0x83, 1, 0x81]);
    assert_eq!(card.transmit(&[0, 0x20, 0, 0x81]), [0x63, 0xc3]);
    for path in [[0x7f, 0x10], [0x7f, 0x70]] {
        let selected = select_with_fcp(&mut card, 8, &path);
        assert_eq!(
            file_control::fields(&selected)[&0xc6],
            [0x90, 1, 0x40, 0x83, 1, 1, 0x83, 1, 10]
        );
        assert_eq!(card.transmit(&[0, 0x20, 0, 0x81]), [0x6a, 0x88]);
    }
    // A single orphan, or an unpaired reference, still causes status 11.
    for (refs, remove, source) in [([0x81, 1, 10], false, 42), ([0x82, 1, 10], true, 7)] {
        let image = vesta_profile::install(&directory_profile(&refs, remove)).unwrap();
        let error = Card::validate_pin_personalization(&image).unwrap_err();
        assert_eq!((error.status, error.identification), (11, Some(source)));
    }
    // A missing local definition stays an error for v3.
    assert_eq!(&bytes[3..6], &[0x80, 1, 2]);
    bytes[5] = 3;
    let strict = vesta_profile::install(&bytes).unwrap();
    let error = Card::validate_pin_personalization(&strict).unwrap_err();
    assert_eq!((error.status, error.identification), (11, Some(7)));
}

#[test]
fn linked_pin_reference_shares_one_counter_and_rejects_dangling_paths() {
    let usim = [0xa0, 0, 0, 0, 0x87, 0x10, 2, 0xff, 0x49, 0xff, 5, 0x89];
    let mut isim = usim;
    isim[6] = 4;
    let mut image = fixture();
    let record = image
        .provisioning
        .iter_mut()
        .find(|p| p.tag == 0xa2 && p.scope == isim)
        .unwrap();
    // CHOICE filePath references the USIM ADF by its temporary FID.
    record.encoded_fields = vec![0xa1, 4, 0x81, 2, 0x7f, 0xd0];
    let mut invalid = fixture();
    let bad = invalid
        .provisioning
        .iter_mut()
        .find(|p| p.tag == 0xa2 && p.scope == isim)
        .unwrap();
    bad.encoded_fields = vec![0xa1, 4, 0x81, 2, 0x7f, 0xde];
    let identification = bad.identification;
    let offset = Some(bad.personalization_offset());
    assert_eq!(
        Card::validate_pin_personalization(&invalid),
        Err(vesta_profile::PeStatus {
            offset,
            additional_information: None,
            status: 3,
            identification: Some(identification)
        })
    );
    let mut missing = fixture();
    let usim_directory = missing.adf(&usim).unwrap().identification;
    let offset = Some(missing.adf(&usim).unwrap().personalization_offset());
    missing
        .provisioning
        .retain(|pe| pe.tag != 0xa2 || pe.scope != usim);
    assert_eq!(
        Card::validate_pin_personalization(&missing),
        Err(vesta_profile::PeStatus {
            offset,
            additional_information: None,
            status: 11,
            identification: Some(usim_directory)
        })
    );
    let mut card = card_with(image);
    select_with_fcp(&mut card, 4, &usim);
    assert_eq!(
        card.transmit(&[0, 0x20, 0, 0x81, 8, 0x39, 0x39, 0x39, 0x38, 255, 255, 255, 255]),
        [0x63, 0xc2]
    );
    select_with_fcp(&mut card, 4, &isim);
    assert_eq!(card.transmit(&[0, 0x20, 0, 0x81]), [0x63, 0xc2]);
    assert_eq!(
        card.transmit(&[0, 0x20, 0, 0x81, 8, 0x39, 0x39, 0x39, 0x39, 255, 255, 255, 255]),
        [0x90, 0]
    );
    select_with_fcp(&mut card, 4, &usim);
    assert_eq!(card.transmit(&[0, 0x20, 0, 0x81]), [0x63, 0xc3]);
}

#[test]
fn t0_collects_a_status_only_response_once_without_repeating_pin_verification() {
    let mut card = card_with(fixture());
    card.set_transport(vesta_card::ApduTransport::T0);
    assert_eq!(card.transmit(&[0, 0xa4, 0, 0x0c, 2, 0x7f, 0x10]), [0x90, 0]);
    let wrong = [
        0, 0x20, 0, 0x81, 8, b'0', b'0', b'0', b'0', 255, 255, 255, 255,
    ];
    let get_response = [0, 0xc0, 0, 0, 0];
    assert_eq!(card.transmit(&wrong), [0x63, 0xc2]);
    assert_eq!(card.transmit(&get_response), [0x63, 0xc2]);
    assert_eq!(card.transmit(&get_response), [0x6f, 0]);
    assert_eq!(card.transmit(&wrong), [0x63, 0xc1]);
    assert_eq!(card.transmit(&[1, 0xc0, 0, 0, 0]), [0x68, 0x81]);
    assert_eq!(card.transmit(&get_response), [0x6f, 0]);
    assert_eq!(card.transmit(&[0, 0x20, 0, 0x81, 0]), [0x63, 0xc1]);
}

#[test]
fn telecom_local_pin_is_inherited_by_phonebook_and_independent_of_usim() {
    let mut card = card_with(fixture());
    let query = [0, 0x20, 0, 0x81];
    let wrong = [
        0, 0x20, 0, 0x81, 8, b'0', b'0', b'0', b'0', 255, 255, 255, 255,
    ];
    let usim = [0xa0, 0, 0, 0, 0x87, 0x10, 2, 0xff, 0x49, 0xff, 5, 0x89];
    select_with_fcp(&mut card, 0, &[0x7f, 0x10]);
    assert_eq!(card.transmit(&wrong), [0x63, 0xc2]);
    select_with_fcp(&mut card, 0, &[0x5f, 0x3a]);
    assert_eq!(card.transmit(&query), [0x63, 0xc2]);
    select_with_fcp(&mut card, 4, &usim);
    assert_eq!(card.transmit(&query), [0x63, 0xc3]);
    select_with_fcp(&mut card, 8, &[0x7f, 0x10, 0x5f, 0x3a]);
    assert_eq!(card.transmit(&query), [0x63, 0xc2]);
}

#[test]
fn administrative_reference_accepts_an_eight_byte_binary_replacement() {
    let mut card = card_with(fixture());
    let mut change = vec![0, 0x24, 0, 10, 16];
    change.extend([b'5'; 8]);
    let new = [0, 0x80, 0x81, 0xff, 0xff, 0x12, 0x33, 0x74];
    change.extend(new);
    assert_eq!(card.transmit(&change), [0x90, 0]);
    card.power_on();
    let mut verify = vec![0, 0x20, 0, 10, 8];
    verify.extend(new);
    assert_eq!(card.transmit(&verify), [0x90, 0]);
}

#[test]
fn gfm_link_shares_updated_record_and_status_preserves_current_ef() {
    let mut card = card_with(fixture());
    select_with_fcp(&mut card, 8, &[0x7f, 0x10, 0x5f, 0x3a, 0x4f, 0x3a]);
    // TS 102 221 §8.4.1 permits sibling DFs, while an EF in the parent DF
    // needs an explicit path or a change of directory.
    assert_eq!(
        card.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, 0x3a]),
        [0x6a, 0x82]
    );
    assert_eq!(card.transmit(&[0, 0xb2, 0, 2, 0]), [0x6c, 28]);
    let read = [0, 0xb2, 0, 2, 28];
    let first = card.transmit(&read);
    assert_eq!(&first[first.len() - 2..], [0x90, 0]);
    let status = status_fcp(&mut card, 0x80);
    assert!(status.windows(4).any(|v| v == [0x83, 2, 0x5f, 0x3a]));
    assert_eq!(
        card.transmit(&[0, 0xa4, 8, 12, 2, 0xde, 0xad]),
        [0x6a, 0x82]
    );
    assert_eq!(card.transmit(&[0, 0xb2, 0, 4, 28]), first);
    let len = first.len() - 2;
    let mut update = vec![0, 0xdc, 1, 4, len as u8];
    update.extend_from_slice(&first[..len]);
    update[5] = b'V';
    assert_eq!(card.transmit(&update), [0x90, 0]);
    select_with_fcp(&mut card, 8, &[0x7f, 0x10, 0x6f, 0x3a]);
    let reply = card.transmit(&[0, 0xb2, 1, 4, 28]);
    assert_eq!(&reply[..len], &update[5..]);
}

#[test]
fn installer_ber_fcp_reports_only_the_space_left_after_reserving_the_package() {
    use vesta_profile::{ber_file::ResizeMode, FileControl};

    let mut image = fixture_variant("2.3_BERTLV");
    let parent = [0x7f, 0x10, 0x5f, 0x3e];
    image
        .resize_file(
            &parent,
            &[0x83, 2, 0x4f, 2, 0x80, 2, 0, 16, 0xa5, 4, 0x86, 2, 1, 0],
            256,
            ResizeMode::RejectIfTooSmall,
        )
        .unwrap();
    let tree = image.file_tree();
    let control = Card::new(vesta_card::Eid::EXAMPLE).personalization_file_control();
    for (budget, expected) in [(0, 16), (8, 24), (1024, 256)] {
        let fcp = control
            .with_growth_limit(tree.file_growth() + budget)
            .fcp(tree, &parent, Some(0x4f02))
            .unwrap();
        let capacity = u16::to_be_bytes(expected);
        assert!(fcp
            .windows(4)
            .any(|v| v == [0x83, 2, capacity[0], capacity[1]]));
    }
}

#[test]
fn applet_fcp_tracks_ber_object_reservations_without_interrupting_the_writer() {
    let mut upp = fixture_bytes("2.3_BERTLV");
    let end = upp.split_off(upp.len() - 9);
    upp.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/file-view.der"
    ));
    upp.extend(end);
    let mut card = card_with(vesta_profile::install(&upp).unwrap());
    card.set_transport(vesta_card::ApduTransport::T1 {
        ifsc: 32,
        ifsd: 32,
        nad: 0,
    });
    let path = [0x7f, 0x10, 0x5f, 0x3e, 0x4f, 0x02];
    let empty = select_with_fcp(&mut card, 8, &path);
    assert_eq!(
        card.transmit(&[1, 0xa4, 4, 12, 7, 0xf0, 0x56, 0x45, 0x53, 0x54, 1, 1]),
        [0x90, 0]
    );
    for &[hi, lo] in path[..4].as_chunks::<2>().0 {
        assert_eq!(card.transmit(&[0x81, 0x41, hi, lo]), [0x90, 0]);
    }
    let app_select = [0x81, 0x4a, 0x4f, 2, 0];
    assert_eq!(card.transmit(&app_select), empty);
    let mut adm = vec![0, 0x20, 0, 10, 8];
    adm.extend([b'5'; 8]);
    assert_eq!(card.transmit(&adm), [0x90, 0]);
    assert_eq!(
        card.transmit(&[0x80, 0xdb, 0, 0x80, 4, 0x9f, 0x42, 3, 1]),
        [0x63, 0xf1]
    );
    let reserved = card.transmit(&app_select);
    // Only the available memory in proprietary tag 83 changes while the write is pending.
    let available = empty
        .windows(2)
        .rposition(|pair| pair == [0x83, 2])
        .unwrap()
        + 2;
    let capacity = u16::from_be_bytes(empty[available..available + 2].try_into().unwrap());
    let mut expected = empty.clone();
    expected[available..available + 2].copy_from_slice(&(capacity - 6).to_be_bytes());
    assert_eq!(reserved, expected);
    assert_eq!(card.transmit(&[0x80, 0xdb, 0, 0, 2, 2, 3]), [0x90, 0]);
    let committed = select_with_fcp(&mut card, 8, &path);
    assert_ne!(committed, reserved);
    assert_eq!(card.transmit(&app_select), committed);
}

#[test]
fn ber_objects_lock_segment_retransmit_delete_and_abort() {
    let mut card = card_with(fixture_variant("2.3_BERTLV"));
    let path = [0x7f, 0x10, 0x5f, 0x3e, 0x4f, 0x02];
    select_with_fcp(&mut card, 8, &path);
    assert_eq!(
        card.transmit(&[0x80, 0xcb, 0, 0x80, 1, 0x5c, 0]),
        [0x5c, 0, 0x90, 0]
    );
    let mut adm = vec![0, 0x20, 0, 10, 8];
    adm.extend([b'5'; 8]);
    assert_eq!(card.transmit(&adm), [0x90, 0]);
    assert_eq!(
        card.transmit(&[0x80, 0xdb, 0, 0x80, 4, 0x9f, 0x42, 3, 1]),
        [0x63, 0xf1]
    );
    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    let mut select = vec![1, 0xa4, 8, 12, 6];
    select.extend(path);
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert_eq!(
        card.transmit(&[0x81, 0xcb, 0, 0x80, 2, 0x9f, 0x42, 0]),
        [0x69, 0x85]
    );
    assert_eq!(
        card.transmit(&[0x81, 0xcb, 0, 0x80, 1, 0x5c, 0]),
        [0x5c, 2, 0x9f, 0x42, 0x90, 0]
    );
    assert_eq!(card.transmit(&[0x80, 0xdb, 0, 0, 2, 2, 3]), [0x90, 0]);
    assert_eq!(card.transmit(&[0x80, 0xdb, 0, 0x40, 2, 4, 5]), [0x90, 0]);
    assert_eq!(
        card.transmit(&[0x80, 0xcb, 0, 0x80, 2, 0x9f, 0x42, 3]),
        [0x9f, 0x42, 3, 0x62, 0xf1]
    );
    card.set_transport(vesta_card::ApduTransport::T1 {
        ifsc: 32,
        ifsd: 32,
        nad: 0,
    });
    // Neither a malformed first block nor a malformed continuation moves the pointer.
    assert_eq!(card.transmit(&[0x80, 0xcb, 0, 0x80, 1, 0x5c]), [0x67, 0]);
    assert_eq!(card.transmit(&[0x80, 0xcb, 0, 0]), [0x67, 0]);
    card.set_transport(vesta_card::ApduTransport::T0);
    assert_eq!(card.transmit(&[0x80, 0xcb, 0, 0, 2]), [1, 4, 0x62, 0xf1]);
    assert_eq!(card.transmit(&[0x80, 0xcb, 0, 0x40, 2]), [1, 4, 0x62, 0xf1]);
    // A T=0 terminal can request the maximum before it knows the final length.
    assert_eq!(card.transmit(&[0x80, 0xcb, 0, 0, 0]), [0x6c, 1]);
    assert_eq!(card.transmit(&[0x80, 0xcb, 0, 0, 2]), [0x6c, 1]);
    assert_eq!(card.transmit(&[0x80, 0xcb, 0, 0, 1]), [5, 0x90, 0]);
    assert_eq!(card.transmit(&[0x80, 0xcb, 0, 0x40, 1]), [5, 0x90, 0]);
    assert_eq!(card.transmit(&[0x80, 0xcb, 0, 0, 1]), [0x6a, 0x86]);
    assert_eq!(
        card.transmit(&[0x80, 0xdb, 0, 0x80, 3, 0x81, 1, 0]),
        [0x90, 0]
    );
    assert_eq!(card.transmit(&[0x80, 0xdb, 0, 0x80, 1, 0x81]), [0x90, 0]);
    assert_eq!(
        card.transmit(&[0x80, 0xdb, 0, 0x80, 3, 0x9f, 0x42, 2]),
        [0x63, 0xf1]
    );
    select_with_fcp(&mut card, 8, &path);
    assert_eq!(
        card.transmit(&[0x80, 0xcb, 0, 0x80, 2, 0x9f, 0x42, 0]),
        [0x6a, 0x88]
    );
}

#[test]
fn initialization_ef_requires_authorized_activation_before_normal_access() {
    let mut image = fixture();
    let usim = [0xa0, 0, 0, 0, 0x87, 0x10, 2, 0xff, 0x49, 0xff, 5, 0x89];
    let path = image.adf(&usim).unwrap().path.clone();
    let index = image.file_tree().entry_index(&path, 0x6f07).unwrap();
    image.files[index].life_cycle = 3;
    let mut card = card_with(image);
    select_with_fcp(&mut card, 4, &usim);
    let fcp = select_with_fcp(&mut card, 0, &[0x6f, 7]);
    assert!(fcp.windows(3).any(|v| v == [0x8a, 1, 3]));
    let read = [0, 0xb0, 0, 0, 9];
    assert_eq!(card.transmit(&read), [0x69, 0x84]);
    assert_eq!(card.transmit(&[0, 0x44, 0, 0]), [0x69, 0x82]);
    let mut adm = vec![0, 0x20, 0, 10, 8];
    adm.extend([b'5'; 8]);
    assert_eq!(card.transmit(&adm), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0x44, 0, 0]), [0x90, 0]);
    let fcp = select_with_fcp(&mut card, 0, &[0x6f, 7]);
    assert!(fcp.windows(3).any(|v| v == [0x8a, 1, 5]));
    assert_eq!(card.transmit(&read).last_chunk(), Some(&[0x90, 0]));
    assert_eq!(card.transmit(&[0, 4, 0, 0]), [0x90, 0]);

    // Replaying the saved overlay starts from the original initialization-state EF.
    let mut restored = fixture();
    restored.files[index].life_cycle = 3;
    for (parent, fid, active) in card.profiles()[0].image.modified_statuses() {
        restored.restore_active(parent, fid, active).unwrap();
    }
    assert_eq!(restored.files[index].life_cycle, 4);
}

#[test]
fn sfi_access_and_ef_life_cycle_follow_personalized_rules() {
    let mut card = card_with(fixture());
    select_with_fcp(
        &mut card,
        4,
        &[0xa0, 0, 0, 0, 0x87, 0x10, 2, 0xff, 0x49, 0xff, 5, 0x89],
    );
    let read = [0, 0xb0, 0x87, 0, 9]; // Annex A default SFI for EF.IMSI is 7.
    let imsi = card.transmit(&read);
    assert_eq!(imsi.len(), 11);
    assert_eq!(&imsi[9..], [0x90, 0]);
    let mut adm = vec![0, 0x20, 0, 10, 8];
    adm.extend([b'5'; 8]);
    assert_eq!(card.transmit(&adm), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0x04, 0, 0]), [0x90, 0]);
    let inactive = card.transmit(&[0, 0xa4, 0, 4, 2, 0x6f, 7, 0]);
    assert_eq!(inactive[0], 0x62);
    assert_eq!(inactive.last_chunk(), Some(&[0x62, 0x83]));
    assert!(inactive.windows(3).any(|v| v == [0x8a, 1, 4]));
    // A T=0 terminal removes Le and retrieves the FCP after the warning.
    assert_eq!(card.transmit(&[0, 0xa4, 0, 4, 2, 0x6f, 7]), [0x62, 0x83]);
    let size = (inactive.len() - 2) as u8;
    assert_eq!(card.transmit(&[0, 0xc0, 0, 0, 0]), [0x6c, size]);
    let fcp = card.transmit(&[0, 0xc0, 0, 0, size]);
    assert_eq!(&fcp[..usize::from(size)], &inactive[..usize::from(size)]);
    assert_eq!(fcp.last_chunk(), Some(&[0x90, 0]));
    assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, 7]), [0x62, 0x83]);
    assert_eq!(card.transmit(&[0, 0xb0, 0, 0, 9]), [0x69, 0x84]);
    assert_eq!(
        card.transmit(&[0, 0x44, 8, 0, 4, 0x7f, 0xff, 0x6f, 7]),
        [0x90, 0]
    );
    assert_eq!(card.transmit(&read), imsi);
    assert_eq!(card.transmit(&[0, 4, 0, 0, 0]), [0x90, 0]);
    card.set_transport(vesta_card::ApduTransport::T1 {
        ifsc: 32,
        ifsd: 32,
        nad: 0,
    });
    assert_eq!(card.transmit(&[0, 0x44, 0, 0, 0]), [0x67, 0]);
    assert_eq!(card.transmit(&[0, 0x44, 0, 0]), [0x90, 0]);
}

#[test]
fn increase_rotates_cyclic_records_and_rejects_overflow_before_writing() {
    let mut card = card_with(fixture());
    select_with_fcp(
        &mut card,
        4,
        &[0xa0, 0, 0, 0, 0x87, 0x10, 2, 0xff, 0x49, 0xff, 5, 0x89],
    );
    card.set_transport(vesta_card::ApduTransport::T1 {
        ifsc: 32,
        ifsd: 32,
        nad: 0,
    });
    assert_eq!(card.transmit(&[0x80, 0x32, 0x9c, 0, 1, 0x43]), [0x67, 0]);
    assert_eq!(card.transmit(&[0x80, 0x32, 0x9c, 0, 1, 0x43, 3]), [0x6c, 4]);
    assert_eq!(
        card.transmit(&[0x80, 0x32, 0x9c, 0, 1, 0x43, 0]),
        [0, 0, 0x43, 0x43, 0x90, 0]
    );
    assert_eq!(
        card.transmit(&[0x80, 0x32, 0, 0, 3, 0xff, 0xff, 0xff, 0]),
        [0x98, 0x50]
    );
    assert_eq!(card.transmit(&[0, 0xb2, 1, 4, 3]), [0, 0, 0x43, 0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xa2, 1, 4, 1, 0x43, 0]), [1, 0x90, 0]);
    assert_eq!(
        card.transmit(&[0, 0xa2, 5, 6, 3, 0x0d, 0, 0x43, 0]),
        [1, 0x90, 0]
    );
    assert_eq!(card.transmit(&[0, 0xb2, 0, 4, 3]), [0, 0, 0x43, 0x90, 0]);
}

#[test]
fn search_record_uses_sfi_resets_and_obeys_response_length() {
    let mut image = fixture();
    let usim = [0xa0, 0, 0, 0, 0x87, 0x10, 2, 0xff, 0x49, 0xff, 5, 0x89];
    let path = image.adf(&usim).unwrap().path.clone();
    let fid = image.file_by_sfi(&path, 28).unwrap().fid;
    let bytes = image.contents_mut(&path, fid).unwrap();
    for (i, row) in bytes.as_chunks_mut::<3>().0.iter_mut().enumerate() {
        row.copy_from_slice(&[i as u8 + 1, 0xdd, 0x11]);
    }
    let last = (bytes.len() / 3) as u8;
    assert!(last >= 3);
    let mut card = card_with(image);
    select_with_fcp(&mut card, 4, &usim);

    // Enhanced PREVIOUS with SFI starts at the last record of a newly selected EF.
    assert_eq!(
        card.transmit(&[0, 0xa2, 0, (28 << 3) | 6, 3, 0x0f, 0xdd, 0x11, 2]),
        [last, last - 1, 0x90, 0]
    );
    assert_eq!(
        card.transmit(&[0, 0xb2, 0, 4, 3]),
        [last, 0xdd, 0x11, 0x90, 0]
    );
    assert_eq!(card.transmit(&[0, 0xb2, 0, 4, 1]), [last, 0x61, 2]);
    assert_eq!(card.transmit(&[0, 0xc0, 0, 0, 2]), [0xdd, 0x11, 0x90, 0]);
    // On T=0 the terminal retrieves the matching rows in a separate command.
    assert_eq!(card.transmit(&[0, 0xa2, last, 4, 1, 0xdd]), [0x61, 1]);
    assert_eq!(card.transmit(&[0, 0xc0, 0, 0, 1]), [last, 0x90, 0]);
    card.set_transport(vesta_card::ApduTransport::T1 {
        ifsc: 32,
        ifsd: 32,
        nad: 0,
    });
    // NEXT from the last cyclic record wraps to the first. Le is absent.
    assert_eq!(card.transmit(&[0, 0xa2, 0, 6, 3, 6, 1, 0xdd]), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xb2, 0, 4, 3]), [1, 0xdd, 0x11, 0x90, 0]);

    // TS 102 221 tables 11.11 and 11.12 reserve the all-ones SFI.
    for command in [
        &[0, 0xb2, 1, 0xfc, 3][..],
        &[0, 0xdc, 1, 0xfc, 3, 1, 2, 3],
        &[0, 0xa2, 1, 0xfc, 1, 0xdd, 1],
    ] {
        assert_eq!(card.transmit(command), [0x6a, 0x86]);
    }
    // No matching record preserves the pointer. Truncated indicators and
    // unsupported vendor-specific modes must also leave it untouched.
    assert_eq!(card.transmit(&[0, 0xa2, 2, 4, 1, 0xff, 1]), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xa2, 2, 6, 1, 4]), [0x67, 0]);
    assert_eq!(card.transmit(&[0, 0xa2, 2, 7, 1, 4]), [0x6a, 0x81]);
    assert_eq!(card.transmit(&[0, 0xb2, 0, 4, 3]), [1, 0xdd, 0x11, 0x90, 0]);
}

#[test]
fn opening_from_supplementary_channel_inherits_directory_only() {
    let mut card = card_with(fixture());
    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    let select_record = [1, 0xa4, 8, 12, 6, 0x7f, 0x10, 0x5f, 0x3a, 0x4f, 0x3a];
    assert_eq!(card.transmit(&select_record), [0x90, 0]);
    assert_eq!(card.transmit(&[1, 0x70, 0, 0, 1]), [2, 0x90, 0]);
    let dir = status_fcp(&mut card, 0x82);
    assert!(dir.windows(4).any(|v| v == [0x83, 2, 0x5f, 0x3a]));
    assert_ne!(
        card.transmit(&[2, 0xb2, 1, 4, 28]).last_chunk::<2>(),
        Some(&[0x90, 0])
    );
    assert_eq!(card.transmit(&[2, 0xa4, 0, 12, 2, 0x3f, 0]), [0x90, 0]);
    assert_eq!(
        card.transmit(&[1, 0xb2, 1, 4, 28]).last_chunk::<2>(),
        Some(&[0x90, 0])
    );
}

#[test]
fn explicit_termination_restores_mf_only_on_the_addressed_channel() {
    let mut card = card_with(fixture());
    let usim = [0xa0, 0, 0, 0, 0x87, 0x10, 2, 0xff, 0x49, 0xff, 5, 0x89];
    let mut request = vec![0, 0xa4, 4, 12, usim.len() as u8];
    request.extend(usim);
    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    for channel in [0, 1] {
        request[0] = channel;
        assert_eq!(card.transmit(&request), [0x90, 0]);
        assert_eq!(
            card.transmit(&[channel, 0xa4, 0, 12, 2, 0x6f, 0xad]),
            [0x90, 0]
        );
    }
    request[3] = 0x4c;
    request[11] = 4; // ISIM exists but this channel has USIM active.
    assert_eq!(card.transmit(&request), [0x69, 0x85]);
    assert_eq!(card.transmit(&[1, 0xb0, 0, 0, 4]), [0x80, 0, 0, 2, 0x90, 0]);
    request[11] = 2;
    assert_eq!(card.transmit(&request), [0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0xf2, 0, 1, 0]), [0x6a, 0x82]);
    let status = status_fcp(&mut card, 0x81);
    assert!(status.windows(4).any(|field| field == [0x83, 2, 0x3f, 0]));
    assert_eq!(card.transmit(&[0, 0xb0, 0, 0, 4]), [0x80, 0, 0, 2, 0x90, 0]);
    request[0] = 0;
    request[3] = 0x44;
    request.push(0);
    let fcp = card.transmit(&request);
    assert_eq!(fcp[0], 0x62);
    assert_eq!(&fcp[fcp.len() - 2..], [0x90, 0]);
    assert_eq!(card.transmit(&[0x80, 0xf2, 0, 1, 0]), [0x6a, 0x82]);
}

fn se_dependent_iccid(image: &mut vesta_profile::InstalledProfile) {
    // SE00 selects record 1 (NEVER); SE01 selects record 2 (ALWAYS).
    image
        .files
        .iter_mut()
        .find(|f| f.fid == 0x2fe2)
        .unwrap()
        .arr = vec![0x2f, 6, 0, 1, 1, 2];
    let descriptor = &image.entry(&[], 0x2f06).unwrap().descriptor;
    let size = usize::from(u16::from_be_bytes([descriptor[2], descriptor[3]]));
    let records = image
        .contents_mut(&[], 0x2f06)
        .unwrap()
        .chunks_exact_mut(size);
    for (record, condition) in records.zip([0x97, 0x90]) {
        record.fill(0xff);
        record[..5].copy_from_slice(&[0x80, 1, 1, condition, 0]);
    }
}

fn read_iccid_in_se(card: &mut Card, channel: u8, expected_sw: [u8; 2]) {
    // SELECT by path from MF preserves the application active on this channel.
    assert_eq!(
        card.transmit(&[channel, 0xa4, 8, 12, 2, 0x2f, 0xe2]),
        [0x90, 0]
    );
    let response = card.transmit(&[channel, 0xb0, 0, 0, 10]);
    assert_eq!(response.last_chunk(), Some(&expected_sw));
}

#[test]
fn active_adf_pin_sets_the_security_environment_even_under_mf() {
    let mut bytes = fixture_bytes("2.1_NoBERTLV");
    let isim = [0xa0, 0, 0, 0, 0x87, 0x10, 4, 0xff, 0x49, 0xff, 5, 0x89];
    let marker = [&isim[..], &[0x8b, 3, 0x2f, 6, 1, 0xc6, 3, 0x81, 1, 10]].concat();
    let at = bytes
        .windows(marker.len())
        .position(|value| value == marker)
        .unwrap()
        + marker.len();
    bytes[at - 3..at].copy_from_slice(&[2, 10, 11]); // ISIM uses PIN Appl 2.
    let mut image = vesta_profile::install(&bytes).unwrap();
    let global = &mut image
        .provisioning
        .iter_mut()
        .find(|p| p.tag == 0xa2 && p.scope.is_empty())
        .unwrap()
        .encoded_fields;
    // Append a second global PIN (enabled by default) to the fixture's short-form PIN list.
    let second = [
        0x30, 13, 0x80, 1, 2, 0x81, 8, b'1', b'2', b'3', b'4', 0xff, 0xff, 0xff, 0xff,
    ];
    global[1] += second.len() as u8;
    global[3] += second.len() as u8;
    global.extend(second);
    se_dependent_iccid(&mut image);
    let mut card = card_with(image);
    read_iccid_in_se(&mut card, 0, [0x69, 0x82]); // No NAA; PIN Appl 1 is disabled.
    select_with_fcp(&mut card, 4, &isim);
    read_iccid_in_se(&mut card, 0, [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    read_iccid_in_se(&mut card, 1, [0x69, 0x82]); // New channel from basic has no NAA.
    select_with_fcp(
        &mut card,
        4,
        &[0xa0, 0, 0, 0, 0x87, 0x10, 2, 0xff, 0x49, 0xff, 5, 0x89],
    );
    read_iccid_in_se(&mut card, 0, [0x69, 0x82]);
    // An independent channel enables the USIM PIN. Changing the unrelated
    // ISIM PIN on the basic channel must preserve that channel's USIM SE.
    let enable_usim = [
        1, 0x28, 0, 1, 8, b'0', b'0', b'0', b'0', 0xff, 0xff, 0xff, 0xff,
    ];
    assert_eq!(card.transmit(&enable_usim), [0x90, 0]);
    let disable_isim = [
        0, 0x26, 0, 2, 8, b'1', b'2', b'3', b'4', 0xff, 0xff, 0xff, 0xff,
    ];
    assert_eq!(card.transmit(&disable_isim), [0x90, 0]);
    read_iccid_in_se(&mut card, 0, [0x69, 0x82]);
}

#[test]
fn same_application_reset_refreshes_inherited_security_until_another_aid_is_selected() {
    let mut image = fixture();
    se_dependent_iccid(&mut image);
    let mut card = card_with(image);
    let mut select = [1, 0xa4, 4, 13, 7, 0xa0, 0, 0, 0, 0x87, 0x10, 2];
    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert_eq!(card.transmit(&[1, 0x70, 0, 0, 1]), [2, 0x90, 0]);
    let mut pin = [
        0, 0x28, 0, 1, 8, b'0', b'0', b'0', b'0', 0xff, 0xff, 0xff, 0xff,
    ];
    assert_eq!(card.transmit(&pin), [0x90, 0]);
    read_iccid_in_se(&mut card, 1, [0x69, 0x82]);
    read_iccid_in_se(&mut card, 2, [0x69, 0x82]);
    select[0] = 2;
    assert_eq!(card.transmit(&select), [0x90, 0]); // Reset the active USIM.
    read_iccid_in_se(&mut card, 1, [0x90, 0]);
    read_iccid_in_se(&mut card, 2, [0x90, 0]);
    pin[0] = 2;
    pin[1] = 0x26;
    assert_eq!(card.transmit(&pin), [0x90, 0]);
    read_iccid_in_se(&mut card, 1, [0x69, 0x82]);
    select[11] = 4; // Switch the child to ISIM, which shares PIN1 in TS.48.
    assert_eq!(card.transmit(&select), [0x90, 0]);
    pin[1] = 0x28;
    assert_eq!(card.transmit(&pin), [0x90, 0]);
    read_iccid_in_se(&mut card, 1, [0x69, 0x82]);
    read_iccid_in_se(&mut card, 2, [0x90, 0]);
}

#[test]
fn ef_arr_without_the_current_seid_denies_access() {
    let mut image = fixture();
    se_dependent_iccid(&mut image);
    image
        .files
        .iter_mut()
        .find(|f| f.fid == 0x2fe2)
        .unwrap()
        .arr = vec![0x2f, 6, 1, 2];
    let mut card = card_with(image);
    read_iccid_in_se(&mut card, 0, [0x69, 0x82]); // SE00 is absent.
    let enable = [
        0, 0x28, 0, 1, 8, b'0', b'0', b'0', b'0', 0xff, 0xff, 0xff, 0xff,
    ];
    assert_eq!(card.transmit(&enable), [0x90, 0]);
    read_iccid_in_se(&mut card, 0, [0x90, 0]); // SE01 points to ALWAYS.
}

#[test]
fn returning_to_mf_from_isdr_selects_the_current_no_application_environment() {
    let mut image = fixture();
    se_dependent_iccid(&mut image);
    let mut card = card_with(image);
    let mut isdr = vec![0, 0xa4, 4, 12, vesta_card::ISDR.len() as u8];
    isdr.extend(vesta_card::ISDR);
    assert_eq!(card.transmit(&isdr), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    let enable = [
        1, 0x28, 0, 1, 8, b'0', b'0', b'0', b'0', 0xff, 0xff, 0xff, 0xff,
    ];
    assert_eq!(card.transmit(&enable), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x3f, 0]), [0x90, 0]);
    read_iccid_in_se(&mut card, 0, [0x90, 0]);
}

#[test]
fn inherited_environment_tracks_both_channels_and_survives_origin_close() {
    let mut image = fixture();
    se_dependent_iccid(&mut image);
    let mut card = card_with(image);
    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    assert_eq!(
        card.transmit(&[1, 0xa4, 4, 13, 7, 0xa0, 0, 0, 0, 0x87, 0x10, 2]),
        [0x90, 0]
    );
    assert_eq!(card.transmit(&[1, 0x70, 0, 0, 1]), [2, 0x90, 0]);
    let mut pin = [
        2, 0x28, 0, 1, 8, b'0', b'0', b'0', b'0', 0xff, 0xff, 0xff, 0xff,
    ];
    assert_eq!(card.transmit(&pin), [0x90, 0]); // Enable on the child.
    read_iccid_in_se(&mut card, 1, [0x90, 0]);
    read_iccid_in_se(&mut card, 2, [0x90, 0]);
    read_iccid_in_se(&mut card, 0, [0x69, 0x82]);
    // Open another descendant. Closing and reusing its original channel
    // number must not reconnect that new channel to the old security context.
    assert_eq!(card.transmit(&[2, 0x70, 0, 0, 1]), [3, 0x90, 0]);
    assert_eq!(card.transmit(&[0, 0x70, 0x80, 1]), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    read_iccid_in_se(&mut card, 1, [0x90, 0]);
    pin[1] = 0x26;
    pin[2] = 0x91; // SAIP does not provide a Universal PIN for substitution.
    assert_eq!(card.transmit(&pin), [0x6a, 0x86]);
    read_iccid_in_se(&mut card, 3, [0x90, 0]);
    pin[2] = 0;
    assert_eq!(card.transmit(&pin), [0x90, 0]); // Disable on the surviving parent.
    read_iccid_in_se(&mut card, 2, [0x69, 0x82]);
    read_iccid_in_se(&mut card, 3, [0x69, 0x82]);
    read_iccid_in_se(&mut card, 1, [0x90, 0]);
    card.power_on();
    read_iccid_in_se(&mut card, 0, [0x69, 0x82]);
}

#[test]
fn increase_requires_the_instruction_rule_before_rotating_the_file() {
    let mut image = fixture();
    let usim = [0xa0, 0, 0, 0, 0x87, 0x10, 2, 0xff, 0x49, 0xff, 5, 0x89];
    let path = image.adf(&usim).unwrap().path.clone();
    let ef = image.file_by_sfi(&path, 28).unwrap();
    let [hi, lo, index] = *ef.arr.as_slice() else {
        panic!("expected a referenced access rule")
    };
    let arr_fid = u16::from_be_bytes([hi, lo]);
    let desc = &image.entry(&path, arr_fid).unwrap().descriptor;
    let size = usize::from(u16::from_be_bytes([desc[2], desc[3]]));
    let start = (usize::from(index) - 1) * size;
    let rule = &mut image.contents_mut(&path, arr_fid).unwrap()[start..start + size];
    rule.fill(0xff);
    // Grant READ and commands matching CLA=80, but deny INCREASE itself.
    let access = [
        0x80, 1, 1, 0x90, 0, 0x88, 1, 0x80, 0x90, 0, 0x84, 1, 0x32, 0x97, 0,
    ];
    rule[..access.len()].copy_from_slice(&access);
    let mut card = card_with(image);
    select_with_fcp(&mut card, 4, &usim);
    let before = card.transmit(&[0, 0xb2, 0, 28 << 3 | 2, 3]);
    assert_eq!(before.last_chunk::<2>(), Some(&[0x90, 0]));
    assert_eq!(card.transmit(&[0x80, 0x32, 0, 0, 1, 1, 0]), [0x69, 0x82]);
    assert_eq!(card.transmit(&[0, 0xb2, 0, 4, 3]), before);
}

#[test]
fn read_record_recognizes_maximum_le_in_both_t1_encodings() {
    let mut card = card_with(fixture());
    card.set_transport(vesta_card::ApduTransport::T1 {
        ifsc: 32,
        ifsd: 254,
        nad: 0,
    });
    select_with_fcp(&mut card, 0, &[0x2f, 0]);
    let expected = card.transmit(&[0, 0xb2, 1, 4, 0]);
    assert_eq!(expected.last_chunk::<2>(), Some(&[0x90, 0]));
    let size = u8::try_from(expected.len() - 2).unwrap();
    assert!(size > 0);
    assert_eq!(card.transmit(&[0, 0xb2, 1, 4, 0, 0, 0]), expected);
    assert_eq!(card.transmit(&[0, 0xb2, 1, 4, 0, 0, size]), expected);
    assert_eq!(card.transmit(&[0, 0xb2, 1, 4, 0, 1, 0]), [0x6c, size]);
}

#[test]
fn read_binary_past_eof_preserves_selection_until_a_t0_retry() {
    let mut image = fixture();
    image
        .files
        .iter_mut()
        .find(|f| f.fid == 0x2fe2)
        .unwrap()
        .sfi = Some(1);
    let mut card = card_with(image);
    let read = [0, 0xb0, 0x81, 8, 3];
    assert_eq!(card.transmit(&read), [0x6c, 2]);
    assert_eq!(card.transmit(&[0, 0xb0, 0, 8, 2]), [0x69, 0x86]);
    let exact = card.transmit(&[0, 0xb0, 0x81, 8, 2]);
    assert_eq!(exact.len(), 4);
    assert_eq!(exact[2..], [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xb0, 0, 8, 2]), exact);
    card.set_transport(vesta_card::ApduTransport::T1 {
        ifsc: 32,
        ifsd: 32,
        nad: 0,
    });
    let warning = card.transmit(&read);
    assert_eq!(warning[..2], exact[..2]);
    assert_eq!(warning[2..], [0x62, 0x82]);
}

#[test]
fn exclusive_ef_rejects_select_sfi_and_activation_until_released() {
    let mut profile = fixture();
    let iccid = profile.files.iter_mut().find(|f| f.fid == 0x2fe2).unwrap();
    iccid.descriptor[0] &= !0x40;
    iccid.sfi = Some(1);
    let mut card = card_with(profile);
    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    let read = [0, 0xb0, 0x81, 0, 10];
    let value = card.transmit(&read);
    assert_eq!(value.len(), 12);
    for command in [
        &[1, 0xa4, 0, 12, 2, 0x2f, 0xe2][..],
        &[1, 0xb0, 0x81, 0, 10],
        &[1, 0xd6, 0x81, 0, 1, 0],
        &[1, 0x04, 0, 0, 2, 0x2f, 0xe2],
    ] {
        assert_eq!(card.transmit(command), [0x69, 0x85]);
    }
    assert_eq!(card.transmit(&[1, 0xb0, 0, 0, 10]), [0x69, 0x86]);
    assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x3f, 0]), [0x90, 0]);
    assert_eq!(card.transmit(&[1, 0xb0, 0x81, 0, 10]), value);
    assert_eq!(card.transmit(&read), [0x69, 0x85]);
    assert_eq!(card.transmit(&[0, 0x70, 0x80, 1]), [0x90, 0]);
    assert_eq!(card.transmit(&read), value);
}

#[test]
fn platform_mf_reports_empty_pin_status() {
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.power_on();
    let selected = select_with_fcp(&mut card, 0, &[0x3f, 0]);
    assert_eq!(file_control::fields(&selected)[&0xc6], [0x90, 0]);
    assert_eq!(status_fcp(&mut card, 0x80), selected);
}

#[test]
fn exclusive_df_descriptor_controls_selection_and_channel_open() {
    let mut bytes = fixture_bytes("2.1_NoBERTLV");
    let end = bytes.split_off(bytes.len() - 9);
    assert_eq!(end[0], 0xaa);
    // Mandatory GFM PE 42 creates DF 7F70 in MF with an exclusive descriptor.
    bytes.extend_from_slice(include_bytes!(
        "../../vesta-testkit/fixtures/exclusive-files.der"
    ));
    bytes.extend(end);
    let mut card = card_with(vesta_profile::install(&bytes).unwrap());
    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    let fcp = select_with_fcp(&mut card, 0, &[0x7f, 0x70]);
    assert!(fcp.windows(4).any(|w| w == [0x82, 2, 0x38, 0x21]));
    assert_eq!(file_control::fields(&fcp)[&0xc6], [0x90, 0]);
    assert_eq!(status_fcp(&mut card, 0x80), fcp);
    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [0x69, 0x85]);
    let select = [1, 0xa4, 0, 12, 2, 0x7f, 0x70];
    assert_eq!(card.transmit(&select), [0x69, 0x85]);
    assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x3f, 0]), [0x90, 0]);
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert_eq!(card.transmit(&[1, 0x70, 0, 0, 1]), [0x69, 0x85]);
    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [2, 0x90, 0]);
}

fn classic_dialling_image() -> vesta_profile::InstalledProfile {
    use vesta_profile::gsm_files::{DF_GSM, DF_TELECOM};
    let mut image = fixture();
    add_classic_df(&mut image, 0x20);
    for (path, fid, size, records) in [
        (DF_GSM, 0x38, 11, false),
        (DF_GSM, 0x07, 9, false),
        (DF_GSM, 0x7e, 11, false),
        (DF_TELECOM, 0x4d, 15, true),
        (DF_TELECOM, 0x58, 2, true),
        (DF_TELECOM, 0x3a, 15, true),
    ] {
        if image.entry(path, 0x6f00 | u16::from(fid)).is_some() {
            continue;
        }
        let mut ef = if records {
            vec![0x82, 4, 0x42, 0x21, 0, size]
        } else {
            vec![0x82, 2, 0x41, 0x21]
        };
        ef.extend([
            0x83, 2, 0x6f, fid, 0x8a, 1, 5, 0xab, 5, 0x80, 1, 0x19, 0x90, 0, 0x80, 1, size, 0x88, 0,
        ]);
        image
            .create_file(path, &ef, 128, |_| false, |_, _| true)
            .unwrap();
    }
    image.contents_mut(DF_GSM, 0x6f38).unwrap().fill(0);
    image
}

fn native_lab_image() -> vesta_profile::InstalledProfile {
    lab_image("VESTA-NATIVE-SIM.der")
}

fn lab_image(name: &str) -> vesta_profile::InstalledProfile {
    let lab = std::env::var_os("VESTA_TEST_LAB").unwrap();
    let der = std::fs::read(Path::new(&lab).join("smdpp-data/upp").join(name)).unwrap();
    vesta_profile::install(&der).unwrap()
}

const CLASSIC_VERIFY_CHV1: [u8; 13] = [
    0xa0, 0x20, 0, 1, 8, b'0', b'0', b'0', b'0', 255, 255, 255, 255,
];

fn classic_select_len(card: &mut Card, fid: u16) -> u8 {
    let [hi, lo] = fid.to_be_bytes();
    let response = card.transmit(&[0xa0, 0xa4, 0, 0, 2, hi, lo]);
    let &[0x9f, len] = response.as_slice() else {
        panic!("SELECT {fid:04X}: {response:02X?}");
    };
    len
}

fn classic_kc_card(initial: &[u8; 9]) -> Card {
    let mut image = native_lab_image();
    image
        .contents_mut(vesta_profile::gsm_files::DF_GSM, 0x6f20)
        .unwrap()
        .copy_from_slice(initial);
    let mut card = card_with(image);
    let mut enable = CLASSIC_VERIFY_CHV1;
    enable[1] = 0x28;
    assert_eq!(card.transmit(&enable), [0x90, 0]);
    card.reset_port();
    assert_eq!(
        card.transmit(&[0xa0, 0xa4, 0, 0, 2, 0x7f, 0x20]),
        [0x9f, 22]
    );
    assert_eq!(
        card.transmit(&[0xa0, 0xa4, 0, 0, 2, 0x6f, 0x20]),
        [0x9f, 15]
    );
    card
}

#[test]
#[ignore = "requires the native DF.GSM order generated by prepare-lab.py"]
fn classic_conformance_read_binary() {
    // TS 51.017 §6.6.2.3.4, TPR_SIM_FN_RDBIN.
    let bytes = [0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9];
    let mut card = classic_kc_card(&bytes);
    let read = [0xa0, 0xb0, 0, 0, 9];
    assert_eq!(card.transmit(&read), [0x98, 4]);
    assert_eq!(card.transmit(&CLASSIC_VERIFY_CHV1), [0x90, 0]);
    assert_eq!(card.transmit(&read), [&bytes[..], &[0x90, 0]].concat());
    assert_eq!(card.transmit(&[0xa0, 0xb0, 0, 0, 1]), [0xa1, 0x90, 0]);
    assert_eq!(
        card.transmit(&[0xa0, 0xb0, 0, 1, 8]),
        [&bytes[1..], &[0x90, 0]].concat()
    );
    assert_eq!(card.transmit(&[0xa0, 0xb0, 0, 0, 10]), [0x67, 0]);
    assert_eq!(card.transmit(&[0xa0, 0xb0, 0, 10, 1]), [0x6b, 0]);
    assert_eq!(card.transmit(&[0xa0, 0xb0, 0, 5, 5]), [0x67, 0]);
}

#[test]
#[ignore = "requires the native DF.GSM order generated by prepare-lab.py"]
fn classic_conformance_update_binary() {
    // TS 51.017 §6.6.2.4.4, TPR_SIM_FN_UPBIN.
    let mut card = classic_kc_card(&[0xff; 9]);
    let mut expected = [
        0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0x90, 0,
    ];
    let write = [&[0xa0, 0xd6, 0, 0, 9][..], &expected[..9]].concat();
    let read = [0xa0, 0xb0, 0, 0, 9];
    assert_eq!(card.transmit(&write), [0x98, 4]);
    assert_eq!(card.transmit(&CLASSIC_VERIFY_CHV1), [0x90, 0]);
    assert_eq!(card.transmit(&read), [&[0xff; 9][..], &[0x90, 0]].concat());
    assert_eq!(card.transmit(&write), [0x90, 0]);
    assert_eq!(card.transmit(&read), expected);
    // Steps i and k request nine bytes but print A3 twice. Only the addressed byte changes.
    for (offset, value) in [(0, 0xe4), (1, 0xe5)] {
        assert_eq!(card.transmit(&[0xa0, 0xd6, 0, offset, 1, value]), [0x90, 0]);
        expected[usize::from(offset)] = value;
        assert_eq!(card.transmit(&read), expected);
    }
    assert_eq!(card.transmit(&[0xa0, 0xd6, 0, 10, 1, 0]), [0x6b, 0]);
    assert_eq!(card.transmit(&[0xa0, 0xd6, 0, 8, 2, 0, 0]), [0x67, 0]);
    assert_eq!(card.transmit(&read), expected);
}

#[test]
#[ignore = "requires the native DF.GSM order generated by prepare-lab.py"]
fn classic_phase_two_initialization_reads_the_mandatory_files() {
    let image = native_lab_image();
    let expected_iccid = image.iccid.map(|byte| byte.rotate_left(4));
    let bound_usim = [0xa0, 0, 0, 0, 0x87, 0x10, 2, 0xff, 0x49, 0xff, 5, 0x89];
    let expected_imsi: [u8; 9] = image
        .application_content(&bound_usim, 0x6f07)
        .unwrap()
        .try_into()
        .unwrap();
    let mut card = card_with(image);
    assert_eq!(
        card.transmit(&[0xa0, 0xa4, 0, 0, 2, 0x2f, 0xe2]),
        [0x9f, 15]
    );
    let reply = card.transmit(&[0xa0, 0xb0, 0, 0, 10]);
    assert_eq!(
        reply.strip_suffix(&[0x90, 0]),
        Some(expected_iccid.as_slice())
    );
    assert_eq!(
        card.transmit(&[0xa0, 0xa4, 0, 0, 2, 0x7f, 0x20]),
        [0x9f, 22]
    );
    let directory = card.transmit(&[0xa0, 0xc0, 0, 0, 22]);
    assert_eq!(directory[15], 13);
    // TS 51.011 §10.3. READ, UPDATE, REHABILITATE and INVALIDATE are
    // encoded in the classic FCI. This order uses ADM1 for issuer operations.
    for (fid, rights, expected) in [
        (5, [0x01, 0xf0, 0x55], &[1, 3, 4, 2][..]),
        (7, [0x15, 0xf0, 0x15], &expected_imsi[..]),
        (
            0x20,
            [0x11, 0xf0, 0x55],
            &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 7],
        ),
        (0x31, [0x15, 0xf0, 0x55], &[10]),
        (0x38, [0x15, 0xf0, 0x55], &[3, 0]),
        (0x74, [0x11, 0xf0, 0x55], &[0; 16]),
        (0x78, [0x15, 0xf0, 0x55], &[0, 1]),
        (0x7b, [0x11, 0xf0, 0x55], &[0xff; 12]),
        (
            0x7e,
            [0x11, 0xf0, 0x15],
            &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0xff, 1],
        ),
        (0xad, [0x05, 0xf0, 0x55], &[0, 0, 0, 2]),
        (0xae, [0x05, 0xf0, 0x55], &[2]),
    ] {
        assert_eq!(card.transmit(&[0xa0, 0xa4, 0, 0, 2, 0x6f, fid]), [0x9f, 15]);
        let fci = card.transmit(&[0xa0, 0xc0, 0, 0, 15]);
        assert_eq!(&fci[8..11], rights, "EF 6F{fid:02X}");
        assert_eq!(fci.last_chunk(), Some(&[0x90, 0]));
        assert_eq!(&fci[4..7], &[0x6f, fid, 4]);
        assert_eq!(fci[13], 0, "expected a transparent EF 6F{fid:02X}");
        assert_eq!(
            usize::from(u16::from_be_bytes([fci[2], fci[3]])),
            expected.len()
        );
        let reply = card.transmit(&[0xa0, 0xb0, 0, 0, fci[3]]);
        assert_eq!(
            reply.strip_suffix(&[0x90, 0]),
            Some(expected),
            "EF 6F{fid:02X}"
        );
    }
    // Enable CHV1 and start a new session with no verification status.
    let mut pin = [
        0xa0, 0x28, 0, 1, 8, b'0', b'0', b'0', b'0', 0xff, 0xff, 0xff, 0xff,
    ];
    assert_eq!(card.transmit(&pin), [0x90, 0]);
    card.reset_port();
    assert_eq!(
        card.transmit(&[0xa0, 0xa4, 0, 0, 2, 0x7f, 0x20]),
        [0x9f, 22]
    );
    assert_eq!(card.transmit(&[0xa0, 0xa4, 0, 0, 2, 0x6f, 5]), [0x9f, 15]);
    assert_eq!(card.transmit(&[0xa0, 0xb0, 0, 0, 4]), [1, 3, 4, 2, 0x90, 0]);
    assert_eq!(card.transmit(&[0xa0, 0xd6, 0, 0, 1, 0]), [0x98, 4]);
    assert_eq!(
        card.transmit(&[0xa0, 0xa4, 0, 0, 2, 0x6f, 0x38]),
        [0x9f, 15]
    );
    assert_eq!(card.transmit(&[0xa0, 0xb0, 0, 0, 2]), [0x98, 4]);
    pin[1] = 0x20;
    assert_eq!(card.transmit(&pin), [0x90, 0]);
    assert_eq!(card.transmit(&[0xa0, 0xb0, 0, 0, 2]), [3, 0, 0x90, 0]);
    // Updating the service table still requires ADM.
    assert_eq!(card.transmit(&[0xa0, 0xd6, 0, 0, 1, 0]), [0x98, 4]);
    assert_eq!(card.transmit(&[0xa0, 0xb0, 0, 0, 2]), [3, 0, 0x90, 0]);
}

#[test]
#[ignore = "requires the native DF.GSM order generated by prepare-lab.py"]
fn classic_chv2_is_shared_between_gsm_and_telecom() {
    let mut image = native_lab_image();
    // Permit toggling this fixture's local PIN2 through the UICC interface.
    let pin_codes = image
        .provisioning
        .iter_mut()
        .find(|pe| pe.tag == 0xa2 && pe.scope == [0x7f, 0x10])
        .unwrap();
    assert!(pin_codes.encoded_fields.ends_with(&[0x83, 1, 3]));
    *pin_codes.encoded_fields.last_mut().unwrap() = 7;
    let path = vesta_profile::gsm_files::DF_GSM;
    // This test EF's READ condition requires CHV2.
    let protected = [
        0x82, 2, 0x41, 0x21, 0x83, 2, 0x6f, 0xee, 0x8a, 1, 5, 0xab, 11, 0x80, 1, 1, 0xa4, 6, 0x83,
        1, 0x81, 0x95, 1, 8, 0x80, 1, 1, 0x88, 0,
    ];
    image
        .create_file(path, &protected, 512, |_| false, |_, _| true)
        .unwrap();
    image.contents_mut(path, 0x6fee).unwrap()[0] = 0x42;
    let mut card = card_with(image);
    let gsm = [0xa0, 0xa4, 0, 0, 2, 0x7f, 0x20];
    let telecom = [0xa0, 0xa4, 0, 0, 2, 0x7f, 0x10];
    let select = [0xa0, 0xa4, 0, 0, 2, 0x6f, 0xee];
    let read = [0xa0, 0xb0, 0, 0, 1];
    let status = [0xa0, 0xf2, 0, 0, 22];
    let mut verify = [
        0xa0, 0x20, 0, 2, 8, b'9', b'9', b'9', b'8', 255, 255, 255, 255,
    ];
    assert_eq!(card.transmit(&gsm), [0x9f, 22]);
    assert_eq!(card.transmit(&status)[20], 0x83);
    assert_eq!(card.transmit(&select), [0x9f, 15]);
    assert_eq!(card.transmit(&read), [0x98, 4]);
    assert_eq!(card.transmit(&verify), [0x98, 4]);
    assert_eq!(card.transmit(&telecom), [0x9f, 22]);
    assert_eq!(card.transmit(&status)[20], 0x82);
    verify[8] = b'9';
    assert_eq!(card.transmit(&verify), [0x90, 0]);
    assert_eq!(card.transmit(&gsm), [0x9f, 22]);
    assert_eq!(card.transmit(&status)[20], 0x83);
    assert_eq!(card.transmit(&select), [0x9f, 15]);
    assert_eq!(card.transmit(&read), [0x42, 0x90, 0]);
    card.reset_port();
    assert_eq!(card.transmit(&gsm), [0x9f, 22]);
    assert_eq!(card.transmit(&select), [0x9f, 15]);
    assert_eq!(card.transmit(&read), [0x98, 4]);

    let mut disable = verify;
    disable[..4].copy_from_slice(&[0, 0x26, 0, 0x81]);
    assert_eq!(card.transmit(&disable), [0x90, 0]);
    card.reset_port();
    assert_eq!(card.transmit(&gsm), [0x9f, 22]);
    assert_eq!(card.transmit(&select), [0x9f, 15]);
    assert_eq!(card.transmit(&[0, 0xb0, 0, 0, 1]), [0x42, 0x90, 0]);
    assert_eq!(card.transmit(&read), [0x98, 4]);
}

#[test]
fn classic_seek_uses_the_read_record_condition() {
    let path = vesta_profile::gsm_files::DF_GSM;
    let mut image = fixture();
    add_classic_df(&mut image, 0x20);
    // One EF grants READ RECORD. The other grants only SEARCH RECORD.
    for (fid, ins) in [(0x79, 0xb2), (0x7a, 0xa2)] {
        let record_file = [
            0x82, 4, 0x42, 0x21, 0, 2, 0x83, 2, 0x6f, fid, 0x8a, 1, 5, 0xab, 5, 0x84, 1, ins, 0x90,
            0, 0x80, 1, 4, 0x88, 0,
        ];
        image
            .create_file(path, &record_file, 128, |_| false, |_, _| true)
            .unwrap();
        image
            .contents_mut(path, 0x6f00 | u16::from(fid))
            .unwrap()
            .copy_from_slice(&[1, 2, 3, 4]);
    }
    let mut card = card_with(image);
    assert_eq!(
        card.transmit(&[0xa0, 0xa4, 0, 0, 2, 0x7f, 0x20]),
        [0x9f, 22]
    );
    assert_eq!(
        card.transmit(&[0xa0, 0xa4, 0, 0, 2, 0x6f, 0x79]),
        [0x9f, 15]
    );
    assert_eq!(card.transmit(&[0xa0, 0xa2, 0, 0x10, 1, 3]), [0x9f, 1]);
    assert_eq!(card.transmit(&[0xa0, 0xc0, 0, 0, 1]), [2, 0x90, 0]);
    assert_eq!(card.transmit(&[0xa0, 0xb2, 0, 4, 2]), [3, 4, 0x90, 0]);
    assert_eq!(
        card.transmit(&[0xa0, 0xa4, 0, 0, 2, 0x6f, 0x7a]),
        [0x9f, 15]
    );
    assert_eq!(card.transmit(&[0xa0, 0xa2, 0, 0x10, 1, 3]), [0x98, 4]);
}

#[test]
fn classic_chv1_replacement_block_and_unblock_use_the_sim_references() {
    fn chv(
        card: &mut Card,
        ins: u8,
        reference: u8,
        first: &[u8; 8],
        next: Option<&[u8; 8]>,
    ) -> Vec<u8> {
        let mut apdu = vec![0xa0, ins, 0, reference, if next.is_some() { 16 } else { 8 }];
        apdu.extend_from_slice(first);
        if let Some(next) = next {
            apdu.extend_from_slice(next);
        }
        card.transmit(&apdu)
    }
    let old = [b'0', b'0', b'0', b'0', 255, 255, 255, 255];
    let changed = [b'1', b'2', b'3', b'4', 255, 255, 255, 255];
    let mut image = classic_dialling_image();
    let gsm = vesta_profile::gsm_files::DF_GSM;
    // A transparent EF whose READ condition requires CHV1.
    let protected = [
        0x82, 2, 0x41, 0x21, 0x83, 2, 0x6f, 0xee, 0x8a, 1, 5, 0xab, 11, 0x80, 1, 1, 0xa4, 6, 0x83,
        1, 1, 0x95, 1, 8, 0x80, 1, 1, 0x88, 0,
    ];
    image
        .create_file(gsm, &protected, 512, |_| false, |_, _| true)
        .unwrap();
    image.contents_mut(gsm, 0x6fee).unwrap()[0] = 0x42;
    let mut card = card_with(image);
    assert_eq!(chv(&mut card, 0x28, 1, &old, None), [0x90, 0]);
    let invalid = [0xff; 8];
    for (ins, reference, code) in [(0x24, 1, &old), (0x2c, 0, b"11111111")] {
        assert_eq!(
            chv(&mut card, ins, reference, code, Some(&invalid)),
            [0x6f, 0]
        );
    }
    let counters = card.transmit(&[0xa0, 0xf2, 0, 0, 22]);
    assert_eq!(&counters[18..20], &[0x83, 0x8a]);
    assert_eq!(chv(&mut card, 0x24, 1, &old, Some(&changed)), [0x90, 0]);
    card.reset_port();
    assert_eq!(chv(&mut card, 0x20, 1, &changed, None), [0x90, 0]);
    assert_eq!(
        card.transmit(&[0xa0, 0xa4, 0, 0, 2, 0x7f, 0x20]),
        [0x9f, 22]
    );
    assert_eq!(
        card.transmit(&[0xa0, 0xa4, 0, 0, 2, 0x6f, 0xee]),
        [0x9f, 15]
    );
    let read = [0xa0, 0xb0, 0, 0, 1];
    for result in [[0x98, 4], [0x98, 4], [0x98, 0x40]] {
        assert_eq!(chv(&mut card, 0x20, 1, &old, None), result);
        if result == [0x98, 4] {
            assert_eq!(card.transmit(&read), [0x42, 0x90, 0]);
        } else {
            assert_eq!(card.transmit(&read), [0x98, 4]);
        }
    }
    assert_eq!(chv(&mut card, 0x20, 1, &changed, None), [0x98, 0x40]);
    // TS 51.011 §9.2.13 uses reference 00 for CHV1 only when unblocking.
    assert_eq!(chv(&mut card, 0x2c, 1, b"11111111", Some(&old)), [0x6b, 0]);
    assert_eq!(chv(&mut card, 0x2c, 0, b"00000000", Some(&old)), [0x98, 4]);
    let status = card.transmit(&[0xa0, 0xf2, 0, 0, 22]);
    assert_eq!(&status[18..20], &[0x80, 0x89]);
    assert_eq!(chv(&mut card, 0x2c, 0, b"11111111", Some(&old)), [0x90, 0]);
    assert_eq!(card.transmit(&read), [0x42, 0x90, 0]);
    let status = card.transmit(&[0xa0, 0xf2, 0, 0, 22]);
    assert_eq!(&status[18..20], &[0x83, 0x8a]);
    assert_eq!(chv(&mut card, 0x20, 1, &old, None), [0x90, 0]);
}

#[test]
fn classic_chv1_disabling_requires_both_service_bits() {
    use vesta_profile::gsm_files::DF_GSM;
    let enable = [
        0xa0, 0x28, 0, 1, 8, b'0', b'0', b'0', b'0', 0xff, 0xff, 0xff, 0xff,
    ];
    for service in 0..=3 {
        let mut image = classic_dialling_image();
        image.contents_mut(DF_GSM, 0x6f38).unwrap()[0] = service;
        let mut card = card_with(image);
        assert_eq!(card.transmit(&enable), [0x90, 0]);
        let mut disable = enable;
        disable[1] = 0x26;
        let result = card.transmit(&disable);
        let status = card.transmit(&[0xa0, 0xf2, 0, 0, 22]);
        assert_eq!(status[18], 0x83);
        if service == 3 {
            assert_eq!(result, [0x90, 0]);
            assert_ne!(status[13] & 0x80, 0);
        } else {
            assert_eq!(result, [0x98, 4]);
            assert_eq!(status[13] & 0x80, 0);
        }
    }
}

#[test]
fn classic_fdn_respects_adn_activation_and_lifecycle() {
    use vesta_profile::gsm_files::{DF_GSM, DF_TELECOM};
    for (services, active_adn, invalidate) in [
        (0x10, false, false),
        (0x20, false, false),
        (0x30, true, true),
        (0x3c, false, true),
        (0x3c, true, false),
    ] {
        let mut image = classic_dialling_image();
        image.contents_mut(DF_GSM, 0x6f38).unwrap()[0] = services;
        image.set_active(DF_TELECOM, 0x6f3a, active_adn).unwrap();
        let mut card = card_with(image);
        assert_eq!(
            card.transmit(&[0xa0, 0xa4, 0, 0, 2, 0x7f, 0x20]),
            [0x9f, 22]
        );
        for fid in [0x07, 0x7e] {
            assert_eq!(card.transmit(&[0xa0, 0xa4, 0, 0, 2, 0x6f, fid]), [0x9f, 15]);
            let read = card.transmit(&[0xa0, 0xb0, 0, 0, 1]);
            if invalidate {
                assert_eq!(read, [0x98, 0x10]);
                assert_eq!(card.transmit(&[0xa0, 0x44, 0, 0, 0]), [0x90, 0]);
            } else {
                assert!(read.ends_with(&[0x90, 0]));
            }
        }
    }
}

fn classic_bdn_image(pointer: u8, method: u8) -> vesta_profile::InstalledProfile {
    use vesta_profile::gsm_files::{DF_GSM, DF_TELECOM};
    let mut image = classic_dialling_image();
    let sst = image.contents_mut(DF_GSM, 0x6f38).unwrap();
    sst[6] = 0xc0;
    sst[7] = 0x30;
    let size = image.entry(DF_TELECOM, 0x6f4d).unwrap().descriptor[3] as usize;
    let bdn = image.contents_mut(DF_TELECOM, 0x6f4d).unwrap();
    bdn.fill(0xff);
    bdn[size - 15..size - 12].copy_from_slice(&[2, 0x91, 0x21]);
    bdn[size - 1] = pointer;
    let cmi_size = image.entry(DF_TELECOM, 0x6f58).unwrap().descriptor[3] as usize;
    image.contents_mut(DF_TELECOM, 0x6f58).unwrap()[cmi_size - 1] = method;
    image
}

#[test]
fn classic_bdn_resolves_issuer_method_for_calls_and_ss() {
    struct Issuer {
        iccid: [u8; 10],
        invocations: usize,
    }
    impl vesta_card::RspBackend for Issuer {
        fn exchange(&mut self, _: &[u8]) -> vesta_card::Result<Vec<u8>> {
            unreachable!()
        }
    }

    impl vesta_card::SecurityDomainBackend for Issuer {}

    impl vesta_card::MessagingBackend for Issuer {}

    impl vesta_card::CsimBackend for Issuer {}

    impl vesta_card::NetworkBackend for Issuer {
        fn matches_gsm_bdn(
            &mut self,
            iccid: &[u8; 10],
            method: u8,
            ss: bool,
            stored: vesta_card::GsmDiallingNumber<'_>,
            requested: vesta_card::GsmDiallingNumber<'_>,
        ) -> vesta_card::Result<bool> {
            self.invocations += 1;
            assert_eq!(iccid, &self.iccid);
            assert_eq!(method, 0x42);
            assert_eq!((stored.ton_npi, stored.digits), (0x91, &[1, 2][..]));
            assert_eq!(
                (requested.ton_npi, requested.digits),
                (0x81, &[3, 4, 12, 5][..])
            );
            // Synthetic issuer rule to exercise both decisions.
            Ok(ss)
        }
    }

    impl vesta_card::CardBackend for Issuer {}
    let mut call = [
        0xa0, 0xc2, 0, 0, 20, 0xd4, 18, 0x82, 2, 0x82, 0x81, 0x86, 3, 0x81, 0x43, 0x5c, 0x13, 7, 0,
        0xf1, 0x10, 0, 1, 0, 2,
    ];
    let mut card = card_with(classic_bdn_image(1, 0x42));
    let mut issuer = Issuer {
        iccid: card.active_profile().unwrap().wire_iccid(),
        invocations: 0,
    };
    assert_eq!(card.transmit(&call), [0x6f, 0]);
    assert_eq!(card.transmit_with(&call, &mut issuer), [0x90, 0]);
    call[11] = 0x89;
    assert_eq!(card.transmit_with(&call, &mut issuer), [0x9f, 2]);
    assert_eq!(card.transmit(&[0xa0, 0xc0, 0, 0, 2]), [1, 0, 0x90, 0]);
    for pointer in [0, 254] {
        let mut card = card_with(classic_bdn_image(pointer, 0x42));
        assert_eq!(card.transmit_with(&call, &mut issuer), [0x6f, 0]);
    }
    assert_eq!(issuer.invocations, 2);
}

#[test]
fn classic_bdn_controls_calls_and_rehabilitation_across_suspend_and_reset() {
    #[derive(Default)]
    struct Storage(Vec<u8>);
    impl vesta_card::RspBackend for Storage {
        fn exchange(&mut self, _: &[u8]) -> vesta_card::Result<Vec<u8>> {
            unreachable!()
        }
    }

    impl vesta_card::SecurityDomainBackend for Storage {}

    impl vesta_card::MessagingBackend for Storage {}

    impl vesta_card::CsimBackend for Storage {}

    impl vesta_card::NetworkBackend for Storage {}

    impl vesta_card::CardBackend for Storage {
        fn store_suspension(&mut self, context: &[u8], _: u32) -> vesta_card::Result<[u8; 8]> {
            assert!(context.starts_with(b"UCSN"));
            self.0 = context.to_vec();
            Ok([1; 8])
        }

        fn take_suspension(&mut self, token: &[u8; 8]) -> vesta_card::Result<Vec<u8>> {
            assert_eq!(token, &[1; 8]);
            Ok(std::mem::take(&mut self.0))
        }
    }
    let image = classic_bdn_image(1, 0xff);
    let mut card = card_with(image);
    card.set_factory_umpc(Some([10, 1, 2, 0, 0])).unwrap();
    let mut storage = Storage::default();
    let gsm = [0xa0, 0xa4, 0, 0, 2, 0x7f, 0x20];
    let imsi = [0xa0, 0xa4, 0, 0, 2, 0x6f, 7];
    let read = [0xa0, 0xb0, 0, 0, 1];
    let rehabilitate = [0xa0, 0x44, 0, 0, 0];
    assert_eq!(card.transmit(&gsm), [0x9f, 22]);
    assert_eq!(card.transmit(&imsi), [0x9f, 15]);
    assert_eq!(card.transmit(&read), [0x98, 0x10]);
    assert_eq!(card.transmit(&rehabilitate), [0x98, 4]);
    assert_eq!(card.transmit(&[0xa0, 0x10, 0, 0, 2, 0, 2]), [0x90, 0]);
    assert_eq!(card.transmit(&rehabilitate), [0x90, 0]);
    let mut call = [
        0xa0, 0xc2, 0, 0, 19, 0xd4, 17, 0x82, 2, 0x82, 0x81, 0x86, 2, 0x91, 0x21, 0x13, 7, 0, 0xf1,
        0x10, 0, 1, 0, 2,
    ];
    assert_eq!(card.transmit(&call), [0x9f, 2]);
    assert_eq!(card.transmit(&[0xa0, 0xc0, 0, 0, 2]), [1, 0, 0x90, 0]);
    call[14] = 0x43;
    assert_eq!(card.transmit(&call), [0x90, 0]);
    let suspended = card.transmit_with(&[0x80, 0x76, 0, 0, 4, 0, 1, 0, 2, 10], &mut storage);
    assert!(suspended.ends_with(&[0x90, 0]), "{suspended:02x?}");
    card.reset_port();
    let mut resume = vec![0x80, 0x76, 1, 0, 8];
    resume.extend([1; 8]);
    assert_eq!(card.transmit_with(&resume, &mut storage), [0x90, 0]);
    assert!(card.transmit(&read).ends_with(&[0x90, 0]));
    card.reset_port();
    assert_eq!(card.transmit(&gsm), [0x9f, 22]);
    assert_eq!(card.transmit(&imsi), [0x9f, 15]);
    assert_eq!(card.transmit(&read), [0x98, 0x10]);
    assert_eq!(card.transmit(&rehabilitate), [0x98, 4]);
}

#[test]
fn usim_release_17_file_descriptors_match_ts_31122() {
    // TS 31.122 §7.1, procedure 1. The TS.48 subscription uses an IMSI.
    let aid = [0xa0, 0, 0, 0, 0x87, 0x10, 2, 0xff, 0x49, 0xff, 5, 0x89];
    for transport in [
        vesta_card::ApduTransport::T0,
        vesta_card::ApduTransport::T1 {
            ifsc: 32,
            ifsd: 32,
            nad: 0,
        },
    ] {
        let mut card = card_with(fixture());
        card.set_transport(transport);
        check_usim_file_descriptors(card, &aid);
    }
}

// ETSI TS 102 221, SELECT file control parameters: an absent SFI object uses the low five
// bits of the FID, while an empty object explicitly disables SFI addressing.
fn effective_sfi(fid: u16, field: Option<&[u8]>) -> Option<u8> {
    let value = match field {
        Some([]) => return None,
        Some([value]) if value & 7 == 0 && (1..=30).contains(&(value >> 3)) => value >> 3,
        None => fid.to_be_bytes()[1] & 0x1f,
        other => panic!("EF {fid:04X}: invalid SFI field {other:02X?}"),
    };
    (1..=30).contains(&value).then_some(value)
}

fn check_usim_file_descriptors(mut card: Card, aid: &[u8]) {
    let pin = [0, 0x20, 0, 1, 8, b'0', b'0', b'0', b'0', 255, 255, 255, 255];
    let mut enable = pin;
    enable[1] = 0x28;
    select_with_fcp(&mut card, 4, aid);
    assert_eq!(card.transmit(&enable), [0x90, 0]);
    for (fid, sfi, structure, min_size) in [
        (0x06, Some(0x17), 2, 1),  // ARR
        (0x07, Some(0x07), 1, 9),  // IMSI
        (0x08, Some(0x08), 1, 33), // Keys
        (0x09, Some(0x09), 1, 33), // KeysPS
        (0x31, Some(0x12), 1, 1),  // HPPLMN
        (0x38, Some(0x04), 1, 1),  // UST
        (0x5b, Some(0x0f), 1, 6),  // START-HFN
        (0x5c, Some(0x10), 1, 3),  // THRESHOLD
        (0x73, Some(0x0c), 1, 14), // PSLOCI
        (0x78, Some(0x06), 1, 2),  // ACC
        (0x7b, Some(0x0d), 1, 12), // FPLMN
        (0x7e, Some(0x0b), 1, 11), // LOCI
        (0xad, Some(0x03), 1, 4),  // AD
        (0xb7, Some(0x01), 2, 4),  // ECC
        (0xc4, None, 1, 46),       // NETPAR
    ] {
        card.reset_port();
        select_with_fcp(&mut card, 4, aid);
        let response = select_with_fcp(&mut card, 0, &[0x6f, fid]);
        let fields = file_control::fields(&response);
        assert_eq!(fields[&0x83], [0x6f, fid]);
        let descriptor = fields[&0x82];
        assert_eq!(descriptor[0] & 0x3f, structure);
        let size = usize::from(u16::from_be_bytes(fields[&0x80].try_into().unwrap()));
        match fid {
            0x06 | 0x38 | 0xad | 0xb7 | 0xc4 => assert!(size >= min_size, "EF 6F{fid:02X}"),
            0x7b => assert!(size >= min_size && size.is_multiple_of(3), "EF.FPLMN"),
            _ => assert_eq!(size, min_size, "EF 6F{fid:02X}"),
        }
        if structure == 2 {
            let record_len = usize::from(u16::from_be_bytes([descriptor[2], descriptor[3]]));
            assert!(record_len >= min_size);
            assert_eq!(size, record_len * usize::from(descriptor[4]));
        }
        let actual = effective_sfi(0x6f00 | u16::from(fid), fields.get(&0x88).copied());
        assert_eq!(actual, sfi, "EF 6F{fid:02X}");
        let (read, update) = if structure == 2 {
            ([0, 0xb2, 1, 4, descriptor[3]], 0xdc)
        } else {
            ([0, 0xb0, 0, 0, 1], 0xd6)
        };
        let public_read = matches!(fid, 0x06 | 0xad | 0xb7);
        let before_pin = card.transmit(&read);
        let expected_sw = if public_read { [0x90, 0] } else { [0x69, 0x82] };
        assert_eq!(
            before_pin.last_chunk(),
            Some(&expected_sw),
            "READ 6F{fid:02X}"
        );
        assert_eq!(card.transmit(&pin), [0x90, 0]);
        let contents = card.transmit(&read);
        assert_eq!(contents.last_chunk(), Some(&[0x90, 0]));
        let mut write = read.to_vec();
        write[1] = update;
        write.extend_from_slice(&contents[..contents.len() - 2]);
        let pin_update = matches!(fid, 0x08 | 0x09 | 0x5b | 0x73 | 0x7b | 0x7e | 0xc4);
        let expected_sw = if pin_update { [0x90, 0] } else { [0x69, 0x82] };
        assert_eq!(card.transmit(&write), expected_sw, "UPDATE 6F{fid:02X}");
        assert_eq!(card.transmit(&[0, 4, 0, 0]), [0x69, 0x82]);
        let mut adm = vec![0, 0x20, 0, 10, 8];
        adm.extend([b'5'; 8]);
        assert_eq!(card.transmit(&adm), [0x90, 0]);
        assert_eq!(card.transmit(&write), [0x90, 0]);
        assert_eq!(card.transmit(&[0, 4, 0, 0]), [0x90, 0]);
        assert_eq!(card.transmit(&[0, 0x44, 0, 0]), [0x90, 0]);
    }
}

#[test]
fn classic_seek_ts_51017_procedure() {
    // TS 51.017 §6.6.2.7.4 (TPR_SIM_FN_SEEK), using the TS.48 EF.ADN.
    fn seek(card: &mut Card, p2: u8, pattern: &[u8]) -> Vec<u8> {
        let mut command = vec![0xa0, 0xa2, 0, p2, u8::try_from(pattern.len()).unwrap()];
        command.extend_from_slice(pattern);
        card.transmit(&command)
    }
    fn type_two(card: &mut Card, mode: u8, pattern: &[u8], record: u8) {
        assert_eq!(seek(card, 0x10 | mode, pattern), [0x9f, 1]);
        assert_eq!(card.transmit(&[0xa0, 0xc0, 0, 0, 1]), [record, 0x90, 0]);
    }
    let mut image = fixture();
    add_classic_df(&mut image, 0x20);
    let (records, tail) = image
        .contents_mut(vesta_profile::gsm_files::DF_TELECOM, 0x6f3a)
        .unwrap()
        .as_chunks_mut::<28>();
    assert!(tail.is_empty());
    let mut records = records.iter_mut();
    let prefix = [0xa0, 0xa1, 0xa2];
    let mut first = [0xff; 28];
    first[..3].copy_from_slice(&prefix);
    first[3..16].copy_from_slice(&[
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
    ]);
    let mut second = first;
    for byte in &mut second[3..16] {
        *byte += 0x10;
    }
    records.next().unwrap().copy_from_slice(&first);
    records.next().unwrap().copy_from_slice(&second);
    for record in records {
        record.fill(0xff);
    }

    let mut card = card_with(image);
    let mut chv1 = [
        0xa0, 0x28, 0, 1, 8, b'0', b'0', b'0', b'0', 255, 255, 255, 255,
    ];
    assert_eq!(card.transmit(&chv1), [0x90, 0]);
    let telecom = [0xa0, 0xa4, 0, 0, 2, 0x7f, 0x10];
    let adn = [0xa0, 0xa4, 0, 0, 2, 0x6f, 0x3a];
    card.reset_port();
    assert_eq!(card.transmit(&telecom), [0x9f, 22]);
    assert_eq!(card.transmit(&adn), [0x9f, 15]);
    assert_eq!(seek(&mut card, 0, &prefix[..1]), [0x98, 4]);
    chv1[1] = 0x20;
    assert_eq!(card.transmit(&chv1), [0x90, 0]);
    assert_eq!(seek(&mut card, 0, &prefix[..1]), [0x90, 0]);

    assert_eq!(card.transmit(&telecom), [0x9f, 22]);
    assert_eq!(card.transmit(&adn), [0x9f, 15]);
    type_two(&mut card, 0, &prefix[..1], 1);
    type_two(&mut card, 0, &prefix, 1);
    type_two(&mut card, 1, &prefix, 2);
    type_two(&mut card, 3, &first[..16], 1);
    type_two(&mut card, 2, &prefix, 2);
    assert_eq!(card.transmit(&adn), [0x9f, 15]);
    type_two(&mut card, 2, &prefix, 1);
    assert_eq!(card.transmit(&adn), [0x9f, 15]);
    type_two(&mut card, 3, &prefix, 2);
    let read_current = [0xa0, 0xb2, 0, 4, 28];
    let mut expected = second.to_vec();
    expected.extend_from_slice(&[0x90, 0]);
    assert_eq!(card.transmit(&read_current), expected);
    assert_eq!(seek(&mut card, 0x10, &first[1..6]), [0x94, 4]);
    assert_eq!(card.transmit(&read_current), expected);
    assert_eq!(card.transmit(&telecom), [0x9f, 22]);
    assert_eq!(card.transmit(&adn), [0x9f, 15]);
    assert_eq!(seek(&mut card, 0x10, &[0xff; 29]), [0x67, 0]);
}

#[test]
fn classic_get_response_ts_51017_procedure() {
    // TS 51.017 §6.6.2.18.4, TPR_SIM_CMD_GET.
    let mut image = fixture();
    add_classic_df(&mut image, 0x20);
    let mut card = card_with(image);
    card.reset_port();
    let mf = card.transmit(&[0xa0, 0xc0, 0, 0, 8]);
    assert_eq!(mf.len(), 10);
    assert_eq!(&mf[4..7], &[0x3f, 0, 1]);
    assert_eq!(mf.last_chunk(), Some(&[0x90, 0]));
    let status = card.transmit(&[0xa0, 0xf2, 0, 0, 22]);
    assert_eq!(status.len(), 24);
    assert_eq!(status.last_chunk(), Some(&[0x90, 0]));
    assert_eq!(card.transmit(&[0xa0, 0xc0, 0, 0, 5]), [0x6f, 0]);
}

#[test]
fn ts48_usim_advertised_services_select_their_files() {
    for variant in [
        "2.1_NoBERTLV",
        "2.1_BERTLV_v2",
        "2.3_NoBERTLV",
        "2.3_BERTLV",
    ] {
        check_usim_service_files(fixture_variant(variant), variant, None);
    }
}

#[test]
#[ignore = "requires the GBA, MBMS and multiple-USIM orders generated by prepare-lab.py"]
fn derived_usim_advertised_services_select_their_files() {
    for order in ["VESTA-GBA.der", "VESTA-MBMS.der", "VESTA-MULTIPLE-USIM.der"] {
        check_usim_service_files(lab_image(order), order, None);
    }
}

#[test]
fn tca_optional_usim_files_follow_their_service_declarations() {
    let order = include_bytes!("../../vesta-testkit/fixtures/tca/8.2.3.33-v3.der");
    let pin = b"\x00\x20\x00\x01\x0812345678";
    for with_user_mms in [false, true] {
        let mut image = vesta_profile::install(order).unwrap();
        let path = image
            .application_aids()
            .find(|aid| vesta_profile::is_usim_aid(aid))
            .and_then(|aid| image.adf(aid))
            .unwrap()
            .path
            .clone();
        // A deactivated EF remains selectable (TS 102 221 §11.1.14).
        if with_user_mms {
            image.set_active(&path, 0x6ff1, false).unwrap();
            // TS 31.102 §4.2.71 requires both services 52 and 55 for EF.MMSUCP.
            let ust = image.contents_mut(&path, 0x6f38).unwrap();
            assert_eq!(ust[6] & 0x48, 0x08);
            ust[6] |= 0x40;
        }
        let checked = check_usim_service_files(image, "TCA 8.2.3.33 v3", Some(pin));
        assert_eq!(checked, 75 + usize::from(with_user_mms));
    }
}

#[test]
fn est_follows_each_present_dialling_or_apn_file_with_no_declared_service() {
    let order = include_bytes!("../../vesta-testkit/fixtures/tca/8.2.3.33-v3.der");
    for present in [None, Some(0x6f3b), Some(0x6f4d), Some(0x6f57)] {
        let mut image = vesta_profile::install(order).unwrap();
        let aid = image
            .application_aids()
            .find(|a| vesta_profile::is_usim_aid(a))
            .unwrap()
            .to_vec();
        let path = image.adf(&aid).unwrap().path.clone();
        let ust = image.contents_mut(&path, 0x6f38).unwrap();
        ust.fill(0);
        // UST 33 must be set.
        ust[4] = 1;
        // Keep backing indices stable when changing the visible FIDs of this test image.
        for fid in [0x6f3b, 0x6f4d, 0x6f57] {
            if Some(fid) != present {
                let index = image.file_tree().entry_index(&path, fid).unwrap();
                image.files[index].fid = fid - 0x0100;
            }
        }
        let mut card = card_with(image);
        let count = check_selected_usim_files(
            &mut card,
            &aid,
            "EST applicability",
            Some(b"\x00\x20\x00\x01\x0812345678"),
        );
        assert_eq!(count, usize::from(present.is_some()), "{present:04x?}");
    }
}

fn check_usim_service_files(
    image: vesta_profile::InstalledProfile,
    order: &str,
    pin: Option<&[u8]>,
) -> usize {
    let aids: Vec<_> = image
        .application_aids()
        .filter(|aid| vesta_profile::is_usim_aid(aid))
        .map(<[u8]>::to_vec)
        .collect();
    assert!(!aids.is_empty(), "{order} has no USIM");
    let mut card = card_with(image);
    aids.iter()
        .map(|aid| check_selected_usim_files(&mut card, aid, order, pin))
        .sum()
}

fn check_selected_usim_files(
    card: &mut Card,
    aid: &[u8],
    order: &str,
    pin: Option<&[u8]>,
) -> usize {
    // TS 31.102 §4.2. Evaluate the applicability expression against the UST read over APDU.
    #[repr(u8)]
    enum Structure {
        Transparent = 1,
        LinearFixed = 2,
        Cyclic = 6,
        BerTlv = 0x39,
    }
    use Structure::*;
    select_with_fcp(card, 4, aid);
    if let Some(pin) = pin {
        assert_eq!(card.transmit(pin), [0x90, 0]);
    }
    let fcp = select_with_fcp(card, 0, &[0x6f, 0x38]);
    let fields = file_control::fields(&fcp);
    let length = u16::from_be_bytes(fields[&0x80].try_into().unwrap());
    let reply = card.transmit(&[0, 0xb0, 0, 0, u8::try_from(length).unwrap()]);
    let ust = reply.strip_suffix(&[0x90, 0]).unwrap();
    let available = |service: usize| {
        let bit = service - 1;
        ust.get(bit / 8)
            .is_some_and(|byte| byte & (1 << (bit % 8)) != 0)
    };
    // TS 31.102 §§4.2.24, 4.2.44 and 4.2.48 also require EST when
    // FDN, BDN or ACL exists independently of its service declaration.
    let est_required = [2, 6, 34, 35].into_iter().any(available)
        || [0x3b, 0x4d, 0x57].into_iter().any(|fid| {
            let sw = card.transmit(&[0, 0xa4, 0, 0x0c, 2, 0x6f, fid]);
            match sw.as_slice() {
                [0x90, 0] | [0x62, 0x83] => true,
                [0x6a, 0x82] => false,
                _ => panic!("{order}: SELECT 6F{fid:02X} returned {sw:02x?}"),
            }
        });
    let mut checked = 0;
    for (required, fid, structure, sfi) in [
        (available(20), 0x6f60, Transparent, Some(0x0a)), // EFPLMNwAcT
        (available(13), 0x6f37, Transparent, None),       // EFACMmax
        (available(13), 0x6f39, Cyclic, None),            // EFACM
        (available(17), 0x6f3e, Transparent, None),       // EFGID1
        (available(18), 0x6f3f, Transparent, None),       // EFGID2
        (available(19), 0x6f46, Transparent, None),       // EFSPN
        (available(13), 0x6f41, Transparent, None),       // EFPUCT
        (available(15), 0x6f45, Transparent, None),       // EFCBMI
        (available(29), 0x6f48, Transparent, Some(0x0e)), // EFCBMID
        (available(16), 0x6f50, Transparent, None),       // EFCBMIR
        (available(2) || available(89), 0x6f3b, LinearFixed, None), // EFFDN
        (available(10), 0x6f3c, LinearFixed, None),       // EFSMS
        (available(21), 0x6f40, LinearFixed, None),       // EFMSISDN
        (available(12), 0x6f42, LinearFixed, None),       // EFSMSP
        (available(10), 0x6f43, Transparent, None),       // EFSMSS
        (available(4) || available(89), 0x6f49, LinearFixed, None), // EFSDN
        (available(3), 0x6f4b, LinearFixed, None),        // EFEXT2
        (available(5), 0x6f4c, LinearFixed, None),        // EFEXT3
        (available(11), 0x6f47, LinearFixed, None),       // EFSMSR
        (available(9), 0x6f80, Cyclic, Some(0x14)),       // EFICI
        (available(8), 0x6f81, Cyclic, Some(0x15)),       // EFOCI
        (available(9), 0x6f82, Cyclic, None),             // EFICT
        (available(8), 0x6f83, Cyclic, None),             // EFOCT
        (available(44), 0x6f4e, LinearFixed, None),       // EFEXT5
        (available(14), 0x6f4f, LinearFixed, Some(0x16)), // EFCCP2
        (available(24), 0x6fb5, Transparent, None),       // EFeMLPP
        (available(25), 0x6fb6, Transparent, None),       // EFAaeM
        (available(6), 0x6f4d, LinearFixed, None),        // EFBDN
        (available(7), 0x6f55, LinearFixed, None),        // EFEXT4
        (available(6), 0x6f58, LinearFixed, None),        // EFCMI
        (est_required, 0x6f56, Transparent, Some(0x05)),  // EFEST
        (available(35), 0x6f57, Transparent, None),       // EFACL
        (available(36), 0x6f2c, Transparent, None),       // EFDCK
        (available(37), 0x6f32, Transparent, None),       // EFCNL
        (available(42), 0x6f61, Transparent, Some(0x11)), // EFOPLMNwACT
        (available(43), 0x6f62, Transparent, Some(0x13)), // EFHPLMNwAcT
        (available(45), 0x6fc5, LinearFixed, Some(0x19)), // EFPNN
        (available(46), 0x6fc6, LinearFixed, Some(0x1a)), // EFOPL
        (available(47), 0x6fc7, LinearFixed, None),       // EFMBDN
        (available(47), 0x6fc9, LinearFixed, None),       // EFMBI
        (available(48), 0x6fca, LinearFixed, None),       // EFMWIS
        (available(49), 0x6fcb, LinearFixed, None),       // EFCFIS
        (available(51), 0x6fcd, Transparent, Some(0x1b)), // EFSPDI
        (available(52), 0x6fce, LinearFixed, None),       // EFMMSN
        (available(53), 0x6fcf, LinearFixed, None),       // EFEXT8
        (available(52), 0x6fd0, Transparent, None),       // EFMMSICP
        (available(52), 0x6fd1, LinearFixed, None),       // EFMMSUP
        (available(52) && available(55), 0x6fd2, Transparent, None), // EFMMSUCP
        (available(56), 0x6fd3, LinearFixed, None),       // EFNIA
        (available(57), 0x6fb1, Transparent, None),       // EFVGCS
        (available(57), 0x6fb2, Transparent, None),       // EFVGCSS
        (available(58), 0x6fb3, Transparent, None),       // EFVBS
        (available(58), 0x6fb4, Transparent, None),       // EFVBSS
        (available(64), 0x6fd4, Transparent, None),       // EFVGCSCA
        (available(65), 0x6fd5, Transparent, None),       // EFVBSCA
        (available(68), 0x6fd6, Transparent, None),       // EFGBABP
        (available(69), 0x6fd7, LinearFixed, None),       // EFMSK
        (available(69), 0x6fd8, LinearFixed, None),       // EFMUK
        (available(68), 0x6fda, LinearFixed, None),       // EFGBANL
        (available(71), 0x6fd9, Transparent, Some(0x1d)), // EFEHPLMN
        (available(71) && available(73), 0x6fdb, Transparent, None), // EFEHPLMNPI
        (available(74), 0x6fdc, Transparent, None),       // EFLRPLMNSI
        (available(68) && available(76), 0x6fdd, LinearFixed, None), // EFNAFKCA
        (available(78), 0x6fde, Transparent, None),       // EFSPNI
        (available(79), 0x6fdf, LinearFixed, None),       // EFPNNI
        (available(80), 0x6fe2, LinearFixed, None),       // EFNCP-IP
        (available(85), 0x6fe3, Transparent, Some(0x1e)), // EFEPSLOCI
        (available(85), 0x6fe4, LinearFixed, Some(0x18)), // EFEPSNSC
        (available(96), 0x6fe8, Transparent, None),       // EFNASCONFIG
        (available(95), 0x6fe7, LinearFixed, None),       // EFUICCIARI
        (available(102), 0x6ff0, LinearFixed, None),      // EF.IAL
        (available(102), 0x6ff1, Cyclic, None),           // EF.IPS
        (available(102), 0x6ff2, LinearFixed, None),      // EF.IPD
        (available(97), 0x6fec, Transparent, None),       // EFPWS
        (available(106) && available(107), 0x6ff3, Transparent, None), // EFePDGId
        (available(106) && available(107), 0x6ff4, Transparent, None), // EFePDGSelection
        (available(111) && available(110), 0x6ff5, Transparent, None), // EFePDGIdEm
        (available(111) && available(110), 0x6ff6, Transparent, None), // EFePDGSelectionEm
        (available(114), 0x6ff7, Transparent, None),      // EFFromPreferred
        (available(115), 0x6ff8, BerTlv, None),           // EFIMSConfigData
        (available(116), 0x6ffb, LinearFixed, None),      // EFTVCONFIG
        (available(117), 0x6ff9, Transparent, None),      // EF3GPPPSDATAOFF
        (available(118), 0x6ffa, LinearFixed, None),      // EF3GPPPSDATAOFFservicelist
        (available(120), 0x6ffc, BerTlv, None),           // EFXCAPConfigData
        (available(121), 0x6ffd, Transparent, None),      // EFEARFCNList
        (available(134), 0x6ffe, BerTlv, None),           // EFMuDMiDConfigData
    ] {
        if !required {
            continue;
        }
        checked += 1;
        let [hi, lo] = u16::to_be_bytes(fid);
        let response = card.transmit(&[0, 0xa4, 0, 4, 2, hi, lo, 0]);
        let status = *response.last_chunk::<2>().unwrap();
        assert!(
            matches!(status, [0x90, 0] | [0x62, 0x83]),
            "{order}, EF {fid:04X}: {response:02x?}"
        );
        let fields = file_control::fields_with_status(&response, status);
        assert_eq!(
            matches!(fields[&0x8a], [4 | 6]),
            status == [0x62, 0x83],
            "{order}, EF {fid:04X}: inconsistent life cycle"
        );
        assert_eq!(fields[&0x83], [hi, lo]);
        assert_eq!(
            fields[&0x82][0] & 0x3f,
            structure as u8,
            "{order}, EF {fid:04X}"
        );
        if matches!(fid, 0x6ff0..=0x6ff2) {
            // TS 31.102 §§4.2.100–102 specify the record layout for service 102.
            let [_, _, hi, lo, records] = *fields[&0x82] else {
                panic!("{order}, EF {fid:04X}: expected a record descriptor");
            };
            let width = u16::from_be_bytes([hi, lo]);
            assert!(records > 0, "{order}, EF {fid:04X}: empty file");
            let valid_width = match fid {
                0x6ff0 => width >= 18,
                0x6ff1 => width == 4,
                _ => width >= 10,
            };
            assert!(valid_width, "{order}, EF {fid:04X}: record width {width}");
        }
        if let Some(expected) = sfi {
            assert_eq!(
                effective_sfi(fid, fields.get(&0x88).copied()),
                Some(expected),
                "{order}, EF {fid:04X}"
            );
        }
    }
    checked
}

#[test]
#[ignore = "requires the native DF.GSM order generated by prepare-lab.py"]
fn classic_status_ts_51017_procedure() {
    // TS 51.017 §6.6.2.2.4, TPR_SIM_FN_STATUS.
    fn status(card: &mut Card, fid: u16) -> Vec<u8> {
        let [hi, lo] = fid.to_be_bytes();
        let len = classic_select_len(card, fid);
        let data = card.transmit(&[0xa0, 0xf2, 0, 0, len]);
        assert_eq!(data.len(), usize::from(len) + 2);
        assert_eq!(data.last_chunk(), Some(&[0x90, 0]));
        assert_eq!(&data[4..6], &[hi, lo]);
        assert!(usize::from(data[12]) + 13 <= usize::from(len));
        data
    }

    let mut card = card_with(native_lab_image());
    let mut toggle = CLASSIC_VERIFY_CHV1;
    toggle[1] = 0x28;
    assert_eq!(card.transmit(&toggle), [0x90, 0]);
    card.reset_port();
    let gsm = status(&mut card, 0x7f20);
    assert_eq!(gsm[6], 2);
    assert_eq!(gsm[13] & 0x80, 0);
    assert_eq!(&gsm[14..16], &[0, 13]);
    assert_eq!(&gsm[18..22], &[0x83, 0x8a, 0x83, 0x8a]);
    let mf = status(&mut card, 0x3f00);
    assert_eq!(mf[6], 1);
    // MF contains DFs 7F10, 7F66 and 7F20 and seven EFs in this profile.
    assert_eq!(&mf[14..16], &[3, 7]);
    let mut wrong = CLASSIC_VERIFY_CHV1;
    wrong[5] = b'1';
    assert_eq!(card.transmit(&wrong), [0x98, 4]);
    let gsm = status(&mut card, 0x7f20);
    assert_eq!(&gsm[18..22], &[0x82, 0x8a, 0x83, 0x8a]);
    toggle[1] = 0x26;
    assert_eq!(card.transmit(&toggle), [0x90, 0]);
    let gsm = status(&mut card, 0x7f20);
    assert_eq!(gsm[13] & 0x80, 0x80);
    assert_eq!(&gsm[18..22], &[0x83, 0x8a, 0x83, 0x8a]);
}

#[path = "pin_status/retry_counters.rs"]
mod retry_counters;

#[path = "pin_status/classic_chv.rs"]
mod classic_chv;

#[path = "pin_status/classic_lifecycle.rs"]
mod classic_lifecycle;

#[path = "pin_status/classic_status_words.rs"]
mod classic_status_words;

#[path = "pin_status/classic_select.rs"]
mod classic_select;

#[path = "pin_status/classic_navigation.rs"]
mod classic_navigation;

#[path = "pin_status/classic_file_access.rs"]
mod classic_file_access;

#[path = "pin_status/classic_fdn.rs"]
mod classic_fdn;

#[test]
#[ignore = "requires the generated native DF.GSM order"]
fn classic_sleep_after_reset() {
    // TS 51.017 §6.6.2.17.4
    let mut card = card_with(native_lab_image());
    card.reset_port();
    assert_eq!(card.transmit(&[0xa0, 0xfa, 0, 0, 0]), [0x90, 0]);
}

#[path = "pin_status/classic_gprs.rs"]
mod classic_gprs;

#[path = "pin_status/classic_solsa.rs"]
mod classic_solsa;

#[test]
#[ignore = "requires the native PNN/OPL order generated by prepare-lab.py"]
fn classic_operator_list_refers_to_public_network_names() {
    // TS 51.011 §§10.3.41–42 and 11.5.23–24.
    let mut card = card_with(lab_image("VESTA-NATIVE-PNN.der"));
    let mut enable = CLASSIC_VERIFY_CHV1;
    enable[1] = 0x28;
    assert_eq!(card.transmit(&enable), [0x90, 0]);
    card.reset_port();
    classic_select_len(&mut card, 0x7f20);
    // Network names are publicly readable even while CHV1 is enabled.
    let pnn = classic_select_len(&mut card, 0x6fc5);
    let fci = card.transmit(&[0xa0, 0xc0, 0, 0, pnn]);
    assert_eq!(fci[8..11], [0x05, 0xf0, 0x55]);
    assert_eq!(fci[13..15], [1, 10]);
    let home = card.transmit(&[0xa0, 0xb2, 1, 4, 10]);
    assert_eq!(
        home,
        [0x43, 3, 0x90, 0, b'H', 255, 255, 255, 255, 255, 0x90, 0]
    );
    let opl = classic_select_len(&mut card, 0x6fc6);
    let fci = card.transmit(&[0xa0, 0xc0, 0, 0, opl]);
    assert_eq!(fci[8..11], [0x05, 0xf0, 0x55]);
    assert_eq!(fci[13..15], [1, 8]);
    let first = card.transmit(&[0xa0, 0xb2, 1, 4, 8]);
    assert_eq!(first, [0, 0xf1, 0x10, 0, 1, 255, 0xfe, 2, 0x90, 0]);
    let external = card.transmit(&[0xa0, 0xb2, 2, 4, 8]);
    assert_eq!(external, [0, 0xf1, 0x20, 0, 0, 255, 0xfe, 0, 0x90, 0]);
    classic_select_len(&mut card, 0x6fc5);
    let visited = card.transmit(&[0xa0, 0xb2, first[7], 4, 10]);
    assert_eq!(
        visited,
        [0x43, 3, 0x90, 0, b'V', 0x45, 3, 0x90, 0, b'R', 0x90, 0]
    );
    assert_eq!(card.transmit(&CLASSIC_VERIFY_CHV1), [0x90, 0]);
    classic_select_len(&mut card, 0x6f38);
    assert_eq!(card.transmit(&[0xa0, 0xb0, 0, 12, 1]), [0xf0, 0x90, 0]);
    classic_select_len(&mut card, 0x6fc6);
    let mut update = vec![0xa0, 0xdc, 1, 4, 8];
    update.extend_from_slice(&first[..8]);
    update[12] = 1;
    assert_eq!(card.transmit(&update), [0x98, 4]);
    let mut adm = vec![0, 0x20, 0, 10, 8];
    adm.extend([b'5'; 8]);
    assert_eq!(card.transmit(&adm), [0x90, 0]);
    assert_eq!(card.transmit(&update), [0x90, 0]);
    assert_eq!(
        card.transmit(&[0xa0, 0xb2, 1, 4, 8])
            .strip_suffix(&[0x90, 0]),
        Some(&update[5..])
    );
}

#[path = "pin_status/classic_broadcast_ids.rs"]
mod classic_broadcast_ids;

#[path = "pin_status/classic_voice_groups.rs"]
mod classic_voice_groups;

#[path = "pin_status/classic_bearer.rs"]
mod classic_bearer;

#[test]
fn ts48_usim_gsm_access_directory_matches_its_advertised_services() {
    // TS 31.102 §4.4.3. The four files are children of the selected USIM's DF.GSM-ACCESS.
    let image = fixture();
    let aid = image
        .application_aids()
        .find(|aid| aid.starts_with(vesta_profile::IMSI_USIM_PREFIX))
        .unwrap()
        .to_vec();
    let mut card = card_with(image);
    select_with_fcp(&mut card, 4, &aid);
    select_with_fcp(&mut card, 0, &[0x6f, 0x38]);
    let ust = card.transmit(&[0, 0xb0, 0, 3, 2]);
    assert_eq!(ust.last_chunk(), Some(&[0x90, 0]));
    assert_eq!(ust[0] & 4, 4); // 27
    assert_eq!(ust[1] & 0xc0, 0xc0); // 39, 40
    let mut pin = CLASSIC_VERIFY_CHV1;
    pin[0] = 0;
    let mut enable = pin;
    enable[1] = 0x28;
    assert_eq!(card.transmit(&enable), [0x90, 0]);
    for fid in [0x20, 0x52, 0x63, 0x64] {
        card.reset_port();
        select_with_fcp(&mut card, 4, &aid);
        select_with_fcp(&mut card, 0, &[0x5f, 0x3b]);
        let response = select_with_fcp(&mut card, 0, &[0x4f, fid]);
        let fcp = file_control::fields(&response);
        assert_eq!(fcp[&0x83], [0x4f, fid]);
        assert_eq!(fcp[&0x82][0] & 0x3f, 1);
        let size = u16::from_be_bytes(fcp[&0x80].try_into().unwrap());
        match fid {
            0x20 | 0x52 => {
                assert_eq!(size, 9);
                assert_eq!(fcp[&0x88], [if fid == 0x20 { 8 } else { 16 }]);
            }
            0x63 => assert!(size >= 2 && size.is_multiple_of(2)),
            _ => assert_eq!(size, 1),
        }
        let read = [0, 0xb0, 0, 0, size.try_into().unwrap()];
        assert_eq!(card.transmit(&read), [0x69, 0x82]);
        assert_eq!(card.transmit(&pin), [0x90, 0]);
        let value = card.transmit(&read);
        let data = value.strip_suffix(&[0x90, 0]).unwrap();
        assert_eq!(data.len(), usize::from(size));
        if matches!(fid, 0x20 | 0x52) {
            assert_eq!(data[8], 7);
        }
        let mut update = vec![0, 0xd6, 0, 0, read[4]];
        update.extend_from_slice(data);
        if fid == 0x64 {
            assert_eq!(card.transmit(&update), [0x69, 0x82]);
            let mut adm = vec![0, 0x20, 0, 10, 8];
            adm.extend([b'5'; 8]);
            assert_eq!(card.transmit(&adm), [0x90, 0]);
        }
        assert_eq!(card.transmit(&update), [0x90, 0]);
    }
}

#[test]
fn ts48_apn_list_and_enable_bit_require_pin2() {
    // TS 31.102 §§4.2.47–48 and 5.3.14: the ME edits the list and
    // independently enables/disables ACL in EST without altering FDN or BDN.
    let aid = [0xa0, 0, 0, 0, 0x87, 0x10, 2, 0xff, 0x49, 0xff, 5, 0x89];
    let pin = [0, 0x20, 0, 1, 8, b'0', b'0', b'0', b'0', 255, 255, 255, 255];
    let pin2 = [
        0, 0x20, 0, 0x81, 8, b'9', b'9', b'9', b'9', 255, 255, 255, 255,
    ];
    let ok = [0x90, 0];
    let denied = [0x69, 0x82];
    let read_est = [0, 0xb0, 0x85, 0, 1]; // SFI 05 in the selected ADF
    let mut enable = pin;
    enable[1] = 0x28;
    for version in [
        "2.1_NoBERTLV",
        "2.1_BERTLV_v2",
        "2.3_NoBERTLV",
        "2.3_BERTLV",
    ] {
        let mut card = card_with(fixture_variant(version));
        select_with_fcp(&mut card, 4, &aid);
        select_with_fcp(&mut card, 0, &[0x6f, 0x38]);
        let ust = card.transmit(&[0, 0xb0, 0, 4, 1]);
        assert_eq!(ust.last_chunk(), Some(&ok));
        assert_eq!(ust[0] & 6, 6); // UST 34 and 35
        assert_eq!(card.transmit(&enable), ok);
        card.reset_port();
        select_with_fcp(&mut card, 4, &aid);
        assert_eq!(card.transmit(&read_est), denied);
        select_with_fcp(&mut card, 0, &[0x6f, 0x57]);
        let read = [0, 0xb0, 0, 0, 11];
        assert_eq!(card.transmit(&read), denied);
        assert_eq!(card.transmit(&pin), ok);
        let empty = card.transmit(&read);
        assert_eq!(empty.last_chunk(), Some(&ok));
        assert_eq!(empty[0], 0);
        // Two entries: the labels of "ims" and the network-provided APN.
        let list = [2, 0xdd, 4, 3, b'i', b'm', b's', 0xdd, 0, 255, 255];
        let write = [&[0, 0xd6, 0, 0, 11], list.as_slice()].concat();
        assert_eq!(card.transmit(&write), denied);
        assert_eq!(card.transmit(&pin2), ok);
        assert_eq!(card.transmit(&write), ok);
        let initial = card.transmit(&read_est);
        assert_eq!(initial, [0, 0x90, 0]);
        assert_eq!(card.transmit(&[0, 0xd6, 0x85, 0, 1, 4]), ok);
        card.reset_port();
        select_with_fcp(&mut card, 4, &aid);
        assert_eq!(card.transmit(&pin), ok);
        assert_eq!(card.transmit(&read_est), [4, 0x90, 0]);
        select_with_fcp(&mut card, 0, &[0x6f, 0x57]);
        assert_eq!(
            card.transmit(&read).strip_suffix(&ok),
            Some(list.as_slice())
        );
        let disable = [0, 0xd6, 0x85, 0, 1, 0];
        assert_eq!(card.transmit(&disable), denied);
        assert_eq!(card.transmit(&pin2), ok);
        assert_eq!(card.transmit(&disable), ok);
        assert_eq!(card.transmit(&read_est), initial);
        select_with_fcp(&mut card, 0, &[0x6f, 0x57]);
        assert_eq!(
            card.transmit(&read).strip_suffix(&ok),
            Some(list.as_slice())
        );
    }
}

#[test]
fn ts48_usim_platform_directory_and_session_follow_ts_31122() {
    // TS 31.101 §§4.1 and 13, TS 31.122 §§8.1.1.4 and 8.4.1.4.
    for version in [
        "2.1_NoBERTLV",
        "2.1_BERTLV_v2",
        "2.3_NoBERTLV",
        "2.3_BERTLV",
    ] {
        let image = fixture_variant(version);
        let mut applications: std::collections::BTreeSet<Vec<u8>> = image
            .application_aids()
            .filter(|aid| aid.starts_with(&[0xa0, 0, 0, 0, 0x87]))
            .map(<[u8]>::to_vec)
            .collect();
        assert_eq!(applications.len(), 2);
        let mut card = card_with(image);
        card.reset_port();
        for fid in [0x2fe2u16, 0x2f05, 0x2f06, 0x2f08] {
            let response = select_with_fcp(&mut card, 0, &fid.to_be_bytes());
            assert_eq!(file_control::fields(&response)[&0x83], fid.to_be_bytes());
        }
        let fcp = select_with_fcp(&mut card, 0, &[0x2f, 0]);
        let fields = file_control::fields(&fcp);
        let descriptor = fields[&0x82];
        assert_eq!(descriptor[..3], [0x42, 0x21, 0]);
        let mut usim = Vec::new();
        for _ in 0..descriptor[4] {
            let reply = card.transmit(&[0, 0xb2, 0, 2, descriptor[3]]);
            let record = reply.strip_suffix(&[0x90, 0]).unwrap();
            if record.iter().all(|&b| b == 255) {
                continue;
            }
            assert_eq!(record[0], 0x61);
            let (entry, padding) = record[2..].split_at(usize::from(record[1]));
            assert!(padding.iter().all(|&b| b == 255));
            // The four TS.48 fixtures use short-form TLVs in every EF.DIR entry.
            let mut objects = std::collections::BTreeMap::new();
            let mut rest = entry;
            while let [tag, len, tail @ ..] = rest {
                let (value, next) = tail.split_at(usize::from(*len));
                assert!(objects.insert(*tag, value).is_none());
                rest = next;
            }
            assert!(rest.is_empty());
            let aid = objects[&0x4f];
            if aid.starts_with(&[0xa0, 0, 0, 0, 0x87]) {
                assert!(applications.remove(aid));
                assert!(!objects[&0x50].is_empty());
                assert!(!objects.contains_key(&0x51));
                if vesta_profile::is_usim_aid(aid) {
                    usim = aid.to_vec();
                }
            }
        }
        assert!(applications.is_empty());
        let selected = select_with_fcp(&mut card, 4, &usim);
        // TS 31.122 §8.2.3.4. These TS.48 USIMs omit the optional A5/82.
        assert!(!file_control::fields(&selected).contains_key(&0xa5));
        assert_eq!(card.transmit(&[0xa0, 0xf2, 0, 0, 0]), [0x6e, 0]);
        assert_eq!(card.transmit(&[0x80, 0xf2, 0, 0x0c]), [0x90, 0]);
    }
}

#[test]
fn ts48_all_installed_usim_files_expose_referenced_security_attributes() {
    // TS 31.122 §8.3.4 procedure 2: include optional and nested EFs.
    let aid = [0xa0, 0, 0, 0, 0x87, 0x10, 2, 0xff, 0x49, 0xff, 5, 0x89];
    for (version, expected_files) in [
        ("2.1_NoBERTLV", 100),
        ("2.1_BERTLV_v2", 101),
        ("2.3_NoBERTLV", 100),
        ("2.3_BERTLV", 101),
    ] {
        let image = fixture_variant(version);
        let root = &image.adf(&aid).unwrap().path;
        let fids: std::collections::BTreeSet<_> = image.files.iter().map(|f| f.fid).collect();
        let mut paths = Vec::new();
        for directory in image.directories().filter(|d| d.path.starts_with(root)) {
            for &fid in &fids {
                if let Some(file) = image.entry(&directory.path, fid) {
                    assert!(
                        image
                            .file_tree()
                            .access_rule(&directory.path, file)
                            .is_some_and(|rule| !rule.is_empty() && rule[0] != 0xff),
                        "{version}: EF {fid:04x} under {:02x?} lacks its referenced rule",
                        directory.path
                    );
                    paths.push((directory.path[root.len()..].to_vec(), fid));
                }
            }
        }
        assert_eq!(paths.len(), expected_files);
        let mut card = card_with(image);
        for (path, fid) in paths {
            select_with_fcp(&mut card, 4, &aid);
            let (components, remainder) = path.as_chunks::<2>();
            assert!(
                remainder.is_empty(),
                "incomplete file identifier in {path:02x?}"
            );
            for component in components {
                select_with_fcp(&mut card, 0, component);
            }
            let fcp = select_with_fcp(&mut card, 0, &fid.to_be_bytes());
            let fields = file_control::fields(&fcp);
            assert_eq!(fields[&0x83], fid.to_be_bytes());
            let security = fields
                .get(&0x8b)
                .expect("missing referenced security attributes");
            assert!(
                matches!(security, [0x6f | 0x2f, 6, 1..=254]),
                "{version}, {path:02x?}, {fid:04x}: {security:02x?}"
            );
        }
    }
}

#[path = "pin_status/usim_5gs_services.rs"]
mod usim_5gs_services;
#[path = "pin_status/usim_v2x.rs"]
mod usim_v2x;

#[path = "pin_status/usim_snpn.rs"]
mod usim_snpn;

#[path = "pin_status/usim_pairing.rs"]
mod usim_pairing;

#[path = "pin_status/usim_broadcast.rs"]
mod usim_broadcast;

#[path = "pin_status/usim_sms_storage.rs"]
mod usim_sms_storage;

#[test]
#[ignore = "requires the four USIM33 lab orders without the optional CSIM PE"]
fn csim_without_optional_files_declares_only_voice_call_control() {
    for order in [
        "VESTA-USIM33.der",
        "VESTA-USIM33-5GS-SETTINGS.der",
        "VESTA-USIM33-CAG-SOR.der",
        "VESTA-USIM33-DRI.der",
    ] {
        let mut card = card_with(lab_image(order));
        let select = [0, 0xa4, 4, 13, 7, 0xa0, 0, 0, 3, 0x43, 0x10, 2];
        assert_eq!(card.transmit(&select), [0x90, 0], "{order}");
        assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, 0x32]), [0x90, 0]);
        assert_eq!(
            card.transmit(&[0, 0xb0, 0, 0, 10]),
            [0, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0x90, 0],
            "{order}",
        );
        assert_eq!(
            card.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, 0x41]),
            [0x6a, 0x82]
        );
    }
}
