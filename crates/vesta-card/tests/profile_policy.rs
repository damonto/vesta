//! Profile policy enforcement and the CAT exchanges that commit a Profile switch.
use std::{path::Path, process::Command};
use vesta_card::{
    Card, CardProfile, ProfileDetails, ProfilePolicyRules, RulesAuthorisationTable, ISDR,
};

const OP1: &[u8] = include_bytes!("../../vesta-testkit/fixtures/rsp/sgp23-operational1.der");
const OP2: &[u8] = include_bytes!("../../vesta-testkit/fixtures/rsp/sgp23-operational2.der");
const OP3: &[u8] = include_bytes!("../../vesta-testkit/fixtures/rsp/sgp23-operational3.der");

// SGP.23-1 #R_DEFAULT_RAT: both PPRs for any PLMN and GIDs, with consent.
const RAT: &[u8] = &[
    0xbf, 0x43, 25, 0xa0, 23, 0x30, 21, 0x80, 2, 5, 0x60, 0xa1, 11, 0x30, 9, 0x80, 3, 0xee, 0xee,
    0xee, 0x81, 0, 0x82, 0, 0x82, 2, 7, 0x80,
];

fn load_fixture() -> Vec<u8> {
    let zip = Path::new(
        "../vesta-testkit/fixtures/standards/GSMA_TS48_eSIM_GTP_Profile_Package-v2.0.zip",
    );
    let file = Command::new("unzip")
        .arg("-p")
        .arg(zip)
        .arg("TS48 V2 eSIM_GTP_SAIP2.1_NoBERTLV.rename2der")
        .output()
        .unwrap();
    assert!(file.status.success());
    file.stdout
}

fn add_profile(card: &mut Card, upp: &[u8], id: u8, class: u8, enabled: bool, rules: u8) {
    card.add_profile(new_profile(upp, id, class, enabled, rules))
        .unwrap();
}

fn profile_aid(id: u8) -> [u8; 16] {
    vesta_card::isdp_aid(0x10 + u16::from(id)).unwrap()
}

fn switch_fields(id: u8, refresh: u8) -> Vec<u8> {
    [
        &[0xa0, 18, 0x4f, 16][..],
        &profile_aid(id),
        &[0x81, 1, refresh],
    ]
    .concat()
}

fn new_profile(upp: &[u8], id: u8, class: u8, enabled: bool, rules: u8) -> CardProfile {
    let mut profile = fixture_profile(upp, id, class, enabled, rules);
    profile.image.iccid[9] = id;
    profile
}

fn fixture_profile(
    upp: &[u8],
    slot_offset: u8,
    class: u8,
    enabled: bool,
    rules: u8,
) -> CardProfile {
    CardProfile {
        image: vesta_profile::install(upp).unwrap().into(),
        details: ProfileDetails {
            policy: ProfilePolicyRules::from_mask(rules).unwrap(),
            ..Default::default()
        },
        isdp_aid: profile_aid(slot_offset).to_vec(),
        class,
        enabled,
        name: Some(String::new()),
        nickname: String::new(),
        provider: Some(String::new()),
    }
}

fn select(card: &mut Card) {
    let mut select = vec![0, 0xa4, 4, 0x0c, 16];
    select.extend(ISDR);
    assert_eq!(card.transmit(&select), [0x90, 0]);
}

fn store(card: &mut Card, tag: u8, value: &[u8]) -> Vec<u8> {
    let mut apdu = vec![
        0x80,
        0xe2,
        0x91,
        0,
        3 + value.len() as u8,
        0xbf,
        tag,
        value.len() as u8,
    ];
    apdu.extend(value);
    apdu.push(0);
    card.transmit(&apdu)
}

fn manage(card: &mut Card, tag: u8, id: u8, expected_result: u8) {
    let value = if tag == 0x33 {
        [&[0x4f, 16][..], &profile_aid(id)].concat()
    } else {
        switch_fields(id, 0)
    };
    select(card);
    assert_eq!(
        store(card, tag, &value),
        [0xbf, tag, 3, 0x80, 1, expected_result, 0x90, 0]
    );
}

// SGP.22 §§5.7.16–18: SEP alternate STORE DATA has no Le or response data.
fn case3(card: &mut Card, tag: u8, selector: &[u8], refresh: bool) -> Vec<u8> {
    let mut value = Vec::new();
    if tag != 0x33 {
        value.extend([0xa0, u8::try_from(selector.len()).unwrap()]);
    }
    value.extend_from_slice(selector);
    if tag != 0x33 {
        value.extend([0x81, 1, if refresh { 0xff } else { 0 }]);
    }
    let len = u8::try_from(value.len()).unwrap();
    let mut apdu = vec![0x80, 0xe2, 0x90, 0, len + 3, 0xbf, tag, len];
    apdu.extend(value);
    card.transmit(&apdu)
}

#[test]
fn memory_reset_forgets_the_ecat_key_even_when_the_same_profile_is_reinstalled() {
    let upp = load_fixture();
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    let profile = new_profile(&upp, 1, 2, true, 0);
    let iccid = profile.wire_iccid();
    let aid = profile.image.application_aids().next().unwrap().to_vec();
    card.add_profile(profile).unwrap();
    card.configure_ecat_integrity(iccid, &aid, b"T", "A", [0x42; 32])
        .unwrap();
    let requested_event = |card: &mut Card| {
        card.power_on();
        let mut caps = [0; 37];
        caps[..5].copy_from_slice(&[0x80, 0x10, 0, 0, 32]);
        caps[9] = 1;
        caps[35] = 0x80;
        caps[36] = 0x20;
        assert_eq!(card.transmit(&caps), [0x91, 14]);
        let command = card.transmit(&[0x80, 0x12, 0, 0, 14]);
        assert_eq!(&command[11..13], &[0x99, 1]);
        assert_eq!(&command[14..], &[0x90, 0]);
        card.power_off();
        command[13]
    };
    assert_eq!(requested_event(&mut card), 0x1b);
    assert_eq!(card.apply_memory_reset(0x40), 1);
    assert_eq!(requested_event(&mut card), 0x1b);
    assert_eq!(card.apply_memory_reset(0x80), 0);
    add_profile(&mut card, &upp, 1, 2, true, 0);
    assert_eq!(requested_event(&mut card), 0x19);
}

#[test]
fn sep_case3_lifecycle_reports_status_and_changes_only_the_target_profile() {
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.add_profile(fixture_profile(OP1, 0, 2, false, 0))
        .unwrap();
    card.add_profile(fixture_profile(OP2, 1, 2, false, 0))
        .unwrap();
    let target = [0x98, 0x92, 0x09, 0x01, 0x21, 0x43, 0x65, 0x87, 0x09, 0xf5];
    let other = [0x98, 0x92, 0x09, 0x01, 0x32, 0x54, 0x76, 0x98, 0x10, 0xf9];
    let aid = [&[0x4f, 16][..], &profile_aid(0)].concat();
    let iccid = [&[0x5a, 10][..], &target].concat();
    card.power_on();
    assert_eq!(
        card.transmit(&[0x80, 0xaa, 0, 0, 5, 0xa9, 3, 0x83, 1, 7]),
        [0x90, 0]
    );
    for (tag, selector, status, target_enabled) in [
        (0x31, &aid, [0x90, 0], Some(true)),
        (0x31, &iccid, [0x69, 0x85], Some(true)),
        (0x33, &aid, [0x69, 0x85], Some(true)),
        (0x32, &iccid, [0x90, 0], Some(false)),
        (0x32, &aid, [0x69, 0x85], Some(false)),
        (0x33, &iccid, [0x90, 0], None),
        (0x33, &aid, [0x6a, 0x82], None),
        (0x32, &iccid, [0x6a, 0x82], None),
        (0x31, &aid, [0x6a, 0x82], None),
    ] {
        select(&mut card);
        assert_eq!(case3(&mut card, tag, selector, false), status);
        let enabled = |id| {
            card.profiles()
                .iter()
                .find(|p| p.wire_iccid() == id)
                .map(|p| p.enabled)
        };
        assert_eq!(enabled(target), target_enabled);
        assert_eq!(enabled(other), Some(false));
    }
}

#[test]
fn sep_case3_waits_for_refresh_and_reports_cat_busy() {
    for (tag, enabled) in [(0x31, false), (0x32, true)] {
        let mut card = Card::new(vesta_card::Eid::EXAMPLE);
        card.add_profile(fixture_profile(OP1, 0, 2, enabled, 0))
            .unwrap();
        card.power_on();
        assert_eq!(
            card.transmit(&[0x80, 0xaa, 0, 0, 5, 0xa9, 3, 0x83, 1, 7]),
            [0x90, 0]
        );
        assert_eq!(card.transmit(&[0x80, 0x10, 0, 0, 3, 0, 0, 0x80]), [0x90, 0]);
        select(&mut card);
        let aid = [&[0x4f, 16][..], &profile_aid(0)].concat();
        assert_eq!(case3(&mut card, tag, &aid, true), [0x91, 11]);
        assert_eq!(case3(&mut card, tag, &aid, false), [0x93, 0]);
        assert_eq!(card.profiles()[0].enabled, enabled);
        assert_eq!(
            card.transmit(&[0x80, 0x12, 0, 0, 11]),
            [0xd0, 9, 0x81, 3, 1, 1, 4, 0x82, 2, 0x81, 0x82, 0x90, 0]
        );
        assert_eq!(card.profiles()[0].enabled, enabled);
        assert_eq!(
            card.transmit(&[
                0x80, 0x14, 0, 0, 12, 0x81, 3, 1, 1, 4, 0x82, 2, 0x82, 0x81, 0x83, 1, 0
            ]),
            [0x90, 0]
        );
        assert_eq!(card.profiles()[0].enabled, !enabled);
    }
}

#[test]
fn mep_and_ppr1_rules_are_mutually_exclusive_in_either_setup_order() {
    let rat = RulesAuthorisationTable::parse(RAT).unwrap();
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.set_highest_port(1).unwrap();
    assert_eq!(card.set_rat(rat.clone()), Err(vesta_card::Sw::DATA));
    assert_eq!(
        card.rat().as_der(),
        RulesAuthorisationTable::default().as_der()
    );

    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.set_rat(rat).unwrap();
    assert_eq!(card.set_highest_port(1), Err(vesta_card::Sw::DATA));
    assert_eq!(card.port_states().count(), 1);
    add_profile(&mut card, &load_fixture(), 1, 2, false, 0);
    assert_eq!(
        card.set_rat(RulesAuthorisationTable::default()),
        Err(vesta_card::Sw::CONDITIONS)
    );
    assert_eq!(card.rat().as_der(), RAT);
}

#[test]
fn native_installation_preserves_profile_info_bounds() {
    let upp = load_fixture();
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    let at_limits = || {
        let mut profile = new_profile(&upp, 1, 2, false, 0);
        profile.provider = Some("供".repeat(32));
        profile.name = Some("名".repeat(64));
        profile.nickname = "称".repeat(64);
        profile.details.icon_type = Some(1);
        profile.details.icon = Some((0..=255).cycle().take(1024).collect());
        profile
    };
    let invalid_edits: [fn(&mut CardProfile); 16] = [
        |p| p.isdp_aid.truncate(5),
        |p| p.isdp_aid[14] = 0x0f,
        |p| p.isdp_aid[15] = 1,
        |p| p.isdp_aid[12] = 1,
        |p| p.details.dp_proprietary_data = Some(vec![0xb8, 2, 6, 0]),
        |p| p.details.vendor_services = Some(vec![0x30, 0]),
        |p| p.details.owner = Some(vec![]),
        |p| p.details.owner = Some(vec![0x80, 3, 0xab, 0xf3, 0x54]),
        |p| p.details.owner = Some(vec![0x80, 3, 0xee, 0xee, 0xee]),
        |p| p.details.subscriptions.push((0x10, "https://bad".into())),
        |p| p.provider.as_mut().unwrap().push('a'),
        |p| p.name.as_mut().unwrap().push('a'),
        |p| p.nickname.push('a'),
        |p| p.details.icon_type = Some(2),
        |p| p.details.icon_type = None,
        |p| p.details.icon.as_mut().unwrap().push(0),
    ];
    for edit in invalid_edits {
        let mut profile = at_limits();
        edit(&mut profile);
        assert_eq!(card.add_profile(profile), Err(vesta_card::Sw::DATA));
        assert!(card.profiles().is_empty());
    }
    let profile = at_limits();
    // SGP.22 §5.7.15 DER headers independently checked with the ASN.1 module.
    let mut expected = vec![
        0xbf, 0x2d, 0x82, 0x05, 0xf7, 0xa0, 0x82, 0x05, 0xf3, 0xe3, 0x82, 0x05, 0xef, 0x90, 0x81,
        0xc0,
    ];
    expected.extend_from_slice(profile.nickname.as_bytes());
    expected.extend([0x91, 0x60]);
    expected.extend_from_slice(profile.provider.as_ref().unwrap().as_bytes());
    expected.extend([0x92, 0x81, 0xc0]);
    expected.extend_from_slice(profile.name.as_ref().unwrap().as_bytes());
    expected.extend([0x93, 1, 1, 0x94, 0x82, 4, 0]);
    expected.extend_from_slice(profile.details.icon.as_ref().unwrap());
    card.add_profile(profile).unwrap();
    card.power_on();
    assert_eq!(
        card.transmit(&[0x80, 0xaa, 0, 0, 5, 0xa9, 3, 0x83, 1, 7]),
        [0x90, 0]
    );
    select(&mut card);
    let mut reply = store(&mut card, 0x2d, &[0x5c, 5, 0x90, 0x91, 0x92, 0x93, 0x94]);
    let mut received = Vec::new();
    loop {
        let (chunk, sw) = reply.split_at(reply.len() - 2);
        received.extend_from_slice(chunk);
        if sw == [0x90, 0] {
            break;
        }
        assert_eq!(sw[0], 0x61);
        assert!(!chunk.is_empty() && received.len() < expected.len());
        reply = card.transmit(&[0, 0xc0, 0, 0, sw[1]]);
    }
    assert_eq!(received, expected);
}

#[test]
fn notification_recipients_must_be_dns_names() {
    for (address, valid) in [
        ("notify.example.", true),
        ("", false),
        ("notify..example", false),
        ("https://notify.example/path", false),
    ] {
        let mut entry = vec![
            0x30,
            6 + address.len() as u8,
            0x80,
            2,
            4,
            0x10,
            0x81,
            address.len() as u8,
        ];
        entry.extend_from_slice(address.as_bytes());
        assert_eq!(vesta_card::parse_subscriptions(&entry).is_ok(), valid);
    }
}

#[test]
fn profile_info_selects_each_requested_field_once() {
    let upp = load_fixture();
    for (size, encoded) in [
        (0, &[0][..]),
        (127, &[127]),
        (128, &[0, 128]),
        (32_768, &[0, 128, 0]),
        (u32::MAX, &[0, 255, 255, 255, 255]),
    ] {
        let mut card = Card::new(vesta_card::Eid::EXAMPLE);
        let mut profile = new_profile(&upp, 1, 2, false, 0);
        profile.details.size = size;
        card.add_profile(profile).unwrap();
        card.power_on();
        assert_eq!(
            card.transmit(&[0x80, 0xaa, 0, 0, 5, 0xa9, 3, 0x83, 1, 7]),
            [0x90, 0]
        );
        select(&mut card);
        let fields = [0x95, 1, 2, 0x9f, 0x25, encoded.len() as u8];
        let n = (fields.len() + encoded.len()) as u8;
        let expected = [
            &[0xbf, 0x2d, n + 4, 0xa0, n + 2, 0xe3, n][..],
            &fields,
            encoded,
            &[0x90, 0],
        ]
        .concat();
        let tags = [
            0x5c, 10, 0x9f, 0x25, 0x9f, 0x81, 0x01, 0x95, 0x9f, 0x25, 0x95, 0x01,
        ];
        let expected = if cfg!(feature = "rsp-v3") {
            expected
        } else {
            vec![0xbf, 0x2d, 7, 0xa0, 5, 0xe3, 3, 0x95, 1, 2, 0x90, 0]
        };
        assert_eq!(store(&mut card, 0x2d, &tags), expected);
        assert_eq!(store(&mut card, 0x2d, &[0x5c, 2, 0x95, 0x9f]), [0x6a, 0x80]);
    }
}

#[test]
fn profile_info_reports_enabled_ports_only_for_local_mep_profiles() {
    use vesta_card::lsi::MepMode::{A1, A2, B};

    // SGP.23-1 Annex D: ICCID_OP_PROF1, ICCID_OP_PROF2 and ICCID_OP_PROF3.
    let packages = [
        (
            OP1,
            [0x98, 0x92, 0x09, 0x01, 0x21, 0x43, 0x65, 0x87, 0x09, 0xf5],
        ),
        (
            OP2,
            [0x98, 0x92, 0x09, 0x01, 0x32, 0x54, 0x76, 0x98, 0x10, 0xf9],
        ),
        (
            OP3,
            [0x98, 0x92, 0x09, 0x01, 0x43, 0x65, 0x87, 0x09, 0x21, 0xf5],
        ),
    ];
    for (mode, first, second) in [(A1, 1, 2), (A2, 1, 2), (A2, 2, 1), (B, 0, 1)] {
        let mut card = Card::new(vesta_card::Eid::EXAMPLE);
        card.set_port_layout(first.max(second), mode).unwrap();
        let mut entries = Vec::new();
        for (index, ((upp, iccid), port)) in packages
            .into_iter()
            .zip([Some(first), Some(second), None])
            .enumerate()
        {
            let mut profile = fixture_profile(upp, index as u8 + 1, 2, port.is_some(), 0);
            profile.details.esim_port = port.unwrap_or_default();
            if index == 2 {
                profile.nickname = "Nickname 3".into();
            }
            let mut fields = vec![0x5a, 10];
            fields.extend(iccid);
            fields.extend([0x9f, 0x70, 1, u8::from(port.is_some())]);
            if let Some(port) = port.filter(|_| cfg!(feature = "rsp-v3")) {
                fields.extend([0x9f, 0x24, 1, port]);
            }
            entries.extend([0xe3, fields.len() as u8]);
            entries.extend(fields);
            card.add_profile(profile).unwrap();
        }
        let len = entries.len() as u8;
        let mut expected = vec![0xbf, 0x2d, len + 2, 0xa0, len];
        expected.extend(entries);
        expected.extend([0x90, 0]);
        card.power_on();
        for command_port in 0..=u8::from(mode == B) {
            card.select_port(command_port).unwrap();
            assert_eq!(
                card.transmit(&[0x80, 0xaa, 0, 0, 5, 0xa9, 3, 0x83, 1, 7]),
                [0x90, 0]
            );
            select(&mut card);
            assert_eq!(
                store(&mut card, 0x2d, &[0x5c, 5, 0x5a, 0x9f, 0x70, 0x9f, 0x24]),
                expected
            );
            // Deselect ISD-R before changing the command port.
            assert_eq!(card.transmit(&[0, 0xa4, 0, 0x0c, 2, 0x3f, 0]), [0x90, 0]);
        }
    }
}

#[test]
fn isdr_select_reports_enabled_profiles_across_mep_ports() {
    use vesta_card::lsi::MepMode::{A1, A2, B};

    let upp = load_fixture();
    for mode in [A1, A2, B] {
        for enabled in [false, true] {
            let mut card = Card::new(vesta_card::Eid::EXAMPLE);
            card.set_port_layout(1, mode).unwrap();
            let mut profile = new_profile(&upp, 1, 2, enabled, 0);
            profile.details.esim_port = 1;
            card.add_profile(profile).unwrap();
            card.power_on();

            // SGP.22 §5.7.1: enabledProfile describes the whole eUICC, including
            // on port 0 when the only enabled Profile is assigned to port 1.
            for port in [0, 1] {
                card.select_port(port).unwrap();
                assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
                let select = [&[1, 0xa4, 4, 0, 16][..], &ISDR, &[0]].concat();
                let response = card.transmit(&select);
                if port == 1 && mode != B {
                    assert_eq!(response, [0x6a, 0x82]);
                } else {
                    let (len, template): (u8, &[u8]) = if !cfg!(feature = "rsp-v3") {
                        // v2.5 has optional LPAe support here. This card uses LPAd.
                        (31, &[0xe0, 5, 0x82, 3, 2, 5, 0])
                    } else if enabled {
                        (35, &[0xe0, 9, 0x82, 3, 2, 1, 0, 3, 2, 5, 0x20])
                    } else {
                        (34, &[0xe0, 8, 0x82, 3, 2, 1, 0, 3, 1, 0])
                    };
                    let expected = [
                        &[0x6f, len, 0x84, 16][..],
                        &ISDR,
                        &[0xa5, 4, 0x9f, 0x65, 1, 0xff],
                        template,
                        &[0x90, 0],
                    ]
                    .concat();
                    assert_eq!(
                        response, expected,
                        "{mode:?} port {port}, enabled {enabled}"
                    );
                }
                assert_eq!(card.transmit(&[0, 0x70, 0x80, 1]), [0x90, 0]);
            }
        }
    }
}

#[test]
fn mep_a1_checks_profile_policy_before_requesting_cross_port_refresh() {
    let upp = load_fixture();
    for (policy, target_policy, result) in [
        (ProfilePolicyRules::PPR1, 0, 3),
        (0, ProfilePolicyRules::PPR2, 7),
        (0, 0, 7),
    ] {
        let mut card = Card::new(vesta_card::Eid::EXAMPLE);
        card.set_port_layout(1, vesta_card::lsi::MepMode::A1)
            .unwrap();
        let mut current = new_profile(&upp, 1, 2, true, policy);
        current.details.esim_port = 1;
        card.add_profile(current).unwrap();
        add_profile(&mut card, &upp, 2, 2, false, target_policy);
        card.power_on();
        card.select_port(1).unwrap();
        assert_eq!(card.transmit(&[0x80, 0x10, 0, 0, 3, 0, 0, 0x80]), [0x90, 0]);
        card.select_port(0).unwrap();
        assert_eq!(
            card.transmit(&[0x80, 0xaa, 0, 0, 5, 0xa9, 3, 0x83, 1, 7]),
            [0x90, 0]
        );
        select(&mut card);
        if cfg!(feature = "rsp-v2") {
            let mut enable = switch_fields(2, 0xff);
            enable.extend([0x82, 1, 1]);
            assert_eq!(store(&mut card, 0x31, &enable), [0x6a, 0x80]);
            assert_eq!(card.profiles()[0].assigned_port(), Some(1));
            assert!(!card.profiles()[1].enabled);
            continue;
        }
        for (tag, id) in [(0x32, 1), (0x31, 2)] {
            let mut value = switch_fields(id, 0xff);
            if tag == 0x31 {
                value.extend_from_slice(&[0x82, 1, 1]);
            }
            assert_eq!(
                store(&mut card, tag, &value),
                [0xbf, tag, 3, 0x80, 1, result, 0x90, 0]
            );
            assert_eq!(card.current_port(), 0);
            assert!(card.port_states().all(|p| p.pending_refresh.is_none()));
            assert_eq!(card.profiles()[0].assigned_port(), Some(1));
            assert!(!card.profiles()[1].enabled);
        }
        if policy == 0 {
            // Retry the same enable after port 0 advertises LSI session requests.
            let mut terminal_profile = vec![0x80, 0x10, 0, 0, 35];
            terminal_profile.resize(39, 0);
            terminal_profile.push(0x10);
            assert_eq!(card.transmit(&terminal_profile), [0x90, 0]);
            let mut enable = switch_fields(2, 0xff);
            enable.extend([0x82, 1, 1]);
            assert_eq!(
                store(&mut card, 0x31, &enable),
                [0xbf, 0x31, 3, 0x80, 1, 0, 0x91, 14]
            );
            assert_eq!(
                card.transmit(&[0x80, 0x12, 0, 0, 14]),
                [0xd0, 12, 0x81, 3, 1, 0x79, 0, 0x82, 2, 0x81, 0x82, 0x92, 1, 1, 0x90, 0]
            );
            let mut response = [
                0x80, 0x14, 0, 0, 12, 0x81, 3, 1, 0x79, 0, 0x82, 2, 0x82, 0x81, 0x83, 1, 0,
            ];
            assert_eq!(card.transmit(&response), [0x90, 0]);
            // §§5.7.18 and 5.7.27 check PPR2 while the target awaits REFRESH on port 1.
            let iccid = card.profiles()[1].wire_iccid();
            let (device_change, local) = if target_policy == 0 { (127, 7) } else { (3, 3) };
            assert_eq!(
                card.delete_for_device_change(&iccid).unwrap(),
                device_change
            );
            manage(&mut card, 0x33, 2, local);
            card.select_port(1).unwrap();
            assert_eq!(
                card.transmit(&[0x80, 0x12, 0, 0, 11]),
                [0xd0, 9, 0x81, 3, 1, 1, 4, 0x82, 2, 0x81, 0x82, 0x90, 0]
            );
            assert_eq!(card.profiles()[0].assigned_port(), Some(1));
            response[8..10].copy_from_slice(&[1, 4]);
            assert_eq!(card.transmit(&response), [0x90, 0]);
            assert_eq!(card.profiles()[1].assigned_port(), Some(1));
            assert!(!card.profiles()[0].enabled);
        }
    }
}

#[test]
fn rat_and_forbidden_rules_track_installed_operational_profiles() {
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.set_certification_data("1.3.6.1.4.1.32473/Lab eUICC", "")
        .unwrap();
    card.signing_ids.push([0x23; 20]);
    card.power_on();
    assert_eq!(
        card.transmit(&[0x80, 0xaa, 0, 0, 5, 0xa9, 3, 0x83, 1, 7]),
        [0x90, 0]
    );
    select(&mut card);
    assert_eq!(
        store(&mut card, 0x43, &[]),
        [0xbf, 0x43, 2, 0xa0, 0, 0x90, 0]
    );
    assert!(card
        .info2()
        .unwrap()
        .windows(4)
        .any(|t| t == [0x99, 2, 5, 0x60]));
    card.set_rat(RulesAuthorisationTable::parse(RAT).unwrap())
        .unwrap();
    let response = [RAT, &[0x90, 0]].concat();
    assert_eq!(store(&mut card, 0x43, &[]), response);
    let upp = load_fixture();
    add_profile(&mut card, &upp, 1, 2, false, 0x20);
    assert!(card
        .info2()
        .unwrap()
        .windows(4)
        .any(|t| t == [0x99, 2, 6, 0x40]));
    assert_eq!(
        store(&mut card, 0x2d, &[0x5c, 1, 0x99]),
        [0xbf, 0x2d, 8, 0xa0, 6, 0xe3, 4, 0x99, 2, 5, 0x20, 0x90, 0]
    );
    manage(&mut card, 0x33, 1, 3);
    assert_eq!(
        store(&mut card, 0x34, &[0x82, 2, 7, 0x80]),
        [0xbf, 0x34, 3, 0x80, 1, 0, 0x90, 0]
    );
    assert!(card.profiles().is_empty());
    assert_eq!(store(&mut card, 0x43, &[]), response);
    assert!(!card
        .info2()
        .unwrap()
        .windows(4)
        .any(|t| t == [0x99, 2, 6, 0x40]));
}

#[cfg(feature = "rsp-v3")]
#[test]
fn mep_disable_with_refresh_distinguishes_cat_support_from_initialisation() {
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.set_highest_port(1).unwrap();
    let upp = load_fixture();
    let mut profile = new_profile(&upp, 1, 2, true, 0);
    profile.details.esim_port = 1;
    card.add_profile(profile).unwrap();
    add_profile(&mut card, &upp, 2, 2, true, 0);
    card.power_on();
    let capabilities = [0x80, 0xaa, 0, 0, 5, 0xa9, 3, 0x83, 1, 7];
    let disable = switch_fields(1, 0xff);
    assert_eq!(card.transmit(&capabilities), [0x90, 0]);
    card.select_port(1).unwrap();
    assert_eq!(card.transmit(&capabilities), [0x90, 0]);
    assert_eq!(card.transmit(&[0x80, 0x10, 0, 0, 3, 0, 0, 0]), [0x90, 0]);
    select(&mut card);
    assert_eq!(
        store(&mut card, 0x32, &disable),
        [0xbf, 0x32, 3, 0x80, 1, 7, 0x90, 0]
    );
    assert_eq!(card.profiles()[0].assigned_port(), Some(1));
    assert!(card.pending_refresh().is_none());

    // A targeted reset ends CAT on port 1. Port 0 retains its LPA capabilities
    // and can now disable the profile on that uninitialised port.
    card.reset_port();
    card.select_port(0).unwrap();
    select(&mut card);
    // Keep a SET UP EVENT LIST command outstanding on the Command Port.
    let mut terminal = [0; 36];
    terminal[..5].copy_from_slice(&[0x80, 0x10, 0, 0, 31]);
    terminal[9] = 1;
    terminal[35] = 0x80;
    assert_eq!(card.transmit(&terminal), [0x91, 14]);
    assert_eq!(
        card.transmit(&[0x80, 0x12, 0, 0, 14]),
        [0xd0, 12, 0x81, 3, 1, 5, 0, 0x82, 2, 0x81, 0x82, 0x99, 1, 0x19, 0x90, 0]
    );
    assert_eq!(
        store(&mut card, 0x32, &disable),
        [0xbf, 0x32, 3, 0x80, 1, 0, 0x90, 0]
    );
    assert_eq!(card.current_port(), 0);
    assert_eq!(card.profiles()[0].assigned_port(), None);
    assert_eq!(card.profiles()[1].assigned_port(), Some(0));
    assert_eq!(
        card.transmit(&[0x80, 0x14, 0, 0, 12, 0x81, 3, 1, 5, 0, 0x82, 2, 0x82, 0x81, 0x83, 1, 0]),
        [0x90, 0]
    );
}

#[test]
fn invalid_memory_reset_options_preserve_profiles_and_addresses() {
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    add_profile(&mut card, &load_fixture(), 1, 2, false, 0);
    card.addresses
        .restore("user.example", Some([2; 20]))
        .unwrap();
    card.power_on();
    assert_eq!(
        card.transmit(&[0x80, 0xaa, 0, 0, 5, 0xa9, 3, 0x83, 1, 7]),
        [0x90, 0]
    );
    select(&mut card);
    for options in [
        &[][..],                         // Missing resetOptions.
        &[0x82, 0],                      // Missing unused-bit count.
        &[0x82, 2, 8, 0xa0],             // Invalid unused-bit count.
        &[0x82, 2, 6, 0xa0],             // A declared unused bit is set.
        &[0x82, 2, 5, 0xa0, 0x82, 1, 0], // Duplicate resetOptions.
    ] {
        assert_eq!(store(&mut card, 0x34, options), [0x6a, 0x80]);
        assert_eq!(card.profiles().len(), 1);
        assert_eq!(card.profiles()[0].isdp_aid, profile_aid(1));
        assert_eq!(card.addresses.default_dp(), Some("user.example"));
        assert_eq!(card.addresses.allowed_ci(), Some(&[2; 20]));
    }
}

#[test]
fn sep_memory_reset_applies_each_supported_combination_of_options() {
    let upp = load_fixture();
    for options in 0..32u8 {
        let mask = options << 3;
        let mut card = Card::new(vesta_card::Eid::EXAMPLE);
        card.set_rat(RulesAuthorisationTable::parse(RAT).unwrap())
            .unwrap();
        add_profile(&mut card, &upp, 1, 2, true, ProfilePolicyRules::PPR2);
        add_profile(&mut card, &upp, 2, 0, false, 0);
        let mut factory_test = new_profile(&upp, 3, 0, false, 0);
        factory_test.details.preloaded_test = true;
        card.add_profile(factory_test).unwrap();
        add_profile(&mut card, &upp, 4, 1, false, 0);
        card.addresses
            .set_factory_dp("factory.example", Some([1; 20]))
            .unwrap();
        card.addresses
            .restore("user.example", Some([2; 20]))
            .unwrap();
        card.power_on();
        assert_eq!(
            card.transmit(&[0x80, 0xaa, 0, 0, 5, 0xa9, 3, 0x83, 1, 7]),
            [0x90, 0]
        );
        manage(&mut card, 0x31, 3, 0);
        select(&mut card);
        let bits = if mask == 0 {
            vec![0x82, 1, 0]
        } else {
            vec![0x82, 2, mask.trailing_zeros() as u8, mask]
        };
        if cfg!(feature = "rsp-v2") && mask & 0x18 != 0 {
            assert_eq!(store(&mut card, 0x34, &bits), [0x6a, 0x80]);
            assert_eq!(card.profiles().len(), 4);
            assert_eq!(card.addresses.default_dp(), Some("user.example"));
            continue;
        }
        let deleted_enabled = mask & 0x10 != 0;
        let [sw1, sw2] = if deleted_enabled {
            [0x91, 11]
        } else {
            [0x90, 0]
        };
        assert_eq!(
            store(&mut card, 0x34, &bits),
            [0xbf, 0x34, 3, 0x80, 1, u8::from(mask == 0), sw1, sw2],
            "mask {mask:02x}"
        );
        for (id, subset, enabled) in [
            (1, 0x80, deleted_enabled),
            (2, 0x40, false),
            (3, 0x10, true),
            (4, 0x08, false),
        ] {
            let actual = card
                .profiles()
                .iter()
                .find(|p| p.isdp_aid == profile_aid(id))
                .map(|p| p.enabled);
            assert_eq!(
                actual,
                (mask & subset == 0).then_some(enabled),
                "mask {mask:02x}, profile {id}"
            );
        }
        let (address, ci) = if mask & 0x20 != 0 {
            ("factory.example", [1; 20])
        } else {
            ("user.example", [2; 20])
        };
        assert_eq!(card.addresses.default_dp(), Some(address));
        assert_eq!(card.addresses.allowed_ci(), Some(&ci));
    }
}

#[test]
fn mep_memory_reset_preserves_a_proactive_session_on_another_port() {
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.set_highest_port(1).unwrap();
    let upp = load_fixture();
    let mut profile = new_profile(&upp, 1, 2, true, 0);
    profile.details.esim_port = 1;
    card.add_profile(profile).unwrap();
    add_profile(&mut card, &upp, 2, 0, false, 0);
    card.addresses
        .set_factory_dp("factory.example", Some([7; 20]))
        .unwrap();
    card.addresses.restore("user.example", None).unwrap();
    card.power_on();
    let capabilities = [0x80, 0xaa, 0, 0, 5, 0xa9, 3, 0x83, 1, 7];
    assert_eq!(card.transmit(&capabilities), [0x90, 0]);
    select(&mut card);
    card.select_port(1).unwrap();
    assert_eq!(card.transmit(&capabilities), [0x90, 0]);
    let mut terminal = [0; 36];
    terminal[..5].copy_from_slice(&[0x80, 0x10, 0, 0, 31]);
    terminal[9] = 1;
    terminal[35] = 0x80;
    assert_eq!(card.transmit(&terminal), [0x91, 14]);

    card.select_port(0).unwrap();
    // There is no provisioning profile to delete. The address is still restored.
    let reset_options = if cfg!(feature = "rsp-v3") {
        [0x82, 2, 3, 0x28]
    } else {
        [0x82, 2, 5, 0x20]
    };
    assert_eq!(
        store(&mut card, 0x34, &reset_options),
        [0xbf, 0x34, 3, 0x80, 1, 0, 0x90, 0]
    );
    assert_eq!(card.addresses.default_dp(), Some("factory.example"));
    assert_eq!(card.addresses.allowed_ci(), Some(&[7; 20]));
    card.select_port(1).unwrap();
    assert_eq!(
        card.transmit(&[0x80, 0x12, 0, 0, 14]),
        [0xd0, 12, 0x81, 3, 1, 5, 0, 0x82, 2, 0x81, 0x82, 0x99, 1, 0x19, 0x90, 0]
    );
    card.select_port(0).unwrap();
    assert_eq!(
        store(&mut card, 0x34, &[0x82, 2, 7, 0x80]),
        [0xbf, 0x34, 3, 0x80, 1, 5, 0x90, 0]
    );
    assert_eq!(
        store(&mut card, 0x34, &[0x82, 2, 6, 0x40]),
        [0xbf, 0x34, 3, 0x80, 1, 0, 0x90, 0]
    );
    card.select_port(1).unwrap();
    assert_eq!(
        card.transmit(&[0x80, 0x14, 0, 0, 12, 0x81, 3, 1, 5, 0, 0x82, 2, 0x82, 0x81, 0x83, 1, 0]),
        [0x90, 0]
    );
    assert_eq!(card.profiles().len(), 1);
    assert_eq!(card.profiles()[0].assigned_port(), Some(1));
}

#[test]
fn deleting_profiles_removes_only_their_pending_file_updates_on_other_ports() {
    let upp = load_fixture();
    for reset in [false, true] {
        let mut card = Card::new(vesta_card::Eid::EXAMPLE);
        card.set_highest_port(1).unwrap();
        add_profile(&mut card, &upp, 1, 2, false, 0);
        add_profile(&mut card, &upp, 2, 1, false, 0);
        card.select_port(1).unwrap();
        for channel in 0..2 {
            card.restore_file_update(vesta_card::PendingFileUpdate {
                channel,
                iccid: card.profiles()[usize::from(channel)].wire_iccid(),
                aid: Vec::new(),
                path: vec![0x3f, 0, 0x2f, 5],
                tag: vec![0x80],
            })
            .unwrap();
        }
        card.select_port(0).unwrap();
        card.power_on();
        assert_eq!(
            card.transmit(&[0x80, 0xaa, 0, 0, 5, 0xa9, 3, 0x83, 1, 7]),
            [0x90, 0]
        );
        if reset {
            select(&mut card);
            assert_eq!(
                store(&mut card, 0x34, &[0x82, 2, 7, 0x80]),
                [0xbf, 0x34, 3, 0x80, 1, 0, 0x90, 0]
            );
        } else {
            manage(&mut card, 0x33, 1, 0);
        }
        let mut changes = card.modified_file_updates();
        let (port, markers) = changes.next().unwrap();
        assert_eq!(port, 1);
        assert_eq!(markers.len(), 1);
        assert_eq!(markers[0].iccid, card.profiles()[0].wire_iccid());
        assert!(changes.next().is_none());
    }
}

#[test]
fn locked_operational_profile_allows_test_and_provisioning_switches() {
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.set_rat(RulesAuthorisationTable::parse(RAT).unwrap())
        .unwrap();
    let upp = load_fixture();
    add_profile(&mut card, &upp, 1, 2, true, 0x60);
    add_profile(&mut card, &upp, 2, 2, false, 0);
    add_profile(&mut card, &upp, 3, 1, false, 0);
    add_profile(&mut card, &upp, 4, 0, false, 0x40);
    card.power_on();
    assert_eq!(
        card.transmit(&[0x80, 0xaa, 0, 0, 5, 0xa9, 3, 0x83, 1, 7]),
        [0x90, 0]
    );
    manage(&mut card, 0x32, 1, 3); // explicit disable
    manage(&mut card, 0x31, 2, 3); // implicit disable
    manage(&mut card, 0x33, 1, 2); // state checked before policy
    assert!(card.profiles()[0].enabled);
    manage(&mut card, 0x31, 4, 0);
    assert!(card.profiles()[3].enabled);
    manage(&mut card, 0x32, 4, 0); // disabling test restores prior operational profile
    assert!(card.profiles()[0].enabled);
    manage(&mut card, 0x31, 3, 0);
    assert!(card.profiles()[2].enabled);
    manage(&mut card, 0x33, 1, 3); // deletion now prohibited by PPR2
    assert_eq!(card.profiles().len(), 4);
}

#[test]
fn deleting_a_disabled_profile_during_test_mode_depends_on_rsp_edition() {
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    let upp = load_fixture();
    add_profile(&mut card, &upp, 1, 2, true, 0);
    add_profile(&mut card, &upp, 2, 0, false, 0);
    card.power_on();
    assert_eq!(
        card.transmit(&[0x80, 0xaa, 0, 0, 5, 0xa9, 3, 0x83, 1, 7]),
        [0x90, 0]
    );
    manage(&mut card, 0x31, 2, 0);
    if cfg!(feature = "rsp-v2") {
        // v2.5 §5.7.17 explicitly permits deletion of the previous profile.
        manage(&mut card, 0x33, 1, 0);
        manage(&mut card, 0x32, 2, 0);
        assert_eq!(card.profiles().len(), 1);
        assert!(!card.profiles()[0].enabled);
    } else {
        manage(&mut card, 0x33, 1, 4);
        manage(&mut card, 0x32, 2, 0);
        assert_eq!(card.profiles().len(), 2);
        assert!(card.profiles()[0].enabled);
    }
}

#[test]
fn profile_info_derives_an_owner_only_from_public_files_in_one_usim() {
    let upp = load_fixture();
    let restored_card = |digits: u8, services: u8, protected: Option<u16>, metadata: bool| {
        let configure = move |image: &mut vesta_profile::InstalledProfile| {
            let path = image
                .directories()
                .find(|d| {
                    d.is_application() && d.application.starts_with(&[0xa0, 0, 0, 0, 0x87, 0x10, 2])
                })
                .unwrap()
                .path
                .clone();
            let arr = image.entry(&path, 0x6f06).unwrap();
            let size = usize::from(u16::from_be_bytes([arr.descriptor[2], arr.descriptor[3]]));
            let records = image.contents_mut(&path, 0x6f06).unwrap();
            for (record, rule) in records.chunks_exact_mut(size).zip([
                &[0x80, 1, 3, 0x90, 0][..],                     // READ and UPDATE ALWAYS
                &[0x80, 1, 1, 0xa4, 6, 0x83, 1, 1, 0x95, 1, 8], // READ PIN1
            ]) {
                record.fill(0xff);
                record[..rule.len()].copy_from_slice(rule);
            }
            for fid in [0x6f07, 0x6fad, 0x6f38, 0x6f3e, 0x6f3f] {
                let index = image.file_tree().entry_index(&path, fid).unwrap();
                image.files[index].arr = vec![if protected == Some(fid) { 2 } else { 1 }];
            }
            image.contents_mut(&path, 0x6f07).unwrap()[..5]
                .copy_from_slice(&[8, 0x29, 0x64, 0x18, 0x73]);
            image.contents_mut(&path, 0x6fad).unwrap()[3] = digits;
            image.contents_mut(&path, 0x6f38).unwrap()[2] = services;
            image.contents_mut(&path, 0x6f3e).unwrap().fill(0x31);
            image.contents_mut(&path, 0x6f3f).unwrap().fill(0x32);
        };
        let mut profile = fixture_profile(&upp, 1, 2, false, 0);
        configure(&mut profile.image);
        if metadata {
            profile.details.owner = Some(vec![0x80, 3, 0x21, 0xf3, 0x54]);
        }
        let pins = Card::initial_pin_state(&profile.image).unwrap();
        let package = upp.clone();
        let reload = Box::new(move || {
            let mut image = vesta_profile::install(&package).unwrap();
            configure(&mut image);
            Box::new(image)
        });
        let mut card = Card::new(vesta_card::Eid::EXAMPLE);
        card.restore_profile(profile, &pins, Some(reload)).unwrap();
        card.power_on();
        assert_eq!(
            card.transmit(&[0x80, 0xaa, 0, 0, 5, 0xa9, 3, 0x83, 1, 7]),
            [0x90, 0]
        );
        select(&mut card);
        card
    };
    let info = |card: &mut Card| store(card, 0x2d, &[0x5c, 1, 0xb7]);
    let query = |digits, services, protected, metadata| {
        let mut card = restored_card(digits, services, protected, metadata);
        let response = info(&mut card);
        assert!(!card.profiles()[0].image.is_resident());
        card.profiles()[0].image.materialize();
        assert_eq!(info(&mut card), response);
        response
    };
    let expected = |owner: &[u8]| {
        let mut field = vec![];
        if !owner.is_empty() {
            field.extend([0xb7, owner.len() as u8]);
            field.extend(owner);
        }
        let size = field.len() as u8;
        [
            &[0xbf, 0x2d, size + 4, 0xa0, size + 2, 0xe3, size][..],
            &field,
            &[0x90, 0],
        ]
        .concat()
    };
    assert_eq!(
        query(2, 0, None, false),
        expected(&[0x80, 3, 0x42, 0xf6, 0x18])
    );
    assert_eq!(
        query(3, 3, None, false),
        expected(&[0x80, 3, 0x42, 0x36, 0x18, 0x81, 2, 0x31, 0x31, 0x82, 2, 0x32, 0x32])
    );
    for fid in [0x6f07, 0x6f3e, 0x6f3f] {
        assert_eq!(query(3, 3, Some(fid), false), expected(&[]));
    }
    assert_eq!(query(0, 0, None, false), expected(&[]));
    assert_eq!(
        query(3, 3, Some(0x6f07), true),
        expected(&[0x80, 3, 0x21, 0xf3, 0x54])
    );

    let mut card = restored_card(2, 0, None, false);
    manage(&mut card, 0x31, 1, 0);
    let usim = card.profiles()[0]
        .image
        .application_aids()
        .find(|aid| aid.starts_with(vesta_profile::IMSI_USIM_PREFIX))
        .unwrap();
    let mut select_usim = vec![0, 0xa4, 4, 0x0c, usim.len() as u8];
    select_usim.extend_from_slice(usim);
    assert_eq!(card.transmit(&select_usim), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xa4, 0, 0x0c, 2, 0x6f, 0xad]), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xd6, 0, 3, 1, 3]), [0x90, 0]);
    select(&mut card);
    assert_eq!(info(&mut card), expected(&[0x80, 3, 0x42, 0x36, 0x18]));
}

#[test]
fn profile_info_skips_absent_extended_tags_and_preserves_the_next_request() {
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    add_profile(&mut card, &load_fixture(), 1, 2, true, 0);
    card.power_on();
    assert_eq!(
        card.transmit(&[0x80, 0xaa, 0, 0, 5, 0xa9, 3, 0x83, 1, 7]),
        [0x90, 0]
    );
    select(&mut card);
    assert_eq!(
        store(&mut card, 0x2d, &[0x5c, 4, 0xdf, 0x81, 0x22, 0x95]),
        [0xbf, 0x2d, 7, 0xa0, 5, 0xe3, 3, 0x95, 1, 2, 0x90, 0],
    );
    for invalid in [0x80, 0x81] {
        assert_eq!(
            store(&mut card, 0x2d, &[0x5c, 2, 0xdf, invalid]),
            [0x6a, 0x80]
        );
    }
    assert_eq!(
        store(&mut card, 0x2d, &[0xa0, 3, 0x95, 1, 3]),
        [0xbf, 0x2d, 3, 0x81, 1, 1, 0x90, 0]
    );
    assert_eq!(
        store(&mut card, 0x2d, &[0xa0, 3, 0x4f, 1, 0xa0]),
        [0xbf, 0x2d, 2, 0xa0, 0, 0x90, 0]
    );
    assert_eq!(
        store(&mut card, 0x2d, &[0xa0, 3, 0x95, 1, 3, 0x5c, 1, 0x9f]),
        [0x6a, 0x80]
    );
}

mod remote {
    use super::*;
    use vesta_card::{RpmConfiguration, RpmPackageState, RpmSwitch};

    const MANAGER: &[u8] = &[42, 1];
    const CI: &[u8; 20] = &[7; 20];
    const FETCH: &[u8] = &[0x80, 0x12, 0, 0, 0];

    fn two_profiles() -> (Card, [u8; 10], [u8; 10]) {
        profiles_on_port(1, 0)
    }

    fn profiles_on_port(port: u8, active_policy: u8) -> (Card, [u8; 10], [u8; 10]) {
        let mut card = Card::new(vesta_card::Eid::EXAMPLE);
        card.set_highest_port(port).unwrap();
        let upp = load_fixture();
        let config = [
            &[
                0xa0, 10, 0x30, 8, 0x80, 2, 42, 1, 0x81, 2, 3, 0xf8, 0x82, 20,
            ][..],
            CI,
            &[0x83, 2, 42, 2],
        ]
        .concat();
        let mut ids = [[0; 10]; 2];
        for (i, id) in ids.iter_mut().enumerate() {
            let policy = if i == 0 { active_policy } else { 0 };
            let mut profile = new_profile(&upp, i as u8 + 1, 2, i == 0, policy);
            profile.details.esim_port = port;
            profile.details.rpm_configuration = Some(RpmConfiguration::parse(&config).unwrap());
            *id = profile.wire_iccid();
            card.add_profile(profile).unwrap();
        }
        (card, ids[0], ids[1])
    }

    #[test]
    fn enabled_port_is_omitted_for_remote_queries_and_single_port_cards() {
        for port in [0, 1] {
            let (mut card, enabled, _) = profiles_on_port(port, 0);
            let mut request = vec![0xa0, 12, 0x5a, 10];
            request.extend(enabled);
            request.extend([0x5c, 4, 0x9f, 0x70, 0x9f, 0x24]);
            let state_only = [0xa0, 6, 0xe3, 4, 0x9f, 0x70, 1, 1];
            assert_eq!(
                card.rpm_profile_list(&request, MANAGER, CI).unwrap(),
                state_only
            );
            if port == 0 {
                card.power_on();
                assert_eq!(
                    card.transmit(&[0x80, 0xaa, 0, 0, 5, 0xa9, 3, 0x83, 1, 7]),
                    [0x90, 0]
                );
                select(&mut card);
                let expected = [&[0xbf, 0x2d, 8][..], &state_only, &[0x90, 0]].concat();
                assert_eq!(store(&mut card, 0x2d, &request), expected);
            }
        }
    }

    #[test]
    fn remote_list_budget_includes_der_headers() {
        let upp = load_fixture();
        let config = RpmConfiguration::parse(&[
            0xa0, 10, 0x30, 8, 0x80, 2, 42, 1, 0x81, 2, 4, 0x10, 0x83, 2, 42, 2,
        ])
        .unwrap();
        let request = [0xa0, 4, 0x80, 2, 42, 2, 0x5c, 1, 0x94];
        // A0 and both E3/94 pairs each use four header octets. Use two
        // profiles so neither icon exceeds the 1024-octet ProfileInfo limit.
        for excess in 0..=1 {
            let mut card = Card::new(vesta_card::Eid::EXAMPLE);
            for (id, size) in [(1, 1024), (2, Card::MAX_RPM_RESULTS - 20 - 1024 + excess)] {
                let mut profile = new_profile(&upp, id, 2, false, 0);
                profile.details.rpm_configuration = Some(config.clone());
                profile.details.icon_type = Some(1);
                profile.details.icon = Some(vec![0x55; size]);
                card.add_profile(profile).unwrap();
            }
            let size = card
                .rpm_profile_list(&request, MANAGER, CI)
                .map(|reply| reply.len());
            assert_eq!(
                size,
                if excess == 0 {
                    Ok(Card::MAX_RPM_RESULTS)
                } else {
                    Err(vesta_card::Sw::LENGTH)
                }
            );
        }
    }

    fn terminal_profile(card: &mut Card) {
        let mut command = vec![0x80, 0x10, 0, 0, 35];
        command.resize(40, 0);
        command[7] = 0x80; // REFRESH
        command[38] = 0x20; // eUICC Profile State Change
        command[39] = 0x10; // LSI COMMAND with Proactive Session Request
        assert_eq!(card.transmit(&command), [0x90, 0]);
    }

    fn response(card: &mut Card, kind: u8, mode: u8, result: u8) {
        let apdu = [
            0x80, 0x14, 0, 0, 12, 0x81, 3, 1, kind, mode, 0x82, 2, 0x82, 0x81, 0x83, 1, result,
        ];
        assert_eq!(card.transmit(&apdu), [0x90, 0]);
    }

    #[test]
    fn cross_port_rpm_uses_one_target_and_accepts_both_lsi_response_orders() {
        for respond_first in [true, false] {
            let (mut card, old, new) = two_profiles();
            card.power_on();
            for port in [1, 0] {
                card.select_port(port).unwrap();
                terminal_profile(&mut card);
            }
            assert_eq!(
                card.transmit(&[0x80, 0xaa, 0, 0, 5, 0xa9, 3, 0x83, 1, 7]),
                [0x90, 0]
            );
            select(&mut card);
            let mut package = RpmPackageState::default();
            assert_eq!(
                card.rpm_set_enabled(&mut package, &old, MANAGER, CI, false, None),
                Ok(0)
            );
            assert_eq!(
                card.rpm_delete_in_package(&mut package, &old, MANAGER, CI),
                Ok((0, false))
            );
            assert_eq!(
                card.rpm_set_enabled(&mut package, &new, MANAGER, CI, true, Some(0)),
                Ok(0)
            );
            assert_eq!(
                card.rpm_profile_list(&[0xa0, 4, 0x80, 2, 42, 2], MANAGER, CI),
                Ok(vec![0x81, 1, 11])
            );
            // §5.7.15: an outstanding switch blocks state, including the
            // default state field, while class remains available on both paths.
            let selector = [&[0xa0, 12, 0x5a, 10][..], &new].concat();
            let state_query = [selector.as_slice(), &[0x5c, 2, 0x9f, 0x70]].concat();
            assert_eq!(store(&mut card, 0x2d, &selector), [0x69, 0x85]);
            assert_eq!(store(&mut card, 0x2d, &state_query), [0x69, 0x85]);
            assert_eq!(
                card.rpm_profile_list(&state_query, MANAGER, CI).unwrap(),
                [0x81, 1, 11]
            );
            let class_query = [selector.as_slice(), &[0x5c, 1, 0x95]].concat();
            let class = [0xa0, 5, 0xe3, 3, 0x95, 1, 2];
            assert_eq!(
                card.rpm_profile_list(&class_query, MANAGER, CI).unwrap(),
                class
            );
            assert_eq!(
                store(&mut card, 0x2d, &class_query),
                [&[0xbf, 0x2d, 7][..], &class, &[0x90, 0]].concat()
            );
            card.finish_rpm_switch(package).unwrap();
            assert!(card.rpm_events().is_empty());
            assert_eq!(
                card.transmit(FETCH),
                [0xd0, 12, 0x81, 3, 1, 0x79, 0, 0x82, 2, 0x81, 0x82, 0x92, 1, 1, 0x90, 0]
            );
            if respond_first {
                response(&mut card, 0x79, 0, 0);
            }
            assert_eq!(card.profiles()[0].assigned_port(), Some(1));
            card.select_port(1).unwrap();
            assert_eq!(
                card.transmit(FETCH),
                [0xd0, 9, 0x81, 3, 1, 1, 9, 0x82, 2, 0x81, 0x82, 0x90, 0]
            );
            response(&mut card, 1, 9, 0);
            assert_eq!(card.rpm_events(), [(old, 4), (old, 2), (new, 8)]);
            assert_eq!(card.profiles().len(), 1);
            assert_eq!(card.profiles()[0].assigned_port(), Some(1));
            card.select_port(0).unwrap();
            if !respond_first {
                response(&mut card, 0x79, 0, 0);
            }
            assert_eq!(
                card.rpm_profile_list(&state_query, MANAGER, CI).unwrap(),
                [0xa0, 6, 0xe3, 4, 0x9f, 0x70, 1, 1]
            );
        }
    }

    #[test]
    fn sep_enable_reports_the_active_profiles_policy_before_port_availability() {
        for (policy, reason) in [(ProfilePolicyRules::PPR1, 3), (0, 10)] {
            let (mut card, old, new) = profiles_on_port(0, policy);
            card.power_on();
            terminal_profile(&mut card);
            let mut package = RpmPackageState::default();
            assert_eq!(
                card.rpm_set_enabled(&mut package, &new, MANAGER, CI, true, None),
                Ok(reason)
            );
            card.finish_rpm_switch(package).unwrap();
            assert_eq!(card.profiles()[0].wire_iccid(), old);
            assert_eq!(card.profiles()[0].assigned_port(), Some(0));
            assert!(card.rpm_events().is_empty());
        }
    }

    #[test]
    fn sep_enable_preserves_the_outstanding_refresh_of_an_earlier_package() {
        let (mut card, old, new) = profiles_on_port(0, 0);
        card.power_on();
        terminal_profile(&mut card);
        let mut disable = RpmPackageState::default();
        assert_eq!(
            card.rpm_set_enabled(&mut disable, &old, MANAGER, CI, false, None),
            Ok(0)
        );
        card.finish_rpm_switch(disable).unwrap();
        let mut enable = RpmPackageState::default();
        assert_eq!(
            card.rpm_set_enabled(&mut enable, &new, MANAGER, CI, true, None),
            Ok(5)
        );
        card.finish_rpm_switch(enable).unwrap();
        assert_eq!(card.transmit(FETCH)[6], 9);
        response(&mut card, 1, 9, 0x30);
        assert_eq!(card.profiles()[0].assigned_port(), Some(0));
        assert!(card.rpm_events().is_empty());
    }

    #[test]
    fn no_cat_allows_disable_and_authentication_precedes_state_checks() {
        let (mut card, old, new) = two_profiles();
        card.power_on();
        let mut package = RpmPackageState::default();
        assert_eq!(
            card.rpm_set_enabled(&mut package, &old, &[42, 2], CI, false, None),
            Ok(7)
        );
        assert_eq!(
            card.rpm_set_enabled(&mut package, &old, MANAGER, &[8; 20], false, None),
            Ok(7)
        );
        assert_eq!(
            card.rpm_set_enabled(&mut package, &new, MANAGER, CI, true, Some(1)),
            Ok(10)
        );
        assert_eq!(
            card.rpm_set_enabled(&mut package, &new, MANAGER, CI, true, Some(0)),
            Ok(7)
        );
        assert_eq!(
            card.rpm_set_enabled(&mut package, &old, MANAGER, CI, false, None),
            Ok(0)
        );
        card.finish_rpm_switch(package).unwrap();
        assert_eq!(card.rpm_events(), [(old, 4)]);
        assert!(card.profiles().iter().all(|p| !p.enabled));
        assert_eq!(card.transmit(FETCH), [0x69, 0x85]);
    }

    #[test]
    fn dedicated_management_port_rejects_persisted_enable_operations() {
        let mut card = Card::new(vesta_card::Eid::EXAMPLE);
        card.set_port_layout(1, vesta_card::lsi::MepMode::A2)
            .unwrap();
        let profile = new_profile(&load_fixture(), 1, 2, false, 0);
        let id = profile.wire_iccid();
        card.add_profile(profile).unwrap();
        let plan = RpmSwitch {
            enable: Some(id),
            ..Default::default()
        };
        assert_eq!(
            card.restore_rpm_switch(Some(plan)),
            Err(vesta_card::Sw::DATA)
        );
        assert_eq!(
            card.restore_switch_state(None, Some((id, true))),
            Err(vesta_card::Sw::DATA)
        );
        card.restore_switch_state(None, None).unwrap();
        card.restore_rpm_switch(None).unwrap();
        card.select_port(1).unwrap();
        card.restore_rpm_switch(Some(plan)).unwrap();
        card.reset_port();
        assert_eq!(card.profiles()[0].assigned_port(), Some(1));
    }

    #[test]
    fn target_reset_applies_the_restored_plan_and_command_port_reset_leaves_it_pending() {
        let (mut card, old, new) = two_profiles();
        let plan = RpmSwitch {
            disable: Some(old),
            delete: true,
            enable: Some(new),
        };
        assert!(card.restore_rpm_switch(Some(plan)).is_err());
        card.select_port(1).unwrap();
        card.restore_rpm_switch(Some(plan)).unwrap();
        card.select_port(0).unwrap();
        card.reset_port();
        assert!(card.rpm_events().is_empty());
        card.select_port(1).unwrap();
        card.reset_port();
        assert_eq!(card.rpm_events(), [(old, 4), (old, 2), (new, 8)]);
        card.clear_modified_files();
        card.reset_port();
        assert!(card.rpm_events().is_empty());
    }

    #[test]
    fn rejected_lsi_request_releases_target_without_switching_on_a_later_reset() {
        let (mut card, old, _) = two_profiles();
        card.power_on();
        for port in [1, 0] {
            card.select_port(port).unwrap();
            terminal_profile(&mut card);
        }
        let mut package = RpmPackageState::default();
        assert_eq!(
            card.rpm_set_enabled(&mut package, &old, MANAGER, CI, false, None),
            Ok(0)
        );
        card.finish_rpm_switch(package).unwrap();
        assert_eq!(card.transmit(FETCH)[5], 0x79);
        response(&mut card, 0x79, 0, 0x30);
        card.select_port(1).unwrap();
        assert_eq!(card.transmit(FETCH), [0x69, 0x85]);
        card.reset_port();
        assert_eq!(card.profiles()[0].assigned_port(), Some(1));
        assert!(card.rpm_events().is_empty());
    }

    #[test]
    fn failed_refresh_keeps_the_original_profile_and_drops_all_marks() {
        let (mut card, old, new) = two_profiles();
        card.power_on();
        card.select_port(1).unwrap();
        terminal_profile(&mut card);
        let mut package = RpmPackageState::default();
        assert_eq!(
            card.rpm_set_enabled(&mut package, &old, MANAGER, CI, false, None),
            Ok(0)
        );
        assert_eq!(
            card.rpm_delete_in_package(&mut package, &old, MANAGER, CI),
            Ok((0, false))
        );
        assert_eq!(
            card.rpm_set_enabled(&mut package, &new, MANAGER, CI, true, None),
            Ok(0)
        );
        card.finish_rpm_switch(package).unwrap();
        assert_eq!(card.transmit(FETCH)[6], 9);
        response(&mut card, 1, 9, 0x30);
        card.reset_port();
        assert_eq!(card.profiles()[0].assigned_port(), Some(1));
        assert_eq!(card.profiles()[1].assigned_port(), None);
        assert!(card.rpm_events().is_empty());
    }
}

#[cfg(feature = "rsp-v3")]
#[test]
fn enterprise_rules_follow_the_reference_profile_and_authorized_metadata() {
    use vesta_card::{EnterpriseConfiguration, RpmConfiguration, UpdateMetadataError};
    fn enterprise(oid: u8, mask: u8, limit: u8) -> Vec<u8> {
        let mut config = vec![0x80, 2, 42, oid, 0x81, 0];
        let flags = if mask == 0 {
            vec![0x80, 1, 0]
        } else {
            vec![0x80, 2, mask.trailing_zeros() as u8, mask]
        };
        config.extend([0xa2, flags.len() as u8 + 3]);
        config.extend(flags);
        config.extend([0x81, 1, limit]);
        config
    }
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.set_highest_port(1).unwrap();
    let upp = load_fixture();
    let mut ids = Vec::new();
    for n in 1..=4 {
        let mut p = new_profile(&upp, n, if n == 4 { 0 } else { 2 }, n == 1, 0);
        if n < 3 {
            p.details.enterprise = Some(
                EnterpriseConfiguration::parse(&enterprise(1, if n == 1 { 0xa0 } else { 0 }, 0))
                    .unwrap(),
            );
        }
        p.details.rpm_configuration = Some(
            RpmConfiguration::parse(&[
                0xa0, 9, 0x30, 7, 0x80, 2, 42, 1, 0x5c, 1, 0xbd, 0x83, 2, 42, 3,
            ])
            .unwrap(),
        );
        ids.push(p.wire_iccid());
        card.add_profile(p).unwrap();
    }
    card.power_on();
    assert_eq!(
        card.transmit(&[0x80, 0xaa, 0, 0, 5, 0xa9, 3, 0x83, 1, 7]),
        [0x90, 0]
    );
    manage(&mut card, 0x31, 3, 6);
    let promote = |c: &mut Card, index: usize, mask: u8, limit: u8, oid: u8| {
        let config = enterprise(oid, mask, limit);
        let mut data = vec![0xbd, config.len() as u8];
        data.extend(config);
        c.rpm_update_metadata(&ids[index], &[42, 1], &[0; 20], &data)
            .map(|_| ())
    };
    for (index, mask, limit, oid) in [
        (1, 0xc0, 1, 1),
        (1, 0xa0, 1, 1),
        (1, 0x80, 1, 2),
        (2, 0x80, 1, 1),
    ] {
        assert_eq!(
            promote(&mut card, index, mask, limit, oid),
            Err(UpdateMetadataError::EnterpriseConfigurationNotAllowed)
        );
    }
    assert_eq!(promote(&mut card, 1, 0x80, 1, 1), Ok(()));
    let old = &card.profiles()[0].details;
    assert!(!old
        .enterprise
        .as_ref()
        .unwrap()
        .rules()
        .unwrap()
        .is_reference());
    assert!(old.enterprise_modified);
    manage(&mut card, 0x31, 3, 0);
    // Priority cannot be established on a disabled Profile. Test Profiles can
    // displace any Enterprise Profile without consuming the non-enterprise limit.
    manage(&mut card, 0x31, 2, 0);
    assert_eq!(promote(&mut card, 1, 0xc0, 1, 1), Ok(()));
    manage(&mut card, 0x32, 2, 0);
    manage(&mut card, 0x31, 3, 6);
    manage(&mut card, 0x31, 4, 0);
}

#[test]
fn enterprise_der_preserves_large_limits_and_validates_rule_fields() {
    use vesta_card::EnterpriseConfiguration;
    let mut raw = vec![0x80, 2, 42, 1, 0x81, 0, 0xa2, 17, 0x80, 1, 0, 0x81, 12];
    raw.extend([1; 12]);
    let config = EnterpriseConfiguration::parse(&raw).unwrap();
    assert_eq!(config.as_bytes(), raw);
    assert_eq!(config.rules().unwrap().non_enterprise_limit(), usize::MAX);
    for rule in [
        &[0x80, 2, 0, 1, 0x81, 1, 0][..],
        &[0x80, 1, 0, 0x81, 1, 0xff],
        &[0x80, 1, 0, 0x81, 2, 0, 1],
    ] {
        let bytes = [&raw[..6], &[0xa2, rule.len() as u8], rule].concat();
        assert!(EnterpriseConfiguration::parse(&bytes).is_err());
    }
}

#[cfg(feature = "rsp-v3")]
#[test]
fn reference_priority_on_mep_protects_the_enabled_enterprise_profile() {
    use vesta_card::EnterpriseConfiguration;
    let upp = load_fixture();
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.set_highest_port(1).unwrap();
    let mut enterprise = new_profile(&upp, 1, 2, true, 0);
    enterprise.details.enterprise = Some(
        EnterpriseConfiguration::parse(&[
            0x80, 2, 42, 1, 0x81, 0, 0xa2, 7, 0x80, 2, 6, 0xc0, 0x81, 1, 1,
        ])
        .unwrap(),
    );
    card.add_profile(enterprise).unwrap();
    let mut other = new_profile(&upp, 2, 2, true, 0);
    other.details.esim_port = 1;
    card.add_profile(other).unwrap();
    card.power_on();
    assert_eq!(
        card.transmit(&[0x80, 0xaa, 0, 0, 5, 0xa9, 3, 0x83, 1, 7]),
        [0x90, 0]
    );
    manage(&mut card, 0x32, 1, 6);
    manage(&mut card, 0x32, 2, 0);
    manage(&mut card, 0x32, 1, 0);
}

#[test]
fn ecat_sessions_negotiate_on_the_addressed_port_and_end_on_close_or_reset() {
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.set_highest_port(1).unwrap();
    let upp = load_fixture();
    let protected = new_profile(&upp, 2, 2, true, 0);
    let iccid = protected.wire_iccid();
    let aid = protected.image.application_aids().next().unwrap().to_vec();
    card.add_profile(protected).unwrap();
    let mut profile = new_profile(&upp, 1, 2, true, 0);
    profile.details.esim_port = 1;
    assert!(profile.image.has_aid(&aid));
    card.add_profile(profile).unwrap();
    card.configure_ecat_encrypted(iccid, &aid, b"T", "A", [0x42; 32])
        .unwrap();
    card.power_on();
    card.select_port(1).unwrap();
    card.set_transport(vesta_card::ApduTransport::T1 {
        ifsc: 32,
        ifsd: 32,
        nad: 0,
    });

    let mut terminal = vec![0x80, 0x10, 0, 0, 31];
    terminal.resize(36, 0);
    terminal[9] = 1; // SET UP EVENT LIST
    assert_eq!(card.transmit(&terminal), [0x90, 0]);
    terminal[35] = 0x80;
    assert_eq!(card.transmit(&terminal), [0x91, 14]);
    let profile = |source, name, capability| {
        [
            0x80, 0xc2, 0, 0, 16, 0xd6, 14, 0x99, 1, 0x19, 0x82, 2, source, 0x81, 0x8d, 2, 4, name,
            0x8e, 1, capability, 0,
        ]
    };
    let close = |id| [0x80, 0xc2, 0, 0, 8, 0xde, 6, 0x82, 2, id, 0x81, 0x90, 0, 0];
    assert_eq!(card.transmit(&profile(0x82, b'A', 1)), [0x69, 0x85]);
    let fetched = card.transmit(&[0x80, 0x12, 0, 0, 14]);
    assert_eq!(
        fetched,
        [0xd0, 12, 0x81, 3, 1, 5, 0, 0x82, 2, 0x81, 0x82, 0x99, 1, 0x19, 0x90, 0]
    );
    let response = [
        0x80, 0x14, 0, 0, 12, 0x81, 3, 1, 5, 0, 0x82, 2, 0x82, 0x81, 0x83, 1, 0,
    ];
    assert_eq!(card.transmit(&response), [0x90, 0]);
    let reply = |id| [0x8f, 1, id, 0x90, 0];
    assert_eq!(card.transmit(&profile(0x82, b'A', 1)), reply(0x31));
    assert_eq!(card.transmit(&profile(0x82, b'A', 2)), [0x8f, 0, 0x90, 0]);
    assert_eq!(card.transmit(&profile(0x82, b'B', 2)), reply(0x32));
    assert_eq!(card.transmit(&profile(0x32, b'A', 4)), [0x69, 0x85]);
    assert_eq!(card.transmit(&profile(0x31, b'A', 4)), reply(0x31));
    assert_eq!(card.ecat_clients()[0].profile, [4]);
    card.select_port(0).unwrap();
    assert!(card.ecat_clients().is_empty());
    assert_eq!(card.transmit(&close(0x31)), [0x69, 0x85]);
    // The same AID, name and client identity can coexist on separate ports.
    // Only the ICCID on port zero is bound to the secure endpoint.
    terminal[4] = 32;
    terminal.push(0x20);
    assert_eq!(card.transmit(&terminal), [0x91, 14]);
    assert_eq!(
        &card.transmit(&[0x80, 0x12, 0, 0, 14])[11..],
        &[0x99, 1, 0x1b, 0x90, 0]
    );
    assert_eq!(card.transmit(&response), [0x90, 0]);
    assert_eq!(card.transmit(&profile(0x82, b'A', 1)), [0x69, 0x85]);
    let request = [
        0x80, 0xc2, 0, 0, 13, 0xd6, 11, 0x99, 1, 0x1b, 0x82, 2, 0x82, 0x81, 0x8d, 2, 4, b'A', 0,
    ];
    assert_eq!(
        card.transmit(&request),
        [0x8f, 1, 0x31, 0x91, 15 + aid.len() as u8]
    );
    card.select_port(1).unwrap();
    assert_eq!(card.transmit(&request), [0x6a, 0x81]);
    assert_eq!(card.transmit(&[0x80, 0x12, 0, 0, 0]), [0x69, 0x85]);
    card.select_port(0).unwrap();
    let setup = card.transmit(&[0x80, 0x12, 0, 0, 0]);
    assert_eq!(&setup[4..7], &[1, 0x73, 1]);
    assert_eq!(&setup[15..setup.len() - 2], aid);
    card.reset_port();
    assert!(card.ecat_clients().is_empty());
    card.select_port(1).unwrap();
    assert_eq!(card.ecat_clients()[0].profile, [4]);
    assert_eq!(card.transmit(&close(0x31)), [0x90, 0]);
    assert_eq!(card.transmit(&profile(0x82, b'C', 3)), reply(0x31));
    let fetch_end = [0x80, 0x12, 0, 0, 11];
    let expected_end = [0xd0, 9, 0x81, 3, 1, 0x73, 0, 0x82, 2, 0x81, 0x31, 0x90, 0];
    let mut end_response = response;
    end_response[8] = 0x73;
    end_response[16] = 0x30;
    card.end_ecat_session(0x31).unwrap();
    assert_eq!(card.transmit(&fetch_end), expected_end);
    assert_eq!(card.transmit(&end_response), [0x90, 0]);
    assert_eq!(card.ecat_clients().len(), 2);

    card.end_ecat_session(0x31).unwrap();
    assert_eq!(card.transmit(&fetch_end), expected_end);
    assert_eq!(card.transmit(&close(0x31)), [0x90, 0]);
    assert_eq!(card.transmit(&profile(0x82, b'D', 1)), reply(0x33));
    end_response[16] = 0;
    assert_eq!(card.transmit(&end_response), [0x90, 0]);
    assert_eq!(card.transmit(&profile(0x82, b'E', 1)), reply(0x31));
    card.end_ecat_session(0x31).unwrap();
    assert_eq!(card.transmit(&fetch_end), expected_end);
    assert_eq!(card.transmit(&end_response), [0x90, 0]);
    assert_eq!(card.transmit(&close(0x31)), [0x69, 0x85]);
    for name in b'F'..=b'R' {
        let result = card.transmit(&profile(0x82, name, 1));
        assert_eq!(&result[..2], &[0x8f, 1]);
    }
    assert_eq!(card.ecat_clients().len(), 15);
    assert_eq!(card.transmit(&profile(0x82, b'S', 1)), [0x8f, 0, 0x90, 0]);
    card.reset_port();
    assert!(card.ecat_clients().is_empty());
    assert_eq!(card.transmit(&close(0x32)), [0x69, 0x85]);
}

#[test]
fn secured_ecat_cannot_register_update_or_close_an_unsecured_session() {
    // TS 102 223 §§7.5.20, 7.9 and 8.25. This Profile has no secure
    // endpoint, even when the terminal offers both classes x and u.
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    add_profile(&mut card, &load_fixture(), 1, 2, true, 0);
    card.power_on();
    card.set_transport(vesta_card::ApduTransport::T1 {
        ifsc: 32,
        ifsd: 32,
        nad: 0,
    });
    let mut terminal = [0; 37];
    terminal[..5].copy_from_slice(&[0x80, 0x10, 0, 0, 32]);
    terminal[9] = 1; // SET UP EVENT LIST
    terminal[36] = 0x20; // Secured Profile Container only
    assert_eq!(card.transmit(&terminal), [0x90, 0]);
    terminal[35] = 0x80;
    assert_eq!(card.transmit(&terminal), [0x91, 14]);
    assert_eq!(
        card.transmit(&[0x80, 0x12, 0, 0, 14]),
        [0xd0, 12, 0x81, 3, 1, 5, 0, 0x82, 2, 0x81, 0x82, 0x99, 1, 0x19, 0x90, 0]
    );
    assert_eq!(
        card.transmit(&[0x80, 0x14, 0, 0, 12, 0x81, 3, 1, 5, 0, 0x82, 2, 0x82, 0x81, 0x83, 1, 0,]),
        [0x90, 0]
    );

    let envelope = |tag, body: &[u8]| {
        let n = body.len() as u8;
        let mut apdu = vec![0x80, 0xc2, 0, 0, n + 2, tag, n];
        apdu.extend_from_slice(body);
        apdu.push(0);
        apdu
    };
    // A secure channel request carries a client name without a client profile.
    let request = envelope(
        0xd6,
        &[0x99, 1, 0x1b, 0x82, 2, 0x82, 0x81, 0x8d, 2, 4, b'A'],
    );
    assert_eq!(card.transmit(&request), [0x6a, 0x81]);
    assert!(card.ecat_clients().is_empty());
    let mut registration = [
        0x99, 1, 0x19, 0x82, 2, 0x82, 0x81, 0x8d, 2, 4, b'A', 0x8e, 1, 1,
    ];
    assert_eq!(
        card.transmit(&envelope(0xd6, &registration)),
        [0x8f, 1, 0x31, 0x90, 0]
    );

    registration[5] = 0x31;
    registration[13] = 2;
    registration[2] = 0x1b;
    assert_eq!(card.transmit(&envelope(0xd6, &registration)), [0x6a, 0x81]);
    registration[2] = 0x19;
    // Even with the comprehension-required bit clear, secure objects must
    // never be ignored when processing an ordinary profile update.
    for tag in [0x21, 0x22, 0x60] {
        let mut update = registration.to_vec();
        update.extend([tag, 3, 0x80, 0, 1]);
        assert_eq!(card.transmit(&envelope(0xd6, &update)), [0x6a, 0x80]);
    }
    let protected_close = envelope(
        0xde,
        &[
            0x82, 2, 0x31, 0x81, 0xa1, 3, 0x80, 0, 1, 0x90, 0, 0xe0, 1, 0,
        ],
    );
    assert_eq!(card.transmit(&protected_close), [0x6a, 0x81]);
    let [client] = card.ecat_clients() else {
        panic!("expected only the unsecured client");
    };
    assert_eq!(client.identity, 0x31);
    assert_eq!(client.profile, [1]);
    let close = envelope(0xde, &[0x82, 2, 0x31, 0x81, 0x90, 0]);
    assert_eq!(card.transmit(&close), [0x90, 0]);
    assert!(card.ecat_clients().is_empty());
}
