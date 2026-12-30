//! Exercise the same APDU entry point as the CCID reader.
use std::{path::Path, process::Command};
use vesta_card::{AraRules, Card, CardAraPolicy, CardProfile, ProfileDetails, ARA_M_AID};

fn card(records: Option<&[u8]>) -> Card {
    card_with_rules(records.map(|r| AraRules::parse(r, [0x16; 8]).unwrap()))
}

fn card_with_rules(rules: Option<AraRules>) -> Card {
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.add_profile(profile_with_rules(rules)).unwrap();
    card.power_on();
    card
}

fn profile_with_rules(rules: Option<AraRules>) -> CardProfile {
    let archive = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../vesta-testkit/fixtures/standards/GSMA_TS48_eSIM_GTP_Profile_Package-v2.0.zip");
    let file = Command::new("unzip")
        .arg("-p")
        .arg(archive)
        .arg("TS48 V2 eSIM_GTP_SAIP2.1_NoBERTLV.rename2der")
        .output()
        .unwrap();
    assert!(file.status.success());
    CardProfile {
        image: vesta_profile::install(&file.stdout).unwrap(),
        details: ProfileDetails {
            ara: rules,
            ..Default::default()
        },
        isdp_aid: vesta_card::FIRST_ISDP_AID.to_vec(),
        name: Some(String::new()),
        provider: Some(String::new()),
        class: 2,
        enabled: true,
        nickname: String::new(),
    }
}

fn select(c: &mut Card, channel: u8) -> Vec<u8> {
    let mut apdu = vec![channel, 0xa4, 4, 0, 9];
    apdu.extend(ARA_M_AID);
    apdu.push(0);
    c.transmit(&apdu)
}

#[test]
fn selection_configuration_refresh_and_admin_isolation() {
    assert_eq!(select(&mut card(None), 0), [0x6a, 0x82]);
    let mut c = card(Some(&[]));
    let selected = select(&mut c, 0);
    assert_eq!(
        selected,
        [&[0x6f, 11, 0x84, 9][..], ARA_M_AID, &[0x90, 0]].concat()
    );
    let config = [0x80, 0xca, 0xdf, 0x21, 7, 0xe4, 5, 0xe6, 3, 1, 1, 0, 0];
    assert_eq!(
        c.transmit(&config),
        [0xdf, 0x21, 7, 0xe5, 5, 0xe6, 3, 1, 1, 0, 0x90, 0]
    );
    assert_eq!(c.transmit(&config), [0x69, 0x85]);
    assert_eq!(
        c.transmit(&[0x80, 0xca, 0xdf, 0x20, 0]),
        [&[0xdf, 0x20, 8][..], &[0x16; 8], &[0x90, 0]].concat()
    );
    assert_eq!(
        c.transmit(&[0x80, 0xca, 0xff, 0x40, 0]),
        [0xff, 0x40, 0, 0x90, 0]
    );
    assert_eq!(c.transmit(&[0x80, 0xe2, 0x90, 0, 2, 0xf1, 0]), [0x69, 0x82]);
    c.power_on();
    assert_eq!(c.transmit(&[0x80, 0xca, 0xff, 0x40, 0]), [0x6d, 0]);
}

#[test]
fn all_specific_and_channel_local_pagination() {
    let mut records = Vec::new();
    for digest in 0..12 {
        records.extend([0xe2, 31, 0xe1, 24, 0x4f, 0, 0xc1, 20]);
        records.extend([digest; 20]);
        records.extend([0xe3, 3, 0xd0, 1, 1]);
    }
    let mut empty = Card::new(vesta_card::Eid::EXAMPLE);
    empty.set_card_ara(Some(CardAraPolicy::parse(&records, [7; 8]).unwrap()));
    empty.power_on();
    for mut c in [empty, card(Some(&records))] {
        assert_eq!(c.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
        select(&mut c, 0);
        select(&mut c, 1);
        let all = [vec![0xff, 0x40, 0x82, 1, 0x8c], records.clone()].concat();
        let page = c.transmit(&[0x80, 0xca, 0xff, 0x40, 0]);
        assert_eq!(page, [&all[..256], &[0x90, 0]].concat());
        assert_eq!(c.transmit(&[0x81, 0xca, 0xff, 0x60, 0]), [0x69, 0x85]);
        // A channel opened from a selected supplementary channel inherits the
        // application, with its own fresh query state.
        assert_eq!(c.transmit(&[1, 0x70, 0, 0, 1]), [2, 0x90, 0]);
        assert_eq!(c.transmit(&[0x82, 0xca, 0xff, 0x60, 0]), [0x69, 0x85]);
        assert_eq!(
            c.transmit(&[0x82, 0xca, 0xff, 0x40, 2]),
            [0xff, 0x40, 0x90, 0]
        );
        let mut specific = vec![0x81, 0xca, 0xff, 0x50, 26];
        specific.extend(&records[2..28]);
        specific.push(0);
        assert_eq!(
            c.transmit(&specific),
            [0xff, 0x50, 5, 0xe3, 3, 0xd0, 1, 1, 0x90, 0]
        );
        assert_eq!(
            c.transmit(&[0x80, 0xca, 0xff, 0x60, 0]),
            [&all[256..], &[0x90, 0]].concat()
        );
        assert_eq!(c.transmit(&[0x80, 0xca, 0xff, 0x60, 0]), [0x69, 0x85]);
    }
}

#[test]
fn disabling_profile_revokes_open_ara_channels() {
    for override_enabled in [false, true] {
        let mut c = card(Some(&[]));
        if override_enabled {
            c.set_card_ara(Some(CardAraPolicy::parse(&[], [7; 8]).unwrap()));
        }
        assert_eq!(
            c.transmit(&[0x80, 0xaa, 0, 0, 5, 0xa9, 3, 0x83, 1, 7]),
            [0x90, 0]
        );
        assert_eq!(c.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
        select(&mut c, 1);
        let mut isdr = vec![0, 0xa4, 4, 0x0c, 16];
        isdr.extend(vesta_card::ISDR);
        assert_eq!(c.transmit(&isdr), [0x90, 0]);
        let mut disable = vec![0x80, 0xe2, 0x91, 0, 26, 0xbf, 0x32, 23, 0xa0, 18, 0x4f, 16];
        disable.extend(vesta_card::FIRST_ISDP_AID);
        disable.extend([0x81, 1, 0, 0]);
        assert_eq!(c.transmit(&disable), [0xbf, 0x32, 3, 0x80, 1, 0, 0x90, 0]);
        assert_eq!(c.transmit(&[0x81, 0xca, 0xff, 0x40, 0]), [0x68, 0x81]);
        if override_enabled {
            assert!(select(&mut c, 0).ends_with(&[0x90, 0]));
            assert_eq!(
                c.transmit(&[0x80, 0xca, 0xdf, 0x20, 0]),
                [&[0xdf, 0x20, 8][..], &[7; 8], &[0x90, 0]].concat()
            );
        } else {
            assert_eq!(select(&mut c, 0), [0x6a, 0x82]);
        }
    }
}

#[test]
fn selecting_mf_releases_ara_and_config_requires_immediate_selection() {
    let mut c = card(Some(&[]));
    select(&mut c, 0);
    assert_eq!(c.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    let config = [0x80, 0xca, 0xdf, 0x21, 7, 0xe4, 5, 0xe6, 3, 1, 1, 0, 0];
    assert_eq!(c.transmit(&config), [0x69, 0x85]);
    assert_eq!(c.transmit(&[0, 0xa4, 0, 0x0c, 2, 0x2f, 0xe2]), [0x6a, 0x82]);
    assert_eq!(c.transmit(&[0, 0xa4, 0, 0x0c, 2, 0x3f, 0]), [0x90, 0]);
    assert_eq!(c.transmit(&[0x80, 0xca, 0xdf, 0x20, 0]), [0x6d, 0]);
    assert_eq!(c.transmit(&[0x80, 0xf2, 0, 1, 0]), [0x6a, 0x82]);
}

#[test]
fn providers_are_selectable_before_registration_but_only_the_master_serves_devices() {
    let first = [0xf0, 0x10, 0x20, 0x30, 0x40, 1];
    let second = [0xf0, 0x10, 0x20, 0x30, 0x40, 2];
    let policy = include_bytes!("../../vesta-testkit/fixtures/ara-client-policy.ber");
    let rules = AraRules::with_clients(
        &[],
        [0; 8],
        [
            (first.as_slice(), &policy[3..], false),
            (second.as_slice(), &[], true),
        ],
    )
    .unwrap();
    assert_eq!(rules.provider_rules(&first), Some(&policy[3..]));
    assert_eq!(rules.client(&first), None);
    assert_eq!(rules.client_aids().collect::<Vec<_>>(), [second]);
    let mut card = card_with_rules(Some(rules));
    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    select(&mut card, 0);
    let query = [1, 0xa4, 4, 0, 5, 0xf0, 0x10, 0x20, 0x30, 0x40, 0];
    assert_eq!(
        card.transmit(&query),
        [&[0x6f, 8, 0x84, 6][..], &first, &[0x90, 0]].concat()
    );
    let mut next = query;
    next[3] = 2;
    assert_eq!(
        card.transmit(&next),
        [&[0x6f, 8, 0x84, 6][..], &second, &[0x90, 0]].concat()
    );
    assert_eq!(card.transmit(&[0x81, 0xca, 0xff, 0x40, 0]), [0x6d, 0]);
    assert_eq!(
        card.transmit(&[0x81, 0xe2, 0x91, 0, 2, 0xf3, 0, 0]),
        [0x69, 0x82]
    );
    assert_eq!(
        card.transmit(&[0x80, 0xca, 0xff, 0x40, 0]),
        [0xff, 0x40, 0, 0x90, 0]
    );
}

#[test]
fn card_policy_overrides_each_port_and_removal_restores_its_profile() {
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.set_highest_port(1).unwrap();
    let fixture = include_bytes!("../../vesta-testkit/fixtures/ara-omapi-policy.ber");
    let carrier = include_bytes!("../../vesta-testkit/fixtures/ara-policy.ber");
    for port in 0..=1 {
        let mut profile =
            profile_with_rules(Some(AraRules::parse(&carrier[3..], [port; 8]).unwrap()));
        profile.details.esim_port = port;
        profile.image.iccid[9] = port;
        profile.isdp_aid = vesta_card::isdp_aid(0x10 + u16::from(port))
            .unwrap()
            .to_vec();
        card.add_profile(profile).unwrap();
    }
    card.power_on();
    for policy in [Some(&fixture[..]), Some(&[0xff, 0x40, 0][..]), None] {
        card.set_card_ara(policy.map(|ff40| CardAraPolicy::parse(&ff40[3..], [0x11; 8]).unwrap()));
        for port in 0..=1 {
            card.select_port(port).unwrap();
            assert!(select(&mut card, 0).ends_with(&[0x90, 0]));
            assert_eq!(
                card.transmit(&[0x80, 0xca, 0xff, 0x40, 0]),
                [policy.unwrap_or(carrier), &[0x90, 0]].concat()
            );
            let tag = if policy.is_some() { 0x11 } else { port };
            assert_eq!(
                card.transmit(&[0x80, 0xca, 0xdf, 0x20, 0]),
                [&[0xdf, 0x20, 8][..], &[tag; 8], &[0x90, 0]].concat()
            );
            if policy.is_some() {
                for cmd in [
                    &[0x80, 0x50, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0][..],
                    &[0x84, 0x82, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0],
                    &[0x80, 0xe2, 0x90, 0, 2, 0xf1, 0],
                ] {
                    assert_eq!(card.transmit(cmd), [0x6d, 0]);
                }
            }
        }
    }
}

#[test]
fn replacing_card_rules_preserves_selection_and_invalidates_only_unread_pages() {
    let policy = include_bytes!("../../vesta-testkit/fixtures/ara-omapi-policy.ber");
    let initial = CardAraPolicy::parse(&policy[3..], [1; 8]).unwrap();
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.set_card_ara(Some(initial.clone()));
    card.power_on();
    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    for channel in [0, 1] {
        assert!(select(&mut card, channel).ends_with(&[0x90, 0]));
        if channel == 1 {
            let config = [0x81, 0xca, 0xdf, 0x21, 7, 0xe4, 5, 0xe6, 3, 1, 1, 0, 0];
            assert!(card.transmit(&config).ends_with(&[0x90, 0]));
        }
        assert_eq!(
            card.transmit(&[0x80 | channel, 0xca, 0xff, 0x40, 2]),
            [0xff, 0x40, 0x90, 0]
        );
    }
    card.set_card_ara(Some(initial));
    assert_eq!(
        card.transmit(&[0x80, 0xca, 0xff, 0x60, 2]),
        [&policy[2..4], &[0x90, 0]].concat()
    );
    card.set_card_ara(Some(CardAraPolicy::parse(&[], [2; 8]).unwrap()));
    for (cla, stale) in [(0x80, 0x85), (0x81, 0x84)] {
        assert_eq!(card.transmit(&[cla, 0xca, 0xff, 0x60, 0]), [0x69, stale]);
        assert_eq!(
            card.transmit(&[cla, 0xca, 0xff, 0x40, 0]),
            [0xff, 0x40, 0, 0x90, 0]
        );
    }
}
