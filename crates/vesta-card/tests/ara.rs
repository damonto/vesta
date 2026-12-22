//! Exercise the same APDU entry point as the CCID reader.
use std::{path::Path, process::Command};
use vesta_card::{AraRules, Card, CardProfile, ProfileDetails, ARA_M_AID};

fn card(records: Option<&[u8]>) -> Card {
    card_with_rules(records.map(|r| AraRules::parse(r, [0x16; 8]).unwrap()))
}

fn card_with_rules(rules: Option<AraRules>) -> Card {
    let archive = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../vesta-testkit/fixtures/standards/GSMA_TS48_eSIM_GTP_Profile_Package-v2.0.zip");
    let file = Command::new("unzip")
        .arg("-p")
        .arg(archive)
        .arg("TS48 V2 eSIM_GTP_SAIP2.1_NoBERTLV.rename2der")
        .output()
        .unwrap();
    assert!(file.status.success());
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.add_profile(CardProfile {
        image: vesta_profile::install(&file.stdout).unwrap(),
        details: ProfileDetails {
            ara: rules,
            ..Default::default()
        },
        isdp_aid: vesta_card::FIRST_ISDP_AID.to_vec(),
        name: String::new(),
        provider: String::new(),
        class: 2,
        enabled: true,
        nickname: String::new(),
    })
    .unwrap();
    card.power_on();
    card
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
    let mut c = card(Some(&records));
    assert_eq!(c.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    select(&mut c, 0);
    select(&mut c, 1);
    let all = [vec![0xff, 0x40, 0x82, 1, 0x8c], records.clone()].concat();
    let page = c.transmit(&[0x80, 0xca, 0xff, 0x40, 0]);
    assert_eq!(page, [&all[..256], &[0x90, 0]].concat());
    assert_eq!(c.transmit(&[0x81, 0xca, 0xff, 0x60, 0]), [0x69, 0x85]);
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

#[test]
fn disabling_profile_revokes_open_ara_channels() {
    let mut c = card(Some(&[]));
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
    assert_eq!(select(&mut c, 0), [0x6a, 0x82]);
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
