//! SGP.23-1 v3.1.3 §§4.2.8–9, Annex C initialization and Annex D requests.
#[path = "common/sgp23.rs"]
mod sgp23;
use vesta_card::{Card, Eid};

const ROOT: &str = "testrootsmds.example.com";
const DP1: &str = "testsmdpplus1.example.com";
const DP2: &str = "testsmdpplus2.example.com";

fn initialized(initial: &str) -> (Card, u8) {
    let mut card = Card::new(Eid::EXAMPLE);
    card.addresses.add_root_ds(ROOT).unwrap();
    card.addresses.restore(initial, None).unwrap();
    let channel = sgp23::initialize_isdr(&mut card);
    (card, channel)
}

fn get(card: &mut Card, channel: u8, expected_dp: &str, allowed_ci: Option<u8>) {
    let mut fields = Vec::new();
    if !expected_dp.is_empty() {
        fields.extend([0x80, expected_dp.len() as u8]);
        fields.extend(expected_dp.bytes());
    }
    fields.extend([0x81, ROOT.len() as u8]);
    fields.extend(ROOT.bytes());
    if let Some(id) = allowed_ci {
        fields.extend([0x83, 20]);
        fields.extend([id; 20]);
    }
    let mut expected = vec![0xbf, 0x3c, fields.len() as u8];
    expected.extend(fields);
    expected.extend([0x90, 0]);
    assert_eq!(sgp23::store_data(card, channel, &[0xbf, 0x3c, 0]), expected);
}

#[test]
fn get_configured_addresses() {
    for dp in ["", DP1] {
        let (mut card, channel) = initialized(dp);
        get(&mut card, channel, dp, None);
    }
}

#[test]
fn set_default_dp_address() {
    for (initial, new) in [("", DP1), (DP1, DP2), (DP1, ""), ("", "")] {
        let (mut card, channel) = initialized(initial);
        let len = new.len() as u8;
        let mut request = vec![0xbf, 0x3f, len + 2, 0x80, len];
        request.extend(new.bytes());
        assert_eq!(
            sgp23::store_data(&mut card, channel, &request),
            [0xbf, 0x3f, 3, 0x80, 1, 0, 0x90, 0]
        );
        get(&mut card, channel, new, None);
    }
}

#[test]
fn configured_ci_names_follow_supported_verification_keys() {
    let (mut card, channel) = initialized("");
    card.addresses
        .verification_authorities
        .extend([([1; 20], "First".into()), ([2; 20], "Second".into())]);
    card.verification_ids.push([2; 20]);
    if cfg!(feature = "rsp-v2") {
        get(&mut card, channel, "", None);
        return;
    }
    let mut expected = vec![0xbf, 0x3c, 60, 0x81, ROOT.len() as u8];
    expected.extend(ROOT.bytes());
    expected.extend([0xa4, 32, 0x30, 30, 0x80, 20]);
    expected.extend([2; 20]);
    expected.extend([0x81, 6]);
    expected.extend(b"Second");
    expected.extend([0x90, 0]);
    assert_eq!(
        sgp23::store_data(&mut card, channel, &[0xbf, 0x3c, 0]),
        expected
    );

    card.verification_ids.clear();
    get(&mut card, channel, "", None);
}

#[test]
fn allowed_ci_follows_default_address_updates() {
    // SGP.22 §§5.7.3–4. Check the stored pair through GetEuiccConfiguredData
    // after each response, including an unsupported CI and an empty address.
    let (mut card, channel) = initialized("");
    card.verification_ids.extend([[1; 20], [2; 20]]);
    if cfg!(feature = "rsp-v2") {
        let mut request = vec![0xbf, 0x3f, DP1.len() as u8 + 24, 0x80, DP1.len() as u8];
        request.extend(DP1.bytes());
        request.extend([0x81, 20]);
        request.extend([1; 20]);
        assert_eq!(
            sgp23::store_data(&mut card, channel, &request),
            [0x6a, 0x80]
        );
        get(&mut card, channel, "", None);
        return;
    }
    for (new_dp, ci, result, expected_dp, expected_ci) in [
        (DP1, Some(1), 0, DP1, Some(1)),
        (DP2, Some(3), 8, DP1, Some(1)),
        (DP2, Some(2), 0, DP2, Some(2)),
        (DP2, None, 0, DP2, None),
        (DP1, Some(2), 0, DP1, Some(2)),
        ("", Some(3), 0, "", None),
    ] {
        let mut fields = vec![0x80, new_dp.len() as u8];
        fields.extend(new_dp.bytes());
        if let Some(id) = ci {
            fields.extend([0x81, 20]);
            fields.extend([id; 20]);
        }
        let mut request = vec![0xbf, 0x3f, fields.len() as u8];
        request.extend(fields);
        assert_eq!(
            sgp23::store_data(&mut card, channel, &request),
            [0xbf, 0x3f, 3, 0x80, 1, result, 0x90, 0]
        );
        get(&mut card, channel, expected_dp, expected_ci);
    }
}
