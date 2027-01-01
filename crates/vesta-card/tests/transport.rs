//! Regression coverage at the card/CCID boundary, including multiple logical channels.
use vesta_card::{Card, Sw, ISDR};

fn select_isdr(channel: u8) -> Vec<u8> {
    let mut command = vec![channel, 0xa4, 4, 0x0c, ISDR.len() as u8];
    command.extend_from_slice(&ISDR);
    command
}

#[test]
fn platform_aid_prefixes_follow_registry_order_and_port_visibility() {
    use vesta_card::{lsi::MepMode, ECASD};

    fn by_name(card: &mut Card, channel: u8, occurrence: u8, prefix: &[u8]) -> Vec<u8> {
        let header = [channel, 0xa4, 4, occurrence, prefix.len() as u8];
        card.transmit(&[header.as_slice(), prefix, &[0]].concat())
    }

    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.set_port_layout(1, MepMode::A1).unwrap();
    card.power_on();
    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    let ec = by_name(&mut card, 0, 0, &ECASD);
    let isdr = by_name(&mut card, 0, 0, &ISDR);
    assert!(isdr.ends_with(&[0x90, 0]) && ec.ends_with(&[0x90, 0]));
    assert_eq!(by_name(&mut card, 0, 0, &ISDR[..15]), isdr);
    let common = &ISDR[..14];
    assert_eq!(by_name(&mut card, 1, 0, common), ec);
    assert_eq!(by_name(&mut card, 1, 2, common), [0x6a, 0x82]);
    assert_eq!(by_name(&mut card, 0, 2, common), ec);
    assert_eq!(by_name(&mut card, 0, 2, common), [0x6a, 0x82]);
    assert_eq!(by_name(&mut card, 1, 0, common), isdr);

    card.select_port(1).unwrap();
    assert_eq!(by_name(&mut card, 0, 0, &ISDR[..15]), [0x6a, 0x82]);
    assert_eq!(by_name(&mut card, 0, 0, common), ec);
    assert_eq!(by_name(&mut card, 0, 2, common), [0x6a, 0x82]);
}

fn negotiate_lpa(card: &mut Card, bits: u8) {
    assert_eq!(
        card.transmit(&[0x80, 0xaa, 0, 0, 5, 0xa9, 3, 0x83, 1, bits]),
        [0x90, 0]
    );
}

#[test]
fn atr_preview_preserves_channels_and_cold_reset_state() {
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.restore_cold_atr_history(vec![0x80, 1, 2]).unwrap();
    let cold = card.atr_for_reset(true, false);
    assert_eq!(card.atr_for_reset(true, false), cold);
    assert_eq!(card.power_on(), cold);
    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    assert_eq!(card.transmit(&select_isdr(1)), [0x90, 0]);
    let warm = card.atr_for_reset(false, false);
    assert_eq!(warm, vesta_card::ATR);
    assert_eq!(card.transmit(&[0, 0x70, 0x80, 1]), [0x90, 0]);
    assert_eq!(card.power_on(), warm);
    card.power_off();
    let lsi = card.atr_for_reset(true, true);
    assert_eq!(lsi[8], cold[8] | 1);
    assert_eq!(card.power_on_with_lsi(), lsi);
    card.restore_termination();
    let terminated = card.atr_for_reset(false, false);
    assert_eq!(card.atr_for_reset(true, false), terminated);
    assert_eq!(
        &terminated[terminated.len() - 3..terminated.len() - 1],
        &[0x81, 0x0c]
    );
}

struct Echo {
    segments: Vec<Vec<u8>>,
}

impl vesta_card::RspBackend for Echo {
    fn exchange(&mut self, segment: &[u8]) -> Result<Vec<u8>, Sw> {
        self.segments.push(segment.to_vec());
        Ok((0..300).map(|i| (i % 251) as u8).collect())
    }
}

impl vesta_card::SecurityDomainBackend for Echo {}

impl vesta_card::MessagingBackend for Echo {}

impl vesta_card::CsimBackend for Echo {}

impl vesta_card::NetworkBackend for Echo {}

impl vesta_card::CardBackend for Echo {}

#[test]
fn split_request_is_delivered_once_and_chained_reply_is_channel_scoped() {
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    let mut backend = Echo {
        segments: Vec::new(),
    };
    card.power_on();
    negotiate_lpa(&mut card, 7);
    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    assert_eq!(card.transmit(&select_isdr(1)), [0x90, 0]);
    // First and final blocks of one complete unknown ES10 request.
    assert_eq!(
        card.transmit_with(&[0x81, 0xe2, 0x11, 0, 2, 0xbf, 0x2e, 0], &mut backend),
        [0x90, 0]
    );
    assert!(backend.segments.is_empty());
    let first = card.transmit_with(&[0x81, 0xe2, 0x91, 1, 1, 0, 0], &mut backend);
    assert_eq!(backend.segments, [vec![0xbf, 0x2e, 0]]);
    let expected: Vec<u8> = (0..300).map(|i| (i % 251) as u8).collect();
    assert_eq!(&first[..256], &expected[..256]);
    assert_eq!(&first[256..], &[0x61, 44]);

    assert_eq!(card.transmit(&[0x81, 0xc0, 0, 0, 0]), [0x6c, 44]);
    let chunk = card.transmit(&[0x81, 0xc0, 0, 0, 17]);
    assert_eq!(&chunk[..17], &expected[256..273]);
    assert_eq!(&chunk[17..], &[0x61, 27]);
    assert_eq!(card.transmit(&[0x81, 0xc0, 0, 0, 44]), [0x6c, 27]);
    let rest = card.transmit(&[0x81, 0xc0, 0, 0, 27]);
    assert_eq!(&rest[..27], &expected[273..]);
    assert_eq!(&rest[27..], &[0x90, 0]);
    assert_eq!(card.transmit(&[0, 0x70, 0x80, 1]), [0x90, 0]);
    assert_eq!(card.transmit(&[1, 0xc0, 0, 0, 0]), [0x68, 0x81]);
}

#[test]
fn interrupted_response_is_reported_once_and_a_new_reply_replaces_it() {
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    let mut backend = Echo {
        segments: Vec::new(),
    };
    card.power_on();
    negotiate_lpa(&mut card, 7);
    assert_eq!(card.transmit(&select_isdr(0)), [0x90, 0]);
    let store = [0x80, 0xe2, 0x91, 0, 3, 0xbf, 0x2e, 0];
    let get = [0, 0xc0, 0, 0, 0];
    assert_eq!(card.transmit_with(&store, &mut backend), [0x61, 0]);
    assert!(card.basic_t0_response_pending());
    let prefix = card.transmit(&get);
    assert_eq!(&prefix[256..], &[0x61, 44]);
    assert_eq!(card.transmit(&get), [0x6c, 44]);
    assert!(card.basic_t0_response_pending());
    // A malformed command on another channel interrupts even a corrected retry.
    assert_eq!(card.transmit(&[1, 0xc0]), [0x67, 0]);
    assert!(!card.basic_t0_response_pending());
    assert_eq!(card.transmit(&get), [0x6f, 0]);
    assert_eq!(card.transmit(&get), [0x69, 0x85]);

    assert_eq!(card.transmit_with(&store, &mut backend), [0x61, 0]);
    card.interrupt_t0();
    assert!(!card.basic_t0_response_pending());
    assert_eq!(card.transmit_with(&store, &mut backend), [0x61, 0]);
    assert_eq!(card.transmit(&get), prefix);
    let tail = card.transmit(&[0x80, 0xc0, 0, 0, 44]);
    assert_eq!(&tail[44..], &[0x90, 0]);
    assert!(!card.basic_t0_response_pending());
    assert_eq!(card.transmit(&get), [0x69, 0x85]);
    assert_eq!(backend.segments.len(), 3);
}

#[test]
fn t1_keeps_the_unread_suffix_across_an_unrelated_channel_command() {
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    let mut backend = Echo {
        segments: Vec::new(),
    };
    card.power_on();
    card.set_transport(vesta_card::ApduTransport::T1 {
        ifsc: 32,
        ifsd: 32,
        nad: 0,
    });
    negotiate_lpa(&mut card, 7);
    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    assert_eq!(card.transmit(&select_isdr(0)), [0x90, 0]);
    let store = [0x80, 0xe2, 0x91, 0, 3, 0xbf, 0x2e, 0, 0];
    let prefix = card.transmit_with(&store, &mut backend);
    assert_eq!(&prefix[256..], &[0x61, 44]);
    assert!(!card.basic_t0_response_pending());
    assert_eq!(card.transmit(&[1, 0xa4, 0, 12, 2, 0x3f, 0]), [0x90, 0]);
    let tail = card.transmit(&[0, 0xc0, 0, 0, 0]);
    assert_eq!(&tail[..44], &(5..49).collect::<Vec<u8>>());
    assert_eq!(&tail[44..], &[0x90, 0]);
    assert_eq!(backend.segments.len(), 1);
}

#[test]
fn store_data_without_lc_reports_wrong_length_and_resets_block_number() {
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.power_on();
    negotiate_lpa(&mut card, 7);
    assert_eq!(card.transmit(&select_isdr(0)), [0x90, 0]);
    for command in [
        &[0x80, 0xe2, 0x90, 0][..],
        &[0x80, 0xe2, 0x91, 0, 0],
        &[0x80, 0xe2, 0x11, 0, 0],
    ] {
        assert_eq!(card.transmit(command), [0x67, 0]);
    }
    let start = [0x80, 0xe2, 0x11, 0, 2, 0xbf, 0x2d, 0];
    let finish = [0x80, 0xe2, 0x91, 1, 1, 0, 0];
    for bad_length in [&[0x80, 0xe2, 0x91, 1, 0][..], &[0x80, 0xe2, 0x91, 1, 2, 0]] {
        assert_eq!(card.transmit(&start), [0x90, 0]);
        assert_eq!(card.transmit(bad_length), [0x67, 0]);
        assert_eq!(card.transmit(&finish), [0x6a, 0x86]);
    }
    assert_eq!(card.transmit(&start), [0x90, 0]);
    assert_eq!(card.transmit(&finish), [0xbf, 0x2d, 2, 0xa0, 0, 0x90, 0]);
}

#[test]
fn partial_segments_are_abandoned_on_reset() {
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.power_on();
    negotiate_lpa(&mut card, 7);
    assert_eq!(card.transmit(&select_isdr(0)), [0x90, 0]);
    assert_eq!(
        card.transmit(&[0x80, 0xe2, 0x11, 0, 2, 0xbf, 0x2d, 0]),
        [0x90, 0]
    );
    card.power_on();
    negotiate_lpa(&mut card, 7);
    assert_eq!(card.transmit(&select_isdr(0)), [0x90, 0]);
    let mut backend = Echo {
        segments: Vec::new(),
    };
    assert_eq!(
        card.transmit_with(&[0x80, 0xe2, 0x91, 1, 1, 0, 0], &mut backend),
        [0x6a, 0x86]
    );
    assert!(backend.segments.is_empty());
    assert_eq!(
        card.transmit(&[0x80, 0xe2, 0x91, 0, 3, 0xbf, 0x2d, 0, 0]),
        [0xbf, 0x2d, 2, 0xa0, 0, 0x90, 0]
    );
}

#[test]
fn sep_case_three_returns_only_status_on_missing_profile() {
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.power_on();
    negotiate_lpa(&mut card, 7);
    assert_eq!(card.transmit(&select_isdr(0)), [0x90, 0]);
    let mut delete = vec![0x80, 0xe2, 0x90, 0, 15, 0xbf, 0x33, 12, 0x5a, 10];
    delete.extend_from_slice(&[0x12; 10]);
    assert_eq!(card.transmit(&delete), [0x6a, 0x82]);
    delete[2] = 0x91;
    delete.push(0);
    assert_eq!(card.transmit(&delete), [0xbf, 0x33, 3, 0x80, 1, 1, 0x90, 0]);
}

#[test]
fn extended_channels_require_terminal_capability_after_each_reset() {
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.power_on();
    let open = [0, 0x70, 0, 0, 1];
    for channel in 1..=3 {
        assert_eq!(card.transmit(&open), [channel, 0x90, 0]);
    }
    assert_eq!(card.transmit(&open), [0x6a, 0x81]);
    let capabilities = [
        0x80, 0xaa, 0, 0, 10, 0xa9, 8, 0x81, 0, 0x82, 1, 1, 0x83, 1, 7,
    ];
    assert_eq!(card.transmit(&capabilities), [0x90, 0]);
    for channel in 4..=19 {
        assert_eq!(card.transmit(&open), [channel, 0x90, 0]);
    }
    assert_eq!(card.transmit(&select_isdr(0x4f)), [0x90, 0]);
    assert_eq!(card.transmit(&open), [0x6a, 0x81]);
    card.power_on();
    for channel in 1..=3 {
        assert_eq!(card.transmit(&open), [channel, 0x90, 0]);
    }
    assert_eq!(card.transmit(&open), [0x6a, 0x81]);
}

#[test]
fn terminal_capability_negotiates_for_the_port_from_open_uicc_channels() {
    use vesta_card::ApduTransport;
    for transport in [
        ApduTransport::T0,
        ApduTransport::T1 {
            ifsc: 32,
            ifsd: 32,
            nad: 0,
        },
    ] {
        let mut card = Card::new(vesta_card::Eid::EXAMPLE);
        card.power_on();
        card.set_transport(transport);
        let open = [0, 0x70, 0, 0, 1];
        let mut capability = [0x81, 0xaa, 0, 0, 4, 0xa9, 2, 0x81, 0];
        assert_eq!(card.transmit(&capability), [0x68, 0x81]);
        for channel in 1..=3 {
            assert_eq!(card.transmit(&open), [channel, 0x90, 0]);
        }
        assert_eq!(card.transmit(&open), [0x6a, 0x81]);
        assert_eq!(card.transmit(&capability), [0x90, 0]);
        assert_eq!(card.transmit(&open), [4, 0x90, 0]);
        capability[0] = 0xc0;
        assert_eq!(card.transmit(&capability), [0x90, 0]);
    }
}

#[test]
fn terminal_capability_accepts_private_extensions_after_standard_fields() {
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.power_on();
    let open = [0, 0x70, 0, 0, 1];
    for channel in 1..=3 {
        assert_eq!(card.transmit(&open), [channel, 0x90, 0]);
    }
    let send = |card: &mut Card, fields: &[u8]| {
        let mut apdu = vec![
            0x80,
            0xaa,
            0,
            0,
            2 + fields.len() as u8,
            0xa9,
            fields.len() as u8,
        ];
        apdu.extend_from_slice(fields);
        card.transmit(&apdu)
    };
    for invalid in [
        &[0x81, 0, 0x80, 3, 3, 30, 40][..], // Two supply classes in use
        &[0x81, 0, 0x80, 3, 4, 9, 40],
        &[0x81, 0, 0x80, 3, 4, 61, 40],
        &[0x81, 0, 0x80, 3, 4, 30, 9],
        &[0x81, 0, 0xdf, 0x81],
        &[0xc1, 0, 0x81, 0],
        &[0x81, 0, 0x84, 0],
        &[0x81, 0, 0x84, 2, 1],
        &[0x81, 0, 0xc1, 0, 0x84, 1, 1],
        &[0x81, 0, 0xdf, 0x21, 2, 0],
    ] {
        assert_eq!(send(&mut card, invalid), [0x6a, 0x80]);
        assert_eq!(card.transmit(&open), [0x6a, 0x81]);
    }
    for power in [[1, 10, 10], [2, 30, 40], [4, 60, 254], [8, 30, 255]] {
        assert_eq!(
            send(&mut card, &[&[0x80, 3][..], &power].concat()),
            [0x90, 0]
        );
    }
    for invalid in [
        &[0x80, 0xaa, 0, 0][..],
        &[0x80, 0xaa, 0, 0, 2, 0xa9, 0, 0],
        &[0x80, 0xaa, 0, 0, 0, 0, 2, 0xa9, 0],
    ] {
        assert_eq!(card.transmit(invalid), [0x67, 0]);
    }
    assert_eq!(
        send(
            &mut card,
            &[0x81, 1, 0, 0xc0, 0, 0xdf, 0x21, 1, 7, 0xff, 0x81, 0x01, 0]
        ),
        [0x90, 0]
    );
    assert_eq!(card.transmit(&open), [4, 0x90, 0]);
}

#[test]
fn terminal_capability_keeps_sgp32_separate_from_lpa_and_channel_negotiation() {
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.power_on();
    assert_eq!(card.transmit(&select_isdr(0)), [0x90, 0]);
    let get_eid = [0x80, 0xe2, 0x91, 0, 3, 0xbf, 0x2d, 0, 0];
    let ipa = [0x80, 0xaa, 0, 0, 6, 0xa9, 4, 0x84, 2, 1, 0];
    assert_eq!(card.transmit(&ipa), [0x90, 0]);
    assert_eq!(card.transmit(&get_eid), [0x69, 0x85]);

    let mixed = [
        0x80, 0xaa, 0, 0, 10, 0xa9, 8, 0x81, 0, 0x83, 1, 7, 0x84, 1, 1,
    ];
    assert_eq!(card.transmit(&mixed), [0x90, 0]);
    assert!(card.transmit(&get_eid).ends_with(&[0x90, 0]));
    for channel in 1..=4 {
        assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [channel, 0x90, 0]);
    }
}

fn card_with_certification() -> Card {
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.set_certification_data("1.3.6.1.4.1.32473/Lab eUICC", "")
        .unwrap();
    card
}

#[test]
fn uicc_capability_encodes_named_bits_and_rejects_reserved_positions() {
    let mut card = card_with_certification();
    card.signing_ids.push([0x23; 20]);
    for (bits, field) in [
        ([0; 4], &[0x85, 1, 0][..]),
        ([0x10, 0, 0, 0], &[0x85, 2, 4, 0x10]),
        ([0, 0, 0, 1], &[0x85, 5, 0, 0, 0, 0, 1]),
        ([0, 0, 0, 2], &[0x85, 5, 1, 0, 0, 0, 2]),
        ([0, 0, 0, 4], &[0x85, 5, 2, 0, 0, 0, 4]),
    ] {
        card.set_uicc_capabilities(bits).unwrap();
        assert!(card
            .info2()
            .unwrap()
            .windows(field.len())
            .any(|bytes| bytes == field));
    }
    for reserved in [[0, 0x40, 0, 0], [0xff; 4]] {
        assert!(card.set_uicc_capabilities(reserved).is_err());
        assert_eq!(card.uicc_capabilities(), [0, 0, 0, 4]);
    }
}

#[test]
fn info_queries_require_a_signing_ci_for_the_selected_rsp_version() {
    let mut card = card_with_certification();
    assert_eq!(card.info2(), Err(vesta_card::Sw::CONDITIONS));
    card.power_on();
    negotiate_lpa(&mut card, 7);
    assert_eq!(card.transmit(&select_isdr(0)), [0x90, 0]);
    for tag in [0x20, 0x22] {
        let apdu = [0x80, 0xe2, 0x91, 0, 3, 0xbf, tag, 0, 0];
        assert_eq!(card.transmit(&apdu), [0x69, 0x85]);
        card.signing_ids_v3.push([0x45; 20]);
        let reply = card.transmit(&apdu);
        if cfg!(feature = "rsp-v3") {
            assert!(reply.ends_with(&[0x90, 0]));
        } else {
            assert_eq!(reply, [0x69, 0x85]);
        }
        card.signing_ids_v3.clear();
    }
}

#[test]
fn signed_info2_matches_the_apdu_response_and_field_test_identity() {
    let mut card = card_with_certification();
    card.signing_ids.push([0x23; 20]);
    card.verification_ids.push([0x45; 20]);
    card.signing_ids_v3.push([0x67; 20]);
    card.power_on();
    negotiate_lpa(&mut card, 7);
    assert_eq!(card.transmit(&select_isdr(0)), [0x90, 0]);
    card.free_nvm_bytes = 61; // One byte short of the compact IoT UPP.
    let info2 = card.info2().unwrap();
    let response = card.transmit(&[0x80, 0xe2, 0x91, 0, 3, 0xbf, 0x22, 0, 0]);
    assert_eq!(&response[..response.len() - 2], info2);
    assert!(info2.windows(5).any(|field| field == [0x86, 3, 0x11, 0, 0]));
    assert_eq!(&response[response.len() - 2..], [0x90, 0]);
    assert!(info2.windows(5).any(|field| field == [4, 3, 255, 255, 255]));
    let info1 = card.transmit(&[0x80, 0xe2, 0x91, 0, 3, 0xbf, 0x20, 0, 0]);
    if cfg!(feature = "rsp-v3") {
        for info in [&info1, &info2] {
            assert!(info
                .windows(6)
                .any(|field| field == [0x88, 4, 0, 0x1f, 0xe7, 0xef]));
            assert!(info.windows(5).any(|field| field == [0x93, 3, 3, 1, 0]));
        }
    } else {
        // The legacy InitiateAuthentication grammar ends after its two CI lists.
        let expected = [
            &[0xbf, 0x20, 53, 0x82, 3, 2, 5, 0, 0xa9, 22, 4, 20][..],
            &[0x45; 20],
            &[0xaa, 22, 4, 20],
            &[0x23; 20],
            &[0x90, 0],
        ]
        .concat();
        assert_eq!(info1, expected);
    }
    card.free_nvm_bytes = 62;
    card.encrypted_device_change = true;
    card.remote_profile_management = true;
    card.push_registration = true;
    for (available, capability_byte) in [(true, 0xbf), (false, 0x3f)] {
        card.installation_receipt_available = available;
        for tag in [0x20, 0x22] {
            let response = card.transmit(&[0x80, 0xe2, 0x91, 0, 3, 0xbf, tag, 0, 0]);
            if cfg!(feature = "rsp-v3") {
                assert!(response
                    .windows(7)
                    .any(|field| field == [0x88, 5, 7, capability_byte, 0xff, 0xef, 0x80]));
            } else if tag == 0x20 {
                assert_eq!(response, info1);
            } else {
                // In SGP.22 v2.5, rpmSupport remains reserved; DeviceInfo
                // extensions and service-specific metadata are supported.
                let capability = if available { 0x9c } else { 0x1c };
                assert!(response
                    .windows(4)
                    .any(|field| field == [0x88, 2, 2, capability]));
            }
        }
    }
}

#[test]
fn protection_profile_version_defaults_to_field_test_and_accepts_explicit_values() {
    let mut card = card_with_certification();
    card.signing_ids.push([0x23; 20]);
    assert_eq!(card.pp_version(), None);
    let info2 = card.info2().unwrap();
    assert!(info2.windows(5).any(|field| field == [4, 3, 255, 255, 255]));
    card.set_pp_version([1, 0, 0]);
    assert_eq!(card.pp_version(), Some([1, 0, 0]));
    let info2 = card.info2().unwrap();
    assert!(info2.windows(5).any(|field| field == [4, 3, 1, 0, 0]));
    assert!(!info2.windows(5).any(|field| field == [4, 3, 255, 255, 255]));
}

#[test]
fn a_restored_switch_must_reference_an_installed_profile_and_a_powered_down_card() {
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    let unknown = [0x98; 10];
    assert_eq!(
        card.restore_switch_state(Some(unknown), None),
        Err(Sw::DATA)
    );
    assert_eq!(
        card.restore_switch_state(None, Some((unknown, true))),
        Err(Sw::DATA)
    );
    assert_eq!(card.pending_refresh(), None);
    assert_eq!(card.prior_operational_iccid(), None);
    card.power_on();
    assert_eq!(card.restore_switch_state(None, None), Err(Sw::CONDITIONS));
}

#[test]
fn manage_channel_close_distinguishes_origin_and_target() {
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.power_on();
    for target in [0, 20, 255] {
        assert_eq!(card.transmit(&[0, 0x70, 0x80, target]), [0x6a, 0x81]);
    }
    assert_eq!(card.transmit(&[0, 0x70, 0x80, 2]), [0x62, 0]);
    assert_eq!(card.transmit(&[1, 0x70, 0x80, 2]), [0x68, 0x81]);
    for channel in [1, 2] {
        assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [channel, 0x90, 0]);
    }
    for cla in [0x0d, 0x60] {
        assert_eq!(card.transmit(&[cla, 0x70, 0x80, 2]), [0x68, 0x82]);
    }
    assert_eq!(card.transmit(&[1, 0x70, 0x80, 0]), [0x6a, 0x81]);
    card.set_transport(vesta_card::ApduTransport::T1 {
        ifsc: 32,
        ifsd: 32,
        nad: 0,
    });
    assert_eq!(card.transmit(&[1, 0x70, 0x80, 2, 0]), [0x67, 0]);
    card.set_transport(vesta_card::ApduTransport::T0);
    assert_eq!(card.transmit(&[1, 0x70, 0x80, 2, 0]), [0x90, 0]);
    assert_eq!(card.transmit(&[1, 0x70, 0x80, 2]), [0x62, 0]);
    assert_eq!(card.transmit(&[1, 0x70, 0, 0, 1]), [2, 0x90, 0]);
}

#[test]
fn isdr_reports_unsupported_card_lpa_options_over_store_data() {
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.power_on();
    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    assert_eq!(card.transmit(&select_isdr(1)), [0x90, 0]);
    let mut activate = |bits: &[u8]| {
        let n = bits.len() as u8;
        let header = [0x81, 0xe2, 0x91, 0, n + 5, 0xbf, 0x42, n + 2, 0x80, n];
        card.transmit(&[header.as_slice(), bits, &[0]].concat())
    };
    for bits in [
        &[7, 0x80][..],
        &[6, 0x40],
        &[5, 0x20],
        &[0, 1],
        &[7, 0, 0x80],
    ] {
        assert_eq!(
            activate(bits),
            [0xbf, 0x42, 3, 0x80, 1, 1, 0x90, 0],
            "{bits:x?}"
        );
    }
    for bits in [
        &[][..],
        &[0],
        &[7, 0],
        &[6, 0xc0],
        &[7, 0x80, 0x80],
        &[0, 0x80],
        &[8, 1],
    ] {
        assert_eq!(activate(bits), [0x6a, 0x80], "{bits:x?}");
    }
}

#[test]
fn download_backend_observes_terminal_capabilities_at_segment_completion() {
    struct Installer;
    impl vesta_card::RspBackend for Installer {
        fn exchange(&mut self, _: &[u8]) -> Result<Vec<u8>, Sw> {
            panic!("BPP payload went through the generic ES10 route")
        }

        fn exchange_download(
            &mut self,
            segment: &[u8],
            terminal: vesta_card::DownloadTerminal<'_>,
            _: u32,
        ) -> Result<Vec<u8>, Sw> {
            assert_eq!(segment, [0x86, 1, 0x42]);
            assert_eq!(terminal.lpa_capabilities, 7);
            Ok([terminal.profile, terminal.capability.unwrap()].concat())
        }
    }

    impl vesta_card::SecurityDomainBackend for Installer {}

    impl vesta_card::MessagingBackend for Installer {}

    impl vesta_card::CsimBackend for Installer {}

    impl vesta_card::NetworkBackend for Installer {}

    impl vesta_card::CardBackend for Installer {}

    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.power_on();
    negotiate_lpa(&mut card, 7);
    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    assert_eq!(card.transmit(&select_isdr(1)), [0x90, 0]);
    assert_eq!(card.transmit(&[0x80, 0x10, 0, 0, 1, 1]), [0x90, 0]);
    let mut backend = Installer;
    let first = [0x81, 0xe2, 0x11, 0, 2, 0x86, 1];
    let last = [0x81, 0xe2, 0x91, 1, 1, 0x42, 0];
    assert_eq!(card.transmit_with(&first, &mut backend), [0x90, 0]);
    assert_eq!(card.transmit(&[0x80, 0x10, 0, 0, 2, 0x23, 0xa7]), [0x90, 0]);
    assert_eq!(
        card.transmit(&[0x80, 0xaa, 0, 0, 4, 0xa9, 2, 0x81, 0]),
        [0x90, 0]
    );
    assert_eq!(
        card.transmit_with(&last, &mut backend),
        [0x23, 0xa7, 0x81, 0, 0x90, 0]
    );
    card.power_on();
    negotiate_lpa(&mut card, 7);
    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    assert_eq!(card.transmit(&select_isdr(1)), [0x90, 0]);
    assert_eq!(card.transmit_with(&first, &mut backend), [0x90, 0]);
    assert_eq!(
        card.transmit_with(&last, &mut backend),
        [0x83, 1, 7, 0x90, 0]
    );
}

#[test]
fn terminal_negotiates_each_lpa_interface_again_after_reset() {
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.signing_ids.push([0x23; 20]);
    let mut backend = Echo { segments: vec![] };
    let denied = [0x69, 0x85];
    card.power_on();
    assert_eq!(card.transmit(&select_isdr(0)), [0x90, 0]);
    for caps in [None, Some(1), Some(2), Some(4), Some(7), Some(0)] {
        let bits = caps.unwrap_or(0);
        if caps.is_some() {
            negotiate_lpa(&mut card, bits);
        }
        for (tag, required) in [(0x3c, 4), (0x20, 2), (0x2d, 1)] {
            let reply = card.transmit(&[0x80, 0xe2, 0x91, 0, 3, 0xbf, tag, 0, 0]);
            if bits & required == 0 {
                assert_eq!(reply, denied);
            } else {
                assert!(reply.ends_with(&[0x90, 0]));
            }
        }
        for (tag, required) in [
            (0x44, 2),
            (0x45, 4),
            (0x4b, 2),
            (0x4d, 2),
            (0x60, 2),
            (0x62, 2),
        ] {
            if !vesta_card::RSP_V3 || bits & required == 0 {
                let previous = backend.segments.len();
                let command = [0x80, 0xe2, 0x91, 0, 3, 0xbf, tag, 0, 0];
                let expected = if vesta_card::RSP_V3 {
                    denied
                } else {
                    [0x6a, 0x88]
                };
                assert_eq!(card.transmit_with(&command, &mut backend), expected);
                assert_eq!(backend.segments.len(), previous);
            }
        }
        let before = backend.segments.len();
        card.transmit_with(&[0x80, 0xe2, 0x91, 0, 2, 0xa0, 0, 0], &mut backend);
        assert_eq!(backend.segments.len(), before + usize::from(bits & 2 != 0));
    }
    negotiate_lpa(&mut card, 7);
    card.power_on();
    assert_eq!(card.transmit(&select_isdr(0)), [0x90, 0]);
    assert_eq!(
        card.transmit(&[0x80, 0xe2, 0x90, 0, 3, 0xbf, 0x33, 0]),
        denied
    );
}

#[test]
fn t0_get_response_requires_a_related_command() {
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.power_on();

    // TS 102 230-2 §6.10.1.1.3. A SELECT with FCP has data to collect,
    // whereas STATUS with P2=0C does not start a response exchange.
    let select = card.transmit(&[0, 0xa4, 0, 4, 2, 0x3f, 0]);
    assert_eq!(select[0], 0x61);
    let fcp = card.transmit(&[0, 0xc0, 0, 0, select[1]]);
    assert!(fcp.ends_with(&[0x90, 0]));
    assert_eq!(fcp[0], 0x62);
    assert!(fcp.windows(4).any(|field| field == [0x83, 2, 0x3f, 0]));
    assert_eq!(card.transmit(&[0x80, 0xf2, 0, 12, 0]), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xc0, 0, 0, 0]), [0x6f, 0]);

    // §6.8.3.1.3 steps 29–36. A rejected instruction also leaves no
    // response. Invalid CLA and closed channel retain their own errors.
    assert_eq!(card.transmit(&[0, 0x6f, 0, 0, 0]), [0x6d, 0]);
    assert_eq!(card.transmit(&[0, 0xc0, 0, 0, 0]), [0x6f, 0]);
    assert_eq!(card.transmit(&[0x30, 0xc0, 0, 0, 0]), [0x6e, 0]);
    assert_eq!(card.transmit(&[0x81, 0xf2, 0, 0, 0]), [0x68, 0x81]);
}

#[test]
fn interleaving_a_command_on_another_channel_discards_a_t0_response() {
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.power_on();
    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    card.set_transport(vesta_card::ApduTransport::T0);
    assert_eq!(card.transmit(&[1, 0xa4, 0, 4, 2, 0x3f, 0])[0], 0x61);
    assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x3f, 0]), [0x90, 0]);
    assert_eq!(card.transmit(&[1, 0xc0, 0, 0, 0]), [0x6f, 0]);
}

#[test]
fn ecasd_eid_is_available_before_profile_installation() {
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.set_port_layout(1, vesta_card::lsi::MepMode::A1)
        .unwrap();
    card.power_on();
    card.select_port(1).unwrap();
    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    let select = [&[1, 0xa4, 4, 12, 16][..], &vesta_card::ECASD].concat();
    assert_eq!(card.transmit(&select), [0x90, 0]);
    let expected = [
        &[0x5a, 16][..],
        &vesta_card::Eid::EXAMPLE.into_bytes(),
        &[0x90, 0],
    ]
    .concat();
    assert_eq!(card.transmit(&[0x81, 0xca, 0, 0x5a, 18]), expected);
    card.set_transport(vesta_card::ApduTransport::T1 {
        ifsc: 32,
        ifsd: 32,
        nad: 0,
    });
    assert_eq!(card.transmit(&[0x81, 0xca, 0, 0x5a, 0]), expected);
    card.set_transport(vesta_card::ApduTransport::T0);
    assert_eq!(card.transmit(&[0x81, 0xca, 0, 0x5a, 0]), [0x6c, 18]);
    assert_eq!(card.transmit(&[0x81, 0xca, 0, 0x5a, 17]), [0x6c, 18]);
    assert_eq!(card.transmit(&[0x81, 0xca, 0, 0x5a, 18]), expected);
    assert_eq!(card.transmit(&[0x81, 0xca, 0, 0x42, 0]), [0x6a, 0x88]);
    assert_eq!(
        card.transmit(&[0x81, 0xe2, 0x91, 0, 3, 0xbf, 0x20, 0, 0]),
        [0x6d, 0]
    );
    assert_eq!(card.transmit(&[1, 0x70, 0, 0, 1]), [2, 0x90, 0]);
    assert_eq!(card.transmit(&[0x82, 0xca, 0, 0x5a, 18]), expected);
    assert_eq!(card.transmit(&[1, 0xa4, 0, 12, 2, 0x3f, 0]), [0x90, 0]);
    assert_ne!(card.transmit(&[0x81, 0xca, 0, 0x5a, 18]), expected);
    card.select_port(0).unwrap();
    let select_isdr = [&[0, 0xa4, 4, 12, 16][..], &vesta_card::ISDR].concat();
    assert_eq!(card.transmit(&select_isdr), [0x90, 0]);
}

#[test]
fn t1_file_responses_respect_le_without_get_response() {
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.power_on();
    card.set_transport(vesta_card::ApduTransport::T1 {
        ifsc: 32,
        ifsd: 32,
        nad: 0,
    });
    for header in [&[0, 0xa4, 0, 4, 2, 0x3f, 0][..], &[0x80, 0xf2, 0, 0]] {
        let full = card.transmit(&[header, &[0]].concat());
        assert_eq!(full[0], 0x62);
        assert!(full.ends_with(&[0x90, 0]));
        for (le, expected) in [(&[][..], &[0x90, 0][..]), (&[1][..], &[0x62, 0x90, 0][..])] {
            assert_eq!(card.transmit(&[header, le].concat()), expected);
            assert_eq!(card.transmit(&[0, 0xc0, 0, 0, 0]), [0x69, 0x85]);
        }
    }
}
