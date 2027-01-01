use std::{path::Path, process::Command};
use vesta_card::{ApduTransport, Card, CardProfile, ProfileDetails};

const EXTENDED: &[u8] = include_bytes!("../../vesta-testkit/fixtures/javacard/extended.der");
const LIFECYCLE: &[u8] = include_bytes!("../../vesta-testkit/fixtures/javacard/lifecycle.der");
const RESOURCES: &[u8] = include_bytes!("../../vesta-testkit/fixtures/javacard/resources.der");

fn selected_applet(pe: &[u8]) -> Card {
    selected_applet_with(pe, |_| {})
}

fn selected_applet_with(
    pe: &[u8],
    setup: impl FnOnce(&mut vesta_profile::InstalledProfile),
) -> Card {
    let mut card = card_with_applet(pe, setup);
    assert_eq!(
        card.transmit(&[1, 0xa4, 4, 12, 7, 0xf0, 0x56, 0x45, 0x53, 0x54, 1, 1]),
        [0x90, 0]
    );
    card
}

fn card_with_applet(pe: &[u8], setup: impl FnOnce(&mut vesta_profile::InstalledProfile)) -> Card {
    let mut image = installed_with_applet(pe);
    setup(&mut image);
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.add_profile(CardProfile {
        image: image.into(),
        details: ProfileDetails::default(),
        isdp_aid: vesta_card::FIRST_ISDP_AID.to_vec(),
        name: Some(String::new()),
        provider: Some(String::new()),
        class: 2,
        enabled: true,
        nickname: String::new(),
    })
    .unwrap();
    card.power_on();
    card.set_transport(ApduTransport::T1 {
        ifsc: 32,
        ifsd: 254,
        nad: 0,
    });
    card
}

fn installed_with_applet(pe: &[u8]) -> vesta_profile::InstalledProfile {
    let archive = Path::new(
        "../vesta-testkit/fixtures/standards/GSMA_TS48_eSIM_GTP_Profile_Package-v2.0.zip",
    );
    let profile = Command::new("unzip")
        .arg("-p")
        .arg(archive)
        .arg("TS48 V2 eSIM_GTP_SAIP2.1_NoBERTLV.rename2der")
        .output()
        .unwrap();
    assert!(profile.status.success());
    let mut upp = profile.stdout;
    let end = upp.split_off(upp.len() - 9);
    upp.extend(pe);
    if pe == EXTENDED {
        upp.extend(include_bytes!(
            "../../vesta-testkit/fixtures/javacard/active-peer.der"
        ));
    } else if pe == RESOURCES {
        upp.extend(include_bytes!(
            "../../vesta-testkit/fixtures/javacard/resources-peer.der"
        ));
    }
    upp.extend(end);
    vesta_profile::install(&upp).unwrap()
}

fn send_input(card: &mut Card, mode: u8, data: &[u8]) -> Vec<u8> {
    let mut command = vec![0x81, 0x30, mode, 0, 0];
    command.extend(u16::try_from(data.len()).unwrap().to_be_bytes());
    command.extend(data);
    command.extend([0, 7]);
    card.transmit(&command)
}

#[test]
fn extended_input_retains_length_offset_and_state_across_receive_calls() {
    let mut card = selected_applet(EXTENDED);
    assert_eq!(
        card.transmit(&[0x81, 0x30, 0, 0, 1, 0x41, 7]),
        [0, 1, 5, 0, 0x41, 2, 2, 0x90, 0]
    );
    let input: Vec<_> = (0..=255u8).cycle().take(513).collect();
    let checksum = input
        .iter()
        .fold(0u16, |s, b| s.wrapping_add(u16::from(*b)));
    let [hi, lo] = checksum.to_be_bytes();
    assert_eq!(
        send_input(&mut card, 0, &input),
        [2, 1, 7, hi, lo, 1, 2, 0x90, 0]
    );
    assert_eq!(
        send_input(&mut card, 1, &vec![0; 32767]),
        [0x7f, 0xff, 7, 0, 0, 1, 2, 0x90, 0]
    );
    assert_eq!(send_input(&mut card, 1, &vec![0; 32768]), [0x67, 0]);
}

#[test]
fn extended_response_preserves_every_block_and_caps_ne_at_short_maximum() {
    let mut card = selected_applet(EXTENDED);
    for le in [0x0101u16, 0x7fff, 0x8000, 0] {
        let [hi, lo] = le.to_be_bytes();
        let expected = if le == 0 { 32767 } else { le.min(32767) };
        let mut response = card.transmit(&[0x81, 0x31, 0, 0, 0, hi, lo]);
        assert_eq!(response.len(), usize::from(expected) + 2);
        assert_eq!(response.split_off(usize::from(expected)), [0x90, 0]);
        assert!(response
            .iter()
            .enumerate()
            .all(|(i, b)| *b == (i / 128) as u8));
    }
    assert_eq!(
        card.transmit(&[0x81, 0x32, 0, 0, 0, 0, 0]),
        [0x7f, 0xff, 0x90, 0]
    );
}

#[test]
fn applet_without_marker_rejects_extended_length_and_remains_selected() {
    let mut card = selected_applet(LIFECYCLE);
    assert_eq!(card.transmit(&[0x81, 0x15, 0, 0, 0, 1, 1]), [0x67, 0]);
    assert_eq!(
        card.transmit(&[0x81, 0x15, 0, 0, 6]),
        [1, 0, 32, 0, 254, 0, 0x90, 0]
    );
}

#[test]
fn mapped_t0_zero_p3_uses_extended_response_semantics() {
    let mut card = selected_applet(EXTENDED);
    card.set_transport(ApduTransport::T0);
    assert_eq!(card.transmit(&[0x81, 0x32, 0, 0, 0]), [0x7f, 0xff, 0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x32, 0, 0, 2]), [0, 2, 0x90, 0]);
}

#[test]
fn applet_resolves_runtime_aids_and_keeps_peer_references_per_instance() {
    let mut card = selected_applet(EXTENDED);
    let own = [0xf0, 0x56, 0x45, 0x53, 0x54, 1, 1, 0x90, 0];
    let mut peer = own;
    peer[6] = 2;
    assert_eq!(card.transmit(&[0x81, 0x36, 0, 0, 7]), own);
    assert_eq!(card.transmit(&[0x81, 0x36, 1, 0, 3]), [0x54, 1, 1, 0x90, 0]);
    for mode in [2, 5, 6] {
        assert_eq!(card.transmit(&[0x81, 0x36, mode, 0, 1]), [1, 0x90, 0]);
    }
    let read_peer = [0x81, 0x36, 4, 0, 7];
    assert_eq!(card.transmit(&read_peer), [0x6a, 0x88]);
    let mut store = vec![0x81, 0x36, 3, 0, 7];
    store.extend(&peer[..7]);
    store.push(1);
    assert_eq!(card.transmit(&store), [1, 0x90, 0]);
    // A saved AID index must resolve within this Profile. Failed restore must
    // preserve the live peer reference, even if the record has a valid size.
    let applet = &card.profiles()[0].image.applets[0];
    let saved = applet.modified_fields().unwrap();
    for invalid in [4_i16, -1] {
        let mut damaged = saved.clone();
        damaged[..2].copy_from_slice(&invalid.to_be_bytes());
        assert!(applet.restore_fields(&damaged).is_err());
        assert_eq!(applet.modified_fields().as_ref(), Some(&saved));
    }
    assert_eq!(card.transmit(&read_peer), peer);
    let snapshot = card.profiles()[0].image.applets[0]
        .modified_fields()
        .unwrap();
    let mut card = selected_applet(EXTENDED);
    assert_eq!(card.transmit(&read_peer), [0x6a, 0x88]);
    let app = &card.profiles()[0].image.applets[0];
    app.restore_fields(&snapshot).unwrap();
    assert!(app.restore_fields(&[0x7f, 0xff]).is_err());
    assert_eq!(card.transmit(&read_peer), peer);
    let mut select = vec![1, 0xa4, 4, 12, 7];
    select.extend(&peer[..7]);
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x36, 0, 0, 7]), peer);
    assert_eq!(card.transmit(&read_peer), [0x6a, 0x88]);
}

#[test]
fn applet_activity_follows_selection_on_other_channels() {
    let mut card = selected_applet(EXTENDED);
    let peer = [0xf0, 0x56, 0x45, 0x53, 0x54, 2, 1, 1];
    let mut query = vec![0x81, 0x36, 7, 0, 8];
    query.extend(peer);
    query.push(1);
    assert_eq!(card.transmit(&query), [0, 0x90, 0]);
    let mut select = vec![2, 0xa4, 4, 12, 8];
    select.extend(peer);
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert_eq!(card.transmit(&query), [1, 0x90, 0]);
    assert_eq!(card.transmit(&[0, 0x70, 0x80, 2]), [0x90, 0]);
    assert_eq!(card.transmit(&query), [0, 0x90, 0]);
}

#[test]
fn object_equals_dispatches_by_receiver_and_raises_on_null() {
    let mut card = selected_applet(EXTENDED);
    // Override, super identity, unrelated argument, APDU identity, unrelated
    // receiver, buffer identity, equal-content arrays, null receiver, null argument.
    for (mode, result) in [1, 1, 0, 1, 0, 1, 0, 2, 0].into_iter().enumerate() {
        assert_eq!(
            card.transmit(&[0x81, 0x35, mode as u8, 0, 1]),
            [result, 0x90, 0]
        );
    }
}

#[test]
fn checked_and_runtime_framework_handlers_preserve_reason_and_class() {
    let mut card = selected_applet(EXTENDED);
    for (mode, expected) in [
        (0, [1, 0, 0x80, 0x90, 0]),
        (1, [2, 1, 0x80, 0x90, 0]),
        (2, [3, 2, 0x7f, 0x90, 0]),
    ] {
        assert_eq!(card.transmit(&[0x81, 0x34, mode, 0x7f, 3]), expected);
    }
}

#[test]
fn linked_marker_interface_dispatches_type_checks_and_helper_signatures() {
    let mut card = selected_applet(EXTENDED);
    for (candidate, expected) in [(0, 1), (1, 0), (2, 0), (3, 2)] {
        assert_eq!(
            card.transmit(&[0x81, 0x33, candidate, 0, 1]),
            [expected, 0x90, 0],
        );
    }
}

fn envelope(data: &[u8]) -> Vec<u8> {
    let mut command = vec![1, 0xc2, 0, 0, u8::try_from(data.len()).unwrap()];
    command.extend(data);
    command
}

#[test]
fn t0_envelope_reassembles_case_3e_and_4e_and_returns_data_on_the_origin_channel() {
    let mut card = selected_applet(EXTENDED);
    card.set_transport(ApduTransport::T0);
    let mut inner = vec![0x81, 0x30, 0, 0, 0, 2, 1];
    inner.extend((0..=255u8).cycle().take(513));
    for le in [None, Some([0, 7])] {
        let mut apdu = inner.clone();
        if let Some(le) = le {
            apdu.extend(le);
        }
        // Transport can split the enclosed header as well as the command data.
        assert_eq!(card.transmit(&envelope(&apdu[..3])), [0x90, 0]);
        let mut fragments = apdu[3..].chunks(255).peekable();
        while let Some(bytes) = fragments.next() {
            let status = if fragments.peek().is_some() {
                [0x90, 0]
            } else {
                [0x61, 7]
            };
            assert_eq!(card.transmit(&envelope(bytes)), status);
        }
        assert_eq!(
            card.transmit(&[1, 0xc0, 0, 0, 7]),
            [2, 1, 7, 0xff, 0, 1, 2, 0x90, 0]
        );
    }
}

#[test]
fn chained_t0_envelope_can_put_le_in_its_own_fragment() {
    let mut card = selected_applet(EXTENDED);
    card.set_transport(ApduTransport::T0);
    let mut body = vec![0x01, 0x30, 0, 0, 0, 1, 0];
    body.extend(0..=255u8);
    for chunk in body.chunks(255) {
        let mut part = envelope(chunk);
        part[0] |= 0x10;
        assert_eq!(card.transmit(&part), [0x90, 0]);
    }
    assert_eq!(card.transmit(&envelope(&[0, 7])), [0x61, 7]);
    assert_eq!(
        card.transmit(&[1, 0xc0, 0, 0, 7]),
        [1, 0, 7, 0x7f, 0x80, 1, 2, 0x90, 0]
    );

    // Clearing b5 before Lc bytes have arrived terminates an invalid chain.
    let mut first = envelope(&body[..7]);
    first[0] |= 0x10;
    assert_eq!(card.transmit(&first), [0x90, 0]);
    assert_eq!(card.transmit(&envelope(&body[7..10])), [0x67, 0]);
    assert_eq!(card.transmit(&first), [0x90, 0]);
}

#[test]
fn t0_envelope_accepts_an_empty_final_tpdu_only_after_a_complete_chain() {
    let mut card = selected_applet(EXTENDED);
    card.set_transport(ApduTransport::T0);
    let mut body = vec![1, 0x30, 0, 0, 0, 1, 0];
    body.extend(0..=255u8);
    let end = [1, 0xc2, 0, 0, 0];
    assert_eq!(card.transmit(&end), [0x67, 0]);
    let mut prefix = envelope(&body[..7]);
    prefix[0] |= 0x10;
    assert_eq!(card.transmit(&prefix), [0x90, 0]);
    assert_eq!(card.transmit(&end), [0x67, 0]);
    for le in [false, true] {
        if le {
            body.extend([0, 7]);
        }
        for chunk in body.chunks(255) {
            let mut part = envelope(chunk);
            part[0] |= 0x10;
            assert_eq!(card.transmit(&part), [0x90, 0]);
        }
        assert_eq!(card.transmit(&end), [0x61, 7]);
        assert_eq!(
            card.transmit(&[1, 0xc0, 0, 0, 7]),
            [1, 0, 7, 0x7f, 0x80, 1, 2, 0x90, 0]
        );
        assert_eq!(card.transmit(&end), [0x67, 0]);
    }
}

#[test]
fn t0_envelope_discards_invalid_or_interrupted_transfers() {
    let mut card = selected_applet(EXTENDED);
    card.set_transport(ApduTransport::T0);
    let tail = [0, 0, 0, 1, 0, 0];
    for interrupt in [
        &[0, 0x70, 0, 0, 1][..],
        &[1, 0xc2, 0],
        &[0x81, 0x32, 0, 0, 2],
    ] {
        assert_eq!(card.transmit(&envelope(&[0x81, 0x30])), [0x90, 0]);
        card.transmit(interrupt);
        assert_eq!(card.transmit(&envelope(&tail)), [0x6e, 0]);
    }
    assert_eq!(card.transmit(&envelope(&[1, 0xc2])), [0x6a, 0x80]);
    assert_eq!(
        card.transmit(&envelope(&[0x81, 0x30, 0, 0, 0, 0x80, 0])),
        [0x67, 0]
    );
    assert_eq!(card.transmit(&[1, 0xc2, 0x80, 0, 1, 1]), [0x6a, 0x86]);
    // An outer case 4 command cannot be a T=0 ENVELOPE segment.
    assert_eq!(card.transmit(&[1, 0xc2, 0, 0, 1, 1, 7]), [0x67, 0]);
    assert_eq!(card.transmit(&envelope(&[0x81, 0x30])), [0x90, 0]);
    card.power_on();
    assert_eq!(
        card.transmit(&[1, 0xa4, 4, 12, 7, 0xf0, 0x56, 0x45, 0x53, 0x54, 1, 1]),
        [0x90, 0]
    );
    assert_eq!(card.transmit(&envelope(&tail)), [0x6e, 0]);
    // Proprietary CAT ENVELOPE and the T=1 path stay applet commands.
    assert_eq!(card.transmit(&[0x81, 0xc2, 0, 0, 1, 0x81]), [0x6d, 0]);
    card.set_transport(ApduTransport::T1 {
        ifsc: 32,
        ifsd: 254,
        nad: 0,
    });
    assert_eq!(card.transmit(&envelope(&[0x81, 0x30])), [0x6d, 0]);
}

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn check_trace(card: &mut Card, trace: &str) {
    for line in trace
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let (command, expected) = line.split_once(' ').unwrap();
        assert_eq!(card.transmit(&bytes(command)), bytes(expected), "{command}");
    }
}

#[test]
fn encapsulated_menu_selection_requires_acceptance_by_the_originating_client() {
    let mut card = selected_applet(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/menu.der"
    ));
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/menu.apdus"),
    );
    card.reset_port();
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/menu-reopen.apdus"),
    );
}

#[test]
fn encapsulated_events_follow_only_the_addressed_clients_acknowledged_setup() {
    let mut card = selected_applet(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/activity-events.der"
    ));
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/ecat-events.apdus"),
    );
    let owner = card
        .ecat_clients()
        .iter()
        .find(|client| client.identity == 0x31)
        .unwrap();
    let ports: Vec<_> = owner
        .terminal_applications()
        .iter()
        .map(|app| app.port)
        .collect();
    assert_eq!(ports, [0x2001, 0x2002]);
    assert!(card
        .ecat_clients()
        .iter()
        .filter(|client| client.identity != 0x31)
        .all(|client| client.terminal_applications().is_empty()));
    assert!(card.terminal_applications().is_empty());
}

#[test]
fn proactive_applet_reads_the_embedded_client_result_after_fetch() {
    let mut card = selected_applet(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/proactive.der"
    ));
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/proactive.apdus"),
    );
    card.reset_port();
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/proactive-reopen.apdus"),
    );
}

#[test]
fn select_item_response_exposes_the_identifier_and_selected_tlv() {
    for (response, report) in [
        ("801400000F810301240082028281830100900181", "00FF81000100"),
        ("801400000C810301240082028281830111", "110000030003"),
        ("801400000E8103012400820282818301009000", "000000080000"),
    ] {
        let mut card = selected_applet(include_bytes!(
            "../../vesta-testkit/fixtures/javacard/select-item.der"
        ));
        check_trace(
            &mut card,
            "801000000400000040 9116
8012000000 D01481030124008202818285013F8F0201418F0281429000",
        );
        assert_eq!(card.transmit(&bytes(response)), [0x90, 0]);
        assert_eq!(
            card.transmit(&bytes("8140000006")),
            bytes(&format!("{report}9000"))
        );
    }
}

#[test]
fn get_inkey_returns_text_or_additional_information() {
    for (response, report) in [
        (
            "80140000108103012201820282818301008D020458",
            "0000030001040858",
        ),
        ("801400000D81030122018202828183022001", "2001040100000000"),
    ] {
        let mut card = selected_applet(include_bytes!(
            "../../vesta-testkit/fixtures/javacard/proactive-input.der"
        ));
        check_trace(
            &mut card,
            "81410000 9000\n8010000003010002 910F\n8012000000 D00D8103012201820281828D02044B9000",
        );
        assert_eq!(card.transmit(&bytes(response)), [0x90, 0]);
        assert_eq!(
            card.transmit(&bytes("8142000008")),
            bytes(&format!("{report}9000"))
        );
    }
}

#[test]
fn get_input_fits_the_encoded_prompt_and_preserves_the_command_on_overflow() {
    for (length, fetch_header, text_header) in [
        (126, "D0818E", "8D7F04"),
        (127, "D08190", "8D818004"),
        (236, "D081FD", "8D81ED04"),
        (237, "D009", ""),
    ] {
        let mut card = selected_applet(include_bytes!(
            "../../vesta-testkit/fixtures/javacard/proactive-input.der"
        ));
        assert_eq!(card.transmit(&[0x81, 0x43, length, 0]), [0x90, 0]);
        let overflow = length == 237;
        let mut expected = bytes(fetch_header);
        if overflow {
            expected.extend(bytes("810301020082028182"));
        } else {
            expected.extend(bytes("810302230082028182"));
            expected.extend(bytes(text_header));
            let mut prompt = vec![0; usize::from(length)];
            prompt[0] = b'A';
            prompt[usize::from(length) - 1] = b'Z';
            expected.extend(prompt);
            expected.extend(bytes("91020108"));
        }
        // A zero status length announces all 256 FETCH bytes.
        assert_eq!(
            card.transmit(&bytes("8010000003010008")),
            [0x91, expected.len() as u8]
        );
        expected.extend([0x90, 0]);
        assert_eq!(card.transmit(&bytes("8012000000")), expected);
        let response = if overflow {
            "801400000C810301020082028281830100"
        } else {
            "80140000108103022300820282818301008D020458"
        };
        assert_eq!(card.transmit(&bytes(response)), [0x90, 0]);
        let mut report = [0; 10];
        report[0] = u8::from(overflow);
        report[8] = 0x90;
        assert_eq!(card.transmit(&bytes("8142000008")), report);
    }
}

#[test]
fn toolkit_input_resumes_after_the_command_number_wraps() {
    let mut card = selected_applet(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/proactive-input.der"
    ));
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/proactive-input.apdus"),
    );
}

#[test]
fn applets_invoke_static_methods_on_a_separate_class() {
    // Converter 3.1 emits the helper first in compact 2.3 and the applet
    // first in this compact 2.1 fixture built with the 3.0.5 exports.
    let packages: [&[u8]; 2] = [
        include_bytes!("../../vesta-testkit/fixtures/javacard/helper.der"),
        include_bytes!("../../vesta-testkit/fixtures/javacard/helper-legacy.der"),
    ];
    for pe in packages {
        let mut card = selected_applet(pe);
        assert_eq!(card.transmit(&bytes("8140000002")), bytes("12349000"));
        check_trace(
            &mut card,
            include_str!("../../vesta-testkit/fixtures/javacard/helper.apdus"),
        );
    }
}

#[test]
fn class_references_above_255_preserve_the_receiver() {
    let mut card = selected_applet(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/helper-wide.der"
    ));
    assert_eq!(card.transmit(&bytes("8140000002")), bytes("12349000"));
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/helper-wide.apdus"),
    );
}

#[test]
fn install_parameters_select_overloaded_constructors_and_delegation_preserves_fields() {
    let mut card = selected_applet(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/constructors.der"
    ));
    let trace = include_str!("../../vesta-testkit/fixtures/javacard/constructors.apdus");
    check_trace(&mut card, trace);
    card.power_on();
    check_trace(&mut card, trace);
}

#[test]
fn gp_content_state_belongs_to_the_selected_instance() {
    let mut card = selected_applet(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/gp-state.der"
    ));
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/gp-state.apdus"),
    );
    // Instance 2 is selected in state 0x27. INS 42 aborts the transaction,
    // so every request starts from the same state and reports it after rollback.
    for requested in u8::MIN..=u8::MAX {
        let accepted = requested >= 0x80 || (requested & 7 == 7 && requested != 0x27);
        assert_eq!(
            card.transmit(&[0x81, 0x42, requested, 0, 2]),
            [u8::from(accepted), 0x27, 0x90, 0],
            "requested state {requested:02x}"
        );
    }
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/gp-lock.apdus"),
    );
    card.power_on();
    assert_eq!(
        card.transmit(&bytes("01A4040C07F0564553540105")),
        bytes("6985")
    );
    assert_eq!(
        card.transmit(&bytes("01A4040C07F0564553540101")),
        bytes("9000")
    );
    assert_eq!(card.transmit(&bytes("8140000002")), bytes("17179000"));
}

#[test]
fn static_resource_views_remain_read_only_on_card_reset() {
    let mut card = selected_applet(RESOURCES);
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/resources.apdus"),
    );
    card.power_on();
    assert_eq!(
        card.transmit(&bytes("01A4040C07F0564553540101")),
        bytes("9000")
    );
    assert_eq!(card.transmit(&bytes("8143000003")), bytes("6573749000"));
    assert_eq!(card.transmit(&bytes("814400FF01")), bytes("539000"));

    let saved = card.profiles()[0].image.applets[0]
        .modified_fields()
        .unwrap();
    let mut restored = selected_applet(RESOURCES);
    restored.profiles()[0].image.applets[0]
        .restore_fields(&saved)
        .unwrap();
    assert_eq!(
        restored.transmit(&bytes("8148000005")),
        bytes("01000000019000")
    );
    assert_eq!(restored.transmit(&bytes("814400FF01")), bytes("539000"));
    assert_eq!(restored.transmit(&bytes("8145000001")), bytes("539000"));
    assert_eq!(restored.transmit(&bytes("8143000003")), bytes("6573749000"));
}

#[test]
fn applet_inherits_interface_and_dispatches_the_leaf_implementation() {
    let mut card = selected_applet(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/interface-child.der"
    ));
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/interface-child.apdus"),
    );
}

#[test]
fn ber_tags_preserve_encoded_values_and_object_identity() {
    let pe = include_bytes!("../../vesta-testkit/fixtures/javacard/ber-tag.der");
    let mut card = selected_applet(pe);
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/ber-tag.apdus"),
    );
    let fields = card.profiles()[0].image.applets[0]
        .modified_fields()
        .unwrap();
    let mut reopened = selected_applet(pe);
    reopened.profiles()[0].image.applets[0]
        .restore_fields(&fields)
        .unwrap();
    assert_eq!(
        reopened.transmit(&bytes("8144000004")),
        bytes("ff81ff7f9000")
    );
    assert_eq!(
        reopened.transmit(&bytes("814d000007")),
        bytes("02010300ff01019000")
    );
    assert_eq!(
        reopened.transmit(&bytes("815200000b")),
        bytes("9f810002abcd00020006019000")
    );
    assert_eq!(
        reopened.transmit(&bytes("8159000006")),
        bytes("0101000600089000")
    );
}

#[test]
fn array_logic_repacks_elements_and_journals_persistent_bytes() {
    let mut card = selected_applet(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/array-logic.der"
    ));
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/array-logic.apdus"),
    );
}

#[test]
fn message_digests_handle_overlapping_data_and_reset() {
    let mut card = selected_applet(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/digest.der"
    ));
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/digest.apdus"),
    );
}

#[test]
fn digest_fields_preserve_identity_across_reset_and_isolate_applet_instances() {
    let mut card = selected_applet(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/digest-fields.der"
    ));
    let status = bytes("8160000003");
    assert_eq!(card.transmit(&status), bytes("0104209000"));
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/digest-fields.apdus"),
    );
    card.power_on();
    assert_eq!(card.transmit(&bytes("01A4040C07F0564553540101")), [0x90, 0]);
    assert_eq!(card.transmit(&status), bytes("0004209000"));
    assert_eq!(
        card.transmit(&bytes("8162000020")),
        bytes("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b8559000")
    );
}

#[test]
fn digest_field_restore_validates_the_entire_record_before_resetting_objects() {
    let mut card = selected_applet(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/digest-fields.der"
    ));
    assert_eq!(card.transmit(&bytes("81630100")), [0x90, 0]);
    assert_eq!(card.transmit(&bytes("8161000003616263")), [0x90, 0]);
    let app = &card.profiles()[0].image.applets[0];
    let saved = app.modified_fields().unwrap();
    // Two distinct references, followed by the algorithms of the two live objects.
    assert_eq!(saved, bytes("4a43483100010002020404"));
    for invalid in [
        "4a434831000100020204",
        "4a434831000100020204ff",
        "4a43483100010003020404",
        "4a43483100010001020404",
    ] {
        assert!(app.restore_fields(&bytes(invalid)).is_err());
    }
    assert_eq!(
        card.transmit(&bytes("8162000020")),
        bytes("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad9000")
    );
    assert_eq!(card.transmit(&bytes("81640000")), [0x90, 0]);
    card.profiles()[0].image.applets[0]
        .restore_fields(&saved)
        .unwrap();
    assert_eq!(card.transmit(&bytes("8160000003")), bytes("0004209000"));
}

#[test]
fn multiselectable_channels_share_context_until_the_last_instance_leaves() {
    const MULTI: &[u8] = include_bytes!("../../vesta-testkit/fixtures/javacard/multi.der");
    const TRACE: &str = include_str!("../../vesta-testkit/fixtures/javacard/multi.apdus");

    let mut card = selected_applet(MULTI);
    check_trace(&mut card, TRACE);
    let select = bytes("01A4040C07F0564553540101");
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert_eq!(card.transmit(&bytes("8111CC00")), [0x90, 0]);
    assert_eq!(card.transmit(&bytes("01700003")), [0x90, 0]);
    card.power_on();
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert_eq!(
        card.transmit(&bytes("8110000006")),
        bytes("0101010101009000")
    );
}

#[test]
fn single_selectable_package_rejects_parallel_activation() {
    let mut card = selected_applet(EXTENDED);
    assert_eq!(card.transmit(&[1, 0x70, 0, 0, 1]), [0x69, 0x85]);
    for instance in [1, 2] {
        assert_eq!(
            card.transmit(&[2, 0xa4, 4, 12, 7, 0xf0, 0x56, 0x45, 0x53, 0x54, 1, instance]),
            [0x69, 0x85]
        );
    }
    assert_eq!(card.transmit(&[0x81, 0x32, 0, 0, 2]), [0, 2, 0x90, 0]);
}

#[test]
fn owner_pin_factory_objects_enforce_predecrement_and_administrative_transactions() {
    let mut card = selected_applet(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/owner-pin.der"
    ));
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/owner-pin.apdus"),
    );
}

#[test]
fn framework_service_interfaces_dispatch_by_receiver() {
    let mut card = selected_applet(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/service-interfaces.der"
    ));
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/service-interfaces.apdus"),
    );
}

#[test]
fn basic_service_dispatches_virtual_and_super_calls() {
    let mut card = selected_applet(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/basic-service.der"
    ));
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/basic-service.apdus"),
    );
}

#[test]
fn common_service_format_handles_short_apdus_and_the_full_response_buffer() {
    let mut card = selected_applet(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/csf-service.der"
    ));
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/csf-service.apdus"),
    );
}

#[test]
fn service_dispatcher_orders_callbacks_and_preserves_registrations() {
    let pe = include_bytes!("../../vesta-testkit/fixtures/javacard/dispatcher.der");
    let mut card = selected_applet(pe);
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/dispatcher.apdus"),
    );
    let fields = card.profiles()[0].image.applets[0]
        .modified_fields()
        .unwrap();
    let mut reopened = selected_applet(pe);
    reopened.profiles()[0].image.applets[0]
        .restore_fields(&fields)
        .unwrap();
    check_trace(
        &mut reopened,
        include_str!("../../vesta-testkit/fixtures/javacard/dispatcher-reopen.apdus"),
    );
}

#[test]
fn framework_exception_reasons_survive_abort_and_remain_distinct_from_throw_it() {
    let pe = include_bytes!("../../vesta-testkit/fixtures/javacard/framework-reasons.der");
    let mut card = selected_applet(pe);
    check_trace(
        &mut card,
        "8140000006 1234FEDC00009000
8141800006 80007FFF00009000
8142000006 80007FFF80009000
8143010106 80007FFF01019000
8143020206 80007FFF02029000
8143030306 80007FFF03039000
814401F106 80007FFF01F19000
814402F206 80007FFF02F29000
814403F306 80007FFF03F39000
814404F406 80007FFF04F49000
8144FFF506 80007FFFFFF59000
814500FE06 80007FFF00009000
8145ABCD06 80007FFFABCD9000",
    );
    let fields = card.profiles()[0].image.applets[0]
        .modified_fields()
        .unwrap();
    let mut reopened = selected_applet_with(pe, |image| {
        image.applets[0].restore_fields(&fields).unwrap();
    });
    check_trace(&mut reopened, "8142000006 80007FFF80009000");
}

#[test]
fn uicc_exception_reasons_survive_transaction_abort_and_snapshot_restore() {
    let pe = include_bytes!("../../vesta-testkit/fixtures/javacard/uicc-exception.der");
    let mut card = selected_applet(pe);
    check_trace(
        &mut card,
        "8140000006 ABCD234612349000
8141FFFE06 FFFEFFFF12349000
8142FFFE06 FFFEFFFF12349000
8143000106 FFFEFFFF12349000",
    );
    let fields = card.profiles()[0].image.applets[0]
        .modified_fields()
        .unwrap();
    let mut reopened = selected_applet_with(pe, |image| {
        image.applets[0].restore_fields(&fields).unwrap();
    });
    check_trace(
        &mut reopened,
        "8142FFFE06 FFFEFFFF12349000
8141FFFF06 FFFF000012349000",
    );
}

#[test]
fn toolkit_exception_objects_keep_their_reason_and_identity() {
    let pe = include_bytes!("../../vesta-testkit/fixtures/javacard/toolkit-exception.der");
    let mut card = selected_applet(pe);
    check_trace(
        &mut card,
        "8140000006 135724687E019000
8141FEDC06 FEDC24687E019000
8142800006 FEDC80007E019000
8143FFFF06 FEDC80007E019000",
    );
    let fields = card.profiles()[0].image.applets[0]
        .modified_fields()
        .unwrap();
    let mut restored = selected_applet_with(pe, |image| {
        image.applets[0].restore_fields(&fields).unwrap();
    });
    check_trace(
        &mut restored,
        "8140000006 FEDC80007E019000
8142000006 FEDC00007E019000",
    );
}

#[test]
fn service_exception_preserves_reason_when_rethrown_to_the_framework() {
    let pe = include_bytes!("../../vesta-testkit/fixtures/javacard/service-exception.der");
    let mut card = selected_applet(pe);
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/service-exception.apdus"),
    );
    let fields = card.profiles()[0].image.applets[0]
        .modified_fields()
        .unwrap();
    let mut reopened = selected_applet(pe);
    reopened.profiles()[0].image.applets[0]
        .restore_fields(&fields)
        .unwrap();
    check_trace(
        &mut reopened,
        include_str!("../../vesta-testkit/fixtures/javacard/service-exception-reopen.apdus"),
    );
}

#[test]
fn string_util_validates_utf8_and_searches_byte_slices() {
    let mut card = selected_applet(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/string.der"
    ));
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/string.apdus"),
    );
}

#[test]
fn big_number_keeps_the_value_and_limit_across_failed_operations() {
    let mut card = selected_applet(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/bcd.der"
    ));
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/bcd.apdus"),
    );
}

#[test]
fn aes_key_applet_supports_all_key_sizes_and_storage_types() {
    let mut card = selected_applet(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/aes-key.der"
    ));
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/aes-key.apdus"),
    );
}

#[test]
fn duration_arithmetic_conversion_and_rollback() {
    let mut card = selected_applet(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/duration.der"
    ));
    use std::sync::atomic::{AtomicU64, Ordering};
    static TICKS: AtomicU64 = AtomicU64::new(10_000);
    card.set_clock(|| TICKS.fetch_add(5, Ordering::Relaxed));
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/duration.apdus"),
    );
    card.power_on();
    assert_eq!(card.clock().unwrap().elapsed(), 5);
}

#[test]
fn monotonic_counter_retains_increments_across_transaction_abort() {
    let mut card = selected_applet(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/counter.der"
    ));
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/counter.apdus"),
    );
}

#[test]
fn des_mac_applet_signs_and_verifies_with_all_key_sizes() {
    let mut card = selected_applet(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/des-mac.der"
    ));
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/des-mac.apdus"),
    );
}

#[test]
fn cmac_applet_signs_and_verifies_with_all_aes_key_sizes() {
    let mut card = selected_applet(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/cmac.der"
    ));
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/cmac.apdus"),
    );
}

#[test]
fn cipher_uses_nist_vectors_and_retains_partial_input_across_an_abort() {
    let mut card = selected_applet(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/cipher.der"
    ));
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/cipher.apdus"),
    );
}

#[test]
fn sibling_modules_have_independent_receivers_and_shared_package_statics() {
    let mut card = selected_applet(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/siblings.der"
    ));
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/siblings.apdus"),
    );
}

#[test]
fn uicc_platform_scratch_is_global_and_outlives_transaction_abort() {
    let mut card = selected_applet(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/uicc-system.der"
    ));
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/uicc-system.apdus"),
    );
}

#[test]
fn toolkit_applet_reads_the_downloaded_terminal_profile_until_reset() {
    let mut card = selected_applet(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/terminal-profile.der"
    ));
    let trace = include_str!("../../vesta-testkit/fixtures/javacard/terminal-profile.apdus");
    check_trace(&mut card, trace);
    card.power_on();
    check_trace(&mut card, trace);
}

#[test]
fn toolkit_handler_cap_builds_searches_copies_and_compares_tlv_lists() {
    let pe = include_bytes!("../../vesta-testkit/fixtures/javacard/handler.der");
    let mut card = card_with_applet(pe, |_| {});
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/handler.apdus"),
    );
    let saved = card.profiles()[0].image.applets[0]
        .modified_fields()
        .unwrap();
    let mut restored = card_with_applet(pe, |image| {
        image.applets[0].restore_fields(&saved).unwrap();
    });
    check_trace(
        &mut restored,
        include_str!("../../vesta-testkit/fixtures/javacard/handler-reopen.apdus"),
    );
}

#[test]
fn view_handler_copy_preserves_offsets_and_tracks_the_current_tlv() {
    let mut card = selected_applet(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/ber-view.der"
    ));
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/view-copy.apdus"),
    );
}

#[test]
fn view_handler_compares_ranges_and_tracks_the_current_tlv() {
    let mut card = selected_applet(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/ber-view.der"
    ));
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/view-compare.apdus"),
    );
}

#[test]
fn handler_builder_validates_inputs_and_owns_its_copy() {
    let mut card = selected_applet(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/ber-view.der"
    ));
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/handler-builder.apdus"),
    );
}

#[test]
fn ber_view_reports_size_including_tag_and_length_octets() {
    let mut card = selected_applet(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/ber-view.der"
    ));
    // List lengths on both sides of the 1-to-2 and 2-to-3 length-octet transitions.
    for (tag, payload, list, total) in [
        (0xd0, 0, 0u16, 2u16),
        (0xd1, 125, 127, 129),
        (0xd2, 126, 128, 131),
        (0xd3, 252, 255, 258),
        (0xd4, 253, 256, 260),
    ] {
        let [list_hi, list_lo] = list.to_be_bytes();
        let [total_hi, total_lo] = total.to_be_bytes();
        assert_eq!(
            card.transmit(&[0x81, 0x40, tag, payload, 5]),
            [tag, list_hi, list_lo, total_hi, total_lo, 0x90, 0]
        );
    }
}

#[test]
fn bip_channels_route_to_their_applet_until_close_or_reset() {
    let mut card = selected_applet(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/bip.der"
    ));
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/bip.apdus"),
    );
    card.power_on();
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/bip-reopen.apdus"),
    );

    let app = &card.profiles()[0].image.applets[1];
    let saved = app.modified_fields().unwrap();
    assert!(app.bip_channels().open(7, true));
    assert!(app.restore_fields(&saved[..saved.len() - 1]).is_err());
    assert!(app.bip_channels().contains(7));
    app.restore_fields(&saved).unwrap();
    assert!(app.bip_channels().is_empty());
}

#[test]
fn local_connections_follow_successfully_declared_service_ownership() {
    let mut card = selected_applet(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/service.der"
    ));
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/service.apdus"),
    );
    card.power_on();
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/service-reopen.apdus"),
    );
}

#[test]
fn call_control_is_exclusive_across_lock_and_reset() {
    let mut card = selected_applet_with(
        include_bytes!("../../vesta-testkit/fixtures/javacard/call-event.der"),
        |image| {
            let aid = image
                .application_aids()
                .find(|a| a.starts_with(&[0xa0, 0, 0, 0, 0x87, 0x10, 2]))
                .unwrap();
            let path = image.adf(aid).unwrap().path.clone();
            let ust = image.contents_mut(&path, 0x6f38).unwrap();
            ust[3] |= 0x60; // voice and MO SMS control
            ust[11] |= 0x10;
        },
    );
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/call-event.apdus"),
    );
    let apps = &card.profiles()[0].image.applets;
    let owner = apps[1].modified_fields().unwrap();
    assert_eq!(
        apps[0].restore_fields(&owner),
        Err(vesta_profile::Error::Encoding)
    );
    // Direct execution without a terminal file session still shares the slot.
    assert_eq!(apps[0].process(&[0x80, 0x40, 0, 0], false), Err(0x6f07));
    card.power_on();
    card.profiles()[0].image.applets[1].set_locked(true);
    check_trace(
        &mut card,
        "01A4040C07F0564553540101 9000\n81400000 6F07\n80C200000AD408820282818602912100 9000",
    );
    card.profiles()[0].image.applets[1].set_locked(false);
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/call-event-reopen.apdus"),
    );
}

#[test]
fn barred_dialling_vetoes_original_and_applet_modified_numbers() {
    let mut card = selected_applet_with(
        include_bytes!("../../vesta-testkit/fixtures/javacard/call-event.der"),
        |image| {
            let aid = image
                .application_aids()
                .find(|a| a.starts_with(&[0xa0, 0, 0, 0, 0x87, 0x10, 2]))
                .unwrap();
            let path = image.adf(aid).unwrap().path.clone();
            let ust = image.contents_mut(&path, 0x6f38).unwrap();
            ust[0] |= 0x20;
            ust[3] |= 0x20;
            ust[11] |= 0x10; // IMS communication control
            image.contents_mut(&path, 0x6f56).unwrap()[0] |= 2;
            let size = usize::from(image.entry(&path, 0x6f4d).unwrap().descriptor[3]);
            let bdn = image.contents_mut(&path, 0x6f4d).unwrap();
            bdn.fill(0xff);
            bdn[size - 15..size - 12].copy_from_slice(&[2, 0x91, 0x43]);
        },
    );
    check_trace(
        &mut card,
        "81400000 9000\n80C200000AD408820282818602914300 01009000\n81400200 9000\n80C200000AD408820282818602912100 01009000\n8143000003 0201009000\n81400400 9000\n80C200000AD408820282818602912100 01009000",
    );
}

#[test]
fn ims_event_objects_follow_the_individual_usim_and_isim_services() {
    let commands = [
        "80C2000015D613990100820283819C0101B10774656C3A313233",
        "80C200000FD60D990101820282819C0101FE0103",
        "80C2000011D60F990102820283819C0101D503020010",
    ];
    for (ust_bits, ist_bits, allowed) in [
        (0, 0, [false, false, false]),
        (0x04, 0x08, [true, true, false]),
        (0x40, 0x10, [false, true, true]),
        (0x80, 0x04, [true, false, true]),
    ] {
        let mut card = selected_applet_with(
            include_bytes!("../../vesta-testkit/fixtures/javacard/activity-events.der"),
            |image| {
                for (app, fid, index, bits, mask) in [
                    (2, 0x6f38, 12, ust_bits, 0xc4),
                    (4, 0x6f07, 1, ist_bits, 0x1c),
                ] {
                    let aid = image
                        .application_aids()
                        .find(|id| id.starts_with(&[0xa0, 0, 0, 0, 0x87, 0x10, app]))
                        .unwrap();
                    let path = image.adf(aid).unwrap().path.clone();
                    let service = &mut image.contents_mut(&path, fid).unwrap()[index];
                    *service = (*service & !mask) | bits;
                }
            },
        );
        check_trace(
            &mut card,
            "\
81410C00 9000
81410D00 9000
81410E00 9000
8010000005000000000F 9110
8012000010 D00E81030105008202818299030001029000
801400000C810301050082028281830100 9000",
        );
        for (command, allowed) in commands.iter().zip(allowed) {
            let expected = if allowed { [0x90, 0] } else { [0x69, 0x85] };
            assert_eq!(card.transmit(&bytes(command)), expected, "{command}");
        }
    }
}

#[test]
fn remote_exception_keeps_identity_through_io_handlers() {
    let pe = include_bytes!("../../vesta-testkit/fixtures/javacard/remote-exception.der");
    let mut card = selected_applet(pe);
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/remote-exception.apdus"),
    );
}
#[test]
fn rmi_select_and_invoke_exported_short_method() {
    let mut card = card_with_applet(
        include_bytes!("../../vesta-testkit/fixtures/javacard/rmi-service.der"),
        |_| {},
    );
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/rmi-service.apdus"),
    );
}

#[test]
fn toolkit_unrecognized_envelope_tracks_posting_across_subscribers() {
    let pe = include_bytes!("../../vesta-testkit/fixtures/javacard/envelope.der");
    let mut card = card_with_applet(pe, |_| {});
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/envelope.apdus"),
    );
}

#[test]
fn toolkit_available_handler_follows_priorities_and_reregistration() {
    let pe = include_bytes!("../../vesta-testkit/fixtures/javacard/available.der");
    let mut card = card_with_applet(pe, |_| {});
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/available.apdus"),
    );
}

#[test]
fn manage_channel_reports_origins_and_targets_for_all_twenty_channels() {
    let multi = include_bytes!("../../vesta-testkit/fixtures/javacard/multi.der");
    let cla = |ch| if ch < 4 { ch } else { 0x40 + ch - 4 };
    for origin in 0..20 {
        let mut card = card_with_applet(multi, |_| {});
        assert_eq!(card.transmit(&bytes("80AA000004A9028100")), [0x90, 0]);
        assert_eq!(card.transmit(&[0, 0x70, 1, 1]), [0x6a, 0x86]);
        let mut select = bytes("00A4040C07F0564553540101");
        select[0] = cla(origin);
        assert_eq!(card.transmit(&select), [0x90, 0]);
        let open = [cla(origin), 0x70, 0, 0, 1];
        let sm = if origin < 4 { 4 } else { 0x20 };
        assert_eq!(card.transmit(&[open[0] | sm, 0x70, 0, 0, 1]), [0x68, 0x82]);
        assert_eq!(card.transmit(&[open[0], 0x70, 0, 0, 2]), [0x6c, 1]);
        assert_eq!(card.transmit(&[open[0], 0x70, 0, 20]), [0x6a, 0x81]);
        assert_eq!(card.transmit(&[open[0], 0x70, 0x80, 0]), [0x6a, 0x81]);
        assert_eq!(card.transmit(&[open[0], 0x70, 0x80, 20]), [0x6a, 0x81]);
        assert_eq!(card.transmit(&[open[0], 0x70, 1, 1]), [0x6a, 0x81]);
        for target in 1..20 {
            if origin == target {
                assert_eq!(card.transmit(&[open[0], 0x70, 0, target]), [0x6a, 0x86]);
                continue;
            }
            assert_eq!(card.transmit(&[open[0], 0x70, 0, target]), [0x90, 0]);
            if origin != 0 {
                let state = card.transmit(&[cla(target) | 0x80, 0x10, 0, 0, 6]);
                assert_eq!(state.len(), 8);
                assert_eq!(
                    (state[0], &state[2..5], &state[6..]),
                    (3, &[origin, target, 0][..], &[0x90, 0][..])
                );
            }
            assert_eq!(card.transmit(&[open[0], 0x70, 0x80, target]), [0x90, 0]);
            assert_eq!(card.transmit(&[open[0], 0x70, 0x80, target]), [0x62, 0]);
        }
    }
}

#[test]
fn rmi_primitive_arrays_and_session_reference_capacity() {
    let pe = include_bytes!("../../vesta-testkit/fixtures/javacard/rmi-wide.der");
    let mut card = card_with_applet(pe, |_| {});
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/rmi-wide-session.apdus"),
    );
}

#[test]
fn rmi_unexport_preserves_current_session_until_deselection() {
    let mut card = card_with_applet(
        include_bytes!("../../vesta-testkit/fixtures/javacard/rmi-service.der"),
        |_| {},
    );
    check_trace(
        &mut card,
        "
01A4041007F05645535401017F 6F1D6E1B5E1902023881000100010A76657374612F64656D6F0541646465729000
813802020400015DF37F 819000
813802020400016BB37F 6F00
81380202080001A7F6000500017F 8100069000
00708001 9000
01A4041007F05645535401017F 6F0A6E085E0602023881FFFF9000
81380202080001A7F6000500017F 9900019000",
    );
}

#[test]
fn rmi_ids_are_unique_across_installed_profiles() {
    let pe = include_bytes!("../../vesta-testkit/fixtures/javacard/rmi-applet.der");
    let mut card = card_with_applet(pe, |_| {});
    let select = bytes("01A4041007F05645535401017F");
    let with_assigned_id = |number| {
        let mut image = installed_with_applet(pe);
        image.iccid[9] = number;
        let app = image
            .applets
            .iter()
            .find(|app| app.aid() == bytes("f0564553540101"))
            .unwrap();
        assert_eq!(app.process(&select, true).unwrap()[10..12], [0, 1]);
        CardProfile {
            image: image.into(),
            details: ProfileDetails::default(),
            isdp_aid: vesta_card::isdp_aid(0x10 + u16::from(number))
                .unwrap()
                .to_vec(),
            name: Some(String::new()),
            provider: Some(String::new()),
            class: 2,
            enabled: false,
            nickname: String::new(),
        }
    };
    card.add_profile(with_assigned_id(2)).unwrap();
    assert_eq!(card.transmit(&select)[10..12], [0, 2]);
    check_trace(&mut card, "81380202080001A7F6FFFE00077F 9900019000");
    assert!(card.add_profile(with_assigned_id(3)).is_err());
}

#[test]
fn profile_selection_without_files_allocates_distinct_remote_ids() {
    let image = installed_with_applet(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/rmi-applet.der"
    ));
    let mut ids = Vec::new();
    for suffix in [1, 2] {
        let aid = [0xf0, 0x56, 0x45, 0x53, 0x54, 1, suffix];
        let index = image
            .applets
            .iter()
            .position(|app| app.aid() == aid)
            .unwrap();
        let mut command = vec![suffix, 0xa4, 4, 0x10, 7];
        command.extend(aid);
        command.push(0x7f);
        let reply = image
            .select_applet(None, index, suffix, &command, ApduTransport::T0.into())
            .unwrap();
        assert_eq!(reply.completion, Ok(()));
        ids.push(u16::from_be_bytes(reply.data[10..12].try_into().unwrap()));
    }
    assert_ne!(ids[0], ids[1]);
}

#[test]
fn rmi_rejects_obsolete_suspension_records() {
    let pe = include_bytes!("../../vesta-testkit/fixtures/javacard/rmi-applet.der");
    card_with_applet(pe, |image| {
        let aid = bytes("f0564553540101");
        // A JCS1 record written by the previous runtime after SELECT P2=10.
        let legacy = bytes(
            "4a435331004a4341370001000100028306000100028304000100380003000400000004c00002480200000102c2001000010000000000000000000000000000020003011038",
        );
        let records: Vec<_> = image
            .applets
            .iter()
            .map(|app| {
                let heap = if app.aid() == aid {
                    legacy.clone()
                } else {
                    app.suspension_checkpoint().unwrap()
                };
                (app.aid().to_vec(), heap)
            })
            .collect();
        let records: Vec<_> = records
            .iter()
            .map(|(aid, heap)| (aid.as_slice(), heap.as_slice()))
            .collect();
        assert!(image.resume_uicc_session(&records, &[], 0).is_err());
    });
}

#[test]
fn rmi_service_subclass_retains_fields_and_calls_native_super() {
    let mut card = card_with_applet(
        include_bytes!("../../vesta-testkit/fixtures/javacard/rmi-subclass.der"),
        |_| {},
    );
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/rmi-subclass.apdus"),
    );
}

#[test]
fn applet_exports_its_own_remote_reference() {
    let mut card = card_with_applet(
        include_bytes!("../../vesta-testkit/fixtures/javacard/rmi-applet.der"),
        |_| {},
    );
    check_trace(
        &mut card,
        include_str!("../../vesta-testkit/fixtures/javacard/rmi-applet.apdus"),
    );
}

#[test]
fn remote_service_links_an_interface_exported_by_another_cap() {
    for pe in [
        include_bytes!("../../vesta-testkit/fixtures/javacard/rmi-library-inherited.der")
            .as_slice(),
        include_bytes!("../../vesta-testkit/fixtures/javacard/rmi-library.der").as_slice(),
        include_bytes!("../../vesta-testkit/fixtures/javacard/rmi-import.der").as_slice(),
        include_bytes!("../../vesta-testkit/fixtures/javacard/rmi-inherited.der").as_slice(),
    ] {
        let mut card = card_with_applet(pe, |_| {});
        check_trace(
            &mut card,
            include_str!("../../vesta-testkit/fixtures/javacard/rmi-import.apdus"),
        );
    }
}

#[test]
fn profile_applet_cannot_lock_or_terminate_the_euicc() {
    let mut card = selected_applet(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/gp-card-lifecycle.der"
    ));
    for instruction in [0x40, 0x41] {
        assert_eq!(
            card.transmit(&[0x81, instruction, 0, 0, 3]),
            [0, 0x0f, 7, 0x90, 0]
        );
        assert_eq!(card.power_on(), vesta_card::ATR);
        assert_eq!(
            card.transmit(&bytes("01A4040C07F0564553540101")),
            bytes("9000")
        );
    }
}

#[test]
fn selected_applet_receives_each_defined_command_cla_on_its_origin_channel() {
    let fixture = include_bytes!("../../vesta-testkit/fixtures/javacard/cla.der");
    for channel in 0..20 {
        let mut card = card_with_applet(fixture, |_| {});
        if channel >= 4 {
            let capabilities = [0x80, 0xaa, 0, 0, 4, 0xa9, 2, 0x81, 0];
            assert_eq!(card.transmit(&capabilities), [0x90, 0]);
        }
        let select_cla = if channel < 4 {
            channel
        } else {
            0x40 + channel - 4
        };
        assert_eq!(
            card.transmit(&[select_cla, 0xa4, 4, 12, 7, 0xf0, 0x56, 0x45, 0x53, 0x54, 1, 1]),
            [0x90, 0]
        );
        for cla in 0u8..=254 {
            if (0x20..0x40).contains(&cla) {
                continue;
            }
            let further = cla & 0x40 != 0;
            let origin = if further { 4 + (cla & 15) } else { cla & 3 };
            if origin != channel {
                continue;
            }
            let sm_mask = if further { 0x20 } else { 0x0c };
            let expected = [
                channel,
                u8::from(cla & sm_mask != 0),
                u8::from(cla & 0x10 != 0),
                u8::from(cla < 128),
                1,
                0x90,
                0,
            ];
            assert_eq!(
                card.transmit(&[cla, 0x41, !cla, 0, 5]),
                expected,
                "CLA {cla:02x}"
            );
        }
    }
}
