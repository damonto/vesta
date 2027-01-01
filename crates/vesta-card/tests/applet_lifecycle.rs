use std::{path::Path, process::Command};
use vesta_card::{ApduTransport, Card, CardProfile, ProfileDetails, ISDR};

const APP: [u8; 7] = [0xf0, 0x56, 0x45, 0x53, 0x54, 1, 1];

fn select(card: &mut Card, channel: u8, aid: &[u8]) -> Vec<u8> {
    let mut apdu = vec![channel, 0xa4, 4, 12, aid.len() as u8];
    apdu.extend(aid);
    card.transmit(&apdu)
}

fn applet_package(pe: &[u8]) -> Vec<u8> {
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
    upp.extend(end);
    upp
}

fn applet_card(pe: &[u8]) -> Card {
    profile_card(&applet_package(pe))
}

fn profile_card(upp: &[u8]) -> Card {
    installed_card(vesta_profile::install(upp).unwrap())
}

fn installed_profile(image: vesta_profile::InstalledProfile) -> CardProfile {
    let size = image.file_tree().file_growth();
    CardProfile {
        image: image.into(),
        details: ProfileDetails {
            size,
            ..ProfileDetails::default()
        },
        isdp_aid: vesta_card::FIRST_ISDP_AID.to_vec(),
        name: Some(String::new()),
        provider: Some(String::new()),
        class: 2,
        enabled: true,
        nickname: String::new(),
    }
}

fn installed_card(image: vesta_profile::InstalledProfile) -> Card {
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.add_profile(installed_profile(image)).unwrap();
    card.power_on();
    card
}

fn lifecycle_card() -> Card {
    applet_card(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/lifecycle.der"
    ))
}

fn ara_applet_profile() -> CardProfile {
    // Keep the lifecycle CAP and class unchanged. Give its instance the
    // ARA-M name and register it for implicit selection on channel one.
    let mut pe = include_bytes!("../../vesta-testkit/fixtures/javacard/lifecycle.der").to_vec();
    let instances = pe.len() - 33;
    assert_eq!(&pe[instances..instances + 4], &[0xa2, 31, 0x30, 29]);
    let aid = pe.len() - 12;
    assert_eq!(&pe[aid..aid + APP.len()], &APP);
    pe[aid - 1] = vesta_card::ARA_M_AID.len() as u8;
    pe.splice(aid..aid + APP.len(), vesta_card::ARA_M_AID.iter().copied());
    pe.extend([0xef, 3, 0xcf, 1, 0x41]);
    pe[instances + 1] += 7;
    pe[instances + 3] += 7;
    let len = (pe.len() - 4) as u16;
    pe[2..4].copy_from_slice(&len.to_be_bytes());
    installed_profile(vesta_profile::install(&applet_package(&pe)).unwrap())
}

#[test]
fn card_policy_supersedes_the_profile_ara_applet_until_removed() {
    use vesta_card::{CardAraPolicy, ARA_M_AID};
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.set_highest_port(1).unwrap();
    card.add_profile(ara_applet_profile()).unwrap();
    card.power_on();
    assert!(!card.active_profile().unwrap().has_ara_master());
    assert_eq!(select(&mut card, 1, ARA_M_AID), [0x90, 0]);
    let count = [0x81, 0x10, 0, 0, 2];
    let refresh = [0x81, 0xca, 0xdf, 0x20, 0];
    let tag = [&[0xdf, 0x20, 8][..], &[7; 8], &[0x90, 0]].concat();
    assert_eq!(card.transmit(&count), [0, 0, 0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x16, 0, 0]), [0x61, 2]);
    card.select_port(1).unwrap();
    card.set_card_ara(Some(CardAraPolicy::parse(&[], [7; 8]).unwrap()));
    assert_eq!(card.current_port(), 1);
    card.select_port(0).unwrap();
    // The override returned this channel to MF and ended the applet exchange.
    assert_eq!(card.transmit(&[1, 0xc0, 0, 0, 2]), [0x6f, 0]);
    assert_eq!(card.transmit(&refresh), [0x6d, 0]);
    assert_eq!(select(&mut card, 1, ARA_M_AID), [0x90, 0]);
    assert_eq!(card.transmit(&refresh), tag);
    assert_eq!(card.transmit(&[0, 0x70, 0x80, 1]), [0x90, 0]);
    assert_eq!(select(&mut card, 0, ARA_M_AID), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    assert_eq!(card.transmit(&refresh), tag);
    card.set_card_ara(None);
    assert_eq!(card.transmit(&refresh), [0x6d, 0]);
    let mut prefix = vec![1, 0xa4, 4, 0, 8];
    prefix.extend(&ARA_M_AID[..8]);
    assert_eq!(card.transmit(&prefix), [0x90, 0]);
    assert_eq!(card.transmit(&count), [1, 1, 0x90, 0]);
}

#[test]
fn profile_cannot_register_both_native_and_java_ara_masters() {
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    let mut profile = ara_applet_profile();
    profile.details.ara = Some(vesta_card::AraRules::default());
    assert_eq!(card.add_profile(profile), Err(vesta_card::Sw::DATA));
}

fn add_df_gsm(image: &mut vesta_profile::InstalledProfile) {
    let df_gsm = [
        0x82, 2, 0x78, 0x21, 0x83, 2, 0x7f, 0x20, 0x8a, 1, 5, 0xab, 5, 0x80, 1, 0x20, 0x90, 0,
        0x81, 2, 0, 0, 0xc6, 6, 0x90, 1, 0, 0x83, 1, 1,
    ];
    image
        .create_file(&[], &df_gsm, 128, |_| false, |_, _| true)
        .unwrap();
}

#[test]
fn sim_view_increase_uses_the_full_cyclic_record_width() {
    let pe = include_bytes!("../../vesta-testkit/fixtures/javacard/sim-file-view.der");
    let mut image = vesta_profile::install(&applet_package(pe)).unwrap();
    add_df_gsm(&mut image);
    let dir = vesta_profile::gsm_files::DF_GSM;
    let fields = [
        0x82, 4, 0x46, 0x21, 0, 4, 0x83, 2, 0x6f, 0xe0, 0x8a, 1, 5, 0xab, 10, 0x80, 1, 1, 0x90, 0,
        0x84, 1, 0x32, 0x90, 0, 0x80, 1, 8, 0x88, 0,
    ];
    image
        .create_file(dir, &fields, 512, |_| false, |_, _| true)
        .unwrap();
    image
        .contents_mut(dir, 0x6fe0)
        .unwrap()
        .copy_from_slice(&[0, 255, 255, 255, 0, 0, 0, 0]);
    let mut card = installed_card(image);
    assert_eq!(select(&mut card, 1, &APP), [0x90, 0]);
    for fid in [[0x7f, 0x20], [0x6f, 0xe0]] {
        assert_eq!(card.transmit(&[0x81, 0x40, fid[0], fid[1]]), [0x90, 0]);
    }
    // TS 43.019 Annex A returns just the new record to the applet.
    assert_eq!(card.transmit(&[0x81, 0x4a, 0, 0, 4]), [1, 0, 0, 0, 0x90, 0]);
    for fid in [[0x7f, 0x20], [0x6f, 0xe0]] {
        let sw = card.transmit(&[0xa0, 0xa4, 0, 0, 2, fid[0], fid[1]]);
        assert_eq!(sw[0], 0x9f);
    }
    // TS 51.011 §9.2.8 returns the record followed by the increment.
    assert_eq!(card.transmit(&[0xa0, 0x32, 0, 0, 3, 0, 0, 1]), [0x9f, 7]);
    assert_eq!(
        card.transmit(&[0xa0, 0xc0, 0, 0, 7]),
        [1, 0, 0, 1, 0, 0, 1, 0x90, 0]
    );
    assert_eq!(card.transmit(&[0xa0, 0xb2, 2, 4, 4]), [1, 0, 0, 0, 0x90, 0]);
}

#[test]
fn native_sim_status_delivers_the_toolkit_poll_event_once() {
    let pe = include_bytes!("../../vesta-testkit/fixtures/javacard/polling.der");
    let mut image = vesta_profile::install(&applet_package(pe)).unwrap();
    add_df_gsm(&mut image);
    let mut card = installed_card(image);
    card.set_transport(ApduTransport::T0);
    assert_eq!(select(&mut card, 1, &APP), [0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x41, 0, 30]), [0x90, 0]);
    assert_eq!(card.transmit(&[0xa0, 0xf2, 0, 0, 0]), [0x9f, 22]);
    let fci = card.transmit(&[0xa0, 0xc0, 0, 0, 22]);
    assert_eq!(&fci[4..7], &[0x3f, 0, 1]);
    assert_eq!(&fci[22..], &[0x90, 0]);
    let result = card.transmit(&[0x81, 0x40, 0, 0, 7]);
    assert_eq!(&result[7..], &[0x90, 0]);
    assert_eq!(&result[2..4], &[0, 1]);
}

#[test]
fn gsm_default_receives_the_first_gsm_command_after_reset() {
    let mut card = applet_card(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/sim-selection.der"
    ));
    let read = [0xa0, 0x40, 0, 0, 2];
    assert_eq!(card.transmit(&read), [1, 0, 0x90, 0]);
    assert_eq!(card.transmit(&read), [1, 0, 0x90, 0]);
    card.reset_port();
    assert_eq!(card.transmit(&[0xa0, 0x10, 0, 0, 1, 1]), [0x90, 0]);
    assert_eq!(card.transmit(&read), [2, 2, 0x90, 0]);
    card.reset_port();
    assert_eq!(card.transmit(&[0x80, 0x10, 0, 0, 1, 1]), [0x90, 0]);
    assert_eq!(card.transmit(&read), [0x6e, 0]);
}

#[test]
fn gsm_t0_response_can_be_fetched_once_at_the_requested_length() {
    let mut card = applet_card(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/sim-selection.der"
    ));
    card.set_transport(ApduTransport::T0);
    for command in [&[0xa0, 0x40, 0, 0, 0][..], &[0xa0, 0x40, 0, 0, 1, 1]] {
        assert_eq!(card.transmit(command), [0x9f, 2]);
        assert_eq!(card.transmit(&[0xa0, 0xc0, 0, 0, 1]), [1, 0x90, 0]);
        assert_eq!(card.transmit(&[0xa0, 0xc0, 0, 0, 1]), [0x6f, 0]);
    }
    assert_eq!(card.transmit(&[0xa0, 0x40, 0, 0, 1]), [1, 0x90, 0]);
    assert_eq!(card.transmit(&[0xa0, 0x40, 0, 0, 3]), [0x67, 0]);
}

#[test]
fn gsm_default_skips_locked_instances_of_the_same_module() {
    let pe = include_bytes!("../../vesta-testkit/fixtures/javacard/sim-selection.der");
    let mut image = vesta_profile::install(&applet_package(pe)).unwrap();
    let aid = [0xa0, 0, 0, 0, 9, 0, 1, 0, 1, 0x89, 1, 1];
    // Reuse this PE's instance record with a second instance AID.
    let offset = pe
        .windows(4)
        .position(|w| w == [0xa2, 59, 0x30, 57])
        .unwrap();
    let mut record = pe[offset..].to_vec();
    let instance = record.windows(aid.len()).position(|w| w == aid).unwrap();
    record[instance + aid.len() - 1] = 2;
    image.apply_gp_record(&record, ApduTransport::T0).unwrap();
    let mut card = installed_card(image);
    let read = [0xa0, 0x40, 0, 0, 2];
    assert_eq!(card.transmit(&read), [0x6e, 0]);
    let app = card
        .active_profile()
        .unwrap()
        .image
        .applets
        .iter()
        .find(|a| a.aid() == aid)
        .unwrap();
    assert!(app.set_locked(true));
    card.reset_port();
    assert_eq!(card.transmit(&read), [1, 0, 0x90, 0]);
}

fn classic_menu_image(upp: &[u8], menu: u8, proactive: u8) -> vesta_profile::InstalledProfile {
    let mut image = vesta_profile::install(upp).unwrap();
    add_df_gsm(&mut image);
    let path = vesta_profile::gsm_files::DF_GSM;
    let ef = [
        0x82, 2, 0x41, 0x21, 0x83, 2, 0x6f, 0x38, 0x8a, 1, 5, 0x8b, 3, 0x2f, 6, 1, 0x80, 1, 8,
    ];
    image
        .create_file(path, &ef, 128, |_| false, |_, _| true)
        .unwrap();
    let table = image.contents_mut(path, 0x6f38).unwrap();
    table.fill(0);
    table[6] = menu << 4;
    table[7] = proactive;
    image
}

#[test]
fn classic_menu_requires_independent_proactive_and_menu_services() {
    let upp = applet_package(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/menu.der"
    ));
    for (menu, proactive) in [(0, 0), (1, 2), (2, 1), (3, 0), (0, 3), (3, 3)] {
        let image = classic_menu_image(&upp, menu, proactive);
        let mut card = installed_card(image);
        card.set_transport(ApduTransport::T0);
        assert_eq!(card.transmit(&[0xa0, 0x10, 1, 0, 1, 0]), [0x6b, 0]);
        assert_eq!(card.transmit(&[0xa0, 0x10, 0, 0]), [0x67, 0]);
        let result = card.transmit(&[0xa0, 0x10, 0, 0, 4, 8, 0, 0, 0x20]);
        let cla = if proactive == 3 {
            assert_eq!(result, [0x91, 21]);
            0xa0
        } else {
            assert_eq!(result, [0x90, 0]);
            assert_eq!(card.transmit(&[0xa0, 0x12, 0, 0, 21]), [0x6f, 0]);
            0x80
        };
        let fetched = card.transmit(&[cla, 0x12, 0, 0, 21]);
        assert_eq!(fetched.len(), 23);
        assert_eq!(fetched[5], 0x25);
        let mut response = [
            0xa0, 0x14, 0, 0, 12, 0x81, 3, 1, 0x25, 0x80, 0x82, 2, 0x82, 0x81, 0x83, 1, 0,
        ];
        if proactive != 3 {
            // A UICC FETCH must not enable a classic response or consume the transaction.
            assert_eq!(card.transmit(&response), [0x6f, 0]);
        }
        response[0] = cla;
        assert_eq!(card.transmit(&response), [0x90, 0]);
        let selection =
            card.transmit(&[0xa0, 0xc2, 0, 0, 9, 0xd3, 7, 0x82, 2, 1, 0x81, 0x90, 1, 128]);
        assert_eq!(selection, if menu == 3 { [0x90, 0] } else { [0x6f, 0] });
        for tag in 0xd9..=0xdf {
            assert_eq!(card.transmit(&[0xa0, 0xc2, 0, 0, 2, tag, 0]), [0x6f, 0]);
        }
    }
}

#[test]
fn classic_toolkit_and_record_operations_keep_independent_state() {
    // TS 51.011 §11.6.6. Keep a distinguishable current record while a
    // SET UP MENU transaction and the subsequent applet callback run.
    let package = applet_package(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/menu.der"
    ));
    let mut image = classic_menu_image(&package, 3, 3);
    let path = vesta_profile::gsm_files::DF_GSM;
    let ef = [
        0x82, 4, 0x42, 0x21, 0, 2, 0x83, 2, 0x6f, 0xee, 0x8a, 1, 5, 0xab, 5, 0x80, 1, 1, 0x90, 0,
        0x80, 1, 6, 0x88, 0,
    ];
    image
        .create_file(path, &ef, 128, |_| false, |_, _| true)
        .unwrap();
    image
        .contents_mut(path, 0x6fee)
        .unwrap()
        .copy_from_slice(&[1, 2, 3, 4, 5, 6]);
    let mut card = installed_card(image);
    card.set_transport(ApduTransport::T0);
    assert_eq!(
        card.transmit(&[0xa0, 0xa4, 0, 0, 2, 0x7f, 0x20]),
        [0x9f, 22]
    );
    assert_eq!(
        card.transmit(&[0xa0, 0xa4, 0, 0, 2, 0x6f, 0xee]),
        [0x9f, 15]
    );
    let next = [0xa0, 0xb2, 0, 2, 2];
    assert_eq!(card.transmit(&next), [1, 2, 0x90, 0]);
    assert_eq!(card.transmit(&next), [3, 4, 0x90, 0]);
    let current = [0xa0, 0xb2, 0, 4, 2];
    assert_eq!(
        card.transmit(&[0xa0, 0x10, 0, 0, 4, 8, 0, 0, 0x20]),
        [0x91, 21]
    );
    // Phase 1 SLEEP always ends normally, even when FETCH is pending.
    assert_eq!(card.transmit(&[0xa0, 0xfa, 0, 0, 0]), [0x90, 0]);
    assert_eq!(card.transmit(&current), [3, 4, 0x91, 21]);
    // TS 51.011 §9.4.7: type 1 can report 91xx immediately. Type 2
    // must offer the matching record number before reporting 91xx.
    assert_eq!(card.transmit(&[0xa0, 0xa2, 0, 0, 1, 1]), [0x91, 21]);
    assert_eq!(card.transmit(&[0xa0, 0xa2, 0, 0x10, 1, 3]), [0x9f, 1]);
    assert_eq!(card.transmit(&[0xa0, 0xc0, 0, 0, 1]), [2, 0x91, 21]);
    let fetched = card.transmit(&[0xa0, 0x12, 0, 0, 21]);
    assert_eq!(fetched[5], 0x25);
    assert_eq!(&fetched[21..], &[0x90, 0]);
    assert_eq!(card.transmit(&next), [5, 6, 0x90, 0]);
    assert_eq!(
        card.transmit(&[
            0xa0, 0x14, 0, 0, 12, 0x81, 3, 1, 0x25, 0x80, 0x82, 2, 0x82, 0x81, 0x83, 1, 0
        ]),
        [0x90, 0]
    );
    assert_eq!(card.transmit(&current), [5, 6, 0x90, 0]);
    assert_eq!(
        card.transmit(&[0xa0, 0xc2, 0, 0, 9, 0xd3, 7, 0x82, 2, 1, 0x81, 0x90, 1, 128]),
        [0x90, 0]
    );
    assert_eq!(card.transmit(&current), [5, 6, 0x90, 0]);
    let menu_owner = [0xf0, 0x56, 0x45, 0x53, 0x54, 1, 2];
    assert_eq!(select(&mut card, 1, &menu_owner), [0x90, 0]);
    assert_eq!(
        card.transmit(&[0x81, 0x40, 0, 0, 4]),
        [128, 1, 7, 128, 0x90, 0]
    );
}

#[test]
fn menu_help_follows_the_last_accepted_setup_menu() {
    let mut card = applet_card(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/menu.der"
    ));
    let peer = [0xf0, 0x56, 0x45, 0x53, 0x54, 1, 2];
    assert_eq!(select(&mut card, 1, &peer), [0x90, 0]);
    let profile = [0x80, 0x10, 0, 0, 4, 8, 0, 0, 0x20];
    let fetch = [0x80, 0x12, 0, 0, 0];
    let mut response = [
        0x80, 0x14, 0, 0, 12, 0x81, 3, 1, 0x25, 0x80, 0x82, 2, 0x82, 0x81, 0x83, 1, 0,
    ];
    let help = [
        0x80, 0xc2, 0, 0, 11, 0xd3, 9, 0x82, 2, 1, 0x81, 0x90, 1, 128, 0x95, 0,
    ];
    assert_eq!(card.transmit(&profile), [0x91, 21]);
    // A pending SET UP MENU remains available when Java returns from send.
    let partial = card.transmit(&[0x81, 0x40, 0, 0, 1]);
    assert!(partial.ends_with(&[0x61, 3]));
    let completed = card.transmit(&[1, 0xc0, 0, 0, 3]);
    assert!(completed.ends_with(&[0x91, 21]), "{completed:02x?}");
    assert_eq!(card.transmit(&fetch).len(), 23);
    assert_eq!(card.transmit(&response), [0x90, 0]);
    // The applet enables help, but the terminal rejects that revision.
    assert_eq!(card.transmit(&[0x81, 0x44, b'C', 0]), [0x91, 21]);
    assert_eq!(card.transmit(&fetch).len(), 23);
    response[16] = 0x30;
    assert_eq!(card.transmit(&response), [0x90, 0]);
    assert_eq!(card.transmit(&help), [0x69, 0x85]);
    assert_eq!(card.transmit(&profile), [0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x44, b'D', 0]), [0x91, 21]);
    assert_eq!(card.transmit(&fetch).len(), 23);
    response[16] = 0;
    assert_eq!(card.transmit(&response), [0x90, 0]);
    assert_eq!(card.transmit(&help), [0x90, 0]);
}

fn menu_with_title(length: u8) -> Card {
    let upp = applet_package(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/menu.der"
    ));
    let mut image = vesta_profile::install(&upp).unwrap();
    let path = [0x7f, 0x10];
    let mut title = vec![0x85, 0x81, length];
    title.resize(3 + usize::from(length), b'T');
    title.push(0xff);
    if image.entry(&path, 0x6f54).is_none() {
        let fcp = [
            0x82, 2, 0x41, 0x21, 0x83, 2, 0x6f, 0x54, 0x80, 1, 236, 0x8b, 3, 0x2f, 6, 1,
        ];
        image
            .create_file(&path, &fcp, 1024, |_| false, |_, _| true)
            .unwrap();
    }
    image
        .restore_file_sizes(&[(path.to_vec(), 0x6f54, title.len())])
        .unwrap();
    image.restore_content(&path, 0x6f54, title).unwrap();
    let index = image.file_tree().entry_index(&path, 0x6f54).unwrap();
    image.files[index].arr = vec![0x2f, 6, 1];
    let descriptor = &image.entry(&[], 0x2f06).unwrap().descriptor;
    let size = usize::from(u16::from_be_bytes([descriptor[2], descriptor[3]]));
    let rule = &mut image.contents_mut(&[], 0x2f06).unwrap()[..size];
    rule.fill(0xff);
    rule[..5].copy_from_slice(&[0x80, 1, 3, 0x90, 0]);
    installed_card(image)
}

#[test]
fn oversized_legacy_title_preserves_both_menu_items() {
    let mut card = menu_with_title(234);
    assert_eq!(
        card.transmit(&[0x80, 0x10, 0, 0, 4, 8, 0, 0, 0x20]),
        [0x91, 21]
    );
    let reply = card.transmit(&[0x80, 0x12, 0, 0, 0]);
    assert_eq!(
        &reply[11..],
        [0x85, 0, 0x8f, 2, 128, b'B', 0x8f, 2, 5, b'A', 0x90, 0]
    );
}

#[test]
fn full_length_setup_menu_uses_zero_for_le_and_status_length() {
    let mut card = menu_with_title(233);
    assert_eq!(
        card.transmit(&[0x80, 0x10, 0, 0, 4, 8, 0, 0, 0x20]),
        [0x91, 0]
    );
    assert_eq!(card.transmit(&[0x80, 0x12, 0, 0, 1]), [0x6c, 0]);
    let reply = card.transmit(&[0x80, 0x12, 0, 0, 0]);
    assert_eq!(reply.len(), 258);
    assert_eq!(&reply[..3], [0xd0, 0x81, 253]);
    assert_eq!(&reply[256..], [0x90, 0]);
    let select_title = [0, 0xa4, 8, 12, 4, 0x7f, 0x10, 0x6f, 0x54];
    assert_eq!(card.transmit(&select_title), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xd6, 0, 2, 1, 234]), [0x6a, 0x84]);
    assert_eq!(card.transmit(&[0, 0xb0, 0, 2, 1]), [233, 0x90, 0]);
}

#[test]
fn encapsulated_menu_accounts_for_container_size_at_the_fetch_limit() {
    for (title, length) in [(224, 256), (225, 30)] {
        let mut card = menu_with_title(title);
        let mut profile = vec![0; 36];
        profile[..5].copy_from_slice(&[0x80, 0x10, 0, 0, 31]);
        profile[9] = 1;
        profile[35] = 0x80;
        assert_eq!(card.transmit(&profile), [0x91, 14]);
        let fetch = [0x80, 0x12, 0, 0, 0];
        card.transmit(&fetch);
        assert_eq!(
            card.transmit(&[
                0x80, 0x14, 0, 0, 12, 0x81, 3, 1, 5, 0, 0x82, 2, 0x82, 0x81, 0x83, 1, 0
            ]),
            [0x90, 0]
        );
        let register = [
            0x80, 0xc2, 0, 0, 19, 0xd6, 17, 0x99, 1, 25, 0x82, 2, 0x82, 0x81, 0x8d, 2, 4, b'A',
            0x8e, 4, 8, 0, 0, 0x20, 0,
        ];
        assert_eq!(
            card.transmit(&register),
            [0x8f, 1, 0x31, 0x91, length as u8]
        );
        let reply = card.transmit(&fetch);
        assert_eq!(reply.len(), length + 2);
        // Both selectable items are retained when the title needs to be omitted.
        assert!(reply.ends_with(&[0x8f, 2, 128, b'B', 0x8f, 2, 5, b'A', 0x90, 0]));
    }
}

#[test]
fn first_apdu_after_atr_triggers_once_before_terminal_profile() {
    let mut card = applet_card(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/atr-event.der"
    ));
    let terminal_profile = [0x80, 0x10, 0, 0, 1, 0xff];
    let state = [0x80, 0x40, 0, 0, 6];
    assert_eq!(card.transmit(&[0]), [0x67, 0]);
    assert_eq!(card.transmit(&terminal_profile), [0x90, 0]);
    assert_eq!(select(&mut card, 0, &APP), [0x90, 0]);
    assert_eq!(card.transmit(&state), [127, 1, 2, 0, 1, 1, 0x90, 0]);
    assert_eq!(card.transmit(&[0x80, 0x44, 0, 0]), [0x90, 0]);
    card.power_on();
    assert_eq!(select(&mut card, 0, &APP), [0x90, 0]);
    assert_eq!(card.transmit(&state), [1, 127, 3, 0, 1, 1, 0x90, 0]);
    assert_eq!(card.transmit(&[0x80, 0x42, 0, 0]), [0x90, 0]);
    card.power_on();
    assert_eq!(card.transmit(&terminal_profile), [0x90, 0]);
    assert_eq!(select(&mut card, 0, &APP), [0x90, 0]);
    assert_eq!(card.transmit(&state), [127, 1, 4, 0, 0, 1, 0x90, 0]);
}

#[test]
fn applet_observes_negotiated_parameters_until_reset() {
    let mut card = lifecycle_card();
    let query = [0x81, 0x15, 0, 0, 6];
    let t0_reply = [0, 0, 1, 1, 2, 0, 0x90, 0];
    assert_eq!(select(&mut card, 1, &APP), [0x90, 0]);
    assert_eq!(card.transmit(&query), t0_reply);
    assert_eq!(card.transmit(&[0x81, 0x17, 0, 0, 1]), [0, 0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x16, 0, 0, 2]), [0, 2, 0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x16, 1, 0, 2]), [0x6a, 1]);
    let response = card.transmit(&[0x81, 0x16, 2, 0, 253]);
    assert_eq!(response.len(), 255);
    assert_eq!(&response[253..], &[0x90, 0]);
    // Case 1 uses Ne=256. A constrained response shorter than Ne waits for GET RESPONSE.
    assert_eq!(card.transmit(&[0x81, 0x16, 0, 0]), [0x61, 2]);
    assert_eq!(card.transmit(&[1, 0xc0, 0, 0, 2]), [1, 0, 0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x16, 0, 0, 1, 0xaa]), [0x61, 2]);
    assert_eq!(card.transmit(&[1, 0xc0, 0, 0, 2]), [1, 0, 0x90, 0]);
    let private_reply = card.transmit(&[0x91, 0xfe, 0, 0, 2]);
    // The reader may echo an applet's proprietary CLA for its T=0 continuation.
    assert_eq!(card.transmit(&[0x91, 0x16, 0, 0, 1, 0xaa]), [0x61, 2]);
    assert_eq!(card.transmit(&[0x91, 0xc0, 0, 0, 2]), [1, 0, 0x90, 0]);
    // Once consumed, a private INS C0 is again delivered to the applet.
    assert_eq!(card.transmit(&[0x91, 0xc0, 0, 0, 2]), private_reply);
    assert_eq!(card.transmit(&[0x81, 0x18, 0, 0, 4]), [0x55, 0x62, 0x81]);
    assert_eq!(card.transmit(&[0x81, 0x18, 1, 0, 4]), [0x61, 3]);
    assert_eq!(card.transmit(&[1, 0xc0, 0, 0, 3]), [0x55, 0, 0, 0x62, 0x81]);
    card.set_transport(ApduTransport::T1 {
        ifsc: 64,
        ifsd: 128,
        nad: 0,
    });
    assert_eq!(card.transmit(&[0x81, 0x16, 2, 0, 253]), [0x6a, 3]);
    assert_eq!(card.transmit(&query), [1, 0, 64, 0, 128, 0, 0x90, 0]);
    assert_eq!(
        card.transmit(&[0x81, 0x18, 1, 0, 3]),
        [0x55, 0, 0, 0x62, 0x81]
    );
    card.power_on();
    assert_eq!(select(&mut card, 1, &APP), [0x90, 0]);
    assert_eq!(card.transmit(&query), t0_reply);
}

#[test]
fn applet_observes_command_headers_and_empty_sends() {
    let mut card = lifecycle_card();
    assert_eq!(select(&mut card, 1, &APP), [0x90, 0]);
    for transport in [
        ApduTransport::T0,
        ApduTransport::T1 {
            ifsc: 32,
            ifsd: 254,
            nad: 0,
        },
    ] {
        card.set_transport(transport);
        assert_eq!(card.transmit(&[0x81, 0x1b, 0, 0, 2]), [3, 0, 0x90, 0]);
        for (command, p3) in [
            (&[0x81, 0x19, 2, 3, 5][..], 5),
            (&[0x81, 0x19, 2, 3, 0][..], 0),
            (&[0x81, 0x19, 2, 3, 2, 0xaa, 0xbb, 5][..], 2),
        ] {
            assert_eq!(card.transmit(command), [0x81, 0x19, 2, 3, p3, 0x90, 0]);
        }
        for p1 in [0, 1] {
            assert_eq!(card.transmit(&[0x81, 0x1a, p1, 0, 2]), [4, 5, 0x90, 0]);
        }
    }
}

#[test]
fn explicit_deselection_runs_once_and_aborts_unfinished_transaction() {
    let mut card = lifecycle_card();
    assert_eq!(select(&mut card, 1, &APP), [0x90, 0]);
    assert_eq!(
        card.transmit(&[0x81, 0x14, 0xa5, 0, 4]),
        [4, 0xa5, 0xa5, 0xa5, 0x90, 0]
    );
    // Both exits from the try block must execute its finally body exactly once.
    assert_eq!(card.transmit(&[0x81, 0x11, 0, 0, 1]), [1, 0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x11, 1, 0, 1]), [0x6a, 0x80]);
    assert_eq!(card.transmit(&[0x81, 0x12, 0, 0, 1]), [2, 0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x10, 0, 0, 2]), [0, 0, 0x90, 0]);
    assert_eq!(select(&mut card, 1, &APP), [0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x10, 0, 0, 2]), [1, 1, 0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x13, 0, 0, 3]), [1, 1, 1, 0x90, 0]);
    // Rejected native SELECT keeps the active applet.
    assert_eq!(card.transmit(&[1, 0xa4, 0, 0xff, 2, 0x3f, 0]), [0x6a, 0x86]);
    assert_eq!(card.transmit(&[0x81, 0x10, 0, 0, 2]), [1, 1, 0x90, 0]);
    assert_eq!(select(&mut card, 1, &ISDR), [0x90, 0]);
    assert_eq!(select(&mut card, 1, &APP), [0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x10, 0, 0, 2]), [2, 1, 0x90, 0]);
    assert_eq!(card.transmit(&[0, 0x70, 0x80, 1]), [0x90, 0]);
    assert_eq!(select(&mut card, 1, &APP), [0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x10, 0, 0, 2]), [3, 0, 0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x13, 0, 0, 3]), [0, 1, 1, 0x90, 0]);
    assert_eq!(card.transmit(&[1, 0xa4, 0, 12, 2, 0x3f, 0]), [0x90, 0]);
    assert_eq!(select(&mut card, 0, &APP), [0x90, 0]);
    assert_eq!(card.transmit(&[0x80, 0x10, 0, 0, 2]), [4, 1, 0x90, 0]);
    card.power_off();
    card.power_on();
    assert_eq!(select(&mut card, 1, &APP), [0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x10, 0, 0, 2]), [4, 1, 0x90, 0]);
}

#[test]
fn basic_channel_applet_allows_terminal_to_complete_profile_refresh() {
    let mut card = lifecycle_card();
    assert_eq!(
        card.transmit(&[0x80, 0xaa, 0, 0, 5, 0xa9, 3, 0x83, 1, 7]),
        [0x90, 0]
    );
    assert_eq!(select(&mut card, 0, &APP), [0x90, 0]);
    let mut profile = vec![0x80, 0x10, 0, 0, 34];
    profile.extend([0; 34]);
    profile[7] = 0x80;
    profile[38] = 0x20;
    assert_eq!(card.transmit(&profile), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    assert_eq!(select(&mut card, 1, &ISDR), [0x90, 0]);
    let mut disable = vec![0x81, 0xe2, 0x91, 0, 26, 0xbf, 0x32, 23, 0xa0, 18, 0x4f, 16];
    disable.extend(vesta_card::FIRST_ISDP_AID);
    disable.extend([0x81, 1, 0xff, 0]);
    assert_eq!(
        card.transmit(&disable),
        [0xbf, 0x32, 3, 0x80, 1, 0, 0x91, 11]
    );
    // A terminal may update its capabilities while a command is outstanding.
    // The already announced REFRESH still carries its original qualifier 09.
    assert_eq!(
        card.transmit(&[0x80, 0x10, 0, 0, 3, 0, 0, 0x80]),
        [0x91, 11]
    );
    assert_eq!(
        card.transmit(&[0x80, 0x12, 0, 0, 11]),
        [0xd0, 9, 0x81, 3, 1, 1, 9, 0x82, 2, 0x81, 0x82, 0x90, 0,]
    );
    assert_eq!(card.transmit(&[0x80, 0x12, 0, 0, 11]), [0x69, 0x85]);
    assert_eq!(
        card.transmit(&[0x80, 0x14, 0, 0, 12, 0x81, 3, 1, 1, 9, 0x02, 2, 0x82, 0x81, 0x83, 1, 0]),
        [0x90, 0]
    );
    assert!(!card.profiles()[0].enabled);
    assert_eq!(card.transmit(&[1, 0xc0, 0, 0, 0]), [0x68, 0x81]);
}

#[test]
fn mf_file_view_keeps_applet_selection_independent_of_terminal_channels() {
    let mut card = applet_card(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/file-view.der"
    ));
    assert_eq!(select(&mut card, 1, &APP), [0x90, 0]);
    let read = [0x81, 0x40, 0, 10, 10];
    assert_eq!(card.transmit(&read), [0x6f, 1]);
    assert_eq!(card.transmit(&[0x81, 0x41, 0x2f, 0xe2]), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x2f, 0xe2]), [0x90, 0]);
    let iccid = card.transmit(&[0, 0xb0, 0, 0, 10]);
    assert_eq!(iccid.len(), 12);
    assert_eq!(card.transmit(&read), iccid);
    card.power_on();
    assert_eq!(select(&mut card, 1, &APP), [0x90, 0]);
    assert_eq!(card.transmit(&read), iccid);
    let mut unprivileged = APP;
    unprivileged[6] = 2;
    assert_eq!(select(&mut card, 1, &unprivileged), [0x90, 0]);
    assert_eq!(card.transmit(&read), [0x69, 0x82]);
}

#[test]
fn standalone_file_view_matches_terminal_ef_templates_and_respects_the_provider() {
    struct Denied;
    impl vesta_profile::FileControl for Denied {
        fn fcp(
            &self,
            _: vesta_profile::ProfileFiles<'_>,
            _: &[u8],
            _: Option<u16>,
        ) -> Option<Vec<u8>> {
            None
        }
    }

    let mut card = applet_card(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/file-view.der"
    ));
    let transport = ApduTransport::T1 {
        ifsc: 32,
        ifsd: 32,
        nad: 0,
    };
    card.set_transport(transport);
    // Transparent EF.ICCID and linear fixed EF.DIR.
    for fid in [0xe2, 0x00] {
        let expected = card.transmit(&[0, 0xa4, 0, 4, 2, 0x2f, fid, 0]);
        assert_eq!(expected[0], 0x62);
        assert!(expected.ends_with(&[0x90, 0]));
        let image = &card.profiles()[0].image;
        let session = vesta_profile::AppletSession {
            files: Some(image.file_tree()),
            ..transport.into()
        };
        let select = [0x80, 0x4a, 0x2f, fid, 0];
        let app = &image.applets[0];
        let response = app.process_with_transport(&select, false, session).unwrap();
        assert_eq!(response.completion, Ok(()));
        assert_eq!(response.data, expected[..expected.len() - 2]);
        let denied = vesta_profile::AppletSession {
            file_control: Some(&Denied),
            ..session
        };
        let response = app.process_with_transport(&select, false, denied).unwrap();
        assert_eq!(response.completion, Err(0x6f05));
    }
}

#[test]
fn file_view_fcp_tracks_live_pin_state_and_preserves_the_selected_ef() {
    let mut card = applet_card(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/file-view.der"
    ));
    card.set_transport(ApduTransport::T1 {
        ifsc: 32,
        ifsd: 32,
        nad: 0,
    });
    let mf = [0, 0xa4, 0, 4, 2, 0x3f, 0, 0];
    let ef = [0, 0xa4, 0, 4, 2, 0x2f, 0xe2, 0];
    let expected_mf = card.transmit(&mf);
    let expected_ef = card.transmit(&ef);
    assert_eq!(expected_mf[0], 0x62);
    assert_eq!(expected_ef[0], 0x62);
    assert_eq!(select(&mut card, 1, &APP), [0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x4a, 0x2f, 0xe2, 0]), expected_ef);
    let status = [0x81, 0x4b, 0, 120, 0];
    assert_eq!(card.transmit(&status), expected_mf);
    assert_eq!(card.transmit(&[0x81, 0x4b, 0, 1, 1]), [0x62, 0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x4b, 0, 0, 0]), [0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x4c, 0x3f, 0]), [0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x4a, 0xde, 0xad, 0]), [0x6f, 4]);
    assert_eq!(
        card.transmit(&[0x81, 0x40, 0, 10, 10]),
        card.transmit(&[0, 0xb0, 0, 0, 10])
    );
    assert_eq!(
        card.transmit(&[0, 0x28, 0, 1, 8, 48, 48, 48, 48, 255, 255, 255, 255]),
        [0x90, 0]
    );
    let enabled_mf = card.transmit(&mf);
    assert_ne!(enabled_mf, expected_mf);
    assert_eq!(card.transmit(&status), enabled_mf);
}

#[test]
fn toolkit_dispatches_by_priority_then_by_latest_installation() {
    let mut card = applet_card(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/priority.der"
    ));
    // Instances 1 and 2 have priority 10, instance 3 has priority 80.
    let terminal_profile = [0x80, 0x10, 0, 0, 1, 0xff];
    assert_eq!(card.transmit(&terminal_profile), [0x90, 0]);
    assert_eq!(select(&mut card, 0, &APP), [0x90, 0]);
    assert_eq!(card.transmit(&[0x80, 0x40, 0, 0, 2]), [0x02, 0x13, 0x90, 0]);
}

#[test]
#[ignore = "requires the generated VESTA-FILE-VIEW UPP"]
fn unfinished_file_transaction_restores_content_order_status_and_dirty_flags() {
    let lab = std::env::var_os("VESTA_TEST_LAB").expect("run prepare-lab.py");
    let upp = std::fs::read(Path::new(&lab).join("smdpp-data/upp/VESTA-FILE-VIEW.der")).unwrap();
    let mut card = profile_card(&upp);
    assert_eq!(select(&mut card, 1, &APP), [0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x41, 0x2f, 0x31]), [0x90, 0]);
    card.clear_modified_files();
    for _ in 0..2 {
        assert_eq!(card.transmit(&[0x81, 0x55, 0, 0]), [0x6f, 0]);
        assert_eq!(
            card.transmit(&[0x81, 0x40, 0, 8, 8]),
            [0, 1, 2, 3, 4, 5, 6, 7, 0x90, 0]
        );
        let image = &card.profiles()[0].image;
        let cyclic = image.entry(&[], 0x2f33).unwrap();
        assert_eq!(
            cyclic.data,
            [0x10, 0x11, 0x12, 0x13, 0x20, 0x21, 0x22, 0x23, 0x30, 0x31, 0x32, 0x33]
        );
        assert_eq!(cyclic.life_cycle, 5);
        assert_eq!(image.modified_files().count(), 0);
        assert_eq!(image.modified_statuses().count(), 0);
    }
}

const ADMIN_FILE_VIEW: &[u8] =
    include_bytes!("../../vesta-testkit/fixtures/javacard/admin-file-view.der");

#[test]
#[ignore = "requires the generated VESTA-ADMIN-FILE-VIEW UPP"]
fn admin_resize_selects_its_target_and_restores_truncated_bytes_on_abort() {
    let lab = std::env::var_os("VESTA_TEST_LAB").expect("run prepare-lab.py");
    let upp =
        std::fs::read(Path::new(&lab).join("smdpp-data/upp/VESTA-ADMIN-FILE-VIEW.der")).unwrap();
    let mut card = profile_card(&upp);
    assert_eq!(select(&mut card, 1, &APP), [0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x40, 0, 0]), [0x90, 0]);
    let resize = |card: &mut Card, fid: u16, length: u8, transaction: u8| {
        let [hi, lo] = fid.to_be_bytes();
        card.transmit(&[
            0x81,
            0x48,
            0,
            transaction,
            7,
            0x83,
            2,
            hi,
            lo,
            0x80,
            1,
            length,
        ])
    };
    card.free_nvm_bytes = 3;
    assert_eq!(resize(&mut card, 0x2f31, 12, 0), [0x6d, 4]);
    card.free_nvm_bytes = 3;
    assert_eq!(resize(&mut card, 0x2f31, 12, 2), [0x6d, 4]);
    assert_eq!(resize(&mut card, 0x2f31, 11, 0), [0x90, 0]);
    assert_eq!(card.free_nvm_bytes, 0);
    assert_eq!(card.profiles()[0].details.size, 3);
    let extended = [0, 1, 2, 3, 4, 5, 6, 7, 0xff, 0xff, 0xff, 0x90, 0];
    let read = [0x81, 0x44, 0, 11, 11];
    assert_eq!(card.transmit(&read), extended);
    card.clear_modified_files();
    assert_eq!(resize(&mut card, 0x2f31, 3, 1), [0x90, 0]);
    assert_eq!(card.transmit(&read), extended);
    assert_eq!(card.profiles()[0].image.modified_files().count(), 0);
    assert_eq!(resize(&mut card, 0x2fe2, 3, 2), [0x6f, 3]);
    assert_eq!(card.transmit(&read), extended);
    assert_eq!(card.free_nvm_bytes, 0);
    assert_eq!(resize(&mut card, 0x2f31, 3, 0), [0x90, 0]);
    assert_eq!(card.free_nvm_bytes, 3);
    assert_eq!(card.profiles()[0].details.size, 0);
    assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x2f, 0x31]), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xb0, 0, 0, 3]), [0, 1, 2, 0x90, 0]);
}

#[test]
fn admin_file_view_keeps_ordinary_and_administrative_permissions_independent() {
    let mut card = applet_card(ADMIN_FILE_VIEW);
    let ordinary_iccid = [0x81, 0x46, 0, 0, 1];
    let open_mf = [0x81, 0x40, 0, 0];
    let select_iccid = [0x81, 0x43, 0x2f, 0xe2];

    assert_eq!(select(&mut card, 1, &APP), [0x90, 0]);
    assert_eq!(card.transmit(&open_mf), [0x90, 0]);
    assert_eq!(card.transmit(&select_iccid), [0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x44, 0, 1, 1]), [0x98, 0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x47, 0, 0, 1]), [0x98, 0x90, 0]);
    assert_eq!(card.transmit(&ordinary_iccid), [0x69, 0x85]);
    assert_eq!(card.transmit(&[0x81, 0x40, 3, 0]), [0x6e, 1]);

    let mut ordinary_only = APP;
    ordinary_only[6] = 2;
    assert_eq!(select(&mut card, 1, &ordinary_only), [0x90, 0]);
    assert_eq!(card.transmit(&ordinary_iccid), [0x98, 0x90, 0]);
    assert_eq!(card.transmit(&open_mf), [0x69, 0x85]);

    let mut denied = APP;
    denied[6] = 3;
    assert_eq!(select(&mut card, 1, &denied), [0x90, 0]);
    assert_eq!(card.transmit(&open_mf), [0x90, 0]);
    assert_eq!(card.transmit(&select_iccid), [0x6f, 3]);
}

#[test]
fn admin_file_view_scopes_both_adf_factories_and_journals_writes() {
    let mut card = applet_card(ADMIN_FILE_VIEW);
    let usim = [0xa0, 0, 0, 0, 0x87, 0x10, 2, 0xff, 0x49, 0xff, 5, 0x89];
    let mut open_adf = vec![0x81, 0x41, 0, 0, usim.len() as u8];
    open_adf.extend(usim);
    let read = [0x81, 0x44, 0, 1, 1];
    let read_terminal = [0, 0xb0, 0, 0, 1];
    assert_eq!(select(&mut card, 0, &usim), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, 7]), [0x90, 0]);
    assert_eq!(card.transmit(&read_terminal), [8, 0x90, 0]);
    assert_eq!(select(&mut card, 1, &APP), [0x90, 0]);

    for factory in [0x41, 0x42] {
        open_adf[1] = factory;
        assert_eq!(card.transmit(&open_adf), [0x90, 0]);
        assert_eq!(card.transmit(&[0x81, 0x43, 0x6f, 7]), [0x90, 0]);
        assert_eq!(card.transmit(&[0x81, 0x43, 0x3f, 0]), [0x6f, 4]);
        assert_eq!(card.transmit(&read), [8, 0x90, 0]);
    }

    let snapshot = card.profiles()[0].image.applets[0]
        .modified_fields()
        .unwrap();
    let mut reopened = applet_card(ADMIN_FILE_VIEW);
    reopened.profiles()[0].image.applets[0]
        .restore_fields(&snapshot)
        .unwrap();
    assert_eq!(select(&mut reopened, 1, &APP), [0x90, 0]);
    assert_eq!(reopened.transmit(&read), [8, 0x90, 0]);

    assert_eq!(card.transmit(&[0x81, 0x45, 7, 1]), [0x90, 0]);
    assert_eq!(card.transmit(&read_terminal), [8, 0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x45, 7, 0]), [0x90, 0]);
    assert_eq!(card.transmit(&read_terminal), [7, 0x90, 0]);
    card.power_on();
    assert_eq!(select(&mut card, 1, &APP), [0x90, 0]);
    assert_eq!(card.transmit(&read), [7, 0x90, 0]);

    // ISIM exists in TS.48 but has no administrative grant.
    open_adf[11] = 4;
    assert_eq!(card.transmit(&open_adf), [0x69, 0x85]);
}

#[test]
fn applet_instances_respect_exclusive_file_view_selections() {
    let mut image = vesta_profile::install(&applet_package(ADMIN_FILE_VIEW)).unwrap();
    let fcp = [
        0x82, 2, 1, 0x21, 0x83, 2, 0x2f, 0x32, 0x8a, 1, 5, 0xab, 5, 0x80, 1, 1, 0x90, 0, 0x80, 1,
        1, 0x88, 0,
    ];
    image
        .create_file(&[], &fcp, 128, |_| false, |_, _| true)
        .unwrap();
    let mut card = installed_card(image);
    let mut reader = APP;
    reader[6] = 2;
    let ok = [0x90, 0];
    assert_eq!(select(&mut card, 1, &APP), ok);
    assert_eq!(card.transmit(&[0x81, 0x40, 0, 0]), ok);
    assert_eq!(card.transmit(&[0x81, 0x43, 0x2f, 0x32]), ok);
    assert_eq!(select(&mut card, 1, &reader), ok);
    assert_eq!(card.transmit(&[0x81, 0x49, 0x2f, 0x32]), [0x6f, 14]);
    assert_eq!(select(&mut card, 1, &APP), ok);
    assert_eq!(card.transmit(&[0x81, 0x44, 0, 1, 1]), [0xff, 0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x43, 0x3f, 0]), ok);
    assert_eq!(select(&mut card, 1, &reader), ok);
    assert_eq!(card.transmit(&[0x81, 0x49, 0x2f, 0x32]), ok);
}

#[test]
fn administrative_resize_invalidates_peer_record_pointers_only_on_commit() {
    let mut image = vesta_profile::install(&applet_package(ADMIN_FILE_VIEW)).unwrap();
    // Two shareable four-byte records, with explicit READ and RESIZE access.
    let fcp = [
        0x82, 4, 0x42, 0x21, 0, 4, 0x83, 2, 0x2f, 0x33, 0x8a, 1, 5, 0xab, 10, 0x80, 1, 1, 0x90, 0,
        0x84, 1, 0xd4, 0x90, 0, 0x80, 1, 8, 0x88, 0,
    ];
    image
        .create_file(&[], &fcp, 1024, |_| false, |_, _| true)
        .unwrap();
    image
        .restore_content(&[], 0x2f33, (0..8).collect())
        .unwrap();
    let mut card = installed_card(image);
    card.free_nvm_bytes = 1024;
    let mut reader = APP;
    reader[6] = 2;
    let resize = |card: &mut Card, transaction, size| {
        card.transmit(&[
            0x81,
            0x48,
            0,
            transaction,
            7,
            0x83,
            2,
            0x2f,
            0x33,
            0x80,
            1,
            size,
        ])
    };
    let current = [0x81, 0x4a, 0, 4, 1];
    let next = [0x81, 0x4a, 0, 2, 1];
    let ok = [0x90, 0];
    assert_eq!(select(&mut card, 1, &APP), ok);
    assert_eq!(card.transmit(&[0x81, 0x40, 0, 0]), ok);
    assert_eq!(select(&mut card, 1, &reader), ok);
    assert_eq!(card.transmit(&[0x81, 0x49, 0x2f, 0x33]), ok);
    assert_eq!(card.transmit(&next), [0, 0x90, 0]);
    assert_eq!(card.transmit(&next), [4, 0x90, 0]);
    assert_eq!(select(&mut card, 1, &APP), ok);
    assert_eq!(resize(&mut card, 1, 4), ok);
    assert_eq!(select(&mut card, 1, &reader), ok);
    assert_eq!(card.transmit(&current), [4, 0x90, 0]);
    assert_eq!(select(&mut card, 1, &APP), ok);
    assert_eq!(resize(&mut card, 0, 4), ok);
    assert_eq!(resize(&mut card, 0, 8), ok);
    assert_eq!(select(&mut card, 1, &reader), ok);
    assert_eq!(card.transmit(&current), [0x6f, 9]);
    assert_eq!(card.transmit(&next), [0, 0x90, 0]);
    assert_eq!(select(&mut card, 1, &APP), ok);
    assert_eq!(resize(&mut card, 2, 4), ok);
    assert_eq!(select(&mut card, 1, &reader), ok);
    assert_eq!(card.transmit(&current), [0, 0x90, 0]);
}

#[test]
#[ignore = "requires the generated VESTA-ADMIN-FILE-VIEW UPP"]
fn nonshareable_resize_observes_other_instances_persistent_file_views() {
    let lab = std::env::var_os("VESTA_TEST_LAB").expect("run prepare-lab.py");
    let mut upp =
        std::fs::read(Path::new(&lab).join("smdpp-data/upp/VESTA-ADMIN-FILE-VIEW.der")).unwrap();
    // Grant the third instance full MF administrative access in this isolated scenario.
    let denied = [0xea, 6, 0x82, 4, 0, 1, 0xff, 0];
    let matches: Vec<_> = upp
        .windows(denied.len())
        .enumerate()
        .filter_map(|(index, value)| (value == denied).then_some(index))
        .collect();
    let [grant] = matches.as_slice() else {
        panic!("expected one denied admin grant")
    };
    upp[grant + 6] = 0;
    let mut card = profile_card(&upp);
    let mut peer = APP;
    peer[6] = 3;
    let open = [0x81, 0x40, 0, 0];
    let resize = [0x81, 0x48, 0, 2, 7, 0x83, 2, 0x2f, 0x32, 0x80, 1, 3];
    assert_eq!(select(&mut card, 1, &peer), [0x90, 0]);
    assert_eq!(card.transmit(&open), [0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x43, 0x2f, 0x32]), [0x90, 0]);
    assert_eq!(select(&mut card, 1, &APP), [0x90, 0]);
    assert_eq!(card.transmit(&open), [0x90, 0]);
    assert_eq!(card.transmit(&resize), [0x6d, 3]);
    assert_eq!(select(&mut card, 1, &peer), [0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x43, 0x3f, 0]), [0x90, 0]);
    assert_eq!(select(&mut card, 1, &APP), [0x90, 0]);
    assert_eq!(card.transmit(&resize), [0x90, 0]);
}

/// Real Converter-generated CAP running through two independent logical channels.
#[test]
#[ignore = "requires the generated VESTA-STRUCTURE-FILE-VIEW UPP"]
fn administrative_create_and_delete_are_atomic_and_enforce_file_access_rules() {
    let lab = std::env::var_os("VESTA_TEST_LAB").expect("run prepare-lab.py");
    let upp = std::fs::read(Path::new(&lab).join("smdpp-data/upp/VESTA-STRUCTURE-FILE-VIEW.der"))
        .unwrap();
    let mut card = profile_card(&upp);
    card.free_nvm_bytes = 1024;

    let create = |card: &mut Card, transaction: u8, rule: u8| {
        let fcp = [
            0x82, 2, 0x41, 0x21, 0x83, 2, 0x4f, 0x71, 0x8a, 1, 5, 0x8b, 3, 0x2f, 0x38, rule, 0x80,
            2, 0, 4, 0x88, 1, 0x38, 0xa5, 4, 0xc2, 2, 0x5a, 0xa5,
        ];
        let mut apdu = vec![0x81, 0x42, 0, transaction, fcp.len() as u8];
        apdu.extend_from_slice(&fcp);
        card.transmit(&apdu)
    };
    let select_ef = [0, 0xa4, 0, 12, 2, 0x4f, 0x71];
    let read = [0, 0xb0, 0, 0, 4];
    let remove =
        |card: &mut Card, transaction| card.transmit(&[0x81, 0x43, 0, transaction, 2, 0x4f, 0x71]);

    assert_eq!(select(&mut card, 1, &APP), [0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x40, 0, 0]), [0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x41, 0x7f, 0x79]), [0x90, 0]);
    assert_eq!(create(&mut card, 2, 1), [0x6f, 3]);
    assert_eq!(card.transmit(&[0x81, 0x41, 0x7f, 0x78]), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x7f, 0x78]), [0x90, 0]);
    assert_eq!(create(&mut card, 1, 1), [0x90, 0]);
    assert_eq!(card.transmit(&select_ef), [0x6a, 0x82]);

    assert_eq!(create(&mut card, 0, 1), [0x90, 0]);
    assert_eq!(
        card.transmit(&[0x81, 0x44, 0, 4, 4]),
        [0x5a, 0xa5, 0x5a, 0xa5, 0x90, 0]
    );
    assert_eq!(create(&mut card, 2, 1), [0x6d, 2]);
    assert_eq!(card.transmit(&select_ef), [0x90, 0]);
    assert_eq!(card.transmit(&read), [0x5a, 0xa5, 0x5a, 0xa5, 0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xd6, 0, 1, 1, 0xb7]), [0x90, 0]);
    let mut peer = APP;
    peer[6] = 2;
    assert_eq!(select(&mut card, 1, &peer), [0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x40, 0, 0]), [0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x41, 0x7f, 0x78]), [0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x41, 0x4f, 0x71]), [0x90, 0]);
    assert_eq!(select(&mut card, 1, &APP), [0x90, 0]);
    // Retain the original selection in a second view belonging to this instance.
    assert_eq!(card.transmit(&[0x81, 0x40, 0, 0]), [0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x41, 0x7f, 0x78]), [0x90, 0]);
    assert_eq!(remove(&mut card, 1), [0x90, 0]);
    assert_eq!(card.transmit(&select_ef), [0x90, 0]);
    assert_eq!(card.transmit(&read), [0x5a, 0xb7, 0x5a, 0xa5, 0x90, 0]);
    assert_eq!(
        card.transmit(&[0x81, 0x45, 0, 4, 4]),
        [0x5a, 0xb7, 0x5a, 0xa5, 0x90, 0]
    );
    assert_eq!(select(&mut card, 1, &peer), [0x90, 0]);
    assert_eq!(
        card.transmit(&[0x81, 0x44, 0, 4, 4]),
        [0x5a, 0xb7, 0x5a, 0xa5, 0x90, 0]
    );
    assert_eq!(select(&mut card, 1, &APP), [0x90, 0]);

    assert_eq!(remove(&mut card, 0), [0x90, 0]);
    assert_eq!(card.transmit(&read), [0x69, 0x86]);
    assert_eq!(card.transmit(&select_ef), [0x6a, 0x82]);
    assert_eq!(remove(&mut card, 2), [0x6f, 4]);
    assert_eq!(create(&mut card, 2, 3), [0x90, 0]);
    // Reusing the FID must not restore the selection of the deleted EF.
    assert_eq!(card.transmit(&read), [0x69, 0x86]);
    assert_eq!(remove(&mut card, 2), [0x6f, 3]);
    assert_eq!(card.transmit(&select_ef), [0x90, 0]);
    assert_eq!(card.transmit(&read), [0x5a, 0xa5, 0x5a, 0xa5, 0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x45, 0, 4, 4]), [0x6f, 1]);
    assert_eq!(select(&mut card, 1, &peer), [0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x44, 0, 4, 4]), [0x6f, 1]);
}

#[test]
#[ignore = "requires the generated VESTA-STRUCTURE-FILE-VIEW UPP"]
fn administrative_directory_deletion_rolls_back_the_entire_subtree() {
    let lab = std::env::var_os("VESTA_TEST_LAB").expect("run prepare-lab.py");
    let upp = std::fs::read(Path::new(&lab).join("smdpp-data/upp/VESTA-STRUCTURE-FILE-VIEW.der"))
        .unwrap();
    let mut card = profile_card(&upp);
    card.free_nvm_bytes = 1024;
    let create = |card: &mut Card, fcp: &[u8]| {
        let mut apdu = vec![0x81, 0x42, 0, 0, fcp.len() as u8];
        apdu.extend_from_slice(fcp);
        card.transmit(&apdu)
    };
    let directory = [
        0x82, 2, 0x78, 0x21, 0x83, 2, 0x5f, 0x72, 0x8a, 1, 5, 0x8b, 3, 0x2f, 0x38, 1, 0x81, 2, 1,
        0, 0xc6, 9, 0x90, 1, 0x80, 0x95, 1, 8, 0x83, 1, 1,
    ];
    // The child denies individual deletion. Deleting its parent checks the DF's own rule.
    let child = [
        0x82, 2, 0x41, 0x21, 0x83, 2, 0x4f, 0x71, 0x8a, 1, 5, 0x8b, 3, 0x2f, 0x38, 3, 0x80, 2, 0,
        4, 0x88, 0,
    ];
    let select_child = [0, 0xa4, 8, 12, 6, 0x7f, 0x78, 0x5f, 0x72, 0x4f, 0x71];
    let select_container = [0x81, 0x41, 0x7f, 0x78];
    let remove =
        |card: &mut Card, transaction| card.transmit(&[0x81, 0x43, 0, transaction, 2, 0x5f, 0x72]);
    assert_eq!(select(&mut card, 1, &APP), [0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x40, 0, 0]), [0x90, 0]);
    assert_eq!(card.transmit(&select_container), [0x90, 0]);
    // A PE PIN reference alone is invalid on CREATE FILE, which requires a PIN status template.
    let mut malformed = directory[..20].to_vec();
    malformed.extend([0xc6, 1, 1]);
    assert_eq!(create(&mut card, &malformed), [0x6d, 1]);
    assert_eq!(create(&mut card, &directory), [0x90, 0]);
    let mut oversized = child;
    oversized[18..20].copy_from_slice(&1025u16.to_be_bytes());
    assert_eq!(create(&mut card, &oversized), [0x6d, 4]);
    assert_eq!(create(&mut card, &child), [0x90, 0]);
    assert_eq!(card.transmit(&select_child), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xd6, 0, 0, 1, 0xbb]), [0x90, 0]);
    assert_eq!(card.transmit(&select_container), [0x90, 0]);
    assert_eq!(remove(&mut card, 1), [0x90, 0]);
    assert_eq!(card.transmit(&select_child), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xb0, 0, 0, 1]), [0xbb, 0x90, 0]);
    assert_eq!(remove(&mut card, 0), [0x90, 0]);
    assert_eq!(card.transmit(&select_child), [0x6a, 0x82]);
    assert_eq!(create(&mut card, &directory), [0x90, 0]);
    assert_eq!(card.transmit(&select_child), [0x6a, 0x82]);
    assert_eq!(create(&mut card, &child), [0x90, 0]);
    assert_eq!(card.transmit(&select_child), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xd6, 0, 0, 1, 0xcc]), [0x90, 0]);

    let slots = card.profiles()[0].image.files.len();
    card.power_on();
    assert_eq!(card.profiles()[0].image.files.len(), slots);
    card.clear_modified_files();
    card.power_on();
    assert_eq!(card.profiles()[0].image.files.len(), slots - 1);
    assert_eq!(card.transmit(&select_child), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xb0, 0, 0, 1]), [0xcc, 0x90, 0]);

    // Occupying a non-shareable DF prevents deleting the DF, but does not
    // prevent deleting a non-shareable child EF which the channel has released.
    assert_eq!(select(&mut card, 1, &APP), [0x90, 0]);
    assert_eq!(card.transmit(&select_container), [0x90, 0]);
    let mut exclusive_dir = directory;
    exclusive_dir[2] = 0x38;
    exclusive_dir[7] = 0x73;
    assert_eq!(create(&mut card, &exclusive_dir), [0x90, 0]);
    let mut exclusive_child = child;
    exclusive_child[2] = 1;
    exclusive_child[15] = 1;
    assert_eq!(create(&mut card, &exclusive_child), [0x90, 0]);
    let mut select_exclusive_child = select_child;
    select_exclusive_child[8] = 0x73;
    assert_eq!(card.transmit(&select_exclusive_child), [0x90, 0]);
    let remove_child = [0x81, 0x43, 0, 2, 2, 0x4f, 0x71];
    assert_eq!(card.transmit(&remove_child), [0x6f, 3]);
    assert_eq!(
        card.transmit(&[0, 0xa4, 8, 12, 4, 0x7f, 0x78, 0x5f, 0x73]),
        [0x90, 0]
    );
    assert_eq!(card.transmit(&remove_child), [0x90, 0]);
}

#[test]
fn toolkit_deselection_tracks_the_last_channel_of_each_session() {
    let mut card = applet_card(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/activity-events.der"
    ));
    let usim = card.profiles()[0]
        .image
        .application_aids()
        .next()
        .unwrap()
        .to_vec();
    let history = [0x81, 0x40, 0, 0, 2];
    let ok = [0x90, 0];
    assert_eq!(select(&mut card, 1, &APP), ok);
    assert_eq!(card.transmit(&[0x81, 0x41, 126, 0]), ok);
    assert_eq!(select(&mut card, 0, &usim), ok);
    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [2, 0x90, 0]);
    assert_eq!(select(&mut card, 2, &usim), ok);
    assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x3f, 0]), ok);
    assert_eq!(select(&mut card, 2, &usim), ok);
    assert_eq!(select(&mut card, 0, &[0; 5]), [0x6a, 0x82]);
    let mut terminate = vec![0, 0xa4, 4, 0x4c, usim.len() as u8];
    terminate.extend(&usim);
    assert_eq!(card.transmit(&terminate), ok);
    assert_eq!(card.transmit(&history), [0, 0, 0x90, 0]);
    assert_eq!(card.transmit(&[0, 0x70, 0x80, 2]), ok);
    assert_eq!(card.transmit(&history), [0, 126, 0x90, 0]);
    assert_eq!(
        card.transmit(&[0x81, 0x43, 0, 0, 2]),
        [0, usim.len() as u8, 0x90, 0]
    );
    assert_eq!(
        &card.transmit(&[0x81, 0x45, 0, 0, 2])[..2],
        &usim[usim.len() - 2..]
    );
    assert_eq!(select(&mut card, 0, &usim), ok);
    assert_eq!(select(&mut card, 0, &ISDR), ok);
    assert_eq!(card.transmit(&history), [126, 126, 0x90, 0]);
    card.power_on();
    assert_eq!(select(&mut card, 1, &APP), ok);
    assert_eq!(
        card.transmit(&[0x81, 0x43, 0, 0, 2]),
        [0, APP.len() as u8, 0x90, 0]
    );
    assert_eq!(
        &card.transmit(&[0x81, 0x45, 0, 0, 2])[..2],
        &APP[APP.len() - 2..]
    );
}

#[test]
fn toolkit_delivers_timer_expiration_only_to_its_registered_owner() {
    let mut card = applet_card(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/timer.der"
    ));
    let mut other = APP;
    other[6] = 2;
    let allocate = [0x80, 0x40, 0, 0, 1];
    let state = [0x80, 0x43, 0, 0, 4];
    let mut expire = [
        0x80, 0xc2, 0, 0, 14, 0xd7, 12, 0x82, 2, 0x82, 0x81, 0xa4, 1, 1, 0xa5, 3, 0, 0x21, 0x43,
    ];
    assert_eq!(card.transmit(&[0x80, 0x10, 0, 0, 1, 0x20]), [0x90, 0]);
    assert_eq!(select(&mut card, 0, &APP), [0x90, 0]);
    assert_eq!(card.transmit(&allocate), [1, 0x90, 0]);
    assert_eq!(card.transmit(&allocate), [0x6f, 11]);
    assert_eq!(select(&mut card, 0, &other), [0x90, 0]);
    for id in 2..=8 {
        assert_eq!(card.transmit(&allocate), [id, 0x90, 0]);
    }
    assert_eq!(card.transmit(&allocate), [0x6f, 11]);
    assert_eq!(card.transmit(&[0x80, 0x41, 1, 0]), [0x6f, 12]);
    assert_eq!(card.transmit(&expire), [0x90, 0]);
    assert_eq!(card.transmit(&state), [0, 0, 0, 1, 0x90, 0]);
    assert_eq!(select(&mut card, 0, &APP), [0x90, 0]);
    assert_eq!(card.transmit(&state), [1, 1, 0x43, 1, 0x90, 0]);
    assert_eq!(card.transmit(&[0x80, 0x42, 1, 0]), [0x90, 0]); // abort release
    for (index, invalid) in [
        (9, 0x83),
        (13, 0),
        (13, 9),
        (18, 0x06),
        (18, 0xf3),
        (14, 0xff),
    ] {
        let mut bad = expire;
        bad[index] = invalid;
        assert_eq!(card.transmit(&bad), [0x6a, 0x80]);
    }
    assert_eq!(card.transmit(&state), [1, 1, 0x43, 1, 0x90, 0]);
    assert_eq!(card.transmit(&[0x80, 0x41, 1, 0]), [0x90, 0]);
    assert_eq!(card.transmit(&state), [1, 1, 0x43, 0, 0x90, 0]);
    assert_eq!(select(&mut card, 0, &other), [0x90, 0]);
    assert_eq!(card.transmit(&allocate), [1, 0x90, 0]);
    expire[18] = 0x95;
    assert_eq!(card.transmit(&expire), [0x90, 0]);
    assert_eq!(card.transmit(&state), [1, 1, 0x95, 1, 0x90, 0]);
}

#[test]
fn toolkit_shareable_access_uses_live_basic_channel_selection() {
    let server = include_bytes!("../../vesta-testkit/fixtures/javacard/shareable.der");
    let client =
        include_bytes!("../../vesta-testkit/fixtures/javacard/suspended-counter-client.der");
    let profile = applet_package(&[server.as_slice(), client.as_slice()].concat());
    let image = vesta_profile::install(&profile).unwrap();
    let server = image.applets[0].aid().to_vec();
    let client = image.applets[2].aid().to_vec();
    let mut card = installed_card(image);
    let ok = [0x90, 0];
    let read = [0x81, 0x41, 0, 0, 2];
    let profile = [0x80, 0x10, 0, 0, 3, 1, 0, 1];
    let fetch = [0x80, 0x12, 0, 0, 0];
    let response = [
        0x80, 0x14, 0, 0, 12, 0x81, 3, 1, 0x21, 0, 0x82, 2, 0x82, 0x81, 0x83, 1, 0,
    ];
    assert_eq!(select(&mut card, 1, &client), ok);
    let mut setup = vec![0x81, 0x40, 0, 0, server.len() as u8];
    setup.extend(&server);
    assert_eq!(card.transmit(&setup), ok);
    assert_eq!(select(&mut card, 0, &server), ok);
    assert_eq!(card.transmit(&profile), [0x91, 15]);
    assert_eq!(card.transmit(&fetch).len(), 17);
    assert_eq!(card.transmit(&response), ok);
    assert_eq!(card.transmit(&read), [0, 1, 0x90, 0]);

    // Move the server to a supplementary channel while the client is suspended.
    // Its saved counter reference must observe the new selection on resume.
    assert_eq!(card.transmit(&profile), [0x91, 15]);
    assert_eq!(card.transmit(&fetch).len(), 17);
    assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x3f, 0]), ok);
    assert_eq!(select(&mut card, 2, &server), ok);
    assert_eq!(card.transmit(&response), ok);
    assert_eq!(card.transmit(&read), [0, 1, 0x90, 0]);

    // A new callback cannot obtain the shareable on that channel either.
    assert_eq!(card.transmit(&profile), ok);
    assert_eq!(card.transmit(&fetch), [0x69, 0x85]);
}

#[test]
fn usim_pairing_precedes_and_preserves_profile_download_applet_command() {
    let upp = applet_package(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/proactive.der"
    ));
    let mut image = vesta_profile::install(&upp).unwrap();
    let path = image
        .application_aids()
        .find(|a| vesta_profile::is_usim_aid(a))
        .and_then(|a| image.adf(a))
        .unwrap()
        .path
        .clone();
    image.contents_mut(&path, 0x6f38).unwrap()[12] |= 0x20;
    if image.entry(&path, 0x6ff1).is_none() {
        let fcp = [
            0x82, 4, 0x46, 0x21, 0, 4, 0x83, 2, 0x6f, 0xf1, 0x8a, 1, 5, 0xab, 5, 0x80, 1, 1, 0x90,
            0, 0x80, 1, 8, 0x88, 0,
        ];
        image
            .create_file(&path, &fcp, 512, |_| false, |_, _| true)
            .unwrap();
    }
    let mut card = installed_card(image);
    assert_eq!(select(&mut card, 1, &APP), [0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x41, 0, 0]), [0x90, 0]);
    assert_eq!(card.transmit(&[0x80, 0x10, 0, 0, 3, 1, 0, 1]), [0x91, 11]);
    let fetch = [0x80, 0x12, 0, 0, 0];
    let pli = card.transmit(&fetch);
    assert_eq!(&pli[5..7], &[0x26, 1]);
    let mut response = [
        0x80, 0x14, 0, 0, 12, 0x81, 3, 1, 0x26, 1, 0x82, 2, 0x82, 0x81, 0x83, 1, 0x30,
    ];
    assert_eq!(card.transmit(&response), [0x91, 15]);
    let display = card.transmit(&fetch);
    assert_eq!(&display[5..7], &[0x21, 0]);
    response[8..10].copy_from_slice(&display[5..7]);
    response[16] = 0;
    assert_eq!(card.transmit(&response), [0x90, 0]);
    assert_eq!(
        card.transmit(&[0x81, 0x40, 0, 0, 4]),
        [1, 1, b'A', 0, 0x90, 0]
    );
}

#[test]
fn reset_and_malformed_terminal_response_release_the_proactive_owner() {
    let mut card = applet_card(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/proactive.der"
    ));
    let arm = [0x81, 0x41, 0, 0];
    let state = [0x81, 0x40, 0, 0, 4];
    let profile = [0x80, 0x10, 0, 0, 3, 1, 0, 1];
    let fetch = [0x80, 0x12, 0, 0, 0];
    let mut response = [
        0x80, 0x14, 0, 0, 12, 0x81, 3, 1, 0x21, 0, 0x82, 2, 0x82, 0x81, 0x83, 1, 0,
    ];
    assert_eq!(select(&mut card, 1, &APP), [0x90, 0]);
    assert_eq!(card.transmit(&arm), [0x90, 0]);
    assert_eq!(card.transmit(&profile), [0x91, 15]);
    assert_eq!(card.transmit(&response), [0x69, 0x85]);
    assert_eq!(card.transmit(&fetch).len(), 17);
    card.reset_port();
    assert_eq!(card.transmit(&response), [0x69, 0x85]);
    assert_eq!(select(&mut card, 1, &APP), [0x90, 0]);
    assert_eq!(card.transmit(&state), [1, 0, 0, 0, 0x90, 0]);

    assert_eq!(card.transmit(&arm), [0x90, 0]);
    assert_eq!(card.transmit(&profile), [0x91, 15]);
    assert_eq!(card.transmit(&fetch).len(), 17);
    response[8] = 0x22;
    assert_eq!(card.transmit(&response), [0x6a, 0x80]);
    assert_eq!(card.transmit(&fetch), [0x69, 0x85]);
    assert_eq!(card.transmit(&state), [2, 0, 0, 0, 0x90, 0]);

    response[8] = 0x21;
    assert_eq!(card.transmit(&arm), [0x90, 0]);
    assert_eq!(card.transmit(&profile), [0x91, 15]);
    assert_eq!(card.transmit(&fetch).len(), 17);
    assert_eq!(card.transmit(&response), [0x90, 0]);
    assert_eq!(card.transmit(&state), [3, 1, b'A', 0, 0x90, 0]);
}

#[test]
fn proactive_send_waits_before_triggering_the_next_subscriber() {
    let upp = applet_package(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/proactive.der"
    ));
    let mut image = vesta_profile::install(&upp).unwrap();
    let mut peer = APP;
    peer[6] = 2;
    // Install a second instance of the same package with the same priority.
    let mut record = vec![0xa2, 43, 0x30, 41, 0x4f, 5];
    record.extend(&APP[..5]);
    record.extend([0x4f, 6]);
    record.extend(&APP[..6]);
    record.extend([0x4f, 7]);
    record.extend(peer);
    record.extend([
        0x82, 1, 0, 0xc9, 0, 0xea, 10, 0x80, 8, 0x20, 0, 0, 0, 0, 0, 0, 0,
    ]);
    image.apply_gp_record(&record, ApduTransport::T0).unwrap();
    let mut card = installed_card(image);
    for aid in [&APP, &peer] {
        assert_eq!(select(&mut card, 1, aid), [0x90, 0]);
        assert_eq!(card.transmit(&[0x81, 0x41, 0, 0]), [0x90, 0]);
    }
    let fetch = [0x80, 0x12, 0, 0, 0];
    let mut response = [
        0x80, 0x14, 0, 0, 12, 0x81, 3, 1, 0x21, 0, 0x82, 2, 0x82, 0x81, 0x83, 1, 0x10,
    ];
    assert_eq!(card.transmit(&[0x80, 0x10, 0, 0, 3, 1, 0, 1]), [0x91, 15]);
    assert_eq!(card.transmit(&fetch).len(), 17);
    assert_eq!(card.transmit(&response), [0x91, 15]);
    assert_eq!(card.transmit(&fetch).len(), 17);
    response[16] = 0;
    assert_eq!(card.transmit(&response), [0x90, 0]);
    assert_eq!(
        card.transmit(&[0x81, 0x40, 0, 0, 4]),
        [1, 1, b'Q', 0x10, 0x90, 0]
    );
    assert_eq!(select(&mut card, 1, &APP), [0x90, 0]);
    assert_eq!(
        card.transmit(&[0x81, 0x40, 0, 0, 4]),
        [1, 1, b'A', 0, 0x90, 0]
    );
}

#[test]
fn external_file_updates_follow_ef_and_immediate_df_registrations() {
    let mut card = applet_card(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/file-event.der"
    ));
    let ok = [0x90, 0];
    assert_eq!(select(&mut card, 1, &APP), ok);
    let read = [0x81, 0x46, 0, 0, 9];
    let select_mf = [0, 0xa4, 0, 12, 2, 0x3f, 0];
    let auth = [
        0, 0x20, 0, 10, 8, 0x35, 0x35, 0x35, 0x35, 0x35, 0x35, 0x35, 0x35,
    ];
    assert_eq!(card.transmit(&select_mf), ok);
    assert_eq!(card.transmit(&auth), ok);
    assert_eq!(card.transmit(&[0x81, 0x40, 0, 0, 3, 1, 0x3f, 0]), ok);
    assert_eq!(card.transmit(&[0x81, 0x42, 0x2f, 0x05]), ok);
    assert_eq!(card.transmit(&[0x81, 0x44, 0, 0]), ok);
    let select_pl = [0, 0xa4, 0, 12, 2, 0x2f, 0x05];
    assert_eq!(card.transmit(&select_pl), ok);
    let write = [0, 0xd6, 0, 1, 1, 0x65];
    assert_eq!(card.transmit(&write), ok);
    assert_eq!(
        card.transmit(&read),
        [1, 1, 0x2f, 5, 0, 1, 0, 1, 0, 0x90, 0]
    );
    assert_eq!(card.transmit(&[0x81, 0x43, 0x3f, 0]), ok);
    assert_eq!(card.transmit(&write), ok);
    assert_eq!(
        card.transmit(&[0x81, 0x41, 0, 0, 5, 1, 0x3f, 0, 0x2f, 5]),
        ok
    );
    assert_eq!(card.transmit(&write), ok);
    assert_eq!(
        card.transmit(&read),
        [2, 0, 0x2f, 5, 0, 1, 0, 1, 0, 0x90, 0]
    );
}

#[test]
fn file_list_watches_survive_missing_files_without_creating_them() {
    let pe = include_bytes!("../../vesta-testkit/fixtures/javacard/file-event.der");
    let mut card = applet_card(pe);
    let ok = [0x90, 0];
    assert_eq!(select(&mut card, 1, &APP), ok);
    let missing_ef = [0x3f, 0, 0x2f, 0xee];
    let missing_df_child = [0x3f, 0, 0x7f, 0xee, 0x6f, 1];
    let mut list = vec![0x81, 0x40, 0, 0, 11, 3];
    list.extend(missing_ef);
    list.extend(missing_df_child);
    let watches =
        |card: &Card, path: &[u8]| card.profiles()[0].image.applets[0].watches_file(&[], path);

    // A mismatched file count must not leave a partial registration.
    assert_eq!(card.transmit(&list), [0x6f, 0]);
    assert!(!watches(&card, &missing_ef));
    list[5] = 2;
    assert_eq!(card.transmit(&list), ok);
    assert!(watches(&card, &missing_ef));
    assert!(watches(&card, &missing_df_child));
    assert_eq!(
        card.transmit(&[0, 0xa4, 0, 12, 2, 0x2f, 0xee]),
        [0x6a, 0x82]
    );
    assert_eq!(card.transmit(&[0x81, 0x42, 0x2f, 0xee]), [0x6f, 0]);

    let snapshot = card.profiles()[0].image.applets[0]
        .modified_fields()
        .unwrap();
    let mut reopened = applet_card(pe);
    reopened.profiles()[0].image.applets[0]
        .restore_fields(&snapshot)
        .unwrap();
    assert_eq!(select(&mut reopened, 1, &APP), ok);
    assert!(watches(&reopened, &missing_ef));
    assert!(watches(&reopened, &missing_df_child));
    list[1] = 0x41;
    assert_eq!(reopened.transmit(&list), ok);
    assert!(!watches(&reopened, &missing_ef));
    assert!(!watches(&reopened, &missing_df_child));
}

#[test]
fn file_lists_reject_terminated_or_out_of_scope_paths_atomically() {
    let pe = include_bytes!("../../vesta-testkit/fixtures/javacard/file-event.der");
    let mut image = vesta_profile::install(&applet_package(pe)).unwrap();
    let usim = [0xa0, 0, 0, 0, 0x87, 0x10, 2, 0xff, 0x49, 0xff, 5, 0x89];
    let mut adf_child = image.adf(&usim).unwrap().path.clone();
    adf_child.extend([0x6f, 0xee]);
    image.terminate_entry(&[], Some(0x2f05)).unwrap();
    image.terminate_entry(&[0x7f, 0x10], None).unwrap();
    let mut card = installed_card(image);
    assert_eq!(select(&mut card, 1, &APP), [0x90, 0]);
    for invalid in [
        vec![0x2f, 5],                // terminated EF
        vec![0x7f, 0x10, 0x6f, 0xee], // missing child of a terminated DF
        vec![0x2f, 0xe2, 0x6f, 0xee], // an EF cannot be a parent
        vec![0xff, 0xff],             // cannot be created as a future EF
        vec![0x3f, 0xff, 0x6f, 0xee], // cannot be created as a future parent
        adf_child,                    // an internal ADF identifier cannot replace the AID
    ] {
        let mut list = vec![
            0x81,
            0x40,
            0,
            0,
            7 + invalid.len() as u8,
            2,
            0x3f,
            0,
            0x2f,
            0xee,
            0x3f,
            0,
        ];
        list.extend(invalid);
        assert_eq!(card.transmit(&list), [0x6f, 0]);
        assert!(!card.profiles()[0].image.applets[0].watches_file(&[], &[0x3f, 0, 0x2f, 0xee]));
    }
}

#[test]
fn file_event_reports_adf_sfi_and_absolute_record_number() {
    let mut card = applet_card(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/file-event.der"
    ));
    let usim = [0xa0, 0, 0, 0, 0x87, 0x10, 2, 0xff, 0x49, 0xff, 5, 0x89];
    let ok = [0x90, 0];
    assert_eq!(select(&mut card, 1, &APP), ok);
    let mut register = vec![0x81, 0x40, usim.len() as u8, 0, usim.len() as u8 + 5];
    register.extend(usim);
    register.extend([1, 0x3f, 0, 0x7f, 0xff]);
    assert_eq!(card.transmit(&register), ok);
    assert_eq!(select(&mut card, 0, &usim), ok);
    assert_eq!(
        card.transmit(&[0x80, 0x32, 0x9c, 0, 1, 0x43, 0]),
        [0, 0, 0x43, 0x43, 0x90, 0]
    );
    let read = [0x81, 0x46, 0, 0, 9];
    let increased = [1, 1, 0x6f, 0x39, 0, 1, 0, 3, 12, 0x90, 0];
    assert_eq!(card.transmit(&read), increased);
    assert_eq!(
        card.transmit(&[0x80, 0x32, 0, 0, 3, 0xff, 0xff, 0xff, 0]),
        [0x98, 0x50]
    );
    assert_eq!(card.transmit(&read), increased);

    let path = [0x7f, 0x10, 0x5f, 0x3a, 0x4f, 0x3a];
    let mut select_record = vec![0, 0xa4, 8, 12, path.len() as u8];
    select_record.extend(path);
    assert_eq!(card.transmit(&select_record), ok);
    let record = card.transmit(&[0, 0xb2, 2, 4, 28]);
    let (data, sw) = record.split_last_chunk::<2>().unwrap();
    assert_eq!(sw, &ok);
    let mut write = vec![0, 0xdc, 2, 4, data.len() as u8];
    write.extend(data);
    assert_eq!(card.transmit(&write), ok);
    assert_eq!(card.transmit(&read), increased);
    let mut register = vec![0x81, 0x40, 0, 0, 9, 1, 0x3f, 0];
    register.extend(path);
    assert_eq!(card.transmit(&register), ok);
    assert_eq!(card.transmit(&write), ok);
    assert_eq!(
        card.transmit(&read),
        [2, 1, 0x4f, 0x3a, 0, 2, 0, data.len() as u8, 0, 0x90, 0]
    );
}

#[test]
#[ignore = "requires the generated VESTA-ADMIN-FILE-VIEW UPP"]
fn retained_rfm_selection_excludes_applet_views_of_the_same_nonshareable_file() {
    let lab = std::env::var_os("VESTA_TEST_LAB").expect("run prepare-lab.py");
    let upp =
        std::fs::read(Path::new(&lab).join("smdpp-data/upp/VESTA-ADMIN-FILE-VIEW.der")).unwrap();
    let mut card = profile_card(&upp);
    let tar = [0xb0, 1, 0x20];
    let start = [0xaa, 12, 0x83, 1, 1, 0x22, 7, 0, 0xa4, 0, 12, 2, 0x2f, 0x32];
    let close = [0xaa, 3, 0x83, 1, 3];
    let app_select = [0x81, 0x43, 0x2f, 0x32];
    assert_eq!(select(&mut card, 1, &APP), [0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x40, 0, 0]), [0x90, 0]);
    assert!(card
        .execute_rfm_script(tar, &start, 32)
        .unwrap()
        .ends_with(&[0x90, 0]));
    assert_eq!(card.transmit(&app_select), [0x6f, 14]);
    assert_eq!(
        card.execute_rfm_script(tar, &close, 32).unwrap(),
        [0xab, 3, 0x80, 1, 1]
    );
    assert_eq!(card.transmit(&app_select), [0x90, 0]);
    assert!(card
        .execute_rfm_script(tar, &start, 32)
        .unwrap()
        .ends_with(&[0x69, 0x85]));
}

#[test]
fn interrupted_send_throws_in_the_original_process_call() {
    let mut card = applet_card(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/transmission.der"
    ));
    let mut aid = APP.to_vec();
    aid.push(1);
    assert_eq!(select(&mut card, 0, &aid), [0x90, 0]);
    let send = [0x80, 0x40, 0, 0, 4];
    let read = [0x80, 0x41, 0, 0, 2];
    assert_eq!(card.transmit(&send), [0x61, 3]);
    assert_eq!(card.transmit(&[0, 0xc0, 0, 0, 3]), [0x80, 0x40, 0, 0x90, 0]);
    assert_eq!(card.transmit(&read), [0, 1, 0x90, 0]);
    assert_eq!(card.transmit(&send), [0x61, 3]);
    assert_eq!(card.transmit(&read), [0, 0xaa, 0x90, 0]);
    assert_eq!(card.transmit(&send), [0x61, 3]);
    assert_eq!(card.transmit(&[0, 0xc0, 0, 0, 4]), [0x6c, 3]);
    assert_eq!(card.transmit(&read), [0, 0xac, 0x90, 0]);
    assert_eq!(card.transmit(&send), [0x61, 3]);
    assert_eq!(card.transmit(&[0, 0xc0, 0, 0, 1]), [0x80, 0x61, 2]);
    assert_eq!(card.transmit(&[0, 0xc0, 0, 0, 2]), [0x40, 0, 0x90, 0]);
    // Extended case 4 is enclosed by a final case 3 T=0 ENVELOPE.
    let envelope = [0, 0xc2, 0, 0, 10, 0x80, 0x40, 0, 0, 0, 0, 1, 0x7a, 0, 3];
    assert_eq!(card.transmit(&envelope), [0x61, 3]);
    assert_eq!(card.transmit(&read), [0, 0xaa, 0x90, 0]);
}

#[test]
fn corrected_get_response_resumes_the_applet_only_with_the_same_cla() {
    let mut card = applet_card(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/transmission.der"
    ));
    let mut aid = APP.to_vec();
    aid.push(1);
    assert_eq!(select(&mut card, 0, &aid), [0x90, 0]);
    let send = [0x80, 0x40, 0, 0, 4];
    let oversized = [0x80, 0xc0, 0, 0, 4];
    assert_eq!(card.transmit(&send), [0x61, 3]);
    assert_eq!(card.transmit(&oversized), [0x6c, 3]);
    assert!(card.basic_t0_response_pending());
    assert_eq!(
        card.transmit(&[0x80, 0xc0, 0, 0, 3]),
        [0x80, 0x40, 0, 0x90, 0]
    );
    assert!(!card.basic_t0_response_pending());

    assert_eq!(card.transmit(&send), [0x61, 3]);
    assert_eq!(card.transmit(&oversized), [0x6c, 3]);
    assert_eq!(card.transmit(&[0, 0xc0, 0, 0, 3]), [0x6f, 0]);
    assert!(!card.basic_t0_response_pending());
    // The applet saw APDUException.NO_T0_REISSUE in the original invocation.
    assert_eq!(card.transmit(&[0x80, 0x41, 0, 0, 2]), [0, 0xac, 0x90, 0]);
}

#[test]
fn t0_interruption_reaches_the_shareable_servers_handler() {
    for fixture in [
        &include_bytes!("../../vesta-testkit/fixtures/javacard/peer-transmission.der")[..],
        &include_bytes!("../../vesta-testkit/fixtures/javacard/transactional-peer-send.der")[..],
    ] {
        let mut card = applet_card(fixture);
        let mut server = APP;
        server[6] = 2;
        let mut send = vec![0x80, 0x40, 0, 0, 7];
        send.extend(server);
        for (get_response, expected) in [(true, 1), (false, 170)] {
            assert_eq!(select(&mut card, 0, &APP), [0x90, 0]);
            assert_eq!(card.transmit(&send), [0x61, 3]);
            if get_response {
                assert_eq!(card.transmit(&[0, 0xc0, 0, 0, 3]), [0x80, 0x40, 0, 0x90, 0]);
            }
            assert_eq!(select(&mut card, 0, &server), [0x90, 0]);
            assert_eq!(
                card.transmit(&[0x80, 0x41, 0, 0, 2]),
                [0, expected, 0x90, 0]
            );
        }
    }
}

#[test]
fn t0_transaction_restores_foreign_package_statics_and_instance_on_abort_and_reset() {
    let package =
        [
            &include_bytes!("../../vesta-testkit/fixtures/javacard/transactional-counter.der")[..],
            &include_bytes!(
                "../../vesta-testkit/fixtures/javacard/transactional-counter-client.der"
            )[..],
        ]
        .concat();
    let mut card = applet_card(&package);
    let mut client = APP;
    client[4] = 0x64;
    let mut send = vec![0x80, 0x40, 0, 0, 7];
    send.extend(APP);
    for event in ["commit", "interrupt", "reset"] {
        assert_eq!(select(&mut card, 0, &client), [0x90, 0]);
        assert_eq!(card.transmit(&send), [0x61, 2]);
        match event {
            "commit" => assert_eq!(card.transmit(&[0, 0xc0, 0, 0, 2]), [0, 9, 0x90, 0]),
            "reset" => {
                card.power_off();
                card.power_on();
            }
            _ => (),
        }
        assert_eq!(select(&mut card, 0, &APP), [0x90, 0]);
        assert_eq!(card.transmit(&[0x80, 0x41, 0, 0, 4]), [0, 9, 0, 1, 0x90, 0]);
    }
}

#[test]
fn profile_download_subscribers_share_the_uicc_volatile_array() {
    let mut card = applet_card(include_bytes!(
        "../../vesta-profile/tests/fixtures/volatile-callback.der"
    ));
    assert_eq!(card.transmit(&[0x80, 0x10, 0, 0, 1, 0xff]), [0x90, 0]);
    // Both instances have equal priority, so the newer one writes first.
    for (instance, expected) in [(2, 0), (1, 42)] {
        let aid = [0xf0, 0x56, 0x45, 0x07, 0xd7, 1, instance];
        assert_eq!(select(&mut card, 0, &aid), [0x90, 0]);
        assert_eq!(card.transmit(&[0x80, 0x41, 0, 0, 1]), [expected, 0x90, 0]);
    }
}

const TERMINAL_CAP: &[u8] =
    include_bytes!("../../vesta-testkit/fixtures/javacard/terminal-capability.der");

#[test]
fn rel17_suspend_util_uses_unsigned_counts_and_big_endian_seconds() {
    let mut card = applet_card(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/suspension.der"
    ));
    assert_eq!(select(&mut card, 1, &APP), [0x90, 0]);
    for (unit, count, expected) in [
        (0, 0, &[0][..]),
        (0, 255, &[255]),
        (1, 5, &[1, 44]),
        (3, 1, &[1, 0x51, 0x80]),
        (4, 255, &[0x0d, 0x21, 0xd1, 0x00]),
    ] {
        let mut reply = expected.to_vec();
        reply.extend([0x90, 0]);
        assert_eq!(card.transmit(&[0x81, 0x43, unit, count, 0]), reply);
        let mut request = vec![0x81, 0x44, 0, 0, expected.len() as u8];
        request.extend(expected);
        request.push(2);
        // secondsToTime uses the smallest unit that fits, so a day is 24 hours.
        let time = if unit == 3 { [2, 24] } else { [unit, count] };
        assert_eq!(card.transmit(&request), [time[0], time[1], 0x90, 0]);
    }
    for (seconds, op, result) in [(60, 1, 1), (59, 2, 1), (61, 3, 1), (60, 4, 0)] {
        assert_eq!(
            card.transmit(&[0x81, 0x45, seconds, op, 1]),
            [result, 0x90, 0]
        );
    }
    assert_eq!(card.transmit(&[0x81, 0x43, 5, 0, 0]), [0x6f, 1]);
    assert_eq!(card.transmit(&[0x81, 0x45, 0, 5, 1]), [0x6f, 2]);
    assert_eq!(
        card.transmit(&[0x81, 0x44, 0, 0, 4, 0x0d, 0x2f, 0, 0, 2]),
        [0x6f, 3]
    );
    assert_eq!(card.transmit(&[0x81, 0x46, 0, 0]), [0x6f, 9]);
}

#[test]
fn rel17_terminal_capability_is_port_local_and_only_valid_commands_trigger_callbacks() {
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.set_highest_port(1).unwrap();
    let image = vesta_profile::install(&applet_package(TERMINAL_CAP)).unwrap();
    card.add_profile(installed_profile(image)).unwrap();
    card.power_on();
    let read = [0x81, 0x40, 0, 0, 0];
    let event = [0x81, 0x41, 0, 0, 7];
    assert_eq!(select(&mut card, 1, &APP), [0x90, 0]);
    assert_eq!(card.transmit(&read), [0x6f, 1]);
    assert_eq!(card.transmit(&[0x81, 0x43, 0, 0]), [0x6f, 7]);
    assert_eq!(card.transmit(&[0x81, 0x44, 0, 0]), [0x6f, 9]);
    let cmd = [0x80, 0xaa, 0, 0, 7, 0xa9, 5, 0x81, 0, 0x83, 1, 7];
    assert_eq!(card.transmit(&cmd), [0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x46, 0, 0]), [0x90, 0]);
    card.select_port(1).unwrap();
    assert_eq!(card.transmit(&[0x80, 0xaa, 0, 0, 2, 0xa9, 0]), [0x90, 0]);
    card.select_port(0).unwrap();
    assert_eq!(
        card.transmit(&[0x80, 0xaa, 0, 0, 4, 0xa9, 2, 0x83, 0]),
        [0x6a, 0x80]
    );
    assert_eq!(
        card.transmit(&read),
        [0xa9, 0, 7, 0x81, 0, 0x83, 1, 7, 0x90, 0]
    );
    assert_eq!(card.transmit(&event), [0, 131, 0, 1, 7, 0, 0, 0x90, 0]);
    assert_eq!(card.transmit(&[0x80, 0xaa, 0, 0, 2, 0xa9, 0]), [0x90, 0]);
    assert_eq!(card.transmit(&read), [0xa9, 0, 2, 0x90, 0]);
    assert_eq!(card.transmit(&event), [0, 131, 0, 2, 0, 0, 0, 0x90, 0]);
    card.reset_port();
    assert_eq!(select(&mut card, 1, &APP), [0x90, 0]);
    assert_eq!(card.transmit(&read), [0x6f, 1]);
}

#[test]
fn rel17_capability_propagates_only_a_single_subscribers_reply_busy() {
    let mut card = applet_card(TERMINAL_CAP);
    assert_eq!(select(&mut card, 1, &APP), [0x90, 0]);
    let command = [0x80, 0xaa, 0, 0, 5, 0xa9, 3, 0x83, 1, 5];
    for (reason, expected) in [(0x9300u16, 0x9300u16), (0x6a82, 0x9000), (0, 0x9000)] {
        let [hi, lo] = reason.to_be_bytes();
        assert_eq!(card.transmit(&[0x81, 0x4a, hi, lo]), [0x90, 0]);
        assert_eq!(card.transmit(&command), expected.to_be_bytes());
    }
    assert_eq!(
        card.transmit(&[0x81, 0x41, 0, 0, 7]),
        [0, 131, 0, 3, 5, 0, 0, 0x90, 0]
    );
}

#[test]
fn rel17_capability_cursor_survives_a_t0_get_response() {
    let mut card = applet_card(TERMINAL_CAP);
    card.set_transport(ApduTransport::T0);
    assert_eq!(select(&mut card, 1, &APP), [0x90, 0]);
    assert_eq!(
        card.transmit(&[0x80, 0xaa, 0, 0, 7, 0xa9, 5, 0x81, 0, 0x83, 1, 7]),
        [0x90, 0]
    );
    assert_eq!(card.transmit(&[0x81, 0x49, 0x83, 0, 1, 0]), [0x61, 2]);
    assert_eq!(card.transmit(&[1, 0xc0, 0, 0, 2]), [1, 7, 0x90, 0]);
}

#[test]
fn rel17_capability_view_counts_ber_header_and_skips_multibyte_private_tags() {
    let mut card = applet_card(TERMINAL_CAP);
    assert_eq!(select(&mut card, 1, &APP), [0x90, 0]);
    for (padding, length, size) in [(117, 127, 129), (118, 128, 131), (241, 252, 255)] {
        let mut list = vec![0xdf, 0x81, 0x01, 1, 0x37, 0xc1, 1, 0x42];
        list.extend(vesta_profile::apdu::tlv(0xc2, &vec![0x55; padding]));
        assert_eq!(list.len(), length);
        let mut cmd = vec![0x80, 0xaa, 0, 0, size];
        cmd.extend(vesta_profile::apdu::tlv(0xa9, &list));
        assert_eq!(card.transmit(&cmd), [0x90, 0]);
        let mut expected = vec![0xa9, 0, size];
        expected.extend(list);
        expected.extend([0x90, 0]);
        assert_eq!(card.transmit(&[0x81, 0x40, 0, 0, 0]), expected);
        assert_eq!(card.transmit(&[0x81, 0x45, 0xc1, 1, 2]), [1, 0x42, 0x90, 0]);
    }
}

#[test]
fn rel17_negotiation_delivers_the_envelope_and_only_accepts_shorter_requests() {
    let mut card = applet_card(TERMINAL_CAP);
    assert_eq!(select(&mut card, 1, &APP), [0x90, 0]);
    let mut profile = [0u8; 38];
    profile[..5].copy_from_slice(&[0x80, 0x10, 0, 0, 33]);
    profile[7] = 0x60;
    profile[9] = 1;
    profile[37] = 4;
    assert_eq!(card.transmit(&profile), [0x91, 14]);
    assert_eq!(
        card.transmit(&[0x80, 0x12, 0, 0, 14]),
        [0xd0, 12, 0x81, 3, 1, 5, 0, 0x82, 2, 0x81, 0x82, 0x99, 1, 28, 0x90, 0]
    );
    assert_eq!(
        card.transmit(&[0x80, 0x14, 0, 0, 12, 0x81, 3, 1, 5, 0, 0x82, 2, 0x82, 0x81, 0x83, 1, 0]),
        [0x90, 0]
    );
    let mut proposal = [
        0x80, 0xc2, 0, 0, 13, 0xd6, 11, 0x99, 1, 28, 0x82, 2, 0x82, 0x81, 0x84, 2, 1, 0, 0,
    ];
    let read = [0x81, 0x41, 0, 0, 7];
    assert_eq!(card.transmit(&proposal), [0x6a, 0x80]);
    assert_eq!(card.transmit(&read), [0, 0, 0, 0, 0, 0, 0, 0x90, 0]);
    proposal[17] = 30;
    assert_eq!(card.transmit(&[0x81, 0x42, 0, 60]), [0x90, 0]);
    assert_eq!(card.transmit(&proposal), [0x90, 0]);
    assert_eq!(card.transmit(&read), [0, 36, 0, 1, 0xd6, 0, 0, 0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x42, 0, 15]), [0x90, 0]);
    assert_eq!(
        card.transmit(&proposal),
        [0x91, 1, 2, 0x84, 2, 1, 15, 0x90, 0]
    );
    assert_eq!(card.transmit(&read), [0, 36, 0, 2, 0xd6, 0, 15, 0x90, 0]);
    // The old 15-second counterproposal does not constrain a new negotiation.
    assert_eq!(card.transmit(&[0x81, 0x42, 0, 60]), [0x90, 0]);
    assert_eq!(card.transmit(&proposal), [0x90, 0]);
    assert_eq!(card.transmit(&read), [0, 36, 0, 3, 0xd6, 0, 30, 0x90, 0]);
    proposal[16..18].copy_from_slice(&[2, 25]); // 2.5 s, reported as 3 s.
    assert_eq!(card.transmit(&[0x81, 0x42, 0, 2]), [0x90, 0]);
    assert_eq!(
        card.transmit(&proposal),
        [0x91, 1, 2, 0x84, 2, 1, 2, 0x90, 0]
    );
    assert_eq!(card.transmit(&[0x81, 0x42, 0, 3]), [0x90, 0]);
    assert_eq!(card.transmit(&proposal), [0x90, 0]);
    assert_eq!(card.transmit(&read), [0, 36, 0, 5, 0xd6, 0, 3, 0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x4a, 0x93, 0]), [0x90, 0]);
    assert_eq!(card.transmit(&proposal), [0x93, 0]);
}
