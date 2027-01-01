//! ETSI TS 102 226 compact scripts on published GSMA TS.48 profiles.
mod common;
use common::card_with_usim;

struct NoBackend;
impl vesta_card::RspBackend for NoBackend {
    fn exchange(&mut self, _: &[u8]) -> Result<Vec<u8>, vesta_card::Sw> {
        unreachable!("file commands execute on card")
    }
}

impl vesta_card::SecurityDomainBackend for NoBackend {}

impl vesta_card::MessagingBackend for NoBackend {}

impl vesta_card::CsimBackend for NoBackend {}

impl vesta_card::NetworkBackend for NoBackend {}

impl vesta_card::CardBackend for NoBackend {}

#[test]
fn compact_rfm_uses_its_own_selection_and_command_boundaries() {
    let mut card = card_with_usim(|_, _| {});
    let mf = [0xb0, 1, 0x20];
    let usim = [0xb0, 1, 0x40];
    let select_iccid = [0, 0xa4, 0, 12, 2, 0x2f, 0xe2];
    let select_ust = [0, 0xa4, 0, 12, 2, 0x6f, 0x38];
    let read = [0, 0xb0, 0, 0, 0];
    let select_telecom = [0, 0xa4, 0, 12, 2, 0x7f, 0x10];
    let select_mf = [0, 0xa4, 0, 12, 0];
    let script = |parts: &[&[u8]]| parts.concat();
    assert_eq!(card.transmit(&select_iccid), [0x90, 0]);
    let expected = card.transmit(&[0, 0xb0, 0, 0, 10]);
    let write = [0, 0xd6, 0, 1, 1, 0x81];
    let fetch = [0, 0xb0, 0, 1, 1];
    assert_eq!(
        card.execute_rfm_compact(usim, &script(&[&select_ust, &write, &fetch]), 1)
            .unwrap(),
        [3, 0x90, 0, 0x81]
    );
    assert_eq!(card.transmit(&[0, 0xb0, 0, 0, 10]), expected);
    assert_eq!(
        card.execute_rfm_compact(usim, &fetch, 10).unwrap(),
        [1, 0x69, 0x86]
    );
    let clipped = card
        .execute_rfm_compact(
            mf,
            &script(&[&select_telecom, &select_mf, &select_iccid, &read]),
            2,
        )
        .unwrap();
    assert_eq!(clipped, [4, 0x62, 0xf1, expected[0], expected[1]]);
    assert_eq!(
        card.execute_rfm_compact(mf, &[0, 0xa4, 0, 4, 0], 10)
            .unwrap(),
        [1, 0x67, 0]
    );
    assert_eq!(
        card.execute_rfm_compact(usim, &script(&[&select_ust, &read, &write]), 10)
            .unwrap(),
        [2, 0x67, 0]
    );
    assert_eq!(
        card.execute_rfm_compact(
            usim,
            &script(&[&select_ust, &write, &[0, 0xee, 0, 0, 0]]),
            10
        )
        .unwrap(),
        [3, 0x6d, 0]
    );
    assert_eq!(
        card.execute_rfm_compact(mf, &[0, 0xa4, 0, 12, 2, 0x7f, 0xff], 10)
            .unwrap(),
        [1, 0x6a, 0x82]
    );
    assert_eq!(
        card.execute_rfm_compact(mf, &[1, 0xb0, 0, 0, 1], 10)
            .unwrap(),
        [1, 0x6e, 0]
    );
    assert_eq!(
        card.execute_rfm_compact(usim, &[0, 0xa4, 4, 12, 0], 10)
            .unwrap(),
        [1, 0x6a, 0x86]
    );
    let fcp = card
        .execute_rfm_compact(
            usim,
            &script(&[&[0, 0xa4, 0, 4, 2, 0x6f, 0x38], &[0, 0xc0, 0, 0, 0]]),
            512,
        )
        .unwrap();
    assert_eq!(&fcp[..4], [2, 0x90, 0, 0x62]);
}

#[test]
fn compact_rfm_respects_instance_lifecycle_and_separate_admin_rights() {
    let mf = [0xb0, 1, 0x20];
    let select = [0, 0xa4, 0, 12, 2, 0x2f, 0xe2];
    let locked = |image: &mut vesta_profile::InstalledProfile, _: &[u8]| {
        let aid = image.rfm_instances().next().unwrap().aid.to_vec();
        image.set_registry_locks([aid.as_slice()], true).unwrap();
    };
    assert_eq!(
        card_with_usim(locked).execute_rfm_compact(mf, &select, 32),
        Err(vesta_card::Sw::CONDITIONS)
    );
    let mut admin_only = card_with_usim(|image, _| {
        let rfm = image
            .provisioning
            .iter_mut()
            .find(|r| r.tag == 0xa7)
            .unwrap();
        let i = rfm.encoded_fields.len() - 4;
        assert_eq!(&rfm.encoded_fields[i - 2..], [4, 1, 0, 4, 1, 0]);
        rfm.encoded_fields[i] = 0xff;
    });
    assert_eq!(
        admin_only.execute_rfm_compact(mf, &select, 32).unwrap(),
        [1, 0x69, 0x82]
    );
    assert_eq!(
        admin_only
            .execute_rfm_compact(mf, &[0, 0xa4, 0, 12, 0], 32)
            .unwrap(),
        [1, 0x69, 0x82]
    );
    let mut wrong_pin = vec![0, 0x28, 0, 1, 8];
    wrong_pin.extend_from_slice(b"98765432");
    assert_eq!(
        admin_only.execute_rfm_compact(mf, &wrong_pin, 0).unwrap(),
        [1, 0x69, 0x82]
    );
    assert_eq!(admin_only.transmit(&[0, 0x20, 0, 1]), [0x63, 0xc3]);
    let mut ordinary_only = card_with_usim(|image, _| {
        let rfm = image
            .provisioning
            .iter_mut()
            .find(|r| r.tag == 0xa7)
            .unwrap();
        *rfm.encoded_fields.last_mut().unwrap() = 0xff;
    });
    let resize = [
        0x80, 0xd4, 0, 0, 9, 0x62, 7, 0x83, 2, 0x2f, 0xe2, 0x80, 1, 10,
    ];
    assert_eq!(
        ordinary_only.execute_rfm_compact(mf, &resize, 0).unwrap(),
        [1, 0x69, 0x82]
    );
    let resize_mf = [
        0x80, 0xd4, 0, 0, 10, 0x62, 8, 0x83, 2, 0x3f, 0, 0x81, 2, 0, 16,
    ];
    let create = [
        0, 0xe0, 0, 0, 23, 0x62, 21, 0x82, 2, 0x41, 0x21, 0x83, 2, 0x2f, 0x90, 0x8a, 1, 5, 0xab, 5,
        0x80, 1, 0x43, 0x90, 0, 0x80, 1, 2,
    ];
    let delete = [0, 0xe4, 0, 0, 2, 0x2f, 0xe2];
    for command in [&create[..], &delete, &resize_mf] {
        assert_eq!(
            ordinary_only.execute_rfm_compact(mf, command, 0).unwrap(),
            [1, 0x69, 0x82]
        );
    }
}

#[test]
fn packet_and_script_resolve_the_same_active_rfm_hierarchy() {
    const PARENT: &[u8] = b"sd001";
    const OWNER: &[u8] = b"sd002";
    const OTHER: &[u8] = b"sd003";
    const TAR: [u8; 3] = [0xbf, 0xf0, 0x01];

    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        assert!(body.len() < 128);
        [&[tag, body.len() as u8][..], body].concat()
    }
    fn pe(tag: u8, id: u8, body: &[u8]) -> Vec<u8> {
        tlv(tag, &[&[0xa0, 5, 0x80, 0, 0x81, 1, id], body].concat())
    }
    fn sd(id: u8, aid: &[u8], parent: &[u8]) -> Vec<u8> {
        let instance = [
            tlv(0x4f, b"pkg01"),
            tlv(0x4f, b"mod01"),
            tlv(0x4f, aid),
            tlv(0x4f, parent),
            tlv(0x82, &[0x80]),
            tlv(0x83, &[15]),
            tlv(0xc9, &[]),
        ]
        .concat();
        pe(0xa6, id, &tlv(0xa1, &instance))
    }
    let rfm = [
        tlv(0x4f, b"rfm01"),
        tlv(0x4f, OWNER),
        tlv(0xa0, &tlv(4, &TAR)),
        tlv(0x81, &[0x16]),
        tlv(4, &[0]),
        tlv(4, &[0xff]),
    ]
    .concat();
    let elements = [
        sd(0x70, PARENT, PARENT),
        sd(0x71, OTHER, OTHER),
        sd(0x72, OWNER, PARENT),
        pe(0xa7, 0x73, &rfm),
    ]
    .concat();
    for lock in [OTHER, PARENT, OWNER] {
        let mut card = common::card_with_usim_elements(&elements, |profile, _| {
            profile.set_registry_locks([lock], true).unwrap();
        });
        let resolved = card.profiles()[0].rfm_target(TAR).map(|(_, sd)| sd.aid);
        let expected = if lock == OTHER {
            Ok(OWNER)
        } else {
            Err(vesta_card::Sw::CONDITIONS)
        };
        assert_eq!(resolved, expected);
        let select_iccid = [0, 0xa4, 0, 12, 2, 0x2f, 0xe2];
        assert_eq!(
            card.execute_rfm_compact(TAR, &select_iccid, 0),
            expected.map(|_| vec![1, 0x90, 0]),
        );
    }
}

#[test]
fn compact_rfm_records_large_reads_and_terminated_files() {
    let mut card = card_with_usim(|image, path| {
        image
            .restore_file_sizes(&[(path.to_vec(), 0x6f38, 300)])
            .unwrap();
        image.terminate_entry(path, Some(0x6f07)).unwrap();
    });
    let usim = [0xb0, 1, 0x40];
    let read_ust = [0, 0xa4, 0, 12, 2, 0x6f, 0x38, 0, 0xb0, 0, 0, 0];
    let full = card.execute_rfm_compact(usim, &read_ust, 512).unwrap();
    assert_eq!(&full[..3], [2, 0x90, 0]);
    assert_eq!(full.len(), 303);
    let clipped = card.execute_rfm_compact(usim, &read_ust, 257).unwrap();
    assert_eq!(&clipped[..3], [2, 0x62, 0xf1]);
    assert_eq!(&clipped[3..], &full[3..260]);
    let select_imsi = [0, 0xa4, 0, 12, 2, 0x6f, 7];
    assert_eq!(
        card.execute_rfm_compact(usim, &select_imsi, 0).unwrap(),
        [1, 0x62, 0x85]
    );
    assert_eq!(
        card.execute_rfm_compact(usim, &[&select_imsi[..], &[0, 0xb0, 0, 0, 0]].concat(), 0)
            .unwrap(),
        [2, 0x69, 0]
    );
    let mf = [0xb0, 1, 0x20];
    let dir = [0, 0xa4, 0, 12, 2, 0x2f, 0];
    let record = card
        .execute_rfm_compact(mf, &[&dir[..], &[0, 0xb2, 1, 4, 0]].concat(), 512)
        .unwrap();
    assert_eq!(&record[..4], [2, 0x90, 0, 0x61]);
    assert!(record.len() > 15);
    let script = [
        &dir[..],
        &[0, 0xdc, 1, 4, (record.len() - 3) as u8],
        &record[3..],
        &[0, 0xb2, 1, 4, 0],
    ]
    .concat();
    let written = card.execute_rfm_compact(mf, &script, 512).unwrap();
    assert_eq!(&written[..3], [3, 0x90, 0]);
    assert_eq!(&written[3..], &record[3..]);
}

#[test]
fn compact_rfm_select_and_activate_deactivated_ef() {
    let mut card = card_with_usim(|image, path| image.set_active(path, 0x6f38, false).unwrap());
    let usim = [0xb0, 1, 0x40];
    let select = [0, 0xa4, 0, 12, 2, 0x6f, 0x38];
    assert_eq!(
        card.execute_rfm_compact(usim, &select, 10).unwrap(),
        [1, 0x62, 0x83]
    );
    let activate = [0, 0x44, 0, 0, 0];
    let script = [&select[..], &activate, &[0, 0xb0, 0, 0, 1]].concat();
    let result = card.execute_rfm_compact(usim, &script, 10).unwrap();
    assert_eq!(&result[..3], [3, 0x90, 0]);
}

#[test]
fn resize_addresses_the_mf_child_df_and_current_application() {
    let mut aid = Vec::new();
    let mut card = card_with_usim(|image, path| {
        aid.clone_from(&image.directory(path).unwrap().application);
    });
    let mf = [0xb0, 1, 0x20];
    let usim = [0xb0, 1, 0x40];
    let resize = |fid: u16, p1| {
        let [hi, lo] = fid.to_be_bytes();
        [
            0x80, 0xd4, p1, 0, 10, 0x62, 8, 0x83, 2, hi, lo, 0x81, 2, 0, 16,
        ]
    };
    for (fid, p1, sw) in [
        (0x3f00, 0, [0x69, 0x85]),
        (0x7f10, 0, [0x69, 0x85]),
        (0x7fff, 0, [0x6a, 0x82]),
        (0x3f00, 1, [0x6b, 0]),
        (0x7f10, 2, [0x6b, 0]),
        (0x4fde, 0, [0x6a, 0x82]),
    ] {
        let cmd = resize(fid, p1);
        assert_eq!(card.transmit(&cmd), sw);
        assert_eq!(
            card.execute_rfm_compact(mf, &cmd, 0).unwrap(),
            [1, sw[0], sw[1]]
        );
    }
    let active_adf = resize(0x7fff, 0);
    let select = [&[0, 0xa4, 4, 12, aid.len() as u8][..], &aid].concat();
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x3f, 0]), [0x90, 0]);
    assert_eq!(card.transmit(&active_adf), [0x69, 0x85]);
    assert_eq!(
        card.execute_rfm_compact(usim, &active_adf, 0).unwrap(),
        [1, 0x69, 0x85]
    );
}

#[test]
fn rfm_resize_enforces_quota_never_rules_and_channel_sharing() {
    let mut card = card_with_usim(|image, _| {
        let fields = [
            0x82, 2, 0x01, 0x21, 0x83, 2, 0x2f, 0x90, 0x8a, 1, 5,
            // RESIZE and READ are allowed, UPDATE is forbidden, including for full-domain RFM.
            0xab, 15, 0x84, 1, 0xd4, 0x90, 0, 0x80, 1, 1, 0x90, 0, 0x80, 1, 2, 0x97, 0, 0x80, 2, 0,
            0,
        ];
        image
            .create_file(&[], &fields, 128, |_| false, |_, _| false)
            .unwrap();
    });
    let mf = [0xb0, 1, 0x20];
    let resize = [
        0x80, 0xd4, 0, 0, 9, 0x62, 7, 0x83, 2, 0x2f, 0x90, 0x80, 1, 16,
    ];
    let select = [0, 0xa4, 0, 12, 2, 0x2f, 0x90];
    let write = [0, 0xd6, 0, 0, 1, 2];
    let read = [0, 0xb0, 0, 0, 0];
    assert_eq!(
        card.execute_rfm_compact(mf, &resize, 0).unwrap(),
        [1, 0x6a, 0x84]
    );
    card.free_nvm_bytes = 24;
    assert_eq!(
        card.execute_rfm_compact(mf, &resize, 0).unwrap(),
        [1, 0x90, 0]
    );
    assert_eq!(card.free_nvm_bytes, 8);
    let denied = card
        .execute_rfm_compact(mf, &[&select[..], &write].concat(), 0)
        .unwrap();
    assert_eq!(denied, [2, 0x69, 0x82]);
    let contents = card
        .execute_rfm_compact(mf, &[&select[..], &read].concat(), 32)
        .unwrap();
    assert_eq!(&contents[..3], [2, 0x90, 0]);
    assert_eq!(&contents[3..], [0xff; 16]);
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert_eq!(
        card.execute_rfm_compact(mf, &select, 0).unwrap(),
        [1, 0x69, 0x85]
    );
    assert_eq!(
        card.execute_rfm_compact(mf, &resize, 0).unwrap(),
        [1, 0x69, 0x85]
    );
}

#[test]
fn remote_file_watches_survive_restore_and_report_only_registered_updates_once() {
    const APPLET: &[u8] =
        include_bytes!("../../vesta-testkit/fixtures/javacard/remote-file-event.der");
    let mut card = common::card_with_usim_elements(APPLET, |_, _| {});
    let applet_aid = [0xf0, 0x56, 0x45, 0x53, 0x54, 1, 1];
    let select = [&[1, 0xa4, 4, 12, 7][..], &applet_aid].concat();
    assert_eq!(card.transmit(&select), [0x90, 0]);
    let usim = card.profiles()[0]
        .image
        .rfm_instances()
        .nth(1)
        .unwrap()
        .adf
        .unwrap()
        .aid
        .to_vec();
    let list = [1, 0x3f, 0, 0x7f, 0xff, 0x6f, 0x38];
    let register = |n| {
        [
            &[
                0x81,
                0x40,
                usim.len() as u8,
                n,
                (usim.len() + list.len()) as u8,
            ][..],
            &usim,
            &list,
        ]
        .concat()
    };
    assert_eq!(card.transmit(&register(0)), [0x90, 0]);
    assert_eq!(card.transmit(&register(1)), [0x90, 0]);
    let stored = card.profiles()[0]
        .image
        .applets
        .iter()
        .find(|a| a.aid() == applet_aid)
        .unwrap()
        .modified_fields()
        .unwrap();

    let mut card = common::card_with_usim_elements(APPLET, |image, _| {
        image
            .applets
            .iter()
            .find(|a| a.aid() == applet_aid)
            .unwrap()
            .restore_fields(&stored)
            .unwrap();
    });
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x41, 0, 1]), [0x90, 0]); // External watchers clear independently.
    let script = [
        0, 0xa4, 0, 12, 2, 0x6f, 0x38, 0, 0xd6, 0, 1, 1, 0, 0, 0xd6, 0, 3, 1, 0, 0, 0xa4, 0, 12, 2,
        0x3f, 0, 0, 0xa4, 0, 12, 2, 0x2f, 5, 0, 0xd6, 0, 0, 1, 0, 0, 0xff, 0, 0, 0,
    ];
    assert_eq!(
        card.execute_rfm_compact([0xb0, 1, 0x40], &script, 0)
            .unwrap(),
        [7, 0x6d, 0]
    );
    let query = [0x81, 0x42, 0, 0, 11];
    assert_eq!(
        card.transmit(&query),
        [1, 0, 1, 2, usim.len() as u8, 0, 1, 0, 1, 0, 3, 0x90, 0]
    );
    assert_eq!(card.transmit(&[0x81, 0x41, 0, 0]), [0x90, 0]);
    assert_eq!(
        card.execute_rfm_compact([0xb0, 1, 0x40], &script, 0)
            .unwrap(),
        [7, 0x6d, 0]
    );
    assert_eq!(card.transmit(&query)[..3], [0, 0, 1]);
}

#[test]
fn compact_rfm_adf_cannot_use_a_link_to_another_access_domain() {
    let mut card = card_with_usim(|_, _| {});
    let image = &card.profiles()[0].image;
    // This TS.48 ADF and DF.TELECOM reference the same EF.FDN storage.
    let root = &[0x7f, 0xc0];
    let rfm = image
        .rfm_instances()
        .find(|r| {
            r.adf
                .and_then(|binding| image.adf(binding.aid))
                .is_some_and(|d| d.path == root)
        })
        .unwrap();
    let tar: [u8; 3] = rfm.target_addresses().next().unwrap().try_into().unwrap();
    assert!(image.entry(root, 0x6f3b).is_some());
    assert_eq!(
        image.content_id(root, 0x6f3b),
        image.content_id(&[0x7f, 0x10], 0x6f3b)
    );
    assert_eq!(
        card.execute_rfm_compact(tar, &[0, 0xa4, 0, 12, 2, 0x6f, 0x3b], 0)
            .unwrap(),
        [1, 0x6a, 0x82]
    );
    let script = [0, 0xa4, 8, 12, 2, 0x2f, 0xe2, 0, 0xb0, 0, 0, 0];
    let result = card.execute_rfm_compact(tar, &script, 32).unwrap();
    assert_eq!(result[0], 2, "{result:x?}");
    assert!(result.len() > 3);
}

#[test]
fn expanded_scripts_frame_each_response_and_drop_the_context() {
    let mut card = card_with_usim(|_, _| {});
    let tar = [0xb0, 1, 0x20];
    let select = [0x22, 7, 0, 0xa4, 0, 12, 2, 0x2f, 0xe2];
    let read = [0x22, 5, 0, 0xb0, 0, 0, 1];
    assert_eq!(card.transmit(&select[2..]), [0x90, 0]);
    let reference = card.transmit(&read[2..])[0];
    let send = |card: &mut vesta_card::Card, body: &[u8], indefinite, budget| {
        let framed = if indefinite {
            [&[0xae, 0x80][..], body, &[0, 0]].concat()
        } else {
            [&[0xaa, body.len() as u8][..], body].concat()
        };
        card.execute_rfm_script(tar, &framed, budget).unwrap()
    };
    let one = [0x23, 3, reference, 0x90, 0];
    let select_mf = [0x22, 4, 0, 0xa4, 0, 12];
    let clear_selection = [&select[..], &select_mf, &read].concat();
    assert_eq!(
        send(&mut card, &clear_selection, false, 128),
        [0xab, 7, 0x80, 1, 3, 0x23, 2, 0x69, 0x86]
    );
    let body = [&select[..], &read, &read].concat();
    assert_eq!(
        send(&mut card, &body, false, 128),
        [&[0xab, 13, 0x80, 1, 3][..], &one, &one].concat()
    );
    assert_eq!(
        send(&mut card, &body, true, 128),
        [&[0xaf, 0x80, 0x23, 2, 0x90, 0][..], &one, &one, &[0, 0]].concat()
    );
    // A new standalone script starts at MF. Selection in a script is private.
    assert_eq!(
        send(&mut card, &read, false, 128),
        [0xab, 7, 0x80, 1, 1, 0x23, 2, 0x69, 0x86]
    );
    assert_eq!(card.transmit(&read[2..]), [reference, 0x90, 0]);
    // One whole R-APDU exactly fills the budget. The third command never runs.
    assert_eq!(
        send(&mut card, &body, false, 10),
        [&[0xab, 8, 0x80, 1, 2][..], &one].concat()
    );
    assert_eq!(
        send(&mut card, &body, false, 9),
        [0xab, 7, 0x80, 1, 2, 0x23, 2, 0x62, 0xf1]
    );
}

#[test]
fn expanded_scripts_return_bad_format_and_stop_at_the_failed_item() {
    let mut card = card_with_usim(|_, _| {});
    for (item, expected) in [
        (&[0, 0][..], &[0x90, 1, 1][..]),
        (&[0x22], &[0x90, 1, 3]),
        (&[0x22, 7, 0], &[0x90, 1, 2]),
        (&[0x22, 3, 0, 0, 0], &[0x90, 1, 2]),
        (
            &[0x22, 4, 0, 0xee, 0, 0, 0x22, 4, 0, 0xff, 0, 0],
            &[0x23, 2, 0x6d, 0],
        ),
        (&[0x22, 5, 0, 0xc0, 0, 0, 0], &[0x23, 2, 0x6d, 0]),
        (&[0x22, 5, 1, 0xb0, 0, 0, 1], &[0x23, 2, 0x6e, 0]),
        (&[0x83, 1, 2], &[0x83, 1, 1]),
        (&[0x83, 1, 0x10], &[0x90, 1, 2]),
    ] {
        let cmd = [&[0xaa, item.len() as u8][..], item].concat();
        let resp = [
            &[0xab, (expected.len() + 3) as u8, 0x80, 1, 1][..],
            expected,
        ]
        .concat();
        assert_eq!(
            card.execute_rfm_script([0xb0, 1, 0x20], &cmd, 128).unwrap(),
            resp
        );
    }
}

#[test]
fn expanded_zero_le_reads_more_than_256_bytes_and_capacity_includes_ber_lengths() {
    let mut card = card_with_usim(|image, path| {
        image
            .restore_file_sizes(&[(path.to_vec(), 0x6f38, 300)])
            .unwrap();
    });
    let tar = [0xb0, 1, 0x40];
    let script = [
        0xaa, 16, 0x22, 7, 0, 0xa4, 0, 12, 2, 0x6f, 0x38, 0x22, 5, 0, 0xb0, 0, 0, 0,
    ];
    let result = card.execute_rfm_script(tar, &script, 500).unwrap();
    assert_eq!(result.len(), 313);
    assert_eq!(
        &result[..11],
        [0xab, 0x82, 1, 53, 0x80, 1, 2, 0x23, 0x82, 1, 46]
    );
    assert_eq!(&result[311..], [0x90, 0]);
    for budget in 9..313 {
        let result = card.execute_rfm_script(tar, &script, budget).unwrap();
        assert!(result.len() <= budget);
        assert_eq!(&result[result.len() - 2..], [0x62, 0xf1]);
    }
    let mut commands = vec![0xaa, 0x82, 4, 0x80]; // 128 SELECTs, nine bytes each
    for _ in 0..128 {
        commands.extend_from_slice(&script[2..11]);
    }
    assert_eq!(
        card.execute_rfm_script(tar, &commands, 128).unwrap(),
        [0xab, 8, 0x80, 2, 0, 0x80, 0x23, 2, 0x90, 0]
    );
}

#[test]
fn expanded_select_delivers_fcp_inline_and_truncation_precedes_the_next_write() {
    let mut card = card_with_usim(|_, _| {});
    let tar = [0xb0, 1, 0x40];
    let select = [0, 0xa4, 0, 4, 2, 0x6f, 0x38, 0];
    let read = [0, 0xb0, 0, 0, 1];
    let write = [0, 0xd6, 0, 0, 1, 0x81];
    let wrap = |commands: &[&[u8]]| {
        let mut body = Vec::new();
        for command in commands {
            body.extend([0x22, command.len() as u8]);
            body.extend_from_slice(command);
        }
        [vec![0xaa, body.len() as u8], body].concat()
    };
    let old = card
        .execute_rfm_script(tar, &wrap(&[&select, &read]), 128)
        .unwrap();
    assert_eq!(old[7], 0x62);
    let limited = card
        .execute_rfm_script(tar, &wrap(&[&select, &write]), 10)
        .unwrap();
    assert_eq!(limited, [0xab, 8, 0x80, 1, 1, 0x23, 3, 0x62, 0x62, 0xf1]);
    assert_eq!(
        card.execute_rfm_script(tar, &wrap(&[&select, &read]), 128)
            .unwrap(),
        old
    );
}

#[test]
fn rfm_record_commands_use_private_selection_and_enforce_increase_access() {
    let create = |permit| {
        card_with_usim(|image, path| {
            let ef = image.file_by_sfi(path, 28).unwrap();
            let fid = ef.fid;
            let [hi, lo, number] = *ef.arr.as_slice() else {
                panic!("missing ARR")
            };
            let arr = u16::from_be_bytes([hi, lo]);
            let desc = &image.entry(path, arr).unwrap().descriptor;
            let size = usize::from(u16::from_be_bytes([desc[2], desc[3]]));
            let offset = (usize::from(number) - 1) * size;
            let rule = &mut image.contents_mut(path, arr).unwrap()[offset..offset + size];
            rule.fill(0xff);
            rule[..10].copy_from_slice(&[
                0x80,
                1,
                1,
                0x90,
                0,
                0x84,
                1,
                0x32,
                if permit { 0x90 } else { 0x97 },
                0,
            ]);
            image.contents_mut(path, fid).unwrap().fill(0);
        })
    };
    let tar = [0xb0, 1, 0x40];
    let increment = [0x80, 0x32, 0x9c, 0, 1, 5];
    let fetch = [0, 0xc0, 0, 0, 0];
    let read = [0, 0xb2, 1, 28 << 3 | 4, 3];
    let mut card = create(false);
    assert_eq!(
        card.execute_rfm_compact(tar, &increment, 8).unwrap(),
        [1, 0x69, 0x82]
    );
    assert_eq!(
        card.execute_rfm_compact(tar, &read, 8).unwrap(),
        [1, 0x90, 0, 0, 0, 0]
    );
    let mut card = create(true);
    assert_eq!(
        card.execute_rfm_compact(tar, &[&increment[..], &fetch].concat(), 8)
            .unwrap(),
        [2, 0x90, 0, 0, 0, 5, 5]
    );
    let search = [0, 0xa2, 1, 28 << 3 | 4, 1, 5];
    assert_eq!(
        card.execute_rfm_compact(tar, &[&search[..], &fetch].concat(), 8)
            .unwrap(),
        [2, 0x90, 0, 1]
    );
    // Both case-4 responses appear inline when Le is present in an expanded script.
    let script = [
        &[0xaa, 18, 0x22, 7][..],
        &increment,
        &[0, 0x22, 7],
        &search[..5],
        &[10, 0],
    ]
    .concat();
    assert_eq!(
        card.execute_rfm_script(tar, &script, 40).unwrap(),
        [0xab, 16, 0x80, 1, 2, 0x23, 6, 0, 0, 10, 5, 0x90, 0, 0x23, 3, 1, 0x90, 0]
    );
}

#[test]
fn expanded_rfm_object_transfers_share_storage_and_respect_terminal_reservations() {
    let mut card = card_with_usim(|image, _| {
        let fields = [
            0x82, 2, 0x79, 0x21, 0x83, 2, 0x2f, 0x90, 0x8a, 1, 5, 0xab, 5, 0x80, 1, 3, 0x90, 0,
            0x80, 1, 0, 0x88, 0, 0xa5, 6, 0x86, 1, 20, 0x84, 1, 1,
        ];
        image
            .create_file(&[], &fields, 128, |_| false, |_, _| false)
            .unwrap();
    });
    card.free_nvm_bytes = 20;
    let select = [0, 0xa4, 0, 12, 2, 0x2f, 0x90];
    let get = [0x80, 0xcb, 0, 0x80, 1, 0x81, 0];
    let first = [0x80, 0xdb, 0, 0x80, 3, 0x81, 3, 9];
    let last = [0x80, 0xdb, 0, 0, 2, 8, 7];
    let run = |card: &mut vesta_card::Card, commands: &[&[u8]]| {
        let mut script = vec![0xaa, 0];
        for cmd in commands {
            script.extend([0x22, cmd.len() as u8]);
            script.extend_from_slice(cmd);
        }
        script[1] = (script.len() - 2) as u8;
        card.execute_rfm_script([0xb0, 1, 0x20], &script, 100)
            .unwrap()
    };
    let compact = [&select[..], &first, &last, &get[..6], &[0, 0xc0, 0, 0, 0]].concat();
    assert_eq!(
        card.execute_rfm_compact([0xb0, 1, 0x20], &compact, 5)
            .unwrap(),
        [5, 0x90, 0, 0x81, 3, 9, 8, 7],
    );
    assert!(run(&mut card, &[&select, &first, &last, &get])
        .ends_with(&[0x23, 7, 0x81, 3, 9, 8, 7, 0x90, 0]));
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert_eq!(card.transmit(&get), [0x81, 3, 9, 8, 7, 0x90, 0]);
    assert!(run(&mut card, &[&select, &first]).ends_with(&[0x69, 0x85]));
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert!(run(&mut card, &[&select, &first]).ends_with(&[0x63, 0xf1]));
    assert_eq!(card.free_nvm_bytes, 20);
    assert_eq!(card.transmit(&get), [0x6a, 0x88]);

    let tar = [0xb0, 1, 0x20];
    let start = chain_segment(1, &[&select, &first]);
    assert!(card
        .execute_rfm_script(tar, &start, 100)
        .unwrap()
        .ends_with(&[0x63, 0xf1]));
    assert_eq!(card.free_nvm_bytes, 15);
    assert_eq!(card.transmit(&get), [0x69, 0x85]);
    assert_eq!(card.transmit(&first), [0x69, 0x85]);
    // A failed SELECT must leave the active SET DATA offset and reservation intact.
    let missing = [0, 0xa4, 0, 12, 2, 0x2f, 0xfe];
    let middle = chain_segment(2, &[&missing]);
    assert!(card
        .execute_rfm_script(tar, &middle, 100)
        .unwrap()
        .ends_with(&[0x6a, 0x82]));
    assert_eq!(card.free_nvm_bytes, 15);
    assert_eq!(card.transmit(&get), [0x69, 0x85]);
    let end = chain_segment(3, &[&last]);
    assert!(card
        .execute_rfm_script(tar, &end, 100)
        .unwrap()
        .ends_with(&[0x90, 0]));
    assert_eq!(card.transmit(&get), [0x81, 3, 9, 8, 7, 0x90, 0]);
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert!(card
        .execute_rfm_script(tar, &start, 100)
        .unwrap()
        .ends_with(&[0x63, 0xf1]));
    card.reset_port();
    assert_eq!(card.free_nvm_bytes, 20);
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert_eq!(card.transmit(&get), [0x6a, 0x88]);
}

#[test]
fn remote_create_and_delete_update_selection_and_quota() {
    let mut df = [
        0x82, 2, 0x78, 0x21, 0x83, 2, 0x7f, 0x79, 0x8a, 1, 5, 0xab, 5, 0x80, 1, 0x46, 0x90, 0,
        0x81, 2, 0, 0, 0xc6, 6, 0x90, 1, 0x80, 0x83, 1, 1,
    ];
    let mut card = card_with_usim(|image, _| {
        image
            .create_file(&[], &df, 0, |_| false, |_, _| true)
            .unwrap();
    });
    card.free_nvm_bytes = 2;
    let tar = [0xb0, 1, 0x20];
    let select_df = [0, 0xa4, 0, 12, 2, 0x7f, 0x79];
    let select_ef = [0, 0xa4, 0, 12, 2, 0x2f, 0x90];
    let mut create = [
        0, 0xe0, 0, 0, 23, 0x62, 21, 0x82, 2, 0x41, 0x21, 0x83, 2, 0x2f, 0x90, 0x8a, 1, 5, 0xab, 5,
        0x80, 1, 0x43, 0x90, 0, 0x80, 1, 2,
    ];
    let read = [0, 0xb0, 0, 0, 1];
    let write = [0, 0xd6, 0, 0, 1, 0x37];
    let send = |card: &mut vesta_card::Card, commands: &[&[u8]]| {
        card.execute_rfm_compact(tar, &[&select_df[..], &commands.concat()].concat(), 16)
            .unwrap()
    };
    assert_eq!(
        send(&mut card, &[&create, &write, &read]),
        [4, 0x90, 0, 0x37]
    );
    assert_eq!(card.free_nvm_bytes, 0);
    assert_eq!(send(&mut card, &[&create]), [2, 0x6a, 0x89]);
    create[14] = 0x91;
    assert_eq!(send(&mut card, &[&create]), [2, 0x6a, 0x84]);
    assert_eq!(card.transmit(&select_df), [0x90, 0]);
    assert_eq!(card.transmit(&select_ef), [0x90, 0]);
    assert_eq!(card.transmit(&read), [0x37, 0x90, 0]);
    let delete = [0, 0xe4, 0, 0, 2, 0x2f, 0x90];
    assert_eq!(send(&mut card, &[&delete]), [2, 0x90, 0]);
    assert_eq!(card.free_nvm_bytes, 2);
    assert_eq!(card.transmit(&read), [0x69, 0x86]);
    assert_eq!(send(&mut card, &[&select_ef]), [2, 0x6a, 0x82]);

    // Recreate the same FID as an exclusive EF using expanded framing.
    create[9] = 0x01;
    create[14] = 0x90;
    let mut script = vec![0xaa, 39, 0x22, 7];
    script.extend(select_df);
    script.extend([0x22, create.len() as u8]);
    script.extend(create);
    assert!(card
        .execute_rfm_script(tar, &script, 32)
        .unwrap()
        .ends_with(&[0x90, 0]));
    assert_eq!(card.transmit(&select_ef), [0x90, 0]);
    assert_eq!(send(&mut card, &[&delete]), [2, 0x69, 0x85]);
    assert_eq!(card.free_nvm_bytes, 0);
    assert_eq!(card.transmit(&select_df), [0x90, 0]);
    assert_eq!(send(&mut card, &[&delete]), [2, 0x90, 0]);

    // TS 102 222 §6.4.1 permits deletion of a shareable DF even when
    // another channel has selected an exclusive EF in its subtree.
    df[7] = 0x7a;
    let select_child = [0, 0xa4, 0, 12, 2, 0x7f, 0x7a];
    // This DF has unconditional access rules and no PIN references.
    let mut child_df = df
        .strip_suffix(&[0xc6, 6, 0x90, 1, 0x80, 0x83, 1, 1])
        .unwrap()
        .to_vec();
    child_df.extend_from_slice(&[0xc6, 2, 0x90, 0]);
    let mut create_df = vec![
        0,
        0xe0,
        0,
        0,
        (child_df.len() + 2) as u8,
        0x62,
        child_df.len() as u8,
    ];
    create_df.extend(child_df);
    assert_eq!(send(&mut card, &[&create_df, &create]), [3, 0x90, 0]);
    assert_eq!(card.transmit(&select_child), [0x90, 0]);
    assert_eq!(card.transmit(&select_ef), [0x90, 0]);
    let delete_df = [0, 0xe4, 0, 0, 2, 0x7f, 0x7a];
    assert_eq!(send(&mut card, &[&delete_df]), [2, 0x90, 0]);
    assert_eq!(card.free_nvm_bytes, 2);
    assert_eq!(card.transmit(&read), [0x69, 0x86]);
    assert_eq!(card.transmit(&select_child), [0x6a, 0x82]);

    // CREATE selects the child DF. DELETE names that DF by FID and makes
    // its parent current, where we can immediately create and read an EF.
    assert_eq!(
        send(&mut card, &[&create_df, &delete_df, &create, &write, &read]),
        [6, 0x90, 0, 0x37]
    );
    assert_eq!(card.transmit(&select_child), [0x6a, 0x82]);
}

#[test]
fn switching_ber_files_with_sfi_reuses_only_the_replaced_reservation() {
    let setup = || {
        let mut card = card_with_usim(|image, _| {
            for sfi in [26, 27] {
                let fields = [
                    0x82,
                    2,
                    0x79,
                    0x21,
                    0x83,
                    2,
                    0x2f,
                    0x90 + sfi,
                    0x8a,
                    1,
                    5,
                    0xab,
                    5,
                    0x80,
                    1,
                    3,
                    0x90,
                    0,
                    0x80,
                    1,
                    0,
                    0x88,
                    1,
                    sfi << 3,
                    0xa5,
                    6,
                    0x86,
                    1,
                    20,
                    0x84,
                    1,
                    1,
                ];
                image
                    .create_file(&[], &fields, 128, |_| false, |_, _| false)
                    .unwrap();
            }
        });
        card.free_nvm_bytes = 6;
        card
    };
    for remote in [false, true] {
        let mut card = setup();
        let mut send = |kind, command: &[u8]| {
            if remote {
                let script = chain_segment(kind, &[command]);
                let reply = card
                    .execute_rfm_script([0xb0, 1, 0x20], &script, 40)
                    .unwrap();
                reply[reply.len() - 2..].to_vec()
            } else {
                card.transmit(command)
            }
        };
        // A six-byte reservation exhausts the space. A larger replacement
        // fails while the old transfer still accepts another block.
        assert_eq!(send(1, &[0x80, 0xdb, 0, 0x9a, 3, 0x81, 4, 1]), [0x63, 0xf1]);
        assert_eq!(send(2, &[0x80, 0xdb, 0, 0x9b, 3, 0x82, 5, 2]), [0x6a, 0x84]);
        assert_eq!(send(2, &[0x80, 0xdb, 0, 0, 1, 2]), [0x63, 0xf1]);
        assert_eq!(send(2, &[0x80, 0xdb, 0, 0x9b, 3, 0x82, 4, 5]), [0x63, 0xf1]);
        assert_eq!(send(3, &[0x80, 0xdb, 0, 0, 3, 6, 7, 8]), [0x90, 0]);
        assert_eq!(card.free_nvm_bytes, 0);
    }
}

fn chain_segment(kind: u8, commands: &[&[u8]]) -> Vec<u8> {
    let mut body = vec![0x83, 1, kind];
    for command in commands {
        body.extend([0x22, u8::try_from(command.len()).unwrap()]);
        body.extend_from_slice(command);
    }
    [vec![0xaa, u8::try_from(body.len()).unwrap()], body].concat()
}

#[test]
fn volatile_chain_belongs_to_its_instance_and_releases_the_file_on_close_or_reset() {
    let mf = [0xb0, 1, 0x20];
    let usim = [0xb0, 1, 0x40];
    let select = [0, 0xa4, 0, 12, 2, 0x2f, 0xe2];
    let read = [0, 0xb0, 0, 0, 1];
    let mut card = card_with_usim(|image, _| {
        let index = image.content_id(&[], 0x2fe2).unwrap();
        image.files[index].descriptor[0] &= !0x40;
    });
    let start = chain_segment(1, &[&select]);
    let more = chain_segment(2, &[&read]);
    let end = chain_segment(3, &[&read]);
    let ok = [0xab, 7, 0x80, 1, 2, 0x23, 2, 0x90, 0];
    let missing = [0xab, 6, 0x80, 1, 1, 0x83, 1, 1];
    assert_eq!(card.execute_rfm_script(mf, &start, 32).unwrap(), ok);
    assert_eq!(card.transmit(&select), [0x69, 0x85]);
    assert_eq!(card.transmit(&[0, 0x70, 0x80, 20]), [0x6a, 0x81]);
    assert_eq!(
        card.execute_rfm_script(usim, &start, 32).unwrap(),
        [0xab, 6, 0x80, 1, 1, 0x83, 1, 3]
    );
    assert_eq!(card.execute_rfm_script(usim, &more, 32).unwrap(), missing);
    let response = card.execute_rfm_script(mf, &more, 32).unwrap();
    assert_eq!(&response[..7], &[0xab, 8, 0x80, 1, 2, 0x23, 3]);
    assert_eq!(&response[8..], &[0x90, 0]);
    assert_eq!(card.execute_rfm_script(mf, &end, 32).unwrap(), response);
    assert_eq!(card.execute_rfm_script(mf, &end, 32).unwrap(), missing);
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert_eq!(card.transmit(&read), response[7..]);

    card.reset_port();
    assert_eq!(card.execute_rfm_script(mf, &start, 32).unwrap(), ok);
    card.reset_port();
    assert_eq!(card.execute_rfm_script(mf, &more, 32).unwrap(), missing);
    assert_eq!(card.execute_rfm_script(mf, &start, 32).unwrap(), ok);
    assert_eq!(
        card.execute_rfm_compact(mf, &read, 8).unwrap(),
        [1, 0x69, 0x86]
    );
    assert_eq!(card.execute_rfm_script(mf, &more, 32).unwrap(), missing);
    assert_eq!(card.execute_rfm_script(mf, &start, 32).unwrap(), ok);
    let single = [0xaa, 7, 0x22, 5, 0, 0xb0, 0, 0, 1];
    assert!(card
        .execute_rfm_script(mf, &single, 32)
        .unwrap()
        .ends_with(&[0x69, 0x86]));
    assert_eq!(card.execute_rfm_script(mf, &more, 32).unwrap(), missing);
}

#[test]
fn remote_pin_changes_share_credentials_and_counters_but_keep_verification_private() {
    let mut card = card_with_usim(|image, _| {
        // Require PIN1 to read EF.ICCID in either SE.
        image
            .files
            .iter_mut()
            .find(|f| f.fid == 0x2fe2)
            .unwrap()
            .arr = vec![0x2f, 6, 1];
        let arr = image.contents_mut(&[], 0x2f06).unwrap();
        let rule = [0x80, 1, 1, 0xa4, 6, 0x83, 1, 1, 0x95, 1, 8];
        arr[..rule.len()].copy_from_slice(&rule);
        // Give the fixture's PIN1 unblocking key a known test value.
        let puks = &mut image
            .provisioning
            .iter_mut()
            .find(|p| p.tag == 0xa3)
            .unwrap()
            .encoded_fields;
        let key = puks
            .windows(5)
            .position(|w| w == [0x80, 1, 1, 0x81, 8])
            .unwrap()
            + 5;
        puks[key..key + 8].copy_from_slice(b"74629301");
    });
    let remote = |card: &mut vesta_card::Card, ins, data: &[u8]| {
        let mut command = vec![0, ins, 0, 1, data.len() as u8];
        command.extend(data);
        card.execute_rfm_compact([0xb0, 1, 0x20], &command, 0)
            .unwrap()
    };
    let original = [b'0', b'0', b'0', b'0', 255, 255, 255, 255];
    let new = *b"13572468";
    let read = [0, 0xb0, 0, 0, 1];
    let ok = [1, 0x90, 0];
    assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x2f, 0xe2]), [0x90, 0]);
    assert_eq!(remote(&mut card, 0x28, &original), ok);
    assert_eq!(remote(&mut card, 0x20, &original), ok);
    assert_eq!(card.transmit(&read), [0x69, 0x82]);
    assert_eq!(remote(&mut card, 0x24, &[original, new].concat()), ok);
    assert_eq!(remote(&mut card, 0x20, &original), [1, 0x63, 0xc2]);
    assert_eq!(card.transmit(&[0, 0x20, 0, 1]), [0x63, 0xc2]);
    let verify = [&[0, 0x20, 0, 1, 8][..], &new].concat();
    assert_eq!(card.transmit(&verify), [0x90, 0]);
    assert_eq!(card.transmit(&read).last_chunk(), Some(&[0x90, 0]));
    for remaining in [2, 1, 0] {
        assert_eq!(
            remote(&mut card, 0x20, &original),
            [1, 0x63, 0xc0 | remaining]
        );
    }
    assert_eq!(card.transmit(&read), [0x69, 0x82]);
    assert_eq!(remote(&mut card, 0x20, &new), [1, 0x69, 0x83]);
    assert_eq!(remote(&mut card, 0x2c, &[]), [1, 0x63, 0xca]);
    assert_eq!(
        remote(&mut card, 0x2c, &[*b"74629301", original].concat()),
        ok
    );
    assert_eq!(card.transmit(&read), [0x69, 0x82]);
    assert_eq!(remote(&mut card, 0x26, &original), ok);
    card.power_on();
    assert_eq!(remote(&mut card, 0x20, &original), [1, 0x69, 0x85]);
    assert_eq!(remote(&mut card, 0x28, &original), ok);
}

#[test]
fn remote_pin_queries_respect_instance_scope_and_apdu_case() {
    let mut card = card_with_usim(|_, _| {});
    let query = [0, 0x20, 0, 0x81, 0];
    let usim = [0xb0, 1, 0x40];
    let mf = [0xb0, 1, 0x20];
    assert_eq!(
        card.execute_rfm_compact(usim, &query, 0).unwrap(),
        [1, 0x63, 0xc3]
    );
    assert_eq!(
        card.execute_rfm_compact(mf, &query, 0).unwrap(),
        [1, 0x6a, 0x88]
    );
    // The first PIN query returns a 63Cx warning, so the second query also runs.
    assert_eq!(
        card.execute_rfm_compact(usim, &[query, query].concat(), 0)
            .unwrap(),
        [2, 0x63, 0xc3]
    );
    let warnings = [
        0xae, 0x80, 0x22, 4, 0, 0x20, 0, 0x81, 0x22, 4, 0, 0x20, 0, 0x81, 0, 0,
    ];
    assert_eq!(
        card.execute_rfm_script(usim, &warnings, 32).unwrap(),
        [0xaf, 0x80, 0x23, 2, 0x63, 0xc3, 0x23, 2, 0x63, 0xc3, 0, 0]
    );
    for (apdu, status) in [(&query[..4], [0x63, 0xc3]), (&query[..], [0x67, 0])] {
        let script = [
            &[0xaa, apdu.len() as u8 + 2, 0x22, apdu.len() as u8][..],
            apdu,
        ]
        .concat();
        assert_eq!(
            card.execute_rfm_script(usim, &script, 9)
                .unwrap()
                .last_chunk(),
            Some(&status)
        );
    }
}

#[test]
fn remote_verification_preserves_the_provisioned_file_access_domain() {
    let mut card = card_with_usim(|image, _| {
        // SE01 requires ADM1 to read EF.ICCID. This RFM has no ADM1 access bit.
        image
            .files
            .iter_mut()
            .find(|f| f.fid == 0x2fe2)
            .unwrap()
            .arr = vec![0x2f, 6, 1];
        let rule = [0x80, 1, 1, 0xa4, 6, 0x83, 1, 10, 0x95, 1, 8];
        let arr = image.contents_mut(&[], 0x2f06).unwrap();
        arr[..rule.len()].copy_from_slice(&rule);
        let rfm = image
            .provisioning
            .iter_mut()
            .find(|r| r.tag == 0xa7)
            .unwrap();
        let start = rfm.encoded_fields.len() - 6;
        assert_eq!(&rfm.encoded_fields[start..], [4, 1, 0, 4, 1, 0]);
        rfm.encoded_fields
            .splice(start..start + 3, [4, 4, 2, 0, 0, 4]);
    });
    let tar = [0xb0, 1, 0x20];
    let mut script = vec![0, 0x20, 0, 10, 8];
    script.extend([b'5'; 8]); // Published TS.48 test ADM1.
    script.extend([0, 0xa4, 0, 12, 2, 0x2f, 0xe2]);
    script.extend([0, 0xb0, 0, 0, 1]);
    assert_eq!(
        card.execute_rfm_compact(tar, &script, 1).unwrap(),
        [3, 0x69, 0x82]
    );
}

#[test]
fn persistent_chain_restores_the_record_pointer_after_power_loss() {
    let tar = [0xb0, 1, 0x20];
    let select = [0, 0xa4, 0, 12, 2, 0x2f, 0];
    let next = [0, 0xb2, 0, 2, 0];
    let mut card = card_with_usim(|_, _| {});
    let first = chain_segment(0x11, &[&select, &next]);
    let more = chain_segment(2, &[&next]);
    let last = chain_segment(3, &[&next]);
    assert!(card
        .execute_rfm_script(tar, &first, 256)
        .unwrap()
        .ends_with(&[0x90, 0]));
    let (_, checkpoint) = card.modified_rfm_chains().next().unwrap();
    let checkpoint = checkpoint.unwrap();
    card.power_off();
    card.power_on();
    let expected = card.execute_rfm_script(tar, &more, 256).unwrap();
    assert!(expected.ends_with(&[0x90, 0]));
    let mut restored = card_with_usim(|_, _| {});
    restored.power_off();
    let mut corrupt = checkpoint.context.clone();
    // The last object encodes the zero-based record number of EF.DIR.
    assert!(corrupt.ends_with(&[0x84, 1, 0]));
    *corrupt.last_mut().unwrap() = 254;
    assert_eq!(
        restored.restore_rfm_chain(checkpoint.iccid, &corrupt),
        Err(vesta_card::Sw::DATA)
    );
    restored
        .restore_rfm_chain(checkpoint.iccid, &checkpoint.context)
        .unwrap();
    restored.power_on();
    assert_eq!(
        restored.execute_rfm_script(tar, &last, 256).unwrap(),
        expected
    );
    assert!(restored.modified_rfm_chains().next().unwrap().1.is_none());
}

#[test]
fn expanded_actions_follow_terminal_capabilities_and_last_error_handler() {
    let display = [0x81, 3, 7, 0x21, 0, 0x82, 2, 0x81, 2, 0x8d, 2, 4, 65];
    let tone = [0x81, 3, 8, 0x20, 0, 0x82, 2, 0x81, 3];
    let refresh = [
        0x81, 3, 9, 1, 1, 0x82, 2, 0x81, 0x82, 0x92, 5, 1, 0x3f, 0, 0x2f, 0xe2,
    ];
    let fail = [0, 0xb0, 0, 0, 1];
    let tlv = |tag, data: &[u8]| [&[tag, data.len() as u8][..], data].concat();
    let tar = [0xb0, 1, 0x20];
    let run = |card: &mut vesta_card::Card, items: &[Vec<u8>]| {
        card.execute_rfm_script(tar, &tlv(0xaa, &items.concat()), 40)
            .unwrap()
    };
    let mut card = card_with_usim(|image, _| {
        let path = [0x7f, 0x10];
        let fid = 0x6f53;
        if image.entry(&path, fid).is_none() {
            let fcp = [
                0x82, 4, 0x42, 0x21, 0, 20, 0x83, 2, 0x6f, 0x53, 0x8a, 1, 5, 0xab, 5, 0x80, 1, 1,
                0x90, 0, 0x80, 1, 20, 0x88, 0,
            ];
            image
                .create_file(&path, &fcp, 256, |_| false, |_, _| false)
                .unwrap();
        }
        let file = image.contents_mut(&path, fid).unwrap();
        file[0] = tone.len() as u8;
        file[1..=tone.len()].copy_from_slice(&tone);
    });
    let fetch = [0x80, 0x12, 0, 0, 0];
    let confirm = |cmd: &[u8]| {
        [
            &[0x80, 0x14, 0, 0, 12][..],
            &cmd[..5],
            &[0x82, 2, 0x82, 0x81, 0x83, 1, 0],
        ]
        .concat()
    };
    run(&mut card, &[tlv(0x81, &display)]);
    assert_eq!(card.transmit(&fetch), [0x69, 0x85]);
    assert_eq!(card.transmit(&[0x80, 0x10, 0, 0, 3, 0, 0, 0x91]), [0x90, 0]);
    let reply = run(
        &mut card,
        &[
            tlv(0x81, &display),
            tlv(0x82, &display),
            tlv(0x82, &[1]),
            tlv(0x22, &fail),
        ],
    );
    assert_eq!(reply, [0xab, 7, 0x80, 1, 4, 0x23, 2, 0x69, 0x86]);
    // An unrelated script while the terminal is busy cannot replace the offered command.
    run(&mut card, &[tlv(0x81, &refresh)]);
    assert_eq!(
        card.transmit(&fetch),
        [tlv(0xd0, &display), vec![0x90, 0]].concat()
    );
    assert_eq!(card.transmit(&confirm(&display)), [0x91, 11]);
    assert_eq!(
        card.transmit(&fetch),
        [tlv(0xd0, &tone), vec![0x90, 0]].concat()
    );
    assert_eq!(card.transmit(&confirm(&tone)), [0x90, 0]);
    run(
        &mut card,
        &[tlv(0x82, &tone), tlv(0x82, &[]), tlv(0x22, &fail)],
    );
    assert_eq!(card.transmit(&fetch), [0x69, 0x85]);
    run(&mut card, &[tlv(0x81, &refresh)]);
    assert_eq!(
        card.transmit(&fetch),
        [tlv(0xd0, &refresh), vec![0x90, 0]].concat()
    );
    assert_eq!(card.transmit(&confirm(&refresh)), [0x90, 0]);
    run(&mut card, &[tlv(0x81, &display), tlv(0x81, &[1])]);
    assert_eq!(
        run(&mut card, &[tlv(0x81, &[0x81])]),
        [0xab, 6, 0x80, 1, 1, 0x81, 1, 1]
    );
    assert_eq!(
        card.transmit(&fetch),
        [tlv(0xd0, &display), vec![0x90, 0]].concat()
    );
    let mut cancel = confirm(&display);
    *cancel.last_mut().unwrap() = 0x10;
    assert_eq!(card.transmit(&cancel), [0x90, 0]);
    assert_eq!(card.transmit(&fetch), [0x69, 0x85]);
    assert_eq!(
        run(&mut card, &[tlv(0x82, &refresh)]),
        [0xab, 6, 0x80, 1, 1, 0x90, 1, 2]
    );
    assert_eq!(
        run(&mut card, &[tlv(0x81, &[127])]),
        [0xab, 6, 0x80, 1, 1, 0x90, 1, 2]
    );
}

#[test]
fn ram_queries_are_isolated_and_bounded_on_compact_and_expanded_tars() {
    let mut card = card_with_usim(|_, _| {});
    let expanded = [0xb2, 1, 0];
    let select = [0, 0xa4, 0, 12, 2, 0x2f, 0xe2];
    let read = [0, 0xb0, 0, 0, 10];
    assert_eq!(card.transmit(&select), [0x90, 0]);
    let iccid = card.transmit(&read);
    let query = [0x80, 0xca, 0, 0x66, 0];
    let data = card.execute_ota_script([0; 3], &query, 256).unwrap();
    assert_eq!(&data[..4], [1, 0x90, 0, 0x66]);
    let mut clipped = query;
    clipped[4] = 1;
    assert_eq!(
        card.execute_ota_script(expanded, &clipped, 256).unwrap(),
        [1, 0x62, 0xf1, 0x66]
    );
    let mut script = vec![0xae, 0x80, 0x22, 5];
    script.extend(query);
    script.extend([0, 0]);
    let mut result = vec![0xaf, 0x80, 0x23, (data.len() - 1) as u8];
    result.extend(&data[3..]);
    result.extend([0x90, 0, 0, 0]);
    assert_eq!(
        card.execute_ota_script(expanded, &script, 256).unwrap(),
        result
    );
    assert_ne!(
        card.execute_ota_script([0; 3], &script, 256).unwrap(),
        result
    );

    let status = [0x80, 0xf2, 0x80, 2, 5, 0x4f, 0, 0x5c, 1, 0x4f];
    let get = [0, 0xc0, 0, 0, 0];
    let pending = card.execute_ota_script(expanded, &status, 256).unwrap();
    assert_eq!(&pending[..2], [1, 0x61]);
    assert_eq!(
        card.execute_ota_script(expanded, &get, 256).unwrap(),
        [1, 0x69, 0x85]
    );
    let registry = card
        .execute_ota_script(expanded, &[&status[..], &get].concat(), 256)
        .unwrap();
    assert_eq!(&registry[..6], [2, 0x90, 0, 0xe3, 10, 0x4f]);
    assert_eq!(registry.len() - 3, usize::from(pending[2]));
    assert_eq!(card.transmit(&read), iccid);
}

#[test]
fn ram_put_key_uses_the_version_of_each_verified_packet_and_its_deferred_tail() {
    use vesta_card::{OtaOrigin, ReceiptBearer};

    #[derive(Default)]
    struct Backend {
        versions: Vec<u8>,
    }
    impl vesta_card::RspBackend for Backend {
        fn exchange(&mut self, _: &[u8]) -> vesta_card::Result<Vec<u8>> {
            unreachable!()
        }
    }

    impl vesta_card::SecurityDomainBackend for Backend {
        fn ram_put_key(
            &mut self,
            _: &[u8; 10],
            _: &vesta_profile::security_domain::SecurityDomain<'_>,
            version: u8,
            [p1, p2]: [u8; 2],
            data: &[u8],
            _: u32,
        ) -> vesta_card::Result<(Vec<u8>, u32)> {
            assert_eq!((p1, p2, data), (0, 1, &[2][..]));
            self.versions.push(version);
            Ok((vec![2], 0))
        }
    }

    impl vesta_card::MessagingBackend for Backend {}

    impl vesta_card::CsimBackend for Backend {}

    impl vesta_card::NetworkBackend for Backend {}

    impl vesta_card::CardBackend for Backend {}

    let mut card = card_with_usim(|_, _| {});
    let mut backend = Backend::default();
    let tar = [0xb2, 1, 0];
    let origin = |kvn| OtaOrigin::authenticated(tar, kvn).unwrap();
    let put = [0x80, 0xd8, 0, 1, 1, 2];
    let compact = [&put[..], &[0, 0xc0, 0, 0, 0]].concat();
    assert_eq!(
        card.execute_ota_script_with(tar, &compact, 32, &mut backend)
            .unwrap(),
        [1, 0x69, 0x82]
    );
    assert_eq!(
        card.execute_ota_script_with(origin(1), &compact, 32, &mut backend)
            .unwrap(),
        [2, 0x90, 0, 2]
    );
    // No version is inherited from the earlier packet. Each waiting tail
    // keeps its packet identity until receipt delivery or a reset.
    let tail = [0xaa, 11, 0x81, 1, 0x82, 0x22, 6, 0x80, 0xd8, 0, 1, 1, 2];
    for (version, reset) in [(2, true), (3, false)] {
        assert_eq!(
            card.execute_ota_with_receipt(
                origin(version),
                &tail,
                32,
                &mut backend,
                ReceiptBearer::Sms
            )
            .unwrap(),
            [0xab, 3, 0x80, 1, 1]
        );
        card.expect_direct_receipt(&[0x35]);
        assert!(!card.direct_receipt_delivered(&[0x9f, 1]));
        if reset {
            card.reset_port();
        }
        assert_eq!(card.direct_receipt_delivered(&[0x35, 0x90, 0]), !reset);
        card.finish_direct_receipt(&mut backend);
    }
    assert_eq!(backend.versions, [1, 3]);

    // An unacknowledged packet waits behind an unrelated PLAY TONE.
    assert_eq!(card.transmit(&[0x80, 0x10, 0, 0, 3, 0, 0, 0x10]), [0x90, 0]);
    let tone = [
        0xaa, 17, 0x82, 9, 0x81, 3, 8, 0x20, 0, 0x82, 2, 0x81, 3, 0x22, 4, 0x80, 0xfe, 0, 0,
    ];
    card.execute_ota_script(tar, &tone, 32).unwrap();
    let mut suspended = tail;
    suspended[4] = 0x81;
    card.execute_unacknowledged_ota(origin(4), &suspended, 32, &mut backend)
        .unwrap();
    assert_eq!(backend.versions, [1, 3]);
    assert_eq!(card.transmit(&[0x80, 0x12, 0, 0, 0])[5], 0x20);
    assert_eq!(
        card.transmit_with(
            &[0x80, 0x14, 0, 0, 12, 0x81, 3, 8, 0x20, 0, 0x82, 2, 0x82, 0x81, 0x83, 1, 0],
            &mut backend
        ),
        [0x90, 0]
    );
    assert_eq!(backend.versions, [1, 3, 4]);
}

#[test]
fn conflicting_ram_and_rfm_addresses_are_rejected_by_both_paths() {
    let mut card = card_with_usim(|image, _| {
        let pe = image
            .provisioning
            .iter_mut()
            .find(|pe| pe.tag == 0xa6)
            .unwrap();
        let offset = pe
            .encoded_fields
            .windows(6)
            .position(|w| w == [0xb2, 1, 0, 0, 0, 0])
            .unwrap();
        pe.encoded_fields[offset..offset + 3].copy_from_slice(&[0xb0, 1, 0x20]);
    });
    let tar = [0xb0, 1, 0x20];
    assert!(matches!(
        card.profiles()[0].rfm_target(tar),
        Err(vesta_card::Sw::CONDITIONS)
    ));
    assert_eq!(
        card.execute_ota_script(tar, &[0x80, 0xca, 0xff, 0x21, 0], 64),
        Err(vesta_card::Sw::CONDITIONS)
    );
}

#[test]
fn ram_and_rfm_cannot_resume_each_others_script_chains() {
    let mut card = card_with_usim(|_, _| {});
    let ram = [0xb2, 1, 0];
    let rfm = [0xb0, 1, 0x20];
    let start = chain_segment(1, &[]);
    let end = chain_segment(3, &[]);
    let ok = [0xab, 3, 0x80, 1, 1];
    let missing = [0xab, 6, 0x80, 1, 1, 0x83, 1, 1];
    let busy = [0xab, 6, 0x80, 1, 1, 0x83, 1, 3];
    for (owner, other) in [(ram, rfm), (rfm, ram)] {
        assert_eq!(card.execute_ota_script(owner, &start, 32).unwrap(), ok);
        assert_eq!(card.execute_ota_script(other, &end, 32).unwrap(), missing);
        assert_eq!(card.execute_ota_script(other, &start, 32).unwrap(), busy);
        assert_eq!(card.execute_ota_script(owner, &end, 32).unwrap(), ok);
        assert_eq!(card.execute_ota_script(owner, &end, 32).unwrap(), missing);
    }
    assert_eq!(card.execute_ota_script(ram, &start, 32).unwrap(), ok);
    card.reset_port();
    assert_eq!(card.execute_ota_script(ram, &end, 32).unwrap(), missing);
    assert_eq!(
        card.execute_ota_script(ram, &chain_segment(0x11, &[]), 32)
            .unwrap(),
        [0xab, 6, 0x80, 1, 1, 0x90, 1, 2]
    );
}

#[test]
fn final_early_response_marker_needs_no_deferred_transport() {
    let mut card = card_with_usim(|_, _| {});
    for tar in [[0xb0, 1, 0x20], [0xb2, 1, 0]] {
        assert_eq!(
            card.execute_ota_script(tar, &[0xaa, 3, 0x81, 1, 0x82], 32)
                .unwrap(),
            [0xab, 3, 0x80, 1, 1]
        );
        assert_eq!(
            card.execute_ota_script(tar, &[0xae, 0x80, 0x81, 1, 0x82, 0, 0], 32)
                .unwrap(),
            [0xaf, 0x80, 0, 0]
        );
    }
}

#[test]
fn ram_actions_respect_terminal_busy_and_suppress_cleared_error_handlers() {
    let mut card = card_with_usim(|_, _| {});
    let tar = [0xb2, 1, 0];
    let run = |card: &mut vesta_card::Card, items: &[u8]| {
        let body = [&[0xaa, items.len() as u8][..], items].concat();
        card.execute_ota_script(tar, &body, 40).unwrap()
    };
    let tone = [0x82, 9, 0x81, 3, 8, 0x20, 0, 0x82, 2, 0x81, 3];
    let fail = [0x22, 4, 0x80, 0xfe, 0, 0];
    let fetch = [0x80, 0x12, 0, 0, 0];
    let profile = [0x80, 0x10, 0, 0, 3, 0, 0, 0x10];
    assert_eq!(card.transmit(&profile), [0x90, 0]);
    run(&mut card, &[&tone[..], &[0x82, 0], &fail].concat());
    assert_eq!(card.transmit(&fetch), [0x69, 0x85]);
    assert_eq!(
        run(&mut card, &[&tone[..], &fail].concat()),
        [0xab, 7, 0x80, 1, 2, 0x23, 2, 0x6d, 0]
    );
    assert_eq!(
        run(&mut card, &[0x83, 1, 1, 0x81, 1, 0x81]),
        [0xab, 6, 0x80, 1, 1, 0x81, 1, 1]
    );
    assert_eq!(
        card.transmit(&fetch),
        [&[0xd0, 9][..], &tone[2..], &[0x90, 0]].concat()
    );
}

#[test]
fn ram_profile_personalization_requires_contiguous_store_blocks_and_ends_on_selection() {
    let mut card = card_with_usim(|_, _| {});
    let tar = [0; 3];
    let begin = [
        0x80, 0xe6, 0x20, 0, 22, 0, 0, 16, 0xa0, 0, 0, 5, 0x59, 0x10, 0x10, 0xff, 0xff, 0xff, 0xff,
        0x89, 0, 0, 0x0f, 0, 0, 0, 0,
    ];
    let first = [0x80, 0xe2, 0x10, 0, 4, 0xbf, 0x2a, 4, 0x92];
    let last = [0x80, 0xe2, 0x90, 1, 3, 2, b'O', b'K'];
    let run =
        |card: &mut vesta_card::Card, cmd: &[u8]| card.execute_ota_script(tar, cmd, 64).unwrap();
    let begin_and_store = [&begin[..], &first].concat();
    let mut wrong = last;
    wrong[3] = 2;
    assert_eq!(run(&mut card, &begin_and_store), [2, 0x90, 0]);
    assert_eq!(run(&mut card, &wrong), [1, 0x6a, 0x86]);
    assert_eq!(run(&mut card, &last), [1, 0x69, 0x85]);
    assert_eq!(card.profiles()[0].name.as_deref(), Some(""));
    assert_eq!(run(&mut card, &begin_and_store), [2, 0x90, 0]);
    let sd = card.profiles()[0].ota_target(tar).unwrap().domain.aid;
    let select = [&[0, 0xa4, 4, 12, sd.len() as u8][..], sd].concat();
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert_eq!(run(&mut card, &last), [1, 0x69, 0x85]);
    assert_eq!(run(&mut card, &begin_and_store), [2, 0x90, 0]);
    assert_eq!(run(&mut card, &last), [1, 0x90, 0]);
    assert_eq!(card.profiles()[0].name.as_deref(), Some("OK"));
}

#[test]
fn domain_store_commits_complete_blocks_and_preserves_other_objects() {
    let mut card = card_with_usim(|_, _| {});
    card.free_nvm_bytes = 1024;
    let aid = card.profiles()[0].ota_target([0; 3]).unwrap().domain.aid;
    let select = [&[0, 0xa4, 4, 0, aid.len() as u8][..], aid, &[0]].concat();
    let run =
        |card: &mut vesta_card::Card, cmd: &[u8]| card.execute_ota_script([0; 3], cmd, 64).unwrap();
    let first = [0x80, 0xe2, 8, 0, 6, 0, 0x70, 6, 0x42, 1, 1];
    let last = [0x80, 0xe2, 0x88, 1, 3, 0x45, 1, 2];
    // A DGI value can span commands, its header cannot.
    assert_eq!(
        run(&mut card, &[0x80, 0xe2, 8, 0, 2, 0, 0x70]),
        [1, 0x6a, 0x80]
    );
    assert_eq!(
        run(&mut card, &[0x80, 0xe2, 8, 0, 4, 0, 0x70, 0xff, 1]),
        [1, 0x6a, 0x80]
    );
    assert_eq!(run(&mut card, &first), [1, 0x90, 0]);
    assert!(card.transmit(&select).ends_with(&[0x90, 0]));
    assert_eq!(run(&mut card, &last), [1, 0x69, 0x85]);
    assert_eq!(run(&mut card, &first), [1, 0x90, 0]);
    assert_eq!(run(&mut card, &last), [1, 0x90, 0]);
    let get_provider = [0, 0xca, 0, 0x42, 0];
    let get_image = [0x80, 0xca, 0, 0x45, 0];
    assert_eq!(card.transmit(&get_provider), [1, 0x90, 0]);
    assert_eq!(card.transmit(&get_image), [0x45, 1, 2, 0x90, 0]);
    let invalid = [0x80, 0xe2, 0x90, 0, 6, 0x42, 1, 9, 0xd3, 1, 0];
    assert_eq!(run(&mut card, &invalid), [1, 0x6a, 0x80]);
    assert_eq!(card.transmit(&get_provider), [1, 0x90, 0]);
    card.free_nvm_bytes = 0;
    let larger = [0x80, 0xe2, 0x90, 0, 4, 0x42, 2, 1, 2];
    assert_eq!(run(&mut card, &larger), [1, 0x6a, 0x84]);
    assert_eq!(card.transmit(&get_provider), [1, 0x90, 0]);
    let replace = [0x80, 0xe2, 0x90, 0, 3, 0x42, 1, 3];
    assert_eq!(run(&mut card, &replace), [1, 0x90, 0]);
    assert_eq!(card.transmit(&get_provider), [3, 0x90, 0]);
    assert_eq!(card.transmit(&get_image), [0x45, 1, 2, 0x90, 0]);

    card.free_nvm_bytes = 1024;
    let recognition = [0x73, 9, 6, 7, 0x2a, 0x86, 0x48, 0x86, 0xfc, 0x6b, 1];
    let write = [&[0x80, 0xe2, 0x90, 0, 13, 0x66, 11][..], &recognition].concat();
    assert_eq!(run(&mut card, &write), [1, 0x90, 0]);
    let fci = card.transmit(&select);
    assert!(fci.ends_with(&[&recognition[..], &[0x9f, 0x65, 1, 0xff, 0x90, 0]].concat()));
}

#[test]
fn forbidden_load_lists_are_scoped_to_the_owning_and_target_domains() {
    let server = include_bytes!("../../vesta-testkit/fixtures/javacard/shareable.der");
    let sd = include_bytes!("../../vesta-testkit/fixtures/security-domain.der");
    let mut second_sd = sd.to_vec();
    // Issue a separate Profile Element and instance AID for the second target.
    assert_eq!((second_sd[9], second_sd[38]), (0x6f, 0xd0));
    second_sd[9] = 0x7d;
    second_sd[38] = 0xd1;
    let elements = [server.as_slice(), sd.as_slice(), &second_sd].concat();
    let mut card = common::card_with_usim_elements(&elements, |_, _| {});
    card.free_nvm_bytes = 1024;
    let profile = &card.profiles()[0];
    let owner = profile.ota_target([0; 3]).unwrap().domain.aid;
    let (target, second_target) = {
        let mut domains = profile.image.security_domains().skip(1);
        (domains.next().unwrap().aid, domains.next().unwrap().aid)
    };
    let file = profile.image.load_files().next().unwrap().aid;
    let list = |domain: &[u8], files: &[&[u8]]| {
        let mut fields = Vec::new();
        for id in core::iter::once(domain).chain(files.iter().copied()) {
            fields.extend([0x4f, id.len() as u8]);
            fields.extend(id);
        }
        [&[0xbe, fields.len() as u8][..], &fields].concat()
    };
    let own = list(owner, &[file]);
    let valid = list(target, &[file]);
    let absent = list(target, &[b"absent"]);
    let empty = list(target, &[]);
    let second_list = list(second_target, &[file]);
    let clear_second = list(second_target, &[]);
    let write = |card: &mut vesta_card::Card, p1, fields: &[u8]| {
        let cmd = [&[0x80, 0xe2, p1, 0, fields.len() as u8][..], fields].concat();
        card.execute_ota_script([0; 3], &cmd, 32).unwrap()
    };
    let pass = [1, 0x90, 0];
    let invalid = [1, 0x6a, 0x80];
    assert_eq!(write(&mut card, 0x90, &own), invalid);
    assert_eq!(write(&mut card, 0x90, &absent), invalid);
    let dgi = [&[0, 0x70, valid.len() as u8][..], &valid].concat();
    assert_eq!(write(&mut card, 0x88, &dgi), invalid);
    assert_eq!(write(&mut card, 0x90, &valid), pass);
    assert!(card.profiles()[0].image.has_forbidden_load_files());
    assert_eq!(write(&mut card, 0x90, &absent), invalid);
    let single_list_free = card.free_nvm_bytes;
    assert_eq!(write(&mut card, 0x90, &valid), pass);
    assert_eq!(card.free_nvm_bytes, single_list_free);
    assert_eq!(write(&mut card, 0x90, &second_list), pass);
    assert!(card.free_nvm_bytes < single_list_free);
    assert_eq!(write(&mut card, 0x90, &empty), pass);
    assert!(card.profiles()[0].image.has_forbidden_load_files());
    assert_eq!(card.free_nvm_bytes, single_list_free);
    assert_eq!(write(&mut card, 0x90, &clear_second), pass);
    assert!(!card.profiles()[0].image.has_forbidden_load_files());
    assert_eq!(card.free_nvm_bytes, 1024);
}

#[test]
fn nonvolatile_ber_write_survives_reclamation_of_an_earlier_file() {
    let tar = [0xb0, 1, 0x20];
    let select = [0, 0xa4, 0, 12, 2, 0x2f, 0x90];
    let first = [0x80, 0xdb, 0, 0x80, 3, 0x81, 3, 9];
    let last = [0x80, 0xdb, 0, 0, 2, 8, 7];
    for power_cycle in [false, true] {
        let mut card = card_with_usim(|image, _| {
            let mut fields = [
                0x82, 2, 0x79, 0x21, 0x83, 2, 0x2f, 0x89, 0x8a, 1, 5, 0xab, 5, 0x80, 1, 3, 0x90, 0,
                0x80, 1, 0, 0x88, 0, 0xa5, 6, 0x86, 1, 20, 0x84, 1, 1,
            ];
            for fid in [0x89, 0x90] {
                fields[7] = fid;
                image
                    .create_file(&[], &fields, 128, |_| false, |_, _| false)
                    .unwrap();
            }
            image.delete_file(&[], 0x2f89).unwrap();
        });
        card.free_nvm_bytes = 20;
        assert!(card
            .execute_rfm_script(tar, &chain_segment(0x11, &[&select, &first]), 64)
            .unwrap()
            .ends_with(&[0x63, 0xf1]));
        let id = |c: &vesta_card::Card| {
            c.profiles()[0]
                .image
                .file_tree()
                .content_id(&[], 0x2f90)
                .unwrap()
        };
        let before = id(&card);
        card.clear_modified_files();
        if power_cycle {
            card.power_off();
            card.power_on();
        } else {
            card.reset_port();
        }
        assert!(id(&card) < before);
        assert_eq!(card.free_nvm_bytes, 15);
        assert!(card
            .execute_rfm_script(tar, &chain_segment(3, &[&last]), 64)
            .unwrap()
            .ends_with(&[0x90, 0]));
        assert_eq!(card.transmit(&select), [0x90, 0]);
        assert_eq!(
            card.transmit(&[0x80, 0xcb, 0, 0x80, 1, 0x81, 0]),
            [0x81, 3, 9, 8, 7, 0x90, 0]
        );
    }
}

#[test]
fn profile_umpc_is_readable_but_immutable_over_es6() {
    let mut card = card_with_usim(|image, _| {
        image
            .contents_mut(&[], 0x2f08)
            .unwrap()
            .copy_from_slice(&[10, 60, 0, 0, 0]);
    });
    let tar = [0xb0, 1, 0x20];
    let select = [0, 0xa4, 0, 12, 2, 0x2f, 8];
    for command in [
        &[0, 0xd6, 0, 1, 1, 1][..],
        &[0, 4, 0, 0, 0],
        &[0, 0xe4, 0, 0, 2, 0x2f, 8],
    ] {
        let script = [select.as_slice(), command].concat();
        assert_eq!(
            card.execute_rfm_compact(tar, &script, 10).unwrap(),
            [2, 0x69, 0x82]
        );
    }
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert_eq!(
        card.transmit(&[0, 0xb0, 0, 0, 5]),
        [10, 60, 0, 0, 0, 0x90, 0]
    );
}

#[test]
fn factory_umpc_and_an_adf_file_with_the_same_fid_are_independent() {
    let mut card = card_with_usim(|image, usim| {
        image.delete_file(&[], 0x2f08).unwrap();
        let fcp = [
            0x82, 2, 0x41, 0x21, 0x83, 2, 0x2f, 8, 0x8a, 1, 5, 0xab, 5, 0x80, 1, 3, 0x90, 0, 0x80,
            1, 1, 0x88, 0,
        ];
        image
            .create_file(usim, &fcp, 1, |_| false, |_, _| false)
            .unwrap();
    });
    card.set_factory_umpc(Some([30, 10, 1, 0, 0])).unwrap();
    let select = [0, 0xa4, 0, 12, 2, 0x2f, 8];
    let script = [
        select.as_slice(),
        &[0, 0xd6, 0, 0, 1, 0x55],
        &[0, 0xb0, 0, 0, 1],
    ]
    .concat();
    assert_eq!(
        card.execute_rfm_compact([0xb0, 1, 0x40], &script, 8)
            .unwrap(),
        [3, 0x90, 0, 0x55]
    );
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert_eq!(
        card.transmit(&[0, 0xb0, 0, 0, 5]),
        [30, 10, 1, 0, 0, 0x90, 0]
    );
}

#[test]
fn interrupted_early_receipt_preserves_only_the_durable_file_context() {
    enum Delivery {
        Complete,
        Interrupt,
        WrongPacket,
        Restart,
    }
    let tar = [0xb0, 1, 0x40];
    let select_ust = [0, 0xa4, 0, 12, 2, 0x6f, 0x38];
    let read = [0, 0xb0, 0, 1, 1];
    let write = [0, 0xd6, 0, 1, 1, 0x81];
    let mut backend = NoBackend;
    for kind in [1, 0x11] {
        for delivery in [
            Delivery::Complete,
            Delivery::Interrupt,
            Delivery::WrongPacket,
            Delivery::Restart,
        ] {
            let mut card = card_with_usim(|_, _| {});
            let old = card
                .execute_rfm_compact(tar, &[select_ust.as_slice(), &read].concat(), 8)
                .unwrap();
            assert_eq!(&old[..3], &[2, 0x90, 0]);
            assert_ne!(old[3], 0x81);
            let mut script = chain_segment(kind, &[&select_ust]);
            script.extend([0x81, 1, 0x82, 0x22, write.len() as u8]);
            script.extend(write);
            script[1] = (script.len() - 2) as u8;
            assert_eq!(
                card.execute_ota_for_sms_receipt(tar, &script, 32, &mut backend)
                    .unwrap(),
                [0xab, 3, 0x80, 1, 3]
            );
            card.expect_direct_sms_receipt(&[0xbb, 0xcc]);
            assert!(!card.direct_sms_delivered(&[0xbb, 0x61, 1]));
            assert_eq!(
                card.execute_rfm_compact(tar, &read, 8),
                Err(vesta_card::Sw(0x9300))
            );
            assert_eq!(
                card.start_rfm_push(tar, 1, &[], [0; 4], Box::new(|_, _| Ok(()))),
                Err(vesta_card::Sw(0x9300))
            );
            let complete = matches!(delivery, Delivery::Complete);
            match delivery {
                Delivery::Complete => assert!(card.direct_sms_delivered(&[0xcc, 0x90, 0])),
                Delivery::Interrupt => card.interrupt_direct_sms(),
                Delivery::WrongPacket => assert!(!card.direct_sms_delivered(&[0xee, 0x90, 0])),
                Delivery::Restart => {
                    let checkpoint = card
                        .modified_rfm_chains()
                        .find_map(|(_, checkpoint)| checkpoint);
                    assert_eq!(checkpoint.is_some(), kind == 0x11);
                    card = card_with_usim(|_, _| {});
                    card.power_off();
                    if let Some(saved) = checkpoint {
                        card.restore_rfm_chain(saved.iccid, &saved.context).unwrap();
                    }
                    card.power_on();
                }
            }
            card.finish_direct_sms(&mut backend);
            let response = card
                .execute_rfm_script(tar, &chain_segment(3, &[&read]), 32)
                .unwrap();
            let value = if complete { 0x81 } else { old[3] };
            if complete || kind == 0x11 {
                assert_eq!(response, [0xab, 8, 0x80, 1, 2, 0x23, 3, value, 0x90, 0]);
            } else {
                assert_eq!(response, [0xab, 6, 0x80, 1, 1, 0x83, 1, 1]);
            }
            assert_eq!(
                card.execute_rfm_compact(tar, &[select_ust.as_slice(), &read].concat(), 8)
                    .unwrap(),
                [2, 0x90, 0, value]
            );
        }
    }
}

#[test]
fn direct_early_response_keeps_the_proactive_actions_on_both_sides_of_the_marker() {
    for tar in [[0xb2, 1, 0], [0xb0, 1, 0x20]] {
        let mut card = card_with_usim(|_, _| {});
        let mut backend = NoBackend;
        assert_eq!(card.transmit(&[0x80, 0x10, 0, 0, 3, 0, 0, 0x11]), [0x90, 0]);
        let display = [0x81, 3, 7, 0x21, 0, 0x82, 2, 0x81, 2, 0x8d, 2, 4, 65];
        let tone = [0x81, 3, 8, 0x20, 0, 0x82, 2, 0x81, 3];
        let tlv = |tag, data: &[u8]| [&[tag, data.len() as u8][..], data].concat();
        let body = [tlv(0x81, &display), tlv(0x81, &[0x82]), tlv(0x81, &tone)].concat();
        assert_eq!(
            card.execute_ota_for_sms_receipt(tar, &tlv(0xaa, &body), 64, &mut backend)
                .unwrap(),
            [0xab, 3, 0x80, 1, 2]
        );
        card.expect_direct_sms_receipt(&[0xcc]);
        assert!(card.direct_sms_delivered(&[0xcc, 0x91, 15]));
        card.finish_direct_sms(&mut backend);
        for (fields, status) in [
            (display.as_slice(), [0x91, 11]),
            (tone.as_slice(), [0x90, 0]),
        ] {
            assert_eq!(
                card.transmit(&[0x80, 0x12, 0, 0, 0]),
                [tlv(0xd0, fields), vec![0x90, 0]].concat()
            );
            let reply = [
                &[0x80, 0x14, 0, 0, 12][..],
                &fields[..5],
                &[0x82, 2, 0x82, 0x81, 0x83, 1, 0],
            ]
            .concat();
            assert_eq!(card.transmit(&reply), status);
        }
    }
}

#[test]
fn chain_errors_precede_proactive_suspension() {
    let mut card = card_with_usim(|_, _| {});
    let ram = [0xb2, 1, 0];
    let rfm = [0xb0, 1, 0x20];
    assert_eq!(card.transmit(&[0x80, 0x10, 0, 0, 3, 0, 0, 1]), [0x90, 0]);
    let display = [
        0xaa, 15, 0x81, 13, 0x81, 3, 7, 0x21, 0, 0x82, 2, 0x81, 2, 0x8d, 2, 4, 65,
    ];
    card.execute_ota_script(rfm, &display, 32).unwrap();
    card.execute_ota_script(rfm, &chain_segment(1, &[]), 32)
        .unwrap();
    for (kind, tag, error) in [(2, 0x83, 1), (3, 0x83, 1), (1, 0x83, 3), (0x11, 0x90, 2)] {
        let script = [0xaa, 9, 0x83, 1, kind, 0x81, 1, 0x81, 0x81, 1, 0x82];
        assert!(!card
            .suspend_ota_for_sms_submit(ram, &script, 32, || unreachable!())
            .unwrap());
        assert_eq!(
            card.execute_ota_script(ram, &script, 32).unwrap(),
            [0xab, 6, 0x80, 1, 1, tag, 1, error]
        );
    }
    let end = [0xaa, 6, 0x83, 1, 3, 0x81, 1, 0x81];
    assert_eq!(
        card.execute_ota_script(rfm, &end, 32).unwrap(),
        [0xab, 6, 0x80, 1, 1, 0x81, 1, 1]
    );
}

#[test]
fn proactive_session_indication_resumes_after_response_and_cancels_on_reset() {
    let tar = [0xb0, 1, 0x40];
    let select = [0, 0xa4, 0, 12, 2, 0x6f, 0x38];
    let read = [0, 0xb0, 0, 1, 1];
    let write = [0, 0xd6, 0, 1, 1, 0x81];
    let tlv = |tag, value: &[u8]| [&[tag, value.len() as u8][..], value].concat();
    let display = [0x81, 3, 7, 0x21, 0, 0x82, 2, 0x81, 2, 0x8d, 2, 4, 65];
    for (reset, chained) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut card = card_with_usim(|_, _| {});
        assert_eq!(card.transmit(&[0x80, 0x10, 0, 0, 3, 0, 0, 1]), [0x90, 0]);
        let old = card
            .execute_rfm_compact(tar, &[select.as_slice(), &read].concat(), 8)
            .unwrap();
        card.execute_ota_script(tar, &tlv(0xaa, &tlv(0x81, &display)), 32)
            .unwrap();
        let body = if chained {
            card.execute_rfm_script(tar, &chain_segment(1, &[&select]), 32)
                .unwrap();
            [tlv(0x83, &[3]), tlv(0x81, &[0x81]), tlv(0x22, &write)].concat()
        } else {
            [tlv(0x81, &[0x81]), tlv(0x22, &select), tlv(0x22, &write)].concat()
        };
        card.execute_unacknowledged_ota(tar, &tlv(0xaa, &body), 32, &mut NoBackend)
            .unwrap();
        assert_eq!(
            card.transmit(&[0x80, 0x12, 0, 0, 0]),
            [tlv(0xd0, &display), vec![0x90, 0]].concat()
        );
        assert_eq!(
            card.execute_rfm_compact(tar, &[select.as_slice(), &read].concat(), 8),
            Err(vesta_card::Sw(0x9300))
        );
        if reset {
            card.power_off();
            card.power_on();
        } else {
            assert_eq!(
                card.transmit(&[
                    0x80, 0x14, 0, 0, 12, 0x81, 3, 7, 0x21, 0, 0x82, 2, 0x82, 0x81, 0x83, 1, 0
                ]),
                [0x90, 0]
            );
        }
        let value = card
            .execute_rfm_compact(tar, &[select.as_slice(), &read].concat(), 8)
            .unwrap();
        assert_eq!(value, if reset { old } else { vec![2, 0x90, 0, 0x81] });
    }
}

#[test]
fn resize_preserves_existing_record_pointers_and_forgets_removed_records() {
    let mut card = card_with_usim(|image, _| {
        let fcp = [
            0x82, 4, 0x42, 0x21, 0, 1, 0x83, 2, 0x2f, 0x90, 0x8a, 1, 5, 0xab, 10, 0x80, 1, 3, 0x90,
            0, 0x84, 1, 0xd4, 0x90, 0, 0x80, 1, 2,
        ];
        image
            .create_file(&[], &fcp, 128, |_| false, |_, _| true)
            .unwrap();
        image.restore_content(&[], 0x2f90, vec![1, 2]).unwrap();
    });
    let mf = [0xb0, 1, 0x20];
    let select = [0, 0xa4, 0, 12, 2, 0x2f, 0x90];
    let resize = |size| {
        [
            0x80, 0xd4, 0, 0, 9, 0x62, 7, 0x83, 2, 0x2f, 0x90, 0x80, 1, size,
        ]
    };
    let next = [0, 0xb2, 0, 2, 1];
    let current = [0, 0xb2, 0, 4, 1];
    let write_next = [0, 0xdc, 0, 2, 1, 0x42];
    let ok = [0x90, 0];

    // Keep the terminal on record two and the RFM application on record one.
    assert_eq!(card.transmit(&select), ok);
    assert_eq!(card.transmit(&next), [1, 0x90, 0]);
    assert_eq!(card.transmit(&next), [2, 0x90, 0]);
    let script = [&select[..], &write_next, &resize(1), &resize(2), &current].concat();
    assert_eq!(
        card.execute_rfm_compact(mf, &script, 1).unwrap(),
        [5, 0x90, 0, 0x42]
    );
    assert_eq!(card.transmit(&current), [0x6a, 0x83]);
    assert_eq!(card.transmit(&next), [0x42, 0x90, 0]);

    // The same shrink invalidates the RFM application's own second record.
    let script = [
        &select[..],
        &write_next,
        &write_next,
        &resize(1),
        &resize(2),
        &current,
    ]
    .concat();
    assert_eq!(
        card.execute_rfm_compact(mf, &script, 1).unwrap(),
        [6, 0x6a, 0x83]
    );
    assert_eq!(card.transmit(&current), [0x42, 0x90, 0]);

    // A direct terminal RESIZE has identical record semantics.
    assert_eq!(card.transmit(&next), [0xff, 0x90, 0]);
    assert_eq!(card.transmit(&resize(1)), ok);
    assert_eq!(card.transmit(&resize(2)), ok);
    assert_eq!(card.transmit(&current), [0x6a, 0x83]);
    assert_eq!(card.transmit(&next), [0x42, 0x90, 0]);
    assert_eq!(card.transmit(&resize(1)), ok);
    assert_eq!(card.transmit(&current), [0x42, 0x90, 0]);
}

fn gfm_upp() -> Vec<u8> {
    let lab = std::env::var_os("VESTA_TEST_LAB").expect("run prepare-lab.py");
    std::fs::read(std::path::Path::new(&lab).join("smdpp-data/upp/VESTA-TERMINATION.der")).unwrap()
}

fn card_from_gfm_upp(package: &[u8]) -> vesta_card::Card {
    let image = vesta_profile::install(package).unwrap();
    let mut card = vesta_card::Card::new(vesta_card::Eid::EXAMPLE);
    card.add_profile(vesta_card::CardProfile {
        image: image.into(),
        enabled: true,
        class: 2,
        name: Some(String::new()),
        nickname: String::new(),
        provider: Some(String::new()),
        isdp_aid: vesta_card::FIRST_ISDP_AID.to_vec(),
        details: Default::default(),
    })
    .unwrap();
    card.power_on();
    card
}

#[test]
#[ignore = "requires the generated VESTA-TERMINATION UPP"]
fn gfm_alias_administration_keeps_the_logical_selection_and_checks_both_parents() {
    let upp = gfm_upp();
    let alias = [0, 0xa4, 8, 12, 2, 0x7f, 0x7b];
    let parent = [0, 0xa4, 0, 12, 2, 0x7f, 0x7b];
    let physical_child = [0, 0xa4, 8, 12, 4, 0x7f, 0x78, 0x5f, 0x70];
    let create = [
        0, 0xe0, 0, 0, 30, 0x62, 28, 0x82, 2, 0x78, 0x21, 0x83, 2, 0x5f, 0x70, 0x8a, 1, 5, 0x8b, 3,
        0x2f, 0x38, 1, 0x81, 2, 0, 0, 0xc6, 6, 0x90, 1, 0, 0x83, 1, 1,
    ];
    let delete = [0, 0xe4, 0, 0, 2, 0x5f, 0x70];
    let tar = [0xb0, 1, 0x20];
    for denied_fid in [None, Some(0x78), Some(0x7b)] {
        let mut package = upp.clone();
        if let Some(fid) = denied_fid {
            // Alter only this directory entry's referenced ARR record (2 = NEVer).
            let entry = [0x83, 2, 0x7f, fid, 0x8b, 3, 0x2f, 0x38, 1];
            let offset = package
                .windows(entry.len())
                .position(|v| v == entry)
                .unwrap();
            package[offset + entry.len() - 1] = 2;
        }
        let mut card = card_from_gfm_upp(&package);
        assert_eq!(card.transmit(&alias), [0x90, 0]);
        let script = [&alias[..], &create].concat();
        if denied_fid.is_some() {
            assert_eq!(card.transmit(&create), [0x69, 0x82]);
            assert_eq!(
                card.execute_rfm_compact(tar, &script, 0).unwrap(),
                [2, 0x69, 0x82]
            );
            assert_eq!(card.transmit(&physical_child), [0x6a, 0x82]);
            continue;
        }
        assert_eq!(card.transmit(&create), [0x90, 0]);
        assert_eq!(card.transmit(&parent), [0x90, 0]);
        assert_eq!(card.transmit(&physical_child), [0x90, 0]);
        assert_eq!(
            card.execute_rfm_compact(tar, &[&alias[..], &delete].concat(), 0)
                .unwrap(),
            [2, 0x90, 0]
        );
        assert_eq!(card.transmit(&physical_child), [0x6a, 0x82]);
        assert_eq!(
            card.execute_rfm_compact(tar, &script, 0).unwrap(),
            [2, 0x90, 0]
        );
        assert_eq!(card.transmit(&alias), [0x90, 0]);
        assert_eq!(card.transmit(&delete), [0x90, 0]);
        assert_eq!(card.transmit(&physical_child), [0x6a, 0x82]);
        // A terminal holds a non-shareable EF by its physical name while RFM
        // addresses it through the alias. Both names consume the same quota.
        let create_ef = [
            0, 0xe0, 0, 0, 23, 0x62, 21, 0x82, 2, 0x01, 0x21, 0x83, 2, 0x4f, 0x71, 0x8a, 1, 5,
            0x8b, 3, 0x2f, 0x38, 1, 0x80, 1, 4, 0x88, 0,
        ];
        let create_script = [&alias[..], &create_ef].concat();
        let delete_ef = [0, 0xe4, 0, 0, 2, 0x4f, 0x71];
        let delete_script = [&alias[..], &delete_ef].concat();
        card.free_nvm_bytes = 3;
        assert_eq!(card.transmit(&create_ef), [0x6a, 0x84]);
        assert_eq!(
            card.execute_rfm_compact(tar, &create_script, 0).unwrap(),
            [2, 0x6a, 0x84]
        );
        card.free_nvm_bytes = 4;
        assert_eq!(
            card.execute_rfm_compact(tar, &create_script, 0).unwrap(),
            [2, 0x90, 0]
        );
        assert_eq!(card.free_nvm_bytes, 0);
        assert_eq!(
            card.transmit(&[0, 0xa4, 8, 12, 4, 0x7f, 0x78, 0x4f, 0x71]),
            [0x90, 0]
        );
        assert_eq!(
            card.execute_rfm_compact(tar, &delete_script, 0).unwrap(),
            [2, 0x69, 0x85]
        );
        assert_eq!(card.transmit(&alias), [0x90, 0]);
        assert_eq!(
            card.execute_rfm_compact(tar, &delete_script, 0).unwrap(),
            [2, 0x90, 0]
        );
        assert_eq!(card.free_nvm_bytes, 4);
    }
}

#[test]
#[ignore = "requires the generated VESTA-TERMINATION UPP"]
fn deleting_a_child_through_an_alias_cancels_its_pending_rfm_update() {
    let mut upp = gfm_upp();
    let end = upp.split_off(upp.len() - 9);
    let structure = include_bytes!("../../vesta-testkit/fixtures/javacard/structure-file-view.der");
    assert!(upp.ends_with(structure));
    upp.truncate(upp.len() - structure.len());
    upp.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/remote-file-event.der"
    ));
    upp.extend(end);
    let mut card = card_from_gfm_upp(&upp);
    card.free_nvm_bytes = 4;
    let tar = [0xb0, 1, 0x20];
    let select = [1, 0xa4, 4, 12, 7, 0xf0, 0x56, 0x45, 0x53, 0x54, 1, 1];
    let register = [0x81, 0x40, 0, 0, 5, 1, 0x3f, 0, 0x7f, 0x78];
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert_eq!(card.transmit(&register), [0x90, 0]);
    let source = [0, 0xa4, 8, 12, 2, 0x7f, 0x78];
    let alias = [0, 0xa4, 8, 12, 2, 0x7f, 0x7b];
    let create = [
        0, 0xe0, 0, 0, 23, 0x62, 21, 0x82, 2, 0x41, 0x21, 0x83, 2, 0x4f, 0x71, 0x8a, 1, 5, 0x8b, 3,
        0x2f, 0x38, 1, 0x80, 1, 4, 0x88, 0,
    ];
    let update = [0, 0xd6, 0, 0, 1, 1];
    let delete = [0, 0xe4, 0, 0, 2, 0x4f, 0x71];
    let query = [0x81, 0x42, 0, 0, 11];
    let script = [&source[..], &create, &update, &alias, &delete, &create].concat();
    assert_eq!(
        card.execute_rfm_compact(tar, &script, 0).unwrap(),
        [6, 0x90, 0]
    );
    assert_eq!(card.transmit(&query)[..3], [1, 0, 0]);
    let select_ef = [0, 0xa4, 0, 12, 2, 0x4f, 0x71];
    let script = [&source[..], &select_ef, &update].concat();
    assert_eq!(
        card.execute_rfm_compact(tar, &script, 0).unwrap(),
        [3, 0x90, 0]
    );
    assert_eq!(card.transmit(&query)[..3], [1, 0, 1]);
}

#[test]
fn expanded_ram_stops_after_truncated_personalization_response() {
    let mut element =
        include_bytes!("../../vesta-testkit/fixtures/javacard/gp-personalization.der").to_vec();
    // Change the public callback's "return 1" to "return 2" after out[outOff] = state.
    let tail = [0x38, 0x04, 0x78];
    let offset = element.windows(tail.len()).position(|w| w == tail).unwrap();
    element[offset + 1] = 0x05;
    let mut card = common::card_with_usim_elements(&element, |_, _| {});
    let tar = [0xb2, 1, 0];
    let origin = vesta_card::OtaOrigin::authenticated(tar, 1).unwrap();
    let begin = [
        0x80, 0xe6, 0x20, 0, 13, 0, 0, 7, 0xf0, 0x56, 0x45, 0x53, 0xda, 1, 1, 0, 0, 0,
    ];
    let store = [0x80, 0xe2, 0x81, 0, 1, 5, 1];
    let query = [0x80, 0xca, 0, 0x66, 0];
    let response = card
        .execute_ota_script_with(
            origin,
            &chain_segment(1, &[&begin, &store, &query]),
            100,
            &mut NoBackend,
        )
        .unwrap();
    assert_eq!(&response[..7], &[0xab, 8, 0x80, 1, 3, 0x23, 3]);
    assert_eq!(&response[8..], &[0x62, 0xf1]);
}

#[test]
fn expanded_ram_chain_drops_unrelated_content_command_fragments() {
    let mut card = card_with_usim(|_, _| {});
    let tar = [0xb2, 1, 0];
    let fragment = [0x80, 0xe4, 0x80, 0, 1, 0x4f, 0];
    let first = card
        .execute_ota_script(tar, &chain_segment(1, &[&fragment]), 64)
        .unwrap();
    assert!(first.ends_with(&[0x90, 0]), "{first:02x?}");
    let query = [0x80, 0xca, 0, 0x66, 0];
    let last = card
        .execute_ota_script(tar, &chain_segment(3, &[&query]), 256)
        .unwrap();
    assert!(last.ends_with(&[0x90, 0]), "{last:02x?}");
}

#[test]
fn expanded_ram_pagination_does_not_cross_script_boundaries() {
    let mut elements = Vec::new();
    for id in 100..120 {
        let fields = [
            0xa0, 5, 0x80, 0, 0x81, 1, id, 0xa1, 32, 0x4f, 6, 0xf0, 1, 2, 3, 4, 0xe0, 0x4f, 6,
            0xf0, 1, 2, 3, 4, 0xe1, 0x4f, 6, 0xf0, 1, 2, 3, 4, id, 0x82, 1, 0x80, 0x83, 1, 15,
            0xc9, 0,
        ];
        elements.extend([0xa6, fields.len() as u8]);
        elements.extend(fields);
    }
    let mut card = common::card_with_usim_elements(&elements, |_, _| {});
    let tar = [0xb2, 1, 0];
    let first = [0x80, 0xf2, 0x40, 2, 2, 0x4f, 0, 0];
    let mut next = first;
    next[3] = 3;
    let page = card
        .execute_ota_script(tar, &chain_segment(1, &[&first]), 1024)
        .unwrap();
    assert!(page.ends_with(&[0x63, 0x10]), "{page:02x?}");
    let page = card
        .execute_ota_script(tar, &chain_segment(3, &[&next]), 1024)
        .unwrap();
    assert!(page.ends_with(&[0x6a, 0x88]), "{page:02x?}");
    // Compact GET STATUS retains its GP cursor across command sessions.
    let get_response = [0, 0xc0, 0, 0, 0];
    for cmd in [first, next] {
        let compact = [&cmd[..7], &get_response].concat();
        let reply = card.execute_ota_script([0; 3], &compact, 1024).unwrap();
        assert!(
            matches!(&reply[1..3], [0x63, 0x10] | [0x90, 0]),
            "{reply:02x?}"
        );
    }
}
