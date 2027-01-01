use super::*;

fn profile(id: u16, class: u8, port: Option<u8>) -> CardProfile {
    let mut image = vesta_profile::install(include_bytes!(
        "../../../vesta-testkit/fixtures/tca/8.2.3.33-v3.der"
    ))
    .unwrap();
    image.iccid[8..].copy_from_slice(&id.to_be_bytes());
    CardProfile {
        image: image.into(),
        details: ProfileDetails {
            esim_port: port.unwrap_or(0),
            ..Default::default()
        },
        isdp_aid: isdp_aid(FIRST_ISDP_SLOT + id).unwrap().to_vec(),
        name: Some(String::new()),
        provider: Some(String::new()),
        nickname: String::new(),
        class,
        enabled: port.is_some(),
    }
}

#[test]
fn indexes_follow_port_switch_deletion_and_memory_reset() {
    let mut card = Card::new(Eid::EXAMPLE);
    card.set_highest_port(31).unwrap();
    card.add_profile(profile(1, 2, None)).unwrap();
    card.add_profile(profile(2, 2, Some(31))).unwrap();
    card.add_profile(profile(3, 0, None)).unwrap();
    card.add_profile(profile(4, 2, Some(0))).unwrap();
    let ids: Vec<_> = card
        .profiles()
        .iter()
        .map(CardProfile::wire_iccid)
        .collect();
    assert_eq!(card.add_profile(profile(5, 2, Some(31))), Err(Sw::DATA));
    let mut duplicate = profile(1, 2, None);
    duplicate.isdp_aid = FIRST_ISDP_AID.to_vec();
    assert_eq!(card.add_profile(duplicate), Err(Sw::DATA));
    let mut duplicate = profile(5, 2, None);
    duplicate.isdp_aid = card.profiles()[2].isdp_aid.clone();
    assert_eq!(card.add_profile(duplicate), Err(Sw::DATA));

    card.select_port(31).unwrap();
    card.switch_profile(2, true);
    assert_eq!(card.active_profile().unwrap().wire_iccid(), ids[2]);
    card.remove_profile(0);
    assert!(card.profile_by_iccid(&ids[0]).is_none());
    assert_eq!(card.profiles.active_index(31), Some(1));
    assert_eq!(card.apply_memory_reset(0x40), 0);
    assert_eq!(card.active_profile().unwrap().wire_iccid(), ids[1]);
    assert_eq!(card.profile_on_port(0).unwrap().wire_iccid(), ids[3]);
    assert!(card.profile_on_port(32).is_none());
    assert!(card.profile_by_iccid(&ids[2]).is_none());
    for (index, profile) in card.profiles().iter().enumerate() {
        assert_eq!(card.profiles.by_aid(&profile.isdp_aid), Some(index));
        assert_eq!(card.profiles.by_iccid(&profile.wire_iccid()), Some(index));
        assert_eq!(card.profiles.pins(index).iccid, profile.wire_iccid());
    }
}

#[test]
fn switching_releases_only_the_displaced_profiles_ber_reservation() {
    let mut card = Card::new(Eid::EXAMPLE);
    card.set_highest_port(1).unwrap();
    for port in [0, 1] {
        let mut entry = profile(u16::from(port), 2, Some(port));
        let fields = [
            0x82, 2, 0x79, 0x21, 0x83, 2, 0x2f, 0x90, 0x8a, 1, 5, 0xab, 5, 0x80, 1, 3, 0x90, 0,
            0x80, 1, 0, 0x88, 0, 0xa5, 6, 0x86, 1, 20, 0x84, 1, 1,
        ];
        entry
            .image
            .create_file(&[], &fields, 128, |_| false, |_, _| false)
            .unwrap();
        card.add_profile(entry).unwrap();
    }
    card.add_profile(profile(2, 2, None)).unwrap();
    card.free_nvm_bytes = 20;
    card.power_on();
    for port in [0, 1] {
        card.select_port(port).unwrap();
        assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x2f, 0x90]), [0x90, 0]);
        assert_eq!(
            card.transmit(&[0x80, 0xdb, 0, 0x80, 3, 0x81, 3, 9]),
            [0x63, 0xf1]
        );
    }
    assert_eq!(card.free_nvm_bytes, 10);
    card.switch_profile(2, true);
    assert_eq!(card.free_nvm_bytes, 15);
    assert_eq!(card.profiles[1].details.size, 0);
    card.select_port(0).unwrap();
    assert_eq!(card.transmit(&[0x80, 0xdb, 0, 0, 2, 8, 7]), [0x90, 0]);
    assert_eq!(card.free_nvm_bytes, 15);
}

#[test]
fn compaction_keeps_only_touched_survivors() {
    let mut card = Card::new(Eid::EXAMPLE);
    for (id, class) in [(1, 2), (2, 0), (3, 2), (4, 0), (5, 0)] {
        card.add_profile(profile(id, class, (id == 2).then_some(0)))
            .unwrap();
    }
    let ids: Vec<_> = card
        .profiles()
        .iter()
        .map(CardProfile::wire_iccid)
        .collect();
    card.clear_modified_files();
    card.profiles[4].nickname = "updated".into();
    card.remove_profile(0);
    assert!(card.profiles.has_operational());
    assert_eq!(card.apply_memory_reset(0x80), 0);
    assert!(!card.profiles.has_operational());
    assert_eq!(card.removed_profiles(), [ids[0], ids[2]]);
    assert_eq!(
        card.touched_profiles()
            .map(CardProfile::wire_iccid)
            .collect::<Vec<_>>(),
        [ids[1], ids[4]]
    );
    card.clear_modified_files();
    card.power_off();
    assert_eq!(card.touched_profiles().count(), 1);
    assert!(card.removed_profiles().is_empty());
}

#[test]
fn pin_only_update_follows_the_profile_through_deletion_and_reset() {
    let mut card = Card::new(Eid::EXAMPLE);
    for (id, class) in [(1, 0), (2, 2), (3, 0), (4, 0)] {
        card.add_profile(profile(id, class, None)).unwrap();
    }
    let ids: Vec<_> = card
        .profiles()
        .iter()
        .map(CardProfile::wire_iccid)
        .collect();
    let unchanged = card.pin_state(ids[2]).unwrap();
    let mut updated = card.pin_state(ids[3]).unwrap();
    // Change the first code in the PIN snapshot, leaving the counters intact.
    updated[3..11].copy_from_slice(b"31415926");
    assert_ne!(unchanged, updated);
    card.clear_modified_files();
    card.restore_pin_state(ids[3], &updated).unwrap();

    card.remove_profile(0);
    assert_eq!(card.apply_memory_reset(0x80), 0);
    assert_eq!(card.pin_state(ids[0]), None);
    assert_eq!(card.pin_state(ids[1]), None);
    assert_eq!(card.pin_state(ids[2]), Some(unchanged));
    assert_eq!(card.pin_state(ids[3]), Some(updated));
    assert_eq!(
        card.touched_profiles()
            .map(CardProfile::wire_iccid)
            .collect::<Vec<_>>(),
        [ids[3]]
    );
}

#[test]
fn list_preserves_order_and_filters_across_three_octet_lengths() {
    let mut card = Card::new(Eid::EXAMPLE);
    let mut expected = Vec::new();
    for id in (1..=65).rev() {
        let mut entry = profile(id, 2, None);
        entry.details.icon_type = Some(0);
        entry.details.icon = Some(vec![0; 1024]);
        write_tlv(&mut expected, 0xe3, &tlv(0x5a, &entry.wire_iccid()));
        card.add_profile(entry).unwrap();
    }
    let full = card.profile_list(&[], None).unwrap();
    assert_eq!(&full[..2], &[0xa0, 0x83]);
    assert_eq!(only(&full).unwrap().1.len(), full.len() - 5);
    // Exercise every GET RESPONSE through the final status, including
    // the point where the remaining byte count crosses 65535.
    card.power_on();
    assert_eq!(
        card.transmit(&[0x80, 0xaa, 0, 0, 5, 0xa9, 3, 0x83, 1, 7]),
        [0x90, 0]
    );
    let mut select = vec![0, 0xa4, 4, 0x0c, 16];
    select.extend(ISDR);
    assert_eq!(card.transmit(&select), [0x90, 0]);
    let response = tlv(0xbf2d, &full);
    let mut reply = card.transmit(&[0x80, 0xe2, 0x91, 0, 3, 0xbf, 0x2d, 0, 0]);
    let mut remaining = response.as_slice();
    while !remaining.is_empty() {
        let (chunk, rest) = remaining.split_at(remaining.len().min(256));
        let (data, status) = reply.split_at(reply.len() - 2);
        assert_eq!(data, chunk);
        if rest.is_empty() {
            assert_eq!(status, [0x90, 0]);
            break;
        }
        assert_eq!(status, [0x61, rest.len().min(256) as u8]);
        reply = card.transmit(&[0, 0xc0, 0, 0, status[1]]);
        remaining = rest;
    }
    let fields = [0x5c, 1, 0x5a];
    assert_eq!(
        card.profile_list(&fields, None).unwrap(),
        tlv(0xa0, &expected)
    );
    let last = card.profiles().last().unwrap();
    let id = tlv(0x5a, &last.wire_iccid());
    for selector in [id.clone(), tlv(0x4f, &last.isdp_aid)] {
        let mut request = tlv(0xa0, &selector);
        request.extend_from_slice(&fields);
        assert_eq!(
            card.profile_list(&request, None).unwrap(),
            tlv(0xa0, &tlv(0xe3, &id))
        );
    }
    assert_eq!(
        card.profile_list(&tlv(0xa0, &tlv(0x4f, &[1])), None)
            .unwrap(),
        [0xa0, 0]
    );
}
