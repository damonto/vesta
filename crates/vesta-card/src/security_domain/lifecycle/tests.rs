use super::*;
use crate::security_domain::test_support::*;

#[test]
fn imported_client_subtree_lock_respects_associations_and_nvm_preflight() {
    let mut profile = profile_with_domains(&[]);
    let owner = [0xf0, 1, 2, 3, 4, 101];
    let ancestor = [0xf0, 1, 2, 3, 4, 100];
    let clients = [(&b"owned"[..], &[][..], true), (b"other", &[], false)];
    profile.details.ara = Some(crate::AraRules::with_clients(&[], [0; 8], clients).unwrap());
    profile
        .details
        .ara_client_registry
        .restore(b"owned".to_vec(), Some(owner.into()), false);
    let sd = |suffix| [0xf0, 1, 2, 3, 4, suffix];
    let mut card = Card::new(crate::Eid::EXAMPLE);
    card.add_profile(profile).unwrap();
    let command = |p1, p2, data| Command {
        cla: 0x84,
        ins: 0xf0,
        p1,
        p2,
        data,
        le: None,
        extended: false,
    };
    let lock_client = command(0x40, 0x80, b"owned".as_slice());
    assert_eq!(
        card.set_registry_status(0, &sd(103), &lock_client, &mut crate::Unsupported),
        Err(Sw(0x6982))
    );
    let group = command(0x60, 0x80, &owner);
    card.free_nvm_bytes = 0;
    assert_eq!(
        card.set_registry_status(0, &ancestor, &group, &mut crate::Unsupported),
        Err(Sw(0x6a84))
    );
    assert_eq!(card.profiles[0].ara_client_state(b"owned"), Some(7));
    card.free_nvm_bytes = 1024;
    card.set_registry_status(0, &ancestor, &group, &mut crate::Unsupported)
        .unwrap();
    assert_eq!(card.profiles[0].ara_client_state(b"owned"), Some(0x87));
    assert_eq!(card.profiles[0].ara_client_state(b"other"), Some(7));
    assert_eq!(
        card.profiles[0]
            .details
            .ara
            .as_ref()
            .unwrap()
            .client_aids()
            .next(),
        Some(&b"owned"[..])
    );
    card.set_registry_status(
        0,
        &ancestor,
        &command(0x60, 0, &owner),
        &mut crate::Unsupported,
    )
    .unwrap();
    assert_eq!(card.profiles[0].ara_client_state(b"owned"), Some(7));
    assert_eq!(card.free_nvm_bytes, 1024);
}

#[test]
fn native_rfm_has_a_registry_owner_and_reserves_its_instance_aid() {
    let aid = [0xf0, 9, 8, 7, 6];
    let owner = [0xf0, 1, 2, 3, 4, 101];
    let mut pe = tlv(0xa0, &[0x80, 0, 0x81, 1, 110]);
    wire::put(&mut pe, 0x4f, &aid);
    wire::put(&mut pe, 0x4f, &owner);
    pe.extend([0x81, 1, 6, 4, 1, 0xff, 4, 1, 0xff]);
    let mut profile = profile_with_domains(&tlv(0xa7, &pe));
    let mut sd = profile
        .image
        .security_domains()
        .find(|d| d.aid == owner)
        .unwrap();
    let lock = Command::parse(&[0x84, 0xf0, 0x60, 0x83]).unwrap();
    let group = GroupLock::plan(&sd, &profile, &lock, &owner).unwrap();
    assert!(group.journaled.contains(aid.as_slice()));
    let mut query = tlv(0x4f, &aid);
    wire::put(&mut query, 0x5c, &[0xc4, 0x9f, 0x70, 0xcc]);
    let status = Command::parse(&[0x84, 0xf2, 0x40, 2, 0]).unwrap();
    let mut expected = tlv(0x9f70, &[3]);
    wire::put(&mut expected, 0xcc, &owner);
    assert_eq!(
        get_status(&mut Default::default(), &sd, &profile, &status, &query),
        Ok((tlv(0xe3, &expected), 0x9000))
    );
    let sibling = profile.image.security_domains().last().unwrap();
    assert_eq!(
        get_status(&mut Default::default(), &sibling, &profile, &status, &query),
        Err(Sw::UNKNOWN)
    );
    let list = Command::parse(&[0, 0xcb, 0x2f, 0, 2, 0x5c, 0, 0]).unwrap();
    let (apps, _) = domain_data(
        &profile,
        &sd,
        &list,
        list.data,
        None,
        (0, 0),
        &mut crate::Unsupported,
    )
    .unwrap();
    assert!(apps.ends_with(&tlv(0x61, &tlv(0x4f, &aid))));
    let resources = Command::parse(&[0, 0xca, 0xff, 0x21, 0]).unwrap();
    let (result, _) = domain_data(
        &profile,
        &sd,
        &resources,
        &[],
        None,
        (0, 0),
        &mut crate::Unsupported,
    )
    .unwrap();
    // Five security domains, three NAAs and five native RFM instances.
    assert_eq!(
        wire::take(&mut result.as_slice()).unwrap(),
        (0x81, &[13][..])
    );
    sd.privileges = &[0x80, 0x40, 0];
    let install = Command::parse(&[0x84, 0xe6, 2, 0, 0]).unwrap();
    let request = [&[5][..], &aid, &[0, 0, 0, 0]].concat();
    assert_eq!(
        content::command(
            &mut crate::Unsupported,
            &sd,
            &profile,
            &install,
            &request,
            (0, 0),
            &mut None
        ),
        Err(Sw::CONDITIONS)
    );
    let parameter = [0, 5, 0xef, 3, 0xcf, 1, 0x41, 0];
    let request = [&[0, 0, 5][..], &aid, &parameter].concat();
    let record = content::command(
        &mut crate::Unsupported,
        &sd,
        &profile,
        &Command {
            p1: 0x40,
            ..install
        },
        &request,
        (256, 0),
        &mut None,
    )
    .unwrap()
    .map(profile_record)
    .unwrap();
    profile
        .image
        .apply_gp_record(&record, Default::default())
        .unwrap();
    assert!(matches!(profile.implicit_selection(1), Err(Sw::CONDITIONS)));
    let mut free = 1024;
    group.apply(&mut profile, &mut free).unwrap();
    assert_eq!(profile.image.native_application_state(&aid), Some(0x83));
    let mut fresh = profile_with_domains(&tlv(0xa7, &pe));
    for record in profile.image.pending_gp_records() {
        fresh
            .image
            .apply_gp_record(record, Default::default())
            .unwrap();
    }
    assert_eq!(fresh.image.native_application_state(&aid), Some(0x83));
    GroupLock {
        lock: false,
        ..group
    }
    .apply(&mut profile, &mut free)
    .unwrap();
    assert_eq!(profile.image.native_application_state(&aid), Some(3));
    assert_eq!(free, 1024);
}

#[test]
fn application_lock_is_limited_to_authorized_domains_and_preserves_state() {
    let profile = profile_with_domains(include_bytes!(
        "../../../../vesta-testkit/fixtures/javacard/echo.der"
    ));
    let mut domains = profile.image.security_domains();
    let mno = domains.next().unwrap();
    let unrelated = domains.last().unwrap();
    let app = &profile.image.applets[0];
    let c = Command {
        cla: 0x84,
        ins: 0xf0,
        p1: 0x40,
        p2: 0xff,
        data: &[],
        le: None,
        extended: false,
    };
    assert_eq!(
        set_applet_status(&unrelated, &profile, &c, app.aid()),
        Err(Sw(0x6982))
    );
    assert_eq!(app.life_cycle(), 7);
    set_applet_status(&mno, &profile, &c, app.aid()).unwrap();
    assert_eq!(app.life_cycle(), 0x87);
    assert_eq!(
        set_applet_status(&mno, &profile, &c, app.aid()),
        Err(Sw::CONDITIONS)
    );
    let unlock = Command { p2: 0x55, ..c };
    set_applet_status(&mno, &profile, &unlock, app.aid()).unwrap();
    assert_eq!(app.life_cycle(), 7);
}

#[test]
fn ssd_lock_checks_global_lock_privilege_and_releases_journal_space() {
    let mut profile = profile_with_domains(&domain_pe(104, None, 7));
    let target = [0xf0, 1, 2, 3, 4, 104];
    let mut sibling = profile
        .image
        .security_domains()
        .find(|d| d.aid.ends_with(&[103]))
        .unwrap();
    let command = Command::parse(&[0x84, 0xf0, 0x40, 0xff]).unwrap();
    sibling.privileges = &[0x80, 0x04, 0];
    assert!(matches!(
        domain_change(&sibling, &profile, &command, &target),
        Err(Sw(0x6982))
    ));
    sibling.privileges = &[0x80, 0x08, 0];
    let lock = domain_change(&sibling, &profile, &command, &target)
        .unwrap()
        .unwrap();
    let mut free = 7;
    assert_eq!(
        lock.apply(&mut profile, &target, Default::default(), &mut free),
        Err(Sw(0x6a84))
    );
    assert!(profile.image.pending_gp_records().is_empty());
    free = 8;
    lock.apply(&mut profile, &target, Default::default(), &mut free)
        .unwrap();
    assert_eq!(free, 0);
    assert_eq!(
        profile.image.security_domains().last().unwrap().life_cycle,
        0x87
    );
    DomainChange::Unlock
        .apply(&mut profile, &target, Default::default(), &mut free)
        .unwrap();
    assert_eq!(free, 8);
    assert_eq!(
        profile.image.security_domains().last().unwrap().life_cycle,
        7
    );
    assert!(profile.image.pending_gp_records().is_empty());
    assert!(profile.image.removed_gp_records().is_empty());
}

#[test]
fn group_lock_updates_only_the_subtree_and_clears_locked_domain_channels() {
    struct Authenticated;
    impl crate::AraManagement for Authenticated {
        fn current_security_level(&self) -> u8 {
            0x81
        }
        fn open(&mut self, _: [u8; 4], data: &[u8]) -> Result<Vec<u8>> {
            Ok(data.into())
        }
    }
    let aid = |id| [0xf0, 1, 2, 3, 4, id];
    let extra = [
        domain_pe(104, Some(101), 7),
        associated_echo(&aid(100), &aid(102)),
    ]
    .concat();
    let profile = profile_with_domains(&extra);
    let mut card = Card::new(crate::Eid::EXAMPLE);
    card.add_profile(profile).unwrap();
    card.power_on();
    let apdu = |card: &mut Card, cla, ins, p1, p2, aid: &[u8]| {
        let mut cmd = vec![cla, ins, p1, p2, aid.len() as u8];
        cmd.extend(aid);
        card.transmit(&cmd)
    };
    let success = [0x90, 0];
    for (channel, id) in [(0, 100), (1, 102)] {
        if channel == 1 {
            assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
        }
        assert_eq!(apdu(&mut card, channel, 0xa4, 4, 0x0c, &aid(id)), success);
        card.port.channels[usize::from(channel)]
            .as_mut()
            .unwrap()
            .domain
            .as_mut()
            .unwrap()
            .secure = Some(alloc::boxed::Box::new(Authenticated));
    }
    card.port.channels[1]
        .as_mut()
        .unwrap()
        .response
        .buffer(0, alloc::vec![1, 2, 3]);
    let states = |card: &Card| {
        card.profiles[0]
            .image
            .security_domains()
            .filter(|d| d.aid.starts_with(&aid(0)[..5]))
            .map(|d| d.life_cycle)
            .collect::<Vec<_>>()
    };
    let group = |card: &mut Card, p2| apdu(card, 0x84, 0xf0, 0x7f, p2, &aid(101));
    let size = card.profiles[0].details.size;
    card.free_nvm_bytes = 23; // Three SSD markers of eight bytes each.
    assert_eq!(group(&mut card, 0xff), [0x6a, 0x84]);
    assert_eq!(states(&card), [15, 15, 15, 15, 7]);
    assert_eq!(card.profiles[0].image.applets[0].life_cycle(), 7);
    assert!(card.port.channels[1]
        .as_ref()
        .unwrap()
        .domain
        .as_ref()
        .unwrap()
        .secure
        .is_some());
    assert_eq!(card.profiles[0].details.size, size);
    card.free_nvm_bytes = 24;
    // Mix a pre-existing lock with new transitions, then repeat both commands.
    assert_eq!(apdu(&mut card, 0x84, 0xf0, 0x40, 0xff, &aid(104)), success);
    for _ in 0..2 {
        assert_eq!(group(&mut card, 0xff), success);
        assert_eq!(states(&card), [15, 0x8f, 0x8f, 15, 0x87]);
        assert_eq!(card.profiles[0].image.applets[0].life_cycle(), 0x87);
        assert_eq!(card.profiles[0].image.pending_gp_records().len(), 3);
        assert_eq!(card.free_nvm_bytes, 0);
        assert_eq!(card.profiles[0].details.size, size + 24);
    }
    let channel = card.port.channels[1].as_ref().unwrap();
    assert!(!channel.response.pending());
    assert!(channel.domain.as_ref().unwrap().secure.is_none());
    for _ in 0..2 {
        assert_eq!(group(&mut card, 0x55), success);
        assert_eq!(states(&card), [15, 15, 15, 15, 7]);
        assert_eq!(card.profiles[0].image.applets[0].life_cycle(), 7);
        assert!(card.profiles[0].image.pending_gp_records().is_empty());
        assert_eq!(card.free_nvm_bytes, 24);
        assert_eq!(card.profiles[0].details.size, size);
    }
}

#[test]
fn group_lock_checks_final_descendants_and_authorization_before_mutation() {
    let mut profile = final_domain(Some(101), 7);
    let target = [0xf0, 1, 2, 3, 4, 101];
    let command = Command::parse(&[0x84, 0xf0, 0x60, 0xff]).unwrap();
    let domain = |id| {
        profile
            .image
            .security_domains()
            .find(|d| d.aid.ends_with(&[id]))
            .unwrap()
    };
    assert!(matches!(
        GroupLock::plan(&domain(103), &profile, &command, &target),
        Err(Sw(0x6982))
    ));
    assert!(matches!(
        GroupLock::plan(&domain(101), &profile, &command, &target),
        Err(Sw::CONDITIONS)
    ));
    let plan = GroupLock::plan(&domain(100), &profile, &command, &target).unwrap();
    let mut free = 32;
    assert_eq!(plan.apply(&mut profile, &mut free), Err(Sw::CONDITIONS));
    assert_eq!(free, 32);
    assert!(profile.image.pending_gp_records().is_empty());
    assert!(profile
        .image
        .security_domains()
        .all(|sd| sd.life_cycle & 0x80 == 0));
}

#[test]
fn profile_installation_rejects_card_wide_and_conflicting_management_privileges() {
    for privileges in [
        &[0x90][..],
        &[0x88, 0, 0],
        &[0x80, 2, 0],
        &[0xa0, 0x40, 0],
        &[0xa0, 0x20, 0],
        &[0xa0, 0, 0x80],
    ] {
        let extra = domain_with_privileges(104, None, 15, privileges);
        assert!(matches!(
            vesta_profile::install(&domain_package(&extra)),
            Err(vesta_profile::Error::Conflict)
        ));
    }
    let scoped = domain_with_privileges(104, None, 15, &[0x80, 8, 0]);
    assert!(vesta_profile::install(&domain_package(&scoped)).is_ok());
}

#[test]
fn provisioned_ssd_trusted_path_controls_applet_personalization() {
    let owner = [0xf0, 1, 2, 3, 4, 104];
    let source =
        include_bytes!("../../../../vesta-testkit/fixtures/javacard/gp-personalization.der");
    let (_, mut pe) = wire::take(&mut source.as_slice()).unwrap();
    let mut fields = Vec::new();
    for tag in [0xa0, 0xa1] {
        let (actual, value) = wire::take(&mut pe).unwrap();
        assert_eq!(tag, actual);
        wire::put(&mut fields, tag, value);
    }
    let (_, mut instances) = wire::take(&mut pe).unwrap();
    let (_, mut instance) = wire::take(&mut instances).unwrap();
    let mut associated = Vec::new();
    for _ in 0..3 {
        let (tag, aid) = wire::take(&mut instance).unwrap();
        assert_eq!(tag, 0x4f);
        wire::put(&mut associated, tag, aid);
    }
    wire::put(&mut associated, 0x4f, &owner);
    associated.extend(instance);
    wire::put(&mut fields, 0xa2, &tlv(0x30, &associated));
    let app = tlv(0xa8, &fields);
    for (encoded, expected) in [
        (&[0x80][..], Ok(())),
        (&[0x80, 0, 0], Err(Sw(0x6982))),
        (&[0x80, 0x80, 0], Ok(())),
    ] {
        let sd = domain_with_privileges(104, None, 15, encoded);
        let profile =
            card_profile(vesta_profile::install(&upp_with(&[sd, app.clone()].concat())).unwrap());
        let domain = profile
            .image
            .security_domains()
            .find(|sd| sd.aid == owner)
            .unwrap();
        let applet = profile
            .image
            .applets
            .iter()
            .find(|app| app.security_domain() == Some(&owner))
            .unwrap();
        let data = [&[0, 0, applet.aid().len() as u8], applet.aid(), &[0; 3]].concat();
        let command = Command::parse(&[0x84, 0xe6, 0x20, 0]).unwrap();
        let mut channel = DomainChannel::default();
        assert_eq!(
            start_personalization(&mut channel, &profile, &domain, &command, &data),
            expected
        );
        assert_eq!(
            matches!(
                channel.personalization,
                Some(Personalization::Applet { .. })
            ),
            expected.is_ok()
        );
    }
}

#[test]
fn profile_application_reports_bad_state_even_for_an_optional_instance() {
    let source = include_bytes!("../../../../vesta-testkit/fixtures/javacard/gp-state.der");
    let (_, mut body) = wire::single(source).unwrap();
    assert_eq!(wire::take(&mut body).unwrap().0, 0xa0);
    for header in [&[0x80, 0, 0x81, 1, 42][..], &[0x81, 1, 42]] {
        let mut fields = tlv(0xa0, header);
        fields.extend_from_slice(body);
        let pe = tlv(0xa8, &fields);
        let offset = pe
            .windows(5)
            .position(|w| w == [0x83, 1, 0x27, 0xc9, 0])
            .unwrap()
            + 2;
        let mut upp = upp_with(&pe);
        let start = upp.windows(pe.len()).position(|w| w == pe).unwrap();
        let installed = vesta_profile::install(&upp).unwrap();
        assert_eq!(installed.applets.len(), 5);
        upp[start + offset] = 0x23;
        let mut status = None;
        let result = vesta_profile::interpret_with_entropy(
            &upp,
            vesta_profile::ApduTransport::T0,
            |_| panic!("unused entropy"),
            |report| status = Some(report),
        );
        assert!(matches!(result, Err(vesta_profile::Error::Conflict)));
        let status = status.unwrap();
        assert_eq!(
            (status.status, status.identification, status.offset),
            (3, Some(42), Some(offset as u32))
        );
    }
}

#[test]
fn provisioned_domain_lifecycle_rejects_undefined_values_at_installation() {
    let pe = domain_pe(104, None, 7);
    let offset = pe
        .windows(3)
        .position(|field| field == [0x83, 1, 7])
        .unwrap()
        + 2;
    let mut upp = upp_with(&pe);
    let start = upp.windows(pe.len()).position(|field| field == pe).unwrap();
    for state in 0..=u8::MAX {
        upp[start + offset] = state;
        let mut status = None;
        let result = vesta_profile::interpret_with_entropy(
            &upp,
            vesta_profile::ApduTransport::T0,
            |_| panic!("unused entropy"),
            |report| status = Some(report),
        );
        // GP Table 11-5 leaves b4 and b3 unspecified for LOCKED.
        if matches!(state, 3 | 7 | 15 | 0x83 | 0x87 | 0x8b | 0x8f) {
            assert_eq!(
                result
                    .unwrap()
                    .security_domains()
                    .next_back()
                    .unwrap()
                    .life_cycle,
                state
            );
        } else {
            assert!(
                matches!(result, Err(vesta_profile::Error::Conflict)),
                "state {state:02x}"
            );
            let report = status.unwrap();
            assert_eq!(
                (report.status, report.identification, report.offset),
                (3, Some(104), Some(offset as u32))
            );
        }
    }
}

#[test]
fn card_reset_privilege_is_unique_within_the_profile() {
    let mut extra = domain_with_privileges(104, None, 15, &[0x84]);
    assert!(vesta_profile::install(&domain_package(&extra)).is_ok());
    extra.extend(domain_with_privileges(105, Some(104), 15, &[0x84, 0, 0]));
    let duplicate = domain_package(&extra);
    assert!(matches!(
        vesta_profile::install(&duplicate),
        Err(vesta_profile::Error::Conflict)
    ));
    assert!(vesta_profile::relink_profile(
        &duplicate,
        vesta_profile::ApduTransport::T0.into(),
        |_| panic!("unused entropy")
    )
    .is_err());
}

#[test]
fn lifecycle_journal_rejects_issuer_and_final_application_locks() {
    let mut profile = final_domain(None, 15);
    let issuer = profile
        .image
        .security_domains()
        .next()
        .unwrap()
        .aid
        .to_vec();
    for aid in [issuer.as_slice(), &[0xf0, 1, 2, 3, 4, 104]] {
        let record = tlv(0x84, aid);
        assert_eq!(
            profile.image.apply_gp_record(&record, Default::default()),
            Err(vesta_profile::Error::Conflict)
        );
    }
    assert!(profile.image.pending_gp_records().is_empty());
}

#[test]
fn global_registry_can_read_unassociated_entries_without_lock_authority() {
    let profile = profile_with_domains(include_bytes!(
        "../../../../vesta-testkit/fixtures/javacard/echo.der"
    ));
    let mut sd = profile.image.security_domains().last().unwrap();
    sd.privileges = &[0x80, 0x04, 0];
    let app = &profile.image.applets[0];
    let c = Command {
        cla: 0x84,
        ins: 0xf2,
        p1: 0x40,
        p2: 2,
        data: &[],
        le: Some(256),
        extended: false,
    };
    for (subset, aid) in [
        (0x40, app.aid()),
        (0x20, app.package_aid()),
        (0x10, app.package_aid()),
    ] {
        let query = [tlv(0x4f, aid), tlv(0x5c, &[0x4f])].concat();
        let read = Command { p1: subset, ..c };
        assert_eq!(
            get_status(&mut Default::default(), &sd, &profile, &read, &query),
            Ok((tlv(0xe3, &tlv(0x4f, aid)), 0x9000))
        );
    }
    let lock = Command {
        ins: 0xf0,
        p2: 0x80,
        le: None,
        ..c
    };
    assert_eq!(
        set_applet_status(&sd, &profile, &lock, app.aid()),
        Err(Sw(0x6982))
    );
    assert_eq!(app.life_cycle(), 7);
}
