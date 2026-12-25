use super::*;

fn gp_applet_with_pending_ecat_setup() -> (Card, Vec<u8>) {
    let mut profile = profile_with_domains(&[]);
    let (_, mut records) = wire::single(include_bytes!(
        "../../../../vesta-testkit/fixtures/javacard/echo.der"
    ))
    .unwrap();
    wire::take(&mut records).unwrap(); // PE header
    profile.details.size = records.len() as u32;
    while !records.is_empty() {
        let (tag, value) = wire::take(&mut records).unwrap();
        profile
            .image
            .apply_gp_record(&tlv(tag, value), Default::default())
            .unwrap();
    }
    let app = profile.image.applets[0].aid().to_vec();
    let iccid = profile.wire_iccid();
    let mut card = Card::new(crate::Eid::EXAMPLE);
    card.free_nvm_bytes = 4096;
    card.add_profile(profile).unwrap();
    card.configure_ecat_integrity(iccid, &app, b"T", "A", [3; 32])
        .unwrap();
    card.power_on();
    let mut caps = [0; 37];
    caps[..5].copy_from_slice(&[0x80, 0x10, 0, 0, 32]);
    caps[9] = 1;
    caps[36] = 0x20;
    assert_eq!(card.transmit(&caps), [0x91, 14]);
    assert_eq!(
        &card.transmit(&[0x80, 0x12, 0, 0, 14])[11..],
        &[0x99, 1, 0x1b, 0x90, 0]
    );
    assert_eq!(
        card.transmit(&[0x80, 0x14, 0, 0, 12, 0x81, 3, 1, 5, 0, 0x82, 2, 0x82, 0x81, 0x83, 1, 0]),
        [0x90, 0]
    );
    assert_eq!(
        card.transmit(&[
            0x80, 0xc2, 0, 0, 13, 0xd6, 11, 0x99, 1, 0x1b, 0x82, 2, 0x82, 0x81, 0x8d, 2, 4, b'A', 0
        ])[..3],
        [0x8f, 1, 0x31]
    );
    (card, app)
}

#[test]
fn gp_lock_cancels_ecat_setup_and_unlock_requires_a_new_handshake() {
    let (mut card, app) = gp_applet_with_pending_ecat_setup();
    let issuer = card.profiles()[0]
        .image
        .security_domains()
        .next()
        .unwrap()
        .aid
        .to_vec();
    let set_lock = |card: &mut Card, p2| {
        let command = Command {
            cla: 0x84,
            ins: 0xf0,
            p1: 0x40,
            p2,
            data: &app,
            le: None,
            extended: false,
        };
        card.set_registry_status(0, &issuer, &command, &mut crate::Unsupported)
            .unwrap();
    };
    let request = [
        0x80, 0xc2, 0, 0, 13, 0xd6, 11, 0x99, 1, 0x1b, 0x82, 2, 0x31, 0x81, 0x8d, 2, 4, b'A', 0,
    ];
    assert_eq!(&card.transmit(&[0x80, 0x12, 0, 0, 0])[5..7], &[0x73, 1]);
    set_lock(&mut card, 0x80);
    assert_eq!(card.transmit(&request), [0x8f, 0, 0x90, 0]);
    set_lock(&mut card, 0);
    assert_eq!(
        card.transmit(&[
            0x80, 0x14, 0, 0, 12, 0x81, 3, 1, 0x73, 1, 0x82, 2, 0x82, 0x81, 0x83, 1, 0x30
        ]),
        [0x69, 0x85]
    );
    assert_eq!(
        card.transmit(&request),
        [0x8f, 1, 0x31, 0x91, 15 + app.len() as u8]
    );
}

#[test]
fn gp_delete_preserves_an_active_ecat_endpoint_and_drops_its_key_on_removal() {
    let (mut card, app) = gp_applet_with_pending_ecat_setup();
    let package = card.profiles()[0].image.applets[0].package_aid().to_vec();
    let delete = |card: &mut Card, aid: &[u8], p2| {
        let profile = &card.profiles()[0];
        let mut owner = profile.image.security_domains().next().unwrap();
        owner.privileges = &[0x80, 0x50, 0];
        let data = tlv(0x4f, aid);
        let c = Command {
            cla: 0x84,
            ins: 0xe4,
            p1: 0,
            p2,
            data: &data,
            le: Some(256),
            extended: false,
        };
        let plan = content::deletion(&owner, profile, &c, &data).unwrap();
        card.delete_registry_entry(0, plan, 0, &mut crate::Unsupported)
    };
    assert_eq!(delete(&mut card, &app, 0), Err(Sw::CONDITIONS));
    assert_eq!(delete(&mut card, &package, 0x80), Err(Sw::CONDITIONS));
    assert!(card.ecat_endpoint.is_some());
    card.reset_port();
    assert_eq!(delete(&mut card, &package, 0x80), Ok(()));
    assert!(card.ecat_endpoint.is_none());
    assert!(card.profiles()[0].image.applets.is_empty());
}

#[test]
fn delete_load_requires_authorized_owner_or_global_delete_and_open_permission() {
    let mut profile =
        profile_with_domains(&domain_with_privileges(110, None, 15, &[0x80, 0x40, 0]));
    let (_, mut fields) = wire::single(include_bytes!(
        "../../../../vesta-testkit/fixtures/javacard/echo.der"
    ))
    .unwrap();
    wire::take(&mut fields).unwrap();
    let (_, block) = wire::take(&mut fields).unwrap();
    let record = tlv(0xa1, block);
    profile
        .image
        .apply_gp_record(&record, Default::default())
        .unwrap();
    let package = [0xf0, 0x56, 0x45, 0x53, 0x54];
    let data = tlv(0x4f, &package);
    // A Profile can associate a module's instance with an SD other than the load owner.
    let (_, instances) = wire::single(fields).unwrap();
    let (_, mut fields) = wire::single(instances).unwrap();
    let mut contents = Vec::new();
    for _ in 0..3 {
        let (tag, aid) = wire::take(&mut fields).unwrap();
        wire::put(&mut contents, tag, aid);
    }
    wire::put(&mut contents, 0x4f, &[0xf0, 1, 2, 3, 4, 110]);
    contents.extend_from_slice(fields);
    let instance = tlv(0xa2, &tlv(0x30, &contents));
    profile
        .image
        .apply_gp_record(&instance, Default::default())
        .unwrap();
    let c = Command {
        cla: 0x84,
        ins: 0xe4,
        p1: 0,
        p2: 0,
        data: &[],
        le: Some(256),
        extended: false,
    };
    let mut sibling = profile.image.security_domains().last().unwrap();
    assert_eq!(
        content::deletion(&sibling, &profile, &c, &data),
        Err(Sw(0x6982))
    );
    sibling.privileges = &[0x80, 0x50, 0];
    let expected = Ok(content::Deletion {
        aid: package.to_vec(),
        target: content::DeleteTarget::LoadFile,
        size_change: -(record.len() as i32),
        slots: Vec::new(),
    });
    assert_eq!(content::deletion(&sibling, &profile, &c, &data), expected);
    sibling.privileges = &[0x80, 0x10, 0];
    assert_eq!(
        content::deletion(&sibling, &profile, &c, &data),
        Err(Sw(0x6982))
    );
    let mut owner = profile.image.security_domains().next().unwrap();
    owner.privileges = &[0x80, 0x40, 0];
    for (p1, p2) in [(0, 0), (0x7f, 0x1f)] {
        let command = Command { p1, p2, ..c };
        assert_eq!(
            content::deletion(&owner, &profile, &command, &data),
            expected
        );
    }
    let cascade = Command { p2: 0x80, ..c };
    assert_eq!(
        content::deletion(&owner, &profile, &cascade, &data),
        Err(Sw(0x6982))
    );
    owner.privileges = &[0x80, 0x50, 0];
    let plan = content::deletion(&owner, &profile, &cascade, &data).unwrap();
    assert_eq!(plan.target, content::DeleteTarget::LoadFileWithInstances);
    assert_eq!((-plan.size_change) as usize, record.len() + instance.len());
    assert_eq!(plan.slots, [0]);
    owner.life_cycle = 7;
    assert_eq!(
        content::deletion(&owner, &profile, &c, &data),
        Err(Sw(0x6982))
    );
    profile
        .image
        .provisioning
        .iter_mut()
        .find(|p| p.tag == 0xa6)
        .unwrap()
        .encoded_fields
        .extend(tlv(0xa4, &tlv(0xd9, &[1])));
    let mut owner = profile.image.security_domains().next().unwrap();
    owner.privileges = &[0x80, 0x40, 0];
    assert_eq!(
        content::deletion(&owner, &profile, &c, &data),
        Err(Sw::CONDITIONS)
    );
}

#[test]
fn logically_deleted_load_requires_global_registry_or_delete_privilege() {
    let mut profile = profile_with_domains(include_bytes!(
        "../../../../vesta-testkit/fixtures/javacard/rmi-library.der"
    ));
    let library = profile.image.load_files().next().unwrap().aid.to_vec();
    profile.image.delete_hierarchy_load(&library).unwrap();
    assert!(!profile.gp_aid_available(&library));
    let mut domain = profile.image.security_domains().last().unwrap();
    let mut query = tlv(0x4f, &library);
    wire::put(&mut query, 0x5c, &[0x4f, 0x9f, 0x70, 0xcc]);
    let read = Command::parse(&[0x84, 0xf2, 8, 2, 0]).unwrap();
    let mut channel = DomainChannel::default();
    assert_eq!(
        get_status(&mut channel, &domain, &profile, &read, &query),
        Err(Sw(0x6982))
    );
    let mut expected = tlv(0x4f, &library);
    wire::put(&mut expected, 0x9f70, &[0]);
    wire::put(&mut expected, 0xcc, &[]);
    for privilege in [&[0x80, 0x04, 0][..], &[0x80, 0x10, 0]] {
        domain.privileges = privilege;
        assert_eq!(
            get_status(&mut channel, &domain, &profile, &read, &query),
            Ok((tlv(0xe3, &expected), 0x9000))
        );
    }
    for subset in [0x20, 0x10] {
        assert!(!visible_entries(&profile, None, subset)
            .iter()
            .any(|entry| entry.aid == library));
    }
}

#[test]
fn cumulative_delete_requires_global_delete_and_an_unselected_root() {
    let aid = |last| [0xf0, 1, 2, 3, 4, last];
    let root = aid(105);
    let child = aid(106);
    let upp =
        domain_package(&[domain_pe(105, Some(105), 15), domain_pe(106, Some(105), 15)].concat());
    let mut profile = card_profile(vesta_profile::install(&upp).unwrap());
    profile.details.size = upp.len() as u32 + profile.image.profile_memory_charge().nonvolatile;
    let mut card = Card::new(crate::Eid::EXAMPLE);
    card.free_nvm_bytes = 65536;
    card.add_profile(profile).unwrap();
    card.power_on();
    let command = Command::parse(&[0x84, 0xe4, 0, 0x40]).unwrap();
    let plan = |card: &Card, target: &[u8], privs: &[u8]| {
        let profile = &card.profiles[0];
        let mut actor = profile.image.security_domains().next().unwrap();
        actor.privileges = privs;
        content::deletion(&actor, profile, &command, &tlv(0x4f, target))
    };
    let global = [0x80, 0x10, 0];
    assert_eq!(plan(&card, &root, &[0x80, 0x40, 0]), Err(Sw(0x6982)));
    assert_eq!(plan(&card, &child, &global), Err(Sw::CONDITIONS));

    let select = |aid: &[u8]| [&[0, 0xa4, 4, 12, aid.len() as u8][..], aid].concat();
    assert_eq!(card.transmit(&select(&child)), [0x90, 0]);
    let deletion = plan(&card, &root, &global).unwrap();
    assert_eq!(
        card.delete_registry_entry(0, deletion, 0, &mut crate::Unsupported),
        Err(Sw::CONDITIONS)
    );

    assert_eq!(card.transmit(&select(&aid(101))), [0x90, 0]);
    let deletion = plan(&card, &root, &global).unwrap();
    card.delete_registry_entry(0, deletion, 0, &mut crate::Unsupported)
        .unwrap();
    assert_eq!(card.transmit(&select(&root)), [0x6a, 0x82]);
    assert_eq!(card.transmit(&select(&child)), [0x6a, 0x82]);
}
