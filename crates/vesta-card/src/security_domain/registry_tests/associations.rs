use super::*;

#[test]
fn deleting_an_offline_master_requires_issuer_or_global_delete_authority() {
    let mut profile = profile_with_domains(&[]);
    profile.details.ara = Some(Default::default());
    let c = Command::parse(&[0x84, 0xe4, 0, 0]).unwrap();
    let data = tlv(0x4f, crate::ARA_M_AID);
    let mut domains = profile.image.security_domains();
    let mut issuer = domains.next().unwrap();
    let mut sibling = domains.last().unwrap();
    issuer.privileges = &[0x80, 0x40, 0];
    sibling.privileges = issuer.privileges;
    assert_eq!(
        content::deletion(&sibling, &profile, &c, &data),
        Err(Sw(0x6982))
    );
    assert!(content::deletion(&issuer, &profile, &c, &data).is_ok());
    sibling.privileges = &[0x80, 0x50, 0];
    let plan = content::deletion(&sibling, &profile, &c, &data).unwrap();
    assert_eq!(plan.target, content::DeleteTarget::AraMaster);
    assert_eq!(
        content::deletion(&sibling, &profile, &Command { p2: 0x80, ..c }, &data),
        Err(Sw::CONDITIONS)
    );
}

#[test]
fn implicit_ara_opens_with_a_fresh_device_session() {
    let owner = [0xf0, 1, 2, 3, 4, 110];
    let ara = crate::ARA_M_AID;
    let mut instance = tlv(0x4f, &ara[..8]);
    for aid in [ara, ara, &owner] {
        wire::put(&mut instance, 0x4f, aid);
    }
    instance.extend([0x82, 1, 0, 0xc9, 0, 0xef, 3, 0xcf, 1, 0x41]);
    let mut pe = tlv(0xa0, &[0x80, 0, 0x81, 1, 111]);
    wire::put(&mut pe, 0xa2, &tlv(0x30, &instance));
    let mut profile = profile_with_domains(
        &[
            domain_with_privileges(110, None, 15, &[0x80, 0x40, 0]),
            tlv(0xa8, &pe),
        ]
        .concat(),
    );
    profile.details.ara = profile.image.ara.take();
    let sd = profile
        .image
        .security_domains()
        .find(|sd| sd.aid == owner)
        .unwrap();
    let request = [&[0, 0, 9][..], ara, &[0, 5, 0xef, 3, 0xcf, 1, 0x42, 0]].concat();
    let install = Command::parse(&[0x84, 0xe6, 0x40, 0, 0]).unwrap();
    let record = content::command(
        &mut crate::Unsupported,
        &sd,
        &profile,
        &install,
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
    let mut card = Card::new(crate::Eid::EXAMPLE);
    card.add_profile(profile).unwrap();
    card.power_on();
    assert_eq!(
        card.transmit(&[&[0, 0xa4, 4, 12, 6][..], &owner].concat()),
        [0x90, 0]
    );
    // Channel 3 has no CF. Opening it from ARA on channel 2 inherits
    // the application and starts an independent first-command sequence.
    for (origin, channel) in [(0, 1), (0, 2), (2, 3)] {
        assert_eq!(card.transmit(&[origin, 0x70, 0, 0, 1]), [channel, 0x90, 0]);
        let version = [
            0x80 | channel,
            0xca,
            0xdf,
            0x21,
            7,
            0xe4,
            5,
            0xe6,
            3,
            1,
            1,
            0,
            0,
        ];
        assert_eq!(
            card.transmit(&version),
            [0xdf, 0x21, 7, 0xe5, 5, 0xe6, 3, 1, 1, 0, 0x90, 0]
        );
        assert_eq!(card.transmit(&version), [0x69, 0x85]);
    }
}

#[test]
fn explicit_load_and_instance_domains_resolve_independently() {
    let child = [0xf0, 1, 2, 3, 4, 101];
    let grandchild = [0xf0, 1, 2, 3, 4, 102];
    let profile = profile_with_domains(&associated_echo(&child, &grandchild));
    let app = profile.image.applets[0].aid();
    let package = profile.image.applets[0].package_aid();
    let visible = |sd: &[u8], kind, aid: &[u8], owner: &[u8]| {
        visible_entries(&profile, Some(sd), kind)
            .iter()
            .any(|entry| entry.aid == aid && entry.parent == owner)
    };
    assert!(visible(&child, 0x20, package, &child));
    assert!(visible(&child, 0x40, app, &grandchild));
    assert!(visible(&grandchild, 0x40, app, &grandchild));
    assert!(!visible(&grandchild, 0x20, package, &child));
    assert!(!visible(&[0xf0, 1, 2, 3, 4, 103], 0x40, app, &grandchild));
}

#[test]
fn rfm_transfer_replay_binds_the_source_and_reclaims_shared_channel_records() {
    use vesta_profile::security_domain::{EXTRADITE_RFM_RECORD, IMPLICIT_CHANNEL_RECORD};
    let mut profile = profile_with_domains(&[]);
    let instance = profile.image.rfm_instances().next().unwrap();
    let aid = instance.aid.to_vec();
    let issuer = profile
        .image
        .security_domains()
        .next()
        .unwrap()
        .aid
        .to_vec();
    let original = instance.security_domain.unwrap_or(&issuer).to_vec();
    let destination = [0xf0, 1, 2, 3, 4, 101];
    let mut transfer = tlv(0x4f, &aid);
    wire::put(&mut transfer, 0x4f, &destination);
    wire::put(&mut transfer, 0x4f, &original);
    wire::put(&mut transfer, 0xcf, &[0x43]);
    let transfer = tlv(EXTRADITE_RFM_RECORD.into(), &transfer);
    let assignment = tlv(IMPLICIT_CHANNEL_RECORD.into(), &[&[4][..], &aid].concat());
    for record in [&assignment, &transfer] {
        profile
            .image
            .apply_gp_record(record, Default::default())
            .unwrap();
    }
    let instance = profile
        .image
        .rfm_instances()
        .find(|r| r.aid == aid)
        .unwrap();
    assert_eq!(instance.security_domain, Some(destination.as_slice()));
    let expected = (2 + aid.len() + 6) as i32 - (transfer.len() + assignment.len()) as i32;
    assert_eq!(profile.image.rfm_deletion_size_change(instance), expected);
    assert!(profile
        .image
        .apply_gp_record(&transfer, Default::default())
        .is_err());
    profile.image.delete_gp_rfm(&aid).unwrap();
    for ch in [3, 4] {
        assert_eq!(
            profile.image.implicit_application(ch),
            Some(issuer.as_slice())
        );
    }
    assert!(!profile
        .image
        .pending_gp_records()
        .iter()
        .any(|r| r == &transfer || r == &assignment));
}

#[test]
fn extradition_replays_consecutive_owners_and_reclaims_only_their_records() {
    use vesta_profile::security_domain::{EXTRADITE_APPLET_RECORD, EXTRADITE_LOAD_RECORD};
    use vesta_profile::{restore_with_gp_records, ApduTransport};

    let domain = |suffix| [0xf0, 1, 2, 3, 4, suffix];
    let upp = domain_package(&associated_echo(&domain(100), &domain(100)));
    let mut image = vesta_profile::install(&upp).unwrap();
    let app = image.applets[0].aid().to_vec();
    let package = image.applets[0].package_aid().to_vec();
    let transfer = |tag, id: &[u8], owner: u8| {
        let mut fields = tlv(0x4f, id);
        wire::put(&mut fields, 0x4f, &domain(owner));
        tlv(u16::from(tag), &fields)
    };
    assert!(image.applets[0].set_locked(true));
    let records = [
        transfer(EXTRADITE_LOAD_RECORD, &package, 101),
        transfer(EXTRADITE_APPLET_RECORD, &app, 101),
        transfer(EXTRADITE_LOAD_RECORD, &package, 102),
    ];
    let transport = ApduTransport::T0;
    for record in &records {
        image.apply_gp_record(record, transport).unwrap();
    }
    let instances = [(app.clone(), image.applets[0].modified_fields().unwrap())]
        .into_iter()
        .collect();
    let packages = image
        .modified_package_fields()
        .map(|(aid, state)| (aid.to_vec(), state))
        .collect();
    let mut reopened = restore_with_gp_records(
        &upp,
        transport,
        |_| panic!("constructor replayed"),
        &instances,
        &packages,
        &records,
    )
    .unwrap();
    assert!(reopened.applets[0].is_locked());
    let file = reopened.load_files().find(|f| f.aid == package).unwrap();
    assert_eq!(file.security_domain, Some(domain(102).as_slice()));
    assert_eq!(
        reopened.applets[0].security_domain(),
        Some(domain(101).as_slice())
    );
    // A provisioned CAP leaves a deletion marker and releases both migration records.
    let expected = (2 + package.len()) as i32 - (records[0].len() + records[2].len()) as i32;
    assert_eq!(reopened.load_deletion_size_change(&package), Some(expected));
    reopened.delete_gp_load_with_instances(&package).unwrap();
    let removed = reopened.removed_gp_records();
    assert_eq!(removed.len(), records.len());
    assert!(records.iter().all(|r| removed.contains(r)));
    let restore_deleted = |journal: &[Vec<u8>]| {
        restore_with_gp_records(
            &upp,
            transport,
            |_| panic!("constructor replayed"),
            &Default::default(),
            &Default::default(),
            journal,
        )
    };
    let deletions = reopened.pending_gp_records();
    let stale = [core::slice::from_ref(&records[0]), deletions].concat();
    assert!(matches!(
        restore_deleted(&stale),
        Err(vesta_profile::Error::Conflict)
    ));
    let deleted = restore_deleted(deletions).unwrap();
    assert!(deleted.applets.is_empty());
    assert!(!deleted.load_files().any(|f| f.aid == package));
}

#[test]
fn extradition_policy_distinguishes_ancestors_siblings_and_separate_hierarchies() {
    use vesta_profile::security_domain::{
        ExtraditionContent::Application, ExtraditionDirection::*,
    };
    let domains = [
        domain_pe(110, Some(110), 15),
        domain_pe(111, Some(110), 15),
        domain_with_parameters(112, Some(111), 15, &[0x80], &[0x82, 1, 0x80, 0x87, 1, 0xc0]),
        domain_pe(113, Some(110), 15),
    ]
    .concat();
    let profile = profile_with_domains(&domains);
    let sd = profile
        .image
        .security_domains()
        .find(|sd| sd.aid.last() == Some(&112))
        .unwrap();
    for (actor, ancestor, same_tree) in [
        (100, false, false),
        (110, true, true),
        (111, true, true),
        (113, false, true),
    ] {
        let actor = [0xf0, 1, 2, 3, 4, actor];
        assert_eq!(
            profile
                .image
                .accepts_extradition(&sd, &actor, Incoming, Application),
            Ok(ancestor)
        );
        assert_eq!(
            profile
                .image
                .accepts_extradition(&sd, &actor, Outgoing, Application),
            Ok(same_tree)
        );
    }
}

#[test]
fn explicit_owner_records_reject_replay_against_a_different_source() {
    use vesta_profile::security_domain::{EXTRADITE_APPLET_RECORD, EXTRADITE_FROM_RECORD};
    let domain = |suffix| [0xf0, 1, 2, 3, 4, suffix];
    let mut image = profile_with_domains(&associated_echo(&domain(100), &domain(101))).image;
    let mut mutation = tlv(0x4f, image.applets[0].aid());
    wire::put(&mut mutation, 0x4f, &domain(103));
    let mut body = tlv(0x4f, &domain(101));
    wire::put(&mut body, EXTRADITE_APPLET_RECORD.into(), &mutation);
    let record = tlv(EXTRADITE_FROM_RECORD.into(), &body);
    image
        .apply_gp_record(&record, vesta_profile::ApduTransport::T0)
        .unwrap();
    assert_eq!(
        image.applets[0].security_domain(),
        Some(domain(103).as_slice())
    );
    assert_eq!(
        image.apply_gp_record(&record, vesta_profile::ApduTransport::T0),
        Err(vesta_profile::Error::Conflict)
    );
}

#[test]
fn ara_transfer_charges_the_explicit_association_and_preserves_client_state() {
    let client = b"owned";
    let mut profile = profile_with_domains(&[]);
    profile.details.ara = Some(
        crate::AraRules::with_clients(&[], [9; 8], [(client.as_slice(), &[][..], true)]).unwrap(),
    );
    profile.details.ara_client_registry.set_locked(client, true);
    let initial_size = profile.details.size;
    let mut card = Card::new(crate::Eid::EXAMPLE);
    card.add_profile(profile).unwrap();
    let transfer = |card: &mut Card, destination: &[u8]| {
        card.apply_registry_change(
            0,
            content::RegistryChange::AraClientTransfer {
                aid: client.to_vec(),
                destination: destination.to_vec(),
            },
            None,
        )
    };
    let check = |card: &Card, owner: Option<&[u8]>| {
        let profile = &card.profiles[0];
        let registry = &profile.details.ara_client_registry;
        assert_eq!(registry.owner(client), owner);
        assert_eq!(
            profile.details.size as usize,
            initial_size as usize + registry.association_bytes()
        );
        assert!(registry.is_locked(client));
        let rules = profile.details.ara.as_ref().unwrap();
        assert_eq!(rules.client(client), Some([].as_slice()));
        assert_eq!(rules.refresh, [9; 8]);
        assert!(profile.image.pending_gp_records().is_empty());
    };
    card.free_nvm_bytes = 5;
    assert_eq!(transfer(&mut card, b"target"), Err(Sw(0x6a84)));
    check(&card, None);
    card.free_nvm_bytes = 6;
    transfer(&mut card, b"target").unwrap();
    check(&card, Some(b"target"));
    assert_eq!(card.free_nvm_bytes, 0);
    transfer(&mut card, b"short").unwrap();
    check(&card, Some(b"short"));
    assert_eq!(card.free_nvm_bytes, 1);
}

#[test]
fn ara_personalization_requires_the_owner_and_honors_open_restrictions() {
    struct Authenticated;
    impl crate::AraManagement for Authenticated {
        fn current_security_level(&self) -> u8 {
            0x81
        }

        fn open(&mut self, _: [u8; 4], data: &[u8]) -> Result<Vec<u8>> {
            Ok(data.to_vec())
        }
    }
    let sd = domain_with_privileges(110, None, 15, &[0x80, 0x4c, 0]);
    let mut profile = profile_with_domains(&sd);
    let client = b"owned";
    let policy = include_bytes!("../../../../vesta-testkit/fixtures/ara-client-policy.ber");
    profile.details.ara = Some(
        crate::AraRules::with_clients(&[], [0; 8], [(client.as_slice(), &policy[3..], false)])
            .unwrap(),
    );
    let owner = profile
        .image
        .security_domains()
        .next()
        .unwrap()
        .aid
        .to_vec();
    let mut card = Card::new(crate::Eid::EXAMPLE);
    card.add_profile(profile).unwrap();
    card.power_on();
    let select = |card: &mut Card, channel, aid: &[u8]| {
        let mut command = vec![channel, 0xa4, 4, 0x0c, aid.len() as u8];
        command.extend(aid);
        assert_eq!(card.transmit(&command), [0x90, 0]);
    };
    let authenticate = |card: &mut Card, channel: usize| {
        card.port.channels[channel]
            .as_mut()
            .unwrap()
            .domain
            .as_mut()
            .unwrap()
            .secure = Some(alloc::boxed::Box::new(Authenticated));
    };
    let mut install = vec![0x84, 0xe6, 0x20, 0, 15, 0, 0, 9];
    install.extend(crate::ARA_M_AID);
    install.extend([0; 4]);
    let issuer = [0xf0, 1, 2, 3, 4, 110];
    let mut install_client = vec![0x84, 0xe6, 0x20, 0, 11, 0, 0, 5];
    install_client.extend(client);
    install_client.extend([0; 4]);
    select(&mut card, 0, &issuer);
    authenticate(&mut card, 0);
    assert_eq!(card.transmit(&install), [0x69, 0x82]);
    assert_eq!(card.transmit(&install_client), [0x69, 0x82]);
    select(&mut card, 0, &owner);
    assert_eq!(card.transmit(&install), [0x69, 0x82]);
    authenticate(&mut card, 0);
    assert_eq!(card.transmit(&install), [0, 0x90, 0]);
    let get = [0x84, 0xe2, 0x91, 0, 2, 0xf3, 0, 0];
    assert_eq!(card.transmit(&get), [0xff, 0x40, 0, 0x90, 0]);
    assert_eq!(card.transmit(&get), [0x69, 0x85]);
    assert_eq!(card.transmit(&install_client), [0, 0x90, 0]);
    assert_eq!(
        card.transmit(&get),
        [policy.as_slice(), &[0x90, 0]].concat()
    );
    assert_eq!(card.transmit(&install_client), [0, 0x90, 0]);
    let first = [0x84, 0xe2, 0x91, 0, 7, 0xe7, 3, 0, 0, 3, 0xf3, 0, 0];
    assert_eq!(card.transmit(&first), [0xff, 0x40, 13, 0x90, 0]);
    assert_eq!(card.transmit(&install), [0, 0x90, 0]);
    let resume = [0x84, 0xe2, 0x91, 0, 7, 0xe7, 3, 0, 3, 8, 0xf5, 0, 0];
    assert_eq!(card.transmit(&resume), [0x69, 0x85]);
    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    select(&mut card, 1, &issuer);
    authenticate(&mut card, 1);
    assert_eq!(card.transmit(&install), [0, 0x90, 0]);
    let restrict = [
        0x85, 0xe6, 0x40, 0, 11, 0, 0, 0, 0, 5, 0xef, 3, 0xd9, 1, 0x20, 0, 0,
    ];
    assert_eq!(card.transmit(&restrict), [0x6a, 0x84]);
    assert_eq!(card.transmit(&get), [0xff, 0x40, 0, 0x90, 0]);
    assert_eq!(card.transmit(&install), [0, 0x90, 0]);
    card.free_nvm_bytes = 3;
    assert_eq!(card.transmit(&restrict), [0, 0x90, 0]);
    assert_eq!(card.free_nvm_bytes, 0);
    assert_eq!(card.transmit(&restrict), [0, 0x90, 0]);
    assert_eq!(card.transmit(&get), [0x69, 0x85]);
    assert_eq!(card.transmit(&install), [0x69, 0x85]);
}

#[test]
fn ram_ara_read_blocks_survive_device_queries_and_end_on_direct_management() {
    let mut profile = profile_with_domains(&[]);
    profile.details.ara = Some(Default::default());
    let mut card = Card::new(crate::Eid::EXAMPLE);
    card.add_profile(profile).unwrap();
    card.power_on();
    let mut begin = vec![0x80, 0xe6, 0x20, 0, 15, 0, 0, 9];
    begin.extend(crate::ARA_M_AID);
    begin.extend([0; 3]);
    let first = [0x80, 0xe6, 0xa0, 0, 2, 0, 0];
    assert_eq!(
        card.execute_ota_script([0; 3], &first, 256).unwrap(),
        [1, 0x90, 0]
    );
    // A different INSTALL operation aborts the outstanding personalization chain.
    assert_eq!(
        card.execute_ota_script([0; 3], &[0x80, 0xe6, 2, 0, 1, 0], 256)
            .unwrap(),
        [1, 0x69, 0x85]
    );
    assert_eq!(
        card.execute_ota_script([0; 3], &first, 256).unwrap(),
        [1, 0x90, 0]
    );
    let mut last = vec![0x80, 0xe6, 0x20, 0, 13];
    last.extend_from_slice(&begin[7..]);
    last.extend_from_slice(&[0, 0xc0, 0, 0, 1]);
    assert_eq!(
        card.execute_ota_script([0; 3], &last, 256).unwrap(),
        [2, 0x90, 0, 0]
    );
    let read = |card: &mut Card, offset, tag| {
        let query = [0x80, 0xe2, 0x91, 0, 7, 0xe7, 3, 0, offset, 1, tag, 0];
        let get = [0, 0xc0, 0, 0, 0];
        let script = [&begin[..], &query, &get].concat();
        card.execute_ota_script([0; 3], &script, 256).unwrap()
    };
    assert_eq!(read(&mut card, 0, 0xf3), [3, 0x90, 0, 0xff]);
    card.activate_ara(0, crate::ARA_M_AID).unwrap();
    assert_eq!(
        card.transmit(&[0x80, 0xca, 0xff, 0x40, 0]),
        [0xff, 0x40, 0, 0x90, 0]
    );
    assert_eq!(read(&mut card, 1, 0xf5), [3, 0x90, 0, 0x40]);

    // Enter the plaintext management path after authentication, as in ara_manage.
    let direct = Command::parse(&[0x80, 0xe2, 0x91, 0, 2, 0xf3, 0, 0]).unwrap();
    let reply = card.ara_store(
        &mut crate::ara::StoreTarget::Terminal(0),
        &direct,
        direct.data,
        &mut crate::Unsupported,
    );
    assert_eq!(reply, Ok((vec![0xff, 0x40, 0], 0x9000)));
    assert_eq!(read(&mut card, 2, 0xf5), [2, 0x69, 0x85]);
}
