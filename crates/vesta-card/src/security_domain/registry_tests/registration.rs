use super::*;

#[test]
fn gp_open_without_registration_selects_issuer_with_mf_as_current_directory() {
    let profile = profile_with_domains(&[]);
    let issuer = profile
        .image
        .security_domains()
        .next()
        .unwrap()
        .aid
        .to_vec();
    let mut card = Card::new(crate::Eid::EXAMPLE);
    card.add_profile(profile).unwrap();
    card.power_on();
    let select_ssd = [0, 0xa4, 4, 12, 6, 0xf0, 1, 2, 3, 4, 100];
    assert_eq!(card.transmit(&select_ssd), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    let opened = card.port.channels[1].as_ref().unwrap();
    assert_eq!(opened.aid, issuer);
    assert!(opened.domain.is_some());
    assert!(opened.directory.is_empty());
}

#[test]
fn registry_update_assigns_contact_channels_to_owned_applications() {
    let parent = [0xf0, 1, 2, 3, 4, 110];
    let child = [0xf0, 1, 2, 3, 4, 111];
    let privileges = [0x80, 0x40, 0];
    let extra = [
        domain_with_privileges(110, None, 15, &privileges),
        domain_with_privileges(111, Some(110), 15, &privileges),
        associated_echo(&parent, &parent),
    ]
    .concat();
    let mut profile = profile_with_domains(&extra);
    let app = profile.image.applets[0].aid().to_vec();
    let install = Command::parse(&[0x84, 0xe6, 0x40, 0, 0]).unwrap();
    let update = |profile: &CardProfile, actor: &[u8], target: &[u8], parameter| {
        let sd = profile
            .image
            .security_domains()
            .find(|sd| sd.aid == actor)
            .unwrap();
        let mut data = vec![0, 0, target.len() as u8];
        data.extend(target);
        data.extend([0, 5, 0xef, 3, 0xcf, 1, parameter, 0]);
        content::command(
            &mut crate::Unsupported,
            &sd,
            profile,
            &install,
            &data,
            (256, 0),
            &mut None,
        )
        .map(|c| c.map(profile_record))
    };
    assert_eq!(update(&profile, &child, &app, 0x41), Err(Sw(0x6982)));
    assert_eq!(update(&profile, &parent, &[], 0x41), Err(Sw::DATA));
    for (parameter, sw) in [(0x81, Sw(0x6a81)), (0x40, Sw(0x6a81)), (0x54, Sw::DATA)] {
        assert_eq!(update(&profile, &parent, &app, parameter), Err(sw));
    }
    assert_eq!(
        update(&profile, &parent, &app, 0x61),
        update(&profile, &parent, &app, 0x41)
    );
    assert_eq!(update(&profile, &parent, &app, 0x1f), Ok(None));
    let issuer = profile
        .image
        .security_domains()
        .next()
        .unwrap()
        .aid
        .to_vec();
    let initial = tlv(
        u16::from(vesta_profile::security_domain::IMPLICIT_CHANNEL_RECORD),
        &[&[1][..], &issuer].concat(),
    );
    profile
        .image
        .apply_gp_record(&initial, Default::default())
        .unwrap();
    assert_eq!(
        profile.image.implicit_application(1),
        Some(issuer.as_slice())
    );

    for (aid, parameter) in [
        (app.as_slice(), 0x41),
        (&child[..], 0x42),
        (&app, 0x43),
        (&app, 0x53),
    ] {
        let record = update(&profile, &parent, aid, parameter).unwrap().unwrap();
        profile
            .image
            .apply_gp_record(&record, Default::default())
            .unwrap();
        assert_eq!(update(&profile, &parent, aid, parameter), Ok(None));
    }
    assert_eq!(update(&profile, &parent, &child, 0x41), Err(Sw::CONDITIONS));
    assert_eq!(update(&profile, &parent, &app, 0), Err(Sw::CONDITIONS));
    let sd = profile
        .image
        .security_domains()
        .find(|sd| sd.aid == parent)
        .unwrap();
    let mut query = tlv(0x4f, &app);
    wire::put(&mut query, 0x5c, &[0xcf]);
    let status = Command::parse(&[0x84, 0xf2, 0x40, 2, 0]).unwrap();
    assert_eq!(
        get_status(&mut Default::default(), &sd, &profile, &status, &query),
        Ok((
            tlv(0xe3, &[0xcf, 1, 0x41, 0xcf, 1, 0x43, 0xcf, 1, 0x53]),
            0x9000
        ))
    );

    let mut card = Card::new(crate::Eid::EXAMPLE);
    card.add_profile(profile).unwrap();
    card.power_on();
    let open = [0, 0x70, 0, 0, 1];
    assert_eq!(card.transmit(&open), [1, 0x90, 0]);
    assert!(card.port.channels[1].as_ref().unwrap().aid.is_empty());
    assert_eq!(card.transmit(&[0, 0x70, 0x80, 1]), [0x90, 0]);
    let mut select = vec![0, 0xa4, 4, 12, parent.len() as u8];
    select.extend(parent);
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert_eq!(card.transmit(&open), [1, 0x90, 0]);
    assert_eq!(card.port.channels[1].as_ref().unwrap().aid, app);
    assert_eq!(card.transmit(&open), [2, 0x90, 0]);
    assert_eq!(card.port.channels[2].as_ref().unwrap().aid, child);
    assert_eq!(card.transmit(&open), [0x69, 0x85]);
    assert!(card.port.channels[3].is_none());
    assert_eq!(card.transmit(&[2, 0x70, 0, 0, 1]), [3, 0x90, 0]);
    assert_eq!(card.port.channels[3].as_ref().unwrap().aid, child);
    assert_eq!(card.transmit(&[0, 0x70, 0x80, 1]), [0x90, 0]);
    let image = &card.profiles()[0].image;
    image.applets[0].set_locked(true);
    let issuer = image.security_domains().next().unwrap().aid.to_vec();
    assert_eq!(card.transmit(&open), [1, 0x90, 0]);
    assert_eq!(card.port.channels[1].as_ref().unwrap().aid, issuer);
}

#[test]
fn implicit_registration_commits_with_install_or_promotion() {
    let owner = [0xf0, 1, 2, 3, 4, 110];
    let extra = [
        domain_with_privileges(110, None, 15, &[0x80, 0x40, 0]),
        associated_echo(&owner, &owner),
    ]
    .concat();
    let mut profile = profile_with_domains(&extra);
    let first = [0xf0, 1, 2, 3, 5, 1];
    let second = [0xf0, 1, 2, 3, 5, 2];
    let module = [0xf0, 0x56, 0x45, 0x53, 0x54, 1];
    let request = |p1: u8, target: &[u8], cf: Option<u8>, profile: &CardProfile| {
        let mut parameters = Vec::new();
        let (package, class) = if p1 == 8 {
            (&[][..], &[][..])
        } else {
            parameters.extend([0xc9, 0]);
            (&module[..5], &module[..])
        };
        if let Some(parameter) = cf {
            parameters.extend([0xef, 3, 0xcf, 1, parameter]);
        }
        let mut request = Vec::new();
        for value in [package, class, target, &[0][..], &parameters, &[]] {
            request.push(value.len() as u8);
            request.extend(value);
        }
        let raw = [0x84, 0xe6, p1, 0, 0];
        let command = Command::parse(&raw).unwrap();
        let sd = profile
            .image
            .security_domains()
            .find(|sd| sd.aid == owner)
            .unwrap();
        content::command(
            &mut crate::Unsupported,
            &sd,
            profile,
            &command,
            &request,
            (100, 0),
            &mut None,
        )
        .map(|c| c.map(profile_record))
    };
    let apply = |record: Vec<u8>, profile: &mut CardProfile| {
        profile
            .image
            .apply_gp_record(&record, Default::default())
            .unwrap();
    };
    assert_eq!(request(4, &first, Some(0x41), &profile), Err(Sw::DATA));
    apply(
        request(12, &first, Some(0x41), &profile).unwrap().unwrap(),
        &mut profile,
    );
    assert_eq!(
        profile.image.implicit_application(1),
        Some(first.as_slice())
    );
    assert_eq!(
        request(12, &second, Some(0x41), &profile),
        Err(Sw::CONDITIONS)
    );
    assert_eq!(profile.image.applets.len(), 2);
    apply(
        request(4, &second, None, &profile).unwrap().unwrap(),
        &mut profile,
    );
    assert_eq!(
        request(8, &second, Some(0x41), &profile),
        Err(Sw::CONDITIONS)
    );
    assert_eq!(profile.image.applets.last().unwrap().life_cycle(), 3);
    apply(
        request(8, &second, Some(0x42), &profile).unwrap().unwrap(),
        &mut profile,
    );
    assert_eq!(profile.image.applets.last().unwrap().life_cycle(), 7);
    assert_eq!(
        profile.image.implicit_application(2),
        Some(second.as_slice())
    );

    let mut fresh = profile_with_domains(&extra);
    for record in profile.image.pending_gp_records() {
        fresh
            .image
            .apply_gp_record(record, Default::default())
            .unwrap();
    }
    assert_eq!(fresh.image.implicit_application(1), Some(first.as_slice()));
    assert_eq!(fresh.image.implicit_application(2), Some(second.as_slice()));
}

#[test]
fn associated_domain_can_replace_its_childs_management_restrictions() {
    let privileges = &[0x80, 0x40, 0];
    let parent_id = [0xf0, 1, 2, 3, 4, 110];
    let child_id = [0xf0, 1, 2, 3, 4, 111];
    let domains = [
        domain_with_privileges(110, None, 15, privileges),
        domain_with_parameters(111, Some(110), 15, privileges, &[0x82, 2, 0, 0x80]),
    ]
    .concat();
    let mut profile = profile_with_domains(&domains);
    let command = Command {
        cla: 0x84,
        ins: 0xe6,
        p1: 0x40,
        p2: 0,
        data: &[],
        le: Some(256),
        extended: false,
    };
    let update = |p: &CardProfile, actor: &[u8], target: &[u8], bits| {
        let sd = p
            .image
            .security_domains()
            .find(|sd| sd.aid == actor)
            .unwrap();
        let mut data = vec![0, 0, target.len() as u8];
        data.extend(target);
        data.extend([0, 5, 0xef, 3, 0xd9, 1, bits, 0]);
        content::command(
            &mut crate::Unsupported,
            &sd,
            p,
            &command,
            &data,
            (256, 0),
            &mut None,
        )
        .map(|c| c.map(profile_record))
    };
    assert_eq!(update(&profile, &child_id, &parent_id, 2), Err(Sw(0x6982)));
    assert_eq!(update(&profile, &parent_id, b"absent", 2), Err(Sw::UNKNOWN));
    let load = |p: &CardProfile, actor: &[u8]| {
        let sd = p
            .image
            .security_domains()
            .find(|sd| sd.aid == actor)
            .unwrap();
        let request = [5, 1, 2, 3, 4, 5, 0, 0, 0, 0];
        content::command(
            &mut crate::Unsupported,
            &sd,
            p,
            &Command { p1: 2, ..command },
            &request,
            (256, 0),
            &mut None,
        )
        .map(|c| c.map(profile_record))
    };
    assert_eq!(load(&profile, &child_id), Ok(None));
    let mut cross_load = None;
    let parent = profile
        .image
        .security_domains()
        .find(|d| d.aid == parent_id)
        .unwrap();
    let request = [&[5, 1, 2, 3, 4, 5, 6][..], &child_id, &[0, 0, 0]].concat();
    assert_eq!(
        content::command(
            &mut crate::Unsupported,
            &parent,
            &profile,
            &Command { p1: 2, ..command },
            &request,
            (256, 0),
            &mut cross_load
        ),
        Ok(None)
    );
    for (bits, delta) in [(0x42, 9), (2, 0), (0, -9)] {
        let record = update(&profile, &parent_id, &child_id, bits)
            .unwrap()
            .unwrap();
        assert_eq!(profile.image.gp_record_size_change(&record), Ok(delta));
        profile
            .image
            .apply_gp_record(&record, vesta_profile::ApduTransport::T0)
            .unwrap();
        assert_eq!(
            profile.image.pending_gp_records().len(),
            usize::from(bits != 0)
        );
        assert_eq!(update(&profile, &parent_id, &child_id, bits), Ok(None));
        assert_eq!(load(&profile, &parent_id), Ok(None));
        assert_eq!(
            load(&profile, &child_id),
            if bits & 2 != 0 {
                Err(Sw::CONDITIONS)
            } else {
                Ok(None)
            }
        );
        if bits & 0x40 != 0 {
            // Another channel restricted the receiving SD after INSTALL [for load].
            let parent = profile
                .image
                .security_domains()
                .find(|d| d.aid == parent_id)
                .unwrap();
            let final_block = Command {
                ins: 0xe8,
                p1: 0x80,
                ..command
            };
            assert_eq!(
                content::command(
                    &mut crate::Unsupported,
                    &parent,
                    &profile,
                    &final_block,
                    &[0xc4, 1, 0],
                    (256, 0),
                    &mut cross_load
                ),
                Err(Sw::CONDITIONS)
            );
            assert!(cross_load.is_none());
            assert_eq!(
                update(&profile, &child_id, &child_id, 0),
                Err(Sw::CONDITIONS)
            );
        }
    }
}

#[test]
fn load_only_cap_reports_its_version_and_modules_to_owning_domain() {
    // Use the converter's load block, omitting the instance list.
    let (_, mut fields) = wire::single(include_bytes!(
        "../../../../vesta-testkit/fixtures/javacard/siblings.der"
    ))
    .unwrap();
    let mut load = Vec::new();
    for tag in [0xa0, 0xa1] {
        let (actual, value) = wire::take(&mut fields).unwrap();
        assert_eq!(actual, tag);
        wire::put(&mut load, tag, value);
    }
    let profile = profile_with_domains(&tlv(0xa8, &load));
    assert!(profile.image.applets.is_empty());
    let mno = profile.image.security_domains().next().unwrap();
    let sibling = profile
        .image
        .security_domains()
        .find(|d| d.aid.ends_with(&[103]))
        .unwrap();
    let mut channel = DomainChannel::default();
    let mut c = Command {
        cla: 0x84,
        ins: 0xf2,
        p1: 0x20,
        p2: 2,
        data: &[],
        le: Some(256),
        extended: false,
    };
    let query = [0x4f, 5, 0xf0, 0x56, 0x45, 0x53, 0x54];
    let mut fields = query.to_vec();
    wire::put(&mut fields, 0x9f70, &[1]);
    assert_eq!(
        get_status(&mut channel, &mno, &profile, &c, &query).unwrap(),
        (tlv(0xe3, &fields), 0x9000)
    );
    assert_eq!(
        get_status(&mut channel, &sibling, &profile, &c, &query),
        Err(Sw::UNKNOWN)
    );
    c.p1 = 0x10;
    for module in profile.image.load_files().next().unwrap().modules {
        wire::put(&mut fields, 0x84, module);
    }
    assert_eq!(profile.image.load_files().next().unwrap().modules.len(), 2);
    assert_eq!(
        get_status(&mut channel, &mno, &profile, &c, &query).unwrap(),
        (tlv(0xe3, &fields), 0x9000)
    );
    let query = [query.as_slice(), &[0x5c, 1, 0xce]].concat();
    assert_eq!(
        get_status(&mut channel, &mno, &profile, &c, &query).unwrap(),
        (tlv(0xe3, &[0xce, 2, 1, 0]), 0x9000)
    );
}

fn check_online_domain_registry(use_module: bool, install_provider: bool) {
    let package = include_bytes!("../../../../vesta-testkit/fixtures/tca/8.2.6.15-v2.der");
    let provider = tlv(0xb6, &tlv(0x5f20, b"owner"));
    let ordinary = [0xf0, 1, 2, 3, 4, 5];

    let mut profile = card_profile(vesta_profile::install(package).unwrap());
    let issuer = profile.image.security_domains().next().unwrap();
    let aid = if use_module { issuer.module } else { &ordinary }.to_vec();
    let mut journal = Vec::new();
    for mode in [4, 8] {
        let issuer = profile.image.security_domains().next().unwrap();
        let mut params = Vec::new();
        let (file, module, privileges) = if mode == 4 {
            params.extend([0xc9, 0]);
            (issuer.package, issuer.module, 0x80)
        } else {
            (&[][..], &[][..], 0)
        };
        if (mode == 4) == install_provider {
            params.extend_from_slice(&provider);
        }
        let mut data = Vec::new();
        for field in [file, module, &aid, &[privileges], &params, &[]] {
            data.push(field.len() as u8);
            data.extend_from_slice(field);
        }
        let header = [0x84, 0xe6, mode, 0, 0];
        let command = Command::parse(&header).unwrap();
        let record = profile_record(
            content::command(
                &mut crate::Unsupported,
                &issuer,
                &profile,
                &command,
                &data,
                (1000, 1000),
                &mut None,
            )
            .unwrap()
            .unwrap(),
        );
        profile
            .image
            .apply_gp_record(&record, Default::default())
            .unwrap();
        journal.push(record);
        let restored = card_profile(
            vesta_profile::install(package)
                .unwrap()
                .restore_applet_state(
                    Default::default(),
                    &Default::default(),
                    &Default::default(),
                    &journal,
                )
                .unwrap(),
        );
        for snapshot in [&profile, &restored] {
            let mut query = tlv(0x4f, &aid);
            wire::put(&mut query, 0x5c, &[0x9f, 0x70, 0x5f, 0x20]);
            let status = Command::parse(&[0x84, 0xf2, 0x40, 2, 0]).unwrap();
            let mut fields = tlv(0x9f70, &[if mode == 4 { 3 } else { 7 }]);
            if mode == 8 || install_provider {
                wire::put(&mut fields, 0x5f20, b"owner");
            }
            assert_eq!(
                get_status(
                    &mut DomainChannel::default(),
                    &snapshot.image.security_domains().next().unwrap(),
                    snapshot,
                    &status,
                    &query
                ),
                Ok((tlv(0xe3, &fields), 0x9000))
            );
        }
    }
}

#[test]
fn online_domain_registry_module_aid_as_application() {
    check_online_domain_registry(true, false);
}

#[test]
fn online_domain_registry_install_provider() {
    check_online_domain_registry(false, true);
}

#[test]
fn online_domain_registry_make_selectable_provider() {
    check_online_domain_registry(false, false);
}

fn online_reset_command(
    profile: &CardProfile,
    aid: &[u8],
    mode: u8,
    privilege: u8,
) -> Result<Vec<u8>> {
    let issuer = profile.image.security_domains().next().unwrap();
    let (file, module, parameters) = if mode == 8 {
        (&[][..], &[][..], &[][..])
    } else {
        (issuer.package, issuer.module, &[0xc9, 0][..])
    };
    let mut data = Vec::new();
    for field in [file, module, aid, &[privilege], parameters, &[]] {
        data.push(field.len() as u8);
        data.extend_from_slice(field);
    }
    let header = [0x84, 0xe6, mode, 0, 0];
    let change = content::command(
        &mut crate::Unsupported,
        &issuer,
        profile,
        &Command::parse(&header).unwrap(),
        &data,
        (1000, 1000),
        &mut None,
    )?;
    Ok(profile_record(change.unwrap()))
}

#[test]
fn online_reset_grant_at_selection_and_combined_install() {
    let original = include_bytes!("../../../../vesta-testkit/fixtures/tca/8.2.6.15-v2.der");
    let mut package = original.to_vec();
    let issuer_field = [0x82, 3, 0x82, 0xdc, 0];
    let offset = package
        .windows(issuer_field.len())
        .position(|v| v == issuer_field)
        .unwrap();
    package[offset + 2] |= 4;
    let aid = [0xf0, 1, 2, 3, 4, 5];
    let other = [0xf0, 1, 2, 3, 4, 6];
    for combined in [false, true] {
        let mut profile = card_profile(vesta_profile::install(&package).unwrap());
        let mut journal = Vec::new();
        let issuer = profile
            .image
            .security_domains()
            .next()
            .unwrap()
            .aid
            .to_vec();
        assert_eq!(online_reset_command(&profile, &aid, 4, 0x84), Err(Sw::DATA));
        let commands: &[(u8, u8)] = if combined {
            &[(12, 0x84)]
        } else {
            &[(4, 0x80), (8, 4)]
        };
        for &(mode, privilege) in commands {
            let record = online_reset_command(&profile, &aid, mode, privilege).unwrap();
            profile
                .image
                .apply_gp_record(&record, Default::default())
                .unwrap();
            journal.push(record);
        }
        let restored = card_profile(
            vesta_profile::install(&package)
                .unwrap()
                .restore_applet_state(
                    Default::default(),
                    &Default::default(),
                    &Default::default(),
                    &journal,
                )
                .unwrap(),
        );
        for snapshot in [&profile, &restored] {
            assert_eq!(
                online_reset_command(snapshot, &other, 12, 0x84),
                Err(Sw::CONDITIONS)
            );
            for (target, expected) in [(&issuer[..], [0x82, 0xdc, 0]), (&aid[..], [0x84, 0x80, 0])]
            {
                let mut query = tlv(0x4f, target);
                wire::put(&mut query, 0x5c, &[0xc5]);
                let header = [0x84, 0xf2, if target == issuer { 0x80 } else { 0x40 }, 2, 0];
                assert_eq!(
                    get_status(
                        &mut DomainChannel::default(),
                        &snapshot.image.security_domains().next().unwrap(),
                        snapshot,
                        &Command::parse(&header).unwrap(),
                        &query
                    ),
                    Ok((tlv(0xe3, &tlv(0xc5, &expected)), 0x9000))
                );
            }
        }
        profile.image.delete_gp_domain(&aid).unwrap();
        assert_ne!(
            profile.image.security_domains().next().unwrap().privileges[0] & 4,
            0
        );
        assert!(online_reset_command(&profile, &other, 12, 0x84).is_ok());
    }
    let profile = card_profile(vesta_profile::install(original).unwrap());
    assert_eq!(
        online_reset_command(&profile, &aid, 12, 0x84),
        Err(Sw::CONDITIONS)
    );
}
