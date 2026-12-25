use super::*;

#[test]
fn load_request_honors_authorization_dap_ciphering_and_open_restrictions() {
    let request = [5, 0xf0, 0x56, 0x45, 0x53, 0x54, 0, 0, 0, 0];
    let c = Command {
        cla: 0x84,
        ins: 0xe6,
        p1: 2,
        p2: 0,
        data: &[],
        le: Some(256),
        extended: false,
    };
    let mut profile =
        profile_with_domains(&domain_with_privileges(110, None, 15, &[0x80, 0x40, 0]));
    let mut sd = profile.image.security_domains().last().unwrap();
    for privileges in [
        &[0x80][..],
        &[0xa0, 0x40, 0],
        &[0xc0, 0x40, 0],
        &[0x80, 0x40, 0x40],
    ] {
        sd.privileges = privileges;
        let mut next = None;
        assert_eq!(
            content::command(
                &mut crate::Unsupported,
                &sd,
                &profile,
                &c,
                &request,
                (0, 0),
                &mut next
            ),
            Err(Sw(0x6982))
        );
        assert!(next.is_none());
    }
    let open = tlv(0xa4, &tlv(0xd9, &[2]));
    // OPEN personalization is profile-wide and may appear only on the MNO-SD.
    profile
        .image
        .provisioning
        .iter_mut()
        .find(|p| p.tag == 0xa6)
        .unwrap()
        .encoded_fields
        .extend(&open);
    let sd = profile.image.security_domains().last().unwrap();
    assert_eq!(
        content::command(
            &mut crate::Unsupported,
            &sd,
            &profile,
            &c,
            &request,
            (0, 0),
            &mut None
        ),
        Err(Sw::CONDITIONS)
    );
    let ssd = domain_pe(111, None, 15);
    let ssd = tlv(0xa6, &[wire::single(&ssd).unwrap().1, &open].concat());
    assert!(matches!(
        vesta_profile::install(&upp_with(&ssd)),
        Err(vesta_profile::Error::Conflict)
    ));
    let profile = profile_with_domains(&domain_with_privileges(111, None, 15, &[0xc1]));
    let mut sd = profile.image.security_domains().next().unwrap();
    sd.privileges = &[0x80, 0x40, 0];
    assert_eq!(
        content::command(
            &mut crate::Unsupported,
            &sd,
            &profile,
            &c,
            &request,
            (0, 0),
            &mut None
        ),
        Err(Sw(0x6982))
    );
}

#[test]
fn online_ssd_install_defaults_only_omitted_privilege_bytes() {
    let package = include_bytes!("../../../../vesta-testkit/fixtures/tca/8.2.6.15-v2.der");
    let aid = [0xf0, 1, 2, 3, 4, 5];
    let install = Command::parse(&[0x84, 0xe6, 12, 0, 0]).unwrap();
    let status = Command::parse(&[0x84, 0xf2, 0x40, 2, 0]).unwrap();
    let mut query = tlv(0x4f, &aid);
    wire::put(&mut query, 0x5c, &[0xc5]);
    for (requested, second) in [
        (&[0x80][..], 0x80),
        (&[0x80, 0, 0], 0),
        (&[0x80, 0x80, 0], 0x80),
    ] {
        let mut profile = card_profile(vesta_profile::install(package).unwrap());
        let issuer = profile.image.security_domains().next().unwrap();
        let mut data = Vec::new();
        for field in [
            issuer.package,
            issuer.module,
            &aid,
            requested,
            &[0xc9, 0],
            &[],
        ] {
            data.push(field.len() as u8);
            data.extend_from_slice(field);
        }
        let record = profile_record(
            content::command(
                &mut crate::Unsupported,
                &issuer,
                &profile,
                &install,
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
        let reopened = card_profile(
            vesta_profile::install(package)
                .unwrap()
                .restore_applet_state(
                    Default::default(),
                    &Default::default(),
                    &Default::default(),
                    &[record],
                )
                .unwrap(),
        );
        for card in [&profile, &reopened] {
            assert!(!card.image.domain_created_in_scp11c(&aid));
            let issuer = card.image.security_domains().next().unwrap();
            assert_eq!(
                get_status(
                    &mut DomainChannel::default(),
                    &issuer,
                    card,
                    &status,
                    &query
                ),
                Ok((tlv(0xe3, &tlv(0xc5, &[0x80, second, 0])), 0x9000))
            );
        }
    }
}

#[test]
fn native_ssd_install_verifies_both_daps_and_replays_lifecycle() {
    let package = include_bytes!("../../../../vesta-testkit/fixtures/tca/8.2.6.15-v2.der");
    let mut profile = card_profile(vesta_profile::install(package).unwrap());
    let command = |profile: &CardProfile, p1, data: &[u8]| {
        let issuer = profile.image.security_domains().next().unwrap();
        let c = Command {
            cla: 0x80,
            ins: 0xe6,
            p1,
            p2: 0,
            le: Some(256),
            extended: false,
            data,
        };
        content::command(
            &mut crate::Unsupported,
            &issuer,
            profile,
            &c,
            data,
            (1000, 1000),
            &mut None,
        )
        .map(|r| profile_record(r.unwrap()))
    };
    let install = [
        0x7, 0xa0, 0x0, 0x0, 0x1, 0x51, 0x53, 0x50, 0x8, 0xa0, 0x0, 0x0, 0x1, 0x51, 0x53, 0x50,
        0x41, 0x10, 0xa0, 0x0, 0x0, 0x5, 0x59, 0x10, 0x10, 0x1, 0x2, 0x73, 0x64, 0x56, 0x61, 0x6c,
        0x75, 0x65, 0x3, 0x80, 0x80, 0x0, 0x34, 0xc9, 0x7, 0x81, 0x2, 0x80, 0x0, 0x82, 0x1, 0xf0,
        0xea, 0x29, 0x80, 0xf, 0x1, 0x0, 0x1, 0x1, 0x0, 0x0, 0x2, 0x2, 0x1, 0x12, 0x3, 0x6c, 0x75,
        0x65, 0x0, 0xc3, 0x8, 0xed, 0x2c, 0x7a, 0xab, 0xf9, 0x99, 0x13, 0x64, 0x81, 0xc, 0x0, 0x1,
        0x0, 0x8, 0xa6, 0x9d, 0xb5, 0xfd, 0x76, 0xb2, 0xa0, 0xaa, 0x0,
    ];
    let target = &install[18..34];
    for reset in [&[1, 0x84][..], &[3, 0x84, 0x80, 0]] {
        let mut denied = install[..34].to_vec();
        denied.extend_from_slice(reset);
        denied.extend_from_slice(&install[38..]);
        assert_eq!(command(&profile, 4, &denied), Err(Sw::DATA));
    }
    assert!(profile.image.pending_gp_records().is_empty());
    assert!(profile.image.domain_grant(target).is_none());
    for offset in [install.len() - 2, install.len() - 16] {
        let mut wrong = install;
        wrong[offset] ^= 0x10;
        let record = command(&profile, 12, &wrong).unwrap();
        assert!(profile
            .image
            .apply_gp_record(&record, Default::default())
            .is_err());
        assert!(profile.image.pending_gp_records().is_empty());
    }
    let with_parameters = |parameters: &[u8]| {
        let mut data = install.to_vec();
        data[38] += parameters.len() as u8;
        data[40] += parameters.len() as u8;
        data.splice(48..48, parameters.iter().copied());
        data
    };
    assert_eq!(
        command(&profile, 4, &with_parameters(&[0xf5, 3, 0xd0, 1, 2])),
        Err(Sw::DATA)
    );
    let timeout = [0x8b, 5, 0x25, 3, 0, 0x10, 0];
    let name = [0xd6, 3, 1, b'a', 0];
    let parameters = [tlv(0xa5, &timeout), tlv(0xf5, &name)].concat();
    let mut with_grants = with_parameters(&parameters);
    let system = tlv(
        0xef,
        &[
            0x82, 2, 0x10, 0, 0x83, 2, 0x20, 0, 0xc7, 2, 8, 0, 0xd7, 2, 4, 0,
        ],
    );
    with_grants[38] += system.len() as u8;
    let at = 48 + parameters.len();
    with_grants.splice(at..at, system);
    let record = command(&profile, 4, &with_grants).unwrap();
    let budget = vesta_profile::security_domain::LoadMemory {
        nonvolatile: 8192,
        volatile: 4095,
    };
    assert_eq!(
        profile.image.apply_gp_record_with_session(
            &record,
            vesta_profile::AppletSession {
                instance_memory: Some(budget),
                ..vesta_profile::ApduTransport::T0.into()
            }
        ),
        Err(vesta_profile::Error::InsufficientMemory)
    );
    assert!(profile.image.domain_grant(target).is_none());
    profile
        .image
        .apply_gp_record(&record, Default::default())
        .unwrap();
    assert_eq!(
        profile.image.security_domains().last().unwrap().life_cycle,
        3
    );
    assert_eq!(command(&profile, 12, &install), Err(Sw::CONDITIONS));
    let mut select = vec![0, 0, 16];
    select.extend_from_slice(target);
    select.extend([1, 0, 0, 0]);
    let selectable = command(&profile, 8, &select).unwrap();
    profile
        .image
        .apply_gp_record(&selectable, Default::default())
        .unwrap();
    // An installed ARA-C keeps its domain association before F7 registration.
    let client = b"owned";
    profile.details.ara = Some(
        crate::AraRules::with_clients(&[], [0; 8], [(client.as_slice(), &[][..], false)]).unwrap(),
    );
    let deletion = |profile: &CardProfile| {
        let issuer = profile.image.security_domains().next().unwrap();
        let c = Command::parse(&[0x84, 0xe4, 0, 0]).unwrap();
        content::deletion(&issuer, profile, &c, &tlv(0x4f, target))
    };
    assert_eq!(
        deletion(&profile).unwrap().target,
        content::DeleteTarget::Domain
    );
    profile
        .details
        .ara_client_registry
        .transfer(client.to_vec(), target.to_vec());
    assert_eq!(deletion(&profile), Err(Sw::CONDITIONS));
    let mut fresh = vesta_profile::install(package)
        .unwrap()
        .restore_applet_state(
            Default::default(),
            &Default::default(),
            &Default::default(),
            &[record.clone(), selectable.clone()],
        )
        .unwrap();
    let sd = fresh.security_domains().last().unwrap();
    assert_eq!(sd.aid, target);
    assert_eq!(sd.life_cycle, 7);
    let defaults = fresh.management_data(&sd).unwrap();
    assert_eq!(defaults.administration_session, Some(timeout.as_slice()));
    assert_eq!(defaults.dns_resolution, Some(name.as_slice()));
    assert!(sd.scp80_keyset(1).is_none());
    assert_eq!(fresh.domain_deletion_size_change(target), Ok(18));
    assert_eq!(fresh.domain_grant(target).unwrap().nonvolatile, Some(8192));
    assert!(fresh.has_domain_instance_quota());
    assert_eq!(fresh.domain_memory_reservation().volatile, 4096);
    // Private RAM is already covered by the SSD’s own cumulative grant.
    fresh.delete_gp_domain(target).unwrap();
    assert!(!fresh.has_domain_instance_quota());
    assert!(fresh.security_domains().all(|s| s.aid != target));
    assert_eq!(
        fresh.domain_memory_reservation(),
        vesta_profile::security_domain::LoadMemory::ZERO
    );
    let delete = fresh.pending_gp_records().last().unwrap().clone();
    let restored = vesta_profile::install(package)
        .unwrap()
        .restore_applet_state(
            Default::default(),
            &Default::default(),
            &Default::default(),
            &[record.clone(), selectable, delete, record],
        )
        .unwrap();
    assert_eq!(restored.security_domains().last().unwrap().life_cycle, 3);
}

#[test]
fn registry_update_adds_irreversible_open_restrictions() {
    let extra = domain_with_privileges(110, None, 15, &[0x80, 0x48, 0]);
    let mut profile = profile_with_domains(&extra);
    let c = Command {
        cla: 0x84,
        ins: 0xe6,
        p1: 0x40,
        p2: 0,
        data: &[],
        le: Some(256),
        extended: false,
    };
    let request = |bits| [0, 0, 0, 0, 5, 0xef, 3, 0xd9, 1, bits, 0];
    let update = |profile: &CardProfile, data: &[u8]| {
        let domain = profile.image.security_domains().last().unwrap();
        content::command(
            &mut crate::Unsupported,
            &domain,
            profile,
            &c,
            data,
            (100, 0),
            &mut None,
        )
        .map(|c| c.map(profile_record))
    };
    let mut sd = profile.image.security_domains().last().unwrap();
    for privileges in [&[0x80, 0x08, 0][..], &[0x80, 0x40, 0], &[0xa0, 0x48, 0]] {
        sd.privileges = privileges;
        assert_eq!(
            content::command(
                &mut crate::Unsupported,
                &sd,
                &profile,
                &c,
                &request(2),
                (100, 0),
                &mut None
            ),
            Err(Sw(0x6982))
        );
    }
    let mut invalid = request(2);
    invalid[10] = 1;
    assert_eq!(
        update(&profile, &[&invalid[..], &[1]].concat()),
        Err(Sw::DATA)
    );
    assert_eq!(
        update(&profile, &[&request(2)[..], &[0]].concat()),
        Err(Sw::DATA)
    );
    let apply = |profile: &mut CardProfile, bits| {
        let record = update(profile, &request(bits)).unwrap().unwrap();
        profile
            .image
            .apply_gp_record(&record, vesta_profile::ApduTransport::T0)
            .unwrap();
    };
    apply(&mut profile, 2);
    let mut owner = profile.image.security_domains().next().unwrap();
    owner.privileges = &[0x80, 0x40, 0];
    let load = Command { p1: 2, ..c };
    assert_eq!(
        content::command(
            &mut crate::Unsupported,
            &owner,
            &profile,
            &load,
            &[],
            (100, 0),
            &mut None
        ),
        Err(Sw::CONDITIONS)
    );
    assert_eq!(update(&profile, &request(0)), Ok(None));
    assert_eq!(update(&profile, &request(2)), Ok(None));
    apply(&mut profile, 0x40);
    assert_eq!(profile.image.open_restrictions() & 0x42, 0x42);
    assert_eq!(update(&profile, &request(1)), Err(Sw::CONDITIONS));
    assert_eq!(profile.image.pending_gp_records().len(), 2);
}

#[test]
fn protected_load_sequence_and_install_publish_only_complete_entries() {
    struct Authenticated(bool);
    impl crate::AraManagement for Authenticated {
        fn is_scp11c(&self) -> bool {
            self.0
        }
        fn current_security_level(&self) -> u8 {
            0x81
        }

        fn open(&mut self, header: [u8; 4], protected: &[u8]) -> Result<Vec<u8>> {
            if matches!(header[1], 0xe4 | 0xe6) {
                assert_eq!(
                    header[2] & 0x80,
                    0,
                    "only the final block opens secure messaging"
                );
            }
            Ok(protected.into())
        }
    }
    let sd_aid = [0xf0, 1, 2, 3, 4, 110];
    let domain = domain_with_privileges(110, None, 15, &[0x80, 0x40, 0]);
    let mut card = Card::new(crate::Eid::EXAMPLE);
    let initial_free = 4096;
    card.free_nvm_bytes = initial_free;
    card.add_profile(profile_with_domains(&domain)).unwrap();
    card.power_on();
    let send = |card: &mut Card, cla, ins, p1, p2, data: &[u8]| {
        let mut cmd = vec![cla, ins, p1, p2, data.len() as u8];
        cmd.extend(data);
        cmd.push(0);
        card.transmit(&cmd)
    };
    for ch in 0..2 {
        if ch == 1 {
            assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
        }
        assert_eq!(send(&mut card, ch, 0xa4, 4, 0x0c, &sd_aid), [0x90, 0]);
        card.port.channels[ch as usize]
            .as_mut()
            .unwrap()
            .domain
            .as_mut()
            .unwrap()
            .secure = Some(alloc::boxed::Box::new(Authenticated(ch == 0)));
    }
    let pkg = [0xf0, 0x56, 0x45, 0x53, 0x54];
    let load_request = [pkg.len() as u8]
        .into_iter()
        .chain(pkg)
        .chain([0; 4])
        .collect::<Vec<_>>();
    let (_, mut pe) = wire::single(include_bytes!(
        "../../../../vesta-testkit/fixtures/javacard/terminal-profile.der"
    ))
    .unwrap();
    wire::take(&mut pe).unwrap();
    let (_, mut load) = wire::take(&mut pe).unwrap();
    wire::take(&mut load).unwrap(); // package AID, followed by C4
    let success = [0, 0x90, 0];
    // Long-form INSTALL data is accepted only after the last component.
    let provider = tlv(0xb6, &tlv(0x5f20, &[0x35; 260]));
    let mut long_request = load_request[..load_request.len() - 2].to_vec();
    long_request.extend([0x82, 0x01, (provider.len() - 256) as u8]);
    long_request.extend(provider);
    long_request.push(0);
    assert_eq!(
        send(&mut card, 0x84, 0xe6, 0x82, 0, &long_request[..170]),
        [0x90, 0]
    );
    assert_eq!(send(&mut card, 0x84, 0xe4, 0, 0, &pkg), [0x69, 0x85]);
    assert_eq!(
        send(&mut card, 0x84, 0xe6, 0x82, 0, &long_request[..170]),
        [0x90, 0]
    );
    assert_eq!(
        send(&mut card, 0x84, 0xe6, 2, 0, &long_request[170..]),
        success
    );
    assert_eq!(send(&mut card, 0x84, 0xe6, 2, 0, &load_request), success);
    assert_eq!(send(&mut card, 0x85, 0xe8, 0, 0, &load[..10]), [0x69, 0x85]);
    assert_eq!(send(&mut card, 0x84, 0xe8, 0, 1, &load[..10]), [0x6a, 0x80]);
    assert_eq!(send(&mut card, 0x84, 0xe8, 0, 0, &load[..10]), [0x69, 0x85]);
    assert!(card.profiles()[0].image.pending_gp_records().is_empty());
    use sha2::{Digest, Sha256};
    let mut hashed = load_request[..7].to_vec();
    hashed.push(32);
    hashed.extend(Sha256::digest(wire::single(load).unwrap().1));
    hashed.extend([0, 0]);
    assert_eq!(send(&mut card, 0x84, 0xe6, 2, 0, &hashed), success);
    assert_eq!(
        send(&mut card, 0x84, 0xe8, 0x80, 0, &[0xc4, 1, 0]),
        [0x69, 0x82]
    );
    for cla in [0x84, 0x85] {
        assert_eq!(send(&mut card, cla, 0xe6, 2, 0, &hashed), success);
    }
    // C6 and C8 draw on the same persistent store. A failed request
    // leaves no LOAD sequence open on that channel.
    let load_with_minima = |code: u16, ram: u16, data: u16| {
        let mut request = hashed[..hashed.len() - 2].to_vec();
        let mut fields = tlv(0xc6, &code.to_be_bytes());
        wire::put(&mut fields, 0xc7, &ram.to_be_bytes());
        wire::put(&mut fields, 0xc8, &data.to_be_bytes());
        let params = tlv(0xef, &fields);
        request.push(params.len() as u8);
        request.extend(params);
        request.push(0);
        request
    };
    card.free_ram_bytes = 32;
    for request in [
        load_with_minima(3000, 32, 1097),
        load_with_minima(3000, 33, 1096),
    ] {
        assert_eq!(send(&mut card, 0x84, 0xe6, 2, 0, &request), [0x6a, 0x84]);
        assert_eq!(send(&mut card, 0x84, 0xe8, 0, 0, &load[..10]), [0x69, 0x85]);
    }
    assert_eq!(card.transmit(&[0x84, 0x12, 0, 0x80]), [0x90, 0]);
    assert_eq!(
        send(
            &mut card,
            0x84,
            0xe6,
            2,
            0,
            &load_with_minima(3000, 32, 1096)
        ),
        success
    );
    assert_eq!(card.free_nvm_bytes, initial_free);
    let mut blocks = load.chunks(200).peekable();
    for index in 0u8.. {
        let block = blocks.next().unwrap();
        let last = blocks.peek().is_none();
        assert_eq!(
            send(
                &mut card,
                0x84,
                0xe8,
                if last { 0xff } else { 0x7f },
                index,
                block
            ),
            success
        );
        if last {
            break;
        }
    }
    assert_eq!(
        send(&mut card, 0x85, 0xe8, 0x80, 0, &[0xc4, 0]),
        [0x69, 0x85]
    );
    let app = [pkg.as_slice(), &[1, 1]].concat();
    let mut install = load_request[..6].to_vec();
    install.extend([6]);
    install.extend(&app[..6]);
    install.push(7);
    install.extend(&app);
    install.extend([
        1, 0, 14, 0xc9, 0, 0xea, 10, 0x80, 8, 0x20, 0, 0, 0, 0, 0, 0, 0, 0,
    ]);
    // The other channel may use the ELF only once the producer commits it.
    assert_eq!(send(&mut card, 0x85, 0xe6, 12, 0, &install), [0x69, 0x85]);
    assert_eq!(card.transmit(&[0x84, 0x12, 0, 0x81]), [0x90, 0]);
    let mut invalid_priority = install.clone();
    let priority_index = invalid_priority.len() - 9;
    invalid_priority[priority_index] = 0;
    assert_eq!(
        send(&mut card, 0x84, 0xe6, 12, 0, &invalid_priority),
        [0x6a, 0x80]
    );
    assert!(card.profiles()[0].image.applets.is_empty());
    let after_load = card.free_nvm_bytes;
    assert_eq!(card.profiles()[0].details.size, initial_free - after_load);
    card.free_nvm_bytes = 0;
    assert_eq!(send(&mut card, 0x84, 0xe6, 12, 0, &install), [0x6a, 0x84]);
    assert!(card.profiles()[0].image.applets.is_empty());
    assert_eq!(card.profiles()[0].details.size, initial_free - after_load);
    card.free_nvm_bytes = after_load;
    assert_eq!(card.transmit(&[0x80, 0x10, 0, 0, 2, 0x23, 0xa7]), [0x90, 0]);
    assert_eq!(send(&mut card, 0x85, 0xe6, 12, 0, &install), success);
    assert_eq!(send(&mut card, 0x84, 0xe6, 12, 0, &install), [0x69, 0x85]);
    assert_eq!(card.profiles()[0].image.pending_gp_records().len(), 2);
    assert_eq!(card.profiles()[0].image.applets[0].toolkit_priority(), 0x20);
    // A separate install commits an INSTALLED instance. Making it selectable
    // changes its snapshot without constructing a second instance.
    assert_eq!(card.transmit(&[0x80, 0x10, 0, 0, 1, 0x51]), [0x90, 0]);
    let mut second = app.clone();
    second[6] = 2;
    let instance_offset = 1 + pkg.len() + 1 + (app.len() - 1) + 1;
    install[instance_offset..instance_offset + second.len()].copy_from_slice(&second);
    let params_len = instance_offset + second.len() + 2;
    let reference = tlv(0xb6, &tlv(0x5f20, b"provider"));
    install[params_len] += reference.len() as u8;
    install.splice(install.len() - 1..install.len() - 1, reference);

    assert_eq!(send(&mut card, 0x84, 0xe6, 4, 0, &install), success);
    assert_eq!(card.profiles()[0].image.applets[0].provider(), None);
    assert_eq!(
        card.profiles()[0].image.applets[1].provider(),
        Some(b"provider".as_slice())
    );
    assert_eq!(send(&mut card, 1, 0xa4, 4, 0x0c, &second), [0x69, 0x85]);
    let mut promote = [[0, 0, 7].as_slice(), second.as_slice(), &[1, 0]].concat();
    let reference = tlv(0xb6, &tlv(0x5f20, b"new provider"));
    promote.push(reference.len() as u8);
    promote.extend(reference);
    promote.push(0);
    let before_promote = card.free_nvm_bytes;
    card.free_nvm_bytes = 0;
    assert_eq!(send(&mut card, 0x84, 0xe6, 8, 0, &promote), [0x6a, 0x84]);
    assert_eq!(card.profiles()[0].image.applets[1].life_cycle(), 3);
    assert_eq!(
        card.profiles()[0].image.applets[1].provider(),
        Some(b"provider".as_slice())
    );
    card.free_nvm_bytes = before_promote;
    assert_eq!(send(&mut card, 0x84, 0xe6, 8, 0, &promote), success);
    assert_eq!(
        card.profiles()[0].image.applets[1].provider(),
        Some(b"new provider".as_slice())
    );
    assert_eq!(send(&mut card, 0x84, 0xe6, 8, 0, &promote), [0x69, 0x85]);
    assert_eq!(send(&mut card, 1, 0xa4, 4, 0x0c, &second), [0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x46, 0, 0, 2]), [0, 0x51, 0x90, 0]);
    assert_eq!(card.profiles()[0].image.pending_gp_records().len(), 4);
    let profile = &card.profiles()[0];
    let committed = profile
        .image
        .pending_gp_records()
        .iter()
        .map(Vec::len)
        .sum::<usize>();
    assert_eq!(profile.details.size as usize, committed);
    assert_eq!(card.free_nvm_bytes, initial_free - profile.details.size);
    assert_eq!(send(&mut card, 1, 0xa4, 4, 0x0c, &app), [0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x46, 0, 0, 2]), [0xa7, 0x23, 0x90, 0]);
    let remove = tlv(0x4f, &app);
    assert_eq!(send(&mut card, 0x84, 0xe4, 0, 0, &remove), [0x69, 0x85]);
    assert_eq!(send(&mut card, 1, 0xa4, 4, 0x0c, &second), [0x90, 0]);
    let first = [0x84, 0xe4, 0x80, 0, 1, 0x4f];
    assert_eq!(card.transmit(&first), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xc0, 0, 0, 1]), [0x69, 0x85]);
    assert_eq!(
        send(&mut card, 0x84, 0xe4, 0, 0, &remove[1..]),
        [0x6a, 0x80]
    );
    assert_eq!(card.transmit(&first), [0x90, 0]);
    assert_eq!(send(&mut card, 0x84, 0xe4, 0x80, 0, &[1; 40]), [0x6a, 0x86]);
    assert_eq!(card.transmit(&first), [0x90, 0]);
    assert_eq!(card.transmit(&[0x84, 0xe4, 0, 0, 2, 1]), [0x67, 0]);
    assert_eq!(
        send(&mut card, 0x84, 0xe4, 0, 0, &remove[1..]),
        [0x6a, 0x80]
    );
    // JCRE §11.3.4.1 rejects deletion while the sibling's package context is active.
    assert_eq!(send(&mut card, 0x84, 0xe4, 0, 0, &remove), [0x69, 0x85]);
    assert_eq!(send(&mut card, 1, 0xa4, 4, 0x0c, &sd_aid), [0x90, 0]);
    assert_eq!(card.transmit(&first), [0x90, 0]);
    // Keep the final response queued to inspect the cursor before the next CAT dispatch.
    card.port.last_available_subscriber = Some((0x20, 1));
    let tail = &remove[1..];
    let delete = [&[0x84, 0xe4, 0, 0, tail.len() as u8][..], tail].concat();
    assert_eq!(card.transmit(&delete), [0x61, 1]);
    assert_eq!(card.port.last_available_subscriber, Some((0x20, 0)));
    // CCID T=0 readers can echo the protected command's CLA.
    assert_eq!(card.transmit(&[0x84, 0xc0, 0, 0, 2]), [0x6c, 1]);
    assert_eq!(card.transmit(&[0x84, 0xc0, 0, 0, 1]), success);
    assert_eq!(send(&mut card, 0x84, 0xe4, 0, 0, &remove), [0x6a, 0x88]);

    // The selected instance vetoes deletion of the entire load file. The
    // other instance, its journal record, and the available NVM survive.
    install[instance_offset..instance_offset + app.len()].copy_from_slice(&app);
    assert_eq!(send(&mut card, 0x84, 0xe6, 12, 0, &install), success);
    assert_eq!(send(&mut card, 1, 0xa4, 4, 0x0c, &second), [0x90, 0]);
    assert_eq!(card.transmit(&[0x81, 0x46, 0, 0, 2]), [0, 0x51, 0x90, 0]);
    let package = tlv(0x4f, &pkg);
    let before = card.free_nvm_bytes;
    assert_eq!(send(&mut card, 0x84, 0xe4, 0, 0x80, &package), [0x69, 0x85]);
    assert_eq!(card.profiles()[0].image.applets.len(), 2);
    assert_eq!(card.free_nvm_bytes, before);
    assert_eq!(card.transmit(&[0, 0x70, 0x80, 1]), [0x90, 0]);
    // Changing P2 invalidates a sequence, so its tail cannot resume it.
    assert_eq!(
        send(&mut card, 0x84, 0xe4, 0x80, 0x80, &package[..1]),
        [0x90, 0]
    );
    assert_eq!(
        send(&mut card, 0x84, 0xe4, 0, 0, &package[1..]),
        [0x69, 0x85]
    );
    assert_eq!(
        send(&mut card, 0x84, 0xe4, 0, 0x80, &package[1..]),
        [0x6a, 0x80]
    );
    assert_eq!(
        send(&mut card, 0x84, 0xe4, 0x80, 0x80, &package[..1]),
        [0x90, 0]
    );
    assert_eq!(send(&mut card, 0x84, 0xe4, 0, 0x80, &package[1..]), success);
    let profile = &card.profiles()[0];
    assert!(profile.image.applets.is_empty());
    assert!(profile.image.dynamic_load_size(&pkg).is_none());
    assert!(profile.image.pending_gp_records().is_empty());
    assert_eq!(profile.details.size, 0);
    assert_eq!(card.free_nvm_bytes, initial_free);
}
