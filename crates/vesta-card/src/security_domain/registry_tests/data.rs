use super::*;

// Add personalisation to the first (MNO) or an independent supplementary SD.
fn cat_tp_package(mno: bool, parameters: &[u8]) -> Vec<u8> {
    if !mno {
        let independent = domain_pe(101, Some(101), 15);
        let (_, fields) = wire::single(&independent).unwrap();
        return upp_with(&tlv(0xa6, &[fields, parameters].concat()));
    }
    let base = upp_with(&[]);
    let mut reader = base.as_slice();
    loop {
        let offset = base.len() - reader.len();
        let (tag, fields) = wire::take(&mut reader).unwrap();
        if tag == 0xa6 {
            let mut package = base[..offset].to_vec();
            wire::put(&mut package, tag, &[fields, parameters].concat());
            package.extend(reader);
            return package;
        }
    }
}

#[test]
#[cfg(feature = "rsp-v2")]
fn v25_service_metadata_update_is_atomic_queryable_and_deletable() {
    let mut card = Card::new(crate::Eid::EXAMPLE);
    card.add_profile(profile_with_domains(&[])).unwrap();
    card.power_on();
    assert_eq!(
        card.transmit(&[0x80, 0xaa, 0, 0, 5, 0xa9, 3, 0x83, 1, 7]),
        [0x90, 0]
    );
    let select = [&[0, 0xa4, 4, 12, 16][..], &crate::ISDR].concat();
    assert_eq!(card.transmit(&select), [0x90, 0]);
    card.free_nvm_bytes = 1024;
    let services = [0x30, 7, 0x80, 1, 42, 0xa1, 2, 4, 0];
    let command = tlv(0xbf22, &services);
    let query = [
        0x80, 0xe2, 0x91, 0, 7, 0xbf, 0x2d, 4, 0x5c, 2, 0xbf, 0x22, 0,
    ];
    let original = card.transmit(&query);
    assert_eq!(original, [0xbf, 0x2d, 4, 0xa0, 2, 0xe3, 0, 0x90, 0]);
    assert_eq!(
        card.update_operator_metadata(0, &command, |_| Err(Sw(0x6581)))
            .err(),
        Some(Sw(0x6581))
    );
    assert_eq!(card.free_nvm_bytes, 1024);
    assert_eq!(card.transmit(&query), original);
    card.update_operator_metadata(0, &command, |_| Ok(()))
        .unwrap();
    assert_eq!(card.free_nvm_bytes, 1024 - services.len() as u32);
    assert_eq!(
        card.transmit(&query),
        [tlv(0xbf2d, &tlv(0xa0, &tlv(0xe3, &command))), vec![0x90, 0]].concat()
    );
    card.update_operator_metadata(0, &[0xbf, 0x22, 0], |_| Ok(()))
        .unwrap();
    assert_eq!(card.free_nvm_bytes, 1024);
    assert_eq!(card.transmit(&query), original);
}

#[test]
fn es6_empty_names_follow_the_edition_in_get_profiles_info() {
    let mut card = Card::new(crate::Eid::EXAMPLE);
    let mut profile = profile_with_domains(&[]);
    profile.provider = Some("Issuer".into());
    profile.name = Some("".into());
    card.add_profile(profile).unwrap();
    card.power_on();
    assert_eq!(
        card.transmit(&[0x80, 0xaa, 0, 0, 5, 0xa9, 3, 0x83, 1, 7]),
        [0x90, 0]
    );
    let select = [&[0, 0xa4, 4, 12, 16][..], &crate::ISDR].concat();
    assert_eq!(card.transmit(&select), [0x90, 0]);
    let query = [
        0x80, 0xe2, 0x91, 0, 7, 0xbf, 0x2d, 4, 0x5c, 2, 0x91, 0x92, 0,
    ];
    let reply =
        |fields: &[u8]| [tlv(0xbf2d, &tlv(0xa0, &tlv(0xe3, fields))), vec![0x90, 0]].concat();
    let provider = tlv(0x91, b"Issuer");
    let initial = reply(&[provider.as_slice(), &[0x92, 0]].concat());
    assert_eq!(card.transmit(&query), initial);
    let empty = [0x91, 0, 0x92, 0];
    assert_eq!(
        card.update_operator_metadata(0, &empty, |_| Err(Sw(0x6581)))
            .err(),
        Some(Sw(0x6581))
    );
    assert_eq!(card.transmit(&query), initial);
    card.update_operator_metadata(0, &[0x92, 0], |_| Ok(()))
        .unwrap();
    if crate::RSP_V3 {
        assert_eq!(card.transmit(&query), initial);
        for tag in [0x91, 0x92] {
            assert_eq!(
                card.update_operator_metadata(0, &[0x5c, 1, tag], |_| panic!(
                    "invalid deletion reached storage"
                ))
                .err(),
                Some(Sw::DATA)
            );
        }
    } else {
        assert_eq!(card.transmit(&query), reply(&provider));
    }
    card.update_operator_metadata(0, &empty, |_| Ok(()))
        .unwrap();
    assert_eq!(
        card.transmit(&query),
        reply(if crate::RSP_V3 { &empty } else { &[] })
    );
    let restored = [0x91, 1, b'X', 0x92, 1, b'Y'];
    card.update_operator_metadata(0, &restored, |_| Ok(()))
        .unwrap();
    assert_eq!(card.transmit(&query), reply(&restored));
}

#[test]
fn operator_metadata_storage_error_restores_fields_and_capacity_before_retry() {
    let mut card = Card::new(crate::Eid::EXAMPLE);
    let mut profile = profile_with_domains(&[]);
    profile.name = Some("original".into());
    profile.details.empty_notification_configuration = true;
    profile.details.hri_server_address = Some("hri.example".into());
    card.add_profile(profile).unwrap();
    card.free_nvm_bytes = 1024;
    for tag in [0x91, 0x92, 0x5a] {
        let mut invalid = tlv(0x92, b"updated");
        wire::put(&mut invalid, 0x5c, &[tag]);
        assert_eq!(
            card.update_operator_metadata(0, &invalid, |_| panic!("invalid edit reached storage"))
                .err(),
            Some(Sw::DATA)
        );
        assert_eq!(card.profiles()[0].name.as_deref(), Some("original"));
    }
    if !crate::RSP_V3 {
        let mut command = tlv(0x92, b"updated");
        wire::put(&mut command, 0x93, &[0]);
        wire::put(&mut command, 0x94, &[1]);
        let rejected = card.update_operator_metadata(0, &command, |_| Err(Sw(0x6581)));
        assert_eq!(rejected.err(), Some(Sw(0x6581)));
        assert_eq!(card.profiles()[0].name.as_deref(), Some("original"));
        assert!(card.profiles()[0].details.icon.is_none());
        card.update_operator_metadata(0, &command, |_| Ok(()))
            .unwrap();
        assert_eq!(
            card.profiles()[0].details.icon.as_deref(),
            Some([1].as_slice())
        );
        return;
    }
    let size = card.profiles()[0].details.size;
    let free = card.free_nvm_bytes;
    let services = [0x30, 7, 0x80, 1, 42, 0xa1, 2, 4, 0];
    let charge = services.len() as u32;
    let mut command = tlv(0x92, b"updated");
    wire::put(&mut command, 0xbf22, &services);
    wire::put(&mut command, 0x5c, &[0xb6, 0x9b]);
    let verify_update = |p: &CardProfile| {
        assert_eq!(p.name.as_deref(), Some("updated"));
        assert_eq!(
            p.details.vendor_services.as_deref(),
            Some(services.as_slice())
        );
        assert!(p.details.notification_configuration().is_none());
        assert!(p.details.hri_server_address.is_none());
        assert_eq!(p.details.size, size + charge);
    };
    let rejected = card.update_operator_metadata(0, &command, |p| {
        verify_update(p);
        Err(Sw(0x6581))
    });
    assert_eq!(rejected.err(), Some(Sw(0x6581)));
    let p = &card.profiles()[0];
    assert_eq!(p.name.as_deref(), Some("original"));
    assert_eq!(p.details.hri_server_address.as_deref(), Some("hri.example"));
    assert!(p.details.vendor_services.is_none());
    assert_eq!(p.details.notification_configuration(), Some([].as_slice()));
    assert_eq!(p.details.size, size);
    assert_eq!(card.free_nvm_bytes, free);
    card.update_operator_metadata(0, &command, |_| Ok(()))
        .unwrap();
    verify_update(&card.profiles()[0]);
    assert_eq!(card.free_nvm_bytes, free - charge);
}

#[test]
fn select_domain_includes_generated_management_data_returned_by_get_data() {
    let extra = domain_with_parameters(110, None, 15, &[0x80], &[0x81, 2, 0x80, 0]);
    let mut card = Card::new(crate::Eid::EXAMPLE);
    card.add_profile(profile_with_domains(&extra)).unwrap();
    card.power_on();
    let aid = [0xf0, 1, 2, 3, 4, 110];
    let select = [&[0, 0xa4, 4, 0, 6][..], &aid, &[0]].concat();
    let fci = card.transmit(&select);
    let reply = card.transmit(&[0x80, 0xca, 0, 0x66, 0]);
    let body = reply.strip_suffix(&[0x90, 0][..]).unwrap();
    let (tag, management) = wire::single(body).unwrap();
    assert_eq!(tag, 0x66);
    let (tag, mut fields) = wire::single(management).unwrap();
    assert_eq!(tag, 0x73);
    assert_eq!(wire::take(&mut fields).unwrap().0, 6);
    assert_eq!(
        wire::single(fields).unwrap(),
        (
            0x64,
            &[6, 10, 0x2a, 0x86, 0x48, 0x86, 0xfc, 0x6b, 4, 0x81, 0, 0][..]
        )
    );
    let proprietary = [management, &[0x9f, 0x65, 1, 0xff]].concat();
    let fields = [tlv(0x84, &aid), tlv(0xa5, &proprietary)].concat();
    assert_eq!(fci, [tlv(0x6f, &fields), vec![0x90, 0]].concat());
}

#[test]
fn select_domain_returns_only_recognition_template_from_personalized_card_data() {
    let aid = &[0xf0, 1, 2, 3, 4, 100];
    let mut profile = profile_with_domains(&[]);
    let management = [0x73, 9, 0x06, 7, 0x2a, 0x86, 0x48, 0x86, 0xfc, 0x6b, 1];
    let card_data = [&[0x42, 1, 7][..], &management, &[0x45, 1, 8]].concat();
    let object = tlv(0x66, &card_data);
    let record = profile
        .image
        .management_record(aid, &object, false, false)
        .unwrap();
    profile
        .image
        .apply_gp_record(&record, Default::default())
        .unwrap();
    let domain = profile
        .image
        .security_domains()
        .find(|sd| sd.aid == aid)
        .unwrap();
    let query = Command::parse(&[0x80, 0xca, 0, 0x66, 0]).unwrap();
    assert_eq!(
        domain_data(
            &profile,
            &domain,
            &query,
            &[],
            None,
            (0, 0),
            &mut crate::Unsupported
        ),
        Ok((object, 0x9000))
    );
    let mut card = Card::new(crate::Eid::EXAMPLE);
    card.add_profile(profile).unwrap();
    let select = Command {
        cla: 0,
        ins: 0xa4,
        p1: 4,
        p2: 0,
        data: aid,
        le: Some(256),
        extended: false,
    };
    let proprietary = [&management[..], &[0x9f, 0x65, 1, 0xff]].concat();
    let fields = [tlv(0x84, aid), tlv(0xa5, &proprietary)].concat();
    assert_eq!(card.select_domain(0, &select), Ok(tlv(0x6f, &fields)));
    assert_eq!(
        card.select_domain(0, &Command { p2: 0x0c, ..select }),
        Ok(Vec::new())
    );
}

#[test]
fn ca_kloc_lookup_tracks_personalization_and_replayed_updates() {
    let aid = [0xf0, 1, 2, 3, 4, 104];
    let reference = [0x20, 2];
    let crt = |name: &[u8], key: &[u8]| tlv(0xa6, &[tlv(0x42, name), tlv(0x83, key)].concat());
    let command = |name: &[u8]| {
        let body = tlv(0xa6, &tlv(0x42, name));
        [&[0x80, 0xca, 0, 0x83, body.len() as u8], &body[..], &[0]].concat()
    };
    // Uncompressed generator of secp256r1, GP parameter reference 00.
    let point = [
        4, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4,
        0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8,
        0x98, 0xc2, 0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a,
        0x7c, 0x0f, 0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40,
        0x68, 0x37, 0xbf, 0x51, 0xf5,
    ];
    let component =
        |kind: u8, value: &[u8]| tlv(0x30, &[tlv(0x80, &[kind]), tlv(0x86, value)].concat());
    let public = tlv(
        0x30,
        &[component(0xb0, &point), component(0xf0, &[0])].concat(),
    );
    let mut key = vec![0x95, 1, 0x82, 0x82, 1, reference[0], 0x83, 1, reference[1]];
    key.extend(public);
    let pe = domain_pe(104, Some(100), 15);
    let (_, mut body) = wire::single(&pe).unwrap();
    let (_, header) = wire::take(&mut body).unwrap();
    let (_, instance) = wire::single(body).unwrap();
    let initial = crt(b"test issuer", &reference);
    let store = [&[0x80, 0xe2, 0x90, 0, initial.len() as u8][..], &initial].concat();
    let instance = [instance, &tlv(0x30, &tlv(4, &store))].concat();
    let fields = [
        tlv(0xa0, header),
        tlv(0xa1, &instance),
        tlv(0xa2, &tlv(0x30, &key)),
    ]
    .concat();
    let package = domain_package(&tlv(0xa6, &fields));
    let fresh = || vesta_profile::install(&package).unwrap();
    let image = fresh();
    assert_eq!(
        image.management_record(&aid, &crt(b"absent", &[0x21, 2]), false, false),
        Err(vesta_profile::Error::Unsupported)
    );
    // Retain the per-CA counter across removal and replay of a journal.
    let list = |counter: Option<u16>, serials: &[u8]| {
        let mut fields = tlv(0xa6, &tlv(0x83, &reference));
        if let Some(counter) = counter {
            fields.extend(tlv(0x92, &counter.to_be_bytes()));
        }
        fields.extend(tlv(0x70, serials));
        fields
    };
    let entries = tlv(0x93, b"allowed");
    let mut updated = fresh();
    let record = updated
        .management_record(&aid, &list(Some(7), &entries), false, true)
        .unwrap();
    updated
        .apply_gp_record(&record, Default::default())
        .unwrap();
    let domain = updated.scp11_domain(&aid).unwrap();
    assert!(domain.allows_scp11_serial(reference, b"allowed").unwrap());
    assert!(!domain.allows_scp11_serial(reference, b"other").unwrap());
    let removed = updated
        .management_record(&aid, &list(None, &[]), false, false)
        .unwrap();
    let mut recovered = fresh();
    recovered
        .apply_gp_record(&removed, Default::default())
        .unwrap();
    assert!(recovered
        .scp11_domain(&aid)
        .unwrap()
        .allows_scp11_serial(reference, b"other")
        .unwrap());
    for (counter, scp11c) in [(Some(7), true), (None, true), (Some(8), false)] {
        assert!(recovered
            .management_record(&aid, &list(counter, &entries), false, scp11c)
            .is_err());
    }
    assert!(recovered
        .management_record(&aid, &list(Some(8), &entries), false, true)
        .is_ok());
    let replacement = image
        .management_record(&aid, &crt(b"renewed issuer", &reference), false, false)
        .unwrap();
    for update in [false, true] {
        let mut image = fresh();
        if update {
            image
                .apply_gp_record(&replacement, Default::default())
                .unwrap();
        }
        let mut card = Card::new(crate::Eid::EXAMPLE);
        card.add_profile(card_profile(image)).unwrap();
        card.power_on();
        let select = [&[0, 0xa4, 4, 12, 6][..], &aid].concat();
        assert_eq!(card.transmit(&select), [0x90, 0]);
        let ca = if update {
            b"renewed issuer".as_slice()
        } else {
            b"test issuer".as_slice()
        };
        let expected = tlv(0xff33, &[tlv(0x42, ca), tlv(0x83, &reference)].concat());
        assert_eq!(
            card.transmit(&[0x80, 0xca, 0xff, 0x33, 0]),
            [expected, vec![0x90, 0]].concat()
        );
        assert_eq!(
            card.transmit(&[0x80, 0xca, 0xff, 0x34, 0]),
            [0xff, 0x34, 0, 0x90, 0]
        );
        let found = [0x83, 2, reference[0], reference[1], 0x90, 0];
        for (name, known) in [
            (b"test issuer".as_slice(), !update),
            (b"renewed issuer".as_slice(), update),
        ] {
            assert_eq!(
                card.transmit(&command(name)),
                if known { &found[..] } else { &[0x6a, 0x88] }
            );
        }
        assert_eq!(card.transmit(&command(&[])), [0x6a, 0x80]);
    }
}

#[test]
fn cat_tp_limits_follow_the_enabled_profile_on_each_port() {
    use vesta_profile::security_domain::CatTpParameters;

    let parameters = tlv(0xa5, &[0x80, 3, 0, 0xff, 0xff, 0x81, 1, 0]);
    let package = cat_tp_package(true, &parameters);
    let image = vesta_profile::install(&package).unwrap();
    let limits = Some(CatTpParameters {
        max_sdu_size: u16::MAX,
        max_pdu_size: 0,
    });
    assert_eq!(image.cat_tp_parameters(), limits);
    let restored =
        vesta_profile::relink_profile(&package, vesta_profile::ApduTransport::T0.into(), |_| {
            panic!("unused entropy")
        })
        .unwrap();
    let mut card = Card::new(crate::Eid::EXAMPLE);
    card.set_highest_port(1).unwrap();
    let mut profile = card_profile(restored);
    profile.details.esim_port = 1;
    card.add_profile(profile).unwrap();
    assert_eq!(card.cat_tp_parameters(), None);
    card.select_port(1).unwrap();
    assert_eq!(card.cat_tp_parameters(), limits);
}

#[test]
fn cat_tp_rejects_invalid_new_orders_on_install_and_relink() {
    use vesta_profile::Error::{Conflict, Encoding};
    let field = tlv(0xa5, &[0x80, 1, 1, 0x81, 1, 2]);
    for (mno, parameters, error) in [
        (false, field.clone(), Conflict),
        (true, [field.as_slice(), &field].concat(), Encoding),
        (true, tlv(0xa5, &[0x80, 1, 0]), Encoding),
        (true, tlv(0xa5, &[0x80, 1, 0xff, 0x81, 1, 1]), Encoding),
        (true, tlv(0xa5, &[0x80, 3, 1, 0, 0, 0x81, 1, 1]), Encoding),
    ] {
        let package = cat_tp_package(mno, &parameters);
        assert_eq!(vesta_profile::install(&package).err(), Some(error));
        assert!(vesta_profile::relink_profile(
            &package,
            vesta_profile::ApduTransport::T0.into(),
            |_| panic!("unused entropy")
        )
        .is_err());
    }
}

#[test]
fn extended_resources_count_installed_ara_clients_before_registration() {
    let mut profile = profile_with_domains(&[]);
    let query = Command::parse(&[0, 0xca, 0xff, 0x21, 0]).unwrap();
    let count = |profile: &CardProfile| {
        let issuer = profile.image.security_domains().next().unwrap();
        let (data, status) = domain_data(
            profile,
            &issuer,
            &query,
            &[],
            None,
            (0, 0),
            &mut crate::Unsupported,
        )
        .unwrap();
        assert_eq!(status, 0x9000);
        let (tag, value) = wire::take(&mut data.as_slice()).unwrap();
        assert_eq!(tag, 0x81);
        assert_eq!(value.len(), 1);
        value[0]
    };
    let baseline = count(&profile);
    let providers = [
        (&b"prior"[..], &[][..], true),
        (&b"later"[..], &[][..], false),
    ];
    profile.details.ara = Some(crate::AraRules::with_clients(&[], [0; 8], providers).unwrap());
    assert_eq!(count(&profile), baseline + 3);
}

#[test]
fn get_data_application_list_uses_direct_associations_and_global_registry() {
    let mut profile = profile_with_domains(&[]);
    let providers = [
        (&b"client1"[..], &[][..], true),
        (&b"client2"[..], &[][..], false),
    ];
    profile.details.ara = Some(crate::AraRules::with_clients(&[], [0; 8], providers).unwrap());
    let mut domain = profile
        .image
        .security_domains()
        .find(|d| d.aid.ends_with(&[100]))
        .unwrap();
    let query = Command {
        cla: 0,
        ins: 0xcb,
        p1: 0x2f,
        p2: 0,
        le: Some(256),
        extended: false,
        data: &[0x5c, 0],
    };
    let template = |aid: &[u8]| tlv(0x61, &tlv(0x4f, aid));
    let child = template(&[0xf0, 1, 2, 3, 4, 101]);
    for (cla, ins) in [(0, 0xcb), (0x80, 0xca)] {
        let command = Command { cla, ins, ..query };
        assert_eq!(
            domain_data(
                &profile,
                &domain,
                &command,
                command.data,
                None,
                (0, 0),
                &mut crate::Unsupported
            ),
            Ok((child.clone(), 0x9000))
        );
    }
    domain.privileges = &[0x80, 0x04, 0];
    let mut expected: Vec<u8> = profile
        .image
        .security_domains()
        .flat_map(|sd| template(sd.aid))
        .collect();
    for app in &profile.image.applets {
        expected.extend(template(app.aid()));
    }
    expected.extend(template(crate::ARA_M_AID));
    for instance in profile.image.rfm_instances() {
        expected.extend(template(instance.aid));
    }
    assert_eq!(profile.image.application_aids().count(), 3);
    expected.extend(template(b"client1"));
    expected.extend(template(b"client2"));
    for aid in profile.image.application_aids() {
        expected.extend(template(aid));
    }
    assert_eq!(
        domain_data(
            &profile,
            &domain,
            &query,
            query.data,
            None,
            (0, 0),
            &mut crate::Unsupported
        ),
        Ok((expected, 0x9000))
    );
    assert_eq!(
        domain_data(
            &profile,
            &domain,
            &query,
            &[],
            None,
            (0, 0),
            &mut crate::Unsupported
        ),
        Err(Sw::DATA)
    );
}

#[test]
fn terminal_get_data_maps_case_four_only_for_short_t0_input() {
    let mut card = Card::new(crate::Eid::EXAMPLE);
    card.add_profile(profile_with_domains(&[])).unwrap();
    card.power_on();
    assert_eq!(
        card.transmit(&[0, 0xa4, 4, 0x0c, 6, 0xf0, 1, 2, 3, 4, 100]),
        [0x90, 0]
    );
    let expected = [0x61, 8, 0x4f, 6, 0xf0, 1, 2, 3, 4, 101, 0x90, 0];
    for (cla, ins) in [(0x80, 0xca), (0, 0xcb)] {
        let query = [cla, ins, 0x2f, 0, 2, 0x5c, 0];
        assert_eq!(card.transmit(&query), [0x61, 10]);
        assert_eq!(card.transmit(&[cla, 0xc0, 0, 0, 10]), expected);
        assert_eq!(card.transmit(&[&query[..], &[1]].concat()), [0x67, 0]);
    }
    assert_eq!(card.transmit(&[0x80, 0xca, 0, 0xd3]), [0x67, 0]);
    card.set_transport(vesta_profile::ApduTransport::T1 {
        ifsc: 32,
        ifsd: 32,
        nad: 0,
    });
    let query = [0x80, 0xca, 0x2f, 0, 2, 0x5c, 0];
    assert_eq!(card.transmit(&query), [0x67, 0]);
    assert_eq!(card.transmit(&[&query[..], &[0]].concat()), expected);
}
