use super::{test_support::*, *};

mod associations;
mod data;
mod deletion;
mod installation;
mod registration;
mod remote;
mod secure_channel;

#[test]
fn pending_refresh_is_fetchable_with_a_security_domain_selected() {
    let mut card = Card::new(crate::Eid::EXAMPLE);
    card.add_profile(profile_with_domains(&[])).unwrap();
    card.power_on();
    assert_eq!(card.transmit(&[0x80, 0x10, 0, 0, 3, 0, 0, 0x80]), [0x90, 0]);
    let select = [0, 0xa4, 4, 0, 6, 0xf0, 1, 2, 3, 4, 101, 0];
    assert_eq!(card.transmit(&select)[0], 0x6f);
    card.port.refresh_qualifier = 4;
    card.port.refresh = Some(([0; 10], false));
    // A protected GP command with the same INS must still reach the domain.
    assert_eq!(card.transmit(&[0x84, 0x12, 0, 0x80]), [0x69, 0x82]);
    assert_eq!(card.transmit(&[0x80, 0x12, 0, 0, 1]), [0x6c, 11]);
    assert_eq!(
        card.transmit(&[0x80, 0x12, 0, 0, 11]),
        [0xd0, 9, 0x81, 3, 1, 1, 4, 0x82, 2, 0x81, 0x82, 0x90, 0]
    );
}

#[test]
fn registry_prefix_selects_first_and_next_domains_on_the_addressed_channel() {
    let mut card = Card::new(crate::Eid::EXAMPLE);
    let mut profile = profile_with_domains(&[]);
    profile
        .image
        .set_registry_locks([&[0xf0, 1, 2, 3, 4, 101][..]], true)
        .unwrap();
    card.add_profile(profile).unwrap();
    card.power_on();
    let select = |channel, occurrence| [channel, 0xa4, 4, occurrence, 5, 0xf0, 1, 2, 3, 4, 0];
    let check = |response: Vec<u8>, id| {
        assert_eq!(response[0], 0x6f);
        assert_eq!(&response[2..10], &[0x84, 6, 0xf0, 1, 2, 3, 4, id]);
    };
    let isdr = [&[0, 0xa4, 4, 0, 15][..], &crate::ISDR[..15], &[0]].concat();
    let selected = card.transmit(&isdr);
    assert_eq!(&selected[4..20], &crate::ISDR);
    check(card.transmit(&select(0, 2)), 100);
    check(card.transmit(&select(0, 0)), 100);
    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    check(card.transmit(&select(1, 0)), 100);
    check(card.transmit(&select(1, 2)), 102);
    check(card.transmit(&select(1, 2)), 103);
    assert_eq!(card.transmit(&select(1, 2)), [0x6a, 0x82]);
    check(card.transmit(&select(0, 2)), 102);

    card.set_transport(vesta_profile::ApduTransport::T1 {
        ifsc: 32,
        ifsd: 32,
        nad: 0,
    });
    let mut short_le = select(0, 0);
    *short_le.last_mut().unwrap() = 1;
    let partial = card.transmit(&short_le);
    assert_eq!(&partial[..2], &[0x6f, 0x61]);
    assert_eq!(card.transmit(&[0, 0xa4, 4, 2, 1, 0xff, 0]), [0x6a, 0x82]);
    assert_eq!(card.transmit(&[0, 0xc0, 0, 0, 0]), [0x69, 0x85]);
}

#[test]
fn issuer_select_without_aid_returns_profile_domain_fci() {
    let mut card = Card::new(crate::Eid::EXAMPLE);
    card.power_on();
    assert_eq!(card.transmit(&[1, 0xa4, 4, 0, 0]), [0x68, 0x81]);
    assert_eq!(card.transmit(&[0, 0xa4, 4, 0, 0]), [0x6a, 0x82]);
    let profile = profile_with_domains(&[]);
    let mut select = vec![0, 0xa4, 4, 0];
    let issuer = profile.image.security_domains().next().unwrap();
    select.push(issuer.aid.len() as u8);
    select.extend(issuer.aid);
    select.push(0);
    card.add_profile(profile).unwrap();
    card.power_on();
    let fci = card.transmit(&select);
    assert_eq!(fci.first(), Some(&0x6f));
    assert_eq!(card.transmit(&[0, 0xa4, 4, 0, 0]), fci);
    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    assert_eq!(card.transmit(&[1, 0xa4, 4, 2, 0]), fci);
    assert_eq!(card.transmit(&[1, 0xa4, 4, 0, 5]), [0x67, 0]);
    assert_eq!(card.transmit(&[1, 0x70, 0, 0, 1]), [2, 0x90, 0]);
    assert_eq!(card.transmit(&[2, 0xca, 0, 0xd3, 0]), [0, 0x90, 0]);
}

#[test]
fn domain_association_requires_a_personalized_existing_parent() {
    let unpersonalized = [domain_pe(100, None, 7), domain_pe(101, Some(100), 15)].concat();
    assert!(matches!(
        vesta_profile::install(&upp_with(&unpersonalized)),
        Err(vesta_profile::Error::DomainNotPersonalized)
    ));
    for missing_parent in [
        domain_pe(100, Some(101), 15),
        [domain_pe(100, Some(101), 15), domain_pe(101, Some(100), 15)].concat(),
    ] {
        assert!(matches!(
            vesta_profile::install(&upp_with(&missing_parent)),
            Err(vesta_profile::Error::Conflict)
        ));
    }
    let independent = [domain_pe(100, Some(100), 15), domain_pe(101, Some(100), 15)].concat();
    let profile = profile_with_domains(&domain_pe(104, Some(104), 15));
    let mno = profile.image.security_domains().next().unwrap();
    assert!(!visible_entries(&profile, Some(mno.aid), 0x40)
        .iter()
        .any(|e| e.aid.ends_with(&[104])));
    assert!(vesta_profile::install(&upp_with(&independent)).is_ok());
}

#[test]
fn registry_reports_assigned_and_remaining_domain_memory() {
    let package = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.6.22-v3.der");
    let profile = card_profile(vesta_profile::install(package).unwrap());
    let mut domains = profile.image.security_domains();
    let issuer = domains.next().unwrap();
    let child = domains.next().unwrap();
    let record = profile
        .image
        .provisioning
        .iter()
        .find(|pe| pe.identification == 1112)
        .unwrap();
    let remaining = 4096 - record.encoded_fields.len() as u16;
    let query = |aid: &[u8]| [tlv(0x4f, aid), tlv(0x5c, &[0x8f, 0x90, 0x91, 0x92])].concat();
    let read = Command::parse(&[0x80, 0xf2, 0x40, 2, 0]).unwrap();
    let expected = [
        tlv(0x8f, &[0x10, 0]),
        tlv(0x90, &[0x10, 0]),
        tlv(0x91, &remaining.to_be_bytes()),
        tlv(0x92, &[0x10, 0]),
    ]
    .concat();
    assert_eq!(
        get_status(
            &mut Default::default(),
            &issuer,
            &profile,
            &read,
            &query(child.aid)
        ),
        Ok((tlv(0xe3, &expected), 0x9000))
    );
    let read = Command { p1: 0x80, ..read };
    assert_eq!(
        get_status(
            &mut Default::default(),
            &issuer,
            &profile,
            &read,
            &query(issuer.aid)
        ),
        Ok((tlv(0xe3, &[]), 0x9000))
    );
}

#[test]
fn recipient_registry_scope_returns_only_the_selected_domain() {
    let profile = profile_with_domains(&[]);
    let aid = [0xf0, 1, 2, 3, 4, 100];
    let domain = profile
        .image
        .security_domains()
        .find(|d| d.aid == aid)
        .unwrap();
    let mut query = tlv(0x4f, &aid[..5]);
    wire::put(&mut query, 0x5c, &[0x4f]);
    let read = Command::parse(&[0x80, 0xf2, 0x40, 2, 0]).unwrap();
    let expected = tlv(0xe3, &tlv(0x4f, &aid));
    let mut channel = DomainChannel::default();
    let (visible, _) = get_status(&mut channel, &domain, &profile, &read, &query).unwrap();
    assert!(visible.len() > expected.len());
    assert_eq!(
        registry_status(
            &mut channel,
            &domain,
            &profile,
            &read,
            &query,
            RegistryScope::RecipientOnly
        ),
        Ok((expected, 0x9000)),
    );
}

#[test]
fn issuer_status_ignores_search_criteria_and_requires_registry_privilege() {
    let profile = profile_with_domains(&[]);
    let mut domains = profile.image.security_domains();
    let issuer = domains.next().unwrap();
    let mut child = domains.last().unwrap();
    let query = [0x4f, 1, 0x42, 0x9f, 0x70, 1, 0x87, 0x5c, 2, 0x4f, 0xea];
    let read = Command::parse(&[0x84, 0xf2, 0x80, 2, 0]).unwrap();
    let mut channel = DomainChannel::default();
    let mut fields = tlv(0x4f, issuer.aid);
    wire::put(&mut fields, 0xea, &[0x80, 0]);
    let expected = Ok((tlv(0xe3, &fields), 0x9000));
    for (p1, p2) in [(0x80, 2), (0x83, 2), (0x80, 0xfe)] {
        let command = Command { p1, p2, ..read };
        assert_eq!(
            get_status(&mut channel, &issuer, &profile, &command, &query),
            expected
        );
    }
    assert_eq!(
        get_status(&mut channel, &child, &profile, &read, &query),
        Err(Sw(0x6982))
    );
    child.privileges = &[0x80, 0x04, 0];
    assert_eq!(
        get_status(&mut channel, &child, &profile, &read, &query),
        expected
    );
    let issuer_aid = tlv(0x4f, issuer.aid);
    for tagged in [0, 2] {
        let applications = Command {
            p1: 0x40,
            p2: tagged,
            ..read
        };
        assert_eq!(
            get_status(&mut channel, &issuer, &profile, &applications, &issuer_aid),
            Err(Sw::UNKNOWN)
        );
    }
    let next = Command { p2: 3, ..read };
    assert_eq!(
        get_status(&mut channel, &issuer, &profile, &next, &query),
        Err(Sw::UNKNOWN)
    );
}

#[test]
fn combined_status_returns_each_visible_occurrence_once() {
    let child = [0xf0, 1, 2, 3, 4, 101];
    let grandchild = [0xf0, 1, 2, 3, 4, 102];
    let profile = profile_with_domains(&associated_echo(&child, &grandchild));
    let mut domains = profile.image.security_domains();
    let issuer = domains.next().unwrap();
    let child_sd = domains.find(|sd| sd.aid == child).unwrap();
    let grandchild_sd = domains.find(|sd| sd.aid == grandchild).unwrap();
    let mut channel = DomainChannel::default();
    let query = tlv(0x4f, profile.image.applets[0].package_aid());
    let read = Command::parse(&[0x84, 0xf2, 0xf0, 2, 0]).unwrap();
    let mut get = |sd: &SecurityDomain<'_>, subset| {
        get_status(
            &mut channel,
            sd,
            &profile,
            &Command { p1: subset, ..read },
            &query,
        )
    };
    let app = get(&issuer, 0x40).unwrap().0;
    let package = get(&issuer, 0x10).unwrap().0;
    let issuer_record = get(&issuer, 0x80).unwrap().0;
    assert_eq!(
        get(&issuer, 0xf0),
        Ok((
            [issuer_record, app.clone(), package.clone()].concat(),
            0x9000
        ))
    );
    assert_eq!(
        get(&child_sd, 0x70),
        Ok(([app.clone(), package].concat(), 0x9000))
    );
    assert_eq!(get(&grandchild_sd, 0x70), Ok((app, 0x9000)));
    assert_eq!(get(&child_sd, 0xf0), Err(Sw(0x6982)));
    assert_eq!(get(&issuer, 0x71), get(&issuer, 0x70));
    assert_eq!(get(&issuer, 0x78), Err(Sw::PARAM));
    assert_eq!(get(&issuer, 0), Err(Sw::PARAM));
}

#[test]
fn registry_menu_positions_include_disabled_items_and_locked_owners() {
    let profile = profile_with_domains(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/menu.der"
    ));
    let sd = profile.image.security_domains().next().unwrap();
    let first = &profile.image.applets[0];
    let second = &profile.image.applets[1];
    assert!(first.set_locked(true));
    assert_eq!(second.process(&[0x80, 0x41, 0, 0], false), Ok(vec![]));

    // Installation put the second applet's item at the head of the list.
    let mut query = tlv(0x4f, first.package_aid());
    wire::put(&mut query, 0x5c, &[0xea]);
    let mut channel = DomainChannel::default();
    let first_page = Command::parse(&[0x84, 0xf2, 0x40, 2, 9]).unwrap();
    assert_eq!(
        get_status(&mut channel, &sd, &profile, &first_page, &query),
        Ok((vec![0xe3, 7, 0xea, 5, 0x80, 3, 2, 5, 1], 0x6310))
    );
    let mut next = Command {
        p2: 3,
        le: Some(8),
        ..first_page
    };
    assert_eq!(
        get_status(&mut channel, &sd, &profile, &next, &query),
        Err(Sw(0x6c09))
    );
    next.le = Some(9);
    assert_eq!(
        get_status(&mut channel, &sd, &profile, &next, &query),
        Ok((vec![0xe3, 7, 0xea, 5, 0x80, 3, 1, 128, 0], 0x9000))
    );
    let record = Command {
        le: Some(256),
        ..first_page
    };
    let (data, status) = get_status(
        &mut channel,
        &sd,
        &profile,
        &record,
        &tlv(0x4f, first.aid()),
    )
    .unwrap();
    assert_eq!(status, 0x9000);
    assert!(data.ends_with(&[0xea, 5, 0x80, 3, 2, 5, 1]));
    let load = Command { p1: 0x20, ..record };
    assert_eq!(
        get_status(&mut channel, &sd, &profile, &load, &query),
        Ok((vec![0xe3, 0], 0x9000))
    );
}

#[test]
fn registry_pages_include_grandchildren_and_exclude_siblings() {
    let profile = profile_with_domains(&[]);
    let sd = profile
        .image
        .security_domains()
        .find(|d| d.aid.ends_with(&[100]))
        .unwrap();
    let mut channel = DomainChannel::default();
    let mut c = Command {
        cla: 0x84,
        ins: 0xf2,
        p1: 0x40,
        p2: 2,
        data: &[],
        le: Some(10),
        extended: false,
    };
    let query = [0x4f, 0, 0x9f, 0x70, 1, 15, 0x9f, 0x81, 1, 0, 0x5c, 1, 0x4f];
    let record = |suffix| vec![0xe3, 8, 0x4f, 6, 0xf0, 1, 2, 3, 4, suffix];
    let first = get_status(&mut channel, &sd, &profile, &c, &query).unwrap();
    assert_eq!(first, (record(100), 0x6310));
    c.p2 = 3;
    assert_eq!(
        get_status(&mut channel, &sd, &profile, &c, &query).unwrap(),
        (record(101), 0x6310)
    );
    assert_eq!(
        get_status(&mut channel, &sd, &profile, &c, &query).unwrap(),
        (record(102), 0x9000)
    );
    assert_eq!(
        get_status(&mut channel, &sd, &profile, &c, &query),
        Err(Sw::UNKNOWN)
    );
    c.p2 = 2;
    let mut direct = tlv(0x4f, &[]);
    wire::put(&mut direct, 0xcc, sd.aid);
    wire::put(&mut direct, 0x5c, &[0x4f]);
    assert_eq!(
        get_status(&mut channel, &sd, &profile, &c, &direct),
        Ok((record(101), 0x9000))
    );
    assert_eq!(
        get_status(&mut channel, &sd, &profile, &c, &[0x4f, 0, 0x9f, 0x70, 0]),
        Err(Sw::DATA)
    );
}
#[test]
fn compact_registry_continuations_bind_format_and_retry_short_le() {
    let profile = profile_with_domains(&[]);
    let sd = profile
        .image
        .security_domains()
        .find(|sd| sd.aid.ends_with(&[100]))
        .unwrap();
    let mut channel = DomainChannel::default();
    let query = [0x4f, 0];
    let mut read = Command::parse(&[0x84, 0xf2, 0x40, 0, 9]).unwrap();
    let record = |suffix| vec![6, 0xf0, 1, 2, 3, 4, suffix, 15, 0x80];
    assert_eq!(
        get_status(&mut channel, &sd, &profile, &read, &query),
        Ok((record(100), 0x6310))
    );
    read.p2 = 3;
    assert_eq!(
        get_status(&mut channel, &sd, &profile, &read, &query),
        Err(Sw::UNKNOWN)
    );
    read.p2 = 1;
    assert_eq!(
        get_status(&mut channel, &sd, &profile, &read, &query),
        Err(Sw::UNKNOWN)
    );
    read.p2 = 0;
    assert_eq!(
        get_status(&mut channel, &sd, &profile, &read, &query),
        Ok((record(100), 0x6310))
    );
    read.p2 = 1;
    read.le = Some(8);
    assert_eq!(
        get_status(&mut channel, &sd, &profile, &read, &query),
        Err(Sw(0x6c09))
    );
    read.le = Some(9);
    assert_eq!(
        get_status(&mut channel, &sd, &profile, &read, &query),
        Ok((record(101), 0x6310))
    );
    assert_eq!(
        get_status(&mut channel, &sd, &profile, &read, &query),
        Ok((record(102), 0x9000))
    );
    assert_eq!(
        get_status(&mut channel, &sd, &profile, &read, &query),
        Err(Sw::UNKNOWN)
    );
}
