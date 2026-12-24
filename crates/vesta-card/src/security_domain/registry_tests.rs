extern crate std;

use super::*;
use alloc::vec;
use std::{path::Path, process};

fn domain_pe(id: u8, parent: Option<u8>, life_cycle: u8) -> Vec<u8> {
    domain_with_privileges(id, parent, life_cycle, &[0x80])
}

fn domain_with_privileges(
    id: u8,
    parent: Option<u8>,
    life_cycle: u8,
    privileges: &[u8],
) -> Vec<u8> {
    domain_with_parameters(id, parent, life_cycle, privileges, &[])
}

fn domain_with_parameters(
    id: u8,
    parent: Option<u8>,
    life_cycle: u8,
    privileges: &[u8],
    parameters: &[u8],
) -> Vec<u8> {
    let aid = |suffix| [0xf0, 1, 2, 3, 4, suffix];
    let mut instance = tlv(0x4f, &aid(0xe0));
    wire::put(&mut instance, 0x4f, &aid(0xe1));
    wire::put(&mut instance, 0x4f, &aid(id));
    if let Some(parent) = parent {
        wire::put(&mut instance, 0x4f, &aid(parent));
    }
    wire::put(&mut instance, 0x82, privileges);
    wire::put(&mut instance, 0x83, &[life_cycle]);
    wire::put(&mut instance, 0xc9, parameters);
    let mut pe = tlv(0xa0, &[0x80, 0, 0x81, 1, id]);
    wire::put(&mut pe, 0xa1, &instance);
    tlv(0xa6, &pe)
}

fn upp_with(extra: &[u8]) -> Vec<u8> {
    let archive = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../vesta-testkit/fixtures/standards/GSMA_TS48_eSIM_GTP_Profile_Package-v2.0.zip");
    let source = process::Command::new("unzip")
        .arg("-p")
        .arg(archive)
        .arg("TS48 V2 eSIM_GTP_SAIP2.1_NoBERTLV.rename2der")
        .output()
        .unwrap();
    assert!(source.status.success());
    let mut upp = source.stdout;
    let end = upp.split_off(upp.len() - 9);
    upp.extend(extra);
    upp.extend(end);
    upp
}

fn domain_package(other: &[u8]) -> Vec<u8> {
    let mut domains = [
        domain_pe(100, None, 15),
        domain_pe(101, Some(100), 15),
        domain_pe(102, Some(101), 15),
        domain_pe(103, None, 15),
    ]
    .concat();
    domains.extend(other);
    upp_with(&domains)
}

fn profile_with_domains(other: &[u8]) -> CardProfile {
    card_profile(vesta_profile::install(&domain_package(other)).unwrap())
}

fn final_domain(parent: Option<u8>, life_cycle: u8) -> CardProfile {
    // Profile admission forbids Final Application. Exercise the GP registry
    // guard independently by setting the privilege in the in-memory fixture.
    let extra = domain_with_privileges(104, parent, life_cycle, &[0x80, 0, 0]);
    let mut profile = profile_with_domains(&extra);
    let fields = &mut profile
        .image
        .provisioning
        .iter_mut()
        .find(|pe| pe.tag == 0xa6 && pe.identification == 104)
        .unwrap()
        .encoded_fields;
    let at = fields
        .windows(5)
        .position(|w| w == [0x82, 3, 0x80, 0, 0])
        .unwrap();
    fields[at + 3] = 2;
    profile
}

fn card_profile(image: vesta_profile::InstalledProfile) -> CardProfile {
    CardProfile {
        image,
        details: Default::default(),
        isdp_aid: crate::FIRST_ISDP_AID.to_vec(),
        enabled: true,
        name: Default::default(),
        provider: Default::default(),
        nickname: Default::default(),
        class: 2,
    }
}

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
fn operator_metadata_storage_error_restores_fields_and_capacity_before_retry() {
    let mut card = Card::new(crate::Eid::EXAMPLE);
    let mut profile = profile_with_domains(&[]);
    profile.name = "original".into();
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
        assert_eq!(card.profiles()[0].name, "original");
    }
    if !crate::RSP_V3 {
        let mut command = tlv(0x92, b"updated");
        wire::put(&mut command, 0x93, &[0]);
        wire::put(&mut command, 0x94, &[1]);
        let rejected = card.update_operator_metadata(0, &command, |_| Err(Sw(0x6581)));
        assert_eq!(rejected.err(), Some(Sw(0x6581)));
        assert_eq!(card.profiles()[0].name, "original");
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
        assert_eq!(p.name, "updated");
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
    assert_eq!(p.name, "original");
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

#[test]
fn http_script_targets_use_their_own_registry_and_delivery_status() {
    use crate::{Scp81Delivery, Scp81Script};
    let mut card = Card::new(crate::Eid::EXAMPLE);
    let profile = profile_with_domains(&[]);
    let rfm = profile.image.rfm_instances().next().unwrap().aid.to_vec();
    card.add_profile(profile).unwrap();
    card.power_on();
    let aid = |suffix| vec![0xf0, 1, 2, 3, 4, suffix];
    let mut inner = Default::default();
    let mut deliver = |target| {
        let message = Scp81Script {
            target,
            commands: tlv(0xaa, &tlv(0x22, &[0x80, 0xca, 0x2f, 0, 2, 0x5c, 0, 0])),
        };
        card.execute_scp81_script([0xb2, 1, 0], &message, &mut inner, &mut crate::Unsupported)
            .unwrap()
    };
    let Scp81Delivery::Delivered(response) = deliver(Some(aid(100))) else {
        panic!("direct child delivery failed")
    };
    let expected = [tlv(0x61, &tlv(0x4f, &aid(101))), vec![0x90, 0]].concat();
    assert_eq!(
        response,
        tlv(0xab, &[tlv(0x80, &[1]), tlv(0x23, &expected)].concat())
    );
    assert!(matches!(
        deliver(Some(aid(101))),
        Scp81Delivery::SecurityError
    ));
    assert!(matches!(
        deliver(Some(aid(111))),
        Scp81Delivery::UnknownApplication
    ));
    assert!(matches!(
        deliver(Some(rfm)),
        Scp81Delivery::NotSecurityDomain
    ));
}

#[test]
fn http_script_reports_the_receiving_domains_tls_security_level() {
    let mut card = Card::new(crate::Eid::EXAMPLE);
    card.add_profile(profile_with_domains(&[])).unwrap();
    card.power_on();
    let query = crate::Scp81Script {
        target: None,
        commands: tlv(0xaa, &tlv(0x22, &[0x80, 0xca, 0, 0xd3, 0])),
    };
    let delivery = card
        .execute_scp81_script(
            [0xb2, 1, 0],
            &query,
            &mut Default::default(),
            &mut crate::Unsupported,
        )
        .unwrap();
    let crate::Scp81Delivery::Delivered(response) = delivery else {
        panic!("D3 not delivered to the receiving SD")
    };
    assert_eq!(
        response,
        tlv(
            0xab,
            &[tlv(0x80, &[1]), tlv(0x23, &[0xd3, 1, 0xb3, 0x90, 0])].concat()
        )
    );
}

mod inner_test_backend {
    use super::*;
    pub(super) struct Backend;
    impl crate::RspBackend for Backend {
        fn exchange(&mut self, _: &[u8]) -> Result<Vec<u8>> {
            Err(Sw::UNKNOWN)
        }
    }
    impl crate::SecurityDomainBackend for Backend {
        fn start_domain_scp03(
            &mut self,
            source: Option<(&[u8; 10], &[u8])>,
            version: u8,
            _: [&[u8]; 3],
            challenge: &[u8],
            _: u8,
        ) -> Result<(crate::AraSession, Vec<u8>)> {
            assert_eq!(source.unwrap().1, &[0xf0, 0x56, 0x45, 0x53, 0x54, 0xd0]);
            assert_eq!(version, 0x30);
            assert_eq!(challenge, &[0x11; 8]);
            Ok((alloc::boxed::Box::new(Session(false)), vec![0x42; 29]))
        }
    }
    impl crate::MessagingBackend for Backend {}
    impl crate::CsimBackend for Backend {}
    impl crate::NetworkBackend for Backend {}
    impl crate::CardBackend for Backend {}
    struct Session(bool);
    impl crate::AraManagement for Session {
        fn current_security_level(&self) -> u8 {
            if self.0 {
                0x91
            } else {
                0
            }
        }
        fn open(&mut self, header: [u8; 4], data: &[u8]) -> Result<Vec<u8>> {
            match header {
                [0x84, 0x82, 0x11, 0] if !self.0 && data == [0x22; 16] => {
                    self.0 = true;
                    Ok(Vec::new())
                }
                [0x84, 0xca, 0, 0x66] if self.0 && data == [0x33; 8] => Ok(Vec::new()),
                _ => Err(Sw(0x6982)),
            }
        }
        fn protect_response(&self, mut data: Vec<u8>, _: u16) -> Result<Vec<u8>> {
            data.extend([0x44; 8]);
            Ok(data)
        }
    }
}

#[test]
fn http_script_establishes_the_targets_independent_scp03_session() {
    use crate::{Scp81Delivery, Scp81Script};
    use inner_test_backend::Backend;
    let mut card = Card::new(crate::Eid::EXAMPLE);
    let provisioned = include_bytes!("../../../vesta-testkit/fixtures/security-domain.der");
    let owner = [0xf0, 0x56, 0x45, 0x53, 0x54, 0xd0];
    let child = [0xf0, 1, 2, 3, 4, 105];
    let mut child_pe = domain_pe(105, Some(104), 15);
    let parent = child_pe
        .windows(6)
        .position(|aid| aid == [0xf0, 1, 2, 3, 4, 104])
        .unwrap();
    child_pe[parent..parent + 6].copy_from_slice(&owner);
    card.add_profile(profile_with_domains(
        &[provisioned.as_slice(), &child_pe].concat(),
    ))
    .unwrap();
    card.power_on();
    let mut inner = Default::default();
    let mut deliver = |target: &[u8], command: &[u8]| {
        let message = Scp81Script {
            target: Some(target.to_vec()),
            commands: tlv(0xaa, &tlv(0x22, command)),
        };
        card.execute_scp81_script([0xb2, 1, 0], &message, &mut inner, &mut Backend)
            .unwrap()
    };
    let init = [&[0x80, 0x50, 0x30, 0, 8][..], &[0x11; 8], &[0]].concat();
    let auth = [&[0x84, 0x82, 0x11, 0, 16][..], &[0x22; 16]].concat();
    let get = [&[0x84, 0xca, 0, 0x66, 8][..], &[0x33; 8], &[0]].concat();
    assert!(
        matches!(deliver(&owner, &init), Scp81Delivery::Delivered(data) if data.ends_with(&[&[0x42;29][..], &[0x90,0]].concat()))
    );
    assert!(
        matches!(deliver(&owner, &auth), Scp81Delivery::Delivered(data) if data.ends_with(&[0x90,0]))
    );
    assert!(
        matches!(deliver(&owner, &get), Scp81Delivery::Delivered(data) if data.ends_with(&[&[0x44;8][..], &[0x90,0]].concat()))
    );
    assert!(matches!(
        deliver(&owner, &[0x80, 0xca, 0, 0x66, 0]),
        Scp81Delivery::SecurityError
    ));
    assert!(matches!(
        deliver(&owner, &get),
        Scp81Delivery::SecurityError
    ));
    assert!(matches!(
        deliver(&child, &init),
        Scp81Delivery::Delivered(_)
    ));
    assert!(matches!(
        deliver(&child, &auth),
        Scp81Delivery::Delivered(_)
    ));
    assert!(
        matches!(deliver(&child, &get), Scp81Delivery::Delivered(data) if data.ends_with(&[&[0x44;8][..], &[0x90,0]].concat()))
    );
    assert!(matches!(
        deliver(&owner, &get),
        Scp81Delivery::SecurityError
    ));
    assert!(matches!(
        deliver(&child, &get),
        Scp81Delivery::SecurityError
    ));
}

#[test]
fn confidential_ram_channel_follows_the_expanded_script_chain() {
    let mut card = Card::new(crate::Eid::EXAMPLE);
    // Give the SCP03-only SD a UICC Toolkit parameter with an explicit RAM TAR.
    let mut pe = include_bytes!("../../../vesta-testkit/fixtures/security-domain.der").to_vec();
    let tar = [0xb2, 0x42, 1];
    let options = tlv(
        0xea,
        &tlv(0x80, &[0, 0, 0, 0, 0, 0, 3, tar[0], tar[1], tar[2], 0]),
    );
    pe[2] += options.len() as u8;
    pe[11] += options.len() as u8;
    pe.splice(51..51, options);
    card.add_profile(profile_with_domains(&pe)).unwrap();
    card.power_on();
    let init = [&[0x80, 0x50, 0x30, 0, 8][..], &[0x11; 8], &[0]].concat();
    let auth = [&[0x84, 0x82, 0x11, 0, 16][..], &[0x22; 16]].concat();
    let get = [&[0x84, 0xca, 0, 0x66, 8][..], &[0x33; 8], &[0]].concat();
    let send = |card: &mut Card, kind: Option<u8>, cmds: &[&[u8]]| {
        let mut items = kind.map(|k| tlv(0x83, &[k])).unwrap_or_default();
        for cmd in cmds {
            wire::put(&mut items, 0x22, cmd);
        }
        let script = tlv(0xaa, &items);
        let origin = card.profiles[0]
            .ota_target(tar)
            .unwrap()
            .confidential_ram_origin(tar, &script)
            .unwrap();
        card.execute_ota_script_with(origin, &script, 1024, &mut inner_test_backend::Backend)
            .unwrap()
    };
    let ok = [&[0x44; 8][..], &[0x90, 0]].concat();
    assert!(send(&mut card, Some(1), &[&init]).ends_with(&[0x90, 0]));
    assert!(send(&mut card, Some(2), &[&auth]).ends_with(&[0x90, 0]));
    assert!(send(&mut card, Some(3), &[&get]).ends_with(&ok));
    assert!(send(&mut card, Some(2), &[&get]).ends_with(&[0x83, 1, 1]));
    assert!(send(&mut card, None, &[&init, &auth, &get]).ends_with(&ok));
    assert!(send(&mut card, None, &[&get]).ends_with(&[0x69, 0x82]));
    assert!(send(&mut card, Some(1), &[&init, &auth]).ends_with(&[0x90, 0]));
    assert!(send(&mut card, Some(1), &[&get]).ends_with(&[0x69, 0x82]));
    assert!(send(&mut card, Some(1), &[&init, &auth]).ends_with(&[0x90, 0]));
    card.power_on();
    assert!(send(&mut card, Some(2), &[&get]).ends_with(&[0x83, 1, 1]));
    assert!(send(&mut card, None, &[&[0x80, 0xca, 0, 0x66, 0]]).ends_with(&[0x69, 0x82]));
}

#[test]
fn compact_ram_registry_cursor_survives_commands_but_not_a_reset() {
    let extras: Vec<_> = (105..127).flat_map(|id| domain_pe(id, None, 15)).collect();
    let mut card = Card::new(crate::Eid::EXAMPLE);
    card.add_profile(profile_with_domains(&extras)).unwrap();
    card.power_on();
    let target = [0xb2, 1, 0];
    let first = [
        0x80, 0xf2, 0x40, 2, 6, 0x4f, 1, 0xf0, 0x5c, 1, 0x4f, 0, 0xc0, 0, 0, 0,
    ];
    let mut next = first;
    next[3] |= 1;
    let page = card.execute_ota_script(target, &first, 1024).unwrap();
    assert_eq!(&page[..3], [2, 0x63, 0x10]);
    let tail = card.execute_ota_script(target, &next, 1024).unwrap();
    assert_eq!(&tail[..3], [2, 0x90, 0]);
    let entries = [&page[3..], &tail[3..]].concat();
    let mut data = entries.as_slice();
    let mut ids = BTreeSet::new();
    while !data.is_empty() {
        let (tag, entry) = wire::take(&mut data).unwrap();
        assert_eq!(tag, 0xe3);
        assert!(ids.insert(wire::single(entry).unwrap().1));
    }
    // A 6310 warning keeps an expanded script running. Its next APDU
    // can request the next occurrence using this script's private cursor.
    let mut commands = Vec::new();
    for p2 in [2, 3] {
        let mut cmd = first[..11].to_vec();
        cmd[3] = p2;
        cmd.push(0);
        wire::put(&mut commands, 0x22, &cmd);
    }
    let response = card
        .execute_ota_script(target, &tlv(0xaa, &commands), 2048)
        .unwrap();
    let (outer, mut data) = wire::single(&response).unwrap();
    assert_eq!(outer, 0xab);
    assert_eq!(wire::take(&mut data).unwrap(), (0x80, &[2][..]));
    for expected in [&page, &tail] {
        let (tag, result) = wire::take(&mut data).unwrap();
        assert_eq!(tag, 0x23);
        assert_eq!(result, [&expected[3..], &expected[1..3]].concat());
    }
    assert!(data.is_empty());
    assert_eq!(ids.len(), 26);
    assert_eq!(card.execute_ota_script(target, &first, 1024).unwrap(), page);
    card.power_on();
    assert_eq!(
        card.execute_ota_script(target, &next, 1024).unwrap(),
        [1, 0x6a, 0x88]
    );
}

#[test]
fn new_profile_rejects_ram_rfm_tar_collision() {
    let mut upp = upp_with(&[]);
    let rfm_address = [0xa0, 5, 4, 3, 0xb0, 1, 0x20];
    let offset = upp
        .windows(rfm_address.len())
        .position(|v| v == rfm_address)
        .unwrap();
    upp[offset + 4..offset + 7].copy_from_slice(&[0xb2, 1, 0]);
    assert!(matches!(
        vesta_profile::install(&upp),
        Err(vesta_profile::Error::Conflict)
    ));
    assert!(vesta_profile::relink_profile(
        &upp,
        vesta_profile::ApduTransport::T0.into(),
        |_| panic!("unused entropy")
    )
    .is_err());
}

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

fn associated_echo(load_domain: &[u8; 6], instance_domain: &[u8; 6]) -> Vec<u8> {
    let pe = include_bytes!("../../../vesta-testkit/fixtures/javacard/associated-echo.der");
    let encoded = [0xf0, 0x56, 0x45, 0x53, 0x54, 0xd0];
    let mut pe = pe.to_vec();
    let positions: Vec<_> = pe
        .windows(6)
        .enumerate()
        .filter_map(|(i, aid)| (aid == encoded).then_some(i))
        .collect();
    let [load, instance] = positions[..] else {
        panic!("fixture must declare both associations")
    };
    pe[load..load + 6].copy_from_slice(load_domain);
    pe[instance..instance + 6].copy_from_slice(instance_domain);
    pe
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
fn application_lock_is_limited_to_authorized_domains_and_preserves_state() {
    let profile = profile_with_domains(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/echo.der"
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
    card.port.channels[1].as_mut().unwrap().pending = [1, 2, 3].into();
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
    assert!(channel.pending.is_empty());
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
    let source = include_bytes!("../../../vesta-testkit/fixtures/javacard/gp-personalization.der");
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
    let source = include_bytes!("../../../vesta-testkit/fixtures/javacard/gp-state.der");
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
        "../../../vesta-testkit/fixtures/javacard/echo.der"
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

fn profile_record(change: content::RegistryChange) -> Vec<u8> {
    match change {
        content::RegistryChange::ProfileRecord(record) => record,
        _ => panic!("expected a Profile registry record"),
    }
}

#[test]
fn initial_ram_query_uses_the_nearest_key_owner_in_its_hierarchy() {
    struct Keys(Vec<u8>);
    impl crate::RspBackend for Keys {
        fn exchange(&mut self, _: &[u8]) -> Result<Vec<u8>> {
            Err(Sw::UNKNOWN)
        }
    }

    impl crate::SecurityDomainBackend for Keys {
        fn transport_key_slots(&mut self, _: &[u8; 10], aid: &[u8]) -> Result<Vec<(u8, u8, u8)>> {
            Ok(if aid.last().is_some_and(|id| self.0.contains(id)) {
                vec![(1, 16, 2)]
            } else {
                Vec::new()
            })
        }
    }

    impl crate::MessagingBackend for Keys {}

    impl crate::CsimBackend for Keys {}

    impl crate::NetworkBackend for Keys {}

    impl crate::CardBackend for Keys {}

    let scp80 = [0x81, 2, 0x80, 0];
    let extra = [
        domain_with_parameters(110, None, 15, &[0x80], &scp80),
        domain_with_parameters(111, Some(110), 15, &[0x80], &scp80),
        domain_with_parameters(112, Some(111), 7, &[0x80], &scp80),
        domain_with_parameters(113, None, 15, &[0x80], &scp80),
    ]
    .concat();
    let profile = profile_with_domains(&extra);
    let domain = profile
        .image
        .security_domains()
        .find(|sd| sd.aid.last() == Some(&112))
        .unwrap();
    let owner = |keys: &[u8]| {
        profile
            .initial_ram_owner(&domain, 1, &mut Keys(keys.to_vec()))
            .unwrap()
            .and_then(|sd| sd.aid.last().copied())
    };
    assert_eq!(owner(&[110, 111, 113]), Some(111));
    assert_eq!(owner(&[110, 113]), Some(110));
    assert_eq!(owner(&[110, 112]), None);

    // A personalized SCP03-only child uses the closest OTA ancestor even
    // when another branch has an applicable transport key.
    let protected_child = domain_with_parameters(114, Some(111), 15, &[0x80], &[0x81, 2, 3, 0]);
    let profile = profile_with_domains(&[extra, protected_child].concat());
    let child = profile
        .image
        .security_domains()
        .find(|sd| sd.aid.last() == Some(&114))
        .unwrap();
    for (available, expected) in [
        (&[110, 111, 113][..], Some(111)),
        (&[110, 113], Some(110)),
        (&[113], None),
    ] {
        let owner = profile
            .confidential_ram_owner(&child, &mut Keys(available.to_vec()))
            .unwrap();
        assert_eq!(
            owner
                .and_then(|sd| sd.aid.last().copied())
                .filter(|id| *id >= 110),
            expected
        );
    }
}

#[test]
fn online_ssd_install_defaults_only_omitted_privilege_bytes() {
    let package = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.6.15-v2.der");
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
    let package = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.6.15-v2.der");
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
    let policy = include_bytes!("../../../vesta-testkit/fixtures/ara-client-policy.ber");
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
        "../../../vesta-testkit/fixtures/javacard/terminal-profile.der"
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

fn gp_applet_with_pending_ecat_setup() -> (Card, Vec<u8>) {
    let mut profile = profile_with_domains(&[]);
    let (_, mut records) = wire::single(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/echo.der"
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
        "../../../vesta-testkit/fixtures/javacard/echo.der"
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
fn load_only_cap_reports_its_version_and_modules_to_owning_domain() {
    // Use the converter's load block, omitting the instance list.
    let (_, mut fields) = wire::single(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/siblings.der"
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
    let package = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.6.15-v2.der");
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
    let original = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.6.15-v2.der");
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

#[test]
fn scp11_certificates_and_sessions_follow_the_selected_channel() {
    const AID: &[u8] = &[0xf0, 0x56, 0x45, 0x53, 0x54, 0xd0];
    const APP: &[u8] = &[0xf0, 0x22, 0x12, 0x22, 8, 1, 1];
    struct Backend;
    impl crate::RspBackend for Backend {
        fn exchange(&mut self, _: &[u8]) -> Result<Vec<u8>> {
            Err(Sw::UNKNOWN)
        }
    }
    impl crate::MessagingBackend for Backend {}
    impl crate::CsimBackend for Backend {}
    impl crate::NetworkBackend for Backend {}
    impl crate::CardBackend for Backend {}
    impl crate::SecurityDomainBackend for Backend {
        fn get_scp11_data(
            &mut self,
            domain: &vesta_profile::security_domain::Scp11Domain<'_>,
            tag: u16,
            _: &[u8],
        ) -> Result<Vec<u8>> {
            assert_eq!(domain.application.unwrap().aid(), APP);
            match tag {
                0xbf21 => Ok(vec![0x55; 513]),
                0xff33 => Ok(vec![0xff, 0x33, 0]),
                _ => Err(Sw::UNKNOWN),
            }
        }
        fn verify_scp11_certificate(
            &mut self,
            domain: &vesta_profile::security_domain::Scp11Domain<'_>,
            reference: [u8; 2],
            prior: Option<&[u8]>,
            data: &[u8],
            last: bool,
        ) -> Result<Vec<u8>> {
            assert_eq!(domain.sd.aid, AID);
            match (reference, prior, data, last) {
                ([1, 0x20], None, b"issuer", false) => Ok(vec![1]),
                ([1, 0x20], Some([1]), b"leaf", true) => Ok(vec![2]),
                _ => Err(Sw(0x6600)),
            }
        }
        fn start_domain_scp11(
            &mut self,
            domain: &vesta_profile::security_domain::Scp11Domain<'_>,
            reference: [u8; 2],
            prior: Option<&[u8]>,
            data: &[u8],
        ) -> Result<(AraSession, Vec<u8>)> {
            assert_eq!(domain.sd.aid, AID);
            assert!(matches!(
                (reference, data),
                ([2, 0x15], b"x") | ([0, 0], [0xa6, 0])
            ));
            if prior != Some(&[2][..]) {
                return Err(Sw::CONDITIONS);
            }
            Ok((alloc::boxed::Box::new(Session), vec![0xab]))
        }
    }
    struct Session;
    impl crate::AraManagement for Session {
        fn is_scp11c(&self) -> bool {
            true
        }
        fn current_security_level(&self) -> u8 {
            0x43
        }
        fn authorize_domain_command(
            &self,
            _: &crate::CardProfile,
            aid: &[u8],
            header: [u8; 4],
            clear: &[u8],
            _: Option<&[u8]>,
        ) -> Result<()> {
            assert_eq!(aid, AID);
            if header[1] == 0xe2 && header[2] & 0x80 != 0 {
                assert_eq!(clear, [0x42, 3, 0xaa, 0xbb, 0xcc]);
                return Err(Sw::CONDITIONS);
            }
            Ok(())
        }
        fn open(&mut self, _: [u8; 4], data: &[u8]) -> Result<Vec<u8>> {
            Ok(data.to_vec())
        }
    }
    let mut card = Card::new(crate::Eid::EXAMPLE);
    let extra = [
        include_bytes!("../../../vesta-testkit/fixtures/security-domain.der").as_slice(),
        include_bytes!("../../../vesta-testkit/fixtures/javacard/gp-applet-channel.der").as_slice(),
    ]
    .concat();
    card.add_profile(card_profile(
        vesta_profile::install(&upp_with(&extra)).unwrap(),
    ))
    .unwrap();
    card.power_on();
    let mut backend = Backend;
    let mut send = |apdu: &[u8]| card.transmit_with(apdu, &mut backend);
    let select = |channel| [&[channel, 0xa4, 4, 0x0c, 6][..], AID].concat();
    let cert = |channel: u8, version, kid, body: &[u8]| {
        [
            &[0x80 | channel, 0x2a, version, kid, body.len() as u8][..],
            body,
            &[0],
        ]
        .concat()
    };
    let mutual = |channel: u8| [0x80 | channel, 0x82, 2, 0x15, 1, b'x', 0];
    assert_eq!(send(&select(0)), [0x90, 0]);
    assert_eq!(send(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    assert_eq!(send(&select(1)), [0x90, 0]);
    assert_eq!(send(&cert(0, 0x81, 0xa0, b"iss")), [0x90, 0]);
    assert_eq!(send(&mutual(1)), [0x69, 0x85]);
    assert_eq!(send(&cert(0, 1, 0xa0, b"uer")), [0x90, 0]);
    assert_eq!(send(&cert(0, 1, 0x20, b"leaf")), [0x90, 0]);
    // Only persistent peers survive an intervening APDU (Amendment F §4.1).
    assert!(send(&[0x80, 0xca, 0, 0x66, 0]).ends_with(&[0x90, 0]));
    assert_eq!(send(&mutual(0)), [0x69, 0x85]);
    assert_eq!(send(&cert(0, 1, 0xa0, b"issuer")), [0x90, 0]);
    assert_eq!(send(&cert(0, 1, 0x20, b"leaf")), [0x90, 0]);
    assert_eq!(send(&[0x80, 0x82, 0, 0, 2, 0xa6, 0, 0]), [0xab, 0x90, 0]);
    assert_eq!(send(&cert(1, 1, 0xa0, b"issuer")), [0x90, 0]);
    assert_eq!(send(&cert(1, 1, 0x20, b"leaf")), [0x90, 0]);
    assert_eq!(send(&mutual(1)), [0x69, 0x85]);
    assert_eq!(send(&select(0)), [0x90, 0]);
    assert_eq!(send(&cert(1, 1, 0xa0, b"issuer")), [0x90, 0]);
    assert_eq!(send(&cert(1, 1, 0x20, b"leaf")), [0x90, 0]);
    assert_eq!(send(&mutual(1)), [0xab, 0x90, 0]);
    assert_eq!(send(&cert(0, 0x81, 0xa0, b"iss")), [0x90, 0]);
    assert_eq!(send(&cert(0, 2, 0xa0, b"uer")), [0x69, 0x85]);
    assert_eq!(send(&cert(0, 1, 0x20, b"leaf")), [0x66, 0]);
    assert_eq!(send(&[0x85, 0xe2, 0x10, 0, 3, 0x42, 3, 0xaa]), [0x90, 0]);
    assert_eq!(send(&[0x85, 0xe2, 0x90, 1, 2, 0xbb, 0xcc]), [0x69, 0x85]);
    assert_eq!(send(&[0x85, 0xca, 0, 0x66, 0]), [0x69, 0x82]);
    // Installed Java Card applet calls processSecurity on its associated domain.
    let select_app = [&[0, 0xa4, 4, 12, APP.len() as u8][..], APP].concat();
    assert_eq!(send(&select_app), [0x90, 0]);
    assert_eq!(
        send(&[0x80, 0xca, 0xbf, 0x21, 0]),
        [&[0x55; 256][..], &[0x61, 0]].concat()
    );
    assert_eq!(send(&[0x80, 0xca, 0x12, 0x34, 0]), [0x6a, 0x88]);
    assert_eq!(
        send(&[0, 0xc0, 0, 0, 0]),
        [&[0x55; 256][..], &[0x61, 1]].concat()
    );
    assert_eq!(send(&[0, 0xc0, 0, 0, 1]), [0x55, 0x90, 0]);
    assert_eq!(
        send(&[0x80, 0xca, 0xbf, 0x21, 0]),
        [&[0x55; 256][..], &[0x61, 0]].concat()
    );
    assert_eq!(send(&[0x80, 0xca, 0xff, 0x33, 0]), [0xff, 0x33, 0, 0x90, 0]);
    assert_eq!(send(&[0, 0xc0, 0, 0, 1]), [0x69, 0x85]);
    assert_eq!(send(&cert(0, 1, 0xa0, b"issuer")), [0x90, 0]);
    assert_eq!(send(&cert(0, 1, 0x20, b"leaf")), [0x90, 0]);
    assert_eq!(send(&mutual(0)), [0xab, 0x90, 0]);
    assert_eq!(send(&[0x80, 0x40, 0, 0, 1]), [0x43, 0x90, 0]);
    assert_eq!(send(&select(1)), [0x90, 0]);
    assert_eq!(send(&cert(1, 1, 0xa0, b"issuer")), [0x90, 0]);
    assert_eq!(send(&cert(1, 1, 0x20, b"leaf")), [0x90, 0]);
    assert_eq!(send(&mutual(1)), [0x69, 0x85]);
    assert_eq!(
        send(&[0x84, 0x4a, 0, 0, 1, 0x77, 6]),
        [0x80, 0x4a, 0, 0, 1, 0x77, 0x90, 0]
    );
    assert_eq!(send(&[0x80, 0x4a, 0, 0, 1, 0x77, 6]), [0x69, 0x82]);
}

#[test]
fn scp11c_content_transaction_rolls_back_only_its_pending_installations() {
    struct Session;
    impl crate::AraManagement for Session {
        fn is_scp11c(&self) -> bool {
            true
        }
        fn current_security_level(&self) -> u8 {
            0x83
        }
        fn open(&mut self, _: [u8; 4], protected: &[u8]) -> Result<Vec<u8>> {
            Ok(protected.into())
        }
    }
    let fixture = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.6.15-v2.der");
    let profile = card_profile(vesta_profile::install(fixture).unwrap());
    let issuer = profile.image.security_domains().next().unwrap();
    let issuer_aid = issuer.aid.to_vec();
    let make_install = |suffix| {
        let aid = [0xf0, 1, 2, 3, 4, suffix];
        let mut cmd = vec![0x84, 0xe6, 0x0c, 0, 0];
        for field in [
            issuer.package,
            issuer.module,
            &aid,
            &[0x80],
            &[0xc9, 0],
            &[],
        ] {
            cmd.push(field.len() as u8);
            cmd.extend_from_slice(field);
        }
        cmd[4] = (cmd.len() - 5) as u8;
        cmd.push(0);
        cmd
    };
    let keep = make_install(1);
    let abort = make_install(2);
    let mut card = Card::new(crate::Eid::EXAMPLE);
    card.free_nvm_bytes = 65536;
    card.free_ram_bytes = 8192;
    card.add_profile(profile).unwrap();
    card.power_on();
    let select = [&[0, 0xa4, 4, 0x0c, issuer_aid.len() as u8][..], &issuer_aid].concat();
    let establish = |card: &mut Card, channel: u8| {
        let mut select = select.clone();
        select[0] = channel;
        assert_eq!(card.transmit(&select), [0x90, 0]);
        card.port.channels[usize::from(channel)]
            .as_mut()
            .unwrap()
            .domain
            .as_mut()
            .unwrap()
            .secure = Some(alloc::boxed::Box::new(Session));
    };
    establish(&mut card, 0);
    let begin = [0x84, 0x12, 0, 0x80];
    let commit = [0x84, 0x12, 0, 0x81];
    assert_eq!(card.transmit(&commit), [0x69, 0x85]);
    assert_eq!(card.transmit(&begin), [0x90, 0]);
    assert_eq!(card.transmit(&keep), [0, 0x90, 0]);
    assert_eq!(card.pending_content().count(), 1);
    assert_eq!(card.transmit(&commit), [0x90, 0]);
    assert_eq!(card.pending_content().count(), 0);
    assert_eq!(card.transmit(&begin), [0x90, 0]);
    assert_eq!(card.transmit(&abort), [0, 0x90, 0]);
    assert_eq!(card.pending_content().count(), 1);
    assert_eq!(card.pending_content_reservation(), 8);
    // Other applications can consume all unreserved memory before the session ends.
    let allocated_elsewhere = core::mem::take(&mut card.free_nvm_bytes);
    assert_eq!(card.transmit(&begin), [0x69, 0x85]);
    assert_eq!(card.pending_content_reservation(), 0);
    assert_eq!(card.free_nvm_bytes, 0);
    card.free_nvm_bytes += allocated_elsewhere;
    assert_eq!(card.pending_content().count(), 0);
    assert_eq!(card.transmit(&commit), [0x69, 0x82]);

    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    establish(&mut card, 1);
    let mut install_on_one = abort.clone();
    install_on_one[0] = 0x85;
    assert_eq!(card.transmit(&[0x85, 0x12, 0, 0x80]), [0x90, 0]);
    assert_eq!(card.transmit(&install_on_one), [0, 0x90, 0]);
    assert_eq!(card.transmit(&[0, 0x70, 0x80, 1]), [0x90, 0]);
    assert_eq!(card.pending_content().count(), 0);

    establish(&mut card, 0);
    assert_eq!(card.transmit(&begin), [0x90, 0]);
    assert_eq!(card.transmit(&abort), [0, 0x90, 0]);
    card.power_off();
    card.power_on();
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert_eq!(card.pending_content().count(), 0);
    let has = |suffix| {
        card.profiles()[0]
            .image
            .security_domains()
            .any(|d| d.aid == [0xf0, 1, 2, 3, 4, suffix])
    };
    assert!(has(1));
    assert!(!has(2));
    let image = &card.profiles()[0].image;
    let reopened = vesta_profile::restore_with_gp_records(
        fixture,
        Default::default(),
        |_| Ok(()),
        &Default::default(),
        &Default::default(),
        image.pending_gp_records(),
    )
    .unwrap();
    let installed_aid = [0xf0, 1, 2, 3, 4, 1];
    assert!(reopened.domain_created_in_scp11c(&installed_aid));
    assert!(!reopened.domain_created_in_scp11c(&issuer_aid));

    // Reusing an AID after deletion must not inherit the previous SD's rights.
    let mut replaced = reopened;
    replaced.delete_gp_domain(&installed_aid).unwrap();
    let mut ordinary = image.pending_gp_records()[0].clone();
    assert_eq!(
        ordinary[0],
        vesta_profile::security_domain::SCP11C_INSTALL_DOMAIN_RECORD
    );
    ordinary[0] = vesta_profile::security_domain::INSTALL_DOMAIN_RECORD;
    replaced
        .apply_gp_record(&ordinary, Default::default())
        .unwrap();
    assert!(!replaced.domain_created_in_scp11c(&installed_aid));
    let records = [image.pending_gp_records(), replaced.pending_gp_records()].concat();
    let reopened = vesta_profile::restore_with_gp_records(
        fixture,
        Default::default(),
        |_| Ok(()),
        &Default::default(),
        &Default::default(),
        &records,
    )
    .unwrap();
    assert!(!reopened.domain_created_in_scp11c(&installed_aid));
}

#[test]
fn scp11c_self_deletion_closes_session_and_removes_extradited_instance() {
    struct Session(u8);
    impl crate::AraManagement for Session {
        fn current_security_level(&self) -> u8 {
            self.0
        }
        fn is_scp11c(&self) -> bool {
            true
        }
        fn authorize_domain_command(
            &self,
            _: &CardProfile,
            _: &[u8],
            _: [u8; 4],
            _: &[u8],
            _: Option<&[u8]>,
        ) -> Result<()> {
            Ok(())
        }
        fn open(&mut self, _: [u8; 4], data: &[u8]) -> Result<Vec<u8>> {
            Ok(data.into())
        }
        fn protect_response(&self, _: Vec<u8>, _: u16) -> Result<Vec<u8>> {
            panic!("self-deletion closes the channel before responding")
        }
    }
    let aid = |last| [0xf0, 1, 2, 3, 4, last];
    let upp = domain_package(&associated_echo(&aid(101), &aid(103)));
    let mut profile = card_profile(vesta_profile::install(&upp).unwrap());
    profile.details.size = upp.len() as u32 + profile.image.profile_memory_charge().nonvolatile;
    let app = profile.image.applets[0].aid().to_vec();
    let file = profile.image.applets[0].package_aid().to_vec();
    // A GP installation journal entry records the authenticated creation source.
    let issuer = profile.image.security_domains().next().unwrap();
    let mut instance = Vec::new();
    for value in [issuer.package, issuer.module, &aid(104), issuer.aid] {
        wire::put(&mut instance, 0x4f, value);
    }
    wire::put(&mut instance, 0x82, &[0x80, 0x80, 0]);
    wire::put(&mut instance, 0x83, &[7]);
    wire::put(&mut instance, 0xc9, &[]);
    use vesta_profile::security_domain::{
        EXTRADITE_FROM_RECORD, EXTRADITE_LOAD_RECORD, SCP11C_INSTALL_DOMAIN_RECORD,
    };
    let install = tlv(SCP11C_INSTALL_DOMAIN_RECORD.into(), &tlv(0xa1, &instance));
    profile
        .image
        .apply_gp_record(&install, Default::default())
        .unwrap();
    let mut transfer = tlv(0x4f, &file);
    wire::put(&mut transfer, 0x4f, &aid(104));
    let mut from = tlv(0x4f, &aid(101));
    wire::put(&mut from, EXTRADITE_LOAD_RECORD.into(), &transfer);
    profile
        .image
        .apply_gp_record(
            &tlv(EXTRADITE_FROM_RECORD.into(), &from),
            Default::default(),
        )
        .unwrap();
    let mut card = Card::new(crate::Eid::EXAMPLE);
    card.free_nvm_bytes = 65536;
    card.add_profile(profile).unwrap();
    card.power_on();
    let select = |ch, aid: &[u8]| [&[ch, 0xa4, 4, 12, aid.len() as u8][..], aid].concat();
    let delete = |aid: &[u8]| {
        [
            &[
                0x84,
                0xe4,
                0,
                0x20,
                (aid.len() + 2) as u8,
                0x4f,
                aid.len() as u8,
            ][..],
            aid,
        ]
        .concat()
    };
    let bind = |card: &mut Card, level| {
        card.port.channels[0]
            .as_mut()
            .unwrap()
            .domain
            .as_mut()
            .unwrap()
            .secure = Some(alloc::boxed::Box::new(Session(level)))
    };
    assert_eq!(card.transmit(&select(0, &aid(101))), [0x90, 0]);
    bind(&mut card, 0x43);
    assert_eq!(card.transmit(&delete(&aid(101))), [0x69, 0x82]);
    bind(&mut card, 0x93);
    assert_eq!(card.transmit(&delete(&aid(102))), [0x6a, 0x80]);
    assert_eq!(card.transmit(&delete(&aid(101))), [0x69, 0x85]);
    assert_eq!(card.transmit(&select(0, &aid(104))), [0x90, 0]);
    bind(&mut card, 0x93);
    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    for target in [&aid(104)[..], &app] {
        assert_eq!(card.transmit(&select(1, target)), [0x90, 0]);
        assert_eq!(card.transmit(&delete(&aid(104))), [0x69, 0x85]);
    }
    assert_eq!(card.transmit(&select(1, &aid(103))), [0x90, 0]);
    assert_eq!(card.transmit(&delete(&aid(104))), [0x90, 0]);
    assert!(card.port.channels[0].as_ref().unwrap().aid.is_empty());
    for target in [&aid(104)[..], &app] {
        assert_eq!(card.transmit(&select(0, target)), [0x6a, 0x82]);
    }
    assert_eq!(card.transmit(&select(0, &aid(103))), [0x90, 0]);
    let image = &card.profiles[0].image;
    assert!(!image.load_files().any(|p| p.aid == file));
    let restored = vesta_profile::restore_with_gp_records(
        &upp,
        vesta_profile::ApduTransport::T0,
        |_| Ok(()),
        &Default::default(),
        &Default::default(),
        image.pending_gp_records(),
    )
    .unwrap();
    assert!(restored.applets.is_empty());
    assert!(!restored.load_files().any(|p| p.aid == file));
    assert!(!restored.security_domains().any(|d| d.aid == aid(104)));
}

#[test]
fn logically_deleted_load_requires_global_registry_or_delete_privilege() {
    let mut profile = profile_with_domains(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/rmi-library.der"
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
