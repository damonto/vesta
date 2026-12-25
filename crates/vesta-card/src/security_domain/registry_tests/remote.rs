use super::*;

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
    let provisioned = include_bytes!("../../../../vesta-testkit/fixtures/security-domain.der");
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
    let mut pe = include_bytes!("../../../../vesta-testkit/fixtures/security-domain.der").to_vec();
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
