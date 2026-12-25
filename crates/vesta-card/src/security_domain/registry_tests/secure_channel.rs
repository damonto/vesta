use super::*;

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
        include_bytes!("../../../../vesta-testkit/fixtures/security-domain.der").as_slice(),
        include_bytes!("../../../../vesta-testkit/fixtures/javacard/gp-applet-channel.der")
            .as_slice(),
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
    let fixture = include_bytes!("../../../../vesta-testkit/fixtures/tca/8.2.6.15-v2.der");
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
