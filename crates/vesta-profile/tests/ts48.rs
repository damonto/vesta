// The repository keeps the authoritative vectors inside their original ZIP.
use std::{path::Path, process::Command};
use vesta_profile::{install, Error};

fn fixture(version: &str) -> Vec<u8> {
    let archive = Path::new(
        "../vesta-testkit/fixtures/standards/GSMA_TS48_eSIM_GTP_Profile_Package-v2.0.zip",
    );
    let output = Command::new("unzip")
        .arg("-p")
        .arg(archive)
        .arg(format!("TS48 V2 eSIM_GTP_SAIP{version}.rename2der"))
        .output()
        .expect("unzip required to read TS.48 test vectors");
    assert!(output.status.success());
    output.stdout
}

#[test]
fn transaction_control_in_a_shareable_service_affects_both_instances() {
    let mut base = fixture("2.1_NoBERTLV");
    let end = base.split_off(base.len() - 9);
    base.extend(include_bytes!("fixtures/peer-transaction.der"));
    base.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/counter-client.der"
    ));
    base.extend(end);
    let mut image = install(&base).unwrap();
    let (peers, storage) = image.applet_files();
    let session = vesta_profile::AppletSession {
        writable_files: Some(&storage),
        ..vesta_profile::ApduTransport::T0.into()
    };
    for (command, expected) in [
        (1, 1u8),
        (2, 1),
        (3, 2),
        (4, 2),
        (5, 2),
        (6, 2),
        (7, 2),
        (8, 2),
    ] {
        let mut call = vec![0x80, 0x40, command, 0, 7];
        call.extend(peers[1].aid());
        call.push(2);
        let response = peers[0]
            .process_with_transport(&call, false, session)
            .unwrap();
        if command == 7 || command == 8 {
            assert_eq!(response.completion, Err(0x6300 + u16::from(command - 6)));
        } else {
            assert_eq!(response.completion, Ok(()), "command {command}");
            assert_eq!(response.data, [0, expected], "command {command}");
        }
        let server = peers[1].process(&[0x80, 0x40, 0, 0, 2], false).unwrap();
        assert_eq!(
            server,
            [0, expected + u8::from(command >= 5)],
            "command {command}"
        );
    }

    // Peers 0 and 1 share the package. Peer 2 calls the same interface from a foreign CAP.
    for (command, mut value) in [(9, 12), (10, 0)] {
        for client in [0, 2] {
            for commit in [false, true, false] {
                let mut apdu = vec![0x80, 0x40, command, u8::from(commit), 7];
                apdu.extend(peers[1].aid());
                apdu.push(2);
                let result = peers[client]
                    .process_with_transport(&apdu, false, session)
                    .unwrap();
                assert_eq!(
                    result.completion,
                    Ok(()),
                    "client {client}, command {command}"
                );
                assert_eq!(result.data, [0, value + 1]);
                value += u8::from(commit);
                for app in &peers[..2] {
                    assert_eq!(
                        app.process(&[0x80, 0x40, command + 2, 0, 2], false),
                        Ok(vec![0, value])
                    );
                }
            }
        }
    }
    let mut committed = 0;
    for client in [0, 2] {
        for commit in [false, true, false] {
            let mut command = vec![0x80, 0x40, 16, u8::from(commit), 7];
            command.extend(peers[1].aid());
            command.push(2);
            let response = peers[client]
                .process_with_transport(&command, false, session)
                .unwrap();
            assert_eq!(
                response.completion,
                Ok(()),
                "package field, client {client}"
            );
            assert_eq!(response.data, [0, committed + 1]);
            committed += u8::from(commit);
            assert_eq!(
                peers[1].process(&[0x80, 0x40, 17, 0, 2], false),
                Ok(vec![0, committed])
            );
        }
    }
    for client in [0, 2] {
        for (command, commit, retained) in
            [(13, false, 0), (13, true, 1), (14, false, 1), (14, true, 0)]
        {
            let mut apdu = vec![0x80, 0x40, command, u8::from(commit), 7];
            apdu.extend(peers[1].aid());
            apdu.push(2);
            let result = peers[client]
                .process_with_transport(&apdu, false, session)
                .unwrap();
            assert_eq!(
                result.completion,
                Ok(()),
                "client {client}, command {command}"
            );
            assert_eq!(result.data, [0, u8::from(command == 13)]);
            for app in &peers[..2] {
                assert_eq!(
                    app.process(&[0x80, 0x40, 15, 0, 2], false),
                    Ok(vec![0, retained])
                );
            }
        }
    }
    let mut retained = 27;
    for cmd in [18, 20, 19] {
        for client in [0, 2] {
            for commit in [false, true] {
                let mut call = vec![0x80, 0x40, cmd, u8::from(commit), 7];
                call.extend(peers[1].aid());
                call.push(2);
                let result = peers[client]
                    .process_with_transport(&call, false, session)
                    .unwrap();
                assert_eq!(
                    result.completion,
                    Ok(()),
                    "graph command {cmd} client {client}"
                );
                if cmd == 18 {
                    let immediate = retained + 1;
                    retained += u8::from(commit);
                    assert_eq!(
                        result.data,
                        [0, if client == 2 { immediate } else { retained }]
                    );
                    assert_eq!(
                        peers[1].process(&[0x80, 0x40, 21, 0, 2], false),
                        Ok(vec![0, retained])
                    );
                } else if cmd == 19 {
                    let old = !commit && client == 0;
                    assert_eq!(result.data, [0, if old { 33 } else { 31 }]);
                    assert_eq!(
                        peers[1].process(&[0x80, 0x40, 22, 0, 2], false),
                        Ok(vec![0, u8::from(old)])
                    );
                } else {
                    assert_eq!(result.data, [0, 37]);
                }
            }
        }
    }
}

#[test]
fn failed_install_restores_shareable_graph_published_by_server() {
    use vesta_profile::ApduTransport;
    let mut input = fixture("2.1_NoBERTLV");
    let end = input.split_off(input.len() - 9);
    input.extend(include_bytes!("fixtures/peer-transaction.der"));
    input.extend(end);
    for (command, expected) in [(18, 28), (19, 31)] {
        let mut image = install(&input).unwrap();
        for fail in [true, false] {
            let mut body = vec![
                0x4f, 5, 0xf0, 0x56, 0x45, 0x53, 0x61, 0x4f, 6, 0xf0, 0x56, 0x45, 0x53, 0x61, 1,
                0x4f, 7, 0xf0, 0x56, 0x45, 0x53, 0x61, 1, 3, 0x82, 1, 0, 0xc9, 8, 0xf0, 0x56, 0x45,
                0x53, 0x61, 1, 2, command,
            ];
            if fail {
                body.extend([0xea, 12, 0x80, 10, 0x30, 0, 8, 1, 0, 0, 0, 0, 0, 0]);
            }
            let mut record = vec![0xa2, body.len() as u8 + 2, 0x30, body.len() as u8];
            record.extend(body);
            let result = image.apply_gp_record(&record, ApduTransport::T0);
            assert_eq!(result, if fail { Err(Error::Encoding) } else { Ok(()) });
            assert_eq!(image.applets.len(), if fail { 2 } else { 3 });
            let server = &image.applets[1];
            assert_eq!(
                server.process(&[0x80, 0x40, 15, 0, 2], false),
                Ok(vec![0, u8::from(!fail)])
            );
            if command == 18 {
                assert_eq!(
                    server.process(&[0x80, 0x40, 21, 0, 2], false),
                    Ok(vec![0, if fail { 27 } else { expected }])
                );
            } else {
                assert_eq!(
                    server.process(&[0x80, 0x40, 22, 0, 2], false),
                    Ok(vec![0, u8::from(fail)])
                );
            }
        }
    }
}

#[test]
fn restoring_or_resetting_an_applet_abandons_its_suspended_t0_frames() {
    use vesta_profile::{ApduTransport, AppletSession, T0ContinuationEvent};
    let base = fixture("2.1_NoBERTLV");
    let (prefix, end) = base.split_at(base.len() - 9);
    let pe = include_bytes!("../../vesta-testkit/fixtures/javacard/transmission.der");
    let profile = install(&[prefix, pe, end].concat()).unwrap();
    let app = &profile.applets[0];
    let session = AppletSession {
        t0_tpdu: true,
        ..ApduTransport::T0.into()
    };
    let send = [0x80, 0x40, 0, 0, 4];
    for reset in [false, true] {
        let suspended = app.process_with_transport(&send, false, session).unwrap();
        assert_eq!(suspended.t0_remaining, Some(3));
        assert_eq!(app.suspension_checkpoint(), Err(Error::Conflict));
        if reset {
            app.reset_transient_memory();
        } else {
            app.restore_fields(&app.modified_fields().unwrap()).unwrap();
        }
        assert!(matches!(
            app.resume_t0(T0ContinuationEvent::GetResponse(3), session),
            Err(0x6f00)
        ));
        assert_eq!(app.process(&[0x80, 0x41, 0, 0, 2], false), Ok(vec![0, 0]));
    }
}

#[test]
fn four_published_profiles_retain_security_records_and_personalized_files() {
    for variant in [
        "2.1_BERTLV_v2",
        "2.1_NoBERTLV",
        "2.3_BERTLV",
        "2.3_NoBERTLV",
    ] {
        let profile = install(&fixture(variant)).unwrap();
        assert_eq!(
            profile.iccid,
            [0x89, 0, 1, 0x23, 0x45, 0x67, 0x89, 1, 0x23, 0x41]
        );
        let file = profile.lookup(&[], 0x2fe2).unwrap();
        assert_eq!(file.data, profile.iccid.map(|b| b.rotate_left(4)));
        let pin = profile.provisioning.iter().find(|p| p.tag == 0xa2).unwrap();
        assert!(pin.mandated && !pin.encoded_fields.is_empty());
        let instances: Vec<_> = profile.rfm_instances().collect();
        assert_eq!(instances.len(), 4);
        assert!(instances[0].adf.is_none());
        for instance in instances {
            assert_eq!(instance.target_addresses().count(), 1);
            assert!(instance.adf.is_none_or(|adf| profile.has_aid(adf.aid)));
        }
    }
}

// TCA Interoperable Profile Test Specification v3.3.1.2, CSIM ADF and
// OPT-CSIM, PE-*-by-Template-1. The harness uses a TS.48 MF with one EF.DIR
// entry for the reference AID. Both pairs retain the original PE identifiers.
#[test]
fn published_csim_elements_resolve_links_and_versioned_access_rules() {
    let aid = [
        0xa0, 0, 0, 3, 0x43, 0x10, 2, 0xff, 0x33, 0xff, 1, 0x89, 0, 0, 1, 0,
    ];
    for (upp, rule) in [
        (
            &include_bytes!("../../vesta-testkit/fixtures/tca/csim-v1.der")[..],
            2,
        ),
        (
            &include_bytes!("../../vesta-testkit/fixtures/tca/csim-v2.der")[..],
            5,
        ),
    ] {
        let image = install(upp).unwrap();
        let path = &[0x7f, 0x88];
        assert_eq!(image.directory(path).unwrap().application, aid);
        assert_eq!(&image.content(&[], 0x2f00).unwrap()[4..20], aid);
        assert_eq!(
            image.content(path, 0x6f06).unwrap(),
            image.content(&[], 0x2f06).unwrap()
        );
        assert_eq!(image.content(path, 0x6f32), Some(&[0, 12, 0, 0, 0, 0][..]));
        assert_eq!(image.content(path, 0x6f75), Some(&[0, 12][..]));
        assert_eq!(image.content(path, 0x6f37), Some(&[1][..]));
        assert_eq!(image.lookup(&aid, 0x6f37).unwrap().arr, [0x6f, 6, rule]);
        assert!(image.lookup(&aid, 0x6f54).is_none());
    }
}

#[test]
fn load_file_volatile_minimum_is_inclusive_for_mandatory_and_optional_applications() {
    use vesta_profile::{interpret_with_eap, security_domain::LoadMemory, ApduTransport};

    for (package, pe_id) in [
        (
            include_bytes!("../../vesta-testkit/fixtures/tca/8.2.7.2-v2.der").as_slice(),
            122,
        ),
        (
            include_bytes!("../../vesta-testkit/fixtures/tca/8.2.7.2-v3.der").as_slice(),
            122,
        ),
        (
            include_bytes!("../../vesta-testkit/fixtures/tca/8.2.7.8-v2.der").as_slice(),
            127,
        ),
        (
            include_bytes!("../../vesta-testkit/fixtures/tca/8.2.7.8-v3.der").as_slice(),
            127,
        ),
    ] {
        for volatile in [0x000f_fffe, 0x000f_ffff] {
            let mut statuses = Vec::new();
            let result = interpret_with_eap(
                package,
                ApduTransport::T0.into(),
                |_| panic!("no entropy needed"),
                Some(LoadMemory {
                    nonvolatile: u32::MAX,
                    volatile,
                }),
                None,
                |status| statuses.push(status),
            );
            if volatile == 0x000f_ffff {
                assert_eq!(result.unwrap().applets.len(), 1);
            } else {
                assert_eq!(result.err(), Some(Error::InsufficientMemory));
                let last = statuses.last().unwrap();
                assert_eq!(last.status, 4);
                assert_eq!(last.identification, Some(pe_id));
                assert_eq!(last.offset, Some(if pe_id == 122 { 11 } else { 9 }));
            }
        }
    }
}

#[test]
fn load_hash_is_checked_before_linking() {
    let mut package = include_bytes!("../../vesta-testkit/fixtures/tca/8.2.7.14-v3.der").to_vec();
    assert_eq!(install(&package).unwrap().applets.len(), 1);
    let prefix = [0xc1, 20, 0xd6, 0x34];
    let start = package
        .windows(prefix.len())
        .position(|w| w == prefix)
        .unwrap();
    package[start + 2] ^= 1;
    assert_eq!(install(&package).err(), Some(Error::Conflict));
}

#[test]
fn first_domain_can_only_name_itself_as_a_personalized_parent() {
    let base = include_bytes!("../../vesta-testkit/fixtures/tca/csim-v2.der");
    let (prefix, end) = base.split_at(base.len() - 10);
    // Add the first PE-SecurityDomain with an explicit extraditeSecurityDomainAID.
    let package = |parent, state| {
        let domain = [
            0xa6, 43, 0xa0, 3, 0x81, 1, 43, 0xa1, 36, 0x4f, 5, 0xa0, 0, 0, 0, 1, 0x4f, 5, 0xa0, 0,
            0, 0, 2, 0x4f, 5, 0xa0, 0, 0, 0, 3, 0x4f, 5, 0xa0, 0, 0, 0, parent, 0x82, 1, 0x80,
            0x83, 1, state, 0xc9, 0,
        ];
        [prefix, &domain, end].concat()
    };
    let image = install(&package(3, 15)).unwrap();
    let issuer = image.security_domains().next().unwrap();
    assert_eq!(issuer.parent, Some(issuer.aid));
    assert_eq!(install(&package(4, 15)).err(), Some(Error::Conflict));
    assert_eq!(
        install(&package(3, 7)).err(),
        Some(Error::DomainNotPersonalized)
    );
}

#[test]
fn default_application_domain_requires_personalization() {
    let mut package = include_bytes!("../../vesta-testkit/fixtures/tca/8.2.7.1-v3.der").to_vec();
    let state = [0x82, 3, 0x82, 0xdc, 0, 0x83, 1, 15];
    let pos = package
        .windows(state.len())
        .position(|w| w == state)
        .unwrap();
    package[pos + state.len() - 1] = 7;
    assert_eq!(
        vesta_profile::install(&package).err(),
        Some(Error::DomainNotPersonalized)
    );
}

#[test]
fn key_component_types_are_unique_within_each_new_key_object() {
    use vesta_profile::{interpret_with_entropy, ApduTransport, PeStatus};

    for package in [
        include_bytes!("../../vesta-testkit/fixtures/tca/8.2.6.3-v2.der").as_slice(),
        include_bytes!("../../vesta-testkit/fixtures/tca/8.2.6.3-v3.der").as_slice(),
    ] {
        let mut statuses = Vec::new();
        let result = interpret_with_entropy(
            package,
            ApduTransport::T0,
            |_| panic!("unused entropy"),
            |status| statuses.push(status),
        );
        assert_eq!(result.err(), Some(Error::Conflict));
        assert_eq!(
            statuses.last(),
            Some(&PeStatus {
                status: 3,
                identification: Some(103),
                additional_information: None,
                offset: Some(123),
            })
        );
    }
}

#[test]
fn repeated_key_slot_reports_second_record() {
    use vesta_profile::{interpret_with_entropy, ApduTransport};

    let mut package = include_bytes!("../../vesta-testkit/fixtures/tca/8.2.5.1-v2.der").to_vec();
    let second = [0x82, 1, 2, 0x83, 1, 1];
    let index = package
        .windows(second.len())
        .position(|w| w == second)
        .unwrap();
    package[index + 2] = 1;
    let mut reports = Vec::new();
    let result = interpret_with_entropy(
        &package,
        ApduTransport::T0,
        |_| panic!("unused entropy"),
        |s| reports.push(s),
    );
    assert_eq!(result.err(), Some(Error::Conflict));
    let last = reports.last().unwrap();
    assert_eq!(
        (last.identification, last.status, last.offset),
        (Some(101), 3, Some(118))
    );
}

#[test]
fn unsupported_key_component_reports_feature_not_supported() {
    use vesta_profile::{interpret_with_entropy, ApduTransport};

    let base = include_bytes!("../../vesta-testkit/fixtures/tca/8.2.5.1-v2.der");
    let prefix = [0x80, 1, 0x88, 0x86, 16];
    let first = base
        .windows(prefix.len())
        .position(|b| b == prefix)
        .unwrap();
    for (change, replacement, expected, status) in [
        (2, 0x8f, Error::UnsupportedKey, 10), // Reserved symmetric key type.
        (4, 15, Error::UnsupportedKey, 10),   // Invalid AES key length.
        (3, 0x87, Error::Encoding, 5),        // Missing keyData.
    ] {
        let mut package = base.to_vec();
        package[first + change] = replacement;
        let mut reports = Vec::new();
        let result = interpret_with_entropy(
            &package,
            ApduTransport::T0,
            |_| panic!("unused entropy"),
            |report| reports.push(report),
        );
        assert_eq!(result.err(), Some(expected));
        let report = reports.last().unwrap();
        assert_eq!((report.identification, report.status), (Some(101), status));
    }
}

#[test]
fn cdma_parameters_are_validated() {
    let base = include_bytes!("../../vesta-testkit/fixtures/tca/csim-v1.der");
    let (prefix, end) = base.split_at(base.len() - 10);
    let pe = |id, fields: &[u8]| {
        let mut bytes = vec![0xa5, (fields.len() + 5) as u8, 0xa0, 3, 0x81, 1, id];
        bytes.extend(fields);
        bytes
    };
    let key = [0x81, 8, 0, 0, 0, 0, 0, 0, 0, 0];
    let record = pe(90, &key);
    assert!(install(&[prefix, &record, end].concat()).is_ok());
    let duplicate = [prefix, &record, &pe(91, &key), end].concat();
    assert_eq!(install(&duplicate).err(), Some(Error::Conflict));
    for tail in [
        &[0x83, 1, 0][..],
        &[0x82, 2, 0, 0],
        &[0x84, 2, 0, 0],
        &[0x85, 1, 0],
        &[0x83, 2, 0, 0, 0x83, 2, 0, 0],
    ] {
        let fields = [key.as_slice(), tail].concat();
        assert_eq!(
            install(&[prefix, &pe(90, &fields), end].concat()).err(),
            Some(Error::Encoding)
        );
    }
}

#[test]
fn profile_template_cannot_publish_environment_classes_at_mf() {
    let mut package = fixture("2.1_NoBERTLV");
    // Give the transparent EF.PL definition the platform-reserved FID.
    let fid = package
        .windows(4)
        .position(|v| v == [0x83, 2, 0x2f, 5])
        .unwrap();
    package[fid + 3] = 7;
    let profile = install(&package).unwrap();
    assert!(profile.entry(&[], 0x2f07).is_none());
    assert!(profile.file_by_sfi(&[], 5).is_none());
    assert_eq!(
        profile.content(&[], 0x2fe2).unwrap(),
        profile.iccid.map(|b| b.rotate_left(4))
    );
}

#[test]
fn multiple_naa_requires_its_corresponding_base_service() {
    let template = fixture("2.1_NoBERTLV");
    let pos = template
        .windows(10)
        .position(|field| field == [0xa5, 8, 0x81, 0, 0x82, 0, 0x83, 0, 0x91, 0])
        .unwrap();
    for multiple_tag in 0x8d..=0x8f {
        let mut package = template.clone();
        package[pos + 8] = multiple_tag;
        install(&package).unwrap();

        // Remove just the matching base service, keeping the list in tag order.
        for index in usize::from(multiple_tag - 0x8d)..3 {
            package[pos + 2 + index * 2] += 1;
        }
        assert_eq!(install(&package).err(), Some(Error::Encoding));
    }
}

#[test]
fn installs_consumer_profiles_requiring_cat_tp() {
    for upp in [
        include_bytes!("../../vesta-testkit/fixtures/tca/8.2.2.1-v2.der").as_slice(),
        include_bytes!("../../vesta-testkit/fixtures/tca/8.2.2.1-v3.der").as_slice(),
    ] {
        let image = install(upp).unwrap();
        assert!(image.security_domains().any(|sd| sd.supports_scp80()));
    }
}

#[test]
fn profile_installer_receives_current_terminal_capabilities() {
    use vesta_profile::{interpret_with_session, ApduTransport, AppletSession};

    let mut upp = fixture("2.1_NoBERTLV");
    let end = upp.split_off(upp.len() - 9);
    upp.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/terminal-profile.der"
    ));
    upp.extend(end);
    let session = AppletSession {
        terminal_profile: &[0x13, 0x7a],
        ..ApduTransport::T0.into()
    };
    let profile = interpret_with_session(&upp, session, |_| panic!("unused"), |_| {}).unwrap();
    assert_eq!(
        profile.applets[0].process(&[0x80, 0x46, 0, 0, 2], false),
        Ok(vec![0x7a, 0x13])
    );
}

#[test]
fn sim_me_profile_resolves_its_own_export_tokens() {
    use vesta_profile::{ApduTransport, AppletSession};
    let upp = fixture("2.1_NoBERTLV");
    let (prefix, end) = upp.split_at(upp.len() - 9);
    let element = include_bytes!("../../vesta-testkit/fixtures/javacard/sim-terminal-profile.der");
    let profile = install(&[prefix, element.as_slice(), end].concat()).unwrap();
    let session = AppletSession {
        terminal_profile: &[0x81, 0xc2],
        ..ApduTransport::T0.into()
    };
    let response = profile.applets[0]
        .process_with_transport(&[0x81, 0x41, 7, 0, 7], false, session)
        .unwrap();
    assert_eq!(response.completion, Ok(()));
    assert_eq!(response.data, [1, 1, 0xc2, 0x81, 0x81, 0xc2, 0]);
}

#[test]
fn sim_envelope_handler_posts_the_event_tag_and_selected_value() {
    use vesta_profile::{ApduTransport, ToolkitEvent};

    let base = fixture("2.1_NoBERTLV");
    let (prefix, end) = base.split_at(base.len() - 9);
    let element = include_bytes!("../../vesta-testkit/fixtures/javacard/sim-envelope.der");
    let image = install(&[prefix, element.as_slice(), end].concat()).unwrap();
    for (tag, success, data) in [
        (0xe1, true, &[0xe1, 4, 0x82, 2, 0x82, 0x81][..]),
        (0xe2, false, &[0x82, 2, 0x82, 0x81]),
    ] {
        let mut response = None;
        let result = image.applets[0].toolkit_envelope_event(
            ToolkitEvent::UnrecognizedEnvelope,
            tag,
            &[0x82, 2, 0x82, 0x81],
            Some(&mut response),
            ApduTransport::T0.into(),
        );
        assert_eq!(result, Some(Ok(())));
        let response = response.unwrap();
        assert_eq!(response.success, success);
        assert_eq!(response.data, data);
    }
}

#[test]
fn optional_sim_terminal_profile_installs() {
    let base = fixture("2.1_NoBERTLV");
    let (prefix, end) = base.split_at(base.len() - 9);
    let original = include_bytes!("../../vesta-testkit/fixtures/javacard/sim-terminal-profile.der");
    let mut element = original.to_vec();
    // Remove the mandated flag from this PE only.
    assert_eq!(&element[4..8], &[0xa0, 5, 0x80, 0]);
    element[2..4].copy_from_slice(&u16::try_from(original.len() - 6).unwrap().to_be_bytes());
    element[5] -= 2;
    element.drain(6..8);
    let upp = [prefix, &element, end].concat();
    let current = install(&upp).unwrap();
    assert!(!current.applets.is_empty());
}

#[test]
fn optional_sim_access_installs() {
    let base = fixture("2.1_NoBERTLV");
    let (prefix, end) = base.split_at(base.len() - 9);
    let mut element =
        include_bytes!("../../vesta-testkit/fixtures/javacard/sim-file-view.der").to_vec();
    assert_eq!(&element[4..8], &[0xa0, 5, 0x80, 0]);
    element.drain(6..8);
    element[5] -= 2;
    let length = u16::try_from(element.len() - 4).unwrap();
    element[2..4].copy_from_slice(&length.to_be_bytes());
    let upp = [prefix, &element, end].concat();
    let current = install(&upp).unwrap();
    assert_eq!(current.applets.len(), 2);
}

#[test]
fn gp_personalization_delivers_each_raw_block_to_the_preferred_callback() {
    let package = fixture("2.1_NoBERTLV");
    let (prefix, end) = package.split_at(package.len() - 9);
    for applet in [
        &include_bytes!("../../vesta-testkit/fixtures/javacard/gp-application.der")[..],
        &include_bytes!("../../vesta-testkit/fixtures/javacard/gp-personalization.der")[..],
        &include_bytes!("../../vesta-testkit/fixtures/javacard/gp-personalization-stripped.der")[..],
    ] {
        let upp = [prefix, applet, end].concat();
        let image = install(&upp).unwrap();
        assert_eq!(
            image.applets[0].process(&[0x80, 0x40, 0, 0, 1], false),
            Ok(vec![69])
        );
    }
}

#[test]
fn gp_personalization_uses_the_receiving_domain_as_selected_context() {
    let package = fixture("2.1_NoBERTLV");
    let (prefix, end) = package.split_at(package.len() - 9);
    let pe = include_bytes!("../../vesta-testkit/fixtures/javacard/personalization-context.der");
    let image = install(&[prefix, pe, end].concat()).unwrap();
    let app = &image.applets[0];
    let read_reason = || app.process(&[0x80, 0x40, 0, 0, 1], false);
    let installed = read_reason();
    app.personalize(&[1], 0, vesta_profile::ApduTransport::T0.into())
        .unwrap();
    assert_eq!((installed, read_reason()), (Ok(vec![3]), Ok(vec![3])));
}

#[test]
fn tca_applet2_preserves_personalization_with_an_unused_toolkit_menu_slot() {
    use vesta_profile::{restore_with_entropy, ApduTransport};
    for package in [
        include_bytes!("../../vesta-testkit/fixtures/tca/8.2.7.6-v2.der").as_slice(),
        include_bytes!("../../vesta-testkit/fixtures/tca/8.2.7.6-v3.der").as_slice(),
    ] {
        let image =
            vesta_profile::install_with_entropy(package, ApduTransport::default(), |_| Ok(()))
                .unwrap();
        let app = &image.applets[0];
        assert!(app.menu_entries().is_empty());
        let read = [0x80, 0xca, 0, 0x92, 0];
        let expected = vec![0x92, 4, 0x11, 0x22, 0x33, 0x44];
        assert_eq!(app.process(&read, false).unwrap(), expected);
        let snapshots = [(app.aid().to_vec(), app.modified_fields().unwrap())].into();
        let restored = restore_with_entropy(
            package,
            ApduTransport::T0,
            |_| panic!("unexpected install"),
            &snapshots,
            &image
                .modified_package_fields()
                .map(|(aid, fields)| (aid.to_vec(), fields))
                .collect(),
        )
        .unwrap();
        assert!(restored.applets[0].menu_entries().is_empty());
        assert_eq!(restored.applets[0].process(&read, false).unwrap(), expected);
    }
}

#[test]
fn gp_personalization_missing_callback_discards_the_whole_pe() {
    let mut pe = include_bytes!("../../vesta-testkit/fixtures/javacard/echo.der").to_vec();
    let first = pe.len() - 33;
    assert_eq!(&pe[first..first + 4], &[0xa2, 31, 0x30, 29]);
    // One plain instance followed by a second instance requiring a callback.
    let mut next = pe[first + 2..].to_vec();
    let last_aid_byte = next.len() - 6;
    next[last_aid_byte] = 2;
    next.extend([0x30, 2, 4, 0]);
    next[1] += 4;
    pe[first + 1] += next.len() as u8;
    pe.extend(next);
    let base = fixture("2.1_NoBERTLV");
    let (prefix, end) = base.split_at(base.len() - 9);
    let mut size = u16::try_from(pe.len() - 4).unwrap();
    pe[2..4].copy_from_slice(&size.to_be_bytes());
    assert_eq!(
        install(&[prefix, &pe, end].concat()).err(),
        Some(Error::RequiredRuntime)
    );
    pe.drain(6..8);
    pe[5] = 3;
    size -= 2;
    pe[2..4].copy_from_slice(&size.to_be_bytes());
    let upp = [prefix, &pe, end].concat();
    let image = install(&upp).unwrap();
    assert!(image.applets.is_empty());
    assert!(!image
        .load_files()
        .any(|p| p.aid == [0xf0, 0x56, 0x45, 0x53, 0x54]));
}

#[test]
fn random_applet_restores_install_time_nonce_without_requesting_entropy() {
    use std::collections::BTreeMap;
    use vesta_profile::{install_with_entropy, restore_with_entropy, ApduTransport};

    let mut upp = fixture("2.1_NoBERTLV");
    let end = upp.split_off(upp.len() - 9);
    upp.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/random.der"
    ));
    upp.extend(end);
    let image = install_with_entropy(&upp, ApduTransport::T0, |out| {
        out.fill(0x7c);
        Ok(())
    })
    .unwrap();
    let app = &image.applets[0];
    assert_eq!(
        app.process(&[0x80, 0x41, 0, 0, 16], false),
        Ok(vec![0x7c; 16])
    );
    assert_eq!(
        app.process(&[0x80, 0x47, 0, 0, 4], false),
        Ok(vec![5, 10, 5, 2])
    );
    let fields = BTreeMap::from([(app.aid().to_vec(), app.modified_fields().unwrap())]);
    let generated = app.process(&[0x80, 0x44, 0, 0, 17], false).unwrap();
    assert_eq!(generated.len(), 17);
    assert_eq!(generated[0], 17);
    let restored = restore_with_entropy(
        &upp,
        ApduTransport::T0,
        |_| panic!("installer replayed"),
        &fields,
        &BTreeMap::new(),
    )
    .unwrap();
    let app = &restored.applets[0];
    assert_eq!(app.process(&[0x80, 0x40, 0, 0, 1], false), Ok(vec![2]));
    assert_eq!(
        app.process(&[0x80, 0x41, 0, 0, 16], false),
        Ok(vec![0x7c; 16])
    );
    let failing = restore_with_entropy(
        &upp,
        ApduTransport::T0,
        |out| {
            out[0] = 0;
            Err(vesta_profile::EntropyUnavailable)
        },
        &fields,
        &BTreeMap::new(),
    )
    .unwrap();
    let app = &failing.applets[0];
    assert_eq!(app.process(&[0x80, 0x46, 0, 16], false), Err(0x6a04));
    assert_eq!(
        app.process(&[0x80, 0x41, 0, 0, 16], false),
        Ok(vec![0x7c; 16])
    );
    assert!(install(&upp).is_err());
}

#[test]
fn repeated_diagnostic_labels_do_not_hide_malformed_or_required_elements() {
    let package = fixture("2.1_NoBERTLV");
    let (prefix, end) = package.split_at(package.len() - 9);
    assert_eq!(end, &[0xaa, 7, 0xa0, 5, 0x80, 0, 0x81, 1, 29]);
    let unknown_required = [0xbe, 7, 0xa0, 5, 0x80, 0, 0x81, 1, 42];
    let unknown_optional = [0xbe, 5, 0xa0, 3, 0x81, 1, 42];
    assert_eq!(
        install(&[prefix, &unknown_required, end].concat()).err(),
        Some(Error::UnsupportedElement)
    );
    assert!(install(&[prefix, &unknown_optional, end].concat()).is_ok());
    assert!(install(&[prefix, &unknown_optional, &unknown_optional, end].concat()).is_ok());
    let malformed_end = [0xaa, 9, 0xa0, 5, 0x80, 0, 0x81, 1, 29, 5, 0];
    assert_eq!(
        install(&[prefix, &malformed_end].concat()).err(),
        Some(Error::Encoding)
    );
    assert_eq!(install(prefix).err(), Some(Error::Encoding));
    assert_eq!(
        install(&[&package[..], end].concat()).err(),
        Some(Error::Encoding)
    );
}

#[test]
fn application_reports_unavailable_runtime_and_library_with_its_pe_id() {
    use vesta_profile::{interpret_with_entropy, ApduTransport, PeStatus};

    let package = fixture("2.1_NoBERTLV");
    let (prefix, end) = package.split_at(package.len() - 9);
    let echo = include_bytes!("../../vesta-testkit/fixtures/javacard/echo.der");
    for (pattern, offset, status) in [
        (&[0xde, 0xca, 0xff, 0xed, 1, 2][..], 5, 7),
        (&[7, 0xa0, 0, 0, 0, 0x62, 1, 1][..], 7, 8),
    ] {
        let mut pe = echo.to_vec();
        let index = pe
            .windows(pattern.len())
            .position(|p| p == pattern)
            .unwrap();
        pe[index + offset] = 0x7f;
        for mandated in [true, false] {
            if !mandated {
                // Remove the mandated NULL from the PEHeader, retaining identification 42.
                assert_eq!(&pe[4..8], &[0xa0, 5, 0x80, 0]);
                pe.drain(6..8);
                pe[5] = 3;
                let length = u16::try_from(pe.len() - 4).unwrap();
                pe[2..4].copy_from_slice(&length.to_be_bytes());
            }
            let mut statuses = Vec::new();
            let image = interpret_with_entropy(
                &[prefix, &pe, end].concat(),
                ApduTransport::T0,
                |_| panic!("echo has no entropy dependency"),
                |s| statuses.push(s),
            );
            let expected = PeStatus {
                offset: mandated.then_some(11),
                additional_information: None,
                status,
                identification: Some(42),
            };
            if mandated {
                assert!(image.is_err());
                assert_eq!(statuses.last(), Some(&expected));
            } else {
                let image = image.unwrap();
                assert!(!image
                    .load_files()
                    .any(|p| p.aid == [0xf0, 0x56, 0x45, 0x53, 0x54]));
                assert!(statuses.ends_with(&[
                    expected,
                    PeStatus {
                        offset: None,
                        additional_information: None,
                        status: 0,
                        identification: None
                    }
                ]));
            }
        }
    }
}

#[test]
fn native_ara_ff_parameter_requires_valid_store_data() {
    let base = fixture("2.1_NoBERTLV");
    let (prefix, end) = base.split_at(base.len() - 9);
    let mut pe = include_bytes!("../../vesta-testkit/fixtures/ara-store-data.der").to_vec();
    assert_eq!(&pe[48..51], &[0xc9, 0, 0x30]);
    pe[49] = 1;
    pe.insert(50, 0xff);
    for n in [1, 10, 12] {
        pe[n] += 1;
    }
    let replay = |pe: &[u8]| install(&[prefix, pe, end].concat());
    let expected = include_bytes!("../../vesta-testkit/fixtures/ara-policy.ber");
    assert_eq!(replay(&pe).unwrap().ara.unwrap().all(), &expected[3..]);
    let last = pe
        .windows(4)
        .position(|w| w == [0x80, 0xe2, 0x90, 1])
        .unwrap();
    pe[last + 3] = 0;
    assert_eq!(replay(&pe).err(), Some(Error::Encoding));
    let removed = pe.len() - 51;
    pe.truncate(51);
    for n in [1, 10, 12] {
        pe[n] -= removed as u8;
    }
    assert_eq!(replay(&pe).err(), Some(Error::Unsupported));
}

#[test]
fn header_iccid_is_ignored_and_native_ara_is_instantiated() {
    let mut base = fixture("2.1_NoBERTLV");
    let iccid = install(&base).unwrap().iccid;
    let pos = base.windows(10).position(|v| v == iccid).unwrap();
    base[pos..pos + 10].fill(0xfe);
    let end = base.split_off(base.len() - 9);
    let legacy = include_bytes!("../../vesta-testkit/fixtures/ara-instance.der").as_slice();
    let apdus = include_bytes!("../../vesta-testkit/fixtures/ara-store-data.der").as_slice();
    let expected = include_bytes!("../../vesta-testkit/fixtures/ara-policy.ber");
    let image = install(&[base.as_slice(), apdus, &end].concat()).unwrap();
    assert_eq!(image.iccid, iccid);
    assert_eq!(image.ara.unwrap().all(), &expected[3..]);
    assert!(matches!(
        install(&[base.as_slice(), legacy, &end].concat()),
        Err(Error::Encoding)
    ));

    let last = apdus
        .windows(4)
        .position(|b| b == [0x80, 0xe2, 0x90, 1])
        .unwrap();
    for (index, value) in [(2, 0x10), (3, 0), (4, apdus[last + 4] - 1)] {
        let mut invalid = apdus.to_vec();
        invalid[last + index] = value;
        assert!(matches!(
            install(&[base.as_slice(), &invalid, &end].concat()),
            Err(Error::Encoding)
        ));
    }
}

#[test]
#[ignore = "requires controlled ARA-M quota profile from prepare-lab.py"]
fn ara_master_reservation_checks_both_pools_at_install_and_returns_them_on_delete() {
    use vesta_profile::{
        interpret_with_session, security_domain::LoadMemory, ApduTransport, AppletSession,
    };

    let lab = std::env::var_os("VESTA_TEST_LAB").expect("run prepare-lab.py");
    let package =
        std::fs::read(Path::new(&lab).join("smdpp-data/upp/VESTA-ARA-QUOTA.der")).unwrap();
    let install_with = |extra_nvm, volatile| {
        interpret_with_session(
            &package,
            AppletSession {
                instance_memory: Some(LoadMemory {
                    nonvolatile: extra_nvm,
                    volatile,
                }),
                ..ApduTransport::T0.into()
            },
            |_| unreachable!(),
            |_| {},
        )
    };
    for (nv, ram) in [(63, 16), (64, 15)] {
        assert_eq!(install_with(nv, ram).err(), Some(Error::InsufficientMemory));
    }
    let mut image = install_with(64, 16).unwrap();
    assert!(image.has_ara_master_quota());
    assert_eq!(image.ara_master_limit(0), Some(64));
    assert_eq!(image.ara_master_limit(u32::MAX), Some(76));
    image.delete_ara_master().unwrap();
    assert!(!image.has_ara_master_quota());
    assert_eq!(image.instance_memory_charge(), LoadMemory::ZERO);
}

#[test]
fn storage_in_a_domain_grant_remains_available_when_global_nvm_is_full() {
    let package = include_bytes!("../../vesta-testkit/fixtures/tca/8.2.6.22-v3.der");
    let mut image = install(package).unwrap();
    let aid = image
        .security_domains()
        .find(|sd| image.domain_grant(sd.aid).is_some())
        .unwrap()
        .aid
        .to_vec();
    let remaining = image.domain_private_nvm_capacity(&aid, 0).unwrap();
    assert!(remaining > 48);
    assert_eq!(
        image.domain_private_nvm_capacity(&aid, u32::MAX),
        Ok(remaining)
    );
    assert_eq!(image.charge_domain_keys(&aid, 48), Ok(0));
    assert_eq!(
        image.charge_domain_keys(&aid, remaining),
        Err(Error::InsufficientMemory)
    );
    assert_eq!(
        image.domain_private_nvm_capacity(&aid, 0),
        Ok(remaining - 48)
    );
    assert_eq!(
        image.changed_domain_key_allocations().collect::<Vec<_>>(),
        [(&aid[..], 48)]
    );
    let mut reopened = install(package).unwrap();
    reopened.restore_domain_key_allocation(&aid, 48).unwrap();
    reopened.clear_modified();
    assert_eq!(
        reopened.domain_private_nvm_capacity(&aid, 0),
        Ok(remaining - 48)
    );
    assert_eq!(reopened.changed_domain_key_allocations().count(), 0);
}

#[test]
#[ignore = "requires controlled private SSD quota profile from prepare-lab.py"]
fn installed_domain_reserves_its_private_quota() {
    let lab = std::env::var_os("VESTA_TEST_LAB").expect("run prepare-lab.py");
    let package =
        std::fs::read(Path::new(&lab).join("smdpp-data/upp/VESTA-SSD-PRIVATE-QUOTA.der")).unwrap();
    let image = install(&package).unwrap();
    let aid = [0xf0, 0x56, 0x45, 0x53, 0x54, 0xd0];
    assert_eq!(image.domain_private_nvm_capacity(&aid, 0), Ok(64));
}

#[test]
#[ignore = "requires controlled ARA-M profile with an enclosing domain grant"]
fn ara_master_cannot_spend_beyond_its_owner_grant() {
    use vesta_profile::security_domain::RESIZE_DOMAIN_GRANT_RECORD;
    let lab = std::env::var_os("VESTA_TEST_LAB").expect("run prepare-lab.py");
    let package =
        std::fs::read(Path::new(&lab).join("smdpp-data/upp/VESTA-ARA-GRANT.der")).unwrap();
    let mut image = install(&package).unwrap();
    let aid = image.ara_security_domain().unwrap().to_vec();
    let available = image.domain_private_nvm_capacity(&aid, 0).unwrap();
    let grant = image.domain_grant(&aid).unwrap().nonvolatile.unwrap();
    let consumed = u16::try_from(grant - available).unwrap();
    // Resize the SSD grant to exactly its provisioned data and ARA reservation.
    let [hi, lo] = consumed.to_be_bytes();
    let resize = [
        &[RESIZE_DOMAIN_GRANT_RECORD, 14, 0x4f, 6][..],
        &aid,
        &[0xef, 4, 0x83, 2, hi, lo],
    ]
    .concat();
    image.apply_gp_record(&resize, Default::default()).unwrap();
    assert_eq!(image.ara_master_limit(u32::MAX), Some(64));
    assert_eq!(
        image.set_ara_master_size(65),
        Err(Error::InsufficientMemory)
    );
    assert_eq!(image.ara_master_charge().nonvolatile, 64);
    let ram = image.profile_memory_charge().volatile;
    image.delete_ara_master().unwrap();
    assert_eq!(image.domain_private_nvm_capacity(&aid, 0), Ok(64));
    assert_eq!(image.profile_memory_charge().volatile, ram);
}

#[test]
fn converter_cap_install_and_process() {
    let mut base = fixture("2.1_NoBERTLV");
    let end = base.split_off(base.len() - 9);
    let pe = include_bytes!("../../vesta-testkit/fixtures/javacard/echo.der");
    base.extend(pe);
    base.extend(&end);
    let image = install(&base).unwrap();
    let [app] = image.applets.as_slice() else {
        panic!("expected one applet")
    };
    assert_eq!(
        app.process(&[0x80, 0x51, 1, 0, 2], false),
        Ok(vec![0x6a, 0x80])
    );
    assert_eq!(
        app.process(&[0x80, 0x51, 0, 0, 2], false),
        Ok(vec![0x12, 0x34])
    );
    assert_eq!(
        app.process(&[0x80, 0x51, 2, 0, 2], false),
        Ok(vec![0x67, 0])
    );
    assert_eq!(app.process(&[0x80, 0x51, 2, 1, 2], false), Err(0x6700));
    assert_eq!(
        app.process(&[0x80, 0x51, 3, 0, 2], false),
        Ok(vec![0x43, 0x21])
    );
    assert_eq!(app.process(&[0x80, 0x51, 3, 1, 2], false), Err(0x6f00));
    for (operation, reason) in [(0, 1), (1, 3), (2, 2), (3, 0x7e)] {
        assert_eq!(
            app.process(&[0x80, 0x55, operation, 0, 2], false),
            Ok(vec![0, reason]),
            "APDU operation {operation}"
        );
    }
    for (operation, reason, depth) in [(0, 1, 1), (1, 2, 0), (2, 2, 0)] {
        assert_eq!(
            app.process(&[0x80, 0x54, operation, 0, 4], false),
            Ok(vec![0, reason, depth, 0]),
            "transaction operation {operation}"
        );
    }
    for (operation, boundary, result) in [
        (0, 0, [0x31, 0x31]),
        (1, 0, [1, 0x62]),
        (0, 1, [0x41, 0x31]),
        (1, 1, [0x41, 0x31]),
        (0, 2, [0x41, 0x31]),
        (1, 2, [0x41, 0x31]),
        (0, 3, [0x42, 0x31]),
        (1, 3, [0x42, 0x31]),
        (2, 3, [0x42, 0x31]),
    ] {
        assert_eq!(
            app.process(&[0x80, 0x53, operation, boundary, 2], false),
            Ok(result.to_vec()),
            "array operation {operation}, boundary {boundary}"
        );
    }
    for (divisor, remainder, result) in [
        (0, 0, [0x51, 0x52]),
        (0, 1, [0x51, 0x52]),
        (5, 0, [0, 3]),
        (5, 1, [0, 2]),
    ] {
        assert_eq!(
            app.process(&[0x80, 0x52, divisor, remainder, 2], false),
            Ok(result.to_vec())
        );
    }
    for (mode, force_cast, reply) in [
        (0, 0, Ok(vec![0])),
        (1, 0, Ok(vec![1])),
        (2, 0, Ok(vec![2])),
        (3, 0, Ok(vec![3])),
        (0, 5, Ok(vec![0])),
        (1, 5, Ok(vec![1])),
        (2, 5, Ok(vec![0x7e])),
        (0, 2, Ok(vec![0])),
        (1, 2, Ok(vec![0])),
        (3, 2, Ok(vec![1])),
        (3, 3, Ok(vec![0])),
        (0, 3, Err(0x6f00)),
        (3, 4, Ok(vec![1])),
        (0, 1, Err(0x6f00)),
        (2, 1, Err(0x6f00)),
        (1, 1, Ok(vec![0x50])),
    ] {
        assert_eq!(
            app.process(&[0x80, 0x50, mode, force_cast, 1], false),
            reply
        );
    }
    for (input, reply) in [(7, Ok(vec![0, 28])), (32, Err(0x6f00)), (3, Ok(vec![0, 6]))] {
        assert_eq!(app.process(&[0x80, 0x4e, input, 0, 2], false), reply);
    }
    assert_eq!(app.process(&[0x80, 0x4e, 7, 1, 2], false), Err(0x6a80));
    assert_eq!(app.process(&[0x80, 0x44, 99, 1], false), Err(0x6f00));
    assert_eq!(app.process(&[0x80, 0x45, 0, 0, 1], false), Ok(vec![9]));
    assert_eq!(app.aid(), [0xf0, 0x56, 0x45, 0x53, 0x54, 1, 1]);
    assert_eq!(app.process(&[0, 0xa4, 4, 12], true), Ok(vec![]));
    assert_eq!(app.process(&[0x80, 0x42, 0xfe, 5, 1], false), Ok(vec![3]));
    assert_eq!(app.process(&[0, 0x43, 0, 0], false), Err(0x6d00));
    assert_eq!(app.process(&[0x80, 0x45, 0, 0, 1], false), Ok(vec![9]));
    assert_eq!(
        app.process(&[0x80, 0x46, 0, 0, 3, 9, 8, 7, 3], false),
        Ok(vec![9, 8, 7])
    );
    assert_eq!(app.process(&[0x80, 0x44, 0x7b, 0], false), Ok(vec![]));
    assert_eq!(
        app.process(&[0x80, 0x48, 0xaa, 0, 3, 1, 2, 3, 4], false),
        Ok(vec![0xaa, 1, 2, 3])
    );
    assert_eq!(
        app.process(&[0x80, 0x4f, 0x80, 1, 3], false),
        Ok(vec![0xff, 0x80, 1])
    );
    assert_eq!(
        app.modified_fields(),
        Some([b"JCH1".as_slice(), &[0, 0x7b, 0xff, 0x80, 0, 1]].concat())
    );
    // A bad final slot must not apply the preceding values or clear dirty state.
    for words in [[0, 1, 0, 0x80, 0, 1], [0, 1, 0, 2, 1, 0]] {
        let invalid = [b"JCH1".as_slice(), &words].concat();
        assert_eq!(app.restore_fields(&invalid), Err(Error::Encoding));
        assert_eq!(
            app.modified_fields(),
            Some([b"JCH1".as_slice(), &[0, 0x7b, 0xff, 0x80, 0, 1]].concat())
        );
    }
    for (mode, expected) in [
        (2, Ok(vec![0])),
        (3, Err(0x6a80)),
        (0, Err(0x6f00)),
        (1, Ok(vec![0])),
    ] {
        assert_eq!(app.process(&[0x80, 0x47, 0x33, mode, 1], false), expected);
        let saved = if mode == 1 { 0x33 } else { 0x7b };
        assert_eq!(app.process(&[0x80, 0x45, 0, 0, 1], false), Ok(vec![saved]));
    }
    for (operation, x, y, expected) in [
        (0, 0x4000_i16, 2_i16, i16::MIN),
        (1, i16::MIN, -1, i16::MIN),
        (1, -9, 2, -4),
        (2, -9, 2, -1),
        (2, i16::MIN, -1, 0),
        (3, i16::MIN, 0, i16::MIN),
        (4, 1, 16, 0),
        (4, 1, 32, 1),
        (5, -256, 31, -1),
        (6, -2, 1, -1),
        (6, -1, -1, 1),
        (7, -256, 255, -1),
        (16, i16::MAX, 0, i16::MIN),
        (96, -512, 0, 0),
    ] {
        let [a, b] = x.to_be_bytes();
        let [c, d] = y.to_be_bytes();
        assert_eq!(
            app.process(&[0x80, 0x49, operation, 0, 4, a, b, c, d, 2], false),
            Ok(expected.to_be_bytes().to_vec())
        );
    }
    for (operation, sw) in [(1, 0x6f00), (2, 0x6f00), (17, 0x6a86)] {
        assert_eq!(
            app.process(&[0x80, 0x49, operation, 0, 4, 0, 0, 0, 0, 2], false),
            Err(sw)
        );
    }
    assert_eq!(app.process(&[0x80, 0x4b, 0, 0, 2], false), Ok(vec![1, 5]));
    assert_eq!(
        app.process(&[0x80, 0x4c, 0x7f, 0, 2], false),
        Ok(vec![0x80, 0x7f])
    );
    let mut receive = [0x80, 0x4d, 0, 0, 1, 0xac, 6];
    assert_eq!(app.process(&receive, false), Ok(vec![0, 2, 0, 3, 4, 5]));
    for mode in 1..=3 {
        receive[2] = mode;
        assert_eq!(app.process(&receive, false), Err(0x6f00));
    }
    for (pair, other, comparison) in [
        ([0x7f, 0x80], [0x80, 0], 1),
        ([0x80, 0], [0x7f, 0xff], 0xff),
        ([0x90, 0xff], [0x90, 0xff], 0),
    ] {
        let [a, b] = pair;
        let [c, d] = other;
        assert_eq!(
            app.process(&[0x80, 0x4a, 0, 0, 4, a, b, c, d, 8], false),
            Ok(vec![c, c, d, a, b, c, d, comparison])
        );
    }
    for value in [0xff, 0xfe, 0xfd] {
        assert_eq!(app.process(&[0x80, 0x44, value, 0], false), Ok(vec![]));
        assert_eq!(app.process(&[0, 0xa4, 4, 12], true), Err(0x6999));
        assert_eq!(app.process(&[0x80, 0x45, 0, 0, 1], false), Ok(vec![value]));
    }
    // writeSum promises byte[]: returning its APDU parameter is a type
    // mismatch even though both are references and use the same areturn.
    let ret = base
        .windows(3)
        .position(|w| w == [0x3b, 0x19, 0x77])
        .unwrap()
        + 1;
    base[ret] = 0x18;
    assert_eq!(install(&base).err(), Some(Error::Encoding));
    base[ret] = 0x19;
    // Swap the APDU and buffer operands at the invokestatic call site.
    let call = base
        .windows(4)
        .position(|w| w == [0x19, 0x1a, 0x1b, 0x8d])
        .unwrap();
    base.swap(call, call + 1);
    assert_eq!(install(&base).err(), Some(Error::Encoding));
    base.swap(call, call + 1);
    // A private instance call must use invokespecial, even though the
    // constant pool represents both private and static targets with tag 6.
    let private_call = base
        .windows(6)
        .position(|w| w[..3] == [0x18, 0x1d, 0x8c] && w[5] == 0x7a)
        .unwrap()
        + 2;
    base[private_call] = 0x8d;
    assert_eq!(install(&base).err(), Some(Error::Encoding));
    base[private_call] = 0x8c;
    // Primitive-array casts have no class reference. A class cast must
    // reference a CONSTANT_Classref entry rather than a field.
    for atype in [11, 0] {
        let index = base
            .windows(4)
            .position(|w| w[..3] == [0x94, atype, 0])
            .unwrap()
            + 3;
        let previous = base[index];
        base[index] = if atype == 11 { 1 } else { 0 };
        assert_eq!(install(&base).err(), Some(Error::Encoding));
        base[index] = previous;
    }
    // Shift the explicit register() AID slice one byte left. Its length
    // remains valid but its contents differ from the requested instance AID.
    let registration = [0x19, 0x1e, 0x04, 0x41, 0x19, 0x1e, 0x25, 0x8b];
    let offset = base
        .windows(registration.len())
        .position(|v| v == registration)
        .unwrap()
        + 2;
    base[offset] = 0x03; // sconst_0 in place of sconst_1
    assert_eq!(install(&base).err(), Some(Error::Encoding));
    base[offset] = 0x04;

    // RefLocation starts with a two-byte count and deltas for narrow
    // operands. Locate the final CAP component immediately before instances.
    let instance_prefix = [0x4f, 5, 0xf0, 0x56, 0x45, 0x53, 0x54];
    let package_ref = base
        .windows(instance_prefix.len())
        .rposition(|w| w == instance_prefix)
        .unwrap();
    let instances = package_ref - 4; // [2] { SEQUENCE { package AID, ... } }
    assert_eq!(base[instances], 0xa2);
    let ref_location = (0..instances - 3)
        .rev()
        .find(|&i| {
            base[i] == 9
                && i + 3 + usize::from(u16::from_be_bytes([base[i + 1], base[i + 2]])) == instances
        })
        .unwrap();
    // The fixture retains the converter's optional Descriptor before RefLocation.
    let descriptor = (0..ref_location - 3)
        .rev()
        .find(|&i| {
            base[i] == 11
                && i + 3 + usize::from(u16::from_be_bytes([base[i + 1], base[i + 2]]))
                    == ref_location
        })
        .unwrap();
    let class = descriptor + 4;
    let fields = usize::from(u16::from_be_bytes([base[class + 5], base[class + 6]]));
    let field = class + 9;
    for (index, replacement) in [(field + 3, 1), (field + 4, 1), (field + 6, 3)] {
        let old = core::mem::replace(&mut base[index], replacement);
        assert_eq!(install(&base).err(), Some(Error::Encoding));
        base[index] = old;
    }
    // Change getfield_s_this to getfield_b_this while preserving its valid field reference.
    let read = base
        .windows(4)
        .position(|w| w == [0xaf, 0, 0x10, 0xfe])
        .unwrap();
    base[read] = 0xae;
    assert_eq!(install(&base).err(), Some(Error::Encoding));
    base[read] = 0xaf;
    let first_method = class + 9 + fields * 7;
    for byte in [first_method + 3, first_method + 7, first_method + 9] {
        base[byte] ^= 1;
        assert_eq!(install(&base).err(), Some(Error::Encoding));
        base[byte] ^= 1;
    }
    let method_count = usize::from(u16::from_be_bytes([base[class + 7], base[class + 8]]));
    let type_table = first_method + 12 * method_count;
    let constructor = (first_method..type_table)
        .step_by(12)
        .find(|i| base[*i + 1] & 0x80 != 0)
        .unwrap();
    let constructor_type = type_table
        + usize::from(u16::from_be_bytes([
            base[constructor + 4],
            base[constructor + 5],
        ]));
    // Replace byte[] with short. Both consume one slot and the offset remains valid.
    assert_eq!(base[constructor_type + 1], 0xb4);
    base[constructor_type + 1] = 0x44;
    assert_eq!(install(&base).err(), Some(Error::Encoding));
    base[constructor_type + 1] = 0xb4;
    let install_method = (first_method..type_table)
        .step_by(12)
        .find(|i| base[*i + 1] == 9)
        .unwrap();
    let install_type = type_table
        + usize::from(u16::from_be_bytes([
            base[install_method + 4],
            base[install_method + 5],
        ]));
    assert_eq!(&base[install_type..install_type + 3], &[4, 0xb4, 0x31]);
    for replacement in [0xb3, 0x14, 0x64, 0xf4] {
        base[install_type + 1] = replacement;
        assert_eq!(install(&base).err(), Some(Error::Encoding));
    }
    base[install_type + 1] = 0xb4;
    let first_delta = ref_location + 5;
    base[first_delta] ^= 1;
    assert_eq!(install(&base).err(), Some(Error::Encoding));
    base[first_delta] ^= 1;
    // A required applet with an unsupported instruction must fail before commit.
    let pc = base
        .windows(5)
        .position(|v| v == [0x41, 0x5b, 0x38, 0x19, 0x03])
        .unwrap();
    // Replace sadd with baload: valid instruction, incompatible stack types.
    base[pc] = 0x25;
    assert_eq!(install(&base).err(), Some(Error::Encoding));
    base[pc] = 0xff;
    assert_eq!(install(&base).err(), Some(Error::Unsupported));
}

#[test]
fn sensitive_results_match_supported_api_families_after_reset() {
    let mut upp = fixture("2.1_NoBERTLV");
    let end = upp.split_off(upp.len() - 9);
    upp.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/sensitive-methods/methods.der"
    ));
    upp.extend(end);
    let profile = vesta_profile::install_with_entropy(&upp, Default::default(), |bytes| {
        bytes.fill(0x37);
        Ok(())
    })
    .unwrap();
    let app = &profile.applets[0];
    for reset in [false, true] {
        if reset {
            app.reset_transient_memory();
        }
        for ins in 1..=6 {
            assert_eq!(
                app.process(&[0x80, ins, 0, 0], false),
                Ok(vec![]),
                "INS {ins}"
            );
        }
    }
}

#[test]
fn sensitive_results_follow_nested_calls_process_exit_and_reset() {
    let mut upp = fixture("2.1_NoBERTLV");
    let end = upp.split_off(upp.len() - 9);
    upp.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/sensitive-state/result.der"
    ));
    upp.extend(end);
    let profile = install(&upp).unwrap();
    let app = &profile.applets[0];
    for reset in [false, true] {
        if reset {
            app.reset_transient_memory();
        }
        for ins in [1, 2, 3, 4, 5, 6, 1] {
            let expected = if ins == 6 { Err(0x6401) } else { Ok(vec![]) };
            assert_eq!(
                app.process(&[0x80, ins, 0, 0], false),
                expected,
                "INS {ins}"
            );
        }
    }
}

#[test]
fn unavailable_crypto_factories_report_the_reason_before_and_after_reset() {
    let mut base = fixture("2.1_NoBERTLV");
    let end = base.split_off(base.len() - 9);
    base.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/unavailable-factories/factory.der"
    ));
    base.extend(end);
    let profile = install(&base).unwrap();
    let app = &profile.applets[0];
    for round in 0..2 {
        if round == 1 {
            app.reset_transient_memory();
        }
        for instruction in 1..=3 {
            assert_eq!(app.process(&[0x80, instruction, 0, 0], false), Err(0x6a03));
        }
    }
}

#[test]
fn converter_bcd_applet_converts_overlapping_apdu_data_and_catches_errors() {
    let mut base = fixture("2.1_NoBERTLV");
    let end = base.split_off(base.len() - 9);
    base.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/bcd.der"
    ));
    base.extend(end);
    let profile = install(&base).unwrap();
    let app = &profile.applets[0];
    let command = |ins, input: &[u8]| {
        let mut apdu = vec![0x80, ins, 0, 0, input.len() as u8];
        apdu.extend_from_slice(input);
        if !input.is_empty() {
            apdu.push(0);
        }
        app.process(&apdu, false)
    };
    let max_bcd = [0x18, 0x44, 0x67, 0x44, 0x07, 0x37, 0x09, 0x55, 0x16, 0x15];
    assert_eq!(command(0x13, &[0]), Ok(vec![8]));
    assert_eq!(command(0x10, &[255; 8]), Ok(max_bcd.to_vec()));
    assert_eq!(command(0x11, &max_bcd), Ok(vec![255; 8]));
    assert_eq!(command(0x10, &[0, 0]), Ok(vec![0]));
    assert_eq!(command(0x10, &[123]), Ok(vec![1, 0x23]));
    assert_eq!(command(0x11, &[0, 1, 0x23]), Ok(vec![123]));
    assert_eq!(command(0x12, &max_bcd), Ok(vec![1]));
    assert_eq!(command(0x12, &[0xfa]), Ok(vec![0]));
    assert_eq!(command(0x11, &[0xfa]), Err(0x6984));
    assert_eq!(command(0x11, &[0x99; 10]), Err(0x6984));
    assert_eq!(command(0x10, &[1; 9]), Err(0x6984));
    assert_eq!(command(0x14, &[1]), Err(0x6700));
    let input = [0, 1, 0x55, 0xaa, 0xfe, 0xff];
    assert_eq!(
        command(0x15, &input),
        Ok(vec![1, 1, 0x54, 0xab, 0xfe, 0xfe])
    );
    assert_eq!(
        command(0x16, &input),
        Ok(vec![0, 0, 0x55, 0xaa, 0xff, 0xff])
    );
    assert_eq!(command(0x17, &[1]), Err(0x6700));
    assert_eq!(command(0x18, &[1]), Err(0x6a80));
    assert_eq!(command(0x19, &input), Ok(input.to_vec()));
    command(0x1a, &[0xaa, 0x55]).unwrap();
    app.clear_modified();
    command(0x1b, &[]).unwrap();
    assert_eq!(command(0x1d, &[]), Ok(vec![0xaa, 0x55]));
    assert!(app.modified_fields().is_none());
    command(0x1c, &[]).unwrap();
    let snapshot = app.modified_fields().unwrap();
    let restored = install(&base).unwrap();
    let peer = &restored.applets[0];
    peer.restore_fields(&snapshot).unwrap();
    assert_eq!(
        peer.process(&[0x80, 0x1d, 0, 0, 2], false),
        Ok(vec![0xab, 0x54])
    );
}

#[test]
fn checksum_applet_supports_seeded_streams_transactions_and_card_reset() {
    use vesta_profile::Applet;

    fn send(
        app: &Applet,
        ins: u8,
        algorithm: u8,
        shared: bool,
        data: &[u8],
    ) -> Result<Vec<u8>, u16> {
        let mut apdu = vec![0x80, ins, algorithm, u8::from(shared)];
        if !data.is_empty() {
            apdu.push(data.len().try_into().unwrap());
            apdu.extend_from_slice(data);
        }
        if matches!(ins, 0x41 | 0x44 | 0x46) {
            apdu.push(0);
        }
        app.process(&apdu, false)
    }

    let mut base = fixture("2.1_NoBERTLV");
    let end = base.split_off(base.len() - 9);
    base.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/checksum.der"
    ));
    base.extend(end);
    let image = install(&base).unwrap();
    let app = &image.applets[0];
    for (algorithm, seed, unseeded, seeded) in [
        (1, &[0xff; 2][..], &[0xce, 0x3c][..], &[0xd6, 0x4e][..]),
        (
            2,
            &[0xff; 4][..],
            &[0xd2, 0x02, 0xd2, 0x77][..],
            &[0xcb, 0xf4, 0x39, 0x26][..],
        ),
    ] {
        send(app, 0x40, algorithm, false, &[]).unwrap();
        assert_eq!(send(app, 0x41, 0, false, &[]).unwrap(), [algorithm]);
        assert_eq!(send(app, 0x44, 0, false, b"123456789").unwrap(), unseeded);
        assert_eq!(send(app, 0x46, 0, false, &[]).unwrap(), seed);
        send(app, 0x42, 0, false, seed).unwrap();
        // Aborting replaces the field with the original object, retaining its CRC progress.
        send(app, 0x45, 3 - algorithm, false, b"1234").unwrap();
        assert_eq!(send(app, 0x41, 0, false, &[]).unwrap(), [algorithm]);
        assert_eq!(send(app, 0x47, 0, false, &[]), Err(0x6700));
        assert_eq!(send(app, 0x44, 0, false, b"56789").unwrap(), seeded);
        assert_eq!(send(app, 0x44, 0, false, b"123456789").unwrap(), unseeded);
        assert_eq!(send(app, 0x42, 0, false, &[1]), Err(0x6a01));
        assert_eq!(send(app, 0x40, 3, false, &[]), Err(0x6a03));
        assert_eq!(send(app, 0x40, algorithm, true, &[]), Err(0x6a03));
        send(app, 0x43, 0, false, b"1234").unwrap();
        app.reset_transient_memory();
        assert_eq!(send(app, 0x46, 0, false, &[]).unwrap(), seed);
    }
    send(app, 0x42, 0, false, &[0x12, 0x34, 0x56, 0x78]).unwrap();
    assert_eq!(
        send(app, 0x44, 0, false, b"123456789").unwrap(),
        0x0f8b7431u32.to_be_bytes()
    );
    send(app, 0x43, 0, false, b"1234").unwrap();
    let persisted = app.modified_fields().unwrap();
    let reopened = install(&base).unwrap();
    let restored = &reopened.applets[0];
    restored.restore_fields(&persisted).unwrap();
    // A valid MessageDigest tag cannot stand in for a Checksum field.
    let mut wrong_class = persisted.clone();
    let tag = wrong_class.last_mut().unwrap();
    assert_eq!(*tag, 0x82);
    *tag = 2;
    assert_eq!(restored.restore_fields(&wrong_class), Err(Error::Encoding));
    assert_eq!(send(restored, 0x41, 0, false, &[]).unwrap(), [2]);
    assert_eq!(send(restored, 0x46, 0, false, &[]).unwrap(), [255; 4]);
}

#[test]
fn owner_pin_validation_is_transient_and_retry_count_survives_reopen() {
    let mut base = fixture("2.1_NoBERTLV");
    let end = base.split_off(base.len() - 9);
    base.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/owner-pin.der"
    ));
    base.extend(end);
    let profile = install(&base).unwrap();
    let app = &profile.applets[0];
    let update = [0x81, 0x40, 0, 0, 2, 0x11, 0];
    let correct = [0x81, 0x42, 0, 0, 2, 0x11, 0, 1];
    // An input with identical padded contents but a shorter length must fail.
    let short = [0x81, 0x42, 0, 0, 1, 0x11, 1];
    let status = [0x81, 0x44, 0, 0, 2];
    app.process(&update, false).unwrap();
    assert_eq!(app.process(&short, false).unwrap(), [0]);
    let attempt = app.modified_fields().unwrap();
    assert_eq!(app.process(&correct, false).unwrap(), [1]);
    let validated = app.modified_fields().unwrap();
    app.clear_deselect_memory();
    assert_eq!(app.process(&status, false).unwrap(), [3, 1]);
    app.reset_transient_memory();
    assert_eq!(app.process(&status, false).unwrap(), [3, 0]);

    let restored = install(&base).unwrap();
    let app = &restored.applets[0];
    app.restore_fields(&validated).unwrap();
    assert_eq!(app.process(&status, false).unwrap(), [3, 0]);
    app.restore_fields(&attempt).unwrap();
    assert_eq!(app.process(&status, false).unwrap(), [2, 0]);
    for bad in [
        &attempt[..attempt.len() - 1],
        &[attempt.as_slice(), &[0]].concat(),
    ] {
        assert_eq!(app.restore_fields(bad), Err(Error::Encoding));
        assert_eq!(app.process(&status, false).unwrap(), [2, 0]);
    }
    assert_eq!(app.process(&correct, false).unwrap(), [1]);
}

#[test]
fn shareable_calls_use_server_identity_and_restore_both_instance_heaps() {
    let mut base = fixture("2.1_NoBERTLV");
    let end = base.split_off(base.len() - 9);
    base.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/shareable.der"
    ));
    base.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/interface.der"
    ));
    // Independent CAP, with a distinct package, module and instance AID namespace.
    let mut other = include_bytes!("../../vesta-testkit/fixtures/javacard/shareable.der").to_vec();
    other[10] = 68; // PE identification
    for index in 0..other.len() - 4 {
        if other[index..index + 5] == [0xf0, 0x56, 0x45, 0x53, 0x61] {
            other[index + 4] = 0x62;
        }
    }
    base.extend(other);
    base.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/counter-client.der"
    ));
    base.extend(end);
    let mut image = install(&base).unwrap();
    let app = &image.applets[0];
    assert_eq!(app.process(&[0x81, 0x40, 5, 0, 2], false), Ok(vec![0, 5]));
    assert_eq!(app.process(&[0x81, 0x41, 0, 0], false), Ok(vec![]));
    assert_eq!(app.process(&[0x81, 0x43, 0, 0], false), Ok(vec![]));
    let mut query = vec![0x81, 0x42, 0, 0, 7];
    query.extend(image.applets[2].aid());
    assert_eq!(app.process(&query, false), Ok(vec![]));
    let active = vesta_profile::AppletSession {
        other_channels: &[Some(2)],
        ..vesta_profile::ApduTransport::T0.into()
    };
    assert_eq!(
        app.process_with_transport(&query, false, active)
            .and_then(|r| r.completion),
        Err(0x6982)
    );
    query[5] ^= 1;
    assert_eq!(app.process(&query, false), Ok(vec![]));
    let (peers, storage) = image.applet_files();
    let app = &peers[0];
    let mut change = vec![0x81, 0x44, 12, 0, 7];
    change.extend(peers[1].aid());
    change.push(2);
    let session = vesta_profile::AppletSession {
        writable_files: Some(&storage),
        ..vesta_profile::ApduTransport::T0.into()
    };
    let mut cross_package = vec![0x81, 0x42, 5, 0, 7];
    cross_package.extend(peers[3].aid());
    for parameter in [5, 0, 0xff] {
        cross_package[2] = parameter;
        let response = app
            .process_with_transport(&cross_package, false, session)
            .unwrap();
        assert_eq!(response.completion, Ok(()));
    }
    // This server exports an identically numbered interface from a different package.
    let mut wrong_server = vec![0x81, 0x40, 0, 0, 7];
    wrong_server.extend(peers[3].aid());
    wrong_server.push(2);
    assert_eq!(
        peers[5]
            .process_with_transport(&wrong_server, false, session)
            .and_then(|reply| reply.completion),
        Err(0x6a88)
    );
    for (commit, expected) in [(0, 12), (1, 12), (0, 24)] {
        change[3] = commit;
        let response = app.process_with_transport(&change, false, session).unwrap();
        assert_eq!(response.completion, Ok(()));
        assert_eq!(response.data, [0, expected]);
    }
    assert_eq!(
        peers[1].process(&[0x81, 0x40, 0, 0, 2], false),
        Ok(vec![0, 12])
    );
    let server_snapshot = peers[1].modified_fields().unwrap();
    let snapshot = app.modified_fields().unwrap();
    let reopened = install(&base).unwrap();
    let app = &reopened.applets[0];
    app.restore_fields(&snapshot).unwrap();
    reopened.applets[1]
        .restore_fields(&server_snapshot)
        .unwrap();
    assert_eq!(
        reopened.applets[1].process(&[0x81, 0x40, 0, 0, 2], false),
        Ok(vec![0, 12])
    );
    assert_eq!(app.process(&[0x81, 0x40, 2, 0, 2], false), Ok(vec![0, 7]));
}

#[test]
fn int_arrays_restore_persistent_values_and_clear_transient_values() {
    let mut upp = fixture("2.1_NoBERTLV");
    let end = upp.split_off(upp.len() - 9);
    upp.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/int-array.der"
    ));
    upp.extend(end);
    let image = install(&upp).unwrap();
    let app = &image.applets[0];
    let mut change = [0x80, 0x42, 0, 0, 4, 0x80, 1, 0, 3, 12];
    assert_eq!(
        app.process(&[0x80, 0x43, 0, 0, 12], false).unwrap(),
        [0x80, 0, 0, 1, 0x12, 0x34, 0x56, 0x78, 0x12, 0x34, 0x56, 0x78]
    );
    let initial = [0x80, 0, 0, 1];
    let value = [0x80, 1, 0, 3];
    assert_eq!(
        app.process(&change, false).unwrap(),
        [initial, [0; 4], value].concat()
    );
    change[1] = 0x41;
    assert_eq!(
        app.process(&change, false).unwrap(),
        [initial, value, value].concat()
    );
    let state = app.modified_fields().unwrap();
    let reopened = install(&upp).unwrap();
    let app = &reopened.applets[0];
    app.restore_fields(&state).unwrap();
    assert_eq!(
        app.process(&[0x80, 0x40, 0, 0, 12], false).unwrap(),
        [initial, value, [0; 4]].concat()
    );
}

#[test]
fn stripped_compact_counter_routes_local_and_cross_package_calls() {
    let mut base = fixture("2.1_NoBERTLV");
    let end = base.split_off(base.len() - 9);
    base.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/compact-counter.der"
    ));
    base.extend(end);
    let mut image = install(&base).unwrap();
    let (apps, files) = image.applet_files();
    let [server, client] = apps else {
        panic!("expected the counter and its client");
    };
    let session = vesta_profile::AppletSession {
        writable_files: Some(&files),
        ..vesta_profile::ApduTransport::T0.into()
    };
    for (delta, local_value, remote_value) in [
        (7, [0, 21], [0, 1, 0, 21]),
        (0xff, [0xff, 0xfd], [0, 0, 0xff, 0xfd]),
    ] {
        let local = [0x80, 0x40, delta, 0, 2];
        assert_eq!(server.process(&local, false).unwrap(), local_value);
        let mut remote = vec![0x80, 0x40, delta, 1, server.aid().len() as u8];
        remote.extend_from_slice(server.aid());
        remote.push(4);
        let reply = client
            .process_with_transport(&remote, false, session)
            .unwrap();
        assert_eq!(reply.completion, Ok(()));
        assert_eq!(reply.data, remote_value);
    }
}

#[test]
fn independent_cap_calls_exported_scalar_service_and_relinks_on_reopen() {
    use vesta_profile::{ApduTransport, AppletSession};

    let mut base = fixture("2.1_NoBERTLV");
    let end = base.split_off(base.len() - 9);
    let client = include_bytes!("../../vesta-testkit/fixtures/javacard/counter-client.der");
    assert_eq!(
        install(&[base.as_slice(), client, &end].concat()).err(),
        Some(Error::RequiredLibrary)
    );
    let server = include_bytes!("../../vesta-testkit/fixtures/javacard/shareable.der");
    base.extend(server);

    let upp = [base.as_slice(), client, &end].concat();
    let mut image =
        vesta_profile::install_with_entropy(&upp, ApduTransport::T0, |_| panic!("unused entropy"))
            .unwrap();
    let (apps, files) = image.applet_files();
    let session = AppletSession {
        writable_files: Some(&files),
        ..ApduTransport::T0.into()
    };
    let mut command = vec![0x80, 0x40, 9, 0, 7];
    command.extend_from_slice(apps[0].aid());
    command.push(2);
    for (commit, expected) in [(0, 9), (1, 9), (1, 18)] {
        command[3] = commit;
        let reply = apps[2]
            .process_with_transport(&command, false, session)
            .unwrap();
        assert_eq!(reply.completion, Ok(()));
        assert_eq!(reply.data, [0, expected]);
    }
    let snapshots = apps
        .iter()
        .map(|app| (app.aid().to_vec(), app.modified_fields().unwrap()))
        .collect();
    let packages = image
        .modified_package_fields()
        .map(|(aid, fields)| (aid.to_vec(), fields))
        .collect();
    let mut reopened = vesta_profile::restore_with_entropy(
        &upp,
        ApduTransport::T0,
        |_| panic!("unused entropy"),
        &snapshots,
        &packages,
    )
    .unwrap();
    let (apps, files) = reopened.applet_files();
    let reply = apps[2]
        .process_with_transport(
            &command,
            false,
            AppletSession {
                writable_files: Some(&files),
                ..ApduTransport::T0.into()
            },
        )
        .unwrap();
    assert_eq!(reply.completion, Ok(()));
    assert_eq!(reply.data, [0, 27]);
}

#[test]
fn imported_reference_arguments_preserve_owner_identity() {
    use vesta_profile::{ApduTransport, AppletSession};

    let mut upp = fixture("2.1_NoBERTLV");
    let end = upp.split_off(upp.len() - 9);
    upp.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/identity-server.der"
    ));
    upp.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/identity-client.der"
    ));
    upp.extend(end);
    let mut image = install(&upp).unwrap();
    let (apps, files) = image.applet_files();
    let session = AppletSession {
        writable_files: Some(&files),
        ..ApduTransport::T0.into()
    };
    let mut command = vec![0x80, 0x40, 0, 0, 14];
    command.extend(apps[0].aid());
    command.extend(apps[1].aid());
    assert_eq!(
        apps[2]
            .process_with_transport(&command, false, session)
            .unwrap()
            .completion,
        Ok(())
    );
    command[2] = 8;
    for transport in [
        ApduTransport::T0,
        ApduTransport::T1 {
            ifsc: 48,
            ifsd: 128,
            nad: 0,
        },
    ] {
        let reply = apps[2]
            .process_with_transport(
                &command,
                false,
                AppletSession {
                    transport,
                    ..session
                },
            )
            .unwrap();
        assert_eq!(reply.completion, Ok(()), "{transport:?}");
    }
    command[2] = 9;
    assert_eq!(
        apps[2]
            .process_with_transport(&command, false, session)
            .unwrap()
            .completion,
        Ok(())
    );
    command[2] = 10;
    let reply = apps[2]
        .process_with_transport(&command, false, session)
        .unwrap();
    assert_eq!(reply.completion, Ok(()));
    assert_eq!(reply.data, [0x12, 0x34]);
    command[2] = 6;
    for (cla, channel) in [(0x80, 0), (0x83, 3), (0xc3, 7)] {
        command[0] = cla;
        let reply = apps[2]
            .process_with_transport(&command, false, session)
            .unwrap();
        assert_eq!(reply.completion, Ok(()));
        assert_eq!(reply.data, [channel, channel]);
    }
    command[0] = 0x80;
    for mode in [3, 5] {
        command[2] = mode;
        assert_eq!(
            apps[2]
                .process_with_transport(&command, false, session)
                .unwrap()
                .completion,
            Ok(()),
            "peer identity mode {mode}"
        );
    }
    command[2] = 4;
    assert_eq!(
        apps[3]
            .process_with_transport(&command, false, session)
            .unwrap()
            .completion,
        Ok(())
    );
    command[2] = 2;
    assert_eq!(
        apps[2]
            .process_with_transport(&command, false, session)
            .unwrap()
            .completion,
        Ok(())
    );
    command[2] = 1;
    let failure = apps[2]
        .process_with_transport(&command, false, session)
        .and_then(|reply| reply.completion);
    assert_eq!(failure, Err(0x6f00));
    // The nested method exceeds the peer API subset. Reject its caller before
    // the first scalar write reaches the service heap.
    command[2] = 0;
    assert_eq!(
        apps[2]
            .process_with_transport(&command, false, session)
            .unwrap()
            .completion,
        Ok(())
    );
}

#[test]
fn stored_shareable_applet_reference_survives_transactions_and_reopen() {
    use vesta_profile::{ApduTransport, AppletSession};

    let mut upp = fixture("2.1_NoBERTLV");
    let end = upp.split_off(upp.len() - 9);
    upp.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/applet-counter.der"
    ));
    upp.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/stored-counter-client.der"
    ));
    upp.extend(end);
    let mut image = install(&upp).unwrap();
    let (apps, files) = image.applet_files();
    let session = AppletSession {
        writable_files: Some(&files),
        ..ApduTransport::T0.into()
    };
    let run = |cmd: &[u8]| {
        let r = apps[1].process_with_transport(cmd, false, session)?;
        r.completion.map(|()| r.data)
    };
    let mut store = vec![0x80, 0x40, 0, 0, 7];
    store.extend_from_slice(apps[0].aid());
    let increment = [0x80, 0x41, 1, 0, 2];
    assert_eq!(run(&store), Ok(vec![]));
    assert_eq!(run(&increment), Err(0x6a88));
    store[3] = 1;
    assert_eq!(run(&store), Ok(vec![]));
    assert_eq!(run(&increment), Ok(vec![0, 1]));
    let busy = AppletSession {
        other_channels: &[Some(0)],
        ..session
    };
    let denied = apps[1]
        .process_with_transport(&increment, false, busy)
        .unwrap();
    assert_eq!(denied.completion, Err(0x6982));
    assert_eq!(run(&[0x80, 0x42, 0, 0]), Ok(vec![]));
    assert_eq!(run(&increment), Ok(vec![0, 2]));
    let intact = apps[1].modified_fields().unwrap();
    assert!(intact[4..12] != [0; 8]);
    let mut different_owner = intact.clone();
    let aid_offset = different_owner
        .windows(apps[0].aid().len())
        .position(|part| part == apps[0].aid())
        .unwrap();
    different_owner[aid_offset] ^= 1;
    assert_eq!(
        apps[1].restore_fields(&different_owner),
        Err(Error::Encoding)
    );
    assert_eq!(apps[1].modified_fields().unwrap(), intact);
    let snapshots = apps
        .iter()
        .map(|app| (app.aid().to_vec(), app.modified_fields().unwrap()))
        .collect();
    let mut restored = vesta_profile::restore_with_entropy(
        &upp,
        ApduTransport::T0,
        |_| panic!("unused entropy"),
        &snapshots,
        &Default::default(),
    )
    .unwrap();
    let (apps, files) = restored.applet_files();
    let session = AppletSession {
        writable_files: Some(&files),
        ..ApduTransport::T0.into()
    };
    let r = apps[1]
        .process_with_transport(&increment, false, session)
        .unwrap();
    assert_eq!(r.completion, Ok(()));
    assert_eq!(r.data, [0, 3]);
    let clear = apps[1]
        .process_with_transport(&[0x80, 0x42, 0, 1], false, session)
        .unwrap();
    assert_eq!(clear.completion, Ok(()));
    assert!(apps[1].modified_fields().unwrap()[4..12] == [0; 8]);
}

fn dynamic_two_instance_package(pe: &[u8]) -> vesta_profile::InstalledProfile {
    let mut image = install(&fixture("2.1_NoBERTLV")).unwrap();
    let (load, instances) =
        pe[11..].split_at(4 + usize::from(u16::from_be_bytes([pe[13], pe[14]])));
    let transport = vesta_profile::ApduTransport::T0;
    image.apply_gp_record(load, transport).unwrap();
    // Online INSTALL takes a single instance from the converter's PE list.
    let mut body = &instances[2..];
    while !body.is_empty() {
        let (instance, tail) = body.split_at(2 + usize::from(body[1]));
        let record = [&[0xa2, instance.len() as u8][..], instance].concat();
        image.apply_gp_record(&record, transport).unwrap();
        body = tail;
    }
    image
}

#[test]
fn separate_caps_declare_implement_and_call_a_shareable_interface() {
    use vesta_profile::{ApduTransport, AppletSession};
    let mut upp = fixture("2.1_NoBERTLV");
    let end = upp.split_off(upp.len() - 9);
    upp.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/applet-counter.der"
    ));
    upp.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/alternate-counter.der"
    ));
    upp.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/stored-counter-client.der"
    ));
    upp.extend(end);
    let mut image = install(&upp).unwrap();
    let (apps, files) = image.applet_files();
    let session = AppletSession {
        writable_files: Some(&files),
        ..ApduTransport::T0.into()
    };
    let run = |slot: usize, cmd: &[u8]| {
        let response = apps[slot].process_with_transport(cmd, false, session)?;
        response.completion.map(|()| response.data)
    };
    // The server's helper also implements the external interface.
    assert_eq!(run(1, &[0x80, 0x40, 6, 0, 2]), Ok(vec![0, 7]));
    let save = |aid: &[u8]| [&[0x80, 0x40, 0, 1, aid.len() as u8][..], aid].concat();
    let increment = [0x80, 0x41, 3, 0, 2];
    assert_eq!(run(2, &save(apps[0].aid())), Ok(vec![]));
    assert_eq!(run(2, &increment), Ok(vec![0, 3]));
    assert_eq!(run(2, &save(apps[1].aid())), Ok(vec![]));
    assert_eq!(run(2, &increment), Ok(vec![0, 6]));
    let snapshots = apps
        .iter()
        .map(|app| (app.aid().to_vec(), app.modified_fields().unwrap()))
        .collect();
    let mut restored = vesta_profile::restore_with_entropy(
        &upp,
        ApduTransport::T0,
        |_| panic!("unused entropy"),
        &snapshots,
        &Default::default(),
    )
    .unwrap();
    let server = restored.applets[1].aid().to_vec();
    assert_eq!(restored.delete_gp_instance(&server), Err(Error::Conflict));
    let (apps, files) = restored.applet_files();
    let session = AppletSession {
        writable_files: Some(&files),
        ..ApduTransport::T0.into()
    };
    let response = apps[2]
        .process_with_transport(&increment, false, session)
        .unwrap();
    assert_eq!(response.completion, Ok(()));
    assert_eq!(response.data, [0, 12]);
}

#[test]
fn deleting_a_load_and_its_instances_reclaims_all_dynamic_records() {
    let mut image = dynamic_two_instance_package(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/siblings.der"
    ));
    let aid = image.applets[0].package_aid().to_vec();
    let instances: Vec<_> = image.applets.iter().map(|app| app.aid().to_vec()).collect();
    assert_eq!(instances.len(), 2);
    assert_eq!(image.delete_gp_load(&aid), Err(Error::Conflict));
    assert_eq!(image.pending_gp_records().len(), 3);
    image.delete_gp_load_with_instances(&aid).unwrap();
    assert!(image.applets.is_empty());
    assert_eq!(image.dynamic_load_size(&aid), None);
    assert!(instances
        .iter()
        .all(|app| image.dynamic_instance_size(app).is_none()));
    assert!(image.pending_gp_records().is_empty());
    assert_eq!(image.removed_applet_fields().len(), 2);
    assert_eq!(
        image.delete_gp_load_with_instances(&aid),
        Err(Error::Conflict)
    );
}

#[test]
fn install_receives_instance_privileges_and_application_specific_data() {
    use vesta_profile::{restore_with_gp_records, ApduTransport};

    let mut base = include_bytes!("../../vesta-testkit/fixtures/tca/8.2.6.15-v2.der").to_vec();
    // The issuer may grant the Card Reset privilege during online installation.
    let issuer = base
        .windows(5)
        .position(|w| w == [0x82, 3, 0x82, 0xdc, 0])
        .unwrap();
    base[issuer + 2] |= 4;
    let pe = include_bytes!("../../vesta-testkit/fixtures/javacard/install-data.der");
    let (load, instance) = pe[11..].split_at(4 + usize::from(u16::from_be_bytes([pe[13], pe[14]])));
    let i = instance.windows(3).position(|w| w == [0x82, 1, 0]).unwrap();
    let transport = ApduTransport::T0;
    for privileges in [&[0][..], &[0, 0, 0], &[4], &[4, 0, 0]] {
        let mut record = instance.to_vec();
        record.splice(i + 2..i + 3, privileges.iter().copied());
        let extra = (privileges.len() - 1) as u8;
        record[i + 1] += extra;
        record[1] += extra;
        record[3] += extra;
        let mut image = install(&base).unwrap();
        image.apply_gp_record(load, transport).unwrap();
        image.apply_gp_record(&record, transport).unwrap();
        let app = image.applets.last().unwrap();
        let expected = [
            &[app.aid().len() as u8],
            app.aid(),
            &[privileges.len() as u8],
            privileges,
            &[2, 0xc1, 0xc2],
        ]
        .concat();
        let command = [0x80, 0x40, 0, 0, expected.len() as u8];
        assert_eq!(app.process(&command, false), Ok(expected.clone()));
        let instances = [(app.aid().to_vec(), app.modified_fields().unwrap())].into();
        let packages = image
            .modified_package_fields()
            .map(|(aid, bytes)| (aid.to_vec(), bytes))
            .collect();
        let restored = restore_with_gp_records(
            &base,
            transport,
            |_| Ok(()),
            &instances,
            &packages,
            image.pending_gp_records(),
        )
        .unwrap();
        assert_eq!(
            restored.applets.last().unwrap().process(&command, false),
            Ok(expected)
        );
    }
}

#[test]
fn default_register_rejects_a_previously_registered_class_aid() {
    // RegistrationIdentity.install invokes register(). First occupy the class AID;
    // the second call must fail even though OPEN proposes an unused AID.
    let pe = include_bytes!("fixtures/registration-identity.der");
    let (load, instance) = pe[11..].split_at(4 + usize::from(u16::from_be_bytes([pe[13], pe[14]])));
    let mut image = install(&fixture("2.1_NoBERTLV")).unwrap();
    let transport = vesta_profile::ApduTransport::T0;
    image.apply_gp_record(load, transport).unwrap();
    let mut default = instance.to_vec();
    let loc = default
        .windows(3)
        .position(|s| s == [0x4f, 7, 0xf0])
        .unwrap();
    default.remove(loc + 8);
    default[loc + 1] -= 1;
    default[1] -= 1;
    default[3] -= 1;
    image.apply_gp_record(&default, transport).unwrap();
    assert_eq!(image.applets[0].aid(), &[0xf0, 0x56, 0x45, 0x53, 0x54, 1]);
    assert!(image.apply_gp_record(instance, transport).is_err());
    assert_eq!(image.applets.len(), 1);
}

#[test]
fn non_multiselectable_install_rejects_an_active_package() {
    use vesta_profile::{ApduTransport, AppletSession};
    let pe = include_bytes!("../../vesta-testkit/fixtures/javacard/uninstall.der");
    let (load, instances) =
        pe[11..].split_at(4 + usize::from(u16::from_be_bytes([pe[13], pe[14]])));
    let mut image = install(&fixture("2.1_NoBERTLV")).unwrap();
    image.apply_gp_record(load, ApduTransport::T0).unwrap();
    let (first, second) = instances[2..].split_at(2 + usize::from(instances[3]));
    let record = |instance: &[u8]| [&[0xa2, instance.len() as u8][..], instance].concat();
    image
        .apply_gp_record(&record(first), ApduTransport::T0)
        .unwrap();
    let session = AppletSession {
        other_channels: &[Some(0)],
        ..ApduTransport::T0.into()
    };
    assert_eq!(
        image.apply_gp_record_with_session(&record(second), session),
        Err(Error::Conflict)
    );
    assert_eq!(image.applets.len(), 1);
    image
        .apply_gp_record(&record(second), ApduTransport::T0)
        .unwrap();
    assert_eq!(image.applets.len(), 2);
}

#[test]
fn uninstall_runs_after_activity_checks_and_before_reference_checks() {
    use vesta_profile::{ApduTransport, AppletSession};
    let mut image = dynamic_two_instance_package(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/uninstall.der"
    ));
    let package = image.applets[0].package_aid().to_vec();
    let target = image.applets[0].aid().to_vec();
    let read = [0x80, 0x42, 0, 0, 5];
    image.applets[0]
        .process(&[0x80, 0x40, 1, 0], false)
        .unwrap();
    let session = AppletSession {
        other_channels: &[Some(1)],
        ..ApduTransport::T0.into()
    };
    assert_eq!(
        image.delete_gp_load_and_instances_with_session(&package, 3, session),
        Err(Error::Conflict)
    );
    assert_eq!(
        image.applets[1].process(&read, false),
        Ok(vec![0, 0, 1, 1, 0])
    );
    assert_eq!(
        image.delete_gp_instance_with_session(&target, 3, session),
        Err(Error::Conflict)
    );
    assert_eq!(
        image.applets[1].process(&read, false),
        Ok(vec![0, 0, 1, 1, 0])
    );
    let session = ApduTransport::T0.into();
    assert_eq!(
        image.delete_gp_instance_with_session(&target, 3, session),
        Err(Error::Conflict)
    );
    // No instance is active. The callback now runs before the retained root check.
    assert_eq!(
        image.applets[1].process(&read, false),
        Ok(vec![1, 3, 0, 1, 2])
    );
    image.applets[1]
        .process(&[0x80, 0x41, 0, 0], false)
        .unwrap();
    image
        .delete_gp_instance_with_session(&target, 2, session)
        .unwrap();
    assert_eq!(
        image.applets[0].process(&read, false),
        Ok(vec![2, 2, 0, 0, 4])
    );
}

#[test]
fn package_uninstall_notifies_every_instance_before_checking_external_roots() {
    let mut upp = fixture("2.1_NoBERTLV");
    let end = upp.split_off(upp.len() - 9);
    upp.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/extended.der"
    ));
    upp.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/uninstall.der"
    ));
    upp.extend(end);
    let mut image = install(&upp).unwrap();
    let package = image.applets[2].package_aid().to_vec();
    let save_aid = |aid: &[u8]| [&[0x80, 0x36, 3, 0, aid.len() as u8][..], aid, &[1]].concat();
    let external = &image.applets[0];
    assert_eq!(
        external.process(&save_aid(image.applets[3].aid()), false),
        Ok(vec![1])
    );
    assert_eq!(
        image.delete_gp_load_with_instances(&package),
        Err(Error::Conflict)
    );
    assert_eq!(
        image.applets[3].process(&[0x80, 0x42, 0, 0, 5], false),
        Ok(vec![2, 0, 0, 0, 4])
    );
    assert_eq!(
        image.applets[0].process(&save_aid(image.applets[1].aid()), false),
        Ok(vec![1])
    );
    image.delete_gp_load_with_instances(&package).unwrap();
    assert_eq!(image.applets.len(), 2);
    assert!(!image.load_files().any(|f| f.aid == package));
}

#[test]
fn stripped_uninstall_callback_uses_the_framework_export_signature() {
    let mut image = dynamic_two_instance_package(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/uninstall-stripped.der"
    ));
    let target = image.applets[0].aid().to_vec();
    image.delete_gp_instance(&target).unwrap();
    assert_eq!(
        image.applets[0].process(&[0x80, 0x42, 0, 0, 1], false),
        Ok(vec![1])
    );
}

#[test]
fn deleting_a_load_accepts_a_cycle_confined_to_its_own_instances() {
    let mut image = dynamic_two_instance_package(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/extended.der"
    ));
    let package = image.applets[0].package_aid().to_vec();
    for (source, target) in [(0, 1), (1, 0)] {
        let aid = image.applets[target].aid();
        let mut save = vec![0x80, 0x36, 3, 0, aid.len() as u8];
        save.extend(aid);
        save.push(1);
        assert_eq!(image.applets[source].process(&save, false), Ok(vec![1]));
    }
    for slot in [0, 1] {
        let aid = image.applets[slot].aid().to_vec();
        assert_eq!(image.delete_gp_instance(&aid), Err(Error::Conflict));
    }
    image.delete_gp_load_with_instances(&package).unwrap();
    assert!(image.pending_gp_records().is_empty());
    assert!(image.applets.is_empty());
}

#[test]
fn deleting_provisioned_loads_requires_removing_importers_even_without_instances() {
    let mut upp = fixture("2.1_NoBERTLV");
    let end = upp.split_off(upp.len() - 9);
    upp.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/applet-counter.der"
    ));
    upp.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/stored-counter-client.der"
    ));
    upp.extend(end);
    let mut image = install(&upp).unwrap();
    let server = image.applets[0].package_aid().to_vec();
    let client = image.applets[1].package_aid().to_vec();
    let client_instance = image.applets[1].aid().to_vec();
    assert_eq!(
        image.delete_gp_load_with_instances(&server),
        Err(Error::Conflict)
    );
    assert!(image.pending_gp_records().is_empty());
    image.delete_gp_instance(&client_instance).unwrap();
    assert_eq!(
        image.delete_gp_load_with_instances(&server),
        Err(Error::Conflict)
    );
    assert_eq!(image.pending_gp_records().len(), 1);
    image.delete_gp_load(&client).unwrap();
    image.delete_gp_load_with_instances(&server).unwrap();
    let records = image.pending_gp_records();
    let restore = |records: &[Vec<u8>]| {
        vesta_profile::restore_with_gp_records(
            &upp,
            vesta_profile::ApduTransport::T0,
            |_| panic!("constructor replayed"),
            &Default::default(),
            &Default::default(),
            records,
        )
    };
    let reopened = restore(records).unwrap();
    assert!(reopened.applets.is_empty());
    assert_eq!(reopened.load_files().count(), 0);
    assert!(reopened.pending_gp_records().is_empty());

    // Replay must enforce the import dependency as well as the instance dependency.
    let mut out_of_order = records.to_vec();
    out_of_order[1..].rotate_left(1);
    assert_eq!(restore(&out_of_order).err(), Some(Error::Conflict));
    assert_eq!(
        restore(&[records, &records[3..]].concat()).err(),
        Some(Error::Conflict)
    );
}

#[test]
fn deleting_a_dynamic_instance_keeps_shareable_references_bound_to_their_owners() {
    use vesta_profile::{ApduTransport, AppletSession};
    let transport = ApduTransport::T0;
    let upp = fixture("2.1_NoBERTLV");
    let mut image = install(&upp).unwrap();
    for pe in [
        include_bytes!("../../vesta-testkit/fixtures/javacard/echo.der").as_slice(),
        include_bytes!("../../vesta-testkit/fixtures/javacard/applet-counter.der"),
        include_bytes!("../../vesta-testkit/fixtures/javacard/stored-counter-client.der"),
    ] {
        // The converter emits one PE header followed by one load and one instance.
        let load = &pe[11..];
        assert_eq!(&load[..2], &[0xa1, 0x82]);
        let (load, instance) =
            load.split_at(4 + usize::from(u16::from_be_bytes([load[2], load[3]])));
        image.apply_gp_record(load, transport).unwrap();
        image.apply_gp_record(instance, transport).unwrap();
    }
    let first = image.applets[0].aid().to_vec();
    let issuer = image.security_domains().next().unwrap().aid.to_vec();
    let registration = [
        [
            vesta_profile::security_domain::IMPLICIT_CHANNEL_RECORD,
            8,
            2,
        ]
        .as_slice(),
        &first,
    ]
    .concat();
    image.apply_gp_record(&registration, transport).unwrap();
    assert_eq!(image.implicit_application(2), Some(first.as_slice()));
    let server = image.applets[1].aid().to_vec();
    let client = image.applets[2].aid().to_vec();
    let mut store = vec![0x80, 0x40, 0, 1, server.len() as u8];
    store.extend(&server);
    let run = |image: &mut vesta_profile::InstalledProfile, cmd: &[u8]| {
        let (peers, files) = image.applet_files();
        let session = AppletSession {
            writable_files: Some(&files),
            ..transport.into()
        };
        let r = peers
            .iter()
            .find(|app| app.aid() == client)
            .unwrap()
            .process_with_transport(cmd, false, session)
            .unwrap();
        assert_eq!(r.completion, Ok(()));
        r.data
    };
    assert!(run(&mut image, &store).is_empty());
    assert_eq!(image.delete_gp_instance(&server), Err(Error::Conflict));
    let package = image.applets[1].package_aid().to_vec();
    let before = image.pending_gp_records().to_vec();
    assert_eq!(
        image.delete_gp_load_with_instances(&package),
        Err(Error::Conflict)
    );
    assert_eq!(image.pending_gp_records(), before);
    assert!(image.removed_applet_fields().is_empty());
    image.delete_gp_instance(&first).unwrap();
    assert_eq!(image.implicit_application(2), Some(issuer.as_slice()));
    let increment = [0x80, 0x41, 1, 0, 2];
    assert_eq!(run(&mut image, &increment), [0, 1]);
    let snapshots = image
        .applets
        .iter()
        .map(|app| (app.aid().to_vec(), app.modified_fields().unwrap()))
        .collect();
    let mut reopened = vesta_profile::restore_with_gp_records(
        &upp,
        transport,
        |_| panic!("replayed constructor"),
        &snapshots,
        &Default::default(),
        image.pending_gp_records(),
    )
    .unwrap();
    assert_eq!(run(&mut reopened, &increment), [0, 2]);
    assert_eq!(reopened.implicit_application(2), Some(issuer.as_slice()));
    assert_eq!(reopened.delete_gp_instance(&server), Err(Error::Conflict));
    assert!(run(&mut reopened, &[0x80, 0x42, 0, 1]).is_empty());
    reopened.delete_gp_instance(&server).unwrap();
    assert_eq!(reopened.applets[0].aid(), client);
}

#[test]
fn shareable_imports_check_the_package_version_for_mandated_elements() {
    let mut base = fixture("2.1_NoBERTLV");
    let end = base.split_off(base.len() - 9);
    base.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/shareable.der"
    ));
    let mut client =
        include_bytes!("../../vesta-testkit/fixtures/javacard/counter-client.der").to_vec();
    let version = client
        .windows(8)
        .position(|v| v == [0, 1, 5, 0xf0, 0x56, 0x45, 0x53, 0x61])
        .unwrap();
    for required in [[0, 2], [1, 1]] {
        client[version..version + 2].copy_from_slice(&required);
        assert_eq!(
            install(&[base.as_slice(), &client, &end].concat()).err(),
            Some(Error::RequiredLibrary)
        );
    }
    client[version..version + 2].copy_from_slice(&[0, 1]);
    // Remove the mandated NULL from PEHeader and update the DER lengths.
    assert_eq!(&client[4..8], &[0xa0, 5, 0x80, 0]);
    client.drain(6..8);
    client[5] = 3;
    let length = u16::try_from(client.len() - 4).unwrap();
    client[2..4].copy_from_slice(&length.to_be_bytes());
    let upp = [base.as_slice(), &client, &end].concat();
    assert_eq!(install(&upp).unwrap().applets.len(), 3);
}

#[test]
fn remote_reference_names_use_utf8_and_internal_package_components() {
    let base = fixture("2.1_NoBERTLV");
    let (prefix, end) = base.split_at(base.len() - 9);
    let original = include_bytes!("../../vesta-testkit/fixtures/javacard/rmi-unicode.der");
    let profile = |pe: &[u8]| [prefix, pe, end].concat();
    for (name, invalid) in [
        ("vesta/étude", b"/esta/validx".as_slice()),
        ("vesta/étude", b"pkg//invalid"),
        ("vesta/étude", b"pkg.invalid/"),
        ("Écho", b"[type"),
        ("Réponse", b"bad;name"),
        ("Écho", &[0xed, 0xa0, 0x81, b'f', b'g']),
    ] {
        let mut pe = original.to_vec();
        let index = pe
            .windows(name.len())
            .position(|w| w == name.as_bytes())
            .unwrap();
        pe[index..index + name.len()].copy_from_slice(invalid);
        assert_eq!(
            install(&profile(&pe)).err(),
            Some(Error::Encoding),
            "{name} {invalid:x?}"
        );
        let restored = vesta_profile::relink_profile(
            &profile(&pe),
            vesta_profile::ApduTransport::T0.into(),
            |_| panic!("unused entropy"),
        );
        assert_eq!(restored.err(), Some(Error::Encoding));
    }
}

#[test]
fn interface_only_load_file_has_no_instances_and_retains_import_dependencies() {
    let mut base = fixture("2.1_NoBERTLV");
    let end = base.split_off(base.len() - 9);
    base.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/rmi-library.der"
    ));
    base.extend(end);
    let mut image = install(&base).unwrap();
    assert_eq!(image.applets.len(), 1);
    let files: Vec<_> = image.load_files().collect();
    assert_eq!(files.len(), 2);
    assert!(files[0].module.is_empty() && files[0].modules.is_empty());
    let library = files[0].aid.to_vec();
    let consumer = files[1].aid.to_vec();
    assert_eq!(image.delete_gp_load(&library), Err(Error::Conflict));
    image.delete_gp_load_with_instances(&consumer).unwrap();
    image.delete_gp_load(&library).unwrap();
    assert_eq!(image.load_files().count(), 0);
}

#[test]
fn cumulative_delete_retains_library_until_the_last_importer_is_removed() {
    let mut upp = fixture("2.1_NoBERTLV");
    let end = upp.split_off(upp.len() - 9);
    upp.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/rmi-library.der"
    ));
    upp.extend(end);
    let mut image = install(&upp).unwrap();
    let files: Vec<_> = image.load_files().map(|f| f.aid.to_vec()).collect();
    let [library, consumer] = files.as_slice() else {
        panic!("fixture has two packages")
    };
    image.delete_hierarchy_load(library).unwrap();
    assert!(image.load_files().all(|f| f.aid != library));
    assert!(image
        .logically_deleted_load_files()
        .any(|f| f.aid == library && f.security_domain.is_none()));
    assert!(image.applets[0].set_locked(true));
    let fields = image
        .applets
        .iter()
        .map(|a| (a.aid().to_vec(), a.modified_fields().unwrap()))
        .collect();
    let reopened = vesta_profile::restore_with_gp_records(
        &upp,
        Default::default(),
        |_| panic!("unused entropy"),
        &fields,
        &Default::default(),
        image.pending_gp_records(),
    )
    .unwrap();
    assert!(reopened
        .logically_deleted_load_files()
        .any(|f| f.aid == library));
    image.delete_gp_load_with_instances(consumer).unwrap();
    assert_eq!(image.logically_deleted_load_files().count(), 0);
    let reopened = vesta_profile::restore_with_gp_records(
        &upp,
        Default::default(),
        |_| panic!("unused entropy"),
        &Default::default(),
        &Default::default(),
        image.pending_gp_records(),
    )
    .unwrap();
    assert_eq!(reopened.load_files().count(), 0);
    assert_eq!(reopened.logically_deleted_load_files().count(), 0);
}

#[test]
fn scalar_library_checks_export_offsets_and_consumer_descriptors() {
    let chain = include_bytes!("../../vesta-testkit/fixtures/javacard/scalar-library.der");
    let base = fixture("2.1_NoBERTLV");
    let (prefix, end) = base.split_at(base.len() - 9);
    let profile = |elements: &[u8]| [prefix, elements, end].concat();
    let mut image = install(&profile(chain)).unwrap();
    let files: Vec<_> = image.load_files().map(|file| file.aid.to_vec()).collect();
    let [library, consumer] = files.as_slice() else {
        panic!("expected the library and its consumer")
    };
    assert_eq!(image.delete_gp_load(library), Err(Error::Conflict));
    image.delete_gp_load_with_instances(consumer).unwrap();
    image.delete_gp_load(library).unwrap();
    assert_eq!(image.load_files().count(), 0);

    // Both call sites can reference the same export. The unused pool entry
    // still needs a valid target when the CAP is linked.
    let mut shared_target = chain.to_vec();
    let call = shared_target
        .windows(3)
        .rposition(|w| w == [0x8d, 0, 7])
        .unwrap();
    shared_target[call + 2] = 6;
    assert!(install(&profile(&shared_target)).is_ok());
    let refs = [6, 0x81, 0, 0, 6, 0x81, 0, 1];
    let entries = shared_target
        .windows(refs.len())
        .position(|w| w == refs)
        .unwrap();
    shared_target[entries + 7] = 2;
    assert_eq!(
        install(&profile(&shared_target)).err(),
        Some(Error::Encoding)
    );

    for (needle, changed, value) in [
        // Only a public class may have a token in the library's Export component.
        (&[11, 0, 55, 1, 0, 0x11, 0, 0][..], 5, 0x10),
        // Export token zero points to the second method instead of the first.
        (&[10, 0, 9, 1, 0, 0, 0, 2, 0, 8, 0, 14][..], 9, 14),
        // Move the java.lang.Object constructor operand relocation by one byte.
        (&[9, 0, 5, 0, 0, 0, 1, 5], 7, 6),
        // The consumer declares (byte,short):short instead of (short,short):short.
        (&[3, 0x44, 0x40, 2, 0x41], 1, 0x34),
    ] {
        let mut invalid = chain.to_vec();
        let position = invalid
            .windows(needle.len())
            .position(|w| w == needle)
            .unwrap();
        invalid[position + changed] = value;
        assert_eq!(
            install(&profile(&invalid)).err(),
            Some(Error::Encoding),
            "{needle:x?}"
        );
    }
}

#[test]
fn scalar_library_calls_helpers_with_package_access() {
    let chain = include_bytes!("../../vesta-testkit/fixtures/javacard/scalar-helper-library.der");
    let base = fixture("2.1_NoBERTLV");
    let (prefix, end) = base.split_at(base.len() - 9);
    let profile = |elements: &[u8]| [prefix, elements, end].concat();

    let image = install(&profile(chain)).unwrap();
    let command = [0x81, 0x40, 0x80, 0x7f, 2];
    assert_eq!(image.applets[0].process(&command, false), Ok(vec![0xff, 1]));

    // A second descriptor claiming the helper's offset leaves the public class undescribed.
    let mut duplicate = chain.to_vec();
    let public_class = [0, 0x11, 0, 10, 0, 0, 0, 0, 3];
    let at = duplicate
        .windows(public_class.len())
        .position(|w| w == public_class)
        .unwrap();
    duplicate[at + 3] = 0;
    assert_eq!(install(&profile(&duplicate)).err(), Some(Error::Encoding));

    // Making Helper.subtract private changes which class may invoke it.
    let mut private = chain.to_vec();
    let method = [0xff, 0x08, 0, 8, 0, 8, 0, 4];
    let at = private
        .windows(method.len())
        .position(|w| w == method)
        .unwrap();
    private[at + 1] = 0x0a;
    assert_eq!(install(&profile(&private)).err(), Some(Error::Encoding));
}

#[test]
fn nested_scalar_library_validates_local_calls_and_limits_recursion() {
    let chain = include_bytes!("../../vesta-testkit/fixtures/javacard/nested-library.der");
    let base = fixture("2.1_NoBERTLV");
    let (prefix, end) = base.split_at(base.len() - 9);
    let profile = |elements: &[u8]| [prefix, elements, end].concat();
    let image = install(&profile(chain)).unwrap();
    let command = [0x81, 0x41, 0x80, 0x7f, 2];
    assert_eq!(image.applets[0].process(&command, false), Ok(vec![0, 127]));

    let replace = |needle: &[u8], index: usize, value: u8| {
        let mut modified = chain.to_vec();
        let position = modified
            .windows(needle.len())
            .position(|w| w == needle)
            .unwrap();
        modified[position + index] = value;
        modified
    };
    for (needle, index, value) in [
        // An internal reference must point to an actual scalar method header.
        (&[6, 0, 0, 16, 6, 0, 0, 8][..], 3, 17),
        // A scalar method cannot target the package constructor.
        (&[6, 0, 0, 16, 6, 0, 0, 8], 3, 1),
        // The private constructor must invoke java.lang.Object.<init>.
        (&[0x8c, 0, 0, 0x7a], 2, 1),
        // The local pool declaration for subtract names the signature of choose.
        (&[0, 4, 0, 10, 0, 12, 0, 12, 0, 15], 5, 15),
        // Shift just the final invokestatic operand relocation.
        (&[9, 0, 8, 0, 0, 0, 4, 5, 8, 16, 3], 10, 2),
    ] {
        assert_eq!(
            install(&profile(&replace(needle, index, value))).err(),
            Some(Error::Encoding)
        );
    }

    // Redirect difference's call to itself. Both targets have the same descriptor.
    let recursive = replace(&[0x8d, 0, 1, 0x78], 2, 2);
    let image = install(&profile(&recursive)).unwrap();
    assert_eq!(image.applets[0].process(&command, false), Err(0x6f00));
}

#[test]
fn library_keeps_its_parent_loaded_after_consumer_removal() {
    let mut base = fixture("2.1_NoBERTLV");
    let end = base.split_off(base.len() - 9);
    let elements =
        include_bytes!("../../vesta-testkit/fixtures/javacard/rmi-library-inherited.der");
    base.extend(elements);
    base.extend(end);
    let mut image = install(&base).unwrap();
    let files: Vec<_> = image.load_files().collect();
    let [parent, derived, consumer] = files.as_slice() else {
        panic!("expected three CAPs")
    };
    assert!(parent.modules.is_empty() && derived.modules.is_empty());
    let (parent, derived, consumer) = (
        parent.aid.to_vec(),
        derived.aid.to_vec(),
        consumer.aid.to_vec(),
    );
    image.delete_gp_load_with_instances(&consumer).unwrap();
    assert_eq!(image.delete_gp_load(&parent), Err(Error::Conflict));
    image.delete_gp_load(&derived).unwrap();
    image.delete_gp_load(&parent).unwrap();
    assert_eq!(image.load_files().count(), 0);
}

#[test]
fn derived_library_checks_inherited_signatures_before_loading_any_consumer() {
    let chain = include_bytes!("../../vesta-testkit/fixtures/javacard/rmi-library-inherited.der");
    let parent_len = 3 + usize::from(chain[2]);
    let rest = &chain[parent_len..];
    let derived_len = 4 + usize::from(u16::from_be_bytes([rest[2], rest[3]]));
    let mut libraries = chain[..parent_len + derived_len].to_vec();
    let base = fixture("2.1_NoBERTLV");
    let (prefix, end) = base.split_at(base.len() - 9);
    let profile = |libraries: &[u8]| [prefix, libraries, end].concat();

    // In Extra's Descriptor, change add(short,short):short to
    // add(byte,short):short. Both signatures use the same VM stack slots.
    let signature = [3, 0x44, 0x40, 1, 0x30];
    let index = libraries[parent_len..]
        .windows(signature.len())
        .position(|w| w == signature)
        .unwrap();
    libraries[parent_len + index + 1] = 0x34;
    let upp = profile(&libraries);
    assert_eq!(install(&upp).err(), Some(Error::Encoding));
    assert_eq!(
        vesta_profile::relink_profile(&upp, vesta_profile::ApduTransport::T0.into(), |_| Ok(()))
            .err(),
        Some(Error::Encoding)
    );
}

#[test]
fn optional_library_links_to_installed_dependency() {
    let chain = include_bytes!("../../vesta-testkit/fixtures/javacard/rmi-library-inherited.der");
    assert_eq!(&chain[..2], &[0xa8, 0x81]);
    let (parent, rest) = chain.split_at(3 + usize::from(chain[2]));
    assert_eq!(&rest[..8], &[0xa8, 0x82, 1, 0, 0xa0, 5, 0x80, 0]);
    // Omit the mandatory flag from the derived library PE and re-encode its length.
    let optional = [&[0xa8, 0x81, 254, 0xa0, 3][..], &rest[8..260]].concat();
    let base = fixture("2.1_NoBERTLV");
    let (prefix, end) = base.split_at(base.len() - 9);
    let upp = [prefix, parent, &optional, end].concat();
    let current = install(&upp).unwrap();
    assert_eq!(current.load_files().count(), 2);
}

#[test]
fn optional_inherited_interface_installs_both_applets() {
    let pair = include_bytes!("../../vesta-testkit/fixtures/javacard/rmi-inherited.der");
    let api_length = usize::from(u16::from_be_bytes([pair[2], pair[3]])) + 4;
    let (api, app) = pair.split_at(api_length);
    let mut app = app.to_vec();
    assert_eq!(&app[..2], &[0xa8, 0x82]);
    assert_eq!(&app[4..8], &[0xa0, 5, 0x80, 0]);
    app.drain(6..8);
    app[5] = 3;
    let length = u16::try_from(app.len() - 4).unwrap();
    app[2..4].copy_from_slice(&length.to_be_bytes());
    let base = fixture("2.1_NoBERTLV");
    let (prefix, end) = base.split_at(base.len() - 9);
    let upp = [prefix, api, &app, end].concat();
    let image = install(&upp).unwrap();
    assert_eq!(image.applets.len(), 2);
}

#[test]
fn converter_apdu_util_decodes_a_supplied_cla_independently_of_the_command() {
    let mut base = fixture("2.1_NoBERTLV");
    let end = base.split_off(base.len() - 9);
    base.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/cla.der"
    ));
    base.extend(end);
    let image = install(&base).unwrap();
    let app = &image.applets[0];
    for cla in 0..=255 {
        let valid = !matches!(cla, 0x20..=0x3f | 0xff);
        let extended = matches!(cla, 0x40..=0x7f | 0xc0..=0xfe);
        let channel = if !valid {
            0
        } else if extended {
            4 + cla % 16
        } else {
            cla % 4
        };
        let sm = valid && cla & (if extended { 0x20 } else { 0x0c }) != 0;
        let chain = valid && cla & 0x10 != 0;
        let expected = Ok(vec![
            channel,
            u8::from(sm),
            u8::from(chain),
            u8::from(cla < 128),
            u8::from(valid),
        ]);
        assert_eq!(
            app.process(&[0x81, 0x40, cla, 0, 5], false),
            expected,
            "supplied CLA {cla:02x}"
        );
        assert_eq!(
            app.process(&[cla, 0x41, !cla, 0, 5], false),
            expected,
            "command CLA {cla:02x}"
        );
    }
}

#[test]
fn converter_typed_self_field_preserves_receiver_and_object_identity_after_restore() {
    let mut base = fixture("2.1_NoBERTLV");
    let end = base.split_off(base.len() - 9);
    base.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/object-fields.der"
    ));
    base.extend(end);
    let first = install(&base).unwrap();
    let app = &first.applets[0];
    app.process(&[0x80, 0x46, 0, 0], false).unwrap();
    app.process(&[0x80, 0x48, 0, 0], false).unwrap();
    let read = [0x80, 0x47, 0, 0, 1];
    assert_eq!(app.process(&read, false), Ok(vec![2]));
    let snapshot = app.modified_fields().unwrap();
    drop(first);

    let next = install(&base).unwrap();
    let app = &next.applets[0];
    app.restore_fields(&snapshot).unwrap();
    assert_eq!(app.process(&read, false), Ok(vec![2]));
}

#[test]
fn converter_reference_array_cycles_survive_gc_transactions_and_restart() {
    let mut base = fixture("2.1_NoBERTLV");
    let end = base.split_off(base.len() - 9);
    base.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/reference-graph.der"
    ));
    base.extend(end);
    let first = install(&base).unwrap();
    let app = &first.applets[0];
    // Replacing the graph many times exceeds the instance heap without cycle collection.
    for value in 0..=255 {
        app.process(&[0x80, 0x40, value, 0], false).unwrap();
        assert_eq!(app.process(&[0x80, 0x41, 0, 0, 1], false), Ok(vec![value]));
    }
    app.process(&[0x80, 0x42, 0, 0], false).unwrap();
    app.process(&[0x80, 0x43, 0, 0], false).unwrap();
    assert_eq!(app.process(&[0x80, 0x44, 0, 0, 1], false), Ok(vec![1]));
    app.process(&[0x80, 0x45, 0, 0], false).unwrap();
    let snapshot = app.modified_fields().unwrap();
    drop(first);
    let next = install(&base).unwrap();
    let app = &next.applets[0];
    app.restore_fields(&snapshot).unwrap();
    assert_eq!(app.process(&[0x80, 0x41, 0, 0, 1], false), Ok(vec![255]));
    assert_eq!(app.process(&[0x80, 0x44, 0, 0, 1], false), Ok(vec![0]));
}

#[test]
fn converter_helper_instances_keep_separate_fields_across_abort_and_restart() {
    let mut base = fixture("2.1_NoBERTLV");
    let end = base.split_off(base.len() - 9);
    base.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/helper-objects.der"
    ));
    base.extend(end);
    let first = install(&base).unwrap();
    let app = &first.applets[0];
    let read = [0x80, 0x41, 0, 0, 4];
    // Four helper objects per APDU would exceed the object limit without cycle collection.
    for _ in 0..600 {
        app.process(&[0x80, 0x40, 0, 0], false).unwrap();
    }
    app.process(&[0x80, 0x44, 0, 0], false).unwrap();
    assert_eq!(app.process(&read, false), Ok(vec![0x12, 0x34, 0x45, 0x67]));
    app.process(&[0x80, 0x42, 0, 0], false).unwrap();
    app.process(&[0x80, 0x43, 0, 0], false).unwrap();
    assert_eq!(app.process(&read, false), Ok(vec![0x12, 0x33, 0x45, 0x69]));
    let snapshot = app.modified_fields().unwrap();
    assert!(snapshot.starts_with(b"JCH1"));
    drop(first);
    let next = install(&base).unwrap();
    let app = &next.applets[0];
    app.restore_fields(&snapshot).unwrap();
    let mut corrupt = snapshot.clone();
    // Header, two root fields and count precede the first object's class.
    corrupt[18..20].copy_from_slice(&0x8000_u16.to_be_bytes());
    assert_eq!(app.restore_fields(&corrupt), Err(Error::Encoding));
    assert_eq!(
        app.restore_fields(&snapshot[..snapshot.len() - 1]),
        Err(Error::Encoding)
    );
    assert_eq!(app.process(&read, false), Ok(vec![0x12, 0x33, 0x45, 0x69]));
}

#[test]
fn converter_interface_calls_update_and_restore_applet_state() {
    let base = fixture("2.1_NoBERTLV");
    let (prefix, end) = base.split_at(base.len() - 9);
    let application = include_bytes!("../../vesta-testkit/fixtures/javacard/interface.der");
    let package = [prefix, application.as_slice(), end].concat();
    let first = install(&package).unwrap();
    let applet = &first.applets[0];
    for (delta, expected) in [(0, 0_i16), (127, 127), (128, -1)] {
        let response = applet.process(&[0x80, 0x40, delta, 0, 2], false).unwrap();
        assert_eq!(response, expected.to_be_bytes());
    }

    assert_eq!(
        applet.process(&[0x80, 0x45, 1, 0, 2], false),
        Ok(vec![0, 8])
    );
    applet.process(&[0x80, 0x41, 0, 0], false).unwrap();
    assert_eq!(
        applet.process(&[0x80, 0x40, 3, 0, 2], false),
        Ok(vec![0, 6])
    );
    applet.process(&[0x80, 0x42, 0, 0], false).unwrap();
    applet.process(&[0x80, 0x43, 0, 0], false).unwrap();
    let saved = applet.modified_fields().unwrap();
    drop(first);
    let reopened = install(&package).unwrap();
    let applet = &reopened.applets[0];
    applet.restore_fields(&saved).unwrap();
    let response = applet.process(&[0x80, 0x40, 0, 0, 2], false).unwrap();
    assert_eq!(response, 6_i16.to_be_bytes());
    applet.process(&[0x80, 0x44, 0, 0], false).unwrap();
    assert_eq!(
        applet.process(&[0x80, 0x40, 0, 0, 2], false),
        Ok(vec![0xff, 0xff])
    );
}

#[test]
fn converter_global_arrays_are_temporary_and_reclaimed() {
    let base = fixture("2.1_NoBERTLV");
    let (prefix, end) = base.split_at(base.len() - 9);
    let application = include_bytes!("../../vesta-testkit/fixtures/javacard/global-arrays.der");
    let package = [prefix, application.as_slice(), end].concat();
    let image = install(&package).unwrap();
    let applet = &image.applets[0];
    for _ in 0..300 {
        applet.process(&[0x80, 0x40, 0, 0], false).unwrap();
    }
    applet.process(&[0x80, 0x41, 0, 0], false).unwrap();
    applet.process(&[0x80, 0x42, 0, 0], false).unwrap();
    assert!(applet.modified_fields().is_none());
}

#[test]
fn converter_inherited_helpers_dispatch_and_restore_base_and_derived_fields() {
    let base = fixture("2.1_NoBERTLV");
    let (prefix, end) = base.split_at(base.len() - 9);
    let application = include_bytes!("../../vesta-testkit/fixtures/javacard/inherited-helpers.der");
    let package = [prefix, application.as_slice(), end].concat();
    let image = install(&package).unwrap();
    let app = &image.applets[0];
    let read = [0x80, 0x41, 0, 0, 6];
    app.process(&[0x80, 0x40, 0, 0], false).unwrap();
    assert_eq!(app.process(&read, false), Ok(vec![0x12, 0x34, 1, 0, 0, 3]));
    app.process(&[0x80, 0x42, 2, 0], false).unwrap();
    assert_eq!(app.process(&read, false), Ok(vec![0x12, 0x36, 1, 6, 0, 4]));
    app.process(&[0x80, 0x42, 0xff, 0], false).unwrap();
    app.process(&[0x80, 0x43, 0, 0], false).unwrap();
    let saved = app.modified_fields().unwrap();
    drop(image);
    let reopened = install(&package).unwrap();
    let app = &reopened.applets[0];
    app.restore_fields(&saved).unwrap();
    assert_eq!(app.process(&read, false), Ok(vec![0x12, 0x35, 1, 2, 0, 5]));
    assert_eq!(app.process(&[0x80, 0x44, 0, 0, 2], false), Ok(vec![1, 12]));
}

#[test]
fn converter_abstract_helpers_dispatch_to_the_concrete_receiver_after_restore() {
    let base = fixture("2.1_NoBERTLV");
    let (prefix, end) = base.split_at(base.len() - 9);
    let applet_pe = include_bytes!("../../vesta-testkit/fixtures/javacard/abstract-helpers.der");
    let upp = [prefix, applet_pe.as_slice(), end].concat();
    let image = install(&upp).unwrap();
    let app = &image.applets[0];
    let read = [0x80, 0x41, 0, 0, 4];
    let adjust = [0x80, 0x42, 0, 0, 4];
    app.process(&[0x80, 0x40, 0, 0], false).unwrap();
    assert_eq!(app.process(&adjust, false), Ok(vec![0, 210, 0, 47]));
    app.process(&[0x80, 0x43, 0, 0], false).unwrap();
    let saved = app.modified_fields().unwrap();
    drop(image);
    let image = install(&upp).unwrap();
    let app = &image.applets[0];
    app.restore_fields(&saved).unwrap();
    assert_eq!(app.process(&read, false), Ok(vec![0, 210, 0, 47]));
    for (selector, tag) in [(0, 1), (1, 2)] {
        assert_eq!(
            app.process(&[0x80, 0x44, selector, 0, 2], false),
            Ok(vec![0, tag])
        );
    }
    assert_eq!(app.process(&adjust, false), Ok(vec![1, 174, 0, 44]));
}

#[test]
fn consecutive_rfm_deletions_reuse_the_implicit_issuer_registration() {
    use vesta_profile::{restore_with_gp_records, security_domain::IMPLICIT_CHANNEL_RECORD};
    let upp = fixture("2.1_NoBERTLV");
    let mut profile = install(&upp).unwrap();
    let aids: Vec<_> = profile
        .rfm_instances()
        .take(2)
        .map(|rfm| rfm.aid.to_vec())
        .collect();
    assert_eq!(aids.len(), 2);
    let issuer = profile.security_domains().next().unwrap().aid.to_vec();
    for (aid, expected_change) in aids.iter().zip([2, -1]) {
        let mut assignment = vec![IMPLICIT_CHANNEL_RECORD, (aid.len() + 1) as u8, 4];
        assignment.extend_from_slice(aid);
        profile
            .apply_gp_record(&assignment, Default::default())
            .unwrap();
        let mut restored = restore_with_gp_records(
            &upp,
            Default::default(),
            |_| panic!("unexpected entropy request"),
            &Default::default(),
            &Default::default(),
            profile.pending_gp_records(),
        )
        .unwrap();
        for image in [&mut restored, &mut profile] {
            let instance = image
                .rfm_instances()
                .find(|instance| instance.aid == aid)
                .unwrap();
            assert_eq!(image.rfm_deletion_size_change(instance), expected_change);
            image.delete_gp_rfm(aid).unwrap();
            assert_eq!(image.implicit_application(4), Some(issuer.as_slice()));
        }
    }
    let marker = [IMPLICIT_CHANNEL_RECORD, 1, 4];
    assert_eq!(
        profile
            .pending_gp_records()
            .iter()
            .filter(|r| **r == marker)
            .count(),
        1
    );
}

#[test]
fn gp_recovery_allows_reuse_of_a_native_rfm_aid_only_after_deletion() {
    use vesta_profile::{restore_with_gp_records, ApduTransport};
    let mut upp = fixture("2.1_NoBERTLV");
    let end = upp.split_off(upp.len() - 9);
    // A native instance using Echo's load-file AID, with no TAR or ADF association.
    upp.extend([
        0xa7, 23, 0xa0, 5, 0x80, 0, 0x81, 1, 99, 0x4f, 5, 0xf0, 0x56, 0x45, 0x53, 0x54, 0x81, 1, 6,
        4, 1, 0xff, 4, 1, 0xff,
    ]);
    upp.extend(end);
    let pe = include_bytes!("../../vesta-testkit/fixtures/javacard/echo.der");
    let fields = pe[4..]
        .strip_prefix(&[0xa0, 5, 0x80, 0, 0x81, 1, 42])
        .unwrap();
    assert_eq!(fields[..2], [0xa1, 0x82]);
    let len = usize::from(u16::from_be_bytes([fields[2], fields[3]]));
    let record = fields[..4 + len].to_vec();
    let mut profile = install(&upp).unwrap();
    let transport = ApduTransport::T0;
    assert_eq!(
        profile.apply_gp_record(&record, transport),
        Err(Error::Conflict)
    );
    assert!(profile.pending_gp_records().is_empty());
    let restore = |records: &[Vec<u8>]| {
        restore_with_gp_records(
            &upp,
            transport,
            |_| panic!("unexpected entropy request"),
            &Default::default(),
            &Default::default(),
            records,
        )
    };
    assert!(matches!(
        restore(core::slice::from_ref(&record)),
        Err(Error::Conflict)
    ));
    let aids: Vec<_> = profile
        .rfm_instances()
        .map(|rfm| rfm.aid.to_vec())
        .collect();
    for aid in aids {
        profile.delete_gp_rfm(&aid).unwrap();
    }
    profile.apply_gp_record(&record, transport).unwrap();
    let reopened = restore(profile.pending_gp_records()).unwrap();
    assert!(reopened.rfm_instances().next().is_none());
    assert!(reopened
        .load_files()
        .any(|file| file.aid == [0xf0, 0x56, 0x45, 0x53, 0x54]));
}

#[test]
fn managed_install_rolls_back_shared_statics_and_recovers_without_replaying_code() {
    use std::collections::BTreeMap;
    use vesta_profile::{install_with_entropy, restore_with_gp_records, ApduTransport};
    // Read the mandatory PE's load block, retaining the full CAP and its Directory.
    let fixture_pe = include_bytes!("../../vesta-testkit/fixtures/javacard/managed.der");
    let mut fields = fixture_pe.as_slice().strip_prefix(&[0xa8, 0x82]).unwrap();
    fields = fields[2..]
        .strip_prefix(&[0xa0, 5, 0x80, 0, 0x81, 1, 42])
        .unwrap();
    assert_eq!(&fields[..2], &[0xa1, 0x82]);
    let load_len = u16::from_be_bytes(fields[2..4].try_into().unwrap());
    let (load, first) = fields.split_at(4 + usize::from(load_len));
    let upp = fixture("2.1_NoBERTLV");
    let transport = ApduTransport::T0;
    let mut profile = install_with_entropy(&upp, transport, |output| {
        output.fill(0x29);
        Ok(())
    })
    .unwrap();
    profile.apply_gp_record(load, transport).unwrap();
    profile.apply_gp_record(first, transport).unwrap();
    let mut second = first.to_vec();
    let suffix = second.len() - 6;
    assert_eq!(&second[suffix..], &[1, 0x82, 1, 0, 0xc9, 0]);
    second[suffix] = 2;
    // The constructor increments count and generates a nonce before rejecting C9.
    let mut rejected = second.clone();
    rejected[1] += 1;
    rejected[3] += 1;
    *rejected.last_mut().unwrap() = 1;
    rejected.push(0xff);
    assert!(profile.apply_gp_record(&rejected, transport).is_err());
    let read = [0x80, 0x40, 0, 0, 6];
    assert_eq!(
        profile.applets[0].process(&read, false),
        Ok(vec![1, 1, 0x29, 0x29, 0x29, 0x29])
    );
    assert_eq!(profile.pending_gp_records().len(), 2);
    let toolkit = [0xea, 10, 0x80, 8, 0x30, 0, 0, 0, 0, 0, 0, 0];
    second[1] += toolkit.len() as u8;
    second[3] += toolkit.len() as u8;
    second.extend(toolkit);
    profile.apply_gp_record(&second, transport).unwrap();
    let instances = profile
        .applets
        .iter()
        .map(|app| (app.aid().to_vec(), app.modified_fields().unwrap()))
        .collect();
    let packages: BTreeMap<_, _> = profile
        .modified_package_fields()
        .map(|(id, state)| (id.to_vec(), state))
        .collect();
    let restored = restore_with_gp_records(
        &upp,
        transport,
        |_| panic!("installer replayed"),
        &instances,
        &packages,
        profile.pending_gp_records(),
    )
    .unwrap();
    assert!(restored.pending_gp_records().is_empty());
    assert_eq!(restored.applets[0].toolkit_priority(), u8::MAX);
    assert_eq!(restored.applets[1].toolkit_priority(), 0x30);
    assert_eq!(
        restored.applets[0].process(&read, false),
        Ok(vec![2, 1, 0x29, 0x29, 0x29, 0x29])
    );
    assert_eq!(
        restored.applets[1].process(&read, false),
        Ok(vec![2, 2, 0x29, 0x29, 0x29, 0x29])
    );
}

#[test]
fn derived_applet_inherits_process_and_dispatches_abstract_method_after_restore() {
    use std::collections::BTreeMap;
    use vesta_profile::{install_with_entropy, restore_with_entropy, ApduTransport};

    let base = fixture("2.1_NoBERTLV");
    let (prefix, end) = base.split_at(base.len() - 9);
    let pe = include_bytes!("../../vesta-testkit/fixtures/javacard/derived-applet.der");
    let upp = [prefix, pe.as_slice(), end].concat();
    let transport = ApduTransport::T0;
    let image = install_with_entropy(&upp, transport, |_| panic!("unused")).unwrap();
    let app = &image.applets[0];
    let read = [0x80, 0x40, 0, 0, 2];
    let advance = [0x80, 0x41, 0, 0, 2];
    assert_eq!(app.process(&read, false), Ok(vec![1, 0x23]));
    assert_eq!(app.process(&advance, false), Ok(vec![1, 0x28]));
    let snapshot = BTreeMap::from([(app.aid().to_vec(), app.modified_fields().unwrap())]);
    drop(image);
    let restored = restore_with_entropy(
        &upp,
        transport,
        |_| panic!("unused"),
        &snapshot,
        &BTreeMap::new(),
    )
    .unwrap();
    let app = &restored.applets[0];
    assert_eq!(app.process(&read, false), Ok(vec![1, 0x28]));
    assert_eq!(app.process(&advance, false), Ok(vec![1, 0x2d]));
    assert_eq!(
        app.process(&[0x80, 0x40, 0, 0, 0, 1, 1], false),
        Ok(vec![1, 0x2d])
    );
}

#[test]
fn ber_tag_identity_and_contents_survive_abort_and_snapshot_restore() {
    let base = fixture("2.1_NoBERTLV");
    let (prefix, end) = base.split_at(base.len() - 9);
    let pe = include_bytes!("../../vesta-testkit/fixtures/javacard/persistent-tag.der");
    let upp = [prefix, pe.as_slice(), end].concat();
    let initial = install(&upp).unwrap();
    let app = &initial.applets[0];
    let read = [0x80, 0x42, 0, 0, 3];
    let expected = [0x9f, 0xa4, 0x34];
    app.process(&[0x80, 0x40, 0, 0], false).unwrap();
    app.process(&[0x80, 0x41, 0, 0], false).unwrap();
    assert_eq!(app.process(&read, false).unwrap(), expected);
    let snapshot = app.modified_fields().unwrap();
    drop(initial);

    let restored = install(&upp).unwrap();
    let app = &restored.applets[0];
    app.restore_fields(&snapshot).unwrap();
    assert_eq!(app.process(&read, false).unwrap(), expected);

    // The JCH1 object table follows two root references. Corrupt each
    // internal field independently; validation must precede publication.
    assert!(snapshot.starts_with(b"JCH1"));
    assert_eq!(&snapshot[16..18], &[0, 1]);
    assert_eq!(&snapshot[22..26], &[0, 3, 0x12, 0x34]);
    for (offset, invalid) in [(22, i16::MIN), (22, 5), (22, 0), (24, -1)] {
        let mut damaged = snapshot.clone();
        damaged[offset..offset + 2].copy_from_slice(&invalid.to_be_bytes());
        assert_eq!(app.restore_fields(&damaged), Err(Error::Encoding));
        assert_eq!(app.process(&read, false).unwrap(), expected);
    }
}

#[test]
fn invalid_big_number_snapshot_preserves_live_value_and_limit() {
    let base = fixture("2.1_NoBERTLV");
    let (prefix, end) = base.split_at(base.len() - 9);
    let pe = include_bytes!("../../vesta-testkit/fixtures/javacard/bcd.der");
    let upp = [prefix, pe.as_slice(), end].concat();
    let image = install(&upp).unwrap();
    let app = &image.applets[0];
    app.process(&[0x80, 0x21, 0, 2, 2, 0x12, 0x34], false)
        .unwrap();
    app.process(&[0x80, 0x20, 0, 2, 2, 0x10, 0x20], false)
        .unwrap();
    let snapshot = app.modified_fields().unwrap();
    // Locate the unique native object by its capacity, maximum and value.
    let mut fields = vec![0, 8];
    fields.extend(0x1234u64.to_be_bytes());
    fields.extend(0x1020u64.to_be_bytes());
    let positions: Vec<_> = snapshot
        .windows(fields.len())
        .enumerate()
        .filter_map(|(i, v)| (v == fields).then_some(i))
        .collect();
    let [start] = positions.as_slice() else {
        panic!("missing or ambiguous BigNumber")
    };
    for (offset, word) in [(0, 1u16), (0, 9), (8, 0x101f), (16, 0x1235)] {
        let mut invalid = snapshot.clone();
        let index = start + offset;
        invalid[index..index + 2].copy_from_slice(&word.to_be_bytes());
        assert_eq!(app.restore_fields(&invalid), Err(Error::Encoding));
        assert_eq!(app.modified_fields().unwrap(), snapshot);
    }
}

#[test]
fn header_mandatory_libraries_use_java_card_aids_and_major_minor_versions() {
    // TCA Consumer Profile-Header-14/15/16. The published base uses a
    // one-octet long-form length, retained after appending the library list.
    let base = fixture("2.1_NoBERTLV");
    assert_eq!(&base[..2], &[0xa0, 0x81]);
    let add = |entries: &[u8]| {
        let mut profile = base.clone();
        let end = 3 + usize::from(profile[2]);
        profile[2] += 2 + entries.len() as u8;
        profile.splice(
            end..end,
            [0xa8, entries.len() as u8]
                .into_iter()
                .chain(entries.iter().copied()),
        );
        profile
    };
    let framework = [0x30, 13, 0x80, 7, 0xa0, 0, 0, 0, 0x62, 1, 1, 0x81, 2, 1, 4];
    let lang = [0x30, 13, 0x80, 7, 0xa0, 0, 0, 0, 0x62, 0, 1, 0x81, 2, 1, 0];
    assert!(install(&add(&[framework, lang].concat())).is_ok());
    for (offset, value) in [(5, 0x10), (13, 9), (14, 9)] {
        let mut invalid = framework;
        invalid[offset] = value;
        assert_eq!(install(&add(&invalid)).err(), Some(Error::RequiredLibrary));
    }
    assert_eq!(install(&add(&framework[..13])).err(), Some(Error::Encoding));
    for (suffix, error) in [
        ([0x87, 0], Error::Unsupported),
        ([0x87, 1], Error::Encoding),
    ] {
        let mut header = base.clone();
        let end = 3 + usize::from(header[2]);
        header[2] += 2;
        header.splice(end..end, suffix);
        assert_eq!(install(&header).err(), Some(error));
    }
    for (suffix, error) in [
        ([0x82, 0], Error::Unsupported),
        ([0xa2, 0], Error::Unsupported),
        ([0x82, 1], Error::Encoding),
        ([0x81, 0], Error::Encoding),
    ] {
        let mut entry = framework.to_vec();
        entry[1] += 2;
        entry.extend(suffix);
        assert_eq!(install(&add(&entry)).err(), Some(error));
    }
    let mut later = base.clone();
    assert_eq!(&later[6..9], &[0x81, 1, 1]);
    later[8] = 99;
    assert!(install(&later).is_ok());
    later[8] = 0xff;
    assert_eq!(install(&later).err(), Some(Error::Encoding));
}

#[test]
fn mf_template_validates_the_ef_descriptor_on_admission() {
    let base = fixture("2.1_NoBERTLV");
    let fcp = [0x82, 2, 0x41, 0x21, 0x83, 2, 0x2f, 0xe2];
    let at = base.windows(fcp.len()).position(|v| v == fcp).unwrap() + 2;
    for descriptor in [[0xc1, 0x21], [0x41, 0x20]] {
        let mut package = base.clone();
        package[at..at + 2].copy_from_slice(&descriptor);
        assert_eq!(install(&package).err(), Some(Error::Encoding));
    }
}

fn short_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    assert!(value.len() < 128);
    [&[tag, value.len() as u8], value].concat()
}

fn gfm_package(base: &[u8], commands: &[u8], tail: &[u8]) -> Vec<u8> {
    let (prefix, end) = base.split_at(base.len() - 9);
    let header = short_tlv(0xa0, &[0x80, 0, 0x81, 1, 43]);
    let list = short_tlv(0xa1, &short_tlv(0x30, commands));
    let fields = [header.as_slice(), &list, tail].concat();
    [prefix, &short_tlv(0xa1, &fields), end].concat()
}

fn gfm_file(base: &[u8], descriptor: &[u8], arr: &[u8], extras: &[u8], fills: &[&[u8]]) -> Vec<u8> {
    let mut fcp = short_tlv(0x82, descriptor);
    fcp.extend([0x83, 2, 0x2f, 0x71]);
    fcp.extend(short_tlv(0x8b, arr));
    fcp.extend(extras);
    let mut commands = short_tlv(0x62, &fcp);
    for fill in fills {
        commands.extend(short_tlv(0x81, fill));
    }
    gfm_package(base, &commands, &[])
}

fn assert_gfm_error(package: &[u8], error: Error, offset: u32) {
    use vesta_profile::{interpret_with_entropy, ApduTransport, PeStatus};
    let mut expected = PeStatus::for_error(&error, Some(43));
    expected.offset = Some(offset);
    let mut statuses = Vec::new();
    let result = interpret_with_entropy(
        package,
        ApduTransport::T0,
        |_| panic!("unused entropy"),
        |status| statuses.push(status),
    );
    assert_eq!(result.err(), Some(error));
    assert_eq!(statuses, [expected]);
}

#[test]
fn generic_file_management_reports_command_and_trailing_component_errors_at_their_offsets() {
    let base = fixture("2.1_NoBERTLV");
    let select_mf: &[u8] = &[0x80, 0];
    for (command, tail, error, offset) in [
        (select_mf, &[0x82, 0][..], Error::Unsupported, 15),
        (select_mf, &[0xa2, 0], Error::Unsupported, 15),
        (select_mf, &[0x9f, 0x81, 0, 0], Error::Unsupported, 15),
        (select_mf, &[0x82, 1], Error::Encoding, 15),
        (select_mf, &[0xa1, 0], Error::Encoding, 15),
        (&[0x9f, 0x81, 0, 0], &[], Error::Unsupported, 13),
        (&[0x9f, 0x81, 0, 1], &[], Error::Encoding, 13),
        (&[0x9f, 0x80, 0, 0], &[], Error::Encoding, 13),
        (&[0xa0, 0], &[], Error::Encoding, 13),
        (&[0x42, 0], &[], Error::Encoding, 13),
        (&[0x22, 0], &[], Error::Encoding, 13),
        (&[0xa1, 0], &[], Error::Encoding, 13),
        // A FilePath is a sequence of whole FIDs pointing to an existing DF.
        (&[0x80, 1, 0x7f], &[], Error::Conflict, 13),
        (
            &[0x80, 10, 0x7f, 1, 0x5f, 2, 0x5f, 3, 0x5f, 4, 0x5f, 5],
            &[],
            Error::Conflict,
            13,
        ),
        (&[0x80, 2, 0x5f, 0x71], &[], Error::Conflict, 13),
    ] {
        assert_gfm_error(&gfm_package(&base, command, tail), error, offset);
    }
}

#[test]
fn legacy_adf_zero_arr_record_stays_unresolved() {
    let base = fixture("2.1_NoBERTLV");
    let original = install(&base).unwrap();
    let mut v3 = base.clone();
    assert_eq!(&v3[3..6], &[0x80, 1, 2]);
    v3[5] = 3;
    install(&v3).unwrap();
    for fid in [0xd0, 0xb0] {
        // ADF.USIM and ADF.ISIM
        let path = [0x7f, fid];
        let adf = original.directory(&path).unwrap();
        assert!(original.file_tree().directory_rule(&path, None).is_some());
        let mut prefix = short_tlv(0x83, &path);
        prefix.extend(short_tlv(0x84, &adf.application));
        prefix.extend([0x8b, 3, 0x2f, 6, 1]);
        let record = base
            .windows(prefix.len())
            .position(|v| v == prefix)
            .unwrap()
            + prefix.len()
            - 1;
        let mut upp = base.clone();
        upp[record] = 0;
        let image = install(&upp).unwrap();
        assert_eq!(image.directory(&path).unwrap().arr, [0x2f, 6, 0]);
        assert_eq!(image.file_tree().directory_rule(&path, None), None);

        let mut invalid = v3.clone();
        invalid[record] = 0;
        assert_eq!(install(&invalid).err(), Some(Error::Encoding));
        for reference in [[0x2f, 6, 0xff], [0x6f, 6, 0]] {
            upp[record - 2..=record].copy_from_slice(&reference);
            assert_eq!(install(&upp).err(), Some(Error::Encoding));
        }
    }
}

#[test]
fn generic_file_size_encoding_depends_on_the_package_version() {
    let base = fixture("2.1_NoBERTLV");
    // Encoding errors point to efFileSize, overflow to the createFCP command.
    let invalid = || Err((Error::Encoding, 26));
    let overflow = || Err((Error::Limit, 13));
    for (size, v2, v3) in [
        (&[0][..], Ok(0), Ok(0)),
        (&[0, 0], Ok(0), invalid()),
        (&[4], Ok(4), Ok(4)),
        (&[0, 4], Ok(4), invalid()),
        (&[0, 0xf0], Ok(240), invalid()),
        (&[0x80], Ok(128), Ok(128)),
        (&[1, 0], Ok(256), Ok(256)),
        (&[0xff, 0xff], Ok(65535), Ok(65535)),
        (&[], invalid(), invalid()),
        (&[0, 0, 4], invalid(), invalid()),
        (&[1, 0, 0], overflow(), overflow()),
    ] {
        let mut upp = gfm_file(&base, &[0x41, 0x21], &[1], &short_tlv(0x80, size), &[]);
        for (version, expected) in [(2, v2), (3, v3)] {
            upp[5] = version;
            match expected {
                Ok(len) => {
                    let image = install(&upp).unwrap();
                    assert_eq!(image.content(&[], 0x2f71).unwrap(), vec![0xff; len]);
                }
                Err((error, offset)) => assert_gfm_error(&upp, error, offset),
            }
        }
    }
}

#[test]
fn legacy_generic_record_size_preserves_fill_and_bounds() {
    let base = fixture("2.1_NoBERTLV");
    let descriptor = [0x42, 0x21, 0, 24];
    let package = |size| {
        gfm_file(
            &base,
            &descriptor,
            &[1],
            &[0x80, 2, 0, size, 0x88, 0],
            &[&[0x11; 24], &[0x22; 24]],
        )
    };
    let image = install(&package(240)).unwrap();
    let mut expected = vec![0xff; 240];
    expected[..24].fill(0x11);
    expected[24..48].fill(0x22);
    assert_eq!(image.content(&[], 0x2f71).unwrap(), expected);
    assert_eq!(&*image.entry(&[], 0x2f71).unwrap().descriptor, &descriptor);

    // Partial records fail at creation. A second fill overruns a one-record EF.
    assert_gfm_error(&package(25), Error::Encoding, 13);
    assert_gfm_error(&package(24), Error::Limit, 60);
}

#[test]
fn generic_file_attributes_respect_the_file_type() {
    let base = fixture("2.1_NoBERTLV");
    let with_arr = |descriptor: &[u8], arr: &[u8], extras: &[u8]| {
        gfm_file(&base, descriptor, arr, extras, &[])
    };
    let package = |descriptor: &[u8], extras: &[u8]| with_arr(descriptor, &[1], extras);
    for (kind, extra) in [(0x41, [0x80, 1, 4]), (0x78, [0xc6, 1, 1])] {
        let descriptor = [kind, 0x21];
        for reference in [&[1][..], &[0x2f, 6, 254]] {
            assert!(install(&with_arr(&descriptor, reference, &extra)).is_ok());
        }
        let multi_se = [0x2f, 6, 0, 1, 1, 2];
        for reference in [
            &[0][..],
            &[255],
            &[1, 2],
            &[0x2f, 6, 0],
            &[0x2f, 6, 255],
            &multi_se,
        ] {
            assert_eq!(
                install(&with_arr(&descriptor, reference, &extra)).err(),
                Some(Error::Encoding)
            );
        }
    }
    for (kind, extras) in [
        (0xc1, &[0x80, 1, 4][..]), // RFU accessibility bit
        (0x51, &[0x80, 1, 4]),     // RFU file type
        (0x43, &[0x80, 1, 4]),     // RFU EF structure
        (0x41, &[0x80, 1, 4, 0xc6, 1, 1][..]),
        (0x41, &[0xc7, 2, 0x2f, 5, 0xa5, 0]),
        (0x41, &[0xc7, 2, 0x2f, 5, 0xa5, 3, 0xc0, 1, 0x40]),
        (0x41, &[0xa5, 0, 0xa5, 0, 0xc7, 2, 0x2f, 5]),
        (0x41, &[0xa5, 2, 0xc0, 0, 0xc7, 2, 0x2f, 5]),
        (0x41, &[0xa5, 3, 0xc0, 1, 1, 0xc7, 2, 0x2f, 5]),
        (0x41, &[0xa5, 3, 0xc1, 1, 0, 0xc7, 2, 0x2f, 5]),
        (0x41, &[0xc7, 2, 0x2f, 5, 0xa5, 3, 0xc0, 1, 1]),
        (0x41, &[0xc7, 2, 0x2f, 5, 0xa5, 3, 0xc1, 1, 0]),
        (0x41, &[0xc7, 2, 0x2f, 5, 0xa5, 6, 0xc0, 1, 0, 0xc0, 1, 0]),
        (0x41, &[0xc7, 2, 0x2f, 5, 0x80, 1, 4]),
        (0x78, &[0xc6, 1, 1, 0x80, 1, 4]),
        (0x78, &[0xc6, 1, 1, 0x88, 0]),
        (0x78, &[0xc6, 1, 1, 0xc6, 1, 1]),
        (0x41, &[0x80, 1, 4, 0x8a, 1, 8]), // RFU LCSI for EF and DF
        (0x78, &[0xc6, 1, 1, 0x8a, 1, 11]),
    ] {
        let upp = package(&[kind, 0x21], extras);
        assert_eq!(install(&upp).err(), Some(Error::Encoding));
    }
    // A v2 linked EF may include an empty placeholder or repeat file
    // details before linkPath. Neither form can override EF.PL's flags.
    for details in [
        &[0xa5, 0][..],
        &[0xa5, 3, 0xc0, 1, 0x40],
        &[0xa5, 3, 0xc0, 1, 0x80],
    ] {
        let mut link = package(&[0x41, 0x21], &[details, &[0xc7, 2, 0x2f, 5]].concat());
        let image = install(&link).unwrap();
        let source = image.entry(&[], 0x2f05).unwrap();
        let linked = image.entry(&[], 0x2f71).unwrap();
        assert_eq!(
            image.content_id(&[], linked.fid),
            image.content_id(&[], source.fid)
        );
        assert_eq!(linked.high_update_activity, source.high_update_activity);
        assert_eq!(
            linked.accessible_when_deactivated,
            source.accessible_when_deactivated
        );
        link[5] = 3; // SAIP v3 still forbids proprietaryEFInfo on a linked EF.
        assert_eq!(install(&link).err(), Some(Error::Encoding));
    }
    // EF.PL already has SFI 5 under MF. Its FID differs from the GFM EF's.
    let duplicate = package(&[0x41, 0x21], &[0x80, 1, 4, 0x88, 1, 5 << 3]);
    assert_eq!(install(&duplicate).err(), Some(Error::Conflict));
    // An empty SFI object disables short addressing; proprietary LCSI is not RFU.
    let distinct = package(&[0x41, 0x21], &[0x80, 1, 4, 0x88, 0, 0x8a, 1, 0x82]);
    let image = install(&distinct).unwrap();
    assert_eq!(image.file_by_sfi(&[], 5).unwrap().fid, 0x2f05);
    assert_eq!(image.entry(&[], 0x2f71).unwrap().life_cycle, 0x82);
    for kind in [0x01, 0x09, 0x41, 0x49] {
        assert!(install(&package(&[kind, 0x21], &[0x80, 1, 4])).is_ok());
        assert_eq!(
            install(&package(&[kind, 0x20], &[0x80, 1, 4])).err(),
            Some(Error::Encoding)
        );
    }
    for (kind, width) in [
        (0x46, 254),
        (0x42, 255),
        (0x46, 255),
        (0x0a, 255),
        (0x4e, 254),
    ] {
        let upp = package(&[kind, 0x21, 0, width], &[0x80, 1, width]);
        if kind == 0x46 && width == 255 {
            assert_eq!(install(&upp).err(), Some(Error::Encoding));
            continue;
        }
        let image = install(&upp).unwrap();
        assert_eq!(
            image.content(&[], 0x2f71).unwrap(),
            vec![0xff; width.into()]
        );
    }
}

#[test]
fn profile_major_version_controls_ber_initialization() {
    // Supplement a TS.48 header with a GFM EF (2F35), reserve two octets
    // and personalize a five-octet DER object in two consecutive commands.
    let mut package = fixture("2.1_NoBERTLV");
    let end = package.split_off(package.len() - 9);
    let gfm = [
        0xa1, 36, 0xa0, 5, 0x80, 0, 0x81, 1, 43, 0xa1, 27, 0x30, 25, 0x62, 14, 0x82, 2, 0x79, 0x21,
        0x83, 2, 0x2f, 0x35, 0x8b, 1, 1, 0x80, 1, 2, 0x81, 2, 0x80, 3, 0x81, 3, 1, 2, 3,
    ];
    package.extend(gfm);
    package.extend(end);
    assert_eq!(install(&package).err(), Some(Error::Limit));
    package[5] = 3;
    let image = install(&package).unwrap();
    assert_eq!(image.content(&[], 0x2f35), Some(&[0x80, 3, 1, 2, 3][..]));
    let id = image.content_id(&[], 0x2f35).unwrap();
    let (limits, capacity) = image.file_tree().ber_capacity(id, 20).unwrap();
    assert_eq!(
        limits,
        vesta_profile::ber_file::Limits {
            reserved: 2,
            maximum: None
        }
    );
    assert_eq!(capacity, 25);
    package[5] = 4;
    assert_eq!(install(&package).err(), Some(Error::ProfileVersion));
}

#[test]
fn aes_keys_follow_transactions_and_card_lifetimes() {
    let mut base = fixture("2.1_NoBERTLV");
    let end = base.split_off(base.len() - 9);
    base.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/aes-key.der"
    ));
    base.extend(end);
    let profile = install(&base).unwrap();
    let app = &profile.applets[0];
    let query = |ins, id| app.process(&[0x80, ins, id, 0, 0], false);
    for (id, len, kind, memory) in [(0u8, 16u8, 15, 0), (1, 24, 13, 1), (2, 32, 14, 2)] {
        assert_eq!(query(0x11, id), Err(0x6f02));
        let bits = (u16::from(len) * 8).to_be_bytes();
        assert_eq!(query(0x12, id), Ok(vec![kind, bits[0], bits[1], 0, memory]));
        let input = vec![id + 0x40; len as usize];
        let mut command = vec![0x80, 0x10, id, 0, len];
        command.extend_from_slice(&input);
        app.process(&command, false).unwrap();
        assert_eq!(query(0x12, id), Ok(vec![kind, bits[0], bits[1], 1, memory]));
        assert_eq!(query(0x15, id), Err(0x6700));
        assert_eq!(query(0x16, id), Err(0x6a80));
        assert_eq!(query(0x11, id), Ok(input.clone()));
        query(0x14, id).unwrap();
        if memory == 0 {
            assert_eq!(query(0x11, id), Ok(input));
        } else {
            assert_eq!(query(0x11, id), Err(0x6f02));
            app.process(&command, false).unwrap();
        }
    }
    assert_eq!(query(0x17, 0), Err(0x6f03));
    assert_eq!(query(0x18, 0), Err(0x6f03));
    assert_eq!(query(0x19, 0), Ok(vec![1, 15]));
    let snapshot = app.modified_fields().unwrap();
    // Each private backing array starts with an initialization flag. Reject
    // invalid flags, including a supposedly cleared key that retains bytes.
    let data = [vec![1], vec![0x40; 16]].concat();
    let flag = snapshot
        .windows(data.len())
        .position(|w| w == data)
        .unwrap();
    for invalid in [0, 2] {
        let mut damaged = snapshot.clone();
        damaged[flag] = invalid;
        assert_eq!(app.restore_fields(&damaged), Err(Error::Encoding));
        assert_eq!(query(0x11, 0), Ok(vec![0x40; 16]));
    }
    let restored = install(&base).unwrap();
    let restored = &restored.applets[0];
    restored.restore_fields(&snapshot).unwrap();
    for id in 0..3 {
        assert_eq!(
            restored.process(&[0x80, 0x11, id, 0, 0], false),
            if id == 0 {
                Ok(vec![0x40; 16])
            } else {
                Err(0x6f02)
            }
        );
    }
    app.clear_deselect_memory();
    assert_eq!(query(0x11, 2), Err(0x6f02));
    assert_eq!(query(0x11, 1), Ok(vec![0x41; 24]));
    app.reset_transient_memory();
    assert_eq!(query(0x11, 1), Err(0x6f02));
    assert_eq!(query(0x11, 0), Ok(vec![0x40; 16]));
    query(0x13, 0).unwrap();
    assert_eq!(query(0x11, 0), Err(0x6f02));
}

#[test]
fn interpreter_reports_current_element_and_preserves_warning_order() {
    use vesta_profile::{interpret_with_entropy, ApduTransport, PeStatus};
    let package = fixture("2.1_NoBERTLV");
    let (prefix, end) = package.split_at(package.len() - 9);
    let optional = [0xbe, 6, 0xa0, 4, 0x81, 2, 0, 128];
    let required = [0xbe, 8, 0xa0, 6, 0x80, 0, 0x81, 2, 0x7f, 0xff];
    let unavailable_template = [0xb8, 8, 0xa0, 3, 0x81, 1, 65, 0x81, 1, 42];
    let check = |suffix: &[&[u8]], error: Option<Error>, expected: &[(u8, Option<u16>)]| {
        let mut statuses = Vec::new();
        let result = interpret_with_entropy(
            &[prefix, &suffix.concat()].concat(),
            ApduTransport::T0,
            |_| panic!("TS.48 fixture does not require entropy"),
            |PeStatus {
                 status,
                 identification,
                 ..
             }| statuses.push((status, identification)),
        );
        assert_eq!(result.err(), error);
        assert_eq!(statuses, expected);
    };
    let mut unsupported_cd = unavailable_template;
    unsupported_cd[0] = 0xb1;
    check(
        &[&unsupported_cd, end],
        Some(Error::RequiredTemplate),
        &[(9, Some(65))],
    );
    let mut malformed_template = unavailable_template;
    malformed_template[9] = 0x80;
    check(
        &[&malformed_template, end],
        Some(Error::Encoding),
        &[(5, Some(65))],
    );
    check(
        &[&optional, &unavailable_template, end],
        None,
        &[(1, Some(128)), (9, Some(65)), (0, None)],
    );
    check(
        &[&optional, &required, end],
        Some(Error::UnsupportedElement),
        &[(1, Some(128)), (1, Some(32767))],
    );
    check(
        &[&optional, &optional, end],
        None,
        &[(1, Some(128)), (1, Some(128)), (0, None)],
    );
    check(
        &[&optional, &[0xaa, 0]],
        Some(Error::Encoding),
        &[(1, Some(128)), (5, None)],
    );
    for (suffix, error, code) in [
        ([0x81, 0], Error::Unsupported, 6),
        ([0xa1, 0], Error::Unsupported, 6),
        ([0x81, 1], Error::Encoding, 5),
        ([0xa0, 0], Error::Encoding, 5),
    ] {
        let mut extended_end = end.to_vec();
        extended_end[1] += 2;
        extended_end.extend(suffix);
        check(&[&extended_end], Some(error), &[(code, Some(29))]);
    }
    for (field, error, code) in [
        ([0x82, 0], Error::Unsupported, 6),
        ([0xa2, 0], Error::Unsupported, 6),
        ([0x82, 1], Error::Encoding, 5),
        ([0x81, 0], Error::Encoding, 5),
    ] {
        let mut nested = end.to_vec();
        nested[1] += 2;
        nested[3] += 2;
        nested.extend(field);
        check(&[&nested], Some(error), &[(code, Some(29))]);
    }
    check(
        &[&optional],
        Some(Error::Encoding),
        &[(1, Some(128)), (5, None)],
    );
}

#[test]
fn cipher_keeps_its_key_and_mode_but_discards_chaining_state_on_restore() {
    let mut base = fixture("2.1_NoBERTLV");
    let end = base.split_off(base.len() - 9);
    base.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/cipher.der"
    ));
    base.extend(end);
    let first = install(&base).unwrap();
    let app = &first.applets[0];
    // AES-128-CBC with zero key and a nonzero IV; leave a partial block pending.
    let mut load = vec![0x80, 0x10, 0, 0, 16];
    load.extend([0; 16]);
    app.process(&load, false).unwrap();
    let mut init = vec![0x80, 0x12, 0, 2, 16];
    init.extend([0xf0; 16]);
    app.process(&init, false).unwrap();
    app.process(&[0x80, 0x13, 0, 0, 1, 0xf1], false).unwrap();
    let snapshot = app.modified_fields().unwrap();
    let second = install(&base).unwrap();
    let restored = &second.applets[0];
    restored.restore_fields(&snapshot).unwrap();
    let mut encrypt = vec![0x80, 0x14, 0, 0, 16];
    encrypt.extend([0; 16]);
    encrypt.push(16);
    assert_eq!(
        restored.process(&encrypt, false),
        Ok(vec![
            0x66, 0xe9, 0x4b, 0xd4, 0xef, 0x8a, 0x2c, 0x3b, 0x88, 0x4c, 0xfa, 0x59, 0xca, 0x34,
            0x2b, 0x2e
        ])
    );
}

#[test]
fn variable_hmac_keys_preserve_length_and_discard_unused_material() {
    let mut package = fixture("2.1_NoBERTLV");
    let end = package.split_off(package.len() - 9);
    package.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/hmac-key.der"
    ));
    package.extend(end);
    let first = install(&package).unwrap();
    let app = &first.applets[0];
    let material: Vec<_> = (0..128u8).collect();
    let long = [&[0x80, 0x10, 0, 0, 128][..], &material].concat();
    app.process(&long, false).unwrap();
    let read = [0x80, 0x11, 0, 0, 0];
    let short = [0x80, 0x10, 0, 0, 2, 0x77, 0x66];
    let mut aborted = short;
    aborted[1] = 0x13;
    app.process(&aborted, false).unwrap();
    assert_eq!(
        app.process(&read, false).unwrap(),
        [&[255][..], &material].concat()
    );
    app.process(&short, false).unwrap();
    let mut transient = short;
    transient[2] = 1;
    app.process(&transient, false).unwrap();
    let snapshot = app.modified_fields().unwrap();
    assert!(!snapshot.windows(16).any(|part| part == &material[112..]));
    let second = install(&package).unwrap();
    let restored = &second.applets[0];
    restored.restore_fields(&snapshot).unwrap();
    assert_eq!(restored.process(&read, false), Ok(vec![2, 0x77, 0x66]));
    assert_eq!(restored.process(&[0x80, 0x11, 1, 0, 0], false), Err(0x6f02));
}

#[test]
fn hmac_signature_cap_executes_the_pcsc_vectors_and_restores_the_key() {
    fn bytes(hex: &str) -> Vec<u8> {
        hex.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    let mut package = fixture("2.1_NoBERTLV");
    let end = package.split_off(package.len() - 9);
    package.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/hmac-key.der"
    ));
    package.extend(end);
    let image = install(&package).unwrap();
    let app = &image.applets[0];
    // The first line selects this instance when exercising a physical reader.
    for line in include_str!("../../vesta-testkit/fixtures/javacard/hmac-key.apdus")
        .lines()
        .skip(1)
    {
        let (command, expected) = line.split_once(' ').unwrap();
        let result = app.process(&bytes(command), false);
        let response = match result {
            Ok(mut data) => {
                data.extend([0x90, 0]);
                data
            }
            Err(status) => status.to_be_bytes().into(),
        };
        assert_eq!(response, bytes(expected), "{command}");
    }
    let restored = install(&package).unwrap();
    restored.applets[0]
        .restore_fields(&app.modified_fields().unwrap())
        .unwrap();
    let message = bytes("802300000362636400");
    let expected = bytes("b40122fca7b13106cd72975b8ee6cb62b5b7978d161cc7bb3e141badba409927");
    assert_eq!(
        restored.applets[0].process(&message, false),
        Ok(expected.clone())
    );
    app.reset_transient_memory();
    assert_eq!(app.process(&message, false), Ok(expected));
}

#[test]
fn toolkit_edit_handlers_survive_profile_restore_and_transaction_abort() {
    use std::collections::BTreeMap;
    use vesta_profile::{restore_with_entropy, ApduTransport};
    let mut upp = fixture("2.1_NoBERTLV");
    let end = upp.split_off(upp.len() - 9);
    upp.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/handler.der"
    ));
    upp.extend(end);
    let profile = install(&upp).unwrap();
    let app = &profile.applets[0];
    let command = |ins, le| [0x80, ins, 0, 0, le];
    assert_eq!(
        app.process(&command(0x40, 7), false),
        Ok(vec![1, 0x80, 0x34, 0xd0, 8, 2, 0])
    );
    assert_eq!(
        app.process(&command(0x41, 8), false),
        Ok(vec![0x82, 3, 1, 0x23, 0x45, 2, 1, 0x89])
    );
    assert_eq!(
        app.process(&command(0x42, 4), false),
        Ok(vec![2, 0x89, 1, 4])
    );
    let fields = BTreeMap::from([(app.aid().to_vec(), app.modified_fields().unwrap())]);
    let restored = restore_with_entropy(
        &upp,
        ApduTransport::T0,
        |_| panic!("installer replayed"),
        &fields,
        &BTreeMap::new(),
    )
    .unwrap();
    let app = &restored.applets[0];
    assert_eq!(app.process(&command(0x43, 1), false), Ok(vec![0x89]));
    assert_eq!(app.process(&command(0x44, 0), false), Err(0x6f01));
    assert_eq!(app.process(&command(0x45, 0), false), Err(0x6f03));
    assert_eq!(app.process(&command(0x46, 1), false), Err(0x6f03));
}

#[test]
fn suspended_toolkit_frames_hold_peer_helper_references_until_resume_or_reset() {
    use vesta_profile::{ApduTransport, AppletSession, ToolkitEvent};

    let mut upp = fixture("2.1_NoBERTLV");
    let end = upp.split_off(upp.len() - 9);
    upp.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/shareable.der"
    ));
    upp.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/suspended-counter-client.der"
    ));
    upp.extend(end);
    let mut image = install(&upp).unwrap();
    let (apps, files) = image.applet_files();
    let session = AppletSession {
        terminal_profile: &[1, 0, 1],
        writable_files: Some(&files),
        ..ApduTransport::T0.into()
    };
    let (server, client) = (&apps[0], &apps[2]);
    let mut setup = vec![0x80, 0x40, 0, 0, 7];
    setup.extend(server.aid());
    let run = |app: &vesta_profile::Applet, cmd: &[u8]| {
        let r = app.process_with_transport(cmd, false, session).unwrap();
        assert_eq!(r.completion, Ok(()));
        r.data
    };
    run(client, &setup);
    assert_eq!(run(server, &[0x80, 0x40, 5, 0, 2]), [0, 5]);
    let snapshot = server.modified_fields().unwrap();
    let begin = || {
        assert!(client
            .start_toolkit_event(ToolkitEvent::ProfileDownload, None, None, true, session)
            .unwrap()
            .unwrap()
            .is_some())
    };
    begin();
    assert_eq!(server.restore_fields(&snapshot), Err(Error::Conflict));
    assert_eq!(run(server, &[0x80, 0x40, 3, 0, 2]), [0, 8]);
    let reply = [0x81, 3, 1, 0x21, 0, 0x82, 2, 0x82, 0x81, 0x83, 1, 0];
    // An incomplete session or another loaded copy cannot consume this response.
    let mut other = install(&upp).unwrap();
    let (_, other_files) = other.applet_files();
    for files in [
        None,
        Some(&other_files as &dyn vesta_profile::WritableFiles),
    ] {
        assert_eq!(
            client.resume_toolkit_event(
                &reply,
                Ok(0),
                AppletSession {
                    writable_files: files,
                    ..session
                }
            ),
            Err(0x6985)
        );
    }
    assert_eq!(
        client.resume_toolkit_event(&reply, Ok(0), session),
        Ok(None)
    );
    assert_eq!(run(client, &[0x80, 0x41, 0, 0, 2]), [0, 9]);
    server.restore_fields(&snapshot).unwrap();
    begin();
    client.cancel_toolkit_event();
    server.restore_fields(&snapshot).unwrap();
    begin();
    client.reset_transient_memory();
    server.restore_fields(&snapshot).unwrap();
}

#[test]
fn toolkit_send_resumes_nested_calls_once_and_reset_discards_the_stack() {
    use vesta_profile::{ApduTransport, AppletSession, ToolkitEvent};

    let mut upp = fixture("2.1_NoBERTLV");
    let end = upp.split_off(upp.len() - 9);
    upp.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/proactive.der"
    ));
    upp.extend(end);
    let image = install(&upp).unwrap();
    let app = &image.applets[0];
    let session = AppletSession {
        terminal_profile: &[1, 0, 1],
        ..ApduTransport::T0.into()
    };
    let begin = || {
        app.process(&[0x80, 0x41, 0, 0], false).unwrap();
        let command =
            app.start_toolkit_event(ToolkitEvent::ProfileDownload, None, None, true, session);
        assert_eq!(
            command.unwrap().unwrap().unwrap(),
            [0xd0, 13, 0x81, 3, 1, 0x21, 0, 0x82, 2, 0x81, 2, 0x8d, 2, 4, b'A']
        );
    };
    let state = || app.process(&[0x80, 0x40, 0, 0, 4], false).unwrap();
    begin();
    assert_eq!(state(), [1, 0, 0, 0]);
    assert!(app.modified_fields().is_some());
    let response = [0x81, 3, 1, 0x21, 0, 0x82, 2, 0x82, 0x81, 0x83, 1, 16];
    assert_eq!(
        app.resume_toolkit_event(&response, Ok(16), session),
        Ok(None)
    );
    assert_eq!(state(), [1, 1, b'Q', 16]);
    assert_eq!(
        app.resume_toolkit_event(&response, Ok(16), session),
        Err(0x6985)
    );
    begin();
    app.reset_transient_memory();
    assert_eq!(
        app.resume_toolkit_event(&response, Ok(16), session),
        Err(0x6985)
    );
    assert_eq!(state(), [2, 1, b'Q', 16]);
}

#[test]
fn menu_owner_and_content_survive_rollback_and_a_rejected_snapshot() {
    use vesta_profile::ToolkitEvent;

    let upp = menu_package();
    let image = install(&upp).unwrap();
    let app = &image.applets[1];
    let id = app.menu_entries()[0].id;
    assert_eq!(id, 128);
    assert!(app.subscribes_to(ToolkitEvent::MenuSelection));
    assert!(!app.subscribes_to(ToolkitEvent::MenuSelectionHelp));
    assert_eq!(app.process(&[0x80, 0x45, 5, 0], false), Err(0x6f04));
    assert_eq!(app.process(&[0x80, 0x43, 0, 0], false), Ok(vec![]));
    assert!(app.menu_entries()[0].enabled);
    assert_eq!(app.process(&[0x80, 0x44, b'Z', 0], false), Ok(vec![]));
    assert_eq!(app.process(&[0x80, 0x41, 0, 0], false), Ok(vec![]));
    assert!(app.subscribes_to(ToolkitEvent::MenuSelectionHelp));
    let saved = app.modified_fields().unwrap();

    let reopened = install(&upp).unwrap();
    let peer = &reopened.applets[1];
    let initial = peer.menu_entries().to_vec();
    assert_eq!(
        peer.restore_fields(&saved[..saved.len() - 1]),
        Err(Error::Encoding)
    );
    assert_eq!(*peer.menu_entries(), initial);
    peer.restore_fields(&saved).unwrap();
    assert_eq!(*peer.menu_entries(), *app.menu_entries());
    assert_eq!(peer.menu_entries()[0].text, b"Z");
    assert!(!peer.menu_entries()[0].enabled);
}

fn gp_menu_record(instance: u8, reservations: &[[u8; 2]]) -> Vec<u8> {
    // Same class as the two SAIP instances. Each constructor initializes one item.
    let mut instance_data = vec![
        0x4f, 5, 0xf0, 0x56, 0x45, 0x53, 0x54, 0x4f, 6, 0xf0, 0x56, 0x45, 0x53, 0x54, 1, 0x4f, 7,
        0xf0, 0x56, 0x45, 0x53, 0x54, 1, instance, 0x82, 1, 0, 0xc9, 0,
    ];
    let count = reservations.len() as u8;
    let size = 8 + 2 * count;
    instance_data.extend([0xea, size + 2, 0x80, size, 0x30, 0, 8, count]);
    instance_data.extend(reservations.as_flattened());
    instance_data.extend([0; 4]);
    let size = instance_data.len() as u8;
    let mut record = vec![0xa2, size + 2, 0x30, size];
    record.extend(instance_data);
    record
}

fn menu_package() -> Vec<u8> {
    let mut upp = fixture("2.1_NoBERTLV");
    let end = upp.split_off(upp.len() - 9);
    upp.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/menu.der"
    ));
    upp.extend(end);
    upp
}

#[test]
fn deleted_menu_owner_releases_its_id_and_surviving_owners_keep_theirs() {
    use vesta_profile::{install_with_entropy, ApduTransport};
    let transport = ApduTransport::T0;
    let upp = menu_package();
    let install_base = || install_with_entropy(&upp, transport, |_| unreachable!()).unwrap();
    let mut profile = install_base();
    for i in 3..=4 {
        profile
            .apply_gp_record(&gp_menu_record(i, &[[2, 0]]), transport)
            .unwrap();
    }
    let removed = profile.applets[2].aid().to_vec();
    profile.delete_gp_instance(&removed).unwrap();
    profile
        .apply_gp_record(&gp_menu_record(5, &[[2, 0]]), transport)
        .unwrap();
    let snapshots = profile
        .applets
        .iter()
        .map(|a| (a.aid().to_vec(), a.modified_fields().unwrap()))
        .collect();
    let packages = profile
        .modified_package_fields()
        .map(|(aid, data)| (aid.to_vec(), data))
        .collect();
    let records = profile.pending_gp_records();
    let restored = install_base()
        .restore_applet_state(transport, &snapshots, &packages, records)
        .unwrap();
    assert_eq!(restored.applets[2].menu_entries()[0].id, 130);
    assert_eq!(restored.applets[3].menu_entries()[0].id, 129);
}

#[test]
fn gp_menu_allocations_reject_collisions_and_restore_in_install_order() {
    use vesta_profile::{install_with_entropy, restore_with_gp_records, ApduTransport};
    let transport = ApduTransport::T0;
    let upp = menu_package();
    let mut profile = install_with_entropy(&upp, transport, |_| unreachable!()).unwrap();
    // The applet initializes only one of two requested slots. Both that slot
    // and the constructor's shared static increment must roll back.
    let partial = gp_menu_record(3, &[[2, 0], [1, 0]]);
    assert_eq!(
        profile.apply_gp_record(&partial, transport),
        Err(Error::Encoding)
    );
    assert_eq!(profile.modified_package_fields().next().unwrap().1, [0, 2]);
    // Item 5 belongs to the first instance in the original Profile.
    assert_eq!(
        profile.apply_gp_record(&gp_menu_record(3, &[[2, 5]]), transport),
        Err(Error::Encoding)
    );
    assert_eq!(profile.applets.len(), 2);
    assert!(profile.pending_gp_records().is_empty());
    profile
        .apply_gp_record(&gp_menu_record(3, &[[2, 0]]), transport)
        .unwrap();
    assert_eq!(profile.applets[2].menu_entries()[0].id, 129);
    let ids: Vec<_> = profile
        .ordered_menu_entries()
        .iter()
        .map(|(_, item)| item.id)
        .collect();
    assert_eq!(ids, [128, 129, 5]);
    let instances = profile
        .applets
        .iter()
        .map(|app| (app.aid().to_vec(), app.modified_fields().unwrap()))
        .collect();
    let packages = profile
        .modified_package_fields()
        .map(|(aid, data)| (aid.to_vec(), data))
        .collect();
    let reopened = restore_with_gp_records(
        &upp,
        transport,
        |_| unreachable!(),
        &instances,
        &packages,
        profile.pending_gp_records(),
    )
    .unwrap();
    for (before, after) in profile.applets.iter().zip(&reopened.applets) {
        assert_eq!(*before.menu_entries(), *after.menu_entries());
    }
}

#[test]
fn menu_capacity_is_checked_before_an_install_or_registry_update_commits() {
    use std::collections::BTreeMap;
    use vesta_profile::{
        install_with_entropy, restore_with_gp_records, ApduTransport, AppletSession,
        DEFAULT_MENU_TEXT_ATTRIBUTE,
    };
    let transport = ApduTransport::T0;
    let upp = menu_package();
    let mut profile = install_with_entropy(&upp, transport, |_| unreachable!()).unwrap();
    // Each entry is a four-byte item TLV. With an empty title the complete
    // command is 254 bytes with 60 entries and 258 bytes with 61.
    for instance in 3..=60 {
        profile
            .apply_gp_record(&gp_menu_record(instance, &[[0, 0]]), transport)
            .unwrap();
    }
    let extra = gp_menu_record(61, &[[0, 0]]);
    assert_eq!(
        profile.apply_gp_record(&extra, transport),
        Err(Error::Encoding)
    );
    assert_eq!(profile.applets.len(), 60);
    let (apps, storage) = profile.applet_files();
    let app = &apps[0];
    app.clear_modified();
    let run = |raw: &[u8]| {
        app.process_with_transport(
            raw,
            false,
            AppletSession {
                writable_files: Some(&storage),
                ..transport.into()
            },
        )
        .unwrap()
        .completion
    };
    // Nondefault formatting would add an attribute to every visible item.
    assert_eq!(run(&[0x80, 0x47, 4, 0]), Err(0x6f05));
    assert_eq!(
        app.menu_entries()[0].text_attribute,
        DEFAULT_MENU_TEXT_ATTRIBUTE
    );
    assert_eq!(run(&[0x80, 0x41, 0, 0]), Ok(()));
    profile.apply_gp_record(&extra, transport).unwrap();

    let mut instances: BTreeMap<_, _> = profile
        .applets
        .iter()
        .map(|app| (app.aid().to_vec(), app.modified_fields().unwrap()))
        .collect();
    let packages = profile
        .modified_package_fields()
        .map(|(aid, data)| (aid.to_vec(), data))
        .collect();
    // One locally valid enabled bit would make the 61 restored items too large.
    let first = instances.get_mut(profile.applets[0].aid()).unwrap();
    let offset = first
        .windows(4)
        .rposition(|field| field == [b'M', b'N', 1, 5])
        .unwrap();
    first[offset + 4] |= 1;
    assert!(matches!(
        restore_with_gp_records(
            &upp,
            transport,
            |_| unreachable!(),
            &instances,
            &packages,
            profile.pending_gp_records()
        ),
        Err(Error::Encoding)
    ));
}

#[test]
fn toolkit_registry_retains_subscriptions_and_cached_receiver_across_restart() {
    use std::collections::BTreeMap;
    use vesta_profile::{restore_with_entropy, ApduTransport, AppletSession};
    let mut upp = fixture("2.1_NoBERTLV");
    let end = upp.split_off(upp.len() - 9);
    upp.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/registry.der"
    ));
    upp.extend(end);
    let image = install(&upp).unwrap();
    let app = &image.applets[0];
    assert_eq!(app.toolkit_priority(), 0x20);
    let session = AppletSession {
        terminal_profile: &[0x23, 0x74],
        ..ApduTransport::T0.into()
    };
    let state = |app: &vesta_profile::Applet| app.process(&[0x80, 0x40, 0, 0, 5], false).unwrap();
    assert_eq!(state(app), [0, 0, 1, 0, 0]);
    assert_eq!(app.profile_download(session), Some(Ok(())));
    assert_eq!(state(app), [1, 1, 1, 0x74, 0x23]);
    assert!(app.process(&[0x80, 0x43, 0, 0], false).is_ok());
    let snapshots = BTreeMap::from([(app.aid().to_vec(), app.modified_fields().unwrap())]);
    let restored = restore_with_entropy(
        &upp,
        ApduTransport::T0,
        |_| panic!(),
        &snapshots,
        &BTreeMap::new(),
    )
    .unwrap();
    let app = &restored.applets[0];
    assert_eq!(app.toolkit_priority(), 0x20);
    assert_eq!(state(app), [1, 1, 1, 0x74, 0x23]);
    assert_eq!(app.profile_download(session), Some(Ok(())));
    assert_eq!(state(app), [2, 1, 1, 0x74, 0x23]);
    assert!(app.process(&[0x80, 0x41, 0, 0], false).is_ok());
    assert_eq!(app.process(&[0x80, 0x44, 0, 0], false), Err(0x6f0d));
    assert_eq!(app.profile_download(session), None);
    assert_eq!(state(app), [2, 1, 0, 0x74, 0x23]);
    app.restore_fields(&snapshots[app.aid()]).unwrap();
    assert_eq!(state(app), [1, 1, 1, 0x74, 0x23]);
    assert_eq!(app.profile_download(session), Some(Ok(())));
    assert_eq!(state(app), [2, 1, 1, 0x74, 0x23]);
}

fn file_view_command(
    profile: &vesta_profile::InstalledProfile,
    index: usize,
    raw: impl AsRef<[u8]>,
) -> Result<Vec<u8>, u16> {
    let session = vesta_profile::AppletSession {
        files: Some(profile.file_tree()),
        ..vesta_profile::ApduTransport::T0.into()
    };
    let r = profile.applets[index].process_with_transport(raw.as_ref(), false, session)?;
    r.completion.map(|_| r.data)
}

fn protect_iccid_with_pin1(image: &mut vesta_profile::InstalledProfile) {
    let ef = image.entry(&[], 0x2fe2).unwrap();
    let (arr_fid, record) = match ef.arr.as_slice() {
        [hi, lo, r] => (u16::from_be_bytes([*hi, *lo]), *r),
        [r] => (0x2f06, *r),
        _ => panic!("invalid TS.48 ICCID ARR reference"),
    };
    let desc = &image.entry(&[], arr_fid).unwrap().descriptor;
    let size = usize::from(u16::from_be_bytes([desc[2], desc[3]]));
    let offset = (usize::from(record) - 1) * size;
    let rule = &mut image.contents_mut(&[], arr_fid).unwrap()[offset..offset + size];
    rule.fill(0xff);
    let pin1 = [0x80, 1, 1, 0xa4, 6, 0x83, 1, 1, 0x95, 1, 8];
    rule[..pin1.len()].copy_from_slice(&pin1);
}

#[test]
fn mf_file_view_reads_live_files_under_its_own_access_domain() {
    let mut upp = fixture("2.1_NoBERTLV");
    let end = upp.split_off(upp.len() - 9);
    upp.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/file-view.der"
    ));
    upp.extend(end);
    let mut image = install(&upp).unwrap();
    let select = [0x80, 0x41, 0x2f, 0xe2, 0];
    let read = [0x80, 0x40, 0, 10, 10];
    assert_eq!(file_view_command(&image, 1, select), Err(0x6982));
    assert_eq!(file_view_command(&image, 0, read), Err(0x6f01));
    assert_eq!(file_view_command(&image, 0, select), Ok(vec![]));
    assert_eq!(
        file_view_command(&image, 0, [0x80, 0x42, 0, 0, 0]),
        Err(0x6f01)
    );
    assert_eq!(
        file_view_command(&image, 0, read),
        Ok(image.content(&[], 0x2fe2).unwrap().to_vec())
    );
    let adf_path = image
        .adf(image.application_aids().next().unwrap())
        .unwrap()
        .path
        .clone();
    assert_eq!(
        file_view_command(&image, 0, [0x80, 0x41, adf_path[0], adf_path[1], 0]),
        Err(0x6f04)
    );
    assert_eq!(
        file_view_command(&image, 0, [0x80, 0x40, 1, 10, 10]),
        Err(0x6f07)
    );
    image.contents_mut(&[], 0x2fe2).unwrap()[0] = 0x57;
    assert_eq!(file_view_command(&image, 0, read).unwrap()[0], 0x57);
    let fetch_context = [0x80, 0x45, 0, 0, 1];
    let init_context = |event| [0x80, 0x44, event, 0, 0];
    assert_eq!(file_view_command(&image, 0, init_context(3)), Err(0x6e01));
    assert_eq!(file_view_command(&image, 0, init_context(1)), Ok(vec![]));
    image.applets[0].clear_deselect_memory();
    assert_eq!(file_view_command(&image, 0, fetch_context), Ok(vec![0x57]));
    image.applets[0].reset_transient_memory();
    assert_eq!(file_view_command(&image, 0, fetch_context), Err(0x6f01));
    assert_eq!(file_view_command(&image, 0, init_context(2)), Ok(vec![]));
    image.applets[0].clear_deselect_memory();
    assert_eq!(file_view_command(&image, 0, fetch_context), Err(0x6f01));
    assert_eq!(
        file_view_command(&image, 0, [0x80, 0x46, 0, 0, 2]),
        Ok(vec![0x55, 0x66])
    );

    let selected = image.applets[0].modified_fields().unwrap();
    let restored = install(&upp).unwrap();
    restored.applets[0].restore_fields(&selected).unwrap();
    assert_eq!(
        file_view_command(&restored, 0, read),
        Ok(restored.content(&[], 0x2fe2).unwrap().to_vec())
    );

    // Change the EF's access condition after selection. A FileView checks
    // the current ARR on each read, independent of terminal verification.
    protect_iccid_with_pin1(&mut image);
    assert_eq!(file_view_command(&image, 0, read), Err(0x6f03));
}

#[test]
fn mf_file_view_uses_installed_pin_domain_for_iccid() {
    let mut pe = include_bytes!("../../vesta-testkit/fixtures/javacard/file-view.der").to_vec();
    let domain = [0x81, 7, 0, 4, 2, 0, 0, 4, 0];
    let grant = pe.windows(domain.len()).position(|v| v == domain).unwrap();
    pe[grant + 5] = 1; // Application PIN 1
    pe[grant + 7] = 0; // no ALWAYS access
    let mut upp = fixture("2.1_NoBERTLV");
    let end = upp.split_off(upp.len() - 9);
    upp.extend(pe);
    upp.extend(end);
    let mut image = install(&upp).unwrap();
    let read = [0x80, 0x40, 0, 10, 10];
    assert_eq!(
        file_view_command(&image, 0, [0x80, 0x41, 0x2f, 0xe2, 0]),
        Ok(vec![])
    );
    assert_eq!(file_view_command(&image, 0, read), Err(0x6f03));
    protect_iccid_with_pin1(&mut image);
    assert_eq!(
        file_view_command(&image, 0, read),
        Ok(image.content(&[], 0x2fe2).unwrap().to_vec())
    );

    // SE00 points to a different rule; a FileView must always use SE01.
    let iccid = image.content_id(&[], 0x2fe2).unwrap();
    let (hi, lo, rule) = match image.files[iccid].arr.as_slice() {
        [hi, lo, rule] => (*hi, *lo, *rule),
        [rule] => (0x2f, 0x06, *rule),
        _ => unreachable!(),
    };
    image.files[iccid].arr = vec![hi, lo, 0, 254, 1, rule];
    assert!(image
        .file_tree()
        .access_rule(&[], image.entry(&[], 0x2fe2).unwrap())
        .is_none());
    assert_eq!(
        file_view_command(&image, 0, read),
        Ok(image.content(&[], 0x2fe2).unwrap().to_vec())
    );
    image.files[iccid].arr = vec![hi, lo, 0, rule];
    assert_eq!(file_view_command(&image, 0, read), Err(0x6f03));
}

#[test]
fn mf_file_view_requires_all_snapshots_except_for_journaled_deletions() {
    use std::collections::BTreeMap;
    use vesta_profile::{
        install_with_entropy, restore_with_entropy, restore_with_gp_records, ApduTransport,
    };

    let mut pe = include_bytes!("../../vesta-testkit/fixtures/javacard/file-view.der").to_vec();
    // Optional PEs have the same snapshot completeness requirement.
    assert_eq!(&pe[..2], &[0xa8, 0x82]);
    assert_eq!(&pe[4..11], &[0xa0, 5, 0x80, 0, 0x81, 1, 42]);
    let length = u16::from_be_bytes([pe[2], pe[3]]) - 2;
    pe[2..4].copy_from_slice(&length.to_be_bytes());
    pe[5] -= 2;
    pe.drain(6..8);
    let mut upp = fixture("2.1_NoBERTLV");
    let end = upp.split_off(upp.len() - 9);
    upp.extend(pe);
    upp.extend(end);
    let transport = ApduTransport::T0;
    let mut image = install_with_entropy(&upp, transport, |_| panic!()).unwrap();
    assert_eq!(image.applets.len(), 2);
    let second = &image.applets[1];
    let fields = BTreeMap::from([(second.aid().to_vec(), second.modified_fields().unwrap())]);
    assert!(
        restore_with_entropy(&upp, transport, |_| panic!(), &fields, &BTreeMap::new()).is_err()
    );

    // An optional instance explicitly deleted by GP must be present when
    // relinking the UPP so its removal can be replayed in registry order.
    let deleted = image.applets[0].aid().to_vec();
    image.delete_gp_instance(&deleted).unwrap();
    let records = image.pending_gp_records();
    let reopened = restore_with_gp_records(
        &upp,
        transport,
        |_| panic!("replayed installer"),
        &fields,
        &BTreeMap::new(),
        records,
    )
    .unwrap();
    assert_eq!(reopened.applets.len(), 1);
    assert_eq!(reopened.applets[0].aid(), image.applets[0].aid());
    assert!(reopened.pending_gp_records().is_empty());
    assert!(restore_with_gp_records(
        &upp,
        transport,
        |_| panic!(),
        &fields,
        &BTreeMap::new(),
        &[records, records].concat(),
    )
    .is_err());
}

#[test]
fn mf_file_view_preserves_record_pointer_on_absolute_reads_errors_and_reopen() {
    let mut upp = fixture("2.1_NoBERTLV");
    let end = upp.split_off(upp.len() - 9);
    upp.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/file-view.der"
    ));
    upp.extend(end);
    let mut profile = install(&upp).unwrap();
    let select = [0x80, 0x41, 0x2f, 0, 0];
    let record = |number, mode| [0x80, 0x47, number, mode, 2];
    let dir = profile.entry(&[], 0x2f00).unwrap();
    let original = dir.data[..2].to_vec();
    assert_eq!(file_view_command(&profile, 0, select), Ok(vec![]));
    assert_eq!(file_view_command(&profile, 0, record(0, 4)), Err(0x6f09));
    assert_eq!(
        file_view_command(&profile, 0, record(1, 4)),
        Ok(original.clone())
    );
    assert_eq!(file_view_command(&profile, 0, record(0, 4)), Err(0x6f09));
    assert_eq!(
        file_view_command(&profile, 0, record(0, 2)),
        Ok(original.clone())
    );
    let fields = profile.applets[0].modified_fields().unwrap();
    let restored = install(&upp).unwrap();
    restored.applets[0].restore_fields(&fields).unwrap();
    assert_eq!(file_view_command(&restored, 0, record(0, 4)), Ok(original));
    // Two distinct records expose transitions and failed partial reads at each end.
    let dir = profile.files.iter_mut().find(|f| f.fid == 0x2f00).unwrap();
    dir.descriptor = vesta_profile::FileDescriptor::Record([0x42, 0x21, 0, 3]);
    dir.data = vec![0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc];
    for (n, mode, expected) in [
        (0, 3, Err(0x6f09)),             // before first, linear
        (0, 0x22, Err(0x6f08)),          // next + offset 2 exceeds record
        (0, 4, Ok(vec![0x12, 0x34])),    // previous pointer retained
        (0, 0x12, Ok(vec![0x9a, 0xbc])), // next + offset 1
        (0, 2, Err(0x6f09)),             // after last, linear
        (0, 6, Err(0x6f0a)),             // invalid mode
        (3, 4, Err(0x6f09)),             // absolute record absent
        (0, 4, Ok(vec![0x78, 0x9a])),
    ] {
        assert_eq!(file_view_command(&profile, 0, record(n, mode)), expected);
    }
    profile
        .files
        .iter_mut()
        .find(|f| f.fid == 0x2f00)
        .unwrap()
        .descriptor[0] = 0x46;
    assert_eq!(
        file_view_command(&profile, 0, record(0, 2)),
        Ok(vec![0x12, 0x34])
    );
    assert_eq!(
        file_view_command(&profile, 0, record(0, 3)),
        Ok(vec![0x78, 0x9a])
    );
    assert_eq!(file_view_command(&profile, 0, select), Ok(vec![]));
    assert_eq!(file_view_command(&profile, 0, record(0, 4)), Err(0x6f09));
    assert_eq!(
        file_view_command(&profile, 0, record(0, 3)),
        Ok(vec![0x78, 0x9a])
    );
    profile
        .files
        .iter_mut()
        .find(|f| f.fid == 0x2f00)
        .unwrap()
        .arr
        .clear();
    assert_eq!(file_view_command(&profile, 0, record(0, 4)), Err(0x6f03));
}

#[test]
fn mf_file_view_search_sets_first_match_and_journals_output_and_pointer() {
    let mut upp = fixture("2.1_NoBERTLV");
    let end = upp.split_off(upp.len() - 9);
    upp.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/file-view.der"
    ));
    upp.extend(end);
    let mut profile = install(&upp).unwrap();
    let dir = profile.files.iter_mut().find(|f| f.fid == 0x2f00).unwrap();
    dir.descriptor = vesta_profile::FileDescriptor::Record([0x42, 0x21, 0, 3]);
    dir.data = vec![1, 0xaa, 0xaa, 2, 0xaa, 3, 3, 0xbb, 0xaa];
    let search = |num: u8, mode: u8, ind: u16, cap: u8, pattern: &[u8]| {
        let [hi, lo] = ind.to_be_bytes();
        let mut raw = vec![0x80, 0x48, num, mode, 3 + pattern.len() as u8, hi, lo, cap];
        raw.extend_from_slice(pattern);
        raw.push(0);
        raw
    };
    let read_current = [0x80, 0x47, 0, 4, 2];
    let select = [0x80, 0x41, 0x2f, 0, 0];
    let forward = search(1, 4, 0, 2, &[0xaa]);
    assert_eq!(file_view_command(&profile, 0, &forward), Err(0x6f01));
    assert_eq!(file_view_command(&profile, 0, select), Ok(vec![]));
    assert_eq!(file_view_command(&profile, 0, &forward), Ok(vec![1, 2]));
    for (cmd, expected) in [
        (search(3, 5, 0, 4, &[0xaa]), Ok(vec![3, 2, 1])),
        (search(1, 6, 0x0402, 4, &[0xaa]), Ok(vec![1, 3])),
        (search(1, 6, 0x0caa, 4, &[0xaa]), Ok(vec![1])),
        (search(0, 6, 0x0600, 0, &[0xaa]), Ok(vec![])),
        (search(1, 4, 0, 4, &[0xf0]), Ok(vec![])),
        (search(1, 4, 0, 4, &[0, 0, 0, 0]), Err(0x6f08)),
        (search(1, 6, 0x0e00, 4, &[0xaa]), Err(0x6f0a)),
        (search(4, 5, 0, 4, &[0xaa]), Err(0x6f09)),
        (search(1, 4, 0, 5, &[0xaa]), Err(0x6f00)), // response offset 1 + 5 > 5
        (search(1, 4, 0, 255, &[0xaa]), Err(0x6f00)), // signed length -1
    ] {
        assert_eq!(file_view_command(&profile, 0, &cmd), expected, "{cmd:02x?}");
    }
    assert_eq!(
        file_view_command(&profile, 0, read_current),
        Ok(vec![2, 0xaa])
    );
    let mut abort = search(3, 5, 0, 1, &[0xaa]);
    abort[1] = 0x49;
    assert_eq!(file_view_command(&profile, 0, abort), Ok(vec![1]));
    assert_eq!(
        file_view_command(&profile, 0, read_current),
        Ok(vec![2, 0xaa])
    );
    // Reopen the applet journal over the same profile file image.
    let fields = profile.applets[0].modified_fields().unwrap();
    let restored = install(&upp).unwrap();
    profile.applets = restored.applets;
    profile.applets[0].restore_fields(&fields).unwrap();
    assert_eq!(
        file_view_command(&profile, 0, read_current),
        Ok(vec![2, 0xaa])
    );
    let dir = profile.files.iter_mut().find(|f| f.fid == 0x2f00).unwrap();
    dir.descriptor[0] = 0x46;
    assert_eq!(file_view_command(&profile, 0, &forward), Ok(vec![1, 2]));
    assert_eq!(
        file_view_command(&profile, 0, search(0, 6, 0x0700, 2, &[0xaa])),
        Ok(vec![3, 2])
    );
    let dir = profile.files.iter_mut().find(|f| f.fid == 0x2f00).unwrap();
    dir.arr.clear();
    assert_eq!(file_view_command(&profile, 0, &forward), Err(0x6f03));
    let dir = profile.files.iter_mut().find(|f| f.fid == 0x2f00).unwrap();
    dir.life_cycle = 0x0c;
    assert_eq!(file_view_command(&profile, 0, &forward), Err(0x6f0b));
}

#[test]
fn toolkit_registry_retains_helper_receiver_without_an_applet_field() {
    use std::collections::BTreeMap;
    use vesta_profile::{restore_with_entropy, ApduTransport};
    let mut upp = fixture("2.1_NoBERTLV");
    let end = upp.split_off(upp.len() - 9);
    upp.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/receiver.der"
    ));
    upp.extend(end);
    let image = install(&upp).unwrap();
    let run = |app: &vesta_profile::Applet, count: u8| {
        assert_eq!(app.profile_download(ApduTransport::T0.into()), Some(Ok(())));
        assert_eq!(
            app.process(&[0x80, 0x40, 0, 0, 3], false),
            Ok(vec![1, 0, count])
        );
    };
    run(&image.applets[0], 1);
    let fields = BTreeMap::from([(
        image.applets[0].aid().to_vec(),
        image.applets[0].modified_fields().unwrap(),
    )]);
    let packages = image
        .modified_package_fields()
        .map(|(aid, data)| (aid.to_vec(), data))
        .collect();
    // One applet field, object count, then the registry class and its slots.
    let snapshot = &fields[image.applets[0].aid()];
    assert_eq!(&snapshot[..4], b"JCH1");
    assert_eq!(&snapshot[22..24], &[0x48, 2]);
    use vesta_profile::ToolkitEvent::UnformattedSmsPpEnv;
    let app = &image.applets[0];

    let mut current = snapshot.clone();
    current[27] = 1;
    app.restore_fields(&current).unwrap();
    assert!(app.subscribes_to(UnformattedSmsPpEnv));
    current[29] = 1;
    assert_eq!(
        app.restore_fields(&current),
        Err(vesta_profile::Error::Encoding)
    );
    for wrong in [[0x48, 1], [0x48, 3], [0, 1]] {
        let mut invalid = snapshot.clone();
        invalid[22..24].copy_from_slice(&wrong);
        assert_eq!(
            image.applets[0].restore_fields(&invalid),
            Err(vesta_profile::Error::Encoding)
        );
    }
    let restored =
        restore_with_entropy(&upp, ApduTransport::T0, |_| panic!(), &fields, &packages).unwrap();
    run(&restored.applets[0], 2);
}

#[test]
fn named_adf_file_view_enforces_scope_and_restores_both_factory_forms() {
    let mut upp = fixture("2.1_NoBERTLV");
    let end = upp.split_off(upp.len() - 9);
    upp.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/adf-view.der"
    ));
    upp.extend(end);
    let image = install(&upp).unwrap();
    let usim = image.application_aids().next().unwrap();
    let isim = image.application_aids().nth(1).unwrap();
    let request = |ins, event, aid: &[u8]| {
        let mut apdu = vec![0x80, ins, event, aid.len() as u8, aid.len() as u8];
        apdu.extend_from_slice(aid);
        apdu
    };
    let fid = |id: u16| {
        let [hi, lo] = id.to_be_bytes();
        [0x80, 0x44, hi, lo]
    };
    let read = [0x80, 0x45, 0, 0, 1];
    let by_name = request(0x40, 0, usim);
    let by_object = request(0x47, 0, usim);
    assert_eq!(
        file_view_command(&image, 0, request(0x40, 0, isim)),
        Err(0x6985)
    );
    assert_eq!(file_view_command(&image, 1, &by_name), Err(0x6985));
    assert_eq!(
        file_view_command(&image, 0, request(0x40, 0, &usim[..5])),
        Err(0x6985)
    );
    assert_eq!(
        file_view_command(&image, 0, request(0x40, 0, &usim[..4])),
        Err(0x6e01)
    );
    assert_eq!(
        file_view_command(&image, 0, [0x80, 0x40, 0, 0xff, 1, 0]),
        Err(0x6e11)
    );
    assert_eq!(
        file_view_command(&image, 0, request(0x40, 3, usim)),
        Err(0x6e01)
    );
    for command in [[0x80, 0x42, 0, 0], [0x80, 0x43, 0, 0]] {
        assert_eq!(file_view_command(&image, 0, command), Err(0x6e10));
    }
    for open in [&by_name, &by_object] {
        assert_eq!(file_view_command(&image, 0, open), Ok(vec![]));
        assert_eq!(file_view_command(&image, 0, read), Err(0x6f01));
        assert_eq!(file_view_command(&image, 0, fid(0x7fff)), Ok(vec![]));
        assert_eq!(file_view_command(&image, 0, fid(0x6f07)), Ok(vec![]));
        for other in [
            0x3f00,
            0x2fe2,
            u16::from_be_bytes(image.adf(isim).unwrap().path.as_slice().try_into().unwrap()),
        ] {
            assert_eq!(file_view_command(&image, 0, fid(other)), Err(0x6f04));
            assert_eq!(file_view_command(&image, 0, read), Ok(vec![8]));
        }
    }
    // The GSM-ACCESS DF inherits the USIM AID. A descendant stays inside this view.
    assert_eq!(file_view_command(&image, 0, fid(0x5f3b)), Ok(vec![]));
    assert_eq!(file_view_command(&image, 0, fid(0x4f20)), Ok(vec![]));
    assert_eq!(file_view_command(&image, 0, fid(0x7fff)), Ok(vec![]));
    assert_eq!(file_view_command(&image, 0, fid(0x6f07)), Ok(vec![]));
    let get_name = [0x80, 0x49, 0, 0, 12];
    assert_eq!(file_view_command(&image, 0, get_name).unwrap(), usim);
    let saved = image.applets[0].modified_fields().unwrap();
    let restored = install(&upp).unwrap();
    restored.applets[0].restore_fields(&saved).unwrap();
    assert_eq!(file_view_command(&restored, 0, read), Ok(vec![8]));
    assert_eq!(file_view_command(&restored, 0, get_name).unwrap(), usim);
    for event in [1, 2] {
        assert_eq!(
            file_view_command(&restored, 0, [0x80, 0x48, event, 0]),
            Ok(vec![])
        );
        assert_eq!(file_view_command(&restored, 0, fid(0x6f07)), Ok(vec![]));
        restored.applets[0].clear_deselect_memory();
        if event == 1 {
            assert_eq!(file_view_command(&restored, 0, read), Ok(vec![8]));
            restored.applets[0].reset_transient_memory();
        }
        assert_eq!(file_view_command(&restored, 0, read), Err(0x6f01));
        assert_eq!(file_view_command(&restored, 0, fid(0x2fe2)), Err(0x6f04));
        assert_eq!(file_view_command(&restored, 0, fid(0x6f07)), Ok(vec![]));
    }
}

#[test]
#[ignore = "requires the generated VESTA-STRUCTURE-FILE-VIEW UPP"]
fn transactions_restore_peer_state_and_registered_install_changes_persist() {
    use vesta_profile::{ApduTransport, AppletSession, InstalledProfile};

    let lab = std::env::var_os("VESTA_TEST_LAB").expect("run prepare-lab.py");
    let upp = std::fs::read(Path::new(&lab).join("smdpp-data/upp/VESTA-STRUCTURE-FILE-VIEW.der"))
        .unwrap();
    let mut image = install(&upp).unwrap();
    let owner = [0xf0, 0x56, 0x45, 0x53, 0x54, 1, 1];
    let run = |image: &mut InstalledProfile, aid: &[u8], apdu: &[u8]| {
        let (apps, storage) = image.applet_files();
        let app = apps.iter().find(|app| app.aid() == aid).unwrap();
        let response = app.process_with_transport(
            apdu,
            false,
            AppletSession {
                writable_files: Some(&storage),
                ..ApduTransport::T0.into()
            },
        )?;
        response.completion.map(|()| response.data)
    };
    let open = [0x80, 0x40, 0, 0];
    let parent = [0x80, 0x41, 0x7f, 0x78];
    let create = [
        0x80, 0x42, 0, 2, 22, 0x82, 2, 0x41, 0x21, 0x83, 2, 0x4f, 0x71, 0x8a, 1, 5, 0x8b, 3, 0x2f,
        0x38, 1, 0x80, 2, 0, 4, 0x88, 0,
    ];
    let read = [0x80, 0x44, 0, 4, 4];
    for command in [&open[..], &parent, &create] {
        assert_eq!(run(&mut image, &owner, command), Ok(vec![]));
    }
    let owner_index = image
        .applets
        .iter()
        .position(|app| app.aid() == owner)
        .unwrap();
    let client = [0xf0, 0x56, 0x45, 0x53, 0x54, 1, 2];
    for command in [&open[..], &parent] {
        assert_eq!(run(&mut image, &client, command), Ok(vec![]));
    }
    image.applets[owner_index].clear_modified();
    for order in [0, 1] {
        let mut abort = vec![0x80, 0x47, order, 0, owner.len() as u8];
        abort.extend(owner);
        assert_eq!(run(&mut image, &client, &abort), Ok(vec![]));
        assert!(image.applets[owner_index].modified_fields().is_none());
        assert_eq!(
            run(&mut image, &owner, &[0x80, 0x48, 0, 0, 2]),
            Ok(vec![0, 0])
        );
        assert_eq!(run(&mut image, &owner, &read), Ok(vec![0xff; 4]));
    }
    let install_record = {
        [
            0xa2, 40, 0x30, 38, 0x4f, 5, 0xf0, 0x56, 0x45, 0x53, 0x54, 0x4f, 6, 0xf0, 0x56, 0x45,
            0x53, 0x54, 1, 0x4f, 7, 0xf0, 0x56, 0x45, 0x53, 0x54, 1, 3, 0x82, 1, 0, 0xc9, 1, 1,
            0xea, 6, 0x82, 4, 0, 1, 0, 0,
        ]
    };
    let count = image.applets.len();
    // The constructor registers before deleting the file. Its subsequent
    // uncaught ISOException leaves the registered instance and deletion intact.
    image
        .apply_gp_record(&install_record, ApduTransport::T0)
        .unwrap();
    assert_eq!(image.applets.len(), count + 1);
    assert!(image.applets[owner_index].modified_fields().is_some());
    assert_eq!(run(&mut image, &owner, &read), Err(0x6f01));
}

#[test]
fn restored_timer_allocations_remain_exclusive_across_instances() {
    check_restored_identifiers(
        include_bytes!("../../vesta-testkit/fixtures/javacard/timer.der"),
        1,
        b"TM",
    );
}

#[test]
fn restored_service_allocations_remain_exclusive_across_instances() {
    check_restored_identifiers(
        include_bytes!("../../vesta-testkit/fixtures/javacard/service.der"),
        0,
        b"SI",
    );
}

fn check_restored_identifiers(pe: &[u8], first: u8, tag: &[u8; 2]) {
    use std::collections::BTreeMap;
    use vesta_profile::{restore_with_entropy, ApduTransport};
    let mut upp = fixture("2.1_NoBERTLV");
    let end = upp.split_off(upp.len() - 9);
    upp.extend(pe);
    upp.extend(end);
    let image = install(&upp).unwrap();
    let allocate = [0x80, 0x40, 0, 0, 1];
    let mut snapshots = BTreeMap::new();
    for (i, app) in image.applets.iter().enumerate() {
        assert_eq!(app.process(&allocate, false), Ok(vec![first + i as u8]));
        snapshots.insert(app.aid().to_vec(), app.modified_fields().unwrap());
    }
    let restore = |snapshots: &_| {
        restore_with_entropy(
            &upp,
            ApduTransport::T0,
            |_| panic!(),
            snapshots,
            &BTreeMap::new(),
        )
    };
    let image = restore(&snapshots).unwrap();
    let release = [0x80, 0x41, first + 1, 0];
    assert!(image.applets[0].process(&release, false).is_err());
    assert_eq!(
        image.applets[1].process(&allocate, false),
        Ok(vec![first + 2])
    );
    let second = snapshots.get_mut(image.applets[1].aid()).unwrap();
    assert!(second.ends_with(&[tag[0], tag[1], 2]));
    *second.last_mut().unwrap() = 1;
    assert!(restore(&snapshots).is_err());
}

#[test]
fn call_control_slot_remains_exclusive_without_a_file_view() {
    let mut upp = fixture("2.1_NoBERTLV");
    let end = upp.split_off(upp.len() - 9);
    upp.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/call-event.der"
    ));
    upp.extend(end);
    let profile = install(&upp).unwrap();
    let [first, second] = profile.applets.as_slice() else {
        panic!("two instances required")
    };
    let set = [0x80, 0x40, 0, 0];
    let clear = [0x80, 0x41, 0, 0];
    first.process(&set, false).unwrap();
    first.process(&[0x80, 0x44, 0, 0], false).unwrap(); // aborted clear
    let snapshot = first.modified_fields().unwrap();
    assert!(first.set_locked(true));
    assert_eq!(second.process(&set, false), Err(0x6f07));
    assert_eq!(
        second.restore_fields(&snapshot),
        Err(vesta_profile::Error::Encoding)
    );
    assert!(first.set_locked(false));
    first.process(&clear, false).unwrap();
    second.process(&set, false).unwrap();
}

#[test]
fn tca_aborted_package_reports_the_field_within_its_own_pe() {
    use vesta_profile::{interpret_with_entropy, ApduTransport, PeStatus};

    let version = include_bytes!("../../vesta-testkit/fixtures/tca/header-version.der");
    let template2 = include_bytes!("../../vesta-testkit/fixtures/tca/header-template-v2.der");
    let template3 = include_bytes!("../../vesta-testkit/fixtures/tca/header-template-v3.der");
    let unknown2 = include_bytes!("../../vesta-testkit/fixtures/tca/gfm-unknown-v2.der");
    let unknown3 = include_bytes!("../../vesta-testkit/fixtures/tca/gfm-unknown-v3.der");
    // TCA test §§8.2.11.1–4. The template OID must be reported in [43, 50].
    // PRIVATE 99 (DF 63) is at byte 92 of the 98-byte GFM PE in both packages.
    for (package, error, status, id, offset) in [
        (&version[..], Error::ProfileVersion, 31, None, 2),
        (&template2[..], Error::RequiredTemplate, 9, None, 45),
        (&template3[..], Error::RequiredTemplate, 9, None, 45),
        (&unknown2[..], Error::Unsupported, 6, Some(245), 92),
        (&unknown3[..], Error::Unsupported, 6, Some(245), 92),
    ] {
        let mut statuses = Vec::new();
        let result = interpret_with_entropy(
            package,
            ApduTransport::T0,
            |_| panic!("unused"),
            |s| statuses.push(s),
        );
        assert_eq!(result.err(), Some(error));
        assert_eq!(
            statuses,
            [PeStatus {
                identification: id,
                status,
                additional_information: None,
                offset: Some(offset),
            }]
        );
    }
}

#[test]
#[ignore = "requires the controlled formatted broadcast order"]
fn toolkit_tar_admission_checks_applets_native_recipients_and_gp_installs() {
    let lab = std::env::var_os("VESTA_TEST_LAB").unwrap();
    let upp = std::fs::read(Path::new(&lab).join("smdpp-data/upp/VESTA-FORMATTED-BROADCAST.der"))
        .unwrap();
    let mut image = install(&upp).unwrap();
    assert_eq!(
        image.applets[0].toolkit_addresses(),
        &[[0xb1, 0xff, 1], [0xb1, 0xff, 2]]
    );
    // The native RFM can precede or follow the conflicting Toolkit PE.
    let mut native = upp.clone();
    let target = native
        .windows(6)
        .rposition(|a| a == [0xb1, 0xff, 1, 0xb1, 0xff, 2])
        .unwrap();
    native[target] = 0xb0;
    assert!(install(&native).is_err());
    let fixture = include_bytes!("../../vesta-testkit/fixtures/javacard/formatted-broadcast.der");
    let start = native.len() - 9 - fixture.len();
    let end = native.len() - 9;
    let app = native.drain(start..end).collect::<Vec<_>>();
    // Insert the Toolkit PE just before RFM, after its security domain.
    let rfm = native
        .windows(11)
        .rposition(|a| a == [0x4f, 7, 0xf0, 0x56, 0x45, 0x53, 0x54, 0xd0, 1, 0x4f, 6])
        .unwrap();
    let header = native[..rfm].iter().rposition(|&b| b == 0xa7).unwrap();
    native.splice(header..header, app);
    assert!(matches!(install(&native), Err(Error::Conflict)));
    let mut duplicate = upp;
    let other = duplicate
        .windows(3)
        .rposition(|p| p == [0xb1, 0xff, 3])
        .unwrap();
    duplicate[other + 2] = 2;
    assert!(install(&duplicate).is_err());

    // Clone the first GP install record with a new instance AID and reuse its TARs.
    let first = fixture
        .windows(9)
        .position(|p| p == [0x4f, 7, 0xf0, 0x56, 0x45, 0x53, 0x54, 1, 1])
        .unwrap();
    let start = fixture[..first].iter().rposition(|&b| b == 0x30).unwrap();
    let len = usize::from(fixture[start + 1]) + 2;
    let mut record = vec![0xa2, len as u8];
    record.extend(&fixture[start..start + len]);
    record[first - start + 10] = 4;
    assert!(image
        .apply_gp_record(&record, vesta_profile::ApduTransport::T0)
        .is_err());
    assert_eq!(image.applets.len(), 3);
    assert_eq!(image.applets[0].toolkit_addresses().len(), 2);
    assert!(image.pending_gp_records().is_empty());
    let addresses = record
        .windows(6)
        .position(|p| p == [0xb1, 0xff, 1, 0xb1, 0xff, 2])
        .unwrap();
    record[addresses + 2] = 4;
    record[addresses + 5] = 5;
    image
        .apply_gp_record(&record, vesta_profile::ApduTransport::T0)
        .unwrap();
    assert_eq!(image.pending_gp_records(), &[record]);
    assert_eq!(
        image.applets[3].toolkit_addresses(),
        &[[0xb1, 0xff, 4], [0xb1, 0xff, 5]]
    );
}

#[test]
#[ignore = "requires the controlled formatted broadcast order"]
fn toolkit_instance_tar_survives_gp_replay_and_event_restore() {
    use vesta_profile::{
        install_with_entropy, restore_with_gp_records, ApduTransport, ToolkitEvent,
    };

    // Install another instance of FormattedBroadcast with MSL 0x16 and a
    // variable provider field starting at byte 13 of its instance AID.
    fn record(provider: &[u8], tars: &[u8]) -> Vec<u8> {
        let mut body = b"\x4f\x05\xf0VEST\x4f\x06\xf0VEST\x01".to_vec();
        body.extend([0x4f, 12 + provider.len() as u8]);
        body.extend(b"\xf0VEST\x01abcdef");
        body.extend(provider);
        body.extend(b"\x4f\x06\xf0VEST\xd0\x82\x01\x00\xc9\x00");
        let n = tars.len() as u8;
        body.extend([0xea, 12 + n, 0x80, 10 + n, 0x10, 0, 0, 0, 0, 2, 1, 0x16, n]);
        body.extend(tars);
        body.push(0);
        let size = body.len() as u8;
        let mut record = vec![0xa2, size + 2, 0x30, size];
        record.extend(body);
        record
    }

    let lab = std::env::var_os("VESTA_TEST_LAB").unwrap();
    let upp = std::fs::read(Path::new(&lab).join("smdpp-data/upp/VESTA-FORMATTED-BROADCAST.der"))
        .unwrap();
    let transport = ApduTransport::T0;
    let mut image = install_with_entropy(&upp, transport, |_| unreachable!()).unwrap();
    let register = [0x80, 0x42, 0, 0];
    // The original third instance has a short AID and no explicit TAR.
    assert_eq!(image.applets[2].process(&register, false), Err(0x6f12));
    for provider in [b"ABC".as_slice(), b"DEF!"] {
        image
            .apply_gp_record(&record(provider, &[]), transport)
            .unwrap();
        let app = image.applets.last().unwrap();
        assert_eq!(app.process(&register, false), Ok(vec![]));
        assert!(app.subscribes_to(ToolkitEvent::FormattedSmsPpEnv));
    }
    // A distinct AID cannot claim a derived TAR, even with an explicit list.
    for conflict in [record(b"DEF?", &[]), record(b"GHI", b"ABC")] {
        assert_eq!(
            image.apply_gp_record(&conflict, transport),
            Err(Error::Encoding)
        );
    }
    assert_eq!(image.pending_gp_records().len(), 2);
    // An explicit list replaces the default, so byte 16 may distinguish AIDs.
    image
        .apply_gp_record(&record(b"DEF?", b"GHI"), transport)
        .unwrap();
    let instances = image
        .applets
        .iter()
        .map(|app| (app.aid().to_vec(), app.modified_fields().unwrap()))
        .collect();
    let packages = image
        .modified_package_fields()
        .map(|(aid, data)| (aid.to_vec(), data))
        .collect();
    let restored = restore_with_gp_records(
        &upp,
        transport,
        |_| unreachable!(),
        &instances,
        &packages,
        image.pending_gp_records(),
    )
    .unwrap();
    assert_eq!(restored.applets.len(), 6);
    for (app, tar) in restored.applets[3..]
        .iter()
        .zip([*b"ABC", *b"DEF", *b"GHI"])
    {
        assert_eq!(app.toolkit_addresses(), &[tar]);
        assert_eq!(app.toolkit_minimum_spi(), 0x16);
        assert_eq!(
            app.subscribes_to(ToolkitEvent::FormattedSmsPpEnv),
            tar != *b"GHI"
        );
    }
}

#[test]
fn sim_registry_initializes_tca_menu_from_the_install_method() {
    for upp in [
        include_bytes!("../../vesta-testkit/fixtures/tca/8.2.7.16-v2.der").as_slice(),
        include_bytes!("../../vesta-testkit/fixtures/tca/8.2.7.16-v3.der").as_slice(),
    ] {
        let profile = vesta_profile::install(upp).unwrap();
        let [app] = profile.applets.as_slice() else {
            panic!("expected one SIM applet")
        };
        let entries = app.menu_entries();
        let menu: Vec<_> = entries
            .iter()
            .map(|e| (e.position, e.id, e.text.as_slice()))
            .collect();
        assert_eq!(
            menu,
            [
                (1, 2, b"entry 1".as_slice()),
                (2, 3, b"entry 2"),
                (3, 5, b"entry 3")
            ]
        );
        drop(entries);
        let session = vesta_profile::ApduTransport::T0.into();
        assert_eq!(
            app.toolkit_event(vesta_profile::ToolkitEvent::MenuSelection, session),
            Some(Ok(())),
        );
        assert!(app.subscribes_to(vesta_profile::ToolkitEvent::FormattedSmsPpEnv));
    }
}

#[test]
fn instance_reservations_use_the_card_pool_only_until_deletion() {
    use vesta_profile::{
        interpret_with_session, security_domain::LoadMemory, ApduTransport, AppletSession,
    };

    for fixture in [
        include_bytes!("../../vesta-testkit/fixtures/tca/8.2.7.11-v2.der").as_slice(),
        include_bytes!("../../vesta-testkit/fixtures/tca/8.2.7.11-v3.der").as_slice(),
    ] {
        let image = install(fixture).unwrap();
        let used = image.instance_memory_charge();
        assert!(used.nonvolatile > 0 && used.nonvolatile < 512);
        assert_eq!(used.volatile, 0);
        let pos = fixture
            .windows(8)
            .position(|w| w == [0xc7, 2, 2, 0, 0xc8, 2, 2, 0])
            .unwrap();
        let mut reserved = fixture.to_vec();
        reserved[pos] = 0xd7;
        reserved[pos + 4] = 0xd8;
        for remaining in [511, 512] {
            let pool = LoadMemory {
                volatile: remaining,
                nonvolatile: 512,
            };
            let installed = interpret_with_session(
                &reserved,
                AppletSession {
                    instance_memory: Some(pool),
                    ..ApduTransport::T0.into()
                },
                |_| unreachable!(),
                |_| {},
            );
            if remaining < 512 {
                assert_eq!(installed.err(), Some(Error::InsufficientMemory));
            } else {
                let mut image = installed.unwrap();
                assert_eq!(image.instance_memory_charge(), pool);
                let aid = image.applets[0].aid().to_vec();
                image.delete_gp_instance(&aid).unwrap();
                assert_eq!(image.instance_memory_charge(), LoadMemory::ZERO);
            }
        }
        let mut limited = fixture.to_vec();
        limited[pos + 6..pos + 8].copy_from_slice(&[0, 1]);
        assert_eq!(install(&limited).err(), Some(Error::InsufficientMemory));
        limited[pos + 6..pos + 8].fill(0);
        assert!(install(&limited).is_ok());
    }
}

#[test]
fn optional_instance_rejects_duplicate_quota_parameters() {
    let mut upp = include_bytes!("../../vesta-testkit/fixtures/tca/8.2.7.11-v3.der").to_vec();
    let header = [0xa0, 6, 0x80, 0, 0x81, 2, 0, 0x81];
    let pos = upp.windows(header.len()).position(|w| w == header).unwrap();
    let len = u16::from_be_bytes(upp[pos - 2..pos].try_into().unwrap());
    upp[pos - 2..pos].copy_from_slice(&(len - 2).to_be_bytes());
    upp[pos + 1] -= 2;
    upp.drain(pos + 2..pos + 4);
    let pos = upp
        .windows(8)
        .position(|w| w == [0xc7, 2, 2, 0, 0xc8, 2, 2, 0])
        .unwrap();
    for tag in [0xc8, 0xc7] {
        upp[pos + 4] = tag;
        if tag == 0xc7 {
            assert_eq!(install(&upp).err(), Some(Error::Encoding));
        } else {
            assert_eq!(install(&upp).unwrap().applets.len(), 1);
        }
    }
}

#[test]
fn toolkit_install_parameters_match_the_linked_api() {
    let sim = include_bytes!("../../vesta-testkit/fixtures/tca/8.2.7.16-v3.der");
    let uicc = include_bytes!("../../vesta-testkit/fixtures/tca/8.2.7.17-v3.der");
    // The two PE-Application instances end with EF/CA and EA respectively.
    // Swap their valid encodings while retaining each load package unchanged.
    for (base, other, tag, other_tag) in [
        (sim.as_slice(), uicc.as_slice(), 0xef, 0xea),
        (uicc.as_slice(), sim.as_slice(), 0xea, 0xef),
    ] {
        fn bounds(package: &[u8], tag: u8) -> (usize, usize, usize) {
            let pe = package.windows(2).position(|w| w == [0xa8, 0x82]).unwrap();
            let end = pe + 4 + usize::from(u16::from_be_bytes([package[pe + 2], package[pe + 3]]));
            let params = package[..end]
                .windows(3)
                .rposition(|w| w == [0xc9, 0, tag])
                .unwrap()
                + 2;
            (pe, params, end)
        }
        let (pe, params, end) = bounds(base, tag);
        let (_, other_params, other_end) = bounds(other, other_tag);
        let replacement = &other[other_params..other_end];
        let delta = replacement.len() as isize - (end - params) as isize;
        let mut package = base.to_vec();
        let instances = package[pe..params]
            .windows(3)
            .rposition(|w| w[0] == 0xa2 && w[2] == 0x30)
            .unwrap()
            + pe;
        let length = u16::from_be_bytes([package[pe + 2], package[pe + 3]]);
        package[pe + 2..pe + 4]
            .copy_from_slice(&(length.checked_add_signed(delta as i16).unwrap()).to_be_bytes());
        for index in [instances + 1, instances + 3] {
            package[index] = package[index].checked_add_signed(delta as i8).unwrap();
        }
        package.splice(params..end, replacement.iter().copied());
        assert_eq!(install(&package).err(), Some(Error::Encoding));
    }
}

#[test]
fn optional_sim_package_installs_its_toolkit_applet() {
    // PE-Application-14 is mandatory in the published case. Remove only its
    // mandated flag to exercise the optional installation path.
    let mut upp = include_bytes!("../../vesta-testkit/fixtures/tca/8.2.7.16-v2.der").to_vec();
    let header = [0xa0, 6, 0x80, 0, 0x81, 2, 4, 0xbe];
    let pos = upp.windows(header.len()).position(|w| w == header).unwrap();
    let len = u16::from_be_bytes(upp[pos - 2..pos].try_into().unwrap());
    upp[pos - 2..pos].copy_from_slice(&(len - 2).to_be_bytes());
    upp[pos + 1] -= 2;
    upp.drain(pos + 2..pos + 4);
    let image = install(&upp).unwrap();
    let [applet] = image.applets.as_slice() else {
        panic!("expected the SIM Toolkit applet")
    };
    assert!(applet.subscribes_to(vesta_profile::ToolkitEvent::FormattedSmsPpEnv));
}

#[test]
#[ignore = "requires VESTA_TEST_LAB generated by prepare-lab.py"]
fn suci_explicit_registration_is_scoped_to_usim_and_calculator_owner() {
    use vesta_profile::{ApduTransport, AppletSession};
    let lab = std::path::PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
    let mut base = std::fs::read(lab.join("smdpp-data/upp/VESTA-MULTIPLE-USIM.der")).unwrap();
    let end = base.split_off(base.len() - 9);
    let mut domain = include_bytes!("../../vesta-testkit/fixtures/security-domain.der").to_vec();
    let pe_id = domain
        .windows(6)
        .position(|s| s == [0xa0, 5, 0x80, 0, 0x81, 1])
        .unwrap()
        + 6;
    domain[pe_id] = 91;
    let applet = include_bytes!("../../vesta-testkit/fixtures/javacard/suci-registry.der");
    let upp = [
        base.as_slice(),
        domain.as_slice(),
        applet.as_slice(),
        end.as_slice(),
    ]
    .concat();
    let mut image = install(&upp).unwrap();
    let usims: Vec<_> = image
        .directories()
        .filter(|d| d.is_application() && vesta_profile::is_usim_aid(&d.application))
        .map(|d| d.application.clone())
        .collect();
    assert_eq!(usims.len(), 2);
    let app_aid = image.applets[1].aid().to_vec();
    let sd = image.security_domains().last().unwrap().aid.to_vec();
    let mut transfer = vec![
        vesta_profile::security_domain::EXTRADITE_APPLET_RECORD,
        (4 + app_aid.len() + sd.len()) as u8,
        0x4f,
        app_aid.len() as u8,
    ];
    transfer.extend(app_aid);
    transfer.extend([0x4f, sd.len() as u8]);
    transfer.extend(sd);
    for moved in [false, true] {
        if moved {
            image
                .apply_gp_record(&transfer, ApduTransport::default())
                .unwrap();
        }
        let (apps, files) = image.applet_files();
        let session = AppletSession {
            writable_files: Some(&files),
            ..ApduTransport::default().into()
        };
        let send = |index: usize, ins, aid: &[u8]| {
            let mut c = vec![0x80, ins, 0, 0];
            if !aid.is_empty() {
                c.push(aid.len() as u8);
                c.extend(aid);
            }
            apps[index]
                .process_with_transport(&c, false, session)
                .and_then(|r| r.completion)
        };
        if !moved {
            assert_eq!(send(0, 0x40, &[]), Ok(()));
            assert_eq!(send(1, 0x4a, &usims[1]), Ok(()));
            assert_eq!(send(1, 0x4a, &usims[0]), Err(0x6a02));
            assert_eq!(send(1, 0x4b, &usims[0]), Err(0x6a03));
            assert_eq!(send(1, 0x4b, &usims[1]), Ok(()));
            assert_eq!(send(0, 0x41, &[]), Ok(()));
        } else {
            assert_eq!(send(1, 0x4a, &usims[1]), Err(0x6a05));
            // The calling instance moved, but the Shareable still belongs to the issuer's applet.
            assert_eq!(send(1, 0x47, &[]), Ok(()));
            assert_eq!(apps[0].has_suci_calculator(&usims[0]), Ok(true));
        }
    }
}

#[test]
fn suci_registration_dispatches_only_to_the_registered_object_after_restore() {
    use vesta_profile::{ApduTransport, AppletSession};
    let base = fixture("2.1_NoBERTLV");
    let (prefix, end) = base.split_at(base.len() - 9);
    let pe = include_bytes!("../../vesta-testkit/fixtures/javacard/suci-registry.der");
    let upp = [prefix, pe.as_slice(), end].concat();
    let mut image = install(&upp).unwrap();
    let aid = image
        .directories()
        .find(|d| vesta_profile::is_usim_aid(&d.application))
        .unwrap()
        .application
        .clone();
    for reopen in [false, true] {
        let (apps, files) = image.applet_files();
        let session = AppletSession {
            writable_files: Some(&files),
            ..ApduTransport::T0.into()
        };
        let command = |index: usize, ins, param| {
            apps[index]
                .process_with_transport(&[0x80, ins, param, 0], false, session)
                .and_then(|response| response.completion)
        };
        if !reopen {
            assert_eq!(command(0, 0x43, 0), Err(0x6a09));
            assert_eq!(command(0, 0x45, 0), Err(0x6b04));
            assert_eq!(command(0, 0x40, 0), Ok(()));
            assert_eq!(command(0, 0x46, 0), Ok(()));
        }
        assert_eq!(command(1, 0x40, 0), Err(0x6a02));
        assert_eq!(command(1, 0x41, 0), Err(0x6a03));
        assert_eq!(
            apps[0].calculate_suci(&aid, 0, session),
            Ok(vec![0xa1, 9, 1, 0, 0xf1, 0x10, 0xf0, 0xff, 0, 0, 0x21])
        );
        if reopen {
            assert_eq!(command(0, 0x42, 3), Ok(()));
            assert_eq!(
                apps[0].calculate_suci(&aid, 0, session).unwrap().last(),
                Some(&3)
            );
            for mode in [1, 2] {
                assert_eq!(command(0, 0x42, mode), Ok(()));
                assert_eq!(apps[0].calculate_suci(&aid, 0, session), Err(0x6f00));
            }
            assert_eq!(command(0, 0x41, 0), Ok(()));
            assert_eq!(apps[0].has_suci_calculator(&aid), Ok(false));
            assert_eq!(command(1, 0x49, 0), Ok(()));
            assert_eq!(apps[0].has_suci_calculator(&aid), Ok(false));
            assert_eq!(command(1, 0x47, 0), Ok(()));
            assert_eq!(
                apps[0].calculate_suci(&aid, 0, session).unwrap().last(),
                Some(&0x43)
            );
            assert_eq!(command(1, 0x48, 0), Ok(()));
            assert_eq!(command(1, 0x44, 0), Ok(()));
            assert_eq!(
                apps[1].calculate_suci(&aid, 0, session).unwrap().last(),
                Some(&0x43)
            );
            break;
        }
        assert_eq!(command(1, 0x42, 1), Ok(()));
        let snapshots: std::collections::BTreeMap<_, _> = apps
            .iter()
            .map(|a| (a.aid().to_vec(), a.modified_fields().unwrap()))
            .collect();
        let mut duplicate = snapshots.clone();
        duplicate.insert(apps[1].aid().to_vec(), snapshots[apps[0].aid()].clone());
        let packages = image
            .modified_package_fields()
            .map(|(id, data)| (id.to_vec(), data))
            .collect();
        assert_eq!(
            vesta_profile::restore_with_entropy(
                &upp,
                ApduTransport::T0,
                |_| Ok(()),
                &duplicate,
                &packages,
            )
            .err(),
            Some(vesta_profile::Error::Conflict)
        );
        image = vesta_profile::restore_with_entropy(
            &upp,
            ApduTransport::T0,
            |_| Ok(()),
            &snapshots,
            &packages,
        )
        .unwrap();
    }
}

#[test]
fn geographical_request_object_survives_profile_relink_and_heap_restore() {
    use vesta_profile::ApduTransport;

    let base = fixture("2.1_NoBERTLV");
    let (prefix, end) = base.split_at(base.len() - 9);
    let pe = include_bytes!("../../vesta-testkit/fixtures/javacard/geographical-location.der");
    let upp = [prefix, pe.as_slice(), end].concat();
    let image = install(&upp).unwrap();

    let applet = &image.applets[0];
    assert_eq!(applet.process(&[0x80, 0x40, 0, 0], false), Ok(Vec::new()));
    let snapshots = [(applet.aid().to_vec(), applet.modified_fields().unwrap())].into();
    let restored = vesta_profile::restore_with_entropy(
        &upp,
        ApduTransport::T0,
        |_| Ok(()),
        &snapshots,
        &Default::default(),
    )
    .unwrap();
    let applet = &restored.applets[0];
    // The armed applet must use its restored request object and observe the
    // terminal profile's lack of class n support.
    assert_eq!(
        applet.toolkit_event(
            vesta_profile::ToolkitEvent::ProfileDownload,
            ApduTransport::T0.into()
        ),
        Some(Ok(()))
    );
    assert_eq!(
        applet.process(&[0x80, 0x41, 0, 0, 6], false),
        Ok(vec![0, 3, 0, 3, 0, 0])
    );
}

#[test]
fn scalar_library_fields_share_committed_words_and_restore_as_one_package() {
    for fields in [
        include_bytes!("../../vesta-testkit/fixtures/javacard/scalar-field-library.der").as_slice(),
        include_bytes!("../../vesta-testkit/fixtures/javacard/scalar-field-methods.der").as_slice(),
    ] {
        let base = fixture("2.1_NoBERTLV");
        let (prefix, end) = base.split_at(base.len() - 9);
        let profile = [prefix, fields, end].concat();
        let mut image = install(&profile).unwrap();
        let read = [0x81, 0x40, 0, 0, 6];
        let write = [0x81, 0x41, 3, 0];
        let abort = [0x81, 0x41, 13, 1];
        assert_eq!(
            image.applets[0].process(&read, false).unwrap(),
            [0x12, 0x34, 1, 2, 3, 4]
        );
        image.clear_modified_package_fields();
        image.applets[0].process(&abort, false).unwrap();
        assert_eq!(image.modified_package_fields().count(), 0);
        image.applets[0].process(&write, false).unwrap();
        let expected = [0x12, 0x37, 1, 3, 3, 5];
        assert_eq!(image.applets[1].process(&read, false).unwrap(), expected);
        image.applets[1].process(&abort, false).unwrap();
        let saved: Vec<_> = image
            .modified_package_fields()
            .map(|(aid, data)| (aid.to_vec(), data))
            .collect();
        assert_eq!(saved.len(), 1);
        let (aid, data) = &saved[0];
        assert_eq!(image.delete_gp_load(aid), Err(Error::Conflict));
        let reopened = install(&profile).unwrap();
        reopened.restore_package_fields(aid, data).unwrap();
        assert_eq!(
            reopened.restore_package_fields(aid, &data[..2]),
            Err(Error::Encoding)
        );
        assert_eq!(reopened.applets[0].process(&read, false).unwrap(), expected);
        assert_eq!(reopened.modified_package_fields().count(), 0);
    }
}

#[test]
fn security_domain_and_load_file_require_distinct_registry_aids() {
    use vesta_profile::{interpret_with_entropy, ApduTransport};
    let base = fixture("2.1_NoBERTLV");
    let (prefix, end) = base.split_at(base.len() - 9);
    let echo = include_bytes!("../../vesta-testkit/fixtures/javacard/echo.der").as_slice();
    // A supplementary SD using the Echo load file AID as its instance AID.
    let ssd = [
        0xa6, 33, 0xa0, 3, 0x81, 1, 43, 0xa1, 26, 0x4f, 5, 0xa0, 0, 0, 0, 1, 0x4f, 5, 0xa0, 0, 0,
        0, 2, 0x4f, 5, 0xf0, 0x56, 0x45, 0x53, 0x54, 0x82, 1, 0x80, 0xc9, 0,
    ];
    assert!(install(&[prefix, &ssd, end].concat()).is_ok());
    assert!(install(&[prefix, echo, end].concat()).is_ok());
    for (first, second, duplicate) in [(&ssd[..], echo, 42), (echo, &ssd[..], 43)] {
        let mut reports = Vec::new();
        let result = interpret_with_entropy(
            &[prefix, first, second, end].concat(),
            ApduTransport::T0,
            |_| panic!("unused entropy"),
            |status| reports.push(status),
        );
        assert_eq!(result.err(), Some(Error::DuplicateApplication));
        let report = reports.last().unwrap();
        assert_eq!((report.identification, report.status), (Some(duplicate), 3));
    }
}

#[test]
fn toolkit_transient_access_uses_the_selected_basic_channel_package() {
    use vesta_profile::{ApduTransport, AppletSession, ToolkitEvent};

    let base = fixture("2.1_NoBERTLV");
    let (prefix, end) = base.split_at(base.len() - 9);
    let pe = include_bytes!("../../vesta-testkit/fixtures/javacard/transient-callback.der");
    let image = install(&[prefix, pe, end].concat()).unwrap();
    let applet = &image.applets[0];
    for (selected, expected) in [(None, [0, 3, 255, 255]), (Some(0), [0, 0, 42, 4])] {
        let session = AppletSession {
            basic_channel_applet: selected,
            other_channels: &[Some(0)],
            ..ApduTransport::T0.into()
        };
        assert_eq!(
            applet.toolkit_event(ToolkitEvent::ProfileDownload, session),
            Some(Ok(()))
        );
        assert_eq!(
            applet.process(&[0x80, 0x40, 0, 0, 4], false),
            Ok(expected.to_vec())
        );
    }
}

#[test]
fn java_instance_consumes_and_releases_its_owners_grant() {
    use vesta_profile::security_domain::RESIZE_DOMAIN_GRANT_RECORD;
    let base = include_bytes!("../../vesta-testkit/fixtures/tca/8.2.6.22-v3.der");
    let order = include_bytes!("../../vesta-testkit/fixtures/javacard/echo-domain-grant.der");
    let plain = install(base).unwrap();
    let mut image = install(order).unwrap();
    let app = &image.applets[0];
    let aid = app.aid().to_vec();
    let owner = app.security_domain().unwrap().to_vec();
    let balance = |image: &vesta_profile::InstalledProfile| {
        image
            .remaining_domain_grant(&owner)
            .unwrap()
            .nonvolatile
            .unwrap()
    };
    let before = balance(&plain);
    let after = balance(&image);
    let used = image.instance_memory_charge().nonvolatile;
    assert!(used > 0);
    assert_eq!(after, before - used);
    let grant = image.domain_grant(&owner).unwrap().nonvolatile.unwrap();
    let too_small = u16::try_from(grant - after - 1).unwrap().to_be_bytes();
    let resize = [
        [
            RESIZE_DOMAIN_GRANT_RECORD,
            owner.len() as u8 + 8,
            0x4f,
            owner.len() as u8,
        ]
        .as_slice(),
        &owner,
        &[0xef, 4, 0x83, 2],
        &too_small,
    ]
    .concat();
    assert_eq!(
        image.apply_gp_record(&resize, Default::default()),
        Err(Error::InsufficientMemory)
    );
    assert_eq!(balance(&image), after);
    image.delete_gp_instance(&aid).unwrap();
    assert_eq!(balance(&image), before);
    let mut constrained = order.to_vec();
    let offset = constrained
        .windows(4)
        .position(|v| v == [0x83, 2, 0x10, 0])
        .unwrap();
    constrained[offset + 2..offset + 4]
        .copy_from_slice(&u16::try_from(grant - before).unwrap().to_be_bytes());
    assert_eq!(install(&constrained).err(), Some(Error::InsufficientMemory));
}

#[test]
fn initialized_digest_and_aead_factories_work_before_and_after_reset() {
    use sha2::{Digest, Sha256};
    let mut base = fixture("2.1_NoBERTLV");
    let end = base.split_off(base.len() - 9);
    base.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/initialized-digest/probe.der"
    ));
    base.extend(end);
    let profile = install(&base).unwrap();
    let app = &profile.applets[0];
    let mut apdu = vec![0x80, 1, 0, 0, 34];
    // OpenSSL intermediate SHA-256 state after one 64-byte all-zero block.
    for word in [
        0xda5698be_u32,
        0x17b9b469,
        0x62335799,
        0x779fbeca,
        0x8ce5d491,
        0xc0d26243,
        0xbafef9ea,
        0x1837a9d8,
    ] {
        apdu.extend(word.to_be_bytes());
    }
    apdu.extend([64, 0, 32]);
    for reset in [false, true] {
        if reset {
            app.reset_transient_memory();
        }
        assert_eq!(
            app.process(&apdu, false).unwrap()[..],
            Sha256::digest([0; 65])[..]
        );
        assert_eq!(app.process(&[0x80, 2, 0, 0], false), Err(0x6a03));
        assert_eq!(app.process(&[0x80, 3, 0, 0], false), Err(0x6a03));
        assert_eq!(app.process(&[0x80, 4, 0, 0, 2], false), Ok(vec![49, 13]));
    }
}

#[test]
fn security_interface_dispatches_on_the_applet_or_throws_on_null() {
    let mut base = fixture("2.1_NoBERTLV");
    let end = base.split_off(base.len() - 9);
    base.extend(include_bytes!("fixtures/security-imports.der"));
    base.extend(end);
    let image = install(&base).unwrap();
    let applet = &image.applets[0];
    assert_eq!(applet.process(&[0x80, 1, 0, 0], false), Err(0x6201));
    assert_eq!(applet.process(&[0x80, 2, 0, 0], false), Err(0x6202));
    assert_eq!(applet.process(&[0x80, 3, 0, 0], false), Err(0x6203));
    assert_eq!(applet.process(&[0x80, 4, 0, 0], false), Err(0x6204));
    assert_eq!(applet.process(&[0x80, 5, 0, 0], false), Err(0x6203));
    assert_eq!(applet.process(&[0x80, 6, 0, 0], false), Err(0x6206));
}

#[test]
fn applet_implements_key_encryption_and_extends_key_agreement() {
    let mut base = fixture("2.1_NoBERTLV");
    let end = base.split_off(base.len() - 9);
    base.extend(include_bytes!("fixtures/agreement-imports.der"));
    base.extend(end);
    let image = install(&base).unwrap();
    for (ins, status) in [(1, 0x622a), (2, 0x6202), (3, 0x6203)] {
        assert_eq!(
            image.applets[0].process(&[0x80, ins, 0, 0], false),
            Err(status)
        );
    }
}

#[test]
fn optional_api_constructors_preserve_reason_and_initialize_objects() {
    let mut base = fixture("2.1_NoBERTLV");
    let end = base.split_off(base.len() - 9);
    base.extend(include_bytes!("fixtures/optional-constructors.der"));
    base.extend(end);
    let image = install(&base).unwrap();
    for command in 1..=6 {
        assert_eq!(
            image.applets[0].process(&[0x80, command, 0, 0], false),
            Err(0x6200 + u16::from(command))
        );
    }
}

#[test]
fn abstract_engine_constructors_and_overrides_link() {
    let mut base = fixture("2.1_NoBERTLV");
    let end = base.split_off(base.len() - 9);
    base.extend(include_bytes!("fixtures/engine-imports.der"));
    base.extend(end);
    let image = install(&base).unwrap();
    for ins in 1..=7 {
        assert_eq!(
            image.applets[0].process(&[0x80, ins, 0, 0], false),
            Err(0x6200 + u16::from(ins))
        );
    }
    let applet = &image.applets[0];
    let saved = applet.modified_fields().unwrap();
    applet.reset_transient_memory();
    applet.restore_fields(&saved).unwrap();
    assert_eq!(applet.process(&[0x80, 8, 0, 0], false), Err(0x6209));
}

#[test]
fn extension_exceptions_retain_class_identity_and_reason() {
    let mut base = fixture("2.1_NoBERTLV");
    let end = base.split_off(base.len() - 9);
    base.extend(include_bytes!("fixtures/extension-exceptions.der"));
    base.extend(end);
    let image = install(&base).unwrap();
    for ins in 1..=5 {
        assert_eq!(
            image.applets[0].process(&[0x80, ins, 0, 0], false),
            Err(0x6300 + u16::from(ins))
        );
    }
}

#[test]
fn initialized_sha256_fields_stream_and_restore_the_factory_type() {
    use sha2::{Digest, Sha256};
    let mut base = fixture("2.1_NoBERTLV");
    let end = base.split_off(base.len() - 9);
    base.extend(include_bytes!("fixtures/initialized-digest.der"));
    base.extend(end);
    let image = install(&base).unwrap();
    let app = &image.applets[0];
    let send = |cmd: &[u8]| app.process(cmd, false);
    for unsupported in [[0x80, 1, 4, 1], [0x80, 1, 127, 0]] {
        assert_eq!(send(&unsupported), Err(0x6a03));
    }
    // Leave an unreachable object before the live engine to exercise compaction.
    for _ in 0..2 {
        assert_eq!(send(&[0x80, 1, 4, 0]), Ok(vec![]));
    }
    let saved = app.modified_fields().unwrap();
    // Replacing the concrete engine by a plain MessageDigest would invalidate
    // both the InitializedMessageDigest field and the typed array.
    let mut wrong_factory = saved.clone();
    let tag = wrong_factory.iter_mut().find(|b| **b == 0xc4).unwrap();
    *tag = 4;
    assert_eq!(app.restore_fields(&wrong_factory), Err(Error::Encoding));
    let mut initial = vec![0x80, 2, 32, 1, 33];
    for word in [
        0xda5698be_u32,
        0x17b9b469,
        0x62335799,
        0x779fbeca,
        0x8ce5d491,
        0xc0d26243,
        0xbafef9ea,
        0x1837a9d8,
    ] {
        initial.extend(word.to_be_bytes());
    }
    initial.push(64);
    let finish = [0x80, 4, 0, 0, 1, 42, 32];
    for (size, count) in [(31, 64), (32, 0), (32, 63)] {
        let mut invalid = initial.clone();
        invalid[2] = size;
        invalid[37] = count;
        assert_eq!(send(&invalid), Err(0x6a01));
    }
    let mut limit = initial[..37].to_vec();
    limit[3..5].copy_from_slice(&[8, 40]);
    limit.extend((1u64 << 61).to_be_bytes());
    assert_eq!(send(&limit), Err(0x6a01));
    limit[37..].copy_from_slice(&((1u64 << 61) - 64).to_be_bytes());
    assert_eq!(send(&limit), Ok(vec![]));
    let mut update = vec![0x80, 3, 0, 0, 64];
    update.extend([0; 64]);
    assert_eq!(send(&update), Err(0x6a05));
    update[4] = 63;
    update.pop();
    assert_eq!(send(&update), Ok(vec![]));
    assert_eq!(send(&finish), Err(0x6a05));
    for restore in [false, true] {
        if restore {
            app.restore_fields(&saved).unwrap();
        }
        assert_eq!(send(&[0x80, 6, 0, 0]), Ok(vec![]));
        assert_eq!(send(&initial), Ok(vec![]));
        assert!(matches!(app.suspension_checkpoint(), Err(Error::Conflict)));
        let mut data = vec![0; 64];
        for size in [3, 61, 65] {
            let mut update = vec![0x80, 3, 0, 0, size];
            update.extend(0..size);
            assert_eq!(send(&update), Ok(vec![]));
            data.extend(0..size);
        }
        data.push(42);
        assert_eq!(send(&finish).unwrap()[..], Sha256::digest(data)[..]);
        assert_eq!(send(&finish).unwrap()[..], Sha256::digest([42])[..]);
        assert_eq!(send(&initial), Ok(vec![]));
        assert_eq!(send(&[0x80, 5, 0, 0]), Ok(vec![]));
        assert_eq!(send(&finish).unwrap()[..], Sha256::digest([42])[..]);
    }
}

#[test]
fn initialized_sha2_uses_full_intermediate_words_even_for_truncated_output() {
    use sha2::{Digest, Sha224, Sha384, Sha512};
    let mut base = fixture("2.1_NoBERTLV");
    let end = base.split_off(base.len() - 9);
    base.extend(include_bytes!("fixtures/initialized-digest.der"));
    base.extend(end);
    let image = install(&base).unwrap();
    let app = &image.applets[0];
    // OpenSSL SHA{224,384,512}_Update over one all-zero block, before padding.
    let check = |algorithm: u8, block: u8, words: Vec<u8>, expected: &[u8]| {
        assert_eq!(app.process(&[0x80, 1, algorithm, 0], false), Ok(vec![]));
        let n = words.len() as u8;
        let mut initial = vec![0x80, 2, n, 1, n + 1];
        initial.extend(words);
        initial.push(block);
        assert_eq!(app.process(&initial, false), Ok(vec![]));
        assert_eq!(app.process(&[0x80, 3, 0, 0, 1, 0], false), Ok(vec![]));
        let finish = [0x80, 4, 0, 0, 1, 0, expected.len() as u8];
        assert_eq!(app.process(&finish, false).unwrap(), expected);
    };
    let sha224 = [
        0xdb04d220_u32,
        0xf639ab8e,
        0x8e6b506d,
        0xc54481da,
        0x63a5820f,
        0x1294a139,
        0x8edcef0e,
        0x17a572bc,
    ];
    let sha384 = [
        0x443d3f698fb0cf23_u64,
        0x80a591795cd757ae,
        0x4a9600972c395335,
        0x98e763d795c489f7,
        0xf765ea4b8193f748,
        0x450e49ec00bc838c,
        0x871cc1d60f1e68c5,
        0x943bbf4c8ea94259,
    ];
    let sha512 = [
        0xcf7881d5774acbe8_u64,
        0x533362e0fbc78070,
        0x0267639d87460eda,
        0x3086cb40e85931b0,
        0x717dc95288a023a3,
        0x96bab2c14ce0b5e0,
        0x6fc4fe04eae33e0b,
        0x91f4d80cbd668bee,
    ];
    check(
        7,
        64,
        sha224.map(u32::to_be_bytes).concat(),
        &Sha224::digest([0; 66]),
    );
    check(
        5,
        128,
        sha384.map(u64::to_be_bytes).concat(),
        &Sha384::digest([0; 130]),
    );
    check(
        6,
        128,
        sha512.map(u64::to_be_bytes).concat(),
        &Sha512::digest([0; 130]),
    );
}

#[test]
fn ara_master_can_be_a_cap_instance_but_cannot_also_be_native() {
    use vesta_profile::ARA_M_AID;
    let base = fixture("2.1_NoBERTLV");
    let (prefix, end) = base.split_at(base.len() - 9);
    let mut cap =
        include_bytes!("../../vesta-testkit/fixtures/javacard/gp-application.der").to_vec();
    let instances = cap.len() - 44;
    assert_eq!(&cap[instances..instances + 4], &[0xa2, 42, 0x30, 40]);
    let aid = instances + 4 + 7 + 8;
    assert_eq!(&cap[aid..aid + 2], &[0x4f, 7]);
    cap.splice(aid + 2..aid + 9, ARA_M_AID.iter().copied());
    for index in [aid + 1, instances + 1, instances + 3] {
        cap[index] += 2;
    }
    let length = (cap.len() - 4) as u16;
    cap[2..4].copy_from_slice(&length.to_be_bytes());
    let image = install(&[prefix, &cap, end].concat()).unwrap();
    assert_eq!(image.applets[0].aid(), ARA_M_AID);
    assert!(image.ara.is_none());
    assert_eq!(image.native_application_state(ARA_M_AID), None);

    let mut native = include_bytes!("../../vesta-testkit/fixtures/ara-store-data.der").to_vec();
    // Use a distinct PE number so only the instance AIDs collide.
    assert_eq!(&native[6..9], &[0x81, 1, 42]);
    native[8] = 43;
    assert!(install(&[prefix, &native, end].concat())
        .unwrap()
        .ara
        .is_some());
    for (first, second) in [(&cap, &native), (&native, &cap)] {
        assert_eq!(
            install(&[prefix, first, second, end].concat()).err(),
            Some(Error::Conflict)
        );
    }
}
