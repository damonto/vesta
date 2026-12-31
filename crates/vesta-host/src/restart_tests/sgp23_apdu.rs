//! SGP.23-1 v3.1.3 ES10 sequences using Annex D terminal APDUs.
use super::*;
use crate::storage::access::profiles as profile_records;

const EID1: &str = "89049032123451234512345678901235";
const DEFAULT_RAT: &str = "bf4319a017301580020560a10b30098003eeeeee8100820082020780";

fn initialize_terminal(host: &mut Host) {
    assert!(!host.power_on().is_empty());
    let mf = host.transmit(&hex("00a40004023f0000"));
    let fcp = der::single(mf.strip_suffix(&[0x90, 0]).unwrap(), 0x62).unwrap();
    assert_eq!(field(field(fcp, 0xa5), 0x87), [1]);
    assert_eq!(host.transmit(&hex("80aa000007a9058100830107")), [0x90, 0]);
    assert_eq!(
        host.transmit(&hex(
            "8010000020ffffffff7f9d00dfbf00001fe2000000c7eb0000000168005000000000000200"
        )),
        [0x90, 0]
    );
}

fn initialize(host: &mut Host) -> u8 {
    initialize_terminal(host);
    open_isdr(host)
}

fn open_isdr(host: &mut Host) -> u8 {
    let open = host.transmit(&hex("0070000001"));
    let &[channel @ 1..=3, 0x90, 0] = open.as_slice() else {
        panic!("unexpected MANAGE CHANNEL response: {open:02x?}");
    };
    let mut select = hex("00a4040010a0000005591010ffffffff890000010000");
    select[0] = channel;
    let fci = host.transmit(&select);
    assert!(der::single(fci.strip_suffix(&[0x90, 0]).unwrap(), 0x6f).is_ok());
    channel
}

fn store(host: &mut Host, channel: u8, request: &str) -> Vec<u8> {
    let body = hex(request);
    let mut apdu = vec![
        0x80 | channel,
        0xe2,
        0x91,
        0,
        body.len().try_into().unwrap(),
    ];
    apdu.extend(body);
    apdu.push(0);
    host.transmit(&apdu)
}

#[test]
fn single_port_get_eid_challenge_and_default_rat_sequences() {
    let path = std::env::temp_dir().join(format!("vesta-sgp23-es10-{}.redb", std::process::id()));
    let rat = RulesAuthorisationTable::parse(&hex(DEFAULT_RAT)).unwrap();
    personalise(
        &path,
        &FactoryConfig {
            rat: Some(rat),
            ..FactoryConfig::for_test(EID1.parse().unwrap())
        },
    )
    .unwrap();
    let mut host = Host::open(&path, None).unwrap();

    // §5.2.4.2.1 #01 starts on a factory card without an installed Profile.
    assert!(host.card.profiles().is_empty());
    initialize_terminal(&mut host);

    // §4.2.25.2.1 #01 and #02 each start after their own initialization.
    let channel = initialize(&mut host);
    let expected = [hex("bf3e125a10"), hex(EID1), vec![0x90, 0]].concat();
    assert_eq!(store(&mut host, channel, "bf3e035c015a"), expected);
    let channel = initialize(&mut host);
    assert_eq!(store(&mut host, channel, "bf3e035c016b"), [0x6a, 0x80]);

    // §4.2.12.2.1 #01 requests two challenges in the same session.
    let channel = initialize(&mut host);
    let mut challenge = || {
        let response = store(&mut host, channel, "bf2e00");
        let body = der::single(response.strip_suffix(&[0x90, 0]).unwrap(), 0xbf2e).unwrap();
        <[u8; 16]>::try_from(der::single(body, 0x80).unwrap()).unwrap()
    };
    assert_ne!(challenge(), challenge());

    // §4.2.27.2.1 #01, using the factory RAT from Annex G.2.4.
    let channel = initialize(&mut host);
    assert_eq!(
        store(&mut host, channel, "bf4300"),
        [hex(DEFAULT_RAT), vec![0x90, 0]].concat()
    );
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn empty_profile_list_and_memory_reset_sequences() {
    let path = std::env::temp_dir().join(format!("vesta-sgp23-empty-{}.redb", std::process::id()));
    init(&path, parse_eid(EID1).unwrap()).unwrap();
    let mut host = Host::open(&path, None).unwrap();
    assert!(host.card.profiles().is_empty());

    // §4.2.20.2.1 #26 requests the default list on an empty card.
    let channel = initialize(&mut host);
    assert_eq!(store(&mut host, channel, "bf2d00"), hex("bf2d02a0009000"));

    // §4.2.24.2.2 #02 requests deletion of all Operational Profiles.
    let channel = initialize(&mut host);
    assert_eq!(
        store(&mut host, channel, "bf340482020780"),
        hex("bf34038001019000")
    );
    drop(host);
    std::fs::remove_file(path).unwrap();
}

/// §4.2.26.2.1 #01–09 with Annex E Operational Profile 1.
#[test]
fn set_nickname_on_enabled_and_disabled_profiles() {
    let iccid = hex("989209012143658709f5");
    let unknown = hex("9892010a2143658709f8");
    assert_ne!(iccid.as_slice(), unknown);
    let selector = der::wrap(0xa0, &der::wrap(0x5a, &iccid));
    for (sequence, enabled, initial, requested, missing) in [
        (1, false, "", "Nickname 2", false),
        (2, false, "Nickname 1", "Nickname 2", false),
        (3, false, "Nickname 1", "", false),
        (4, false, "", "", false),
        (5, true, "", "Nickname 2", false),
        (6, true, "Nickname 1", "Nickname 2", false),
        (7, true, "Nickname 1", "", false),
        (8, true, "", "", false),
        (9, false, "Nickname 1", "Nickname 2", true),
    ] {
        let path = std::env::temp_dir().join(format!(
            "vesta-sgp23-nickname-{sequence}-{}.redb",
            std::process::id()
        ));
        init(&path, parse_eid(EID1).unwrap()).unwrap();
        let db = Store::open(&path).unwrap();
        insert_profile(
            &db,
            OPERATIONAL_PROFILE_1,
            2,
            enabled,
            &vesta_card::FIRST_ISDP_AID,
        );
        db.execute(profile_records::SET_PROFILES_NICKNAME_BY_ALL, [initial])
            .unwrap();
        drop(db);

        let mut host = Host::open(&path, None).unwrap();
        assert_eq!(initialize(&mut host), 1);
        let target = if missing { unknown.as_slice() } else { &iccid };
        let request = [
            der::wrap(0x5a, target),
            der::wrap(0x90, requested.as_bytes()),
        ]
        .concat();
        assert_eq!(
            command(&mut host, 0xbf29, &request),
            [0xbf, 0x29, 3, 0x80, 1, u8::from(missing), 0x90, 0],
            "sequence #{sequence:02}"
        );
        let check = |host: &mut Host| {
            let response = command(host, 0xbf2d, &selector);
            let mut entry = response.strip_suffix(&[0x90, 0]).unwrap();
            for tag in [0xbf2d, 0xa0, 0xe3] {
                entry = der::single(entry, tag).unwrap();
            }
            assert_eq!(der::next(&mut entry, 0x5a).unwrap().value, iccid);
            der::next(&mut entry, 0x4f).unwrap();
            assert_eq!(
                der::next(&mut entry, 0x9f70).unwrap().value,
                [u8::from(enabled)]
            );
            let expected = if missing { initial } else { requested };
            if !expected.is_empty() {
                assert_eq!(
                    der::next(&mut entry, 0x90).unwrap().value,
                    expected.as_bytes()
                );
            }
            while !entry.is_empty() {
                assert_ne!(der::take(&mut entry).unwrap().tag, 0x90);
            }
        };
        check(&mut host);
        drop(host);
        let mut reopened = Host::open(&path, None).unwrap();
        assert_eq!(initialize(&mut reopened), 1);
        check(&mut reopened);
        drop(reopened);
        std::fs::remove_file(path).unwrap();
    }
}

fn store_two_blocks(host: &mut Host, channel: u8, request: &[u8]) -> Vec<u8> {
    let (first, last) = request.split_at(255);
    let mut start = vec![0x80 | channel, 0xe2, 0x11, 0, 255];
    start.extend_from_slice(first);
    start.push(0);
    assert_eq!(host.transmit(&start), [0x90, 0]);
    let mut end = vec![
        0x80 | channel,
        0xe2,
        0x91,
        1,
        last.len().try_into().unwrap(),
    ];
    end.extend_from_slice(last);
    end.push(0);
    host.transmit(&end)
}

/// SGP.22 §5.7.21 limits a UTF8String to 64 characters.
#[test]
fn nickname_character_limit_survives_segmented_store_and_reopen() {
    use crate::der::wrap;

    let path = std::env::temp_dir().join(format!("vesta-nick-limit-{}.redb", std::process::id()));
    let iccid = hex("989209012143658709f5");
    init(&path, parse_eid(EID1).unwrap()).unwrap();
    let db = Store::open(&path).unwrap();
    insert_profile(
        &db,
        OPERATIONAL_PROFILE_1,
        2,
        false,
        &vesta_card::FIRST_ISDP_AID,
    );
    drop(db);
    let nickname = "🌍".repeat(64);
    let mut invalid_utf8 = nickname.as_bytes().to_vec();
    invalid_utf8.pop();
    let mut host = Host::open(&path, None).unwrap();
    let channel = initialize(&mut host);
    for (value, expected) in [
        (nickname.as_bytes().to_vec(), hex("bf29038001009000")),
        ([nickname.as_bytes(), b"a"].concat(), hex("6a80")),
        (invalid_utf8, hex("6a80")),
    ] {
        let request = wrap(0xbf29, &[wrap(0x5a, &iccid), wrap(0x90, &value)].concat());
        assert_eq!(store_two_blocks(&mut host, channel, &request), expected);
    }
    drop(host);
    let mut reopened = Host::open(&path, None).unwrap();
    let channel = initialize(&mut reopened);
    assert_eq!(channel, 1);
    let mut reply = command(&mut reopened, 0xbf2d, &wrap(0x5c, &[0x90]));
    while let [.., 0x61, le] = reply.as_slice() {
        let next = reopened.transmit(&[channel, 0xc0, 0, 0, *le]);
        reply.truncate(reply.len() - 2);
        reply.extend(next);
    }
    let entry = wrap(0xe3, &wrap(0x90, nickname.as_bytes()));
    assert_eq!(
        reply,
        [wrap(0xbf2d, &wrap(0xa0, &entry)), hex("9000")].concat()
    );
    drop(reopened);
    std::fs::remove_file(path).unwrap();
}

/// SGP.22 §§5.7.2–4. A complete DNS name may require two STORE DATA blocks.
#[test]
fn long_default_dp_preserves_the_configured_discovery_roots_after_reopen() {
    use crate::der::wrap;
    let path = std::env::temp_dir().join(format!("vesta-long-dp-{}.redb", std::process::id()));
    let domain = [
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61),
    ]
    .join(".");
    assert_eq!(domain.len(), 253);
    let long_root = domain.replace('d', "R");
    let roots = ["first.example", long_root.as_str(), "third.example"];
    let integrated = TreInfo::new(Some("1.3.6.1.4.1.32473/Test"), false).unwrap();
    for (discoveries, ports, tre, reason) in [
        (&[][..], None, None, "at least one Root SM-DS"),
        (
            &roots[..],
            Some(MepPorts {
                total: 2,
                mode: MepMode::B,
            }),
            None,
            "MEP",
        ),
        (&roots[..], None, Some(integrated), "discrete TRE"),
        (
            &["first.example", "FIRST.EXAMPLE."][..],
            None,
            None,
            "duplicate Root SM-DS",
        ),
    ] {
        let error = personalise(
            &path,
            &FactoryConfig {
                removable: true,
                root_ds: discoveries.iter().copied().map(String::from).collect(),
                ports,
                tre,
                ..FactoryConfig::for_test(EID1.parse().unwrap())
            },
        )
        .unwrap_err();
        assert!(error.to_string().contains(reason), "{error}");
        assert!(!path.exists());
    }
    personalise(
        &path,
        &FactoryConfig {
            removable: true,
            root_ds: roots.map(String::from).into(),
            ..FactoryConfig::for_test(EID1.parse().unwrap())
        },
    )
    .unwrap();
    let mut host = Host::open(&path, None).unwrap();
    let channel = initialize(&mut host);
    for (address, expected) in [
        (domain.clone(), hex("bf3f038001009000")),
        (format!("{domain}e"), hex("6a80")),
    ] {
        let request = wrap(0xbf3f, &wrap(0x80, address.as_bytes()));
        assert_eq!(store_two_blocks(&mut host, channel, &request), expected);
    }
    drop(host);
    let mut host = host_with_test_identity(&path);
    let channel = initialize(&mut host);
    if vesta_card::RSP_V3 {
        let reply = store(&mut host, channel, "bf2200");
        let info = der::single(reply.strip_suffix(&[0x90, 0]).unwrap(), 0xbf22).unwrap();
        assert_eq!(field(info, 0x8d), [7, 0x80]);
    }
    let extra = wrap(
        0xa2,
        &[
            wrap(0x0c, roots[1].as_bytes()),
            wrap(0x0c, roots[2].as_bytes()),
        ]
        .concat(),
    );
    let mut root_fields = wrap(0x81, roots[0].as_bytes());
    if vesta_card::RSP_V3 {
        root_fields.extend(extra);
    }
    // The SGP.26 identity adds its named verification authority on this open.
    let authority = [
        wrap(0x80, &hex("f54172bdf98a95d65cbeb88a38a1c11d800a85c3")),
        wrap(0x81, b"Test CI"),
    ]
    .concat();
    let mut fields = [wrap(0x80, domain.as_bytes()), root_fields.clone()].concat();
    if vesta_card::RSP_V3 {
        fields.extend(wrap(0xa4, &wrap(0x30, &authority)));
    }
    let expected = wrap(0xbf3c, &fields);
    // With both 253-byte addresses present, the first continuation is 6100.
    fn check_address_response(host: &mut Host, channel: u8, mut expected: &[u8]) {
        let mut reply = store(host, channel, "bf3c00");
        while expected.len() > 256 {
            let (chunk, status) = reply.split_at(256);
            assert_eq!(chunk, &expected[..256]);
            expected = &expected[256..];
            let le = if expected.len() >= 256 {
                0
            } else {
                expected.len() as u8
            };
            assert_eq!(status, [0x61, le]);
            reply = host.transmit(&[channel, 0xc0, 0, 0, le]);
        }
        assert_eq!(reply.strip_suffix(&[0x90, 0]), Some(expected));
    }
    check_address_response(&mut host, channel, &expected);
    assert_eq!(
        store(&mut host, channel, "bf3f028000"),
        hex("bf3f038001009000")
    );
    drop(host);
    let mut host = Host::open(&path, None).unwrap();
    let channel = initialize(&mut host);
    check_address_response(&mut host, channel, &wrap(0xbf3c, &root_fields));
    drop(host);
    std::fs::remove_file(path).unwrap();
}

/// APDU-level portions of §4.2.24.2.4, .6 and .8, sequence #01.
#[test]
fn mep_empty_memory_reset_on_the_command_port() {
    for (mode, priority, highest) in [
        (MepMode::A1, "010203", 2),
        (MepMode::A2, "020103", 2),
        (MepMode::B, "030102", 1),
    ] {
        let path =
            std::env::temp_dir().join(format!("vesta-sgp23-{mode:?}-{}.redb", std::process::id()));
        personalise(
            &path,
            &FactoryConfig {
                ports: Some(MepPorts {
                    total: highest + 1,
                    mode,
                }),
                ..FactoryConfig::for_test(EID1.parse().unwrap())
            },
        )
        .unwrap();
        let mut host = Host::open(&path, None).unwrap();
        assert!(host.card.profiles().is_empty());
        let atr = host.power_on();
        assert_eq!(&atr[3..8], &hex("80a1453fc6"));
        assert_eq!(atr[8] & 1, 1); // Global TB following T=15 advertises LSI support.
        host.set_protocol(vesta_ccid::Protocol::T1 {
            ifsc: 32,
            ifsd: 32,
            nad: 0,
        });
        let configure = hex(&format!("807c04000e8001028101009003{priority}91010200"));
        let mode_byte = mode as u8;
        assert_eq!(
            host.transmit(&configure),
            [0x80, 1, highest, 0x90, 2, mode_byte, mode_byte, 0x91, 1, 2, 0x90, 0]
        );
        for port in 0..=highest {
            assert_eq!(host.transmit(&[0x80, 0x7c, 0, port]), [0x90, 0]);
            let mf = host.transmit(&hex("00a40004023f0000"));
            assert!(der::single(mf.strip_suffix(&[0x90, 0]).unwrap(), 0x62).is_ok());
            assert_eq!(host.transmit(&hex("80aa000007a9058100830107")), [0x90, 0]);
            assert_eq!(host.transmit(&hex("8010000024ffffffffffff1fffff0302ffff9fffefdfff0fff0fffff0fff03003f7fff03ffff003000")), [0x90,0]);
        }
        assert_eq!(host.transmit(&[0x80, 0x7c, 0, 0]), [0x90, 0]);
        let channel = open_isdr(&mut host);
        assert_eq!(
            store(&mut host, channel, "bf340482020780"),
            hex("bf34038001019000")
        );
        drop(host);
        std::fs::remove_file(path).unwrap();
    }
}

/// SGP.22 §§5.7.16–18: the alternative APDU has the same durable effects.
#[test]
#[ignore = "requires the identity and TS.48 UPP in VESTA_TEST_LAB"]
fn sep_case3_persists_profile_state_and_each_configured_notification() {
    use crate::der::{uint64, wrap};

    let lab = std::path::PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
    let identity_dir = lab.join("identity");
    let identity = (identity_dir.as_path(), "localhost:18443");
    let upp = std::fs::read(lab.join("smdpp-data/upp/VESTA.der")).unwrap();
    let iccid = wire_iccid(&profile_image(&upp).unwrap());
    let path = std::env::temp_dir().join(format!("vesta-case3-events-{}.redb", std::process::id()));
    init(&path, parse_eid(EID1).unwrap()).unwrap();
    let db = Store::open(&path).unwrap();
    insert_profile(&db, &upp, 2, false, &vesta_card::FIRST_ISDP_AID);
    db.execute(
        profile_records::SEED_MANAGEMENT_SUBSCRIPTION,
        [iccid.as_slice()],
    )
    .unwrap();
    bind_download_signers(&db, identity);
    drop(db);

    let mut expected = Vec::new();
    for (tag, event, repeated, state) in [
        (0xbf31, 0x40u8, [0x69, 0x85], Some(true)),
        (0xbf32, 0x20, [0x69, 0x85], Some(false)),
        (0xbf33, 0x10, [0x6a, 0x82], None),
    ] {
        let mut host = Host::open(&path, Some(identity)).unwrap();
        let channel = initialize(&mut host);
        let selector = wrap(0x5a, &iccid);
        let fields = if tag == 0xbf33 {
            selector
        } else {
            [wrap(0xa0, &selector), wrap(0x81, &[0])].concat()
        };
        let body = wrap(tag, &fields);
        let mut apdu = vec![
            0x80 | channel,
            0xe2,
            0x90,
            0,
            body.len().try_into().unwrap(),
        ];
        apdu.extend(body);
        assert_eq!(host.transmit(&apdu), [0x90, 0]);
        assert_eq!(host.transmit(&apdu), repeated);
        drop(host);

        expected.push(wrap(
            0xbf2f,
            &[
                uint64(0x80, expected.len() as u64 + 1),
                wrap(0x81, &[event.trailing_zeros() as u8, event]),
                wrap(0x0c, b"notify.example"),
                wrap(0x5a, &iccid),
            ]
            .concat(),
        ));
        let mut host = Host::open(&path, Some(identity)).unwrap();
        assert_eq!(initialize(&mut host), 1);
        assert_eq!(
            host.card
                .profiles()
                .iter()
                .find(|p| p.wire_iccid() == iccid)
                .map(|p| p.enabled),
            state
        );
        assert_eq!(
            command(&mut host, 0xbf28, &[]),
            [wrap(0xbf28, &wrap(0xa0, &expected.concat())), vec![0x90, 0]].concat()
        );
    }
    std::fs::remove_file(path).unwrap();
}

/// SGP.23-1 §4.2.24.2.1 #01–04, with TS.48-derived Profiles.
#[test]
#[ignore = "requires the SGP.26 identity and TS.48 UPP in VESTA_TEST_LAB"]
fn sep_memory_reset_for_operational_profiles_and_default_address() {
    use crate::der::wrap;
    const ROOT: &str = "testrootsmds.example.com";
    const DP: &str = "testsmdpplus1.example.com";
    fn free_nvm(host: &mut Host) -> u32 {
        let reply = command(host, 0xbf22, &[]);
        let info = der::single(reply.strip_suffix(&[0x90, 0]).unwrap(), 0xbf22).unwrap();
        u32::from_be_bytes(field(field(info, 0x84), 0x82).try_into().unwrap())
    }

    let lab = std::path::PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
    let identity_dir = lab.join("identity");
    let identity = (identity_dir.as_path(), "localhost:18443");
    let upp = std::fs::read(lab.join("smdpp-data/upp/VESTA.der")).unwrap();
    let second = with_iccid_suffix(&upp, 0x58);
    let first_iccid = wire_iccid(&profile_image(&upp).unwrap());
    let rat = RulesAuthorisationTable::parse(&hex(DEFAULT_RAT)).unwrap();
    let notification = wrap(
        0xbf2f,
        &[
            der::uint64(0x80, 1),
            wrap(0x81, &[4, 0x10]),
            wrap(0x0c, DP.as_bytes()),
            wrap(0x5a, &first_iccid),
        ]
        .concat(),
    );

    for (sequence, bits, remove_profiles, restore_address) in [
        (1, [7, 0x80], true, false),
        (2, [7, 0x80], true, false),
        (3, [5, 0x20], false, true),
        (4, [5, 0xa0], true, true),
    ] {
        let path = std::env::temp_dir().join(format!(
            "vesta-reset-sep-{sequence}-{}.redb",
            std::process::id()
        ));
        personalise(
            &path,
            &FactoryConfig {
                root_ds: vec![ROOT.into()],
                rat: Some(rat.clone()),
                ..FactoryConfig::for_test(EID1.parse().unwrap())
            },
        )
        .unwrap();
        let db = Store::open(&path).unwrap();
        let enabled = sequence == 2;
        insert_profile(&db, &upp, 2, enabled, &vesta_card::FIRST_ISDP_AID);
        if !enabled {
            let second_aid = vesta_card::isdp_aid(0x11).unwrap();
            insert_profile(&db, &second, 2, false, &second_aid);
            db.execute(
                profile_records::SET_PROFILES_NICKNAME_BY_AID,
                [second_aid.as_slice()],
            )
            .unwrap();
        }
        db.execute(
            profile_records::INSERT_SUBSCRIPTIONS_BY_ALL,
            fields![first_iccid.as_slice(), DP],
        )
        .unwrap();
        bind_download_signers(&db, identity);
        drop(db);
        let mut host = Host::open(&path, Some(identity)).unwrap();
        assert_eq!(initialize(&mut host), 1);
        let factory_addresses = command(&mut host, 0xbf3c, &[]);
        assert_eq!(
            command(&mut host, 0xbf3f, &wrap(0x80, DP.as_bytes())),
            hex("bf3f038001009000")
        );
        let configured = command(&mut host, 0xbf3c, &[]);
        assert_ne!(configured, factory_addresses);
        let before = command(&mut host, 0xbf2d, &[]);
        assert!(before.ends_with(&[0x90, 0]));
        let installed_space = free_nvm(&mut host);
        let [sw1, sw2] = if enabled { [0x91, 11] } else { [0x90, 0] };
        assert_eq!(
            command(&mut host, 0xbf34, &wrap(0x82, &bits)),
            [0xbf, 0x34, 3, 0x80, 1, 0, sw1, sw2]
        );
        if enabled {
            assert_eq!(
                host.transmit(&hex("801200000b")),
                hex("d0098103010104820281829000")
            );
            assert_eq!(initialize(&mut host), 1);
            assert_eq!(
                command(&mut host, 0xbf43, &[]),
                [hex(DEFAULT_RAT), vec![0x90, 0]].concat()
            );
        }
        let expected_directory = if remove_profiles {
            hex("bf2d02a0009000")
        } else {
            before
        };
        let expected_addresses = if restore_address {
            factory_addresses
        } else {
            configured
        };
        let entries = if remove_profiles {
            notification.as_slice()
        } else {
            &[]
        };
        let expected_notifications = [wrap(0xbf28, &wrap(0xa0, entries)), vec![0x90, 0]].concat();

        for check_after_reopen in [false, true] {
            if check_after_reopen {
                drop(host);
                host = Host::open(&path, Some(identity)).unwrap();
                assert_eq!(initialize(&mut host), 1);
            }
            assert_eq!(command(&mut host, 0xbf2d, &[]), expected_directory);
            assert_eq!(command(&mut host, 0xbf28, &[]), expected_notifications);
            assert_eq!(command(&mut host, 0xbf3c, &[]), expected_addresses);
            let available = free_nvm(&mut host);
            if remove_profiles {
                assert!(available > installed_space);
            } else {
                assert_eq!(available, installed_space);
            }
        }
        drop(host);
        std::fs::remove_file(path).unwrap();
    }
}
