use super::*;
use crate::der::{take, wrap};
use crate::host::Host;
use crate::personalisation::init as init_card;
use std::{
    path::{Path, PathBuf},
    process::Command,
};
use vesta_ccid::ReaderCard;

const USIM: [u8; 12] = [0xa0, 0, 0, 0, 0x87, 0x10, 2, 0xff, 0x49, 0xff, 5, 0x89];

#[test]
fn test_imsi_matches_ts_34_108_suffix_ranges_and_ef_encoding() {
    for (first, second) in [(0x09, 0x10), (0x49, 0x24)] {
        let mut imsi = [0x08, first, second, 0x10, 0x23, 0x45, 0x67, 0, 0];
        for suffix in 0..1000 {
            let hundreds = (suffix / 100) as u8;
            let tens = (suffix / 10 % 10) as u8;
            let units = (suffix % 10) as u8;
            imsi[7] = hundreds << 4 | 8;
            imsi[8] = units << 4 | tens;
            // The eight ranges occupy alternate blocks of 63 decimal suffixes.
            assert_eq!(test_imsi(&imsi), suffix / 63 % 2 == 1, "{imsi:02x?}");
        }
        assert!(!test_imsi(&imsi[..8]));
        assert!(!test_imsi(&[&imsi[..], &[0]].concat()));
        for byte in 4..9 {
            for invalid in [0xfa, 0xa0, 0x0a] {
                let mut malformed = imsi;
                malformed[byte] = invalid;
                assert!(!test_imsi(&malformed), "{malformed:02x?}");
            }
        }
    }
}

fn archived() -> Vec<u8> {
    let zip = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../vesta-testkit/fixtures/standards/GSMA_TS48_eSIM_GTP_Profile_Package-v2.0.zip");
    let out = Command::new("unzip")
        .arg("-p")
        .arg(zip)
        .arg("TS48 V2 eSIM_GTP_SAIP2.1_NoBERTLV.rename2der")
        .output()
        .unwrap();
    assert!(out.status.success());
    out.stdout
}
fn card(path: &Path, upp: &[u8]) -> Host {
    init_card(path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    install_card(path, upp)
}
fn install_card(path: &Path, upp: &[u8]) -> Host {
    let db = Connection::open(path).unwrap();
    crate::restart_tests::insert_profile(&db, upp, 2, true, &vesta_card::FIRST_ISDP_AID);
    Host::open(path, None).unwrap()
}
fn select(host: &mut Host) {
    assert_eq!(host.power_on(), vesta_card::ATR);
    let mut select = vec![0, 0xa4, 4, 12, 12];
    select.extend(USIM);
    assert_eq!(host.transmit(&select), [0x90, 0]);
}
fn req(rand: [u8; 16], autn: &[u8]) -> Vec<u8> {
    let mut cmd = vec![0, 0x88, 0, 0x81, 34, 16];
    cmd.extend(rand);
    cmd.push(16);
    cmd.extend(autn);
    cmd.push(0);
    cmd
}
fn temp(s: &str) -> PathBuf {
    let mut nonce = [0; 16];
    openssl::rand::rand_bytes(&mut nonce).unwrap();
    std::env::temp_dir().join(format!(
        "vesta-aka-{s}-{:032x}.db",
        u128::from_be_bytes(nonce)
    ))
}
#[test]
fn ts48_test_usim_normal_mac_failure_and_resynchronisation() {
    let path = temp("xor");
    let mut host = card(&path, &archived());
    select(&mut host);
    // RAND=00..00, so the public fixture's K XOR RAND gives bytes 00..0f.
    let rand = [0; 16];
    let mut autn = [3, 4, 5, 6, 6, 0x28, 0x80, 0, 0, 1, 2, 3, 5, 0x25, 0x86, 7];
    // Selecting MF preserves the active application, but authentication also
    // requires its directory. A rejected request must not advance SQN.
    assert_eq!(host.transmit(&[0, 0xa4, 0, 12, 2, 0x3f, 0]), [0x90, 0]);
    assert_eq!(host.transmit(&req(rand, &autn)), [0x69, 0x85]);
    assert_eq!(host.transmit(&[0, 0xa4, 0, 12, 2, 0x7f, 0xff]), [0x90, 0]);
    let reply = host.transmit(&req(rand, &autn));
    assert_eq!(&reply[..2], &[0xdb, 16]);
    let xd: [u8; 16] = core::array::from_fn(|i| i as u8);
    assert_eq!(&reply[2..18], xd);
    assert_eq!(
        &reply[18..35],
        &[16, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0]
    );
    assert_eq!(
        &reply[35..52],
        &[16, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0, 1]
    );
    assert_eq!(&reply[52..], &[8, 0, 0, 0, 0, 0, 0, 0, 0, 0x90, 0]);
    let gsm = [&[0, 0x88, 0, 0x80, 17, 16][..], &rand, &[0]].concat();
    assert_eq!(
        host.transmit(&gsm),
        [4, 0, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0x90, 0]
    );
    autn[15] ^= 1;
    assert_eq!(host.transmit(&req(rand, &autn)), [0x98, 0x62]);
    autn[6..8].copy_from_slice(&[0xff, 0xff]);
    autn[14..16].copy_from_slice(&[0xf9, 0xf8]);
    assert_eq!(
        host.transmit(&req(rand, &autn)),
        [0xdc, 14, 3, 4, 5, 6, 6, 0x28, 0, 1, 2, 3, 5, 0x25, 6, 7, 0x90, 0]
    );
    drop(host);
    std::fs::remove_file(path).unwrap();
}
fn with_mapped_isim(fields: &[u8], sqn_options: &[u8]) -> Vec<u8> {
    let upp = archived();
    let mut input = upp.as_slice();
    let mut custom = vec![];
    let mut first = true;
    while !input.is_empty() {
        let pe = take(&mut input).unwrap();
        if pe.tag == 0xa4 {
            let mut body = pe.value;
            let header = next(&mut body, 0xa0).unwrap();
            let params = if first {
                first = false;
                [wrap(0xa1, &wrap(0xa1, fields)), sqn_options.to_vec()].concat()
            } else {
                let mapping = [wrap(0x80, &[6]), wrap(0x81, &USIM)].concat();
                wrap(0xa1, &wrap(0xa0, &mapping))
            };
            custom.extend(wrap(0xa4, &[header.raw, &params].concat()));
        } else {
            custom.extend(pe.raw);
        }
    }
    custom
}

#[test]
fn service_bindings_follow_the_saip_key_owner_and_preserve_shared_replay_state() {
    const ICCID: &str = "89000123456789012341";
    const CSIM: &str = "a0000003431002f310ffff89020000ff";
    const ISIM: &str = "a0000000871004ff49ff0589";
    let hex = |s| crate::cli::parse_hex_octets(s).unwrap();
    let fields = [
        wrap(0x80, &[1]),
        wrap(0x81, &[1]),
        wrap(0x82, &[0; 16]),
        wrap(0x83, &hex("cd63cb71954a9f4e48a5994e37a02baf")),
    ]
    .concat();
    let path = temp("ims-binding");
    let host = card(&path, &with_mapped_isim(&fields, &wrap(0x82, &[6])));
    // A service root can have been committed before the offline assignment.
    host.db
        .execute(
            "INSERT INTO csim_service_key(iccid,aid,service,service_key) VALUES(?,?,128,?)",
            params![
                crate::cli::parse_iccid(ICCID).unwrap(),
                hex(CSIM),
                hex("465b5ce8b199b49faa5f0a2ee238a6bc")
            ],
        )
        .unwrap();
    drop(host);
    let bind = |purpose, target| service_credentials::bind(&path, ICCID, CSIM, purpose, target);
    bind("ims", ISIM).unwrap();
    bind("ims", ISIM).unwrap();
    assert!(bind("ehrpd", "a0000000871002ff49ff0589").is_err());
    let mut host = Host::open(&path, None).unwrap();
    let owner: Vec<u8> = host
        .db
        .query_row("SELECT owner_aid FROM csim_aka_binding", [], |r| r.get(0))
        .unwrap();
    assert_eq!(owner, USIM);
    select(&mut host);
    let request =
        hex("00880081221023553cbe9637a89d218ae64dae47bf351055f328b43577b9b94a9ffac354dfafb300");
    let reply = host.transmit(&request);
    assert_eq!(&reply[..10], hex("db08a54211d5e3ba50bf"));
    assert!(reply.ends_with(&[0x90, 0]));
    assert_eq!(
        host.transmit(&hex("00a4040c0ca0000000871004ff49ff0589")),
        [0x90, 0]
    );
    let replay = host.transmit(&request);
    assert!(replay.starts_with(&[0xdc, 14]) && replay.ends_with(&[0x90, 0]));
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn tuak_known_answer_apdu_counter_rollback_and_deletion() {
    // TS 35.232 set 1. Personalise SQN Delta disabled for its large SQN.
    let topc = [
        0xbd, 0x04, 0xd9, 0x53, 0x0e, 0x87, 0x51, 0x3c, 0x5d, 0x83, 0x7a, 0xc2, 0xad, 0x95, 0x46,
        0x23, 0xa8, 0xe2, 0x33, 0x0c, 0x11, 0x53, 0x05, 0xa7, 0x3e, 0xb4, 0x5d, 0x1f, 0x40, 0xcc,
        0xcb, 0xff,
    ];
    let fields = [
        wrap(0x80, &[2]),
        wrap(0x81, &[0]),
        wrap(0x82, &[0xab; 16]),
        wrap(0x83, &topc),
        wrap(0x86, &[0, 0, 2]),
    ]
    .concat();
    let path = temp("tuak");
    let mut host = card(&path, &with_mapped_isim(&fields, &wrap(0x82, &[6])));
    select(&mut host);
    let mut autn = [
        0x60, 0x8e, 0x0f, 0x8a, 0x81, 0x45, 0xff, 0xff, 0xf9, 0xa5, 0x4e, 0x6a, 0xea, 0xa8, 0x61,
        0x8d,
    ];
    let request = req([0x42; 16], &autn);
    for (table, failure) in [
        ("aka_sequence", "ABORT,'fixture'"),
        ("aka_uses", "IGNORE"),
        ("aka_sequence", "IGNORE"),
    ] {
        host.db
            .execute_batch(&format!(
                "CREATE TEMP TRIGGER fail_write BEFORE INSERT ON {table}
                 BEGIN SELECT RAISE({failure}); END;"
            ))
            .unwrap();
        assert_eq!(host.transmit(&request), [0x65, 0x81], "{table}");
        drop(host);
        host = Host::open(&path, None).unwrap();
        let rows: usize = host
            .db
            .query_row(
                "SELECT (SELECT count(*) FROM aka_uses)+(SELECT count(*) FROM aka_sequence)",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(rows, 0);
        select(&mut host);
    }
    let reply = host.transmit(&request);
    assert_eq!(&reply[..6], &[0xdb, 4, 0x65, 0x7a, 0xcd, 0x64]);
    assert_eq!(&reply[reply.len() - 2..], [0x90, 0]);
    autn[15] ^= 1;
    assert_eq!(host.transmit(&req([0x42; 16], &autn)), [0x98, 0x62]);
    drop(host);
    let mut host = Host::open(&path, None).unwrap();
    select(&mut host);
    assert_eq!(host.transmit(&request), [0x6f, 0]);
    host.db.execute("DELETE FROM profiles", []).unwrap();
    assert_eq!(
        host.db
            .query_row(
                "SELECT (SELECT count(*) FROM aka_sequence)+(SELECT count(*) FROM aka_uses)",
                [],
                |r| r.get::<_, u32>(0)
            )
            .unwrap(),
        0
    );
    drop(host);
    std::fs::remove_file(path).unwrap();
}
#[test]
fn eaka_file_controls_usim_resynchronisation_across_reopen() {
    let hex = |s| crate::cli::parse_hex_octets(s).unwrap();
    let fields = [
        wrap(0x80, &[1]),
        wrap(0x81, &[1]),
        wrap(0x82, &hex("465b5ce8b199b49faa5f0a2ee238a6bc")),
        wrap(0x83, &hex("cd63cb71954a9f4e48a5994e37a02baf")),
    ]
    .concat();
    let mut package = with_mapped_isim(&fields, &wrap(0x82, &[6]));
    let end = package.split_off(package.len() - 9);
    // Provision EF.eAKA under the USIM with the TS.48 ADM access rule.
    let create = hex("80027fd062128202412183026f018b036f06038001018800810101");
    let files = wrap(0xa1, &wrap(0x30, &create));
    package.extend(wrap(0xa1, &[&hex("a005800081017e")[..], &files].concat()));
    package.extend(end);
    let path = temp("eaka");
    let mut host = card(&path, &package);
    select(&mut host);
    let request =
        hex("00880081221023553cbe9637a89d218ae64dae47bf351055f328b43577b9b94a9ffac354dfafb300");
    let success = host.transmit(&request);
    assert_eq!(&success[..10], hex("db08a54211d5e3ba50bf"));
    assert!(success.ends_with(&[0x90, 0]));
    assert_eq!(
        host.transmit(&request),
        hex("dc0e358a6a34e5e4cf44e93596e355c69000")
    );

    // Switch only the EF support flag. Reopening must preserve both EF and SQN.
    for command in [
        "0020000a083535353535353535",
        "00a4000c026f01",
        "00d600000100",
    ] {
        assert_eq!(host.transmit(&hex(command)), [0x90, 0], "{command}");
    }
    drop(host);
    let mut host = Host::open(&path, None).unwrap();
    select(&mut host);
    assert_eq!(
        host.transmit(&request),
        hex("dc0eba853f3c123ccf44e93596e355c69000")
    );
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn milenage_replay_state_commits_before_reply_and_survives_reopen() {
    let path = temp("mil");
    let key: [u8; 16] = core::array::from_fn(|n| n as u8);
    let opc = [0x31; 16];
    let fields = [
        wrap(0x80, &[1]),
        wrap(0x81, &[1]),
        wrap(0x82, &key),
        wrap(0x83, &opc),
    ]
    .concat();
    let custom = with_mapped_isim(&fields, &[]);
    let mut host = card(&path, &custom);
    select(&mut host);
    let m = Algorithm::Milenage(Milenage::new(key, opc));
    let rand = [0x0b; 16];
    let out = m.outputs(rand).unwrap();
    let sqn = [0, 0, 0, 0, 1, 2];
    let mut autn = [0; 16];
    for i in 0..6 {
        autn[i] = sqn[i] ^ out.ak[i];
    }
    autn[6..8].copy_from_slice(&[0x80, 0]);
    autn[8..].copy_from_slice(&m.mac(rand, sqn, [0x80, 0], false).unwrap());
    let req = req(rand, &autn);
    let ok = host.transmit(&req);
    assert_eq!(&ok[..2], [0xdb, 8]);
    assert_eq!(&ok[2..10], out.res);
    assert_eq!(&ok[ok.len() - 2..], [0x90, 0]);
    let mut verify = [0, 0x28, 0, 1, 8, b'0', b'0', b'0', b'0', 255, 255, 255, 255];
    assert_eq!(host.transmit(&verify), [0x90, 0]);
    drop(host);
    let mut host = Host::open(&path, None).unwrap();
    select(&mut host);
    assert_eq!(host.transmit(&req), [0x69, 0x82]);
    verify[1] = 0x20;
    assert_eq!(host.transmit(&verify), [0x90, 0]);
    let reply = host.transmit(&req);
    let mut expected = vec![0xdc, 14];
    expected.extend(sqn.iter().zip(out.ak_star).map(|(s, k)| s ^ k));
    expected.extend(m.mac(rand, sqn, [0; 2], true).unwrap());
    expected.extend([0x90, 0]);
    assert_eq!(reply, expected);
    let mut isim = USIM;
    isim[6] = 4;
    let select = [&[0, 0xa4, 4, 12, 12][..], &isim].concat();
    assert_eq!(host.transmit(&select), [0x90, 0]);
    assert_eq!(host.transmit(&req), expected);
    assert_eq!(validate_profile(&host.card.profiles()[0].image, 0), Ok(()));
    // A 256-bit operational key outside the TS 34.108 IMSI range is only
    // legal in a non-test profile.
    let mut image = crate::host::profile_image(&custom).unwrap();
    let fields = [
        wrap(0x80, &[2]),
        wrap(0x81, &[1]),
        wrap(0x82, &[0xff; 32]),
        wrap(0x83, &[0; 32]),
    ]
    .concat();
    image
        .provisioning
        .iter_mut()
        .find(|pe| pe.tag == 0xa4)
        .unwrap()
        .encoded_fields = wrap(0xa1, &wrap(0xa1, &fields));
    let usim_path = image.adf(&USIM).unwrap().path.clone();
    assert_eq!(validate_profile(&image, 0), Ok(()));
    image.contents_mut(&usim_path, 0x6f07).unwrap()[1] = 0x19;
    assert_eq!(validate_profile(&image, 2), Ok(()));
    assert_eq!(
        validate_profile(&image, 0),
        Err(ValidationError::InvalidTestKey)
    );
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires VESTA_TEST_LAB generated by prepare-lab.py"]
fn controlled_suci_apdu_selection_pin_and_reset() {
    let lab = PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
    let upp = std::fs::read(lab.join("smdpp-data/upp/VESTA-SUCI.der")).unwrap();
    // Exercise service 142 on the same installed tree. The TS.48 fixture
    // predates its UST octet. Service 146 additionally requires EF.NID.
    let mut image = crate::host::profile_image(&upp).unwrap();
    let root = &image.adf(&USIM).unwrap().path;
    let ust = image.content_id(root, 0x6f38).unwrap();
    image.files[ust].data.resize(19, 0);
    image.files[ust].data[17] |= 0x20;
    let nai = b"type0.rid0.schid0.userid0123456063@5gc-nswo.mnc001.mcc001.3gppnetwork.org";
    assert_eq!(
        crate::suci::identity(&image, &USIM, 2).unwrap(),
        wrap(0xa1, &[&[1], nai.as_slice()].concat())
    );
    image.files[ust].data[18] |= 2;
    assert_eq!(crate::suci::identity(&image, &USIM, 2), Err(Sw::CONDITIONS));
    let path = temp("suci");
    let mut host = card(&path, &upp);
    select(&mut host);
    let cmd = [0x80, 0x78, 0, 1, 0];
    let expected = [
        0xa1, 0x0d, 1, 0, 0xf1, 0x10, 0xf0, 0xff, 0, 0, 0x10, 0x32, 0x54, 6, 0x36, 0x90, 0,
    ];
    assert_eq!(host.transmit(&cmd), expected);
    assert_eq!(host.transmit(&[0x80, 0x78, 0, 2, 0]), [0x69, 0x85]);
    assert_eq!(host.transmit(&cmd[..4]), [0x67, 0]);
    assert_eq!(host.transmit(&[0x80, 0x78, 0, 3, 0]), [0x6a, 0x86]);
    assert_eq!(host.transmit(&[0, 0xa4, 0, 12, 2, 0x3f, 0]), [0x90, 0]);
    assert_eq!(host.transmit(&cmd), [0x69, 0x85]);
    assert_eq!(host.transmit(&[0, 0xa4, 0, 12, 2, 0x7f, 0xff]), [0x90, 0]);
    let mut pin = [0, 0x28, 0, 1, 8, b'0', b'0', b'0', b'0', 255, 255, 255, 255];
    assert_eq!(host.transmit(&pin), [0x90, 0]);
    drop(host);
    let mut host = Host::open(&path, None).unwrap();
    select(&mut host);
    assert_eq!(host.transmit(&cmd), [0x69, 0x82]);
    pin[1] = 0x20;
    assert_eq!(host.transmit(&pin), [0x90, 0]);
    assert_eq!(host.transmit(&cmd), expected);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn aka_personalization_reports_the_source_element() {
    let mut image = crate::host::profile_image(&archived()).unwrap();
    let index = image
        .provisioning
        .iter()
        .position(|p| p.tag == 0xa4)
        .unwrap();
    let pe = &image.provisioning[index];
    let identification = Some(pe.identification);
    let fields = pe.encoded_fields.clone();
    let mut unsupported = fields.clone();
    let mut bad_size = fields.clone();
    let unknown_tag = [&fields[..], &[0x86, 0]].concat();
    let invalid_sqn = [&fields[..], &[0x83, 6, 0xff, 0, 0, 0, 0, 0]].concat();
    // TS.48 uses test algorithm 3 with a 16-byte key. Reinterpret this
    // valid DER structure with an unknown ID or an invalid TUAK TOPc.
    let alg = unsupported
        .windows(3)
        .position(|b| b == [0x80, 1, 3])
        .unwrap()
        + 2;
    unsupported[alg] = 4;
    bad_size[alg] = 2;
    for (encoded, status) in [
        (vec![0x81, 0], 5),
        (unsupported, 6),
        (bad_size, 3),
        (unknown_tag, 6),
        (invalid_sqn, 3),
    ] {
        image.provisioning[index].encoded_fields = encoded;
        assert_eq!(
            validate_profile(&image, 2),
            Err(ValidationError::Interpreter(PeStatus {
                offset: None,
                additional_information: None,
                status,
                identification
            }))
        );
    }
}

#[test]
fn mbms_file_installation_preserves_the_isim_file_with_the_same_fid() {
    use vesta_profile::{interpret_with_entropy, ApduTransport};

    // Add EF.MSK to the existing optional USIM template. An ISIM
    // uses the same FID 6FD7 for EF.GBANL and must keep that file.
    let package = archived();
    let mut input = package.as_slice();
    let mut elements = Vec::new();
    while !input.is_empty() {
        elements.push(take(&mut input).unwrap());
    }
    let package_with_msk = |mandated| {
        let mut result = Vec::new();
        for pe in &elements {
            if pe.tag == 0xb4 {
                let mut header = Vec::new();
                if mandated {
                    header.extend(wrap(0x80, &[]));
                }
                header.extend(wrap(0x81, &[42]));
                let mut fields = wrap(0xa0, &header);
                let mut remaining = pe.value;
                assert_eq!(take(&mut remaining).unwrap().tag, 0xa0);
                while !remaining.is_empty() {
                    let field = take(&mut remaining).unwrap();
                    if field.tag == 0xbf3a {
                        fields.extend(wrap(
                            0xbf38,
                            &wrap(0xa1, &[0x82, 4, 0x42, 0x21, 0, 16, 0x80, 1, 16]),
                        ));
                    }
                    fields.extend(field.raw);
                }
                result.extend(wrap(0xb4, &fields));
            } else {
                result.extend(pe.raw);
            }
        }
        result
    };
    let optional = package_with_msk(false);
    for mandated in [true, false] {
        let mut statuses = Vec::new();
        let result = interpret_with_entropy(
            &package_with_msk(mandated),
            ApduTransport::T0,
            crate::host::platform_entropy,
            |s| statuses.push(s),
        );
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].status, 0);
        let image = result.unwrap();
        assert_eq!(
            image.application_content(&USIM, 0x6fd7).unwrap(),
            &[0xff; 16]
        );
    }
    let mut isim = USIM;
    isim[6] = 4;
    let source = temp("mbms-upp");
    std::fs::write(&source, &optional).unwrap();
    for ports in [0, 1] {
        let path = temp("mbms");
        crate::personalisation::personalise(
            &path,
            vesta_card::Eid::EXAMPLE.into_bytes(),
            crate::personalisation::Personalisation {
                factory_tests: &[&source],
                ports: Some((ports, vesta_card::lsi::MepMode::B)),
                ..Default::default()
            },
        )
        .unwrap();
        let host = Host::open(&path, None).unwrap();
        let image = &host.card.profiles()[0].image;
        assert!(image.lookup(&USIM, 0x6fd7).is_some());
        assert!(image.lookup(&isim, 0x6fd7).is_some());
        drop(host);
        std::fs::remove_file(path).unwrap();
    }
    std::fs::remove_file(source).unwrap();
}

fn bootstrap_gba_usim(host: &mut Host) -> Vec<u8> {
    let challenge = [
        &[0, 0x88, 0, 0x84, 35, 0xdd, 16][..],
        &[0; 16],
        &[16],
        &[
            3, 4, 5, 6, 6, 0x28, 0x80, 0, 0x2a, 0x63, 0xc5, 0x7f, 0xca, 0x8a, 0xb6, 0xbb,
        ],
        &[0],
    ]
    .concat();
    assert_eq!(host.transmit(&challenge)[..2], [0xdb, 16]);
    assert_eq!(host.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, 0xd6]), [0x90, 0]);
    assert_eq!(
        host.transmit(&[0, 0xd6, 0, 17, 5, 3, b'b', b't', b'i', 0]),
        [0x90, 0]
    );
    challenge
}

fn gba_naf_command(name: u8) -> Vec<u8> {
    let mut naf = b"naf.example\x01\x00\x00\x00\x02".to_vec();
    naf[0] = name;
    let impi = b"test@ims.example";
    let mut cmd = vec![
        0,
        0x88,
        0,
        0x84,
        (naf.len() + impi.len() + 3) as u8,
        0xde,
        naf.len() as u8,
    ];
    cmd.extend(naf);
    cmd.push(impi.len() as u8);
    cmd.extend(impi);
    cmd.push(0);
    cmd
}

mod local_keys;
mod mbms;
mod voice_groups;

#[test]
#[ignore = "requires the controlled GBA order from prepare-lab.py"]
fn gba_naf_moves_the_private_key_when_the_public_record_was_edited() {
    let lab = PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
    let package = std::fs::read(lab.join("smdpp-data/upp/VESTA-GBA.der")).unwrap();
    let path = temp("gba-move");
    let mut host = card(&path, &package);
    select(&mut host);
    bootstrap_gba_usim(&mut host);
    let derive = gba_naf_command(b'n');
    let reply = host.transmit(&derive);
    assert_eq!(reply[..2], [0xdb, 32]);
    let list = host.card.profiles()[0]
        .image
        .application_content(&USIM, 0x6fda)
        .unwrap();
    let mut update = vec![0, 0xdc, 1, 4, 100];
    update.extend_from_slice(&list[..100]);
    update[7] = b'x'; // Change the first NAF's name in EF.GBANL.
    assert_eq!(
        host.transmit(&crate::cli::parse_hex_octets("0020000a083535353535353535").unwrap()),
        [0x90, 0]
    );
    assert_eq!(host.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, 0xda]), [0x90, 0]);
    assert_eq!(host.transmit(&update), [0x90, 0]);

    host.db.execute_batch(
        "CREATE TEMP TRIGGER retain_old_key BEFORE DELETE ON gba_naf BEGIN SELECT RAISE(IGNORE); END;"
    ).unwrap();
    assert_eq!(host.transmit(&derive), [0x65, 0x81]);
    drop(host);
    let mut host = Host::open(&path, None).unwrap();
    let records = |db: &Connection| -> (usize, usize) {
        db.query_row("SELECT count(*),min(record) FROM gba_naf", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .unwrap()
    };
    assert_eq!(records(&host.db), (1, 1));
    let list = host.card.profiles()[0]
        .image
        .application_content(&USIM, 0x6fda)
        .unwrap();
    assert_eq!(list[2], b'x');
    assert!(list[100..].iter().all(|b| *b == 0xff));
    select(&mut host);
    assert_eq!(host.transmit(&derive), reply);
    assert_eq!(records(&host.db), (1, 2));
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the controlled GBA order from prepare-lab.py"]
fn gba_record_replacement_internal_keys_and_storage_rollback() {
    let lab = PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
    let package = std::fs::read(lab.join("smdpp-data/upp/VESTA-GBA.der")).unwrap();
    let path = temp("gba-rollback");
    let mut host = card(&path, &package);
    host.card.signing_ids.push([0x23; 20]);
    let info2 = host.card.info2().unwrap();
    let mut fields = next(&mut info2.as_slice(), 0xbf22).unwrap().value;
    let capabilities = std::iter::from_fn(|| take(&mut fields).ok())
        .find(|field| field.tag == 0x85)
        .unwrap();
    assert_eq!(capabilities.value[2] & 0x38, 0x38); // USIM GBA, ISIM GBA and MBMS.
    select(&mut host);
    let challenge = bootstrap_gba_usim(&mut host);
    host.db
        .execute_batch(
            "CREATE TEMP TRIGGER skip_bootstrap BEFORE UPDATE ON gba_bootstrap
             BEGIN SELECT RAISE(IGNORE); END;",
        )
        .unwrap();
    assert_eq!(host.transmit(&challenge), [0x65, 0x81]);
    drop(host);
    let mut host = Host::open(&path, None).unwrap();
    let bp = host.card.profiles()[0]
        .image
        .application_content(&USIM, 0x6fd6)
        .unwrap();
    assert_eq!(&bp[17..22], b"\x03bti\0");
    select(&mut host);
    bootstrap_gba_usim(&mut host);
    for name in *b"nonp" {
        assert_eq!(host.transmit(&gba_naf_command(name))[..2], [0xdb, 32]);
    }
    let mut invalid = challenge.clone();
    invalid[39] ^= 1;
    assert_eq!(host.transmit(&invalid), [0x98, 0x62]);
    assert_eq!(host.transmit(&gba_naf_command(b'p'))[..2], [0xdb, 32]);
    let entries = |db: &Connection| {
        db.prepare("SELECT record,substr(naf,1,1),hex(internal_key) FROM gba_naf ORDER BY record")
            .unwrap()
            .query_map([], |r| {
                Ok((
                    r.get::<_, usize>(0)?,
                    r.get::<_, [u8; 1]>(1)?[0],
                    r.get::<_, String>(2)?,
                ))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
    };
    let before = entries(&host.db);
    assert_eq!(before.len(), 2);
    assert_eq!(
        before[0],
        (
            1,
            b'n',
            "B1C0F763E57E5E015EA2A7FD63E2C3F2CF1EB64D6B232603595BD6DE3123F5A6".into()
        )
    );
    assert_eq!(before[1].1, b'p');
    for failure in ["ABORT,'test'", "IGNORE"] {
        host.db
            .execute_batch(&format!(
                "CREATE TEMP TRIGGER fail_naf BEFORE INSERT ON gba_naf
             BEGIN SELECT RAISE({failure}); END;"
            ))
            .unwrap();
        assert_eq!(host.transmit(&gba_naf_command(b'q')), [0x65, 0x81]);
        drop(host);
        host = Host::open(&path, None).unwrap();
        assert_eq!(entries(&host.db), before);
        let list = host.card.profiles()[0]
            .image
            .application_content(&USIM, 0x6fda)
            .unwrap();
        assert_eq!((list[2], list[102]), (b'n', b'p'));
        select(&mut host);
    }
    assert_eq!(host.transmit(&gba_naf_command(b'q'))[..2], [0xdb, 32]);
    host.db.execute("DELETE FROM profiles", []).unwrap();
    assert!(entries(&host.db).is_empty());
    assert_eq!(
        host.db
            .query_row("SELECT count(*) FROM gba_bootstrap", [], |r| r
                .get::<_, usize>(0))
            .unwrap(),
        0
    );
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn mbms_in_header_or_usim_service_table_survives_reopen() {
    use vesta_profile::{interpret_with_entropy, ApduTransport};

    let original = archived();
    for (tag, mandated) in [(0xa0, true), (0xb3, true), (0xb3, false)] {
        let mut package = Vec::new();
        let mut input = original.as_slice();
        while !input.is_empty() {
            let pe = take(&mut input).unwrap();
            if pe.tag != tag {
                package.extend(pe.raw);
                continue;
            }
            let mut fields = pe.value;
            let mut body = Vec::new();
            while !fields.is_empty() {
                let field = take(&mut fields).unwrap();
                match (tag, field.tag) {
                    (0xa0, 0xa5) => {
                        let mut list = field.value.to_vec();
                        let offset = list.iter().position(|b| *b > 0x89).unwrap();
                        list.splice(offset..offset, [0x89, 0]);
                        body.extend(wrap(0xa5, &list));
                    }
                    (0xb3, 0xa0) if !mandated => body.extend(wrap(0xa0, &field.value[2..])),
                    (0xb3, 0xa8) => {
                        let mut ops = field.value;
                        let fcp = next(&mut ops, 0xa1).unwrap();
                        let mut ust = next(&mut ops, 0x83).unwrap().value.to_vec();
                        ust[8] |= 0x18; // Advertise GBA and MBMS.
                        body.extend(wrap(0xa8, &[fcp.raw, &wrap(0x83, &ust)].concat()));
                    }
                    _ => body.extend(field.raw),
                }
            }
            package.extend(wrap(tag, &body));
        }
        let mut statuses = Vec::new();
        let result = interpret_with_entropy(
            &package,
            ApduTransport::T0,
            crate::host::platform_entropy,
            |s| statuses.push(s),
        );
        let image = result.unwrap();
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].status, 0);
        let path = temp("mbms-ust-replay");
        let host = card(&path, &package);
        let table = image.application_content(&USIM, 0x6f38).unwrap();
        assert_eq!(
            host.card.profiles()[0]
                .image
                .application_content(&USIM, 0x6f38)
                .unwrap(),
            table
        );
        if tag == 0xb3 {
            assert_eq!(table[8] & 0x18, 0x18);
        }
        drop(host);
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
fn csim_wlan_factory_personalization_replay_and_storage_failure() {
    const ICCID: &str = "89000123456789012341";
    const AID: &str = "a0000003431002f310ffff89020000ff";
    let hex = |s| crate::cli::parse_hex_octets(s).unwrap();
    let select_csim = hex("00a4040c10a0000003431002f310ffff89020000ff");
    // TS 35.208 test set 1. Initialize SQN_MS immediately before its published SQN.
    let mut request =
        hex("008800822123553cbe9637a89d218ae64dae47bf351055f328b43577b9b94a9ffac354dfafb300");
    let expected = hex(
        "00b40ba9a3c58b2a05bbf0d987b21bf8cbf769bcd751044604127672711c6d344108a54211d5e3ba50bf9000",
    );
    let path = temp("csim-wlan");
    let input = path.with_extension("bin");
    let fields = [
        wrap(0x80, &[1]),
        wrap(0x81, &[1]),
        wrap(0x82, &[0; 16]),
        wrap(0x83, &[0; 16]),
        wrap(0x86, &[0, 0, 4]),
    ]
    .concat();
    let mut host = card(&path, &with_mapped_isim(&fields, &[]));
    host.power_on();
    assert_eq!(host.transmit(&select_csim), [0x90, 0]);
    assert_eq!(host.transmit(&request), [0x6a, 0x81]);
    drop(host);
    std::fs::write(&input, [0; 39]).unwrap();
    assert!(wlan::provision(&path, ICCID, AID, &input).is_err());
    std::fs::write(
        &input,
        hex("465b5ce8b199b49faa5f0a2ee238a6bccd63cb71954a9f4e48a5994e37a02bafff9bb4d0b606"),
    )
    .unwrap();
    assert!(wlan::provision(&path, ICCID, "a0000000871002ff49ff0589", &input).is_err());
    let db = Connection::open(&path).unwrap();
    db.execute("UPDATE profiles SET class=0", []).unwrap();
    let error = wlan::provision(&path, ICCID, AID, &input).unwrap_err();
    assert_eq!(
        error.to_string(),
        "WLAN key does not satisfy Test Profile key restrictions"
    );
    db.execute("UPDATE profiles SET class=2", []).unwrap();
    drop(db);
    wlan::provision(&path, ICCID, AID, &input).unwrap();
    let reopen = || {
        let mut host = Host::open(&path, None).unwrap();
        host.power_on();
        assert_eq!(host.transmit(&select_csim), [0x90, 0]);
        host
    };
    let mut host = reopen();
    request[37] ^= 1;
    assert_eq!(host.transmit(&request), [0x98, 0x04]);
    request[37] ^= 1;
    // The published SQN lies just outside the first window, then exactly at its limit.
    const SQN: u64 = 0xff9b_b4d0_b607;
    const WINDOW: u64 = 1 << 28;
    let previous = bytes6(SQN - WINDOW - 1);
    host.db
        .execute("UPDATE csim_wlan SET sqn=?", [previous])
        .unwrap();
    let resync = host.transmit(&request);
    assert!(matches!(resync.as_slice(), [1, auts @ .., 0x90, 0] if auts.len() == 14));
    assert_eq!(
        host.db
            .query_row("SELECT sqn FROM csim_wlan", [], |r| r.get::<_, [u8; 6]>(0))
            .unwrap(),
        previous
    );
    host.db
        .execute("UPDATE csim_wlan SET sqn=?", [bytes6(SQN - WINDOW)])
        .unwrap();
    host.db.execute_batch("CREATE TRIGGER fail_wlan BEFORE UPDATE ON csim_wlan BEGIN SELECT RAISE(ABORT,'fixture'); END").unwrap();
    assert_eq!(host.transmit(&request), [0x65, 0x81]);
    drop(host);
    let mut host = reopen();
    host.db.execute_batch("DROP TRIGGER fail_wlan").unwrap();
    assert_eq!(host.transmit(&request), expected);
    assert_eq!(host.transmit(&hex("805c0000")), [0x69, 0x85]);
    drop(host);
    assert!(wlan::provision(&path, ICCID, AID, &input).is_err());
    let mut host = reopen();
    assert_eq!(
        host.transmit(&request),
        hex("01ba853f3c123ccf44e93596e355c69000")
    );
    // Bad MAC, two AUTS and one success consume the four uses across NAAs.
    select(&mut host);
    assert_eq!(host.transmit(&req([0; 16], &[0; 16])), [0x6f, 0]);
    assert_eq!(host.transmit(&select_csim), [0x90, 0]);
    assert_eq!(host.transmit(&request), [0x6f, 0]);
    host.db.execute("DELETE FROM profiles", []).unwrap();
    assert_eq!(
        host.db
            .query_row("SELECT COUNT(*) FROM csim_wlan", [], |r| r
                .get::<_, usize>(0))
            .unwrap(),
        0
    );
    drop(host);
    std::fs::remove_file(input).unwrap();
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the generated native DF.GSM order"]
fn classic_gsm_ts_51017_procedure() {
    // TS 51.017 §6.6.2.16.4, using the public TS.48 test subscription.
    let path = crate::restart_tests::ota_database("gsm-51017", "VESTA-NATIVE-SIM.der", None);
    classic_sim::bind(&path, "89000123456789012341", "a0000000871002ff49ff0589").unwrap();
    let mut host = Host::open(&path, None).unwrap();
    let reset = |host: &mut Host| {
        assert_eq!(host.power_on(), vesta_card::ATR);
        host.set_protocol(vesta_ccid::Protocol::T0);
    };
    reset(&mut host);
    let mut pin = [
        0xa0, 0x28, 0, 1, 8, b'0', b'0', b'0', b'0', 255, 255, 255, 255,
    ];
    assert_eq!(host.transmit(&pin), [0x90, 0]);
    let mut command = vec![0xa0, 0x88, 0, 0, 16];
    command.extend(0..16);
    let gsm = [0xa0, 0xa4, 0, 0, 2, 0x7f, 0x20];
    reset(&mut host);
    assert_eq!(host.transmit(&gsm), [0x9f, 22]);
    assert_eq!(host.transmit(&command), [0x98, 4]);
    reset(&mut host);
    pin[1] = 0x20;
    assert_eq!(host.transmit(&pin), [0x90, 0]);
    assert_eq!(host.transmit(&command), [0x94, 8]);
    assert_eq!(host.transmit(&gsm), [0x9f, 22]);
    assert_eq!(host.transmit(&command), [0x9f, 12]);
    let mut expected = vec![0; 12];
    expected.extend([0x90, 0]);
    assert_eq!(host.transmit(&[0xa0, 0xc0, 0, 0, 12]), expected);
    drop(host);
    std::fs::remove_file(path).unwrap();
}
