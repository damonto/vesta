use super::*;

const NAF: &[u8] = b"naf.example\x01\x00\x00\x00\x02";
const AVAILABLE: &[u8] = &[0x73, 3, 0x80, 1, 0xdb, 0x90, 0];

fn identifier(naf: &[u8], nonce: u8) -> Vec<u8> {
    wrap(
        0xa0,
        &[
            wrap(0x83, naf),
            wrap(0x84, b"0123456789"),
            wrap(0x85, b"platform"),
            wrap(0x86, b"platform"),
            wrap(0x87, &[nonce]),
        ]
        .concat(),
    )
}

fn exchange(host: &mut Host, body: &[u8]) -> Vec<u8> {
    let request = wrap(0x73, body);
    let mut command = vec![0, 0x89, 0x80, 0x86, request.len().try_into().unwrap()];
    command.extend(request);
    assert_eq!(host.transmit(&command), [0x62, 0xf3]);
    let result = host.transmit(&[0, 0x89, 0xa0, 0x86, 0]);
    match result.as_slice() {
        [0x6c, length] => host.transmit(&[0, 0x89, 0xa0, 0x86, *length]),
        _ => result,
    }
}

fn available(host: &mut Host, n: u8) -> Vec<u8> {
    exchange(host, &[wrap(0x80, &[2]), identifier(NAF, n)].concat())
}

fn derive(host: &mut Host, naf: &[u8], n: u8, masters: u8, mac: &str) -> Vec<u8> {
    let mut limit = [0u8; 16];
    limit[3] = masters;
    limit[7] = 4;
    limit[15] = 8;
    exchange(
        host,
        &[
            wrap(0x80, &[1]),
            wrap(0x81, &limit),
            wrap(0x82, &crate::cli::parse_hex_octets(mac).unwrap()),
            identifier(naf, n),
        ]
        .concat(),
    )
}

fn confirmation(hex: &str) -> Vec<u8> {
    [
        wrap(
            0x73,
            &[
                wrap(0x80, &[0xdb]),
                wrap(0x82, &crate::cli::parse_hex_octets(hex).unwrap()),
            ]
            .concat(),
        ),
        vec![0x90, 0],
    ]
    .concat()
}

#[test]
fn personalisation_commits_the_requested_capacity_and_authorization_rules() {
    let mut db = Connection::open_in_memory().unwrap();
    gba::local::init(&db).unwrap();
    let tx = db.transaction().unwrap();
    tx.execute_batch(
        "DELETE FROM gba_local_policy;
         CREATE TEMP TRIGGER skip_default BEFORE INSERT ON gba_local_policy BEGIN SELECT RAISE(IGNORE); END;"
    ).unwrap();
    assert!(gba::local::init(&tx).is_err());
    tx.rollback().unwrap();
    let slots = std::num::NonZeroU8::new(2);
    let rules = [gba::local::Rule::parse("-", "aa", "bb").unwrap()];
    let settings = |db: &Connection| -> (usize, usize) {
        db.query_row(
            "SELECT slots,(SELECT count(*) FROM gba_local_rule) FROM gba_local_policy",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap()
    };
    for operation in ["UPDATE ON gba_local_policy", "INSERT ON gba_local_rule"] {
        let tx = db.transaction().unwrap();
        tx.execute_batch(&format!(
            "CREATE TEMP TRIGGER skip_policy BEFORE {operation} BEGIN SELECT RAISE(IGNORE); END;"
        ))
        .unwrap();
        assert!(gba::local::personalise(&tx, slots, &rules).is_err());
        tx.rollback().unwrap();
        assert_eq!(settings(&db), (8, 0));
    }
    for _ in 0..2 {
        let tx = db.transaction().unwrap();
        gba::local::personalise(&tx, slots, &rules).unwrap();
        tx.commit().unwrap();
        assert_eq!(settings(&db), (2, 1));
    }
}

#[test]
#[ignore = "requires the controlled GBA order from prepare-lab.py"]
fn key_centre_authorization_eviction_and_interrupted_replacement() {
    let lab = PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
    let package = std::fs::read(lab.join("smdpp-data/upp/VESTA-GBA.der")).unwrap();
    let path = temp("local-key");
    let platform = "706c6174666f726d";
    let rule = gba::local::Rule::parse("-", platform, platform).unwrap();
    let options = crate::runtime::personalisation::Personalisation {
        gba_local_key_slots: std::num::NonZeroU8::new(2),
        gba_local_rules: &[rule],
        ..crate::runtime::personalisation::Personalisation::for_test()
    };
    crate::runtime::personalisation::personalise(
        &path,
        vesta_card::Eid::EXAMPLE.into_bytes(),
        options,
    )
    .unwrap();
    let mut host = install_card(&path, &package);
    select(&mut host);
    const FIRST: &str = "78c33e5a1ef38a656f0df119a50666dd";
    const SECOND: &str = "48b002d7cb3c7bcf31a6c592b8b8f865";
    const THIRD: &str = "a95812b4f280e3068f1afbe81b4fac8c";
    assert_eq!(derive(&mut host, NAF, 1, 2, FIRST), [0x6a, 0x88]);
    bootstrap_gba_usim(&mut host);
    for name in *b"no" {
        assert_eq!(host.transmit(&gba_naf_command(name))[..2], [0xdb, 32]);
    }
    let mut other = NAF.to_vec();
    other[0] = b'o';
    assert_eq!(derive(&mut host, &other, 1, 2, FIRST), [0x69, 0x85]);
    let mut denied = identifier(NAF, 1);
    let first_app = denied.windows(8).position(|w| w == b"platform").unwrap();
    denied[first_app] = b'x';
    assert_eq!(
        exchange(
            &mut host,
            &[
                wrap(0x80, &[1]),
                wrap(0x81, &[1; 16]),
                wrap(0x82, &[0; 16]),
                denied
            ]
            .concat()
        ),
        [0x69, 0x85]
    );
    let first = confirmation("e79586a899e7369f0ebcb870097acdaa");
    let second = confirmation("4233a5710884177ab5c8660e78d1f369");
    let third = confirmation("1fc24495776d99e201d4ba038f3bd9e6");
    assert_eq!(derive(&mut host, NAF, 1, 2, FIRST), first);
    // Local derivation made n the most recently used parent; p must evict o.
    assert_eq!(host.transmit(&gba_naf_command(b'p'))[..2], [0xdb, 32]);
    assert_eq!(derive(&mut host, &other, 1, 2, FIRST), [0x6a, 0x88]);
    assert_eq!(derive(&mut host, NAF, 2, 2, SECOND), second);
    assert_eq!(derive(&mut host, NAF, 1, 2, FIRST), first);
    assert_eq!(derive(&mut host, NAF, 2, 2, FIRST), [0x98, 0x62]);
    // Record 2 is oldest. An incomplete establishment must also preserve
    // the parent NAF's last-use order, including failure during eviction.
    let age = |db: &Connection| -> i64 {
        db.query_row("SELECT last_use FROM gba_naf WHERE naf=?", [NAF], |row| {
            row.get(0)
        })
        .unwrap()
    };
    let previous = age(&host.db);
    for (operation, failure) in [
        ("DELETE ON gba_local_key", "ABORT,'injected'"),
        ("DELETE ON gba_local_key", "IGNORE"),
        ("INSERT ON gba_local_key", "IGNORE"),
        ("UPDATE ON gba_naf", "IGNORE"),
    ] {
        host.db
            .execute_batch(&format!(
            "CREATE TEMP TRIGGER fail_write BEFORE {operation} BEGIN SELECT RAISE({failure}); END;"
        ))
            .unwrap();
        assert_eq!(
            derive(&mut host, NAF, 3, 2, THIRD),
            [0x65, 0x81],
            "{operation}"
        );
        drop(host);
        host = Host::open(&path, None).unwrap();
        select(&mut host);
        assert_eq!(age(&host.db), previous);
        assert_eq!(available(&mut host, 1), AVAILABLE);
        assert_eq!(available(&mut host, 2), AVAILABLE);
        assert_eq!(available(&mut host, 3), [0x6a, 0x88]);
    }
    assert_eq!(derive(&mut host, NAF, 3, 2, THIRD), third);
    assert_eq!(available(&mut host, 2), [0x6a, 0x88]);
    assert_eq!(available(&mut host, 1), AVAILABLE);
    assert_eq!(available(&mut host, 3), AVAILABLE);
    host.db
        .execute_batch(
            "CREATE TEMP TRIGGER skip_retirement BEFORE DELETE ON gba_local_key
         BEGIN SELECT RAISE(IGNORE); END;",
        )
        .unwrap();
    assert_eq!(
        derive(&mut host, NAF, 1, 0, "42b87de54cbd034056ce8a2862c37510"),
        [0x65, 0x81]
    );
    drop(host);
    let mut host = Host::open(&path, None).unwrap();
    select(&mut host);
    assert_eq!(available(&mut host, 1), AVAILABLE);
    assert_eq!(
        derive(&mut host, NAF, 1, 0, "42b87de54cbd034056ce8a2862c37510"),
        confirmation("1f24c0947ccf1486e0e78999ad4c632d")
    );
    assert_eq!(available(&mut host, 1), [0x6a, 0x88]);
    host.db.execute("DELETE FROM profiles", []).unwrap();
    let remaining: usize = host
        .db
        .query_row("SELECT count(*) FROM gba_local_key", [], |r| r.get(0))
        .unwrap();
    assert_eq!(remaining, 0);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the controlled GBA order from prepare-lab.py"]
fn local_request_belongs_to_the_channel_and_selected_naa_services() {
    let lab = PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
    let package = std::fs::read(lab.join("smdpp-data/upp/VESTA-GBA.der")).unwrap();
    let path = temp("local-services");
    let mut host = card(&path, &package);
    select(&mut host);
    assert_eq!(host.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    let mut select_usim = vec![1, 0xa4, 4, 12, 12];
    select_usim.extend(USIM);
    assert_eq!(host.transmit(&select_usim), [0x90, 0]);
    let request = wrap(0x73, &[wrap(0x80, &[2]), identifier(NAF, 1)].concat());
    let first = [0, 0x89, 0x80, 0x86, 1, 0x73];
    assert_eq!(host.transmit(&first), [0x63, 0xf1]);
    let mut next = vec![1, 0x89, 0, 0x86, (request.len() - 1) as u8];
    next.extend(&request[1..]);
    assert_eq!(host.transmit(&next), [0x69, 0x85]);
    // An EF selection in the active NAA preserves the transfer on channel zero.
    assert_eq!(host.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, 0x38]), [0x90, 0]);
    next[0] = 0;
    assert_eq!(host.transmit(&next), [0x62, 0xf3]);
    assert_eq!(host.transmit(&[0, 0x89, 0xa0, 0x86, 5]), [0x6a, 0x88]);
    assert_eq!(host.transmit(&first), [0x63, 0xf1]);
    select_usim[0] = 0;
    assert_eq!(host.transmit(&select_usim), [0x90, 0]);
    assert_eq!(host.transmit(&next), [0x69, 0x85]);

    let verify = crate::cli::parse_hex_octets("0020000a083535353535353535").unwrap();
    assert_eq!(host.transmit(&verify), [0x90, 0]);
    for (app, fid, services) in [
        (2, 0x38, &[(8, 8), (9, 8)][..]),
        (4, 7, &[(0, 2), (0, 8)][..]),
    ] {
        select_usim[11] = app;
        assert_eq!(host.transmit(&select_usim), [0x90, 0]);
        assert_eq!(host.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, fid]), [0x90, 0]);
        for &(offset, mask) in services {
            let read = host.transmit(&[0, 0xb0, 0, offset, 1]);
            assert_eq!(read[1..], [0x90, 0]);
            let mut write = [0, 0xd6, 0, offset, 1, read[0] & !mask];
            assert_eq!(host.transmit(&write), [0x90, 0]);
            assert_eq!(host.transmit(&first), [0x6a, 0x81]);
            write[5] = read[0];
            assert_eq!(host.transmit(&write), [0x90, 0]);
            assert_eq!(host.transmit(&first), [0x63, 0xf1]);
        }
    }
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn master_sa_block_retries_persistence_and_authenticated_termination() {
    fn open_endpoint(host: &mut Host) {
        host.power_on();
        assert_eq!(host.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
        let mut apdu = vec![1, 0xa4, 4, 12, USIM.len() as u8];
        apdu.extend(USIM);
        assert_eq!(host.transmit(&apdu), [0x90, 0]);
    }
    fn command(procedure: u8, block: u8, bytes: &[u8]) -> Vec<u8> {
        let mut apdu = vec![1, 0x73, procedure, block, bytes.len() as u8];
        apdu.extend(bytes);
        apdu
    }

    let path = temp("master-sa");
    let mut host = card(&path, &archived());
    let iccid: [u8; 10] = host
        .db
        .query_row("SELECT iccid FROM profiles", [], |r| r.get(0))
        .unwrap();
    let term = b"0123456789";
    let app = b"terminal";
    let identifier = [
        wrap(0x83, NAF),
        wrap(0x84, term),
        wrap(0x85, app),
        wrap(0x86, &USIM),
        wrap(0x87, &[1]),
    ]
    .concat();
    let psk = [0x4du8; 32];
    let mut limit = [0u8; 16];
    limit[3] = 3;
    limit[7] = 8;
    limit[15] = 32;
    // An older database can contain two GBA identifiers (different RANDx)
    // for the same four-part TS 102 484 endpoint reference.
    let mut older = identifier.clone();
    *older.last_mut().unwrap() = 0;
    host.db
        .execute(
            "INSERT INTO gba_local_key(iccid,aid,identifier,key,counter_limit) VALUES(?,?,?,?,?)",
            params![iccid, USIM, older, [0x72u8; 32], limit],
        )
        .unwrap();
    host.db
        .execute(
            "INSERT INTO gba_local_key(iccid,aid,identifier,key,counter_limit) VALUES(?,?,?,?,?)",
            params![iccid, USIM, identifier, psk, limit],
        )
        .unwrap();
    let body = wrap(
        0x73,
        &[
            wrap(0x87, &[1]),
            wrap(0x83, term),
            wrap(0x84, app),
            wrap(0x85, &iccid),
            wrap(0x86, &USIM),
        ]
        .concat(),
    );
    open_endpoint(&mut host);
    assert_eq!(host.transmit(&command(1, 0x80, &body[..1])), [0x63, 0xf1]);
    assert_eq!(host.transmit(&command(1, 0, &body[1..])), [0x62, 0xf3]);
    assert_eq!(host.transmit(&command(1, 0x40, &body[1..])), [0x62, 0xf3]);
    assert_eq!(host.transmit(&[1, 0x73, 1, 0xa0, 0]), [0x6c, 23]);
    let result = host.transmit(&[1, 0x73, 1, 0xa0, 23]);
    assert_eq!(&result[..7], &[0x73, 21, 0x87, 1, 0x81, 0x88, 16]);
    assert_eq!(&result[23..], &[0x90, 0]);
    assert_eq!(host.transmit(&[1, 0x73, 1, 0x60, 23]), result);
    let id = &result[7..23];
    let ms = gba::hmac(&psk, id).unwrap();
    let mac = gba::hmac(&ms, id).unwrap();
    let terminate = |mac: &[u8]| command(4, 0x80, &wrap(0x73, &wrap(0x88, &[id, mac].concat())));
    drop(host);
    let mut host = Host::open(&path, None).unwrap();
    open_endpoint(&mut host);
    assert_eq!(host.transmit(&terminate(&[0; 16])), [0x98, 0x62]);
    assert_eq!(host.transmit(&terminate(&mac[..16])), [0x90, 0]);
    assert_eq!(host.transmit(&terminate(&mac[..16])), [0x90, 0]);
    assert_eq!(host.transmit(&command(1, 0x80, &body)), [0x62, 0xf3]);
    assert_eq!(host.transmit(&command(1, 0x80, &body)), [0x98, 0x63]);
    assert_eq!(host.transmit(&command(1, 0x80, &body)), [0x64, 0]);
    let remaining: usize = host
        .db
        .query_row("SELECT count(*) FROM gba_master_sa", [], |row| row.get(0))
        .unwrap();
    assert_eq!(remaining, 0);
    drop(host);
    std::fs::remove_file(path).unwrap();
}
