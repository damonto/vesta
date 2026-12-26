//! Verify installation receipts, persistence and activation in a private database.
use super::*;

#[test]
#[ignore = "run via vesta-testkit/tools/replay_profiles.py with private inputs"]
fn replay_queue_case() {
    let compare = std::env::var_os("QUEUE_MOCK_SCRATCH").is_some();
    vesta_profile::replay::trace_installers(compare, replay);
}

fn replay() {
    let lab = PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
    let dir = PathBuf::from(std::env::var_os("QUEUE_DIR").unwrap());
    let upp = zeroize::Zeroizing::new(fs::read(dir.join("upp.der")).unwrap());
    let mut meta = Metadata::parse(&fs::read(dir.join("metadata.der")).unwrap()).unwrap();
    let config = fs::read(dir.join("configure-isdp.der")).unwrap();
    let dp = single(&config, 0xbf24).unwrap();
    if !dp.is_empty() {
        vesta_card::validate_dp_proprietary_data(dp).unwrap();
        meta.dp_proprietary_data = Some(dp.to_vec());
    }
    let class = meta.class;
    let iccid = meta.iccid;
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("replay.db");
    init(
        &path,
        parse_eid("89049032123451234512345678901235").unwrap(),
    )
    .unwrap();
    let mut host = Host::open(&path, Some((&lab.join("identity"), ADDRESS))).unwrap();
    host.session.authenticated = Some(Authenticated::primary(host.id.as_ref().unwrap()));
    host.session.tx = TX.into();
    host.session.server_address = SIGNED_ADDRESS.into();
    let result = host
        .card_transaction(|_, h| {
            h.finish(
                h.identity.unwrap(),
                vesta_card::FIRST_ISDP_AID,
                meta,
                &upp,
                &[],
                DeviceCapabilities::default(),
            )
        })
        .unwrap()
        .unwrap();
    let mut outer = single(&result, 0xbf37).unwrap();
    let signed = next(&mut outer, 0xbf27).unwrap();
    verify(
        &host.id.as_ref().unwrap().signers.primary().euicc,
        signed.raw,
        next(&mut outer, 0x5f37).unwrap().value,
    )
    .unwrap();
    assert!(outer.is_empty());
    let mut fields = signed.value;
    for tag in [0x80, 0xbf2f, 6] {
        next(&mut fields, tag).unwrap();
    }
    let outcome = single(fields, 0xa2).unwrap();
    if let Ok(mut error) = single(outcome, 0xa1) {
        let command = parse_int(next(&mut error, 0x80).unwrap().value).unwrap();
        let reason = parse_int(next(&mut error, 0x81).unwrap().value).unwrap();
        if !error.is_empty() {
            let mut response = single(single(error, 0x82).unwrap(), 0x30).unwrap();
            let mut statuses = next(&mut response, 0xa0).unwrap().value;
            assert!(single(response, 0x81).unwrap().is_empty());
            while !statuses.is_empty() {
                let mut entry = next(&mut statuses, 0x30).unwrap().value;
                let status = parse_int(next(&mut entry, 0x80).unwrap().value).unwrap();
                let id = (entry.first() == Some(&0x81))
                    .then(|| parse_int(next(&mut entry, 0x81).unwrap().value).unwrap());
                eprintln!("QUEUE_PE {status} {id:?}");
            }
        }
        assert!(host.card.profiles().is_empty());
        drop(host);
        let reopened = Host::open(&path, Some((&lab.join("identity"), ADDRESS))).unwrap();
        assert!(reopened.card.profiles().is_empty());
        for query in [
            "SELECT count(*) FROM profiles",
            "SELECT count(*) FROM applet_fields",
        ] {
            assert_eq!(
                reopened
                    .db
                    .query_row(query, [], |r| r.get::<_, usize>(0))
                    .unwrap(),
                0
            );
        }
        eprintln!("QUEUE_REJECT {command} {reason}");
        return;
    }
    let mut success = single(outcome, 0xa0).unwrap();
    assert_eq!(
        next(&mut success, 0x4f).unwrap().value,
        vesta_card::FIRST_ISDP_AID
    );
    let mut statuses = Vec::new();
    append_pe_status(&mut statuses, vesta_profile::PeStatus::OK);
    assert_eq!(
        single(success, 4).unwrap(),
        interpreter_response(&statuses, false),
        "unexpected PE statuses"
    );
    assert_eq!(host.card.profiles().len(), 1);
    let inventory = |image: &vesta_profile::InstalledProfile| {
        (
            image.files.len(),
            image.load_files().count(),
            image.applets.len(),
        )
    };
    let counts = inventory(&host.card.profiles()[0].image);
    assert!(counts.0 > 0);
    let free = host.card.free_nvm_bytes;
    drop(host);
    let host = Host::open(&path, Some((&lab.join("identity"), ADDRESS))).unwrap();
    assert_eq!(host.card.free_nvm_bytes, free);
    assert_eq!(host.card.profiles().len(), 1);
    let p = &host.card.profiles()[0];
    assert!(crate::runtime::wire_iccid(&p.image) == iccid);
    assert_eq!(p.class, class);
    assert!(p.details.dp_proprietary_data.as_deref().unwrap_or_default() == dp);
    assert_eq!(inventory(&p.image), counts);
    assert_eq!(
        host.db
            .query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))
            .unwrap(),
        "ok"
    );
    assert_eq!(
        host.db
            .query_row("SELECT count(*) FROM applet_fields", [], |r| r
                .get::<_, usize>(0))
            .unwrap(),
        counts.2
    );
    let mut host = host;
    host.power_on();
    assert_eq!(host.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    let mut select = vec![1, 0xa4, 4, 12, 16];
    select.extend(vesta_card::ISDR);
    assert_eq!(host.transmit(&select), [0x90, 0]);
    let mut args = wrap(0xa0, &wrap(0x4f, &vesta_card::FIRST_ISDP_AID));
    args.extend(wrap(0x81, &[0]));
    let request = wrap(0xbf31, &args);
    let mut command = vec![0x81, 0xe2, 0x91, 0, request.len() as u8];
    command.extend(request);
    command.push(0);
    assert_eq!(
        host.transmit(&command),
        [0xbf, 0x31, 3, 0x80, 1, 0, 0x90, 0],
        "enable"
    );
    drop(host);
    let mut host = Host::open(&path, Some((&lab.join("identity"), ADDRESS))).unwrap();
    host.power_on();
    assert!(host.card.profiles()[0].enabled);
    assert_eq!(
        host.transmit(&[0, 0xa4, 0, 12, 2, 0x2f, 0xe2]),
        [0x90, 0],
        "select EF.ICCID"
    );
    let read = host.transmit(&[0, 0xb0, 0, 0, 10]);
    assert!(
        read.ends_with(&[0x90, 0]) && read.len() == 12 && read[..10] == iccid,
        "read EF.ICCID"
    );
    assert_eq!(inventory(&host.card.profiles()[0].image), counts);
    eprintln!("QUEUE_DONE {} {} {}", counts.0, counts.1, counts.2);
}
