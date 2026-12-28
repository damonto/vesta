use super::*;

#[test]
#[ignore = "requires the TS.48 UPP in VESTA_TS48_DER"]
fn stored_owner_must_match_the_original_profile_even_without_ppr() {
    let package = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    let path = std::env::temp_dir().join(format!("vesta-profile-owner-{}.db", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    drop(Host::open(&path, None).unwrap());
    let db = Connection::open(&path).unwrap();
    insert_profile(&db, &package, 2, false, &vesta_card::FIRST_ISDP_AID);
    db.execute(
        "INSERT INTO profile_owner SELECT iccid, x'800399F999' FROM profiles",
        [],
    )
    .unwrap();
    assert!(matches!(Host::open(&path, None), Err(err)
        if err.to_string().contains("stored profile owner differs from installed UPP")));
    db.execute("DELETE FROM profile_owner", []).unwrap();
    drop(db);
    drop(Host::open(&path, None).unwrap());
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "set VESTA_TS48_DER to the unpacked GSMA TS.48 v2.0 fixture"]
fn refresh_survives_host_restart_and_restores_operational_profile() {
    let package =
        std::fs::read(std::env::var_os("VESTA_TS48_DER").expect("expected VESTA_TS48_DER"))
            .unwrap();
    let path = std::env::temp_dir().join(format!("vesta-switch-{}.db", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();

    let operational = vesta_card::FIRST_ISDP_AID;
    let test = vesta_card::isdp_aid(0x11).unwrap();
    let db = Connection::open(&path).unwrap();
    insert_profile(&db, &package, 2, true, &operational);

    let parsed = profile_image(&package).unwrap();
    let test_package = with_iccid_suffix(&package, 0x58);
    insert_profile(&db, &test_package, 0, false, &test);
    db.execute(
        "INSERT INTO subscriptions SELECT iccid,96,'notify.example' FROM profiles",
        [],
    )
    .unwrap();
    drop(db);

    let mut first = Host::open(&path, None).unwrap();
    let space_with_two = PROFILE_CAPACITY - 2 * package.len() as u32;
    assert_eq!(first.card.free_nvm_bytes, space_with_two);
    open_isdr(&mut first);
    assert_eq!(
        first.transmit(&[0x80, 0x10, 0, 0, 3, 0, 0, 0x80]),
        [0x90, 0]
    );
    assert_eq!(
        switch(&mut first, 0xbf31, &test, true),
        [0xbf, 0x31, 3, 0x80, 1, 0, 0x91, 11]
    );
    for refresh in [false, true] {
        assert_eq!(
            switch(&mut first, 0xbf31, &test, refresh),
            [0xbf, 0x31, 3, 0x80, 1, 5, 0x91, 11]
        );
        assert_eq!(
            switch(&mut first, 0xbf32, &operational, refresh),
            [0xbf, 0x32, 3, 0x80, 1, 5, 0x91, 11]
        );
    }
    // The first block may contain only the first byte of the ES10 tag.
    assert_eq!(
        first.transmit(&[0x81, 0xe2, 0x11, 0, 1, 0xbf, 0]),
        [0x91, 11]
    );
    assert_eq!(
        first.transmit(&[0x81, 0xe2, 0x91, 1, 6, 0x34, 4, 0x82, 2, 7, 0x80, 0]),
        [0xbf, 0x34, 3, 0x80, 1, 5, 0x91, 11]
    );
    assert_eq!(command(&mut first, 0xbf2d, &[]), [0x69, 0x85]);
    assert_eq!(
        command(&mut first, 0xbf2d, &[0x5c, 2, 0x9f, 0x70]),
        [0x69, 0x85]
    );
    let classes = command(&mut first, 0xbf2d, &[0x5c, 1, 0x95]);
    assert_eq!(
        classes,
        [0xbf, 0x2d, 12, 0xa0, 10, 0xe3, 3, 0x95, 1, 2, 0xe3, 3, 0x95, 1, 0, 0x91, 11]
    );
    assert!(first.card.profiles()[0].enabled);
    assert_eq!(first.transmit(&[0x80, 0x12, 0, 0, 11])[0], 0xd0);
    let mut disable = vec![0x81, 0xe2, 0x90, 0, 26, 0xbf, 0x32, 23, 0xa0, 18, 0x4f, 16];
    disable.extend(operational);
    disable.extend([0x81, 1, 0]);
    assert_eq!(first.transmit(&disable), [0x93, 0]);
    assert_eq!(
        command(&mut first, 0xbf34, &[0x82, 2, 7, 0x80]),
        [0xbf, 0x34, 3, 0x80, 1, 5, 0x90, 0]
    );
    assert_eq!(first.card.profiles().len(), 2);
    drop(first);

    let mut second = Host::open(&path, None).unwrap();
    assert!(second.card.pending_refresh().is_some());
    open_isdr(&mut second);
    assert!(second.card.profiles()[1].enabled);
    assert_eq!(
        second.card.prior_operational_iccid(),
        Some(wire_iccid(&parsed))
    );
    drop(second);

    let mut third = Host::open(&path, None).unwrap();
    open_isdr(&mut third);
    assert!(third.card.pending_refresh().is_none());
    assert_eq!(third.transmit(&[0, 0x70, 0, 0, 1]), [2, 0x90, 0]);
    assert_eq!(third.transmit(&[2, 0xa4, 0, 4, 2, 0x3f, 0])[0], 0x61);
    assert_eq!(
        switch(&mut third, 0xbf32, &test, false),
        [0xbf, 0x32, 3, 0x80, 1, 0, 0x90, 0]
    );
    // TS 102 221 §12.1.1.1: the switch on channel 1 interrupted
    // the SELECT / GET RESPONSE sequence on channel 2.
    assert_eq!(third.transmit(&[2, 0xc0, 0, 0, 0]), [0x6f, 0]);
    assert_eq!(third.transmit(&[2, 0xa4, 0, 12, 2, 0x3f, 0]), [0x90, 0]);
    drop(third);

    let mut last = Host::open(&path, None).unwrap();
    assert!(last.card.profiles()[0].enabled);
    assert!(!last.card.profiles()[1].enabled);
    assert!(last.card.prior_operational_iccid().is_none());
    open_isdr(&mut last);
    assert_eq!(
        command(&mut last, 0xbf28, &[]),
        [0xbf, 0x28, 2, 0xa0, 0, 0x90, 0]
    );
    let mut delete = vec![0x81, 0xe2, 0x91, 0, 21, 0xbf, 0x33, 18, 0x4f, 16];
    delete.extend(test);
    delete.push(0);
    assert_eq!(last.transmit(&delete), [0xbf, 0x33, 3, 0x80, 1, 0, 0x90, 0]);
    let space_with_one = PROFILE_CAPACITY - package.len() as u32;
    assert_eq!(last.card.free_nvm_bytes, space_with_one);
    drop(last);
    assert_eq!(
        Host::open(&path, None).unwrap().card.free_nvm_bytes,
        space_with_one
    );
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "set VESTA_TEST_LAB to the output of prepare-lab.py"]
fn refresh_switch_and_test_memory_reset_queue_signed_notifications() {
    use crate::der::{end, next, uint64, wrap};
    let lab = std::path::PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
    let package = std::fs::read(lab.join("smdpp-data/upp/VESTA.der")).unwrap();
    let dir = lab.join("identity");
    let identity = (dir.as_path(), "localhost:18443");
    let path = std::env::temp_dir().join(format!("vesta-notifications-{}.db", std::process::id()));
    init(
        &path,
        parse_eid("89049032123451234512345678901235").unwrap(),
    )
    .unwrap();
    let db = Connection::open(&path).unwrap();
    let initial_seq = u64::from(u32::MAX) - 1;
    db.execute("UPDATE card SET seq=?", [initial_seq]).unwrap();
    let next_aid = vesta_card::isdp_aid(0x11).unwrap();
    let test_aid = vesta_card::isdp_aid(0x12).unwrap();
    let second = with_iccid_suffix(&package, 0x58);
    let test = with_iccid_suffix(&package, 0x66);
    insert_profile(&db, &package, 2, true, &vesta_card::FIRST_ISDP_AID);
    insert_profile(&db, &second, 2, false, &next_aid);
    insert_profile(&db, &test, 0, false, &test_aid);
    let mut expected = Vec::new();
    // The two deletion metadata entries together exceed a short response APDU.
    let delete_address = concat!(
        "profile-deletion-notifications-for-operational-testing.",
        "regional-profile-management-subscriptions.example"
    );
    for (seq, (upp, mask, event, address)) in [
        (&package, 0x70u8, 0x20u8, "first.example"),
        (&second, 0x70, 0x40, "second.example"),
        (&test, 0x70, 0x10, delete_address),
        // Two configured entries can match the same operation and address.
        (&test, 0x10, 0x10, delete_address),
    ]
    .into_iter()
    .enumerate()
    {
        let iccid = wire_iccid(&profile_image(upp).unwrap());
        db.execute(
            "INSERT INTO subscriptions VALUES(?,?,?)",
            params![iccid.as_slice(), mask, address],
        )
        .unwrap();
        expected.push(wrap(
            0xbf2f,
            &[
                uint64(0x80, initial_seq + seq as u64 + 1),
                wrap(0x81, &[event.trailing_zeros() as u8, event]),
                wrap(12, address.as_bytes()),
                wrap(0x5a, &iccid),
            ]
            .concat(),
        ));
    }
    bind_download_signers(&db, identity);
    drop(db);
    let mut host = Host::open(&path, Some(identity)).unwrap();
    open_isdr(&mut host);
    assert_eq!(host.transmit(&[0x80, 0x10, 0, 0, 3, 0, 0, 0x80]), [0x90, 0]);
    assert_eq!(
        switch(&mut host, 0xbf31, &next_aid, true),
        [0xbf, 0x31, 3, 0x80, 1, 0, 0x91, 11]
    );
    host.power_off();
    assert_eq!(
        host.db
            .query_row("SELECT count(*) FROM notifications", [], |r| r
                .get::<_, u32>(0))
            .unwrap(),
        0
    );
    drop(host);

    let mut host = Host::open(&path, Some(identity)).unwrap();
    open_isdr(&mut host);
    // The switch to Test and restoration of the second Operational Profile are
    // silent. The deletion of that enabled Test Profile has its own subscriber.
    assert_eq!(
        switch(&mut host, 0xbf31, &test_aid, false),
        [0xbf, 0x31, 3, 0x80, 1, 0, 0x90, 0]
    );
    assert_eq!(
        command(&mut host, 0xbf34, &[0x82, 2, 6, 0x40]),
        [0xbf, 0x34, 3, 0x80, 1, 0, 0x91, 11]
    );
    assert!(host
        .card
        .profiles()
        .iter()
        .any(|p| p.isdp_aid == next_aid && p.enabled));
    drop(host);
    let mut host = Host::open(&path, Some(identity)).unwrap();
    open_isdr(&mut host);
    let list = |host: &mut Host, tag, criteria: &[u8]| {
        let reply = chained_command(host, tag, criteria);
        // SGP.22 §§5.7.9–10 permit any response order. Compare the original
        // records in sequence-number order, including numbers wider than u32.
        let body = der::single(&reply, tag).unwrap();
        let mut entries = der::single(body, 0xa0).unwrap();
        let mut records = Vec::new();
        while !entries.is_empty() {
            let record = der::take(&mut entries).unwrap();
            let mut metadata = if tag == 0xbf28 {
                assert_eq!(record.tag, 0xbf2f);
                record.value
            } else {
                assert_eq!(record.tag, 0x30); // OtherSignedNotification in this fixture
                let mut parts = record.value;
                next(&mut parts, 0xbf2f).unwrap().value
            };
            let seq = der::unsigned_magnitude(next(&mut metadata, 0x80).unwrap().value).unwrap();
            records.push(((seq.len(), seq), record.raw));
        }
        records.sort_unstable_by_key(|&(key, _)| key);
        records
            .into_iter()
            .map(|(_, raw)| raw.to_vec())
            .collect::<Vec<_>>()
    };
    assert!(expected[2].len() + expected[3].len() > 256);
    assert_eq!(list(&mut host, 0xbf28, &[]), expected);
    // Request local disable and a higher-numbered event unknown to this card.
    assert_eq!(
        command(&mut host, 0xbf28, &wrap(0x81, &[7, 0x20, 0x80])),
        [wrap(0xbf28, &wrap(0xa0, &expected[0])), vec![0x90, 0]].concat()
    );
    for tag in [0xbf28, 0xbf2b] {
        let criterion = |bits: &[u8]| {
            let filter = wrap(0x81, bits);
            if tag == 0xbf2b {
                wrap(0xa0, &filter)
            } else {
                filter
            }
        };
        for bits in [&[0][..], &[7, 0, 0x80]] {
            assert_eq!(
                command(&mut host, tag, &criterion(bits)),
                [wrap(tag, &wrap(0xa0, &[])), vec![0x90, 0]].concat()
            );
        }
        assert_eq!(
            command(&mut host, tag, &criterion(&[0, 0x20])),
            [0x6a, 0x80]
        );
    }
    let mut signed_records = list(&mut host, 0xbf2b, &[]);
    assert_eq!(signed_records.len(), expected.len());
    let id = host.id.as_ref().unwrap();
    for (signed, expected) in signed_records.iter().zip(&expected) {
        let mut parts = der::single(signed, 0x30).unwrap();
        let meta = next(&mut parts, 0xbf2f).unwrap();
        assert_eq!(meta.raw, expected.as_slice());
        identity::verify(
            &id.signers.primary().euicc,
            meta.raw,
            next(&mut parts, 0x5f37).unwrap().value,
        )
        .unwrap();
        assert_eq!(
            next(&mut parts, 0x30).unwrap().raw,
            id.signers.primary().euicc.to_der().unwrap()
        );
        assert_eq!(
            next(&mut parts, 0x30).unwrap().raw,
            id.signers.primary().issuers.immediate().to_der().unwrap()
        );
        end(parts).unwrap();
    }
    // Mixing event bits selects their union, including both subscriptions to
    // deletion. BF2B returns the complete stored records corresponding to BF28.
    for (mask, indices) in [
        (0x60u8, &[0usize, 1][..]),
        (0x30, &[0, 2, 3]),
        (0x50, &[1, 2, 3]),
        (0xff, &[0, 1, 2, 3]),
    ] {
        let filter = wrap(0x81, &[mask.trailing_zeros() as u8, mask]);
        let metadata: Vec<_> = indices.iter().map(|&i| expected[i].as_slice()).collect();
        assert_eq!(list(&mut host, 0xbf28, &filter), metadata);
        let records: Vec<_> = indices
            .iter()
            .map(|&i| signed_records[i].as_slice())
            .collect();
        assert_eq!(list(&mut host, 0xbf2b, &wrap(0xa0, &filter)), records);
    }
    let seq = uint64(0x80, initial_seq + 2);
    let criteria = wrap(0xa0, &seq);
    let filter = wrap(0x81, &[5, 0x20]);
    for fields in [
        wrap(0xa0, &[]),
        wrap(0xa0, &[seq.as_slice(), &filter].concat()),
        [criteria.as_slice(), &wrap(0xa0, &filter)].concat(),
    ] {
        assert_eq!(command(&mut host, 0xbf2b, &fields), [0x6a, 0x80]);
    }
    let found = list(&mut host, 0xbf2b, &criteria);
    assert_eq!(found, [signed_records[1].as_slice()]);
    host.db
        .execute_batch(
            "CREATE TRIGGER retain_notice BEFORE DELETE ON notifications
        BEGIN SELECT RAISE(IGNORE); END;",
        )
        .unwrap();
    assert_eq!(command(&mut host, 0xbf30, &seq), hex("6581"));
    drop(host);
    let mut host = Host::open(&path, Some(identity)).unwrap();
    open_isdr(&mut host);
    let retry = list(&mut host, 0xbf2b, &criteria);
    assert_eq!(retry, found);
    host.db.execute_batch("DROP TRIGGER retain_notice").unwrap();
    // SQLite can report one deleted row even when the stored record remains.
    host.db
        .execute_batch(
            "CREATE TEMP TRIGGER restore_notice AFTER DELETE ON notifications
             BEGIN INSERT INTO notifications VALUES(OLD.seq, OLD.event, OLD.metadata, OLD.result); END;",
        )
        .unwrap();
    assert_eq!(command(&mut host, 0xbf30, &seq), hex("6581"));
    drop(host);
    let mut host = Host::open(&path, Some(identity)).unwrap();
    open_isdr(&mut host);
    assert_eq!(list(&mut host, 0xbf2b, &criteria), found);
    assert_eq!(
        command(&mut host, 0xbf30, &seq),
        [0xbf, 0x30, 3, 0x80, 1, 0, 0x90, 0]
    );
    signed_records.remove(1);
    assert_eq!(list(&mut host, 0xbf2b, &[]), signed_records);
    for missing in [seq, uint64(0x80, u64::MAX), wrap(0x80, &[0xff])] {
        assert_eq!(
            command(&mut host, 0xbf2b, &wrap(0xa0, &missing)),
            [0xbf, 0x2b, 2, 0xa0, 0, 0x90, 0]
        );
        assert_eq!(
            command(&mut host, 0xbf30, &missing),
            [0xbf, 0x30, 3, 0x80, 1, 1, 0x90, 0]
        );
    }
    for malformed in [&[][..], &[0, 0x7f], &[0xff, 0x80]] {
        let value = wrap(0x80, malformed);
        assert_eq!(
            command(&mut host, 0xbf2b, &wrap(0xa0, &value)),
            [0x6a, 0x80]
        );
        assert_eq!(command(&mut host, 0xbf30, &value), [0x6a, 0x80]);
    }
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn stored_rpm_result_visibility_follows_the_rsp_edition() {
    let path = std::env::temp_dir().join(format!("vesta-rpm-visibility-{}.db", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    // Both builds use the same database format. Preserve the signed payload.
    let db = Connection::open(&path).unwrap();
    db.execute(
        "INSERT INTO notifications VALUES(1,1,x'bf2f00',x'a100')",
        [],
    )
    .unwrap();
    drop(db);
    let mut host = Host::open(&path, None).unwrap();
    open_isdr(&mut host);
    let seq = der::uint(0x80, 1);
    for (tag, query, record) in [
        (0xbf28, vec![], hex("bf2f00")),
        (0xbf2b, der::wrap(0xa0, &seq), hex("a100")),
    ] {
        let visible = if vesta_card::RSP_V3 {
            record
        } else {
            Vec::new()
        };
        assert_eq!(
            command(&mut host, tag, &query),
            [der::wrap(tag, &der::wrap(0xa0, &visible)), hex("9000")].concat()
        );
    }
    let status = u32::from(!vesta_card::RSP_V3);
    assert_eq!(
        command(&mut host, 0xbf30, &seq),
        [der::wrap(0xbf30, &der::uint(0x80, status)), hex("9000")].concat()
    );
    let remaining = host
        .db
        .query_row("SELECT count(*) FROM notifications", [], |r| {
            r.get::<_, u32>(0)
        })
        .unwrap();
    assert_eq!(remaining, status);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn default_server_survives_restart_and_reset_clears_it() {
    let path = std::env::temp_dir().join(format!("vesta-address-{}.db", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let mut host = Host::open(&path, None).unwrap();
    open_isdr(&mut host);
    host.card.verification_ids.push([1; 20]);
    let name = der::wrap(0x80, b"dp.test.example");
    let set = [name.clone(), der::wrap(0x81, &[1; 20])].concat();
    let ok = [0xbf, 0x3f, 3, 0x80, 1, 0, 0x90, 0];
    if vesta_card::RSP_V3 {
        assert_eq!(command(&mut host, 0xbf3f, &set), ok);
        assert_eq!(
            command(
                &mut host,
                0xbf3f,
                &[name.clone(), der::wrap(0x81, &[2; 20])].concat()
            )[5],
            8
        );
    } else {
        assert_eq!(command(&mut host, 0xbf3f, &set), [0x6a, 0x80]);
        assert_eq!(command(&mut host, 0xbf3f, &name), ok);
    }
    assert_eq!(
        command(&mut host, 0xbf3f, &der::wrap(0x80, b"/invalid")),
        [0x6a, 0x80]
    );
    drop(host);
    let mut host = Host::open(&path, None).unwrap();
    open_isdr(&mut host);
    let mut fields = [name, der::wrap(0x81, &[])].concat();
    if vesta_card::RSP_V3 {
        fields.extend(der::wrap(0x83, &[1; 20]));
    }
    let expected = der::wrap(0xbf3c, &fields);
    assert_eq!(
        command(&mut host, 0xbf3c, &[]),
        [expected.as_slice(), &[0x90, 0]].concat()
    );
    assert_eq!(
        command(&mut host, 0xbf34, &[0x82, 2, 5, 0x20]),
        [0xbf, 0x34, 3, 0x80, 1, 0, 0x90, 0]
    );
    drop(host);
    let mut host = Host::open(&path, None).unwrap();
    open_isdr(&mut host);
    assert_eq!(
        command(&mut host, 0xbf3c, &[]),
        [0xbf, 0x3c, 2, 0x81, 0, 0x90, 0]
    );
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn memory_reset_commits_deletion_and_preserves_notification_sequence() {
    let path = database_with_upp("memory-reset", OPERATIONAL_PROFILE_1, None);
    let db = Connection::open(&path).unwrap();
    db.execute("UPDATE card SET seq=37", []).unwrap();
    drop(db);
    let mut host = Host::open(&path, None).unwrap();
    open_isdr(&mut host);
    assert_eq!(
        command(&mut host, 0xbf34, &[0x82, 2, 6, 0x40]),
        [0xbf, 0x34, 3, 0x80, 1, 1, 0x90, 0]
    );
    assert_eq!(
        command(&mut host, 0xbf34, &[0x82, 2, 7, 0x80]),
        [0xbf, 0x34, 3, 0x80, 1, 0, 0x91, 11]
    );
    assert_eq!(command(&mut host, 0xbf2d, &[]), [0x69, 0x85]);
    let fetched = host.transmit(&[0x80, 0x12, 0, 0, 11]);
    assert_eq!(
        fetched,
        [0xd0, 9, 0x81, 3, 1, 1, 4, 0x82, 2, 0x81, 0x82, 0x90, 0]
    );
    drop(host);
    let mut host = Host::open(&path, None).unwrap();
    open_isdr(&mut host);
    assert!(host.card.profiles().is_empty());
    assert_eq!(host.card.free_nvm_bytes, PROFILE_CAPACITY);
    assert_eq!(
        host.db
            .query_row("SELECT seq FROM card", [], |row| row.get::<_, u32>(0))
            .unwrap(),
        37
    );
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn nickname_acknowledgement_requires_a_durable_update() {
    let path = std::env::temp_dir().join(format!("vesta-nickname-{}.db", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Connection::open(&path).unwrap();
    insert_profile(
        &db,
        OPERATIONAL_PROFILE_1,
        2,
        false,
        &vesta_card::FIRST_ISDP_AID,
    );
    db.execute_batch(
        "UPDATE profiles SET nickname='Original';
        CREATE TRIGGER skip_rename BEFORE UPDATE OF nickname ON profiles
        BEGIN SELECT RAISE(IGNORE); END;",
    )
    .unwrap();
    drop(db);
    let mut host = Host::open(&path, None).unwrap();
    let iccid = host.card.profiles()[0].wire_iccid();
    let request = [der::wrap(0x5a, &iccid), der::wrap(0x90, "出差".as_bytes())].concat();
    open_isdr(&mut host);
    assert_eq!(command(&mut host, 0xbf29, &request), hex("6581"));
    assert_eq!(command(&mut host, 0xbf2d, &[]), hex("6581"));
    drop(host);
    let mut host = Host::open(&path, None).unwrap();
    assert_eq!(host.card.profiles()[0].nickname, "Original");
    host.db.execute_batch("DROP TRIGGER skip_rename").unwrap();
    open_isdr(&mut host);
    assert_eq!(
        command(&mut host, 0xbf29, &request),
        hex("bf29038001009000")
    );
    drop(host);
    let host = Host::open(&path, None).unwrap();
    assert_eq!(host.card.profiles()[0].nickname, "出差");
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the prepared SGP.26 identity and TS.48 Profile"]
fn deleting_a_profile_rolls_back_partially_removed_recipients() {
    let lab = std::path::PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
    let identity_dir = lab.join("identity");
    let identity = (identity_dir.as_path(), "localhost");
    let path =
        std::env::temp_dir().join(format!("vesta-delete-recipients-{}.db", std::process::id()));
    init(
        &path,
        parse_eid("89049032123451234512345678901235").unwrap(),
    )
    .unwrap();
    let package = std::fs::read(lab.join("smdpp-data/upp/VESTA.der")).unwrap();
    let db = Connection::open(&path).unwrap();
    insert_profile(&db, &package, 2, false, &vesta_card::FIRST_ISDP_AID);
    db.execute_batch(
        "INSERT INTO subscriptions SELECT iccid,16,'a.example' FROM profiles;
        INSERT INTO subscriptions SELECT iccid,16,'b.example' FROM profiles;
        CREATE TRIGGER retain_recipient BEFORE DELETE ON subscriptions
        WHEN OLD.address='b.example' BEGIN SELECT RAISE(IGNORE); END;",
    )
    .unwrap();
    bind_download_signers(&db, identity);
    drop(db);

    let iccid = wire_iccid(&profile_image(&package).unwrap());
    let target = der::wrap(0x5a, &iccid);
    let counts = |host: &Host| {
        host.db
            .query_row(
                "SELECT (SELECT count(*) FROM profiles), (SELECT count(*) FROM subscriptions),
                    (SELECT count(*) FROM notifications), seq FROM card",
                [],
                |row| {
                    Ok((
                        row.get::<_, u32>(0)?,
                        row.get::<_, u32>(1)?,
                        row.get::<_, u32>(2)?,
                        row.get::<_, u64>(3)?,
                    ))
                },
            )
            .unwrap()
    };
    let mut host = Host::open(&path, Some(identity)).unwrap();
    open_isdr(&mut host);
    assert_eq!(command(&mut host, 0xbf33, &target), hex("6581"));
    drop(host);
    let mut host = Host::open(&path, Some(identity)).unwrap();
    assert_eq!(counts(&host), (1, 2, 0, 0));
    host.db
        .execute_batch("DROP TRIGGER retain_recipient")
        .unwrap();
    open_isdr(&mut host);
    host.db.execute_batch(
        "CREATE TEMP TRIGGER retain_pin BEFORE DELETE ON pin_state BEGIN SELECT RAISE(IGNORE); END",
    ).unwrap();
    assert_eq!(command(&mut host, 0xbf33, &target), hex("6581"));
    drop(host);
    let mut host = Host::open(&path, Some(identity)).unwrap();
    assert_eq!(counts(&host), (1, 2, 0, 0));
    open_isdr(&mut host);
    // Fail the second recipient after allocating its sequence number.
    host.db
        .execute_batch(
            "CREATE TEMP TRIGGER skip_second_notice BEFORE INSERT ON notifications
         WHEN NEW.seq=2 BEGIN SELECT RAISE(IGNORE); END",
        )
        .unwrap();
    assert_eq!(command(&mut host, 0xbf33, &target), hex("6581"));
    drop(host);
    let mut host = Host::open(&path, Some(identity)).unwrap();
    assert_eq!(counts(&host), (1, 2, 0, 0));
    open_isdr(&mut host);
    assert_eq!(command(&mut host, 0xbf33, &target), hex("bf33038001009000"));
    drop(host);
    let host = Host::open(&path, Some(identity)).unwrap();
    assert_eq!(counts(&host), (0, 0, 2, 2));
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn failed_reset_markers_cannot_delete_a_profile_on_reopen() {
    use rusqlite::OptionalExtension;

    let path = std::env::temp_dir().join(format!("vesta-reset-marker-{}.db", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Connection::open(&path).unwrap();
    insert_profile(
        &db,
        OPERATIONAL_PROFILE_1,
        2,
        false,
        &vesta_card::FIRST_ISDP_AID,
    );
    drop(db);

    let reset = |host: &mut Host| command(host, 0xbf34, &[0x82, 2, 7, 0x80]);
    for op in ["INSERT", "DELETE"] {
        let mut host = Host::open(&path, None).unwrap();
        open_isdr(&mut host);
        assert_eq!(host.card.profiles().len(), 1);
        host.db.execute_batch(&format!(
            "CREATE TRIGGER skip_marker BEFORE {op} ON pending_memory_reset BEGIN SELECT RAISE(IGNORE); END;"
        )).unwrap();
        assert_eq!(reset(&mut host), hex("6581"));
        drop(host);
        let db = Connection::open(&path).unwrap();
        let marker: Option<u8> = db
            .query_row("SELECT mask FROM pending_memory_reset", [], |row| {
                row.get(0)
            })
            .optional()
            .unwrap();
        assert_eq!(marker, (op == "DELETE").then_some(0));
        db.execute_batch("DROP TRIGGER skip_marker").unwrap();
    }
    let mut host = Host::open(&path, None).unwrap();
    open_isdr(&mut host);
    assert_eq!(host.card.profiles().len(), 1);
    assert_eq!(reset(&mut host), hex("bf34038001009000"));
    drop(host);
    assert!(Host::open(&path, None).unwrap().card.profiles().is_empty());
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the prepared SGP.26 identity"]
fn memory_reset_recovers_after_process_loss_and_cancels_on_storage_error() {
    const CHILD_DB: &str = "VESTA_TEST_MEMORY_RESET_DB";
    let lab = std::path::PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
    let dir = lab.join("identity");
    let identity = (dir.as_path(), "localhost");
    // Address reset and operational Profile deletion in the same ES10c command.
    let apdu = hex("81e2910007bf3404820205a000");
    if let Some(path) = std::env::var_os(CHILD_DB) {
        let mut host = Host::open(Path::new(&path), Some(identity)).unwrap();
        open_isdr(&mut host);
        host.card_transaction(|card, handler| {
            assert_eq!(card.transmit_with(&apdu, handler), hex("bf34038001009000"));
            assert!(card.profiles().is_empty());
            std::process::exit(73);
        })
        .unwrap();
        unreachable!();
    }
    let eid = parse_eid("89049032123451234512345678901235").unwrap();
    let package = OPERATIONAL_PROFILE_1;
    let path = std::env::temp_dir().join(format!("vesta-reset-loss-{}.db", std::process::id()));
    personalise(
        &path,
        eid,
        crate::runtime::personalisation::Personalisation {
            factory_dp: Some(("factory.example", Some([1; 20]))),
            ..Default::default()
        },
    )
    .unwrap();
    let db = Connection::open(&path).unwrap();
    insert_profile(&db, package, 2, false, &vesta_card::FIRST_ISDP_AID);
    db.execute(
        "UPDATE configured_dp SET address='user.example',allowed_ci=? WHERE slot=1",
        [[2u8; 20]],
    )
    .unwrap();
    db.execute_batch("INSERT INTO subscriptions SELECT iccid,16,'mno.example' FROM profiles;
        CREATE TRIGGER refuse_delete BEFORE DELETE ON profiles BEGIN SELECT RAISE(ABORT,'storage error'); END;").unwrap();
    bind_download_signers(&db, identity);
    drop(db);
    let mut host = Host::open(&path, Some(identity)).unwrap();
    open_isdr(&mut host);
    assert_eq!(host.transmit(&apdu), hex("6581"));
    drop(host);
    let host = Host::open(&path, Some(identity)).unwrap();
    assert_eq!(host.card.profiles().len(), 1);
    assert_eq!(host.card.addresses.default_dp(), Some("user.example"));
    assert_eq!(host.card.addresses.allowed_ci(), Some(&[2; 20]));
    drop(host);
    let interrupt = || {
        crate::tests::child_test(
            "restart_tests::profile_lifecycle::memory_reset_recovers_after_process_loss_and_cancels_on_storage_error",
        )
        .env(CHILD_DB, &path)
        .status()
        .unwrap()
    };
    assert_eq!(interrupt().code(), Some(73));
    // Storage can also fail while resuming an interrupted reset.
    assert!(Host::open(&path, Some(identity)).is_err());
    let host = Host::open(&path, Some(identity)).unwrap();
    assert_eq!(host.card.profiles().len(), 1);
    assert_eq!(host.card.addresses.default_dp(), Some("user.example"));
    assert_eq!(host.card.addresses.allowed_ci(), Some(&[2; 20]));
    assert_eq!(
        host.db
            .query_row("SELECT count(*) FROM notifications", [], |r| r
                .get::<_, u32>(0))
            .unwrap(),
        0
    );
    host.db.execute_batch("DROP TRIGGER refuse_delete").unwrap();
    drop(host);
    assert_eq!(interrupt().code(), Some(73));
    let staged = Connection::open(&path).unwrap();
    drop(staged);
    let iccid = wire_iccid(&profile_image(package).unwrap());
    let expected_metadata = der::wrap(
        0xbf2f,
        &[
            der::uint64(0x80, 1),
            der::wrap(0x81, &[4, 16]),
            der::wrap(12, b"mno.example"),
            der::wrap(0x5a, &iccid),
        ]
        .concat(),
    );
    let mut first_notice = None;
    for _ in 0..2 {
        let host = Host::open(&path, Some(identity)).unwrap();
        assert!(host.card.profiles().is_empty());
        assert_eq!(host.card.addresses.default_dp(), Some("factory.example"));
        assert_eq!(host.card.addresses.allowed_ci(), Some(&[1; 20]));
        assert_eq!(
            host.db
                .query_row("SELECT count(*) FROM notifications", [], |r| r
                    .get::<_, u32>(0))
                .unwrap(),
            1
        );
        let notice: Vec<u8> = host
            .db
            .query_row(
                "SELECT result FROM notifications WHERE seq=1 AND event=16",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let mut fields = der::single(&notice, 0x30).unwrap();
        let metadata = der::next(&mut fields, 0xbf2f).unwrap().raw;
        assert_eq!(metadata, expected_metadata);
        identity::verify(
            &host.id.as_ref().unwrap().signers.primary().euicc,
            metadata,
            der::next(&mut fields, 0x5f37).unwrap().value,
        )
        .unwrap();
        if let Some(previous) = &first_notice {
            assert_eq!(previous, &notice);
        } else {
            first_notice = Some(notice);
        }
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
fn memory_reset_recovers_each_mep_layout() {
    for mode in [MepMode::B, MepMode::A2, MepMode::A1] {
        let path =
            std::env::temp_dir().join(format!("vesta-reset-{mode:?}-{}.db", std::process::id()));
        personalise(
            &path,
            vesta_card::Eid::EXAMPLE.into_bytes(),
            Personalisation {
                ports: Some((1, mode)),
                ..Default::default()
            },
        )
        .unwrap();
        let db = Connection::open(&path).unwrap();
        insert_profile(
            &db,
            OPERATIONAL_PROFILE_1,
            2,
            false,
            &vesta_card::FIRST_ISDP_AID,
        );
        db.execute("UPDATE profiles SET esim_port=1", []).unwrap();
        let version = || {
            db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))
                .unwrap()
        };
        assert_eq!(version(), crate::storage::schema::VERSION);
        let mut host = Host::open(&path, None).unwrap();
        assert_eq!(host.card.profiles()[0].assigned_port(), Some(1));
        // MEP-B permits port 1 to be the Command Port. A1/A2 have a dedicated ISD-R.
        host.card.select_port(u8::from(mode == MepMode::B)).unwrap();
        assert!(host
            .card_transaction(|_, handler| {
                handler.stage_memory_reset(0x80).unwrap();
                // Roll back the second transaction while keeping the committed marker.
                handler.storage_failed = true;
            })
            .is_err());
        drop(host);
        assert_eq!(version(), crate::storage::schema::VERSION);
        let host = Host::open(&path, None).unwrap();
        assert!(host.card.profiles().is_empty());
        assert_eq!(host.card.current_port(), 0);
        assert_eq!(version(), crate::storage::schema::VERSION);
        drop(host);
        drop(db);
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
#[ignore = "set VESTA_TS48_DER to the unpacked GSMA TS.48 v2.0 fixture"]
fn refresh_state_change_closes_every_supplementary_channel_and_persists_the_switch() {
    let package = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    let path = std::env::temp_dir().join(format!("vesta-cat-complete-{}.db", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let aid = vesta_card::isdp_aid(0x16).unwrap();
    let db = Connection::open(&path).unwrap();
    insert_profile(&db, &package, 2, false, &aid);
    drop(db);
    let mut host = Host::open(&path, None).unwrap();
    open_isdr(&mut host);
    let mut profile = vec![0x80, 0x10, 0, 0, 34];
    profile.extend([0; 34]);
    profile[7] = 0x80;
    profile[38] = 0x20;
    assert_eq!(host.transmit(&profile), [0x90, 0]);
    assert_eq!(
        host.transmit(&[0x80, 0xaa, 0, 0, 4, 0xa9, 2, 0x81, 0]),
        [0x90, 0]
    );
    // Includes empty channels and the ISD-R session on channel 1.
    for channel in 2..=4 {
        assert_eq!(host.transmit(&[0, 0x70, 0, 0, 1]), [channel, 0x90, 0]);
    }
    assert_eq!(
        switch(&mut host, 0xbf31, &aid, true),
        [0xbf, 0x31, 3, 0x80, 1, 0, 0x91, 11]
    );
    assert_eq!(
        host.transmit(&[0x80, 0x12, 0, 0, 0]),
        [0xd0, 9, 0x81, 3, 1, 1, 9, 0x82, 2, 0x81, 0x82, 0x90, 0]
    );
    assert_eq!(
        host.transmit(&[0x80, 0x14, 0, 0, 12, 0x81, 3, 1, 1, 9, 2, 2, 0x82, 0x81, 0x83, 1, 0]),
        [0x90, 0]
    );
    assert!(host.card.profiles()[0].enabled);
    for channel in [1, 2, 3, 0x40] {
        assert_eq!(host.transmit(&[channel, 0xc0, 0, 0, 1]), [0x68, 0x81]);
    }
    for channel in 1..=3 {
        assert_eq!(host.transmit(&[0, 0x70, 0, 0, 1]), [channel, 0x90, 0]);
    }
    assert_eq!(host.transmit(&[0, 0x70, 0, 0, 1]), [0x6a, 0x81]);
    drop(host);
    let host = Host::open(&path, None).unwrap();
    assert!(host.card.profiles()[0].enabled);
    assert!(host.card.pending_refresh().is_none());
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn rsp_challenge_needs_no_identity_and_rejects_unexpected_fields() {
    let path = std::env::temp_dir().join(format!("vesta-es10-challenge-{}.db", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let mut host = Host::open(&path, None).unwrap();
    open_isdr(&mut host);
    let first = command(&mut host, 0xbf2e, &[]);
    assert_eq!(first.len(), 23);
    assert_eq!(&first[..5], &[0xbf, 0x2e, 18, 0x80, 16]);
    assert_eq!(&first[21..], &[0x90, 0]);
    assert_eq!(command(&mut host, 0xbf2e, &[0x05, 0]), [0x6a, 0x80]);
    assert_eq!(command(&mut host, 0xbf7e, &[]), [0x6a, 0x88]);
    assert_eq!(
        host.transmit(&[0x81, 0xe2, 0x91, 0, 4, 0xbf, 0x81, 1, 0, 0]),
        [0x6a, 0x88]
    );
    assert_eq!(
        host.transmit(&[0x81, 0xe2, 0x91, 0, 4, 0xbf, 0x81, 1, 1, 0]),
        [0x6a, 0x80]
    );
    assert_eq!(
        host.transmit(&[0x81, 0xe2, 0x91, 0, 5, 0xbf, 0x81, 1, 0, 0, 0]),
        [0x6a, 0x80]
    );
    let next = command(&mut host, 0xbf2e, &[]);
    assert_eq!(next.len(), first.len());
    assert_ne!(first[5..21], next[5..21]);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn logical_and_memory_resets_apply_their_respective_rsp_session_scope() {
    let path = std::env::temp_dir().join(format!("vesta-rsp-reset-{}.db", std::process::id()));
    personalise(
        &path,
        vesta_card::Eid::EXAMPLE.into_bytes(),
        Personalisation {
            ports: Some((1, MepMode::B)),
            ..Default::default()
        },
    )
    .unwrap();
    let mut host = Host::open(&path, None).unwrap();
    let select_isdr = hex("00a4040c10a0000005591010ffffffff8900000100");
    // Logical resets affect one port. A successful eUICC Memory Reset
    // discards the RSP session even if no Profile was deleted (SGP.22 §3).
    enum Reset {
        Logical(u8),
        Memory {
            request: &'static str,
            expected: &'static str,
        },
    }
    for (reset, session_survives) in [
        (Reset::Logical(0), true),
        (Reset::Logical(1), false),
        (
            Reset::Memory {
                request: "80e2910007bf34048202078000",
                expected: "bf34038001019000",
            },
            false,
        ),
        (
            Reset::Memory {
                request: "80e2910007bf34048202088000",
                expected: "6a80",
            },
            true,
        ),
    ] {
        assert!(!host.power_on().is_empty());
        host.set_protocol(vesta_ccid::Protocol::T1 {
            ifsc: 32,
            ifsd: 32,
            nad: 0,
        });
        assert_eq!(
            host.transmit(&hex("807c04000980010190010391010200")),
            hex("800101900203039101029000")
        );
        assert_eq!(host.transmit(&hex("807c0001")), hex("9000"));
        assert_eq!(host.transmit(&select_isdr), hex("9000"));
        let challenge = host.transmit(&hex("80e2910003bf2e0000"));
        assert_eq!(challenge.len(), 23);
        assert_eq!(&challenge[..5], &hex("bf2e128010"));
        assert_eq!(&challenge[21..], &hex("9000"));
        // A malformed CancelSession must leave this port's challenge active.
        for invalid in [
            "80e2910008bf4105800081010000",
            "80e2910019bf41168011000102030405060708090a0b0c0d0e0f1081010000",
        ] {
            assert_eq!(host.transmit(&hex(invalid)), hex("6a80"));
        }
        assert_eq!(host.transmit(&hex("00a4000c023f00")), hex("9000"));

        if let Reset::Logical(port) = reset {
            assert_eq!(
                host.transmit(&[0x80, 0x7c, 1, port, 0]),
                [der::wrap(0x80, vesta_card::ATR), hex("9000")].concat()
            );
        }
        assert_eq!(host.transmit(&hex("807c0000")), hex("9000"));
        assert_eq!(host.transmit(&select_isdr), hex("9000"));
        if let Reset::Memory { request, expected } = reset {
            assert_eq!(host.transmit(&hex(request)), hex(expected));
        }
        // A CancelSession on port 0 detects an active session on port 1.
        let cancel = host.transmit(&hex("80e2910009bf410680010181010000"));
        assert_eq!(
            cancel,
            if session_survives {
                hex("6985")
            } else {
                hex("bf41038101059000")
            }
        );
    }
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the controlled Linux test identity and UPP"]
fn mep_refresh_notifications_and_port_assignment_commit_together() {
    let lab = std::path::PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
    let fixture = std::fs::read(lab.join("smdpp-data/upp/VESTA.der")).unwrap();
    let identity_dir = lab.join("identity");
    let identity = (identity_dir.as_path(), "localhost:18443");
    let path = std::env::temp_dir().join(format!("vesta-mep-notify-{}.db", std::process::id()));
    personalise(
        &path,
        parse_eid("89049032123451234512345678901235").unwrap(),
        crate::runtime::personalisation::Personalisation {
            ports: Some((1, vesta_card::lsi::MepMode::B)),
            ..Default::default()
        },
    )
    .unwrap();
    let db = Connection::open(&path).unwrap();
    let next = vesta_card::isdp_aid(0x12).unwrap();
    let old = with_iccid_suffix(&fixture, 0x58);
    let new = with_iccid_suffix(&fixture, 0x66);
    insert_profile(&db, &fixture, 2, true, &vesta_card::FIRST_ISDP_AID);
    insert_profile(&db, &new, 2, false, &next);
    insert_profile(&db, &old, 2, false, &vesta_card::isdp_aid(0x11).unwrap());
    let old_id = wire_iccid(&profile_image(&old).unwrap());
    let new_id = wire_iccid(&profile_image(&new).unwrap());
    db.execute(
        "UPDATE profiles SET esim_port=1 WHERE iccid=?",
        [old_id.as_slice()],
    )
    .unwrap();
    db.execute(
        "INSERT INTO subscriptions SELECT iccid,96,'mep.test' FROM profiles",
        [],
    )
    .unwrap();
    bind_download_signers(&db, identity);
    drop(db);

    let mut host = Host::open(&path, Some(identity)).unwrap();
    assert!(!host.power_on().is_empty());
    host.set_protocol(vesta_ccid::Protocol::T1 {
        ifsc: 32,
        ifsd: 32,
        nad: 0,
    });
    assert_eq!(
        host.transmit(&hex("807c04000980010190010391010200")),
        hex("800101900203039101029000")
    );
    assert_eq!(host.transmit(&hex("807c0001")), hex("9000"));
    assert_eq!(host.transmit(&hex("0070000001")), hex("019000"));
    assert_eq!(
        host.transmit(&hex("01a4040c10a0000005591010ffffffff8900000100")),
        hex("9000")
    );
    assert_eq!(host.transmit(&hex("8010000003000080")), hex("9000"));
    if !vesta_card::RSP_V3 {
        assert_eq!(
            switch(&mut host, 0xbf31, &next, true),
            hex("bf310380017f9000")
        );
        assert_eq!(
            host.db
                .query_row("SELECT count(*) FROM notifications", [], |r| r
                    .get::<_, u32>(0))
                .unwrap(),
            0
        );
        drop(host);
        std::fs::remove_file(path).unwrap();
        return;
    }
    assert_eq!(
        switch(&mut host, 0xbf31, &next, true),
        hex("bf3103800100910b")
    );
    drop(host);

    // With no signing identity, recovery must roll back both notifications and assignments.
    let mut interrupted = Host::open(&path, None).unwrap();
    assert!(interrupted.power_on().is_empty());
    drop(interrupted);
    let mut failed_commit = Host::open(&path, Some(identity)).unwrap();
    failed_commit
        .db
        .execute_batch(
            "CREATE TEMP TRIGGER skip_refresh BEFORE UPDATE OF pending_iccid ON card_ports
         BEGIN SELECT RAISE(IGNORE); END",
        )
        .unwrap();
    assert!(failed_commit.power_on().is_empty());
    drop(failed_commit);
    let mut recovered = Host::open(&path, Some(identity)).unwrap();
    let port_one = |card: &Card| {
        card.profiles()
            .iter()
            .find(|p| p.assigned_port() == Some(1))
            .unwrap()
            .wire_iccid()
    };
    assert_eq!(port_one(&recovered.card), old_id);
    assert_eq!(
        recovered
            .card
            .port_states()
            .find(|p| p.number == 1)
            .unwrap()
            .pending_refresh,
        Some((new_id, true))
    );
    assert!(!recovered.power_on().is_empty());
    assert_eq!(port_one(&recovered.card), new_id);
    assert!(!recovered.power_on().is_empty());
    let queued: Vec<(u8, Vec<u8>)> = recovered
        .db
        .prepare("SELECT event,metadata FROM notifications ORDER BY seq")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(queued.len(), 2);
    for ((event, meta), (expected_event, id)) in queued.iter().zip([(32, old_id), (64, new_id)]) {
        assert_eq!(*event, expected_event);
        assert!(meta.ends_with(&der::wrap(0x5a, &id)));
    }
    drop(recovered);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the controlled Linux test identity and UPP"]
fn rpm_switch_recovery_commits_all_three_events_and_the_directory_once() {
    use vesta_card::RpmSwitch;

    let lab = std::path::PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
    let fixture = std::fs::read(lab.join("smdpp-data/upp/VESTA.der")).unwrap();
    let dir = lab.join("identity");
    let identity = (dir.as_path(), "localhost:18443");
    let path = std::env::temp_dir().join(format!("vesta-rpm-switch-{}.db", std::process::id()));
    personalise(
        &path,
        parse_eid("89049032123451234512345678901235").unwrap(),
        crate::runtime::personalisation::Personalisation {
            ports: Some((1, vesta_card::lsi::MepMode::B)),
            ..Default::default()
        },
    )
    .unwrap();
    let db = Connection::open(&path).unwrap();
    let old = with_iccid_suffix(&fixture, 0x58);
    let new = with_iccid_suffix(&fixture, 0x66);
    let old_id = wire_iccid(&profile_image(&old).unwrap());
    let new_id = wire_iccid(&profile_image(&new).unwrap());
    let other_id = wire_iccid(&profile_image(&fixture).unwrap());
    insert_profile(&db, &fixture, 2, true, &vesta_card::FIRST_ISDP_AID);
    insert_profile(&db, &old, 2, false, &vesta_card::isdp_aid(0x11).unwrap());
    insert_profile(&db, &new, 2, false, &vesta_card::isdp_aid(0x12).unwrap());
    db.execute("UPDATE profiles SET esim_port=1 WHERE iccid=?", [old_id])
        .unwrap();
    db.execute(
        "INSERT INTO subscriptions SELECT iccid,126,'rpm.example' FROM profiles",
        [],
    )
    .unwrap();
    bind_download_signers(&db, identity);
    drop(db);

    // Commit the accepted package state, then close before FETCH.
    let plan = RpmSwitch {
        disable: Some(old_id),
        delete: true,
        enable: Some(new_id),
    };
    let mut host = Host::open(&path, Some(identity)).unwrap();
    host.card.select_port(1).unwrap();
    host.card.restore_rpm_switch(Some(plan)).unwrap();
    host.db.execute_batch(
        "CREATE TEMP TRIGGER skip_plan BEFORE INSERT ON rpm_pending BEGIN SELECT RAISE(IGNORE); END",
    ).unwrap();
    {
        let tx = host.db.transaction().unwrap();
        assert!(crate::storage::sync(
            &host.card,
            &tx,
            &crate::storage::enabled_profiles(&host.card),
            host.id.as_ref()
        )
        .is_err());
    }
    host.db.execute_batch("DROP TRIGGER skip_plan").unwrap();
    let tx = host.db.transaction().unwrap();
    crate::storage::sync(
        &host.card,
        &tx,
        &crate::storage::enabled_profiles(&host.card),
        host.id.as_ref(),
    )
    .unwrap();
    tx.commit().unwrap();
    host.db
        .execute_batch(
            "CREATE TRIGGER fail_mid_switch BEFORE INSERT ON notifications WHEN NEW.event=2
        BEGIN SELECT RAISE(IGNORE); END",
        )
        .unwrap();
    drop(host);

    let mut failed = Host::open(&path, Some(identity)).unwrap();
    assert!(failed.power_on().is_empty());
    let count_notifications = |db: &Connection| {
        db.query_row("SELECT count(*) FROM notifications", [], |r| {
            r.get::<_, usize>(0)
        })
        .unwrap()
    };
    assert_eq!(count_notifications(&failed.db), 0);
    failed
        .db
        .execute_batch("DROP TRIGGER fail_mid_switch")
        .unwrap();
    drop(failed);

    let mut host = Host::open(&path, Some(identity)).unwrap();
    assert_eq!(
        host.card
            .port_states()
            .find(|p| p.number == 1)
            .unwrap()
            .pending_rpm,
        Some(plan)
    );
    host.db.execute_batch(
        "CREATE TEMP TRIGGER keep_plan BEFORE DELETE ON rpm_pending BEGIN SELECT RAISE(IGNORE); END",
    ).unwrap();
    assert!(host.power_on().is_empty());
    assert_eq!(count_notifications(&host.db), 0);
    drop(host);
    let mut host = Host::open(&path, Some(identity)).unwrap();
    let owner = |card: &Card, port| {
        card.profiles()
            .iter()
            .find(|p| p.assigned_port() == Some(port))
            .map(CardProfile::wire_iccid)
    };
    assert_eq!(owner(&host.card, 1), Some(old_id));
    assert!(!host.power_on().is_empty());
    assert_eq!(owner(&host.card, 1), Some(new_id));
    assert_eq!(owner(&host.card, 0), Some(other_id));
    assert!(host
        .card
        .profiles()
        .iter()
        .all(|p| p.wire_iccid() != old_id));
    let events = host
        .db
        .prepare("SELECT event,metadata FROM notifications ORDER BY seq")
        .unwrap()
        .query_map([], |r| Ok((r.get::<_, u8>(0)?, r.get::<_, Vec<u8>>(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert_eq!(events.len(), 3);
    for ((event, meta), (expected, id)) in
        events.iter().zip([(4, old_id), (2, old_id), (8, new_id)])
    {
        assert_eq!(*event, expected);
        assert!(meta.ends_with(&der::wrap(0x5a, &id)));
    }
    drop(host);
    let mut host = Host::open(&path, Some(identity)).unwrap();
    assert!(!host.power_on().is_empty());
    assert_eq!(count_notifications(&host.db), 3);
    assert_eq!(owner(&host.card, 1), Some(new_id));
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "set VESTA_TS48_DER to the unpacked GSMA TS.48 fixture"]
fn enterprise_reference_transfer_is_atomic_and_survives_reopen() {
    use der::wrap;
    use vesta_card::EnterpriseConfiguration;

    let fixture = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    let other = with_iccid_suffix(&fixture, 0x58);
    let first = wire_iccid(&profile_image(&fixture).unwrap());
    let second = wire_iccid(&profile_image(&other).unwrap());
    let path = std::env::temp_dir().join(format!("vesta-enterprise-{}.db", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let host = Host::open(&path, None).unwrap();
    insert_profile(&host.db, &fixture, 2, false, &vesta_card::FIRST_ISDP_AID);
    insert_profile(
        &host.db,
        &other,
        2,
        false,
        &vesta_card::isdp_aid(0x11).unwrap(),
    );
    let enterprise = |reference| {
        let bits: &[u8] = if reference { &[7, 128] } else { &[0] };
        EnterpriseConfiguration::parse(
            &[
                wrap(0x80, &[42, 1]),
                wrap(0x81, b"Enterprise"),
                wrap(0xa2, &[wrap(0x80, bits), wrap(0x81, &[0])].concat()),
            ]
            .concat(),
        )
        .unwrap()
    };
    enterprise::save(&host.db, &first, &enterprise(true)).unwrap();
    enterprise::save(&host.db, &second, &enterprise(false)).unwrap();
    let manager = [42, 2];
    let permissions = [
        wrap(
            0xa0,
            &wrap(0x30, &[wrap(0x80, &manager), wrap(0x5c, &[0xbd])].concat()),
        ),
        wrap(0x83, &[42, 3]),
    ]
    .concat();
    host.db
        .execute(
            "INSERT INTO profile_rpm_configuration VALUES(?,?)",
            params![second, permissions],
        )
        .unwrap();
    drop(host);

    let promote = wrap(0xbd, &enterprise(true).as_bytes());
    let assert_reference = |host: &Host, reference| {
        let references: Vec<_> = host
            .card
            .profiles()
            .iter()
            .filter(|p| {
                p.details
                    .enterprise
                    .as_ref()
                    .and_then(EnterpriseConfiguration::rules)
                    .is_some_and(|r| r.is_reference())
            })
            .map(CardProfile::wire_iccid)
            .collect();
        assert_eq!(references, [reference]);
    };
    for fail in [true, false] {
        let mut host = Host::open(&path, None).unwrap();
        assert_reference(&host, first);
        host.card
            .rpm_update_metadata(&second, &manager, &[0; 20], &promote)
            .unwrap();
        assert_reference(&host, second);
        if fail {
            host.db
                .execute_batch(
                    "CREATE TRIGGER fail_promote BEFORE UPDATE ON profile_enterprise_configuration
                WHEN NEW.iccid=(SELECT iccid FROM profiles ORDER BY rowid DESC LIMIT 1)
                BEGIN SELECT RAISE(ABORT,'simulated promotion write failure'); END;",
                )
                .unwrap();
        }
        let tx = host.db.transaction().unwrap();
        let result = crate::storage::sync(&host.card, &tx, &[], None);
        if fail {
            assert!(result.is_err());
            tx.rollback().unwrap();
            host.db.execute_batch("DROP TRIGGER fail_promote").unwrap();
        } else {
            result.unwrap();
            tx.commit().unwrap();
        }
    }
    for skip_delete in [true, false] {
        let mut host = Host::open(&path, None).unwrap();
        assert_reference(&host, second);
        host.card
            .rpm_update_metadata(&second, &manager, &[0; 20], &wrap(0x5c, &[0xbd]))
            .unwrap();
        if skip_delete {
            host.db.execute_batch(
                "CREATE TEMP TRIGGER skip_enterprise_delete BEFORE DELETE ON profile_enterprise_configuration
                 BEGIN SELECT RAISE(IGNORE); END;",
            ).unwrap();
        }
        let tx = host.db.transaction().unwrap();
        let result = crate::storage::sync(&host.card, &tx, &[], None);
        if skip_delete {
            assert!(result.is_err());
            tx.rollback().unwrap();
        } else {
            result.unwrap();
            tx.commit().unwrap();
        }
    }
    let host = Host::open(&path, None).unwrap();
    assert!(host
        .card
        .profiles()
        .iter()
        .find(|p| p.wire_iccid() == second)
        .unwrap()
        .details
        .enterprise
        .is_none());
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the generated VESTA-RAM-METADATA UPP"]
fn vendor_metadata_capacity_survives_update_and_reopen() {
    use der::wrap;
    use vesta_card::UpdateMetadataError;
    let path = ota_database("vendor-metadata-space", "VESTA-RAM-METADATA.der", None);
    let host = Host::open(&path, None).unwrap();
    let id = host.card.profiles()[0].wire_iccid();
    let initial_size = host.card.profiles()[0].details.size;
    let initial_free = host.card.free_nvm_bytes;
    let manager = [42, 2];
    let entry = [wrap(0x80, &manager), wrap(0x5c, &[0xbf, 0x22])].concat();
    let permission = [wrap(0xa0, &wrap(0x30, &entry)), wrap(0x83, &[42, 3])].concat();
    host.db
        .execute(
            "INSERT OR REPLACE INTO profile_rpm_configuration VALUES(?,?)",
            params![id, permission],
        )
        .unwrap();
    drop(host);
    let mut host = Host::open(&path, None).unwrap();
    let services = wrap(
        0x30,
        &[wrap(0x80, &[42, 1]), wrap(0xa1, &wrap(4, &[1; 256]))].concat(),
    );
    let charge = services.len() as u32;
    let command = wrap(0xbf22, &services);
    host.card.free_nvm_bytes = charge - 1;
    assert_eq!(
        host.card
            .rpm_update_metadata(&id, &manager, &[0; 20], &command)
            .err(),
        Some(UpdateMetadataError::InsufficientStorage)
    );
    assert_eq!(host.card.profiles()[0].details.size, initial_size);
    assert!(host.card.profiles()[0].details.vendor_services.is_none());
    host.card.free_nvm_bytes = initial_free;
    for (cmd, bytes) in [(command, charge), (wrap(0x5c, &[0xbf, 0x22]), 0)] {
        let updated = host
            .card
            .rpm_update_metadata(&id, &manager, &[0; 20], &cmd)
            .unwrap();
        let tx = host.db.transaction().unwrap();
        rsp::save_metadata(&tx, updated).unwrap();
        tx.commit().unwrap();
        assert_eq!(host.card.free_nvm_bytes, initial_free - bytes);
        assert_eq!(host.card.profiles()[0].details.size, initial_size + bytes);
        drop(host);
        host = Host::open(&path, None).unwrap();
        assert_eq!(host.card.free_nvm_bytes, initial_free - bytes);
        assert_eq!(host.card.profiles()[0].details.size, initial_size + bytes);
    }
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn cold_open_rejects_invalid_rpm_delete_flags_before_replaying_a_switch() {
    let path = database_with_upp("rpm-flag", OPERATIONAL_PROFILE_1, None);
    let db = Connection::open(&path).unwrap();
    db.pragma_update(None, "ignore_check_constraints", true)
        .unwrap();
    db.execute(
        "INSERT INTO rpm_pending(port,disable_iccid,delete_disabled)
         SELECT esim_port,iccid,0 FROM profiles",
        [],
    )
    .unwrap();
    let host = Host::open(&path, None).unwrap();
    let enabled = crate::storage::enabled_profiles(&host.card);
    for invalid in [-1, 2] {
        db.execute("UPDATE rpm_pending SET delete_disabled=?", [invalid])
            .unwrap();
        // A writer must not silently normalize corruption after opening the card.
        let tx = db.unchecked_transaction().unwrap();
        assert!(
            matches!(crate::storage::sync(&host.card, &tx, &enabled, None), Err(e)
            if e.to_string() == "invalid stored RPM delete flag")
        );
        tx.rollback().unwrap();
    }
    drop(host);
    for invalid in [-1, 2] {
        db.execute("UPDATE rpm_pending SET delete_disabled=?", [invalid])
            .unwrap();
        assert!(matches!(Host::open(&path, None), Err(e)
            if e.to_string() == "invalid stored RPM delete flag"));
        let stored: i64 = db
            .query_one("SELECT delete_disabled FROM rpm_pending", [], |r| r.get(0))
            .unwrap();
        assert_eq!(stored, invalid);
    }
    for delete in [false, true] {
        db.execute("UPDATE rpm_pending SET delete_disabled=?", [delete])
            .unwrap();
        let host = Host::open(&path, None).unwrap();
        let pending = host.card.port_states().next().unwrap().pending_rpm.unwrap();
        assert_eq!(pending.delete, delete);
        assert_eq!(pending.disable, Some(host.card.profiles()[0].wire_iccid()));
    }
    drop(db);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn cold_open_rejects_invalid_memory_reset_markers_without_deleting_profiles() {
    let path = database_with_upp("reset-mask", OPERATIONAL_PROFILE_1, None);
    let db = Connection::open(&path).unwrap();
    db.pragma_update(None, "ignore_check_constraints", true)
        .unwrap();
    // An operational Profile must not be deleted if any reserved bit is set.
    for marker in [
        (1, 0, 0x81),
        (1, 0, 0x82),
        (1, 0, 0x84),
        (1, 0, 0xff),
        (1, 0, -8),
        (1, 0, 256),
        (2, 0, 0x80),
        (1, 1, 0x80),
    ] {
        db.execute(
            "INSERT INTO pending_memory_reset(slot,port,mask) VALUES(?,?,?)",
            marker,
        )
        .unwrap();
        assert!(matches!(Host::open(&path, None), Err(e)
            if e.to_string() == "invalid stored memory reset marker"));
        let stored: (i32, i32, i32) = db
            .query_one("SELECT slot,port,mask FROM pending_memory_reset", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap();
        assert_eq!(stored, marker);
        let count: usize = db
            .query_one("SELECT count(*) FROM profiles", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 1);
        db.execute("DELETE FROM pending_memory_reset", []).unwrap();
    }
    // SQLite INTEGER affinity can still store a fractional value. Bitwise
    // operations alone would truncate it to the valid destructive mask 128.
    db.execute("INSERT INTO pending_memory_reset VALUES(1,0,128.5)", [])
        .unwrap();
    assert!(matches!(Host::open(&path, None), Err(e)
        if e.to_string() == "invalid stored memory reset marker"));
    db.execute("DELETE FROM pending_memory_reset", []).unwrap();
    // Shared format, including the two options added in SGP.22 v3.
    db.execute("INSERT INTO pending_memory_reset VALUES(1,0,248)", [])
        .unwrap();
    assert!(Host::open(&path, None).unwrap().card.profiles().is_empty());
    drop(db);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn cold_open_validates_switch_and_termination_markers_on_each_port() {
    let package = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.4.5-v2.der");
    let path = database_with_upp("port-markers", package, Some((1, MepMode::B)));
    let db = Connection::open(&path).unwrap();
    let id = wire_iccid(&profile_image(package).unwrap());
    // Exercise recovery independently of the constraints on writes.
    db.pragma_update(None, "ignore_check_constraints", true)
        .unwrap();
    for port in 0..=1 {
        let update = "UPDATE card_ports SET pending_iccid=?1,pending_enable=?2 WHERE port=?3";
        db.execute("UPDATE profiles SET esim_port=NULL", [])
            .unwrap();
        // A disabled target makes a mistakenly normalized nonzero enable flag
        // look valid to the card's higher-level switch-state checks.
        for (target, action) in [(Some(id), Some(2)), (Some(id), None), (None, Some(0))] {
            db.execute(update, params![target, action, port]).unwrap();
            let error = Host::open(&path, None).err().expect("invalid port marker");
            assert_eq!(
                error.to_string(),
                format!("invalid pending REFRESH state on port {port}")
            );
        }

        for enable in [true, false] {
            if !enable {
                db.execute("UPDATE profiles SET esim_port=?", [port])
                    .unwrap();
            }
            db.execute(update, params![id, enable, port]).unwrap();
            let host = Host::open(&path, None).unwrap();
            let state = host
                .card
                .port_states()
                .find(|state| state.number == port)
                .unwrap();
            assert_eq!(state.pending_refresh, Some((id, enable)));
        }
        db.execute("UPDATE card_ports SET terminated=1 WHERE port=?", [port])
            .unwrap();
        let error = Host::open(&path, None)
            .err()
            .expect("conflicting port markers");
        assert_eq!(
            error.to_string(),
            format!("pending REFRESH on terminated port {port}")
        );
        db.execute("UPDATE card_ports SET terminated=0 WHERE port=?", [port])
            .unwrap();
        db.execute(
            update,
            params![Option::<Vec<u8>>::None, Option::<bool>::None, port],
        )
        .unwrap();
    }
    db.execute("UPDATE card_ports SET terminated=-1 WHERE port=1", [])
        .unwrap();
    let error = Host::open(&path, None)
        .err()
        .expect("invalid termination flag");
    assert_eq!(error.to_string(), "invalid termination state on port 1");
    db.execute("UPDATE card_ports SET terminated=1 WHERE port=1", [])
        .unwrap();
    let host = Host::open(&path, None).unwrap();
    assert!(
        host.card
            .port_states()
            .find(|p| p.number == 1)
            .unwrap()
            .terminated
    );
    drop(host);
    drop(db);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires VESTA_TEST_LAB"]
fn prepare_download_validates_der_before_returning_no_session() {
    let lab = std::path::PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
    let path = std::env::temp_dir().join(format!("vesta-bf21-{}.db", std::process::id()));
    init(
        &path,
        parse_eid("89049032123451234512345678901235").unwrap(),
    )
    .unwrap();
    let mut host = Host::open(&path, Some((&lab.join("identity"), "localhost"))).unwrap();
    open_isdr(&mut host);
    for (length, flag) in [(1, 0), (16, 0), (0, 0), (17, 0), (1, 1)] {
        let tx = der::wrap(0x80, &vec![0x11; length]);
        let signed = der::wrap(0x30, &[tx.as_slice(), &[1, 1, flag]].concat());
        let fields = [signed.as_slice(), &[0x5f, 0x37, 0, 0x30, 0]].concat();
        let expected = if (1..=16).contains(&length) && flag == 0 {
            let error = der::wrap(0xa1, &[tx.as_slice(), &[2, 1, 4]].concat());
            [der::wrap(0xbf21, &error), vec![0x90, 0]].concat()
        } else {
            vec![0x6a, 0x80]
        };
        assert_eq!(command(&mut host, 0xbf21, &fields), expected);
    }
    drop(host);
    std::fs::remove_file(path).unwrap();
}
