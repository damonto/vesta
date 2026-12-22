use super::*;

#[test]
fn open_rejects_invalid_isdp_aids() {
    let package = OPERATIONAL_PROFILE_1;
    let path = std::env::temp_dir().join(format!("vesta-isdp-invalid-{}.db", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Connection::open(&path).unwrap();
    let image = profile_image(package).unwrap();
    let app_aid = image.application_aids().next().unwrap();
    insert_profile(&db, package, 2, false, &vesta_card::FIRST_ISDP_AID);
    for invalid in [
        &[][..],
        &[0; 4],
        &[1; 17],
        &vesta_card::ISDR,
        &vesta_card::ECASD,
        app_aid,
    ] {
        db.execute("UPDATE profiles SET aid=?", [invalid]).unwrap();
        assert!(matches!(Host::open(&path, None), Err(e)
            if e.to_string().contains("invalid stored ISD-P AID")));
        let stored: Vec<u8> = db
            .query_one("SELECT aid FROM profiles", [], |r| r.get(0))
            .unwrap();
        assert_eq!(stored, invalid);
    }
    drop(db);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn open_rejects_a_subscription_with_no_profile() {
    let path = database_with_upp("subscription-owner", OPERATIONAL_PROFILE_1, None);
    let db = Connection::open(&path).unwrap();
    db.pragma_update(None, "foreign_keys", false).unwrap();
    db.execute(
        "INSERT INTO subscriptions(iccid,event,address) VALUES(?,1,'example.test')",
        [[0u8; 10].as_slice()],
    )
    .unwrap();
    drop(db);
    assert!(matches!(Host::open(&path, None), Err(e)
        if e.to_string().contains("invalid stored foreign key in subscriptions")));
    std::fs::remove_file(path).unwrap();
}
