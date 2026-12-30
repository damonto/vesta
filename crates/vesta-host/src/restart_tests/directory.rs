use super::*;
use crate::storage::access::profiles as profile_records;

#[test]
fn open_rejects_invalid_isdp_aids() {
    let package = OPERATIONAL_PROFILE_1;
    let path = std::env::temp_dir().join(format!("vesta-isdp-invalid-{}.redb", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let open_fixture = || Store::open(&path).unwrap();
    let image = profile_image(package).unwrap();
    let app_aid = image.application_aids().next().unwrap();
    insert_profile(
        &open_fixture(),
        package,
        2,
        false,
        &vesta_card::FIRST_ISDP_AID,
    );
    for invalid in [
        &[][..],
        &[0; 4],
        &[1; 17],
        &vesta_card::ISDR,
        &vesta_card::ECASD,
        app_aid,
    ] {
        open_fixture()
            .execute(profile_records::SET_PROFILES_AID, [invalid])
            .unwrap();
        assert!(matches!(Host::open(&path, None), Err(e)
            if e.to_string().contains("invalid stored ISD-P AID")));
        let stored: Vec<u8> = open_fixture()
            .query_one(profile_records::PROFILES_AID_BY_ALL, [], |r| r.get(0))
            .unwrap();
        assert_eq!(stored, invalid);
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
fn open_rejects_a_subscription_with_no_profile() {
    let path = database_with_upp("subscription-owner", OPERATIONAL_PROFILE_1, None);
    let db = Store::open(&path).unwrap();
    db.allow_invalid_fixture();
    db.execute(
        profile_records::INSERT_SUBSCRIPTIONS_BY_ICCID_EVENT_ADDRESS,
        [[0u8; 10].as_slice()],
    )
    .unwrap();
    drop(db);
    assert!(matches!(Host::open(&path, None), Err(e)
        if e.to_string().contains("invalid stored owner in subscriptions")));
    std::fs::remove_file(path).unwrap();
}
