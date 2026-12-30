//! CSIM authentication and programming at the APDU and SQLite transaction boundaries.
use super::*;
use vesta_card::{CsimBackend, CsimKeyAgreement, Sw};
use zeroize::Zeroizing;

const SELECT: &str = "00a4040c10a0000003431002f310ffff89020000ff";
const CHALLENGE: &str = "808a0000040000000004";
const UPDATE: &str = "808200000f4d18eeaa05895c0000000000000000";
const DEFER: &str = "808200000f4d18eeaa05895c0400000000000000";
const CONFIRM: &str = "80820001030366f6";
const AUTHENTICATE: &str = "00880080110034a2b05f00000000000000000000000003";
const A_KEY: [u8; 8] = 0xc442_f56b_e9e1_7158u64.to_be_bytes();
const SSD: [u8; 16] = 0xcc38_1294_9f4d_cd0d_3105_0234_580e_63b4u128.to_be_bytes();

#[test]
#[ignore = "requires the VESTA-CSIM-BCMCS order from prepare-lab.py"]
fn failed_bcmcs_promotion_keeps_updated_key_and_public_record() {
    let path = ota_database("csim-bak-promotion", "VESTA-CSIM-BCMCS.der", None);
    let aid = "a0000003431002f310ffff89020000ff";
    let iccid = "89000123456789012341";
    let key = path.with_extension("key");
    std::fs::write(&key, [0x17; 16]).unwrap();
    aka::bcmcs::provision(&path, iccid, aid, &key).unwrap();
    assert!(aka::bcmcs::provision(&path, iccid, aid, &key).is_err());
    std::fs::remove_file(key).unwrap();

    let mut host = open_card(&path);
    let update = hex("80580100290180031234568101038304000000508208010203040506070855555555555555555555555555555555");
    let retrieve = hex("805800000f01800312345681010382040000001112");
    assert_eq!(host.transmit(&update), [0x90, 0]);
    host.db.execute_batch("CREATE TEMP TRIGGER refuse_promotion BEFORE INSERT ON profile_files WHEN NEW.fid=0x6f63 BEGIN SELECT RAISE(ABORT,'BAK metadata'); END").unwrap();
    assert_eq!(host.transmit(&retrieve), [0x65, 0x81]);
    drop(host);
    let mut host = open_card(&path);
    applet_trace(&mut host, "00a4000c026f63 9000\n00b201040b ffffffffffffffffffffff9000\n00a4000c026f64 9000\n00b201040b 03123456010304000000509000");
    assert_eq!(
        count(&host.db, "SELECT count(*) FROM csim_bak WHERE fid=0x6f63"),
        0
    );
    // Independent check-csim-bcmcs.py calculations for this BAK and SK_RAND.
    assert_eq!(
        host.transmit(&retrieve),
        hex("851031b7edca185144432ccb86cbf97717ca9000")
    );
    applet_trace(&mut host, "8058030017018003123456810103820400000011840600000000000112 851042894c2483b1c22580a8990baae43a349000\n805804000f01800312345681010386041234567806 8704e1bfe2b19000");
    assert_eq!(
        count(&host.db, "SELECT count(*) FROM csim_bak WHERE fid=0x6f63"),
        1
    );
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the VESTA-CSIM-BCMCS order from prepare-lab.py"]
fn bcmcs_keys_follow_record_transactions_and_profile_deletion() {
    let path = ota_database("csim-bcmcs-records", "VESTA-CSIM-BCMCS.der", None);
    let mut host = open_card(&path);
    let iccid = host.card.active_profile().unwrap().wire_iccid();
    let aid = hex("a0000003431002f310ffff89020000ff");
    let metadata = [2, 0x12, 0x34, 1, 1, 4, 0, 0, 0, 42];
    let service = vesta_card::CsimService::Bcmcs;

    host.card_transaction(|_, rsp| {
        assert!(rsp
            .csim_service_key(&iccid, &aid, service)
            .unwrap()
            .is_none());
        assert!(rsp
            .csim_bak(&iccid, &aid, 0x6f63, &metadata)
            .unwrap()
            .is_none());
    })
    .unwrap();
    applet_trace(
        &mut host,
        "0020000a083535353535353535 9000
00a4000c026f63 9000
00dc01040b0212340101040000002aff 9000
00a4000c026f64 9000
00dc00030b0212340101040000002aff 9000",
    );
    host.card_transaction(|_, rsp| {
        rsp.store_csim_service_key(&iccid, &aid, service, &[1; 16])
            .unwrap();
        rsp.set_csim_bak(&iccid, &aid, 0x6f63, &metadata, Some(&[2; 16]))
            .unwrap();
        rsp.set_csim_bak(&iccid, &aid, 0x6f64, &metadata, Some(&[3; 16]))
            .unwrap();
    })
    .unwrap();
    drop(host);

    let mut host = open_card(&path);
    host.db.execute_batch(
        "CREATE TEMP TRIGGER keep_bak BEFORE DELETE ON csim_bak BEGIN SELECT RAISE(IGNORE); END"
    ).unwrap();
    assert!(host
        .card_transaction(|_, rsp| {
            rsp.set_csim_bak(&iccid, &aid, 0x6f63, &metadata, Some(&[4; 16]))
                .unwrap();
            assert_eq!(
                rsp.set_csim_bak(&iccid, &aid, 0x6f64, &metadata, None),
                Err(Sw(0x6581))
            );
        })
        .is_err());
    drop(host);

    let mut host = open_card(&path);
    host.card_transaction(|_, rsp| {
        assert_eq!(
            *rsp.csim_service_key(&iccid, &aid, service)
                .unwrap()
                .unwrap(),
            [1; 16]
        );
        assert_eq!(
            *rsp.csim_bak(&iccid, &aid, 0x6f63, &metadata)
                .unwrap()
                .unwrap(),
            [2; 16]
        );
        assert_eq!(
            *rsp.csim_bak(&iccid, &aid, 0x6f64, &metadata)
                .unwrap()
                .unwrap(),
            [3; 16]
        );
        assert!(rsp
            .csim_bak(&iccid, &aid, 0x6f63, &[0; 10])
            .unwrap()
            .is_none());
        assert!(rsp
            .csim_bak(&iccid, b"other", 0x6f63, &metadata)
            .unwrap()
            .is_none());
        rsp.set_csim_bak(&iccid, &aid, 0x6f64, &metadata, None)
            .unwrap();
        assert!(rsp
            .csim_bak(&iccid, &aid, 0x6f64, &metadata)
            .unwrap()
            .is_none());
    })
    .unwrap();
    // ADM can erase the parameter record. Putting identical bytes back later
    // must not resurrect the corresponding private key.
    applet_trace(
        &mut host,
        "0020000a083535353535353535 9000
00a4000c026f63 9000
00dc01040bffffffffffffffffffffff 9000
00dc01040b0212340101040000002aff 9000",
    );
    assert_eq!(count(&host.db, "SELECT count(*) FROM csim_bak"), 0);
    host.card_transaction(|_, rsp| {
        rsp.set_csim_bak(&iccid, &aid, 0x6f63, &metadata, Some(&[5; 16]))
            .unwrap();
    })
    .unwrap();
    host.db.execute("DELETE FROM profiles", []).unwrap();
    assert_eq!(count(&host.db, "SELECT count(*) FROM csim_bak"), 0);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the VESTA-CSIM-ACCESS order from prepare-lab.py"]
fn failed_confirm_keys_preserves_the_previous_uak_and_ef_pair() {
    const AUTH: &str =
        "008800812123553cbe9637a89d218ae64dae47bf351055f328b43577b9b94a9ffac354dfafb300";
    const UMAC: &str = "805e0000040001020305";
    for (name, trigger) in [
        ("uak", "BEFORE UPDATE ON csim_uak BEGIN SELECT RAISE(IGNORE); END"),
        ("ef", "BEFORE INSERT ON profile_files WHEN NEW.fid=0x6f6b BEGIN SELECT RAISE(ABORT,'EF write'); END"),
    ] {
        let path = ota_database(&format!("csim-confirm-{name}"), "VESTA-CSIM-ACCESS.der", None);
        let aid = "a0000003431002f310ffff89020000ff";
        let fields = path.with_extension("bin");
        std::fs::write(&fields, hex("414841475501c020869b8fef7a33bb12a0d02e63")).unwrap();
        crate::aka::uak::provision(&path, "89000123456789012341", aid, &fields).unwrap();
        std::fs::remove_file(fields).unwrap();

        let mut host = open_card(&path);
        applet_trace(&mut host, "00a4000c026f6b 9000");
        let read = hex("00b0000020");
        let previous = host.transmit(&read);
        assert_eq!(previous.len(), 34);
        assert!(previous.ends_with(&[0x90, 0]));
        let auth = host.transmit(&hex(AUTH));
        assert_eq!(auth.len(), 44);
        assert!(auth.ends_with(&[0x90, 0]));
        assert_ne!(&auth[1..33], &previous[..32]);
        host.db.execute_batch(&format!("CREATE TEMP TRIGGER fail_confirm {trigger}")).unwrap();
        assert_eq!(host.transmit(&hex("805c0000")), [0x65, 0x81]);
        drop(host);

        let mut host = open_card(&path);
        assert_eq!(host.transmit(&hex(UMAC)), hex("01909c1dca9000"));
        applet_trace(&mut host, "805c0000 6985
00a4000c026f6b 9000");
        assert_eq!(host.transmit(&read), previous);
        drop(host);
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
#[ignore = "requires the VESTA-CSIM-SECURE order from prepare-lab.py"]
fn secure_mode_rechecks_programming_lock_capability_and_channel_selection() {
    let path = ota_database("csim-secure-mode", "VESTA-CSIM-SECURE.der", None);
    let mut host = open_card(&path);
    applet_trace(
        &mut host,
        "\
804a000208010203040506070801 6a86
804a010101 6a86
804a010002 6c01
804c0000028000 6a80
804c010001 6c02
804c010002 6985
0020000a083535353535353535 9000
00a4000c026f33 9000
00d6000003123456 9000
00a4000c026f35 9000
00d600000100 9000
804a000108010203040506070801 0a9000
804a010001 0a9000
80ce000005000312345602 00009000
804a000108010203040506070801 009000
0070000001 019000
01a4040c10a0000003431002f310ffff89020000ff 9000
814c0000020123 9000
00708001 9000
0070000001 019000
01a4040c10a0000003431002f310ffff89020000ff 9000
815600000401023cab02 6982
00a4000c026f36 9000
00d600000107 9000
804c010002 6a81
80540000010100 6a81
804a000108010203040506070801 6a81
804a010001 009000
804a000008010203040506070801 009000
804c0000020123 9000
804a010001 009000
804c010002 9804
80540000010100 010600a123456789a09000",
    );
    drop(host);
    std::fs::remove_file(path).unwrap();
}

// Inject the published challenge and A-key only at these two setup commands.
// All later UPDATE, CONFIRM, COMMIT and storage operations use the Linux host.
#[derive(Clone, Copy)]
struct KnownVector([u8; 8]);

impl CsimKeyAgreement for KnownVector {
    fn ms_result(&self) -> &[u8; 64] {
        &[2; 64]
    }

    fn derive_a_key(&self, _: &[u8]) -> vesta_card::Result<Zeroizing<[u8; 8]>> {
        Ok(Zeroizing::new(self.0))
    }
}

impl vesta_card::RspBackend for KnownVector {
    fn exchange(&mut self, _: &[u8]) -> vesta_card::Result<Vec<u8>> {
        unreachable!("CAVE commands do not use the ES10 download path")
    }
}

impl vesta_card::SecurityDomainBackend for KnownVector {}

impl vesta_card::MessagingBackend for KnownVector {}

impl vesta_card::CsimBackend for KnownVector {
    fn csim_key_agreement(
        &mut self,
        _: &[u8; 64],
        _: &[u8; 20],
    ) -> vesta_card::Result<Box<dyn CsimKeyAgreement>> {
        Ok(Box::new(*self))
    }
}

impl vesta_card::NetworkBackend for KnownVector {}

impl vesta_card::CardBackend for KnownVector {
    fn random_bytes(&mut self, out: &mut [u8]) -> vesta_card::Result<()> {
        out.copy_from_slice(&0x34a2_b05fu32.to_be_bytes());
        Ok(())
    }
}

fn open_card(path: &Path) -> Host {
    let mut host = Host::open(path, None).unwrap();
    host.power_on();
    host.set_protocol(vesta_ccid::Protocol::T1 {
        ifsc: 32,
        ifsd: 32,
        nad: 0,
    });
    assert_eq!(host.transmit(&hex(SELECT)), [0x90, 0]);
    host
}

#[test]
#[ignore = "requires the VESTA-CSIM-SECURE order from prepare-lab.py"]
fn packet_secret_and_number_roll_back_together_on_skipped_writes() {
    let path = ota_database("csim-packet-commit", "VESTA-CSIM-SECURE.der", None);
    let open = || {
        let mut host = open_card(&path);
        applet_trace(&mut host, "00a4000c026f35 9000\n00d600000100 9000");
        host
    };
    let mut host = open();
    applet_trace(
        &mut host,
        "0020000a083535353535353535 9000\n00a4000c026f4a 9000\n00d600000464886000 9000",
    );
    let number = hex("80540000010100");
    let original = host.transmit(&number);
    assert_eq!(original, hex("010600a123456789a09000"));
    let iccid = host.card.active_profile().unwrap().wire_iccid();
    let aid = hex("a0000003431002f310ffff89020000ff");
    let read = |host: &Host| {
        crate::csim_packet::read(
            &host.db,
            &iccid,
            &aid,
            vesta_card::CsimPacketData::SimpleChap,
        )
        .unwrap()
    };
    // Independent check-csim-secure.py vectors for the order's permanent SSD,
    // RANDBS 0102030405060708 and FRESH 1234. Program MDN and NAI 0 together.
    let stage = |host: &mut Host, chap: &str| {
        applet_trace(
            host,
            "804a000008010203040506070801 009000\n804c0000021234 9000\n\
             80560000040102c16802 01009000",
        );
        applet_trace(host, chap);
    };
    let first = "80560003090907222449982ee16102 09009000";
    for trigger in [
        "CREATE TEMP TRIGGER skip_key BEFORE INSERT ON csim_packet_data BEGIN SELECT RAISE(IGNORE); END",
        "CREATE TEMP TRIGGER skip_number BEFORE INSERT ON profile_files WHEN NEW.fid=0x6f44 BEGIN SELECT RAISE(IGNORE); END",
    ] {
        stage(&mut host, first);
        assert!(read(&host).is_none());
        host.db.execute_batch(trigger).unwrap();
        assert_eq!(host.transmit(&hex("80cc000001")), hex("6581"));
        drop(host);
        host = open();
        assert!(read(&host).is_none());
        assert_eq!(host.transmit(&number), original);
    }
    stage(&mut host, first);
    assert_eq!(host.transmit(&hex("80cc000001")), hex("009000"));
    drop(host);
    let mut host = open();
    assert_eq!(host.transmit(&number), hex("0102003cab9000"));
    assert_eq!(read(&host).unwrap().as_slice(), hex("102b630b116b08"));

    let replace = "80560003070905221459b88702 09009000";
    stage(&mut host, replace);
    host.db.execute_batch(
        "CREATE TEMP TRIGGER skip_replace BEFORE UPDATE ON csim_packet_data BEGIN SELECT RAISE(IGNORE); END",
    ).unwrap();
    assert_eq!(host.transmit(&hex("80cc000001")), hex("6581"));
    drop(host);
    let mut host = open();
    assert_eq!(read(&host).unwrap().as_slice(), hex("102b630b116b08"));
    stage(&mut host, replace);
    assert_eq!(host.transmit(&hex("80cc000001")), hex("009000"));
    drop(host);
    let host = open();
    assert_eq!(read(&host).unwrap().as_slice(), hex("101b732bb8"));
    drop(host);
    std::fs::remove_file(path).unwrap();
}

fn challenge(host: &mut Host) {
    let response = host
        .card_transaction(|card, _| card.transmit_with(&hex(CHALLENGE), &mut KnownVector(A_KEY)))
        .unwrap();
    assert_eq!(response, hex("34a2b05f9000"));
}

fn count(db: &Connection, query: &str) -> u32 {
    db.query_row(query, [], |row| row.get(0)).unwrap()
}

#[test]
#[ignore = "requires the VESTA-CSIM-CAVE order from prepare-lab.py"]
fn otapa_commits_nam_lock_and_directory_number_in_one_transaction() {
    const STAGE: &str = "\
00a4000c026f34 9000
00d600000100 9000
00a4000c026f35 9000
00d600000104 9000
80ee00000c80000000000000000000000006 00009000
80ce00000302014002 02009000
805600000401023cab02 01009000
00b0000001 049000";
    let path = ota_database("csim-otapa-commit", "VESTA-CSIM-CAVE.der", None);
    let mut host = open_card(&path);
    applet_trace(&mut host, STAGE);
    host.db
        .execute_batch(
            "CREATE TEMP TRIGGER fail_mdn BEFORE INSERT ON profile_files
                           WHEN NEW.fid=0x6f44 BEGIN SELECT RAISE(ABORT, 'interrupt OTAPA'); END",
        )
        .unwrap();
    assert_eq!(host.transmit(&hex("80cc000001")), [0x65, 0x81]);
    drop(host);

    let mut host = open_card(&path);
    applet_trace(
        &mut host,
        "00a4000c026f35 9000\n00b0000001 049000\n80cc000001 6985",
    );
    applet_trace(&mut host, STAGE);
    applet_trace(&mut host, "80cc000001 009000\n00b0000001 069000");
    drop(host);

    let mut host = open_card(&path);
    applet_trace(
        &mut host,
        "00a4000c026f35 9000\n00b0000001 069000\n80cc000001 6985",
    );
    applet_trace(
        &mut host,
        "00d600000100 9000\n80540000010100 0102003cab9000",
    );
    drop(host);
    std::fs::remove_file(path).unwrap();
}

fn start_key_exchange(host: &mut Host, derived_key: [u8; 8]) {
    let mut ms_request = hex("805000006b");
    ms_request.extend_from_slice(&[0; 20]);
    ms_request.extend_from_slice(&[2, 64, 20]);
    ms_request.extend_from_slice(&[0; 84]);
    ms_request.push(1);
    let response = host
        .card_transaction(|card, _| card.transmit_with(&ms_request, &mut KnownVector(derived_key)))
        .unwrap();
    assert_eq!(response, [0, 0x90, 0]);
}

fn stage_parameters(host: &mut Host) {
    applet_trace(
        host,
        "00a4000c026f35 9000\n00d600000100 9000\n805600000401023cab02 01009000",
    );
    start_key_exchange(host, A_KEY);
    assert_eq!(
        host.transmit(&hex("8050000102010242")),
        [&[0, 64][..], &[2; 64], &[0x90, 0]].concat()
    );
    challenge(host);
    assert_eq!(host.transmit(&hex(DEFER)), [0x90, 0]);
    assert_eq!(host.transmit(&hex(CONFIRM)), [0x90, 0]);
    assert_eq!(count(&host.db, "SELECT count(*) FROM csim_ssd"), 0);
    assert_eq!(count(&host.db, "SELECT count(*) FROM csim_a_key"), 0);
}

fn factory_test_database(name: &str) -> std::path::PathBuf {
    let source = std::path::PathBuf::from(std::env::var_os("VESTA_TS48_DER").unwrap());
    let path = std::env::temp_dir().join(format!("vesta-csim-{name}-{}.db", std::process::id()));
    personalise(
        &path,
        vesta_card::Eid::EXAMPLE.into_bytes(),
        Personalisation {
            factory_tests: &[&source],
            ..Personalisation::for_test()
        },
    )
    .unwrap();
    let mut host = Host::open(&path, None).unwrap();
    let aid = host.card.profiles()[0].isdp_aid.clone();
    open_isdr(&mut host);
    assert_eq!(
        switch(&mut host, 0xbf31, &aid, false),
        hex("bf31038001009000")
    );
    path
}

#[test]
#[ignore = "requires the TS.48 Test Profile in VESTA_TS48_DER"]
fn test_profile_checks_rotated_a_key_before_ssd_update_and_on_reopen() {
    let path = factory_test_database("test-key");
    let mut host = open_card(&path);
    applet_trace(
        &mut host,
        "0020000a083535353535353535 9000\n00a4000c026f36 9000\n00d6000003010102 9000\n00a4000c026f35 9000\n00d600000100 9000",
    );
    let finish = hex("8050000102010242");
    start_key_exchange(&mut host, 0x1_0000_0000u64.to_be_bytes());
    assert_eq!(host.transmit(&finish), hex("01009000"));
    assert_eq!(host.transmit(&finish), hex("06009000"));
    challenge(&mut host);
    assert_eq!(host.transmit(&hex(DEFER)), hex("9834"));
    assert_eq!(host.transmit(&hex("80cc000001")), hex("009000"));
    assert_eq!(count(&host.db, "SELECT count(*) FROM csim_a_key"), 0);

    let allowed = 0xffff_ffffu64.to_be_bytes();
    start_key_exchange(&mut host, allowed);
    assert_eq!(
        host.transmit(&finish),
        [&[0, 64][..], &[2; 64], &[0x90, 0]].concat()
    );
    challenge(&mut host);
    assert_eq!(host.transmit(&hex(DEFER)), hex("9000"));
    assert_eq!(host.transmit(&hex("80cc000001")), hex("009000"));
    drop(host);

    let host = open_card(&path);
    let saved: [u8; 8] = host
        .db
        .query_row("SELECT a_key FROM csim_a_key", [], |r| r.get(0))
        .unwrap();
    assert_eq!(saved, allowed);
    // Older hosts could commit a non-test A-key to an otherwise valid Test Profile.
    host.db
        .execute("UPDATE csim_a_key SET a_key=?", [A_KEY])
        .unwrap();
    drop(host);
    assert!(
        matches!(Host::open(&path, None), Err(e) if e.to_string().contains("invalid stored Test Profile network key"))
    );
    let db = Connection::open(&path).unwrap();
    db.execute("UPDATE csim_a_key SET a_key=?", [allowed])
        .unwrap();
    db.execute(
        "INSERT INTO csim_root_key SELECT iccid,aid,? FROM csim_a_key",
        [[0xa5; 16]],
    )
    .unwrap();
    drop(db);
    assert!(
        matches!(Host::open(&path, None), Err(e) if e.to_string().contains("invalid stored Test Profile network key"))
    );
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the TS.48 Test Profile in VESTA_TS48_DER"]
fn test_profile_checks_generated_and_preprovisioned_service_keys() {
    let path = factory_test_database("test-service");
    let mut host = open_card(&path);
    let profile = host.card.active_profile().unwrap();
    let iccid = profile.wire_iccid();
    let aid = hex("a0000003431002f310ffff89020000ff");
    let allowed: [u8; 16] = core::array::from_fn(|i| i as u8);
    host.db
        .execute(
            "INSERT INTO csim_root_key(iccid,owner_aid,root_key) VALUES(?,?,?)",
            params![
                iccid,
                crate::aka::root_key_owner(profile, &aid).unwrap(),
                allowed
            ],
        )
        .unwrap();
    applet_trace(&mut host, "0020000a083535353535353535 9000\n00a4000c026f36 9000\n00d6000003010106 9000\n00a4000c026f35 9000\n00d600000100 9000\n8050000202e00001 019000\n80cc000001 009000");
    assert_eq!(count(&host.db, "SELECT count(*) FROM csim_service_key"), 0);
    drop(host);

    // Reopening revalidates both independent factory keys and OTASP replacements.
    let invalid = [0xa5u8; 16];
    for (table, insert) in [
        ("csim_wlan", "INSERT INTO csim_wlan(iccid,aid,k,opc,sqn) VALUES(?,?,?,zeroblob(16),zeroblob(6))"),
        ("csim_service_key", "INSERT INTO csim_service_key(iccid,aid,service_key,service,wlan_sqn) VALUES(?,?,?,32,zeroblob(6))"),
        ("csim_ehrpd", "INSERT INTO csim_ehrpd(iccid,aid,root_key) VALUES(?,?,?)"),
    ] {
        let db = Connection::open(&path).unwrap();
        db.execute(insert, params![iccid, aid, invalid]).unwrap();
        assert!(
            matches!(Host::open(&path, None), Err(e) if e.to_string().contains("invalid stored Test Profile network key"))
        );
        db.execute(&format!("DELETE FROM {table}"), []).unwrap();
        db.execute(insert, params![iccid, aid, allowed]).unwrap();
        drop(open_card(&path));
    }
    std::fs::remove_file(path).unwrap();
}

fn stage_3g_exchange_and_number(host: &mut Host, revision: u8) -> Zeroizing<[u8; 16]> {
    applet_trace(
        host,
        "00a4000c026f35 9000\n00d600000100 9000\n805600000401023cab02 01009000",
    );
    let root = if revision == 7 {
        aka::csim_agreement::Root::Ehrpd
    } else {
        aka::csim_agreement::Root::Access
    };
    let peer = aka::csim_agreement::start_root(root).unwrap();
    let start = [&[0x80, 0x50, 0, 0, 23][..], &[0; 20], &[revision, 0, 0, 1]].concat();
    assert_eq!(host.transmit(&start), [0, 0x90, 0]);
    let mut finish = [&[0x80, 0x50, 0, 1, 129, 128][..], peer.ms_result(), &[1]].concat();
    assert_eq!(host.transmit(&finish), [0x6c, 130]);
    *finish.last_mut().unwrap() = 130;
    let reply = host.transmit(&finish);
    assert_eq!(reply.len(), 132);
    assert_eq!(&reply[..2], [0, 128]);
    assert_eq!(&reply[130..], [0x90, 0]);
    peer.derive_root_key(&reply[2..130]).unwrap()
}

#[test]
#[ignore = "requires the VESTA-CSIM-EHRPD order from prepare-lab.py"]
fn assigning_service_keys_preserves_port_layout() {
    for layout in [
        None,
        Some((1, MepMode::B)),
        Some((1, MepMode::A2)),
        Some((1, MepMode::A1)),
    ] {
        let path = ota_database("ehrpd-mep", "VESTA-CSIM-EHRPD.der", layout);
        let bind = |purpose, target| {
            aka::service_credentials::bind(
                &path,
                "89000123456789012341",
                "a0000003431002f310ffff89020000ff",
                purpose,
                target,
            )
        };
        assert!(bind("ehrpd", "a0000000871004ff49ff0589").is_err());
        bind("ehrpd", "a0000000871002ff49ff0589").unwrap();
        bind("ims", "a0000000871004ff49ff0589").unwrap();
        let host = Host::open(&path, None).unwrap();
        assert_eq!(
            count(&host.db, "SELECT esim_port FROM profiles"),
            u32::from(layout.is_some())
        );
        assert_eq!(count(&host.db, "SELECT count(*) FROM csim_aka_binding"), 2);
        host.db.execute("DELETE FROM profiles", []).unwrap();
        assert_eq!(count(&host.db, "SELECT count(*) FROM csim_aka_binding"), 0);
        drop(host);
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
#[ignore = "requires the VESTA-CSIM-EHRPD order from prepare-lab.py"]
fn ehrpd_and_service_roots_are_atomic_on_insert_and_replacement() {
    use rusqlite::OptionalExtension;

    let path = ota_database("ehrpd-rollback", "VESTA-CSIM-EHRPD.der", None);
    let mut host = open_card(&path);
    let read_root = |host: &Host| {
        host.db
            .query_row("SELECT root_key FROM csim_ehrpd", [], |r| {
                r.get::<_, [u8; 16]>(0)
            })
            .optional()
            .unwrap()
    };
    // IMS and WLAN are written before the eHRPD upsert in the same transaction.
    for (operation, request, prior_services) in [
        ("INSERT", "8050000202800001 009000", 0),
        ("UPDATE", "8050000202200001 009000", 1),
    ] {
        let previous = read_root(&host);
        stage_3g_exchange_and_number(&mut host, 7);
        applet_trace(&mut host, request);
        applet_trace(&mut host, "0020000a083535353535353535 9000\n00a4000c026f36 9000\n00d600080100 9000\n80cc000001 6a81\n00d600080107 9000");
        host.db.execute_batch(&format!(
            "CREATE TEMP TRIGGER skip_ehrpd BEFORE {operation} ON csim_ehrpd BEGIN SELECT RAISE(IGNORE); END"
        )).unwrap();
        applet_trace(&mut host, "80cc000001 6581");
        drop(host);
        host = open_card(&path);
        applet_trace(&mut host, "80cc000001 6985");
        assert!(read_root(&host) == previous);
        assert_eq!(
            count(&host.db, "SELECT count(*) FROM csim_service_key"),
            prior_services
        );

        let root = stage_3g_exchange_and_number(&mut host, 7);
        applet_trace(&mut host, request);
        applet_trace(&mut host, "80cc000001 009000");
        assert!(read_root(&host) == Some(*root));
        assert_eq!(
            count(&host.db, "SELECT count(*) FROM csim_service_key"),
            prior_services + 1
        );
        assert_eq!(count(&host.db, "SELECT count(*) FROM csim_root_key"), 0);
    }
    host.db.execute("DELETE FROM profiles", []).unwrap();
    assert!(read_root(&host).is_none());
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the VESTA-CSIM-ENHANCED order from prepare-lab.py"]
fn enhanced_exchange_requires_its_own_personalized_password() {
    const ICCID: &str = "89000123456789012341";
    const AID: &str = "a0000003431002f310ffff89020000ff";
    let path = ota_database("csim-enhanced", "VESTA-CSIM-ENHANCED.der", None);
    let input = path.with_extension("pw");
    let start = [&[0x80, 0x50, 0, 0, 23][..], &[0; 20], &[5, 0, 0, 1]].concat();
    let begin = "00a4000c026f35 9000\n00d600000100 9000";
    let mut host = open_card(&path);
    applet_trace(&mut host, begin);
    assert_eq!(host.transmit(&start), [1, 0x90, 0]);
    drop(host);
    let provision = |aid| aka::csim_agreement::provision_password(&path, ICCID, aid, &input);
    for size in [15, 17] {
        std::fs::write(&input, vec![0x12; size]).unwrap();
        assert!(provision(AID).is_err());
    }
    std::fs::write(&input, [0x12; 16]).unwrap();
    assert!(provision("a0000000871002ff49ff0589").is_err());
    assert!(provision("a0000003431002").is_err());
    let db = Connection::open(&path).unwrap();
    db.execute_batch("CREATE TRIGGER skip_ms_pw BEFORE INSERT ON csim_otasp_password BEGIN SELECT RAISE(IGNORE); END").unwrap();
    assert!(provision(AID).is_err());
    db.execute_batch("DROP TRIGGER skip_ms_pw").unwrap();
    assert_eq!(count(&db, "SELECT count(*) FROM csim_otasp_password"), 0);
    drop(db);
    provision(AID).unwrap();
    std::fs::write(&input, [0x34; 16]).unwrap();
    assert!(provision(AID).is_err());
    let mut host = open_card(&path);
    let stored: [u8; 16] = host
        .db
        .query_row("SELECT password FROM csim_otasp_password", [], |r| r.get(0))
        .unwrap();
    assert!(stored == [0x12; 16]);
    let iccid = parse_iccid(ICCID).unwrap();
    for (card, aid) in [([0; 10], hex(AID)), (iccid, hex("a0000003431002"))] {
        assert!(matches!(
            aka::csim_agreement::start_enhanced(
                &host.db,
                &card,
                &aid,
                aka::csim_agreement::Root::Access
            ),
            Err(Sw::CONDITIONS)
        ));
    }
    applet_trace(&mut host, begin);
    assert_eq!(host.transmit(&start), [0, 0x90, 0]);
    // C.S0016-D §3.3.1.6 rejects a zero BS_RESULT and consumes the pending exchange.
    applet_trace(
        &mut host,
        "8050000102010000 01009000\n8050000102010200 06009000",
    );
    host.db.execute("DELETE FROM profiles", []).unwrap();
    assert_eq!(
        count(&host.db, "SELECT count(*) FROM csim_otasp_password"),
        0
    );
    drop(host);
    std::fs::remove_file(input).unwrap();
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the VESTA-CSIM-ROOT order from prepare-lab.py"]
fn root_key_rotation_and_nam_edits_commit_together_for_the_mapped_owner() {
    let path = ota_database("csim-root-commit", "VESTA-CSIM-ROOT.der", None);
    let mut host = open_card(&path);
    let number = hex("80540000010100");
    let begin = "00a4000c026f35 9000\n00d600000100 9000";
    applet_trace(&mut host, begin);
    let original_number = host.transmit(&number);
    assert!(original_number.ends_with(&[0x90, 0]));
    assert_ne!(original_number, hex("0102003cab9000"));
    for trigger in [
        "CREATE TEMP TRIGGER skip_root BEFORE INSERT ON csim_root_key BEGIN SELECT RAISE(IGNORE); END",
        "CREATE TEMP TRIGGER skip_mdn BEFORE INSERT ON profile_files WHEN NEW.fid=0x6f44 BEGIN SELECT RAISE(ABORT, 'interrupt COMMIT'); END",
    ] {
        stage_3g_exchange_and_number(&mut host, 4);
        // Removing revision 4 from EF.OTA after agreement must prevent publication.
        applet_trace(
            &mut host,
            "0020000a083535353535353535 9000\n00a4000c026f36 9000\n00d6000c0102 9000\n80cc000001 6a81\n00d6000c0104 9000",
        );
        host.db.execute_batch(trigger).unwrap();
        assert_eq!(host.transmit(&hex("80cc000001")), [0x65, 0x81]);
        drop(host);
        host = open_card(&path);
        assert_eq!(count(&host.db, "SELECT count(*) FROM csim_root_key"), 0);
        assert_eq!(host.transmit(&hex("80cc000001")), [0x69, 0x85]);
        applet_trace(&mut host, begin);
        assert_eq!(host.transmit(&number), original_number);
    }
    let committed = stage_3g_exchange_and_number(&mut host, 4);
    assert_eq!(host.transmit(&hex("80cc000001")), [0, 0x90, 0]);
    drop(host);
    let mut host = open_card(&path);
    applet_trace(
        &mut host,
        "00a4000c026f35 9000\n00d600000100 9000\n80540000010100 0102003cab9000",
    );
    stage_3g_exchange_and_number(&mut host, 4);
    host.db.execute_batch("CREATE TEMP TRIGGER skip_replace BEFORE UPDATE ON csim_root_key BEGIN SELECT RAISE(IGNORE); END").unwrap();
    assert_eq!(host.transmit(&hex("80cc000001")), [0x65, 0x81]);
    drop(host);
    let host = open_card(&path);
    let (owner, key): (Vec<u8>, [u8; 16]) = host
        .db
        .query_row("SELECT owner_aid,root_key FROM csim_root_key", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!(owner, hex("a0000000871002ff49ff0589"));
    assert!(key == *committed);
    host.db.execute("DELETE FROM profiles", []).unwrap();
    assert_eq!(count(&host.db, "SELECT count(*) FROM csim_root_key"), 0);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the VESTA-CSIM-COMBINED order from prepare-lab.py"]
fn combined_exchange_rolls_back_root_when_the_a_key_write_is_skipped() {
    let path = ota_database("csim-combined", "VESTA-CSIM-COMBINED.der", None);
    let mut host = open_card(&path);
    stage_3g_exchange_and_number(&mut host, 3);
    // Advertising revision 4 cannot authorize keys staged by revision 3.
    applet_trace(
        &mut host,
        "0020000a083535353535353535 9000\n00a4000c026f36 9000\n00d6000c0104 9000\n80cc000001 6a81\n00d6000c0103 9000",
    );
    host.db.execute_batch("CREATE TEMP TRIGGER skip_a_key BEFORE INSERT ON csim_a_key BEGIN SELECT RAISE(IGNORE); END").unwrap();
    assert_eq!(host.transmit(&hex("80cc000001")), [0x65, 0x81]);
    drop(host);
    let mut host = open_card(&path);
    assert_eq!(count(&host.db, "SELECT count(*) FROM csim_root_key"), 0);
    assert_eq!(count(&host.db, "SELECT count(*) FROM csim_a_key"), 0);
    stage_3g_exchange_and_number(&mut host, 3);
    assert_eq!(host.transmit(&hex("80cc000001")), [0, 0x90, 0]);
    drop(host);
    let host = open_card(&path);
    assert_eq!(count(&host.db, "SELECT count(*) FROM csim_root_key"), 1);
    assert_eq!(count(&host.db, "SELECT count(*) FROM csim_a_key"), 1);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the VESTA-CSIM-SERVICE order from prepare-lab.py"]
fn service_keys_use_the_permanent_root_and_commit_as_one_set() {
    const REQUESTS: &str = "\
8050000202800001 009000
8050000202600001 009000
8050000202000001 009000
8050000202010001 6a80
8050000202000101 6a80
8050000202e00002 6c01";
    let path = ota_database("csim-service-commit", "VESTA-CSIM-SERVICE.der", None);
    let mut host = open_card(&path);
    stage_3g_exchange_and_number(&mut host, 4);
    applet_trace(&mut host, REQUESTS);
    // Remove just the final feature/revision pair. The root exchange is still authorized.
    applet_trace(&mut host, "0020000a083535353535353535 9000\n00a4000c026f36 9000\n00d600000106 9000\n80cc000001 6a81\n00d600000107 9000");
    assert_eq!(count(&host.db, "SELECT count(*) FROM csim_service_key"), 0);
    host.db.execute_batch("CREATE TEMP TRIGGER skip_wlan BEFORE INSERT ON csim_service_key WHEN NEW.service=32 BEGIN SELECT RAISE(IGNORE); END").unwrap();
    assert_eq!(host.transmit(&hex("80cc000001")), [0x65, 0x81]);
    drop(host);
    let mut host = open_card(&path);
    assert_eq!(count(&host.db, "SELECT count(*) FROM csim_root_key"), 0);
    assert_eq!(count(&host.db, "SELECT count(*) FROM csim_service_key"), 0);
    stage_3g_exchange_and_number(&mut host, 4);
    applet_trace(&mut host, REQUESTS);
    applet_trace(&mut host, "80cc000001 009000");
    drop(host);

    let mut host = open_card(&path);
    let expected = [
        (
            vesta_card::CsimService::Ims,
            0xec199fcfa25af5a7cf2e9a4d4ead4eb3u128,
        ),
        (
            vesta_card::CsimService::Bcmcs,
            0xd74d10052a8e82bc3f16d71962e5ba4b,
        ),
        (
            vesta_card::CsimService::Wlan,
            0x77d66d61dbe198cc1b63df2e856b3f90,
        ),
    ];
    // Test peer output for the TS 35.208 set 1 root and the three C.S0016-D salts.
    // Check both first publication and an interrupted replacement with a different root.
    let check_committed = |host: &Host| {
        for (service, value) in expected {
            let count: u32 = host.db.query_row(
                "SELECT count(*) FROM csim_service_key WHERE aid=? AND service=? AND service_key=?",
                params![hex("a0000003431002f310ffff89020000ff"), service as u8, value.to_be_bytes()],
                |row| row.get(0),
            ).unwrap();
            assert_eq!(count, 1);
        }
    };
    check_committed(&host);
    applet_trace(
        &mut host,
        "00a4000c026f35 9000\n00d600000100 9000\n8050000202e00001 009000",
    );
    host.db.execute_batch("CREATE TEMP TRIGGER skip_wlan BEFORE UPDATE ON csim_service_key WHEN NEW.service=32 BEGIN SELECT RAISE(IGNORE); END").unwrap();
    assert_eq!(host.transmit(&hex("80cc000001")), [0x65, 0x81]);
    drop(host);
    let host = open_card(&path);
    check_committed(&host);
    host.db.execute("DELETE FROM profiles", []).unwrap();
    assert_eq!(count(&host.db, "SELECT count(*) FROM csim_service_key"), 0);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the VESTA-CSIM-CAVE order from prepare-lab.py"]
fn ssd_confirmation_and_programming_commit_recover_from_storage_failures() {
    let path = ota_database("csim-cave-commit", "VESTA-CSIM-CAVE.der", None);
    let mut host = open_card(&path);
    let previous_auth = host.transmit(&hex(AUTHENTICATE));
    assert_eq!(&previous_auth[3..], &[0x90, 0]);
    assert_ne!(previous_auth, hex("0366f69000"));
    assert_ne!(host.card.uicc_capabilities()[0] & 4, 0);

    challenge(&mut host);
    assert_eq!(host.transmit(&hex(UPDATE)), [0x90, 0]);
    host.db
        .execute_batch(
            "CREATE TEMP TRIGGER fail_ssd BEFORE INSERT ON csim_ssd
                           BEGIN SELECT RAISE(ABORT, 'interrupt CONFIRM SSD'); END",
        )
        .unwrap();
    assert_eq!(host.transmit(&hex(CONFIRM)), [0x65, 0x81]);
    assert_eq!(count(&host.db, "SELECT count(*) FROM csim_ssd"), 0);
    drop(host);

    let mut host = open_card(&path);
    assert_eq!(host.transmit(&hex(AUTHENTICATE)), previous_auth);
    for table in ["csim_a_key", "csim_ssd"] {
        stage_parameters(&mut host);
        host.db.execute_batch(&format!(
            "CREATE TEMP TRIGGER skip_write BEFORE INSERT ON {table} BEGIN SELECT RAISE(IGNORE); END"
        )).unwrap();
        assert_eq!(host.transmit(&hex("80cc000001")), [0x65, 0x81]);
        assert_eq!(count(&host.db, "SELECT count(*) FROM csim_a_key"), 0);
        assert_eq!(count(&host.db, "SELECT count(*) FROM csim_ssd"), 0);
        drop(host);
        host = open_card(&path);
        assert_eq!(host.transmit(&hex(AUTHENTICATE)), previous_auth);
    }
    stage_parameters(&mut host);
    host.db.execute_batch("CREATE TEMP TRIGGER fail_file BEFORE INSERT ON profile_files
                           WHEN NEW.fid=0x6f44 BEGIN SELECT RAISE(ABORT, 'interrupt NAM COMMIT'); END").unwrap();
    assert_eq!(host.transmit(&hex("80cc000001")), [0x65, 0x81]);
    assert_eq!(count(&host.db, "SELECT count(*) FROM csim_ssd"), 0);
    assert_eq!(count(&host.db, "SELECT count(*) FROM csim_a_key"), 0);
    drop(host);

    let mut host = open_card(&path);
    assert_eq!(host.transmit(&hex(AUTHENTICATE)), previous_auth);
    stage_parameters(&mut host);
    assert_eq!(host.transmit(&hex("80cc000001")), [0, 0x90, 0]);
    drop(host);

    let mut host = open_card(&path);
    assert_eq!(host.transmit(&hex(AUTHENTICATE)), hex("0366f69000"));
    let (key, ssd): ([u8; 8], [u8; 16]) = host
        .db
        .query_row(
            "SELECT a_key,ssd FROM csim_a_key JOIN csim_ssd USING(iccid,aid)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(key, A_KEY);
    assert_eq!(ssd, SSD);
    applet_trace(
        &mut host,
        "00a4000c026f35 9000\n00d600000100 9000\n80540000010100 0102003cab9000",
    );
    host.db.execute("DELETE FROM profiles", []).unwrap();
    assert_eq!(count(&host.db, "SELECT count(*) FROM csim_ssd"), 0);
    assert_eq!(count(&host.db, "SELECT count(*) FROM csim_a_key"), 0);
    drop(host);
    std::fs::remove_file(path).unwrap();
}
