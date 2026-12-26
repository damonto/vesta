//! Original GSMA TS.48 v7.0 profiles distributed with the v7.1 specification.
use super::*;

fn fixture(variant: &str) -> Vec<u8> {
    let archive = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../vesta-testkit/fixtures/standards/GSMA_TS48_eSIM_GTP_Profile_Package-v7.0.zip");
    let output = std::process::Command::new("unzip")
        .arg("-p")
        .arg(archive)
        .arg(format!("TS48 V7.0 eSIM_GTP_SAIP2.3_{variant}.rename2der"))
        .output()
        .expect("unzip required to read original TS.48 profiles");
    assert!(output.status.success(), "{variant}");
    output.stdout
}

fn select_file(host: &mut Host, fid: u16) {
    let mut command = vec![0, 0xa4, 0, 12, 2];
    command.extend(fid.to_be_bytes());
    assert_eq!(host.transmit(&command), [0x90, 0]);
}

fn check_native_applications(host: &mut Host, bertlv: bool) {
    let isim_services = if bertlv {
        "01001000000000"
    } else {
        "01000000000000"
    };
    for (aid, fid, expected) in [
        ("a0000000871002ff49ff0589", 0x6f07, "080910101032547698"),
        ("a0000000871004ff49ff0589", 0x6f07, isim_services),
        (
            "a0000003431002f310ffff89020000ff",
            0x6f31,
            "0480000000000000",
        ),
    ] {
        let aid = hex(aid);
        let mut command = vec![0, 0xa4, 4, 12, u8::try_from(aid.len()).unwrap()];
        command.extend(aid);
        assert_eq!(host.transmit(&command), [0x90, 0]);
        select_file(host, fid);
        let mut expected = hex(expected);
        let length = u8::try_from(expected.len()).unwrap();
        expected.extend([0x90, 0]);
        assert_eq!(host.transmit(&[0, 0xb0, 0, 0, length]), expected);
    }
    select_file(host, 0x3f00);
    select_file(host, 0x2fe2);
    assert_eq!(
        host.transmit(&[0, 0xb0, 0, 0, 10]),
        hex("980010325476981032149000")
    );
}

fn select_test_file(host: &mut Host) {
    select_file(host, 0x3f00);
    select_file(host, 0x2ffb);
}

fn record_reply(bytes: &[u8]) -> Vec<u8> {
    [bytes, &[0x90, 0]].concat()
}

fn check_restart(variant: &str, rfm_count: usize) {
    let bertlv = variant.starts_with("BERTLV");
    let package = fixture(variant);
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("ts48.db");
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Connection::open(&path).unwrap();
    insert_profile(&db, &package, 0, false, &vesta_card::FIRST_ISDP_AID);
    drop(db);

    let mut host = Host::open(&path, None).unwrap();
    let image = &host.card.profiles()[0].image;
    assert_eq!(image.application_aids().count(), 3);
    assert_eq!(image.rfm_instances().count(), rfm_count);
    assert!(image.applets.is_empty());
    assert_eq!(image.load_files().count(), 0);
    let test = image.entry(&[], 0x2ffb).unwrap();
    assert_eq!(test.descriptor.as_ref(), [0x42, 0x21, 0, 124]);
    assert_eq!(test.arr, [0x2f, 6, 14]);
    assert_eq!(test.data.len(), 1240);
    let original = image.content(&[], 0x2ffb).unwrap()[..124].to_vec();
    assert!(!host.card.profiles()[0].enabled);
    open_isdr(&mut host);
    assert_eq!(
        switch(&mut host, 0xbf31, &vesta_card::FIRST_ISDP_AID, false),
        hex("bf31038001009000")
    );
    drop(host);

    let mut host = Host::open(&path, None).unwrap();
    assert!(host.card.profiles()[0].enabled);
    host.power_on();
    check_native_applications(&mut host, bertlv);
    select_test_file(&mut host);
    assert_eq!(
        host.transmit(&[0, 0xb2, 1, 4, 124]),
        record_reply(&original)
    );

    // Annex C READ/UPDATE ALWAYS: no PIN or ADM verification precedes this write.
    // The official profiles contain EF-TEST but no Test Applet to consume it.
    let committed = vec![0x31; 124];
    let mut update = vec![0, 0xdc, 1, 4, 124];
    update.extend(&committed);
    assert_eq!(host.transmit(&update), [0x90, 0]);
    assert_eq!(
        host.transmit(&[0, 0xb2, 1, 4, 124]),
        record_reply(&committed)
    );
    drop(host);

    let mut host = Host::open(&path, None).unwrap();
    assert!(host.card.profiles()[0].enabled);
    assert_eq!(
        host.card.profiles()[0].image.rfm_instances().count(),
        rfm_count
    );
    host.power_on();
    check_native_applications(&mut host, bertlv);
    select_test_file(&mut host);
    assert_eq!(
        host.transmit(&[0, 0xb2, 1, 4, 124]),
        record_reply(&committed)
    );
    host.db
        .execute_batch(
            "CREATE TEMP TRIGGER reject_test_update BEFORE INSERT ON profile_files
             WHEN NEW.fid=0x2ffb BEGIN SELECT RAISE(ABORT,'test interrupted write'); END",
        )
        .unwrap();
    update[5..].fill(0x32);
    assert_eq!(host.transmit(&update), [0x65, 0x81]);
    // Storage failure closes the live interface; recovery uses the committed DB.
    assert_eq!(host.transmit(&[0, 0xb2, 1, 4, 124]), [0x65, 0x81]);
    drop(host);

    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    select_test_file(&mut host);
    assert_eq!(
        host.transmit(&[0, 0xb2, 1, 4, 124]),
        record_reply(&committed)
    );
    assert_eq!(
        host.db
            .query_row("PRAGMA integrity_check", [], |row| row.get::<_, String>(0))
            .unwrap(),
        "ok"
    );
}

#[test]
fn bertlv_suci_activation_and_file_updates_survive_restart() {
    check_restart("BERTLV_SUCI", 4);
}

#[test]
fn bertlv_suci_without_ram_rfm_survives_restart() {
    check_restart("BERTLV_SUCI_NoRAMRFM", 0);
}

#[test]
fn no_bertlv_activation_and_file_updates_survive_restart() {
    check_restart("NoBERTLV", 4);
}

#[test]
fn no_bertlv_without_ram_rfm_survives_restart() {
    check_restart("NoBERTLV_NoRAMRFM", 0);
}
