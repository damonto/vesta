use super::*;

#[test]
#[ignore = "requires the GP-DELEGATED order from prepare-lab.py"]
fn delegated_ram_receipt_and_registry_rollback_together() {
    let path = ota_database("gp-delegated-confirmation", "VESTA-GP-DELEGATED.der", None);
    let open = || open_ota_terminal(&path, None);
    // Independent AES-CMAC vectors for DELETE of the native RFM instance.
    let delete = hex("80e400001b4f07f056455354d0019e10f24518d049527796d2262cf3e2617223");
    let script = [delete, hex("00c0000000")].concat();
    let run = |host: &mut Host| {
        host.card_transaction(|card, handler| {
            card.execute_ota_script_with([0xc0, 0, 3], &script, 80, handler)
                .unwrap()
        })
    };
    let select_authority = hex("00a4040c06f056455354da");
    let counter = |host: &mut Host| {
        assert_eq!(host.transmit(&select_authority), hex("9000"));
        host.transmit(&hex("80ca00c200"))
    };
    let mut host = open();
    assert_eq!(counter(&mut host), hex("c20200009000"));
    host.db
        .execute_batch(
            "CREATE TEMP TRIGGER reject_counter BEFORE INSERT ON domain_receipt_counters
         BEGIN SELECT RAISE(ABORT,'simulated receipt counter failure'); END",
        )
        .unwrap();
    assert!(run(&mut host).is_err());
    drop(host);

    let mut host = open();
    assert_eq!(counter(&mut host), hex("c20200009000"));
    host.db
        .execute_batch(
            "CREATE TEMP TRIGGER reject_deletion BEFORE INSERT ON gp_records
         BEGIN SELECT RAISE(ABORT,'simulated registry failure'); END",
        )
        .unwrap();
    assert!(run(&mut host).is_err());
    drop(host);

    let mut host = open();
    assert_eq!(counter(&mut host), hex("c20200009000"));
    // A saturated 16-bit counter cannot reserve another confirmation.
    let authority = &select_authority[5..];
    let iccid = host.card.profiles()[0].wire_iccid();
    host.db
        .execute(
            "INSERT INTO domain_receipt_counters VALUES(?,?,65535)",
            params![iccid.as_slice(), authority],
        )
        .unwrap();
    assert_eq!(run(&mut host).unwrap(), hex("016985"));
    assert_eq!(counter(&mut host), hex("c202ffff9000"));
    host.db
        .execute(
            "DELETE FROM domain_receipt_counters WHERE iccid=? AND aid=?",
            params![iccid.as_slice(), authority],
        )
        .unwrap();
    let received = run(&mut host).unwrap();
    assert_eq!(
        received,
        hex("0290001e10713b20b533411490b6bce04f5aae631b02000009566573746174657374")
    );
    drop(host);
    let mut host = open();
    assert_eq!(counter(&mut host), hex("c20200019000"));
    assert!(host.card.profiles()[0]
        .image
        .rfm_instances()
        .all(|rfm| rfm.aid != hex("f056455354d001")));
    drop(host);
    std::fs::remove_file(path).unwrap();
}
