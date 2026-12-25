use super::*;
use crate::messaging::ussd_submit;

const SUBMIT_REPORT: &str =
    "027100002412b0ff01965e654749974c6fc260237632f9a0b1972bb73f93b2be03462ade49ce82cf45";

const SUBMIT_COMMAND: &str = "0038151e391212b0ff01a024795c29fbcfe176d1dbaa5039d58fd9a71304cca8c6ffc94d3518ef6eac0ab385922cfa8138c28d5f1f2438fb9762";

#[test]
#[ignore = "requires the controlled multiple-ISIM order from prepare-lab.py"]
fn sms_download_finishes_each_network_applications_group_after_restart() {
    let path = ota_database("isim-sms-download", "VESTA-MULTIPLE-ISIM.der", None);
    for trace in [
        include_str!("../../../vesta-testkit/fixtures/tca/isim-sms-download.apdus"),
        include_str!("../../../vesta-testkit/fixtures/tca/isim-sms-download-reopen.apdus"),
    ] {
        let mut host = Host::open(&path, None).unwrap();
        host.power_on();
        applet_trace(&mut host, trace);
    }
    let db = Connection::open(&path).unwrap();
    let mut query = db
        .prepare("SELECT aid,data FROM cat_sms_assembled ORDER BY aid")
        .unwrap();
    let rows: Vec<(Vec<u8>, Vec<u8>)> = query
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(
        rows,
        [
            (hex("a0000000871002ff49ff0589"), b"Uu".to_vec()),
            (hex("a0000000871004ff49ff0589"), b"Aa".to_vec()),
            (hex("a0000000871004ff49ff058a"), b"Bb".to_vec()),
        ]
    );
    drop(query);
    drop(db);
    std::fs::remove_file(path).unwrap();
}

fn formatted_applet_packet() -> Vec<u8> {
    // pySim, counter 4, 90 bytes of application data, TAR B1FF01.
    hex(concat!(
        "0078151e001212b1ff0156d51ff551cc597c59aa52ef29f9e511cbe93b404fa49ab7031d437069b38892",
        "1c1d5b983f810414f8220ed8215c667a8c9735b256b3f736049944f0f1d7d7a34b01a05c76b79982abc0",
        "3d4a8f0de30878cd46c9cb0de4d54d5999a073ae21d4bf6f89337fc8e9f729e0eb896f1ba39f"
    ))
}

#[test]
#[ignore = "requires the controlled formatted SMS applet from prepare-lab.py"]
fn formatted_sms_rolls_back_snapshot_counter_and_completing_segment() {
    let path = ota_database(
        "formatted-sms-rollback",
        "VESTA-FORMATTED-BROADCAST.der",
        None,
    );
    let packet = formatted_applet_packet();
    let segment = |header: &[u8], payload: &[u8]| {
        let mut tpdu = hex("400291217ff662219100000000");
        tpdu.push((header.len() + payload.len()) as u8);
        tpdu.extend_from_slice(header);
        tpdu.extend_from_slice(payload);
        let list = [hex("82028381"), der::wrap(0x8b, &tpdu)].concat();
        let body = der::wrap(0xd1, &list);
        let mut command = vec![0x80, 0xc2, 0, 0, body.len() as u8];
        command.extend(body);
        command.push(0);
        command
    };
    let one = segment(&hex("0700030102017000"), &packet[..60]);
    let two = segment(&hex("050003010202"), &packet[60..]);
    let select = hex("00a4040c07f0564553540101");
    let mut host = open_ota_terminal(&path, None);
    assert_eq!(host.transmit(&select), hex("9000"));
    assert_eq!(host.transmit(&hex("80420000")), hex("9000"));
    assert_eq!(host.transmit(&two), hex("9000"));
    host.db
        .execute_batch(
            "CREATE TEMP TRIGGER reject_snapshot BEFORE INSERT ON applet_fields
        BEGIN SELECT RAISE(IGNORE); END;",
        )
        .unwrap();
    assert_eq!(host.transmit(&one), hex("6581"));
    drop(host);
    let mut host = open_ota_terminal(&path, None);
    assert_eq!(host.transmit(&select), hex("9000"));
    assert_eq!(
        host.transmit(&hex("8041000008")),
        hex("00000000000000009000")
    );
    assert_eq!(host.transmit(&one), hex("9000"));
    assert_eq!(
        host.transmit(&hex("8041000008")),
        hex("00010029005a00599000")
    );
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the controlled formatted broadcast order from prepare-lab.py"]
fn formatted_broadcast_restores_parts_counter_and_callback_on_write_failure() {
    let path = ota_database(
        "formatted-cb-rollback",
        "VESTA-FORMATTED-BROADCAST.der",
        None,
    );
    let mut host = open_ota_terminal(&path, None);
    let select = hex("00a4040c07f0564553540101");
    let read = hex("8041000008");
    assert_eq!(host.transmit(&select), hex("9000"));
    assert_eq!(host.transmit(&hex("80400000")), hex("9000"));
    let packet = formatted_applet_packet();
    let page = |number: u8, bytes: &[u8]| {
        let mut apdu = hex("80c2000060d25e820283818c580001108044");
        apdu.push((number << 4) | 2);
        apdu.extend_from_slice(bytes);
        apdu.resize(101, 0);
        apdu
    };
    let first = page(1, &packet[..82]);
    let second = page(2, &packet[82..]);
    assert_eq!(host.transmit(&second), hex("9000"));
    host.db
        .execute_batch(
            "CREATE TEMP TRIGGER reject_snapshot BEFORE INSERT ON applet_fields
         BEGIN SELECT RAISE(ABORT, 'injected snapshot write failure'); END;",
        )
        .unwrap();
    assert_eq!(host.transmit(&first), hex("6581"));
    drop(host);

    let mut host = open_ota_terminal(&path, None);
    assert_eq!(host.transmit(&select), hex("9000"));
    assert_eq!(host.transmit(&read), hex("00000000000000009000"));
    let counts = |host: &Host| -> (usize, u64) {
        host.db
            .query_row(
                "SELECT (SELECT count(*) FROM cat_cb_parts),
                    (SELECT coalesce(max(value),0) FROM scp80_counters)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap()
    };
    assert_eq!(counts(&host), (1, 0));
    assert_eq!(host.transmit(&first), hex("9000"));
    assert_eq!(counts(&host), (0, 4));
    assert_eq!(host.transmit(&read), hex("0001001e005a00599000"));
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the controlled OTA-RFM order from prepare-lab.py"]
fn ussd_submit_resumes_at_the_first_unacknowledged_part_after_restart() {
    let path = ota_rfm_database("ussd-submit");
    let host = Host::open(&path, None).unwrap();
    let iccid = host.card.profiles()[0].wire_iccid();
    let aid = hex("a0000000871002ff49ff0589");
    ussd_submit::queue(&host.db, &iccid, &aid, &[0xab; 350]).unwrap();
    let image = &host.card.profiles()[0].image;
    let parent = &image.adf(&aid).unwrap().path;
    let mut ust = image.content(parent, 0x6f38).unwrap().to_vec();
    ust[8] |= 0x20;
    host.db
        .execute(
            "INSERT INTO profile_files SELECT iccid,?,0x6f38,? FROM profiles",
            params![parent, ust],
        )
        .unwrap();
    drop(host);
    let mut host = Host::open(&path, None).unwrap();
    let mut profile = vec![0x80, 0x10, 0, 0, 23];
    profile.resize(28, 0);
    profile[8] = 8;
    host.power_on();
    assert_eq!(host.transmit(&profile), hex("9000")); // SEND USSD without application mode
    assert_eq!(host.transmit(&hex("8012000000")), hex("6985"));
    host.power_on();
    profile[27] = 0x80;
    assert_eq!(host.transmit(&profile)[0], 0x91);
    let first = host.transmit(&hex("8012000000"));
    drop(host);
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    assert_eq!(host.transmit(&profile)[0], 0x91);
    assert_eq!(host.transmit(&hex("8012000000")), first);
    let reply = hex("801400000f8103011200820282818301008d0104");
    assert_eq!(host.transmit(&reply)[0], 0x91);
    let second = host.transmit(&hex("8012000000"));
    assert!(second.windows(5).any(|f| f == [0x96, 5, 0, 3, 2]));
    // A stale response from the first command cannot acknowledge the second.
    assert_eq!(host.transmit(&reply), hex("6a80"));
    assert_eq!(host.transmit(&hex("80f2000c00"))[0], 0x91);
    assert_eq!(host.transmit(&hex("8012000000")), second);
    assert_eq!(
        host.transmit(&hex("801400000d81030212008202828183022100")),
        hex("9000")
    );
    assert_eq!(ussd_submit::pending(&host.db, &iccid, &aid).unwrap(), None);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the controlled OTA-RFM order from prepare-lab.py"]
fn reported_cdma_access_gates_ussd_after_suspension_and_naa_switch() {
    let path = ota_rfm_database("ussd-cdma-access");
    let db = Connection::open(&path).unwrap();
    db.execute("INSERT INTO factory_umpc VALUES(1,x'1e0a020000')", [])
        .unwrap();
    drop(db);
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    let iccid = host.card.active_profile().unwrap().wire_iccid();
    let usim = hex("a0000000871002ff49ff0589");
    let csim = hex("a0000003431002f310ffff89020000ff");
    let select_csim = hex("00a4040c10a0000003431002f310ffff89020000ff");
    let select_usim = hex("00a4040c0ca0000000871002ff49ff0589");
    for command in [
        select_csim.clone(),
        hex("00a4000c026f32"),
        hex("0020000a083535353535353535"),
        hex("00d600050108"),
    ] {
        assert_eq!(host.transmit(&command), hex("9000"));
    }
    // General SEND USSD and application mode, single RAT events, no CDMA USSD bit.
    let mut profile = vec![0x80, 0x10, 0, 0, 23];
    profile.resize(28, 0);
    profile[8..11].copy_from_slice(&[8, 1, 0x10]);
    profile[27] = 0x80;
    assert_eq!(host.transmit(&profile), hex("910e"));
    assert_eq!(
        host.transmit(&hex("801200000e")),
        hex("d00c81030105008202818299010b9000")
    );
    assert_eq!(
        host.transmit(&hex("801400000c810301050082028281830100")),
        hex("9000")
    );
    ussd_submit::queue(&host.db, &iccid, &csim, &[0xbb; 180]).unwrap();
    ussd_submit::queue(&host.db, &iccid, &usim, &[0xaa; 180]).unwrap();
    for technology in [5, 6, 7, 9] {
        let mut event = hex("80c200000cd60a99010b82028281bf0100");
        *event.last_mut().unwrap() = technology;
        assert_eq!(host.transmit(&event), hex("9000"));
    }
    assert_eq!(host.transmit(&select_usim), hex("9000"));
    let suspended = host.transmit(&hex("8076000004000101050a"));
    assert_eq!(suspended.len(), 12);
    assert_eq!(&suspended[10..], &[0x90, 0]);
    let mut resume = hex("8076010008");
    resume.extend_from_slice(&suspended[2..10]);
    drop(host);
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    assert_eq!(host.transmit(&resume), hex("9000"));
    assert_eq!(host.transmit(&hex("80f2000c00")), hex("9000"));
    // E-UTRAN selects the general terminal bits, even for a CSIM-originated PoR.
    assert_eq!(host.transmit(&select_csim), hex("9000"));
    let notice = host.transmit(&hex("80c200000cd60a99010b82028281bf0108"));
    assert_eq!(notice[0], 0x91);
    // Once announced, the command is stable through a change of basic AID.
    assert_eq!(host.transmit(&select_usim), notice);
    let fetched = host.transmit(&hex("8012000000"));
    assert!(fetched.windows(156).any(|p| p == [0xbb; 156]));
    let next = host.transmit(&hex("801400000d81030112008202828183022100"));
    assert_eq!(next[0], 0x91);
    assert!(ussd_submit::pending(&host.db, &iccid, &csim)
        .unwrap()
        .is_none());
    let fetched = host.transmit(&hex("8012000000"));
    assert!(fetched.windows(156).any(|p| p == [0xaa; 156]));
    // Selection after FETCH cannot redirect the terminal's confirmation.
    assert_eq!(host.transmit(&select_csim), hex("9000"));
    assert_eq!(
        host.transmit(&hex("801400000f8103011200820282818301008d0104")),
        hex("9000")
    );
    let remaining = ussd_submit::pending(&host.db, &iccid, &usim)
        .unwrap()
        .unwrap();
    assert!(remaining.windows(5).any(|p| p == [0x96, 5, 0, 2, 2]));
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the controlled multiple-CSIM order from prepare-lab.py"]
fn cdma_sms_download_keeps_each_csim_and_bearer_separate_across_restart() {
    let path = ota_database("cdma-sms-download", "VESTA-MULTIPLE-CSIM.der", None);
    for trace in [
        include_str!("../../../vesta-testkit/fixtures/tca/csim-sms-download.apdus"),
        include_str!("../../../vesta-testkit/fixtures/tca/csim-sms-download-reopen.apdus"),
    ] {
        let mut host = Host::open(&path, None).unwrap();
        host.power_on();
        applet_trace(&mut host, trace);
        let rows: usize = host
            .db
            .query_row("SELECT count(*) FROM cat_cdma_sms", [], |row| row.get(0))
            .unwrap();
        assert_eq!(rows, 4);
    }
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    applet_trace(&mut host, "00A4040C10A0000003431002F310FFFF890200008A 9000");
    let attempt = hex(
        "80c200002bd12982028381c82300080f010800321a0a92216a0800031102300203008480000210070601040303201420",
    );
    host.db
        .execute_batch(
            "CREATE TEMP TRIGGER ignore_cdma_delivery BEFORE UPDATE ON cat_cdma_sms
                           BEGIN SELECT RAISE(IGNORE); END",
        )
        .unwrap();
    assert_eq!(host.transmit(&attempt), hex("6581"));
    drop(host);
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    let previous: Vec<u8> = host
        .db
        .query_row(
            "SELECT tpdu FROM cat_cdma_sms WHERE aid=? AND envelope=209",
            [hex("a0000003431002f310ffff890200008a")],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        previous,
        hex("00080800035117700201370205d01b0a031000021007")
    );
    applet_trace(&mut host, "00A4040C10A0000003431002F310FFFF890200008A 9000");
    assert_eq!(host.transmit(&attempt), hex("9000"));
    host.db.execute("DELETE FROM profiles", []).unwrap();
    let remaining: usize = host
        .db
        .query_row("SELECT count(*) FROM cat_cdma_sms", [], |row| row.get(0))
        .unwrap();
    assert_eq!(remaining, 0);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the controlled OTA-RFM order from prepare-lab.py"]
fn protected_ussd_orders_parts_across_reopen_and_retires_a_bad_packet() {
    let path = ota_rfm_database("ussd-parts");
    let open = || {
        let mut host = Host::open(&path, None).unwrap();
        host.power_on();
        host
    };
    let envelope = |header: &[u8], part: &[u8]| {
        let mut string = vec![0x96];
        string.extend_from_slice(header);
        string.extend_from_slice(part);
        let mut fields = hex("82028381");
        fields.extend(der::wrap(0x8a, &string));
        let body = der::wrap(0xd9, &fields);
        let mut apdu = vec![0x80, 0xc2, 0, 0, body.len() as u8];
        apdu.extend(body);
        apdu.push(0);
        apdu
    };
    // pySim generic BER dialect with TS 31.115 §6 CPI 03, public test keys,
    // no PoR. Counter 4 writes CD31 and counter 5 writes BA52.
    let command = hex(concat!(
        "0381b8151e001212b0ff01fa9b18809923059d571d55e909e48486fdbb846f62c7cc494c46693",
        "d490211a3d3d676dca1a952c29b93e2f1e35993bc4e5224579145b69cc1d64bebb5627f00308b",
        "f06ee5a38ac1f23bde1140d22fedaebf57671f4464995b6563b9a6db331a5eaa5091b4f29a674d",
        "a92aec11262e7e12bcdf6125d1b319706ccefde9092bfc84cf3f8843c864c9a0e0ec36653b032",
        "6b14923b74361b0942cdef237f4ad7f227b1d0c76b9e025ced94e9179127c7dfd"
    ));
    let (first, last) = command.split_at(156);
    let head = envelope(&[5, 9, 2, 1], first);
    let tail = envelope(&[5, 9, 2, 2], last);
    let mut wrong = last.to_vec();
    wrong[0] ^= 1;
    let mut host = open();
    assert_eq!(host.transmit(&envelope(&[5, 9, 2, 3], last)), hex("9000"));
    assert_eq!(
        host.transmit(&envelope(&[5, 9, 2, 1], &first[..4])),
        hex("6a80")
    );
    assert_eq!(host.transmit(&envelope(&[5, 9, 2, 2], &wrong)), hex("9000"));
    assert_eq!(host.transmit(&head), hex("6982"));
    host.db
        .execute_batch(
            "CREATE TEMP TRIGGER discard_part BEFORE INSERT ON scp80_ussd_parts
                           BEGIN SELECT RAISE(IGNORE); END",
        )
        .unwrap();
    assert_eq!(host.transmit(&tail), hex("6581"));
    drop(host);
    let mut host = open();
    assert_eq!(host.transmit(&tail), hex("9000"));
    assert_eq!(host.transmit(&tail), hex("9000"));
    assert_eq!(
        host.card.profiles()[0].image.content(&[], 0x2f71).unwrap(),
        hex("1234")
    );
    drop(host);
    let mut host = open();
    host.db
        .execute_batch(
            "CREATE TEMP TRIGGER retain_part BEFORE DELETE ON scp80_ussd_parts
                           BEGIN SELECT RAISE(IGNORE); END",
        )
        .unwrap();
    assert_eq!(host.transmit(&head), hex("6581"));
    drop(host);
    let mut host = open();
    assert_eq!(
        host.card.profiles()[0].image.content(&[], 0x2f71).unwrap(),
        hex("1234")
    );
    assert_eq!(host.transmit(&head), hex("9000"));
    assert_eq!(
        host.card.profiles()[0].image.content(&[], 0x2f71).unwrap(),
        hex("cd31")
    );
    let single =
        hex("0328151e001212b0ff012cbe9d0356b750344348f008c4cd3766527e6d7491b1501b16e9bdf3d776c929");
    assert_eq!(host.transmit(&envelope(&[1], &single)), hex("9000"));
    assert_eq!(host.transmit(&tail), hex("9000"));
    assert_eq!(host.transmit(&head), hex("9000"));
    drop(host);
    let host = open();
    assert_eq!(
        host.card.profiles()[0].image.content(&[], 0x2f71).unwrap(),
        hex("ba52")
    );
    let parts: usize = host
        .db
        .query_row("SELECT count(*) FROM scp80_ussd_parts", [], |r| r.get(0))
        .unwrap();
    assert_eq!(parts, 0);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the controlled OTA-RFM order from prepare-lab.py"]
fn protected_ussd_push_completes_over_its_original_bearer() {
    let packet =
        hex("0328151e011212b0ff0121b1b209e4ad6bc0a849dd493de0c59283eca2794dcacb89ad7e6f6ccc5fd01f");
    let string = [hex("9601"), packet].concat();
    let envelope = der::wrap(0xd9, &[hex("82028381"), der::wrap(0x8a, &string)].concat());
    let download = [
        &[0x80, 0xc2, 0, 0, envelope.len() as u8][..],
        &envelope,
        &[0],
    ]
    .concat();
    let profile = hex("80100000170000000a010c00000000000f2000000002000000000080");
    for outcome in ["accepted", "rejected", "reset"] {
        let path = ota_rfm_database("ussd-push");
        let mut host = open_ota_terminal(&path, None);
        assert_eq!(host.transmit(&profile), hex("9000"));
        let reply = host.transmit(&download);
        assert_eq!(reply, hex("01040b0ab0ff0100000000040008910f"));
        assert_eq!(host.transmit(&hex("8012000000"))[5], 5);
        assert_eq!(host.transmit(&hex("80140000088103010500830100"))[0], 0x91);
        assert_eq!(host.transmit(&hex("8012000000"))[5], 0x40);
        let expected = match outcome {
            "accepted" => {
                assert_eq!(
                    host.transmit(&hex("80140000138103014001830100b8028300b50103b9020080"))[0],
                    0x91
                );
                hex("019000")
            }
            "rejected" => {
                assert_eq!(host.transmit(&hex("80140000088103014001830130"))[0], 0x91);
                hex("016f00830130")
            }
            _ => {
                drop(host);
                host = open_ota_terminal(&path, None);
                assert_eq!(host.transmit(&profile)[0], 0x91);
                hex("016400")
            }
        };
        let mut submit = host.transmit(&hex("8012000000"));
        // Closing a failed link can also remove the Data Available and Channel Status subscriptions.
        if submit[5] == 5 {
            host.transmit(&hex("80140000088103010500830100"));
            submit = host.transmit(&hex("8012000000"));
        }
        assert_eq!(submit[5], 0x12);
        assert!(submit[..submit.len() - 2].ends_with(&expected));
        drop(host);
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
#[ignore = "requires the controlled OTA-RFM order from prepare-lab.py"]
fn ims_sms_submit_waits_for_a_uri_capable_terminal_after_reopen() {
    for mode in PORT_MODES {
        check_ims_sms_submit(mode);
    }
}

fn check_ims_sms_submit(mode: Option<MepMode>) {
    let path = ota_database("ims-submit", "VESTA-OTA-RFM.der", mode.map(|m| (1, m)));
    let open = || open_ota_terminal(&path, mode);
    let host = open();
    let image = &host.card.profiles()[0].image;
    let parent = &image.adf(&hex("a0000000871002ff49ff0589")).unwrap().path;
    let mut ust = image.content(parent, 0x6f38).unwrap().to_vec();
    ust[14] |= 1; // UST 113: URI support for SMS-PP download
    host.db
        .execute(
            "INSERT INTO profile_files SELECT iccid,?,0x6f38,? FROM profiles",
            rusqlite::params![parent, ust],
        )
        .unwrap();
    drop(host);

    let sc = der::wrap(0xb1, b"sip:sc@example.test");
    let recipient = der::wrap(0xb1, b"tel:+49301234");
    let mut deliver = hex("c00f9100000000000000f07ff662219100000000");
    let packet = hex(SUBMIT_COMMAND);
    deliver.push((3 + packet.len()) as u8);
    deliver.extend([2, 0x70, 0]);
    deliver.extend(packet);
    let fields = [
        hex("82028381"),
        sc.clone(),
        der::wrap(0x8b, &deliver),
        recipient.clone(),
    ]
    .concat();
    let envelope = der::wrap(0xd1, &fields);
    let mut request = vec![0x80, 0xc2, 0, 0, envelope.len() as u8];
    request.extend(envelope);
    request.push(0);
    let mut host = open();
    assert_eq!(host.transmit(&request), hex("9000"));
    drop(host);
    let mut host = open();
    let fetch = hex("8012000000");
    assert_eq!(host.transmit(&hex("801000000400000002")), hex("9000"));
    assert_eq!(host.transmit(&fetch), hex("6985"));
    drop(host);

    let mut host = open();
    let mut profile = hex("801000002200000002");
    profile.resize(5 + 34, 0);
    profile[5 + 33] = 1;
    let mut submit = hex("41000f9100000000000000f00004");
    let report = hex(SUBMIT_REPORT);
    submit.push(report.len() as u8);
    submit.extend(report);
    let fields = [
        hex("810301130082028183"),
        sc,
        der::wrap(0x8b, &submit),
        recipient,
    ]
    .concat();
    let mut expected = der::wrap(0xd0, &fields);
    assert_eq!(host.transmit(&profile), [0x91, expected.len() as u8]);
    expected.extend([0x90, 0]);
    assert_eq!(host.transmit(&fetch), expected);
    assert_eq!(
        host.transmit(&hex("801400000c810301130082028281830100")),
        hex("9000")
    );
    assert_eq!(host.transmit(&fetch), hex("6985"));
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the controlled OTA-RFM order from prepare-lab.py"]
fn persisted_sms_submit_receipt_survives_reopen_until_terminal_response() {
    let path = ota_database("submit", "VESTA-OTA-RFM.der", None);
    let open = || {
        let mut host = Host::open(&path, None).unwrap();
        host.power_on();
        host.set_protocol(vesta_ccid::Protocol::T1 {
            ifsc: 32,
            ifsd: 32,
            nad: 0,
        });
        host
    };
    // pySim OtaDialectSms encoded the commands and independently verified the PoRs.
    let commands = [
        hex(SUBMIT_COMMAND),
        hex(
            "0038151e3a1212b0ff01af4a103817d4395182b097501b103c0473e44868f0e05d550cdb95275a52c67cd7a42ffa85a0f09c7d2543cba688d902",
        ),
    ];
    let tpdu = |packet: &[u8]| {
        let mut data = hex("c00291217ff662219100000000");
        data.push(3 + packet.len() as u8);
        data.extend([2, 0x70, 0]);
        data.extend(packet);
        data
    };
    let envelopes = commands.each_ref().map(|packet| {
        let mut body = hex("8202838186029143");
        body.extend(der::wrap(0x8b, &tpdu(packet)));
        let body = der::wrap(0xd1, &body);
        let mut apdu = vec![0x80, 0xc2, 0, 0, body.len() as u8];
        apdu.extend(body);
        apdu.push(0);
        apdu
    });
    let report = hex(SUBMIT_REPORT);
    let expected = |report: &[u8]| {
        let mut sms = hex("41000291210004");
        sms.push(report.len() as u8);
        sms.extend(report);
        let mut data = hex("81030113008202818386029143");
        data.extend(der::wrap(0x8b, &sms));
        let mut response = der::wrap(0xd0, &data);
        response.extend([0x90, 0]);
        response
    };
    let profile = hex("801000000400000002");
    let fetch = hex("8012000000");
    let confirm = hex("801400000c810301130082028281830100");
    let mut host = open();
    host.db.execute_batch("CREATE TEMP TRIGGER reject_receipt BEFORE INSERT ON scp80_sms_submit BEGIN SELECT RAISE(ABORT,'test'); END").unwrap();
    assert_eq!(host.transmit(&envelopes[0]), hex("6581"));
    drop(host);
    let mut host = open();
    assert_eq!(
        host.card.profiles()[0].image.content(&[], 0x2f71).unwrap(),
        hex("1234")
    );
    // The file update and queued response commit even before a supporting terminal arrives.
    assert_eq!(host.transmit(&envelopes[0]), hex("9000"));
    assert_eq!(host.transmit(&envelopes[1]), hex("9300"));
    drop(host);
    let mut host = open();
    assert_eq!(
        host.card.profiles()[0].image.content(&[], 0x2f71).unwrap(),
        hex("abcd")
    );
    assert_eq!(
        host.transmit(&profile),
        [0x91, (expected(&report).len() - 2) as u8]
    );
    assert_eq!(host.transmit(&fetch), expected(&report));
    drop(host);
    let mut host = open();
    assert_eq!(host.transmit(&profile)[0], 0x91);
    assert_eq!(host.transmit(&fetch), expected(&report));
    assert_eq!(host.transmit(&confirm), hex("9000"));
    assert_eq!(host.transmit(&envelopes[1]), hex("9000")); // PoR only on error
                                                           // Replaying counter 5 through EF.SMS requests an authenticated error PoR.
    assert_eq!(
        host.transmit(&hex("00a4040c0ca0000000871002ff49ff0589")),
        hex("9000")
    );
    assert_eq!(host.transmit(&hex("00a4000c026f3c")), hex("9000"));
    let mut record = hex("03029143");
    record.extend(tpdu(&commands[1]));
    record.resize(176, 0xff);
    let mut update = hex("00dc0104b0");
    update.extend(&record);
    let replay = hex("027100001412b0ff010da79a42ec6e29dc5f0d746d5e80163b");
    assert_eq!(
        host.transmit(&update),
        [0x91, (expected(&replay).len() - 2) as u8]
    );
    assert_eq!(host.transmit(&fetch), expected(&replay));
    // Network rejection with its required cause ends this submission attempt.
    assert_eq!(
        host.transmit(&hex("801400000d81030113008202828183022180")),
        hex("9000")
    );
    assert_eq!(host.transmit(&fetch), hex("6985"));
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the controlled OTA-RFM order from prepare-lab.py"]
fn oversized_delivery_report_commits_and_resumes_each_submitted_segment() {
    let packet = hex(concat!(
        "0058151e191212b0ff019056fcc10459d79a353848bddeb378bd12a4a186b355ba2879cc256c9a24f714",
        "396b35417aaf4f42899409a7938c958dcb541fa620888c4dfa610521065098864cc9492fa94f2e2fe47a4ff8c630b350"
    ));
    let mut ud = hex("027000");
    ud.extend(packet);
    let mut tpdu = hex("400291217ff662219100000000");
    tpdu.push(ud.len() as u8);
    tpdu.extend(ud);
    let mut fields = hex("82028381");
    fields.extend(der::wrap(0x8b, &tpdu));
    let envelope = der::wrap(0xd1, &fields);
    let mut request = vec![0x80, 0xc2, 0, 0, envelope.len() as u8];
    request.extend(envelope);
    request.push(0);
    let path = ota_rfm_database("submit-parts");
    let open = || {
        let mut host = Host::open(&path, None).unwrap();
        host.power_on();
        host.set_protocol(vesta_ccid::Protocol::T1 {
            ifsc: 32,
            ifsd: 32,
            nad: 0,
        });
        host
    };
    let mut host = open();
    let profile = hex("801000000400000002");
    let fetch = hex("8012000000");
    let confirm = hex("801400000c810301130082028281830100");
    assert_eq!(host.transmit(&profile), hex("9000"));
    let result = host.transmit(&request);
    // A pySim-verified 0B response announces that the full response follows over SMS.
    let receipt = hex("027100001412b0ff011603e3d751b67cc476ec076104e4b134");
    assert_eq!(result[..result.len() - 2], receipt);
    assert_eq!(result[result.len() - 2], 0x91);
    let user_data = |reply: Vec<u8>| {
        assert!(reply.ends_with(&[0x90, 0]));
        let command = der::next(&mut &reply[..reply.len() - 2], 0xd0).unwrap();
        let mut fields = command.value;
        assert_eq!(der::next(&mut fields, 0x81).unwrap().value, [1, 0x13, 0]);
        assert_eq!(der::next(&mut fields, 0x82).unwrap().value, [0x81, 0x83]);
        let sms = der::next(&mut fields, 0x8b).unwrap().value;
        assert_eq!(sms[7] as usize, sms.len() - 8);
        sms[8..].to_vec()
    };
    let first = user_data(host.transmit(&fetch));
    assert_eq!(first.len(), 140);
    assert_eq!(&first[..9], &[8, 8, 4, 0, 0, 2, 1, 0x71, 0]);
    assert_eq!(host.transmit(&confirm)[0], 0x91);
    drop(host);
    let mut host = open();
    assert_eq!(host.transmit(&profile)[0], 0x91);
    let last = user_data(host.transmit(&fetch));
    assert_eq!(&last[..7], &[6, 8, 4, 0, 0, 2, 2]);
    let rpl = u16::from_be_bytes([first[9], first[10]]);
    assert_eq!(usize::from(rpl), first.len() - 11 + last.len() - 7);
    assert_eq!(host.transmit(&confirm), hex("9000"));
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn broadcast_receiver_keeps_one_page_per_usim_across_reopen_and_deletion() {
    let archive = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../vesta-testkit/fixtures/standards/GSMA_TS48_eSIM_GTP_Profile_Package-v2.0.zip");
    let fixture = std::process::Command::new("unzip")
        .arg("-p")
        .arg(archive)
        .arg("TS48 V2 eSIM_GTP_SAIP2.1_NoBERTLV.rename2der")
        .output()
        .unwrap();
    assert!(fixture.status.success());
    let other = with_iccid_suffix(&fixture.stdout, 0x58);
    let path = std::env::temp_dir().join(format!("vesta-cb-{}.db", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Connection::open(&path).unwrap();
    let test = vesta_card::isdp_aid(0x11).unwrap();
    insert_profile(&db, &fixture.stdout, 2, true, &vesta_card::FIRST_ISDP_AID);
    insert_profile(&db, &other, 0, false, &test);
    drop(db);

    let mut host = Host::open(&path, None).unwrap();
    open_isdr(&mut host);
    let mut envelope = vec![
        0x80, 0xc2, 0, 0, 96, 0xd2, 94, 0x82, 2, 0x83, 0x81, 0x8c, 88,
    ];
    envelope.extend([0, 1, 0x10, 0, 0x44, 0x11]);
    envelope.resize(101, 0xaa);
    assert_eq!(host.transmit(&envelope), [0x90, 0]);
    envelope[14] = 2;
    assert_eq!(host.transmit(&envelope), [0x90, 0]);
    let operational_page = envelope[13..].to_vec();
    assert_eq!(
        switch(&mut host, 0xbf31, &test, false),
        [0xbf, 0x31, 3, 0x80, 1, 0, 0x90, 0]
    );
    envelope[14] = 3;
    assert_eq!(host.transmit(&envelope), [0x90, 0]);
    drop(host);

    let mut host = Host::open(&path, None).unwrap();
    let pages = |host: &Host| -> Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> {
        let mut stmt = host
            .db
            .prepare("SELECT iccid,aid,page FROM cat_cell_broadcast ORDER BY iccid")
            .unwrap();
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    };
    let usim = [0xa0, 0, 0, 0, 0x87, 0x10, 2, 0xff, 0x49, 0xff, 5, 0x89];
    let expected = |upp, page| {
        (
            wire_iccid(&profile_image(upp).unwrap()).to_vec(),
            usim.to_vec(),
            page,
        )
    };
    let first = expected(&fixture.stdout, operational_page);
    let mut both = [first.clone(), expected(&other, envelope[13..].to_vec())];
    both.sort();
    assert_eq!(pages(&host), both);
    open_isdr(&mut host);
    assert_eq!(
        command(&mut host, 0xbf34, &[0x82, 2, 6, 0x40]),
        [0xbf, 0x34, 3, 0x80, 1, 0, 0x91, 11]
    );
    assert_eq!(pages(&host), [first]);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "set VESTA_TS48_DER to the unpacked TS.48 profile"]
fn cell_broadcast_delivery_is_atomic_scoped_and_persistent() {
    let package = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    let path = std::env::temp_dir().join(format!("vesta-cell-broadcast-{}.db", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Connection::open(&path).unwrap();
    insert_profile(&db, &package, 0, true, &vesta_card::FIRST_ISDP_AID);
    drop(db);
    let mut host = Host::open(&path, None).unwrap();
    assert_eq!(host.power_on(), vesta_card::ATR);
    let mut apdu = vec![
        0x80, 0xc2, 0, 0, 96, 0xd2, 94, 0x82, 2, 0x83, 0x81, 0x8c, 88,
    ];
    apdu.extend(0..88);
    assert_eq!(host.transmit(&apdu), [0x90, 0]);
    apdu[13] = 0x40;
    assert_eq!(host.transmit(&apdu), [0x90, 0]);
    host.db
        .execute_batch(
            "CREATE TEMP TRIGGER refuse_page BEFORE UPDATE ON cat_cell_broadcast
         BEGIN SELECT RAISE(ABORT,'test failure'); END;",
        )
        .unwrap();
    let delivered = apdu[13..].to_vec();
    apdu[13] = 0x41;
    assert_eq!(host.transmit(&apdu), [0x65, 0x81]);
    drop(host);

    let host = Host::open(&path, None).unwrap();
    let (iccid, aid, page): ([u8; 10], Vec<u8>, Vec<u8>) = host
        .db
        .query_row("SELECT iccid,aid,page FROM cat_cell_broadcast", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .unwrap();
    assert_eq!(iccid, host.card.profiles()[0].wire_iccid());
    assert_eq!(
        aid,
        [0xa0, 0, 0, 0, 0x87, 0x10, 2, 0xff, 0x49, 0xff, 5, 0x89]
    );
    assert_eq!(page, delivered);
    host.db
        .execute("DELETE FROM profiles WHERE iccid=?", [iccid.as_slice()])
        .unwrap();
    let count: usize = host
        .db
        .query_row("SELECT count(*) FROM cat_cell_broadcast", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 0);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "set VESTA_TS48_DER to the unpacked TS.48 profile"]
fn sms_pp_delivery_commits_before_acknowledgement() {
    let package = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    let path = std::env::temp_dir().join(format!("vesta-sms-pp-{}.db", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Connection::open(&path).unwrap();
    insert_profile(&db, &package, 0, true, &vesta_card::FIRST_ISDP_AID);
    drop(db);
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    let mut apdu = [
        0x80, 0xc2, 0, 0, 23, 0xd1, 21, 0x82, 2, 0x83, 0x81, 0x8b, 15, 0, 2, 0x91, 0x21, 0x7f,
        0xf6, 0x62, 0x21, 0x91, 0, 0, 0, 0, 1, 1,
    ];
    assert_eq!(host.transmit(&apdu), [0x90, 0]);
    let delivered = apdu[7..].to_vec();
    drop(host);
    *apdu.last_mut().unwrap() = 2;
    for trigger in [
        "CREATE TEMP TRIGGER refuse_sms BEFORE UPDATE ON cat_sms_pp
         BEGIN SELECT RAISE(ABORT,'test failure'); END",
        "CREATE TEMP TRIGGER ignore_sms BEFORE UPDATE ON cat_sms_pp
         BEGIN SELECT RAISE(IGNORE); END",
    ] {
        reject_sms_write(&path, trigger, &apdu);
    }
    let host = Host::open(&path, None).unwrap();
    let (iccid, message): ([u8; 10], Vec<u8>) = host
        .db
        .query_row("SELECT iccid,envelope FROM cat_sms_pp", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .unwrap();
    assert_eq!(iccid, host.card.profiles()[0].wire_iccid());
    assert_eq!(message, delivered);
    host.db
        .execute("DELETE FROM profiles WHERE iccid=?", [iccid.as_slice()])
        .unwrap();
    let remaining: usize = host
        .db
        .query_row("SELECT count(*) FROM cat_sms_pp", [], |r| r.get(0))
        .unwrap();
    assert_eq!(remaining, 0);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "set VESTA_TS48_DER to the unpacked TS.48 profile"]
fn sms_reassembly_handles_packing_reference_width_and_final_write_failure() {
    fn segment(dcs: u8, units: u8, data: &[u8]) -> Vec<u8> {
        let mut command = vec![
            0x80, 0xc2, 0, 0, 0, 0xd1, 0, 0x82, 2, 0x83, 0x81, 0x8b, 0, 0x40, 2, 0x91, 0x21, 0x7f,
            dcs, 0x62, 0x21, 0x91, 0, 0, 0, 0, units,
        ];
        command.extend(data);
        for (index, offset) in [(4, 5), (6, 7), (12, 13)] {
            command[index] = (command.len() - offset) as u8;
        }
        command
    }

    let package = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    let path = std::env::temp_dir().join(format!("vesta-sms-concat-{}.db", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Connection::open(&path).unwrap();
    insert_profile(&db, &package, 0, true, &vesta_card::FIRST_ISDP_AID);
    drop(db);
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    // An unaddressed GSM 7-bit message can select a national language table.
    // Pass the original header and packed text through to the SMS receiver.
    let language = segment(0xf2, 6, &[3, 0x24, 1, 1, 0x08, 0x02]);
    assert_eq!(host.transmit(&language), [0x90, 0]);
    let stored: Vec<u8> = host
        .db
        .query_row("SELECT envelope FROM cat_sms_pp", [], |row| row.get(0))
        .unwrap();
    assert_eq!(stored, language[7..]);
    // Port-addressed and unaddressed messages can have the same sender and
    // reference. Complete all three after reopening the same card database.
    let addressed = |seq: u8, port: u8, byte: u8| {
        segment(
            0xf6,
            13,
            &[11, 5, 4, 0x15, port, 0x15, 0x80, 0, 3, 7, 2, seq, byte],
        )
    };
    for (port, byte) in [(1, b'X'), (2, b'M')] {
        assert_eq!(host.transmit(&addressed(1, port, byte)), [0x90, 0]);
    }
    for header in [&[4, 4, 2, 1, 2][..], &[6, 5, 4, 0, 1, 0, 2]] {
        let mut data = header.to_vec();
        data.push(0x42);
        let command = segment(0xf6, data.len() as u8, &data);
        assert_eq!(host.transmit(&command), [0x90, 0]);
        let stored: Vec<u8> = host
            .db
            .query_row("SELECT envelope FROM cat_sms_pp", [], |r| r.get(0))
            .unwrap();
        assert_eq!(stored, command[7..]);
    }
    for header in [&[6, 4, 2, 1, 2, 0x70, 0][..], &[6, 0x71, 0, 4, 2, 1, 2]] {
        let command = segment(0xf6, header.len() as u8, header);
        assert_eq!(host.transmit(&command), [0x6a, 0x81]);
    }
    // The octet reference header uses seven septets including its fill bit.
    let a = segment(0xf2, 8, &[5, 0, 3, 7, 2, 1, 0x82]);
    let b = segment(0xf2, 8, &[5, 0, 3, 7, 2, 2, 0x84]);
    let omega = segment(0x1a, 9, &[6, 8, 4, 0, 7, 2, 1, 3, 0xa9]);
    let tau = segment(0x1a, 9, &[6, 8, 4, 0, 7, 2, 2, 3, 0xa4]);
    drop(host);
    reject_sms_write(
        &path,
        "CREATE TEMP TRIGGER ignore_part BEFORE INSERT ON cat_sms_parts
         BEGIN SELECT RAISE(IGNORE); END",
        &b,
    );
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    assert_eq!(host.transmit(&b), [0x90, 0]);
    assert_eq!(host.transmit(&omega), [0x90, 0]);
    assert_eq!(host.transmit(&tau), [0x90, 0]);
    let read = |db: &Connection| -> Vec<u8> {
        db.query_row("SELECT data FROM cat_sms_assembled", [], |r| r.get(0))
            .unwrap()
    };
    let wide = [3, 0xa9, 3, 0xa4];
    assert_eq!(read(&host.db), wide);
    drop(host);
    for trigger in [
        "CREATE TEMP TRIGGER fail_final BEFORE UPDATE ON cat_sms_assembled
         BEGIN SELECT RAISE(ABORT,'test failure'); END",
        "CREATE TEMP TRIGGER ignore_final BEFORE UPDATE ON cat_sms_assembled
         BEGIN SELECT RAISE(IGNORE); END",
        "CREATE TEMP TRIGGER keep_part BEFORE DELETE ON cat_sms_parts
         BEGIN SELECT RAISE(IGNORE); END",
    ] {
        reject_sms_write(&path, trigger, &a);
        let db = Connection::open(&path).unwrap();
        assert_eq!(read(&db), wide);
    }
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    assert_eq!(host.transmit(&a), [0x90, 0]);
    assert_eq!(read(&host.db), b"AB");
    for (port, byte, expected) in [(2, b'N', b"MN"), (1, b'Y', b"XY")] {
        assert_eq!(host.transmit(&addressed(2, port, byte)), [0x90, 0]);
        assert_eq!(read(&host.db), expected);
        let (header, sender): (Vec<u8>, Vec<u8>) = host
            .db
            .query_row(
                "SELECT user_header,sender FROM cat_sms_assembled",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(header, [5, 4, 0x15, port, 0x15, 0x80]);
        assert_eq!(sender, [2, 0x91, 0x21]);
    }
    let count: usize = host
        .db
        .query_row("SELECT count(*) FROM cat_sms_parts", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 0);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the generated VESTA-BROADCAST-EVENT UPP"]
fn unformatted_cell_broadcast_resumes_delivery_to_all_subscribers() {
    let lab = std::env::var_os("VESTA_TEST_LAB").unwrap();
    let upp =
        std::fs::read(Path::new(&lab).join("smdpp-data/upp/VESTA-BROADCAST-EVENT.der")).unwrap();
    let path =
        std::env::temp_dir().join(format!("vesta-broadcast-event-{}.db", std::process::id()));
    init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let db = Connection::open(&path).unwrap();
    insert_profile(&db, &upp, 2, true, &vesta_card::FIRST_ISDP_AID);
    drop(db);
    let reopen = || {
        let mut host = Host::open(&path, None).unwrap();
        host.power_on();
        host
    };
    let page = |pp, content| {
        let mut apdu = hex("80c2000060d25e820283818c580001100044");
        apdu.push(pp);
        apdu.resize(101, content);
        apdu
    };
    let first = hex("01a4040c07f0564553540101");
    let peer = hex("01a4040c07f0564553540102");
    let query = hex("8141000006");
    let mut host = reopen();
    assert_eq!(host.transmit(&first), hex("9000"));
    assert_eq!(host.transmit(&hex("81400100")), hex("9000"));
    // Four pages exceed a short TLV length. The fourth page arrives first.
    for (n, v) in [(0x44, 4), (0x34, 3), (0x24, 2), (0x44, 4)] {
        assert_eq!(host.transmit(&page(n, v)), hex("9000"));
    }
    assert_eq!(host.transmit(&page(0x34, 7)), hex("6a80"));
    assert_eq!(host.transmit(&page(0x14, 1)), hex("9300"));
    assert_eq!(host.transmit(&query), hex("0000000000009000"));
    drop(host);
    let mut host = reopen();
    assert_eq!(host.transmit(&first), hex("9000"));
    assert_eq!(host.transmit(&hex("81400000")), hex("9000"));
    assert_eq!(host.transmit(&peer), hex("9000"));
    assert_eq!(host.transmit(&hex("81400000")), hex("9000"));
    assert_eq!(host.transmit(&page(0x14, 1)), hex("9000"));
    assert_eq!(host.transmit(&query), hex("01014e1401049000"));
    assert_eq!(host.transmit(&first), hex("9000"));
    assert_eq!(host.transmit(&query), hex("01014e1401049000"));
    let message_range = hex("8142000004");
    assert_eq!(host.transmit(&message_range), hex("000601489000"));
    let mut secure = page(0x11, 7);
    secure[16] = 0x80;
    // MID 1080 routes the malformed packet to the provisioned RAM recipient.
    assert_eq!(host.transmit(&secure), hex("6a80"));
    secure[16] = 0xa0; // Reserved MID outside the command packet range.
    assert_eq!(host.transmit(&secure), hex("6a81"));
    assert_eq!(host.transmit(&query), hex("01014e1401049000"));
    assert_eq!(host.transmit(&page(0x10, 5)), hex("9000"));
    assert_eq!(host.transmit(&query), hex("0200581005059000"));
    let mut with_header = page(0x11, 0x47);
    with_header[17] = 0x94;
    with_header[19..25].copy_from_slice(&[5, 0, 3, 1, 1, 1]);
    assert_eq!(host.transmit(&with_header), hex("9000"));
    assert_eq!(host.transmit(&query), hex("0300581147479000"));
    assert_eq!(host.transmit(&message_range), hex("000c004c9000"));
    // TS 102 223 §6.10.8: extension bytes do not extend the CBS message.
    let mut extended = page(0x11, 0x31);
    extended[4] += 1;
    extended[6] += 1;
    extended[12] += 1;
    extended.push(0xaa);
    assert_eq!(host.transmit(&extended), hex("9000"));
    assert_eq!(host.transmit(&message_range), hex("000600529000"));
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the controlled OTA-RFM order from prepare-lab.py"]
fn secured_push_waits_for_terminal_and_peer_before_sending_receipts() {
    for mode in PORT_MODES {
        check_secured_push(mode);
    }
}

fn check_secured_push(mode: Option<MepMode>) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static MICROS: AtomicU64 = AtomicU64::new(0);
    // pySim encoded the commands and decoded each expected response with the test keyset.
    let open_packet =
        hex("0028151e391212b0ff012e76aca79432eb6d90c61ec0fa2815c5a970a5203db285847e87d6f903e6f8be");
    let link_packet =
        hex("0028151e391212b0ff0172d6474a0f5bf03f2db49f219c107621309aa60f2af5df3f2097f30630bdc0f1");
    let path = ota_rfm_database_with_ports("push-terminal", mode.map(|m| (1, m)));
    let open = || open_ota_terminal(&path, mode);
    let profile = hex("801000001100000002010c00000000000f2000000002");
    let transmit = |host: &mut Host, packet: &[u8]| {
        let mut tpdu = hex("400291217ff662219100000000");
        tpdu.extend([3 + packet.len() as u8, 2, 0x70, 0]);
        tpdu.extend(packet);
        let env = der::wrap(0xd1, &[hex("82028381"), der::wrap(0x8b, &tpdu)].concat());
        let mut cmd = vec![0x80, 0xc2, 0, 0, env.len() as u8];
        cmd.extend(env);
        cmd.push(0);
        host.transmit(&cmd)
    };
    let fetch = |host: &mut Host, kind: u8| {
        let cmd = host.transmit(&hex("8012000000"));
        assert_eq!(cmd[5], kind, "{cmd:x?}");
        cmd
    };
    let respond = |host: &mut Host, kind: u8, fields: &[u8]| {
        let mut cmd = vec![
            0x80,
            0x14,
            0,
            0,
            (9 + fields.len()) as u8,
            0x81,
            3,
            1,
            kind,
            if matches!(kind, 0x40 | 0x43) { 1 } else { 0 },
            0x82,
            2,
            0x82,
            0x81,
        ];
        cmd.extend_from_slice(fields);
        host.transmit(&cmd)
    };
    let mut host = open();
    MICROS.store(0, Ordering::Relaxed);
    host.card.set_clock(|| MICROS.load(Ordering::Relaxed));
    assert_eq!(host.transmit(&profile), hex("9000"));
    assert_eq!(transmit(&mut host, &open_packet)[0], 0x91);
    fetch(&mut host, 5);
    assert_eq!(respond(&mut host, 5, &hex("830100"))[0], 0x91);
    fetch(&mut host, 0x40);
    // TS 102 223 §6.12 times user interaction in the terminal. BIP OPEN
    // continues to await its response even when the terminal keeps polling.
    MICROS.store(120_000_000, Ordering::Relaxed);
    assert_eq!(host.transmit(&hex("80f2000c00")), hex("9000"));
    assert_eq!(host.transmit(&hex("8012000000")), hex("6985"));
    assert_eq!(
        respond(&mut host, 0x40, &hex("830100b8028300b50103b9020080"))[0],
        0x91
    );
    let opened = fetch(&mut host, 0x13);
    assert_eq!(
        &opened[21..opened.len() - 2],
        hex("027100002412b0ff01f3bf41198baa943a7c665777c3288423bfa7b6199e991273d8b23d5312cb4f7d")
    );
    assert_eq!(respond(&mut host, 0x13, &hex("830100")), hex("9000"));
    assert_eq!(transmit(&mut host, &link_packet)[0], 0x91);
    let syn = fetch(&mut host, 0x43);
    assert_eq!(&syn[13 + 6..13 + 8], &[4, 1]);
    assert_eq!(
        &syn[13 + 23..syn.len() - 2],
        host.card.profiles()[0].wire_iccid().as_slice()
    );
    assert_eq!(respond(&mut host, 0x43, &hex("830100b70180")), hex("9000"));
    assert_eq!(host.transmit(&hex("8012000000")), hex("6985"));
    let mut ack = hex("c000001704010000000000630000000100000080002800");
    ack[6..8].copy_from_slice(&syn[17..19]);
    ack[12..14].copy_from_slice(&syn[23..25]);
    let mut sum: u32 = ack
        .chunks(2)
        .map(|p| u32::from(u16::from_be_bytes([p[0], p.get(1).copied().unwrap_or(0)])))
        .sum();
    while sum > 65535 {
        sum = (sum & 65535) + (sum >> 16);
    }
    ack[16..18].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    assert_eq!(
        host.transmit(&hex("80c2000010d60e99010982028281b8028300b70117"))[0],
        0x91
    );
    fetch(&mut host, 0x42);
    let mut received = hex("830100b617");
    received.extend(ack);
    received.extend(hex("b70100"));
    assert_eq!(respond(&mut host, 0x42, &received)[0], 0x91);
    fetch(&mut host, 0x43);
    assert_eq!(respond(&mut host, 0x43, &hex("830100b70180"))[0], 0x91);
    let linked = fetch(&mut host, 0x13);
    assert_eq!(
        &linked[21..linked.len() - 2],
        hex("027100002412b0ff01336f010da89358a6c19b26df69dc935840cd66d7ec9a30738bdb756ea050634a")
    );
    assert_eq!(respond(&mut host, 0x13, &hex("830100")), hex("9000"));
    drop(host);
    let mut host = open();
    assert_eq!(host.transmit(&profile), hex("9000"));
    let reply = transmit(
        &mut host,
        &hex(
            "0028151e191212b0ff0131748d09235721ada373e5209846b1ec540012bab0ec5b48f0447f28b1b627b8",
        ),
    );
    assert_eq!(
        reply,
        hex("027100001412b0ff012e52e01ced376428aa52ddafed1efa11910f")
    );
    fetch(&mut host, 5);
    respond(&mut host, 5, &hex("830100"));
    fetch(&mut host, 0x40);
    assert_eq!(respond(&mut host, 0x40, &hex("83023a01"))[0], 0x91);
    let rejected = fetch(&mut host, 0x13);
    assert_eq!(
        &rejected[21..rejected.len() - 2],
        hex("027100002412b0ff0143eb73bf88ccaf871ac83adc1ec4771c2290cb7be988a7435b70e76c5e0cf1b3")
    );
    respond(&mut host, 0x13, &hex("830100"));
    let interrupted =
        hex("0028151e391212b0ff01613c5732e4fe0baad508a1cfd415b4365cc92604fbe3869c719dae0fcf40914d");
    assert_eq!(transmit(&mut host, &interrupted)[0], 0x91);
    // A rejected bearer withdraws its event subscription before the retry requests it again.
    for _ in 0..2 {
        fetch(&mut host, 5);
        respond(&mut host, 5, &hex("830100"));
    }
    fetch(&mut host, 0x40);
    host.db.execute_batch("CREATE TEMP TRIGGER reject_push BEFORE INSERT ON scp80_sms_submit BEGIN SELECT RAISE(ABORT,'test'); END").unwrap();
    assert_eq!(
        respond(&mut host, 0x40, &hex("830100b8028300b50103b9020080")),
        hex("6581")
    );
    drop(host);
    let mut host = open();
    assert_eq!(host.transmit(&profile)[0], 0x91);
    // A late reply from the old card session cannot complete the queued receipt.
    assert_eq!(
        respond(&mut host, 0x40, &hex("830100b8028300b50103b9020080")),
        hex("6985")
    );
    let aborted = fetch(&mut host, 0x13);
    assert_eq!(
        &aborted[21..aborted.len() - 2],
        hex("027100002412b0ff016a09172ccac04d28aa7cf1936356f09ffe4a1800e02fb38d962707c1c5885b2a")
    );
    respond(&mut host, 0x13, &hex("830100"));
    drop(host);
    // Both expanded forms carry the same single C-APDU, with Le=00 requesting
    // all result data. The terminal rejects the request after the SMS has returned.
    for (packet, expected) in [
        (
            "0038151e391212b0ff01978c6ce07d393ba6ca29d8311dc1af000250047a63e2dbbcafb7975e6656ac86979576dde72a3a2f26b69bac95f67c59",
            "027100002412b0ff0191c22727163b1a95f5091b352388242706c68dc1d4fca8597a5fe330a8120030",
        ),
        (
            "0038151e391212b0ff0142b583f67e22ade2a220f31b46a4634c37e57512a741577882caf0bd533f69bf6b7cc6f1bc633591e6af8f7b22625abb",
            "027100002412b0ff018a4d1e3ad2e0bd3d4c6a5ad31fdfc5752aa89ddfa063a563ac81d6a3335087a8",
        ),
    ] {
        let mut host = open();
        assert_eq!(host.transmit(&profile), hex("9000"));
        assert_eq!(transmit(&mut host, &hex(packet))[0], 0x91);
        fetch(&mut host, 5);
        respond(&mut host, 5, &hex("830100"));
        fetch(&mut host, 0x40);
        assert_eq!(respond(&mut host, 0x40, &hex("83023a01"))[0], 0x91);
        let rejected = fetch(&mut host, 0x13);
        assert_eq!(&rejected[21..rejected.len() - 2], hex(expected));
        respond(&mut host, 0x13, &hex("830100"));
    }
    std::fs::remove_file(path).unwrap();
}
