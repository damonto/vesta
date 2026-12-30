use super::*;
use crate::storage::access::messaging as message_records;

fn fixture(service_enabled: bool) -> Vec<u8> {
    let lab = std::env::var_os("VESTA_TEST_LAB").unwrap();
    let mut package =
        std::fs::read(Path::new(&lab).join("smdpp-data/upp/VESTA-PROSE-GBA.der")).unwrap();
    if !service_enabled {
        // TS 31.102 §4.4.8.11: disable UICC usage reporting (EF.PST service 9).
        let record = hex("62108202412183024f108b036f060480010281028001");
        let mut matches = package
            .windows(record.len())
            .enumerate()
            .filter(|(_, b)| *b == record);
        let (offset, _) = matches.next().expect("missing EF.PST");
        assert!(matches.next().is_none(), "ambiguous EF.PST");
        package[offset + record.len() - 1] &= !1;
    }
    package
}

fn envelope(data: &[u8], last: bool) -> Vec<u8> {
    let mut fields = if last {
        hex("82038281aa")
    } else {
        hex("82028281")
    };
    fields.extend(der::wrap(0xf4, data));
    if last {
        fields.extend([0xf0, 0]);
    }
    let envelope = der::wrap(0xdf, &fields);
    let mut apdu = vec![0x80, 0xc2, 0, 0, u8::try_from(envelope.len()).unwrap()];
    apdu.extend(envelope);
    apdu
}

fn provision_gba(host: &mut Host) {
    let checked = |host: &mut Host, apdu: &[u8]| {
        let reply = host.transmit(apdu);
        assert_eq!(
            &reply[reply.len() - 2..],
            [0x90, 0],
            "APDU {:02x?}, status {:02x?}",
            &apdu[..4],
            reply
        );
    };
    checked(host, &hex("00a4040c0ca0000000871002ff49ff0589"));
    let ik = hex("02030405060708090a0b0c0d0e0f0001");
    let mask = crate::crypto::sha256(&ik);
    let mut challenge = hex("0088008423dd1000000000000000000000000000000000100304050606288000");
    challenge.extend(
        hex("0001020305258607")
            .into_iter()
            .zip(mask)
            .map(|(x, y)| x ^ y),
    );
    challenge.push(0);
    checked(host, &challenge);
    checked(host, &hex("00a4000c026fd6"));
    let mut lifetime = hex("00d60011190362746914");
    lifetime.extend(b"2099-05-28T13:20:00Z");
    checked(host, &lifetime);
}

type Flights = std::collections::VecDeque<(Vec<u8>, Vec<u8>)>;

fn replay(capture: &str) -> Flights {
    let flights: Flights = capture
        .lines()
        .map(|line| {
            let (sent, received) = line.split_once(' ').unwrap();
            (
                hex(sent),
                if received == "-" {
                    Vec::new()
                } else {
                    hex(received)
                },
            )
        })
        .collect();
    let hello = &flights.front().unwrap().0;
    assert_eq!(hello[0], 22);
    assert_eq!(hello[5], 1);
    crate::crypto::tls_psk::PC3CH_REPLAY_RANDOM.set(Some(hello[11..43].try_into().unwrap()));
    flights
}

fn relay(host: &mut Host, mut flights: Flights, mut sw: Vec<u8>) {
    let mut incoming = std::collections::VecDeque::new();
    let mut closed = false;
    for _ in 0..128 {
        if sw[0] == 0x90 {
            assert!(!incoming.is_empty(), "idle with no response");
            let mut event = hex("80c2000010d60e99010982028281b8028300b70100");
            *event.last_mut().unwrap() = incoming.len().min(255) as u8;
            sw = host.transmit(&event);
        }
        assert_eq!(sw[0], 0x91, "{sw:x?}");
        let fetch = host.transmit(&[0x80, 0x12, 0, 0, sw[1]]);
        let mut fields = der::single(&fetch[..fetch.len() - 2], 0xd0).unwrap();
        let details = der::next(&mut fields, 0x81).unwrap();
        der::next(&mut fields, 0x82).unwrap();
        let kind = details.value[1];
        let mut result = [details.raw, &hex("82028281830100")].concat();
        match kind {
            5 => (),
            0x40 => {
                // This relay exercises one upload per cold start. Hold the
                // scheduled retry until the test advances it after CLOSE; a
                // slow peer or suspended test process may take over a minute.
                assert_eq!(
                    host.db
                        .execute(
                            message_records::SET_CAT_PROSE_ATTEMPTS_RETRY_AFTER,
                            [i64::MAX],
                        )
                        .unwrap(),
                    1
                );
                assert!(fields.windows(5).any(|p| p == [0xbc, 3, 2, 1, 0xbb]));
                assert!(fields
                    .windows(7)
                    .any(|p| p == [0xbe, 5, 0x21, 192, 0, 2, 1]));
                result.extend(hex("b8028300b50103b9020080"));
            }
            0x43 => {
                let bytes = der::next(&mut fields, 0xb6).unwrap().value;
                let (expected, _) = flights.front_mut().unwrap();
                assert!(
                    expected.starts_with(bytes),
                    "unexpected PC3ch client record"
                );
                expected.drain(..bytes.len());
                if expected.is_empty() {
                    incoming.extend(flights.pop_front().unwrap().1);
                }
                result.extend(hex("b70180"));
            }
            0x42 => {
                let length = der::next(&mut fields, 0xb7).unwrap().value[0];
                let bytes = incoming
                    .drain(..incoming.len().min(length.into()))
                    .collect::<Vec<_>>();
                result.extend(der::wrap(0xb6, &bytes));
                result.extend([0xb7, 1, incoming.len().min(255) as u8]);
            }
            0x41 => (),
            _ => panic!("unexpected proactive command {kind:x}"),
        }
        let mut response = vec![0x80, 0x14, 0, 0, result.len() as u8];
        response.extend(result);
        sw = host.transmit(&response);
        if closed {
            assert_eq!(kind, 5);
        }
        closed |= kind == 0x41;
        if closed && sw == [0x90, 0] {
            break;
        }
    }
    assert!(flights.is_empty());
    assert!(
        closed && sw == [0x90, 0],
        "BIP transaction did not complete"
    );
}

#[test]
#[ignore = "requires the VESTA-PROSE-GBA public fixture"]
fn prose_authenticated_pc3ch_matches_report_after_reopen() {
    let package = fixture(true);
    let path = database_with_upp("prose-ctf", &package, None);
    let mut host = open(&path);
    for (i, p) in REPORT.chunks(243).enumerate() {
        assert_eq!(host.transmit(&envelope(p, i == 1)), [0x90, 0]);
    }
    drop(host);
    let mut tp = hex("801000002100000102010c00000000000f2000000001");
    tp.resize(38, 0);
    tp[37] = 8;
    tp[5 + 2] |= 0x80;
    tp[5 + 21] |= 0x10;
    for (transaction, count, capture) in [
        (
            "41",
            1,
            include_str!("../../../vesta-testkit/fixtures/tls-psk/prose-41.hex"),
        ),
        (
            "reject",
            1,
            include_str!("../../../vesta-testkit/fixtures/tls-psk/prose-reject.hex"),
        ),
        (
            "42",
            0,
            include_str!("../../../vesta-testkit/fixtures/tls-psk/prose-42.hex"),
        ),
    ] {
        let flights = replay(capture);
        let mut host = open_ota_terminal(&path, None);
        let mut sw = host.transmit(&tp);
        if transaction == "41" {
            assert_eq!(sw[0], 0x91);
            let refresh = host.transmit(&[0x80, 0x12, 0, 0, sw[1]]);
            let mut inner = der::single(&refresh[..refresh.len() - 2], 0xd0).unwrap();
            let details = der::next(&mut inner, 0x81).unwrap();
            assert_eq!(&details.value[1..], &[1, 1]);
            assert_eq!(der::next(&mut inner, 0x82).unwrap().value, [0x81, 0x82]);
            assert_eq!(
                der::next(&mut inner, 0x92).unwrap().value,
                hex("013f007fff6fd6")
            );
            assert_eq!(
                der::next(&mut inner, 0xaf).unwrap().value,
                hex("a0000000871002ff49ff0589")
            );
            provision_gba(&mut host);
            sw = host.transmit(&hex("801400000c810301010182028281830100"));
        }
        let before = host.card.free_nvm_bytes;
        relay(&mut host, flights, sw);
        let released = if count == 0 { REPORT.len() as u32 } else { 0 };
        assert_eq!(host.card.free_nvm_bytes, before + released);
        let actual: usize = host
            .db
            .query_row(message_records::COUNT_CAT_PROSE_REPORTS_BY_ALL, [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(actual, count);
        // Advance the backoff for the next cold start.
        host.db
            .execute(
                message_records::SET_CAT_PROSE_ATTEMPTS_RETRY_AFTER_BY_ALL,
                [],
            )
            .unwrap();
        if transaction == "reject" {
            assert_eq!(host.transmit(&hex("80f2000c00")), [0x90, 0]);
        }
    }
    std::fs::remove_file(path).unwrap();
}

fn open(path: &Path) -> Host {
    let mut host = open_ota_terminal(path, None);
    let mut tp = vec![0x80, 0x10, 0, 0, 33];
    tp.resize(38, 0);
    tp[37] = 8;
    assert_eq!(host.transmit(&tp), [0x90, 0]);
    host
}

const REPORT: &[u8] = br#"<prose-pc3ch-message xmlns="urn:3GPP:ns:ProSe:PC3ch:2014"><USAGE_INFORMATION_REPORT_LIST><transaction-ID>42</transaction-ID><UE-identity><MCC>001</MCC><MNC>01</MNC><MSIN>0123456063</MSIN></UE-identity><usage-information-report sequence-number="0"/></USAGE_INFORMATION_REPORT_LIST></prose-pc3ch-message>"#;
#[test]
#[ignore = "requires the generated VESTA-PROSE-GBA UPP"]
fn prose_public_envelopes_resume_and_gate_by_service() {
    let report = REPORT;
    let (first, last) = report.split_at(243);
    for enabled in [false, true] {
        let path = database_with_upp("prose-usage", &fixture(enabled), None);
        let mut host = open(&path);
        if enabled {
            let space = host.card.free_nvm_bytes;
            assert_eq!(host.transmit(&envelope(first, false)), [0x90, 0]);
            assert_eq!(host.card.free_nvm_bytes, space - first.len() as u32);
            drop(host);
            host = open(&path);
            assert_eq!(host.card.free_nvm_bytes, space - first.len() as u32);
            assert_eq!(host.transmit(&envelope(last, true)), [0x90, 0]);
            assert_eq!(host.transmit(&envelope(b"invalid", true)), [0x6a, 0x80]);
            assert_eq!(host.card.free_nvm_bytes, space - report.len() as u32);
            let stored: Vec<u8> = host
                .db
                .query_row(
                    message_records::CAT_PROSE_REPORTS_DATA_BY_TRANSACTION_ID,
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(stored, report);

            // A terminal may replay the entire document if it lost the final status.
            assert_eq!(host.transmit(&envelope(first, false)), [0x90, 0]);
            assert_eq!(host.transmit(&envelope(last, true)), [0x90, 0]);
            let second = std::str::from_utf8(report)
                .unwrap()
                .replace("sequence-number=\"0\"", "sequence-number=\"1\"");
            for (part, final_fragment) in [
                (&second.as_bytes()[..243], false),
                (&second.as_bytes()[243..], true),
            ] {
                assert_eq!(host.transmit(&envelope(part, final_fragment)), [0x90, 0]);
            }
            let count: usize = host
                .db
                .query_row(
                    message_records::COUNT_CAT_PROSE_REPORTS_BY_TRANSACTION_ID,
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(count, 2);
        } else {
            assert_eq!(host.transmit(&envelope(first, false)), [0x69, 0x85]);
        }
        drop(host);
        std::fs::remove_file(path).unwrap();
    }
}
