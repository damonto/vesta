use super::*;
use crate::storage::access::card as card_records;

fn stored_context(host: &Host) -> Vec<u8> {
    host.db
        .query_row(card_records::UICC_SUSPENSION_CONTEXT, [], |r| r.get(0))
        .unwrap()
}

fn find_field(mut bytes: &[u8], tag: u16) -> &[u8] {
    loop {
        let field = der::take(&mut bytes).unwrap();
        if field.tag == tag {
            return field.value;
        }
    }
}

#[test]
fn cold_resume_preserves_the_latest_challenge_on_each_open_channel() {
    let path = database("challenges");
    let mut host = open_ota_terminal(&path, None);
    exchange(&mut host, "0070000001", "019000");
    assert_eq!(host.transmit(&hex("0084000020")).len(), 34);
    let basic = host.transmit(&hex("0084000000"));
    let other = host.transmit(&hex("0184000001"));
    assert_eq!(&basic[256..], hex("9000"));
    assert_eq!(&other[1..], hex("9000"));
    let token = suspend(&mut host);
    let original = stored_context(&host);
    let fields = original.strip_prefix(b"UCSN").unwrap();
    assert_eq!(find_field(find_field(fields, 0xa0), 0x8c), &basic[..256]);
    assert_eq!(find_field(find_field(fields, 0xa1), 0x8c), &other[..1]);
    drop(host);

    let mut host = open_ota_terminal(&path, None);
    assert_eq!(host.transmit(&token), hex("9000"));
    let token = suspend(&mut host);
    assert_eq!(stored_context(&host), original);
    // Reject an unknown format before publishing any channel state.
    let mut incompatible = original;
    incompatible[..4].copy_from_slice(b"UCS5");
    host.db
        .execute(card_records::SET_UICC_SUSPENSION_CONTEXT, [incompatible])
        .unwrap();
    drop(host);
    let mut host = open_ota_terminal(&path, None);
    assert_eq!(host.transmit(&token), hex("6a80"));
    exchange(&mut host, "0184000001", "6881");
    assert_eq!(host.transmit(&token), hex("6985"));
    drop(host);
    std::fs::remove_file(path).unwrap();
}

fn answer_launch(host: &mut Host, number: u8, kind: u8, result: &[u8], extra: &[u8]) -> Vec<u8> {
    let fetched = host.transmit(&hex("8012000000"));
    let (command, sw) = fetched.split_at(fetched.len() - 2);
    assert_eq!(sw, hex("9000"));
    let details = [number, kind, 0];
    assert_eq!(
        find_field(der::single(command, 0xd0).unwrap(), 0x81),
        details
    );
    let mut body = der::wrap(0x81, &details);
    body.extend(hex("82028281"));
    body.extend(der::wrap(0x83, result));
    body.extend(extra);
    let mut response = hex("80140000");
    response.push(body.len().try_into().unwrap());
    response.extend(body);
    host.transmit(&response)
}

#[test]
#[ignore = "requires the dual-USIM order from prepare-lab.py"]
fn cold_resume_preserves_published_and_pending_terminal_apps_and_the_last_launch() {
    let path = profile_database("terminal-apps", "VESTA-MIXED-SUPI.der");
    let mut host = open_ota_terminal(&path, None);
    exchange(
        &mut host,
        "00a4040c10a0000000871002ff33ff018900000100",
        "9000",
    );
    let mut profile = hex("8010000011");
    profile.resize(22, 0);
    profile[5 + 11] = 3;
    profile[5 + 12] = 0x20;
    profile[5 + 16] = 8;
    assert_eq!(host.transmit(&profile), hex("9000"));
    exchange(
        &mut host,
        "80c200000fdc0d82028281f1051234040641f000",
        "9000",
    );
    host.card
        .launch_terminal_application(5, 0x1234, &[])
        .unwrap();
    exchange(&mut host, "8076000004000101050a", "6985");
    assert_eq!(
        answer_launch(&mut host, 1, 0x40, &[0], &hex("b8028300b9020002"))[0],
        0x91
    );
    assert_eq!(
        answer_launch(&mut host, 2, 0x41, &[0x3a, 3], &[]),
        hex("9000")
    );
    exchange(&mut host, "8076000004000101050a", "6985");
    host.card.retry_terminal_application_close().unwrap();
    assert_eq!(answer_launch(&mut host, 3, 0x41, &[0], &[]), hex("9000"));
    exchange(&mut host, "80c200000ddc0b82028281f1050035080242", "9000");
    let token = suspend(&mut host);
    drop(host);

    let mut host = open_ota_terminal(&path, None);
    assert_eq!(host.transmit(&token), hex("9000"));
    let [published] = host.card.terminal_applications() else {
        panic!("one published application")
    };
    assert_eq!(
        (published.port, published.name.as_slice()),
        (0x1234, b"A".as_slice())
    );
    assert_eq!(
        host.card.take_terminal_launch_result(),
        Some(vesta_card::TerminalLaunchResult {
            launch: Ok(vec![0]),
            close: Some(Ok(vec![0]))
        })
    );
    assert!(host.card.take_terminal_launch_result().is_none());
    exchange(&mut host, "80c2000008dc0682028281f000", "9000");
    let [published] = host.card.terminal_applications() else {
        panic!("one replacement application")
    };
    assert_eq!(
        (
            published.transport,
            published.port,
            published.application_type,
            published.data_coding_scheme,
            published.name.as_slice()
        ),
        (5, 53, 2, 8, b"B".as_slice())
    );
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the menu order from prepare-lab.py"]
fn resumed_ecat_menus_keep_their_original_device_and_acceptance_state() {
    let path = profile_database("ecat-menus", "VESTA-MENU.der");
    let mut host = open_ota_terminal(&path, None);
    exchange(&mut host, APPLET, "9000");
    let mut terminal = vec![0; 31];
    terminal[4] = 1;
    terminal[30] = 0x80;
    assert_eq!(
        host.transmit(&[hex("801000001f"), terminal].concat()),
        hex("910e")
    );
    exchange(&mut host, "801200000e", "d00c8103010500820281829901199000");
    exchange(&mut host, "801400000c810301050082028281830100", "9000");
    for (name, device, result) in [(0x41, 0x31, 0), (0x42, 0x32, 0x30)] {
        exchange(
            &mut host,
            &format!("80c2000013d611990119820282818d0204{name:02x}8e040800002000"),
            &format!("8f01{device:02x}911e"),
        );
        exchange(
            &mut host,
            "8012000000",
            &format!("d01c8103017200820281{device:02x}81030125808202818285008f0280428f0205419000"),
        );
        exchange(
            &mut host,
            &format!("80140000188103017200820282818301008103012580820282818301{result:02x}"),
            "9000",
        );
    }
    let token = suspend(&mut host);
    let context = stored_context(&host);
    assert!(context.starts_with(b"UCSN"));
    drop(host);

    let mut host = open_ota_terminal(&path, None);
    assert_eq!(host.transmit(&token), hex("9000"));
    exchange(
        &mut host,
        "80c2000010de0e820232819001d38202018190010500",
        "6985",
    );
    exchange(
        &mut host,
        "80c2000010de0e820231819001d38202018190010500",
        "9000",
    );
    exchange(&mut host, "8140000004", "050107059000");
    let token = suspend(&mut host);
    let mut damaged = stored_context(&host);
    let header = hex("8103017200820281318103012580");
    let index = damaged
        .windows(header.len())
        .position(|w| w == header)
        .unwrap();
    damaged[index + 8] = 0x32; // A's requested menu now claims another client.
    host.db
        .execute(card_records::SET_UICC_SUSPENSION_CONTEXT, [damaged])
        .unwrap();
    drop(host);
    let mut host = open_ota_terminal(&path, None);
    assert_eq!(host.transmit(&token), hex("6a80"));
    assert!(host.card.ecat_clients().is_empty());
    assert_eq!(host.transmit(&token), hex("6985"));
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the timer order from prepare-lab.py"]
fn resumed_ecat_timer_routes_expiration_only_to_the_client_that_started_it() {
    let path = profile_database("ecat-timer", "VESTA-TIMER.der");
    let mut host = open_ota_terminal(&path, None);
    exchange(&mut host, APPLET, "9000");
    exchange(&mut host, "8140000001", "019000");
    applet_trace(
        &mut host,
        include_str!("../../../../vesta-testkit/fixtures/javacard/ecat-timer-start.apdus"),
    );
    let token = suspend(&mut host);
    assert!(stored_context(&host).starts_with(b"UCSN"));
    drop(host);
    let mut host = open_ota_terminal(&path, None);
    assert_eq!(host.transmit(&token), hex("9000"));
    applet_trace(
        &mut host,
        include_str!("../../../../vesta-testkit/fixtures/javacard/ecat-timer-expire.apdus"),
    );
    exchange(&mut host, "8143000004", "010123019000");
    drop(host);
    std::fs::remove_file(path).unwrap();
}
