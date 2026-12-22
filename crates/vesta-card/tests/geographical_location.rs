mod common;

use common::card_with_usim;
use vesta_card::{Card, GeographicalLocationResult, Sw};
use vesta_profile::geolocation::{LocationError, LocationReport};

const PARAMETERS: [u8; 6] = [0x81, 0x81, 1, 1, 1, 7];

fn profile_download(card: &mut Card) {
    let mut apdu = [0; 35];
    apdu[..5].copy_from_slice(&[0x80, 0x10, 0, 0, 30]);
    apdu[34] = 0x20;
    assert_eq!(card.transmit(&apdu), [0x90, 0]);
}

fn start(card: &mut Card, result: u8) {
    card.request_geographical_location(PARAMETERS, None, None)
        .unwrap();
    let mut expected = vec![0xd0, 17, 0x81, 3, 1, 0x16, 0, 0x82, 2, 0x81, 0x82, 0xf6, 6];
    expected.extend(PARAMETERS);
    expected.extend([0x90, 0]);
    assert_eq!(card.transmit(&[0x80, 0x12, 0, 0, 0]), expected);
    let mut response = vec![
        0x80, 0x14, 0, 0, 12, 0x81, 3, 1, 0x16, 0, 0x82, 2, 0x82, 0x81, 0x83, 1, result,
    ];
    if result == 0x20 {
        response[4] += 1;
        response[15] += 1;
        response.push(0);
    }
    assert_eq!(card.transmit(&response), [0x90, 0]);
}

fn envelope(card: &mut Card, fields: &[u8]) -> Vec<u8> {
    let mut command = vec![
        0x80,
        0xc2,
        0,
        0,
        6 + fields.len() as u8,
        0xdd,
        4 + fields.len() as u8,
        0x82,
        2,
        0x82,
        0x81,
    ];
    command.extend(fields);
    card.transmit(&command)
}

#[test]
fn request_fetch_report_and_single_consumption() {
    let mut card = card_with_usim(|_, _| {});
    assert_eq!(
        card.request_geographical_location(PARAMETERS, None, None),
        Err(Sw(0x6a81))
    );
    profile_download(&mut card);
    assert_eq!(envelope(&mut card, &[]), [0x69, 0x85]);
    start(&mut card, 0);
    assert_eq!(
        card.request_geographical_location(PARAMETERS, None, None),
        Err(Sw::CONDITIONS)
    );
    assert_eq!(envelope(&mut card, &[0xf7, 2, 7, 0]), [0x6a, 0x80]);
    // The outer lengths are consistent, but an ellipsoid point needs all six coordinate octets.
    assert_eq!(envelope(&mut card, &[0xf7, 3, 1, 0, 0]), [0x6a, 0x80]);
    let nmea = b"$GNGGA,120000,1234.500,S,12345.125,W,1,04,1.0,93.5,M,-11.2,M";
    let mut fields = vec![0xf8, nmea.len() as u8];
    fields.extend(nmea);
    fields.extend([0xf8, 1, 0]); // A second NMEA object cannot replace the first fix.
    assert_eq!(envelope(&mut card, &fields), [0x90, 0]);
    assert_eq!(envelope(&mut card, &fields), [0x69, 0x85]);
    let result = card.take_geographical_location_result().unwrap();
    let info = result.information().unwrap();
    assert_eq!(info.latitude().unwrap().to_be_bytes(), [0x80, 12, 34, 30]);
    assert_eq!(info.longitude().unwrap().to_be_bytes(), [0x80, 123, 45, 7]);
    assert_eq!(info.altitude(), Ok(82));
    assert_eq!(info.response_buffer(), nmea);
    assert!(card.take_geographical_location_result().is_none());
    start(&mut card, 0);
    assert_eq!(envelope(&mut card, &[]), [0x90, 0]);
    assert_eq!(
        card.take_geographical_location_result(),
        Some(GeographicalLocationResult::NoFix)
    );
    start(&mut card, 0x20);
    assert_eq!(
        card.take_geographical_location_result()
            .unwrap()
            .information()
            .unwrap_err(),
        LocationError::FunctionDisabled
    );
    start(&mut card, 0);
    card.reset_port();
    assert_eq!(envelope(&mut card, &[]), [0x69, 0x85]);
}

#[test]
fn gad_altitude_velocity_and_signed_polygon_centroid() {
    let gad = [
        9, 0x80, 0xc0, 0, 0, 0xc0, 0, 0, 0x80, 12, 7, 0x33, 1, 2, 3, 4, 5, 6,
    ];
    let info = LocationReport::from_gad(&gad).unwrap();
    assert_eq!(info.latitude().unwrap().to_be_bytes(), [0x80, 45, 0, 0]);
    assert_eq!(info.longitude().unwrap().to_be_bytes(), [0x80, 90, 0, 0]);
    assert_eq!(info.altitude(), Ok(-12));
    for (field, expected) in [
        [0x31, 1, 2, 3],
        [0x36, 0, 0, 4],
        [0x38, 0, 0, 5],
        [0x3c, 0, 0, 6],
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(info.velocity(field as u8).unwrap().to_be_bytes(), expected);
    }
    let polygon = [
        19, 0x53, 0x40, 0, 0, 0x40, 0, 0, 0xc0, 0, 0, 0xc0, 0, 0, 0x40, 0, 0, 0xc0, 0, 0, 0,
    ];
    let info = LocationReport::from_gad(&polygon).unwrap();
    assert_eq!(info.latitude().unwrap().to_be_bytes(), [0, 15, 0, 0]);
    assert_eq!(info.longitude().unwrap().to_be_bytes(), [0x80, 30, 0, 0]);
}

#[test]
fn first_supported_sentence_preserves_terminator_and_raw_speed() {
    let rmc = b"$GPRMC,120000,A,1234,N,12345,E,10.0,270.0\r\n";
    let data = [
        b"$GNZDA,120000\r\n".as_slice(),
        rmc,
        b"$GNGLL,0000,N,00000,E\r\n",
    ]
    .concat();
    let info = LocationReport::from_nmea(&data).unwrap();
    assert_eq!(info.response_buffer(), rmc);
    assert_eq!(info.velocity(0).unwrap().to_be_bytes(), [0x81, 14, 0, 18]);
    assert_eq!(info.velocity(1), Err(LocationError::UnableToProcessCommand));
    assert_eq!(info.velocity(4), Err(LocationError::IncorrectParameters));
    assert_eq!(
        LocationReport::no_fix().latitude(),
        Err(LocationError::IncorrectInformation)
    );
}

#[test]
fn converted_geo_applet_receives_its_report() {
    let mut card = common::card_with_usim_elements(
        include_bytes!("../../vesta-testkit/fixtures/javacard/geographical-location.der"),
        |_, _| {},
    );
    let select = [0, 0xa4, 4, 12, 7, 0xf0, 0x56, 0x45, 0x53, 0xe5, 1, 1];
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert_eq!(card.transmit(&[0x80, 0x40, 0, 0]), [0x90, 0]);
    assert_eq!(card.transmit(&[0x80, 0x10, 0, 0, 1, 0]), [0x90, 0]);
    assert_eq!(
        card.transmit(&[0x80, 0x41, 0, 0, 6]),
        [0, 3, 0, 3, 0, 0, 0x90, 0]
    );
    assert_eq!(card.transmit(&[0x80, 0x40, 0, 0]), [0x90, 0]);
    let mut tp = [0; 35];
    tp[..5].copy_from_slice(&[0x80, 0x10, 0, 0, 30]);
    tp[34] = 0x20;
    assert_eq!(card.transmit(&tp), [0x91, 19]);
    assert_eq!(
        card.transmit(&[0x80, 0x12, 0, 0, 19]),
        [
            0xd0, 17, 0x81, 3, 1, 0x16, 0, 0x82, 2, 0x81, 0x82, 0xf6, 6, 0x81, 0x81, 1, 1, 1, 7,
            0x90, 0
        ]
    );
    assert_eq!(
        card.transmit(&[
            0x80, 0x14, 0, 0, 12, 0x81, 3, 1, 0x16, 0, 0x82, 2, 0x82, 0x81, 0x83, 1, 0
        ]),
        [0x90, 0]
    );
    let gad = [9, 0x80, 0xc0, 0, 0, 0xc0, 0, 0, 0x80, 12, 4, 1, 1, 2, 3];
    let mut fields = vec![0xf7, gad.len() as u8];
    fields.extend(gad);
    assert_eq!(envelope(&mut card, &fields), [0x90, 0]);
    assert_eq!(envelope(&mut card, &fields), [0x69, 0x85]);
    assert_eq!(
        card.transmit(&[0x80, 0x41, 0, 0, 6]),
        [1, 4, 0, 0, 0, 15, 0x90, 0]
    );
    let mut expected = vec![
        0x80, 45, 0, 0, 0x80, 90, 0, 0, 0xff, 0xff, 0xff, 0xf4, 1, 1, 2, 3,
    ];
    expected.extend(gad);
    expected.extend([0x90, 0]);
    assert_eq!(card.transmit(&[0x80, 0x42, 0, 0, 31]), expected);
}

#[test]
fn converted_geo_applet_observes_terminal_failures_and_pending_request() {
    let mut card = common::card_with_usim_elements(
        include_bytes!("../../vesta-testkit/fixtures/javacard/geographical-location.der"),
        |_, _| {},
    );
    assert_eq!(
        card.transmit(&[0, 0xa4, 4, 12, 7, 0xf0, 0x56, 0x45, 0x53, 0xe5, 1, 1]),
        [0x90, 0]
    );
    let request = |card: &mut Card, capable: bool| {
        assert_eq!(card.transmit(&[0x80, 0x40, 0, 0]), [0x90, 0]);
        let mut tp = [0; 35];
        tp[..5].copy_from_slice(&[0x80, 0x10, 0, 0, 30]);
        if capable {
            tp[34] = 0x20;
        }
        card.transmit(&tp)
    };
    let result = |card: &mut Card| card.transmit(&[0x80, 0x41, 0, 0, 6]);
    let complete = |card: &mut Card, code: u8| {
        let cmd = card.transmit(&[0x80, 0x12, 0, 0, 19]);
        assert_eq!(cmd[5], 0x16);
        let mut response = vec![
            0x80, 0x14, 0, 0, 12, 0x81, 3, cmd[4], 0x16, 0, 0x82, 2, 0x82, 0x81, 0x83, 1, code,
        ];
        if code == 0x20 {
            response[4] += 1;
            response[15] += 1;
            response.push(0);
        }
        assert_eq!(card.transmit(&response), [0x90, 0]);
    };
    assert_eq!(request(&mut card, false), [0x90, 0]);
    assert_eq!(result(&mut card), [0, 3, 0, 3, 0, 0, 0x90, 0]);
    for (code, reason) in [(0x30, 3), (0x20, 2)] {
        assert_eq!(request(&mut card, true), [0x91, 19]);
        complete(&mut card, code);
        assert_eq!(result(&mut card), [0, 3, 0, reason, 0, 0, 0x90, 0]);
        assert_eq!(envelope(&mut card, &[]), [0x69, 0x85]);
    }
    assert_eq!(request(&mut card, true), [0x91, 19]);
    complete(&mut card, 0);
    assert_eq!(result(&mut card), [0, 2, 0, 0, 0, 0, 0x90, 0]);
    assert_eq!(request(&mut card, true), [0x90, 0]);
    assert_eq!(result(&mut card), [0, 3, 0, 6, 0, 0, 0x90, 0]);
    assert_eq!(envelope(&mut card, &[]), [0x90, 0]);
    assert_eq!(result(&mut card), [1, 4, 0, 5, 0, 0, 0x90, 0]);

    // Locking the applet after a successful request prevents the pending callback.
    assert_eq!(request(&mut card, true), [0x91, 19]);
    complete(&mut card, 0);
    let owner = |card: &Card, locked| {
        let owner = card
            .active_profile()
            .unwrap()
            .image
            .applets
            .iter()
            .find(|app| app.aid() == [0xf0, 0x56, 0x45, 0x53, 0xe5, 1, 1])
            .unwrap();
        assert!(owner.set_locked(locked));
    };
    owner(&card, true);
    assert_eq!(envelope(&mut card, &[]), [0x90, 0]);
    owner(&card, false);
    assert_eq!(result(&mut card), [1, 2, 0, 0, 0, 0, 0x90, 0]);
}

#[test]
fn shareable_listener_waits_for_owner_and_resumes_with_its_temporary_report() {
    let elements = [
        include_bytes!("../../vesta-testkit/fixtures/javacard/geographical-location.der")
            .as_slice(),
        include_bytes!("../../vesta-testkit/fixtures/javacard/geographical-location-client.der"),
    ]
    .concat();
    let mut card = common::card_with_usim_elements(&elements, |_, _| {});
    let select = |card: &mut Card, package: u8| {
        assert_eq!(
            card.transmit(&[0, 0xa4, 4, 0x0c, 7, 0xf0, 0x56, 0x45, 0x53, package, 1, 1]),
            [0x90, 0]
        );
    };
    let terminal_response = |card: &mut Card, kind: u8, length: u8| {
        let command = card.transmit(&[0x80, 0x12, 0, 0, length]);
        assert_eq!((command[0], command[5]), (0xd0, kind));
        assert_eq!(&command[command.len() - 2..], [0x90, 0]);
        card.transmit(&[
            0x80, 0x14, 0, 0, 12, 0x81, 3, command[4], kind, 0, 0x82, 2, 0x82, 0x81, 0x83, 1, 0,
        ])
    };
    let mut profile = [0; 35];
    profile[..5].copy_from_slice(&[0x80, 0x10, 0, 0, 30]);
    profile[34] = 0x20;
    select(&mut card, 0xe6);
    assert_eq!(
        card.transmit(&[0x80, 0x40, 0, 0, 7, 0xf0, 0x56, 0x45, 0x53, 0xe5, 1, 1]),
        [0x90, 0]
    );
    assert_eq!(card.transmit(&profile), [0x91, 19]);
    assert_eq!(terminal_response(&mut card, 0x16, 19), [0x90, 0]);

    select(&mut card, 0xe5);
    assert_eq!(card.transmit(&[0x80, 0x43, 0, 0]), [0x90, 0]);
    assert_eq!(card.transmit(&[0x80, 0x44, 0, 0]), [0x90, 0]);
    assert_eq!(card.transmit(&profile), [0x91, 11]);
    let gad = [
        0xf7, 15, 9, 0x80, 0xc0, 0, 0, 0xc0, 0, 0, 0x80, 12, 4, 1, 1, 2, 3,
    ];
    assert_eq!(envelope(&mut card, &gad), [0x93, 0]);
    assert_eq!(terminal_response(&mut card, 2, 11), [0x90, 0]);
    assert_eq!(envelope(&mut card, &gad), [0x91, 11]);
    assert_eq!(terminal_response(&mut card, 2, 11), [0x90, 0]);
    assert_eq!(
        card.transmit(&[0x80, 0x41, 0, 0, 6]),
        [1, 7, 0, 0, 0, 15, 0x90, 0]
    );
    let result = card.transmit(&[0x80, 0x42, 0, 0, 31]);
    assert_eq!(
        &result[..16],
        &[0x80, 45, 0, 0, 0x80, 90, 0, 0, 0xff, 0xff, 0xff, 0xf4, 1, 1, 2, 3]
    );
    assert_eq!(&result[16..31], &gad[2..]);
    assert_eq!(&result[31..], [0x90, 0]);
    assert_eq!(envelope(&mut card, &gad), [0x69, 0x85]);
}
