use super::*;
use crate::input::parse_hex_octets;

const FLIGHTS: [&str; 3] = [
    include_str!("../../../../vesta-testkit/fixtures/tls-psk/cbc.hex"),
    include_str!("../../../../vesta-testkit/fixtures/tls-psk/gcm.hex"),
    include_str!("../../../../vesta-testkit/fixtures/tls-psk/ccm.hex"),
];

fn fixed_client(key: u8) -> Transport {
    let mut client = Transport::new(b"test", &[key; 32], 12).unwrap();
    client.session.random = [0x75; 32];
    client
        .session
        .client_hello(&client.config, Some(StaticSecret::from([0x64; 32])))
        .unwrap();
    client.sent(client.output().len());
    client
}

#[test]
fn scp81_advertises_only_the_configured_versions_and_suites() {
    for (mask, suites, versions) in [
        (0x04, &[0x00, 0xae][..], None),
        (0x08, &[0x13, 0x01, 0x13, 0x04], Some(&[2, 3, 4][..])),
        (
            0x0c,
            &[0x13, 0x01, 0x13, 0x04, 0x00, 0xae],
            Some(&[4, 3, 4, 3, 3]),
        ),
    ] {
        let mut client = Transport::new(b"test", &[0x42; 32], mask).unwrap();
        assert_eq!(client.handshake(), Ok(false));
        let mut record = client.output();
        assert_eq!(wire::byte(&mut record), Ok(22));
        assert_eq!(wire::word(&mut record), Ok(0x0303));
        let mut hello = wire::vector16(&mut record).unwrap();
        assert!(record.is_empty());
        assert_eq!(wire::byte(&mut hello), Ok(1));
        wire::take(&mut hello, 3).unwrap();
        assert_eq!(wire::word(&mut hello), Ok(0x0303));
        wire::take(&mut hello, 32).unwrap();
        assert!(wire::vector8(&mut hello).unwrap().is_empty());
        assert_eq!(wire::vector16(&mut hello), Ok(suites));
        assert_eq!(wire::vector8(&mut hello).unwrap(), [0]);
        assert_eq!(wire::extensions(hello).unwrap().get(&43).copied(), versions);
    }
    for mask in [0, 1, 2, 0x0d, 0xff] {
        assert!(matches!(
            Transport::new(b"test", &[0x42; 32], mask),
            Err(Sw(0x6a81))
        ));
    }
}

#[test]
fn authenticates_the_peer_before_releasing_application_data() {
    for capture in FLIGHTS {
        let mut flights: Vec<_> = capture
            .lines()
            .map(|line| parse_hex_octets(line).unwrap())
            .collect();
        let response = flights.pop().unwrap();
        let mut client = fixed_client(0x42);
        let mut rejected = fixed_client(0x51);
        for (index, flight) in flights.iter().enumerate() {
            for (offset, byte) in flight.iter().enumerate() {
                client.input(std::slice::from_ref(byte));
                let complete = index + 1 == flights.len() && offset + 1 == flight.len();
                assert_eq!(client.handshake(), Ok(complete));
            }
            client.sent(client.output().len());
            rejected.input(flight);
        }
        assert!(rejected.handshake().is_err());
        assert!(rejected.write(b"authenticated request").is_err());
        assert!(rejected.output().is_empty());
        client.write(b"authenticated request").unwrap();
        assert_eq!(client.output()[0], 23);
        let mut buffer = [0; 64];
        for chunk in response[..response.len() - 1].chunks(7) {
            client.input(chunk);
            assert_eq!(client.read(&mut buffer), Ok(None));
        }
        client.input(response.last_chunk::<1>().unwrap());
        let count = client.read(&mut buffer).unwrap().unwrap();
        assert_eq!(&buffer[..count], b"authenticated response");
        client.input(&response);
        assert!(client.read(&mut buffer).is_err());
        client.reconnect().unwrap();
        assert!(client.output().is_empty());
        assert_eq!(client.handshake(), Ok(false));
        assert_ne!(client.session.random, [0x75; 32]);
    }
}

#[test]
fn rejects_application_data_and_certificate_handshakes_before_peer_finished() {
    for record in [
        &b"\x17\x03\x03\x00\x04data"[..],
        &b"\x16\x03\x03\x00\x04\x0b\x00\x00\x00"[..],
        &b"\x16\x03\x03\xff\xff"[..],
    ] {
        let mut client = fixed_client(0x42);
        client.input(record);
        assert_eq!(client.handshake(), Err(INVALID));
        assert_eq!(client.read(&mut [0; 64]), Err(INVALID));
    }
}

#[test]
fn authenticates_cbc_records_in_both_mac_modes() {
    for etm in [true, false] {
        let keys = tls12::Keys::Cbc {
            key: Zeroizing::new([0x42; 16]),
            auth: Zeroizing::new([0x51; 32]),
            etm,
        };
        for len in [0, 1, 15, 16, 17, 256] {
            let data = vec![0x37; len];
            let mut protected = keys.seal(1, 23, &data).unwrap();
            assert_eq!(keys.open(1, 23, &protected), Ok(data));
            protected[0] ^= 1;
            assert!(keys.open(1, 23, &protected).is_err());
        }
    }
}
