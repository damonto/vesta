//! Wire-level interoperability checks for the Vesta simulator.
use vesta_card::{ApduTransport, Card, ATR, ISDR};
use vesta_ccid::{Protocol, Reader, VoltageSupport};

struct Slot(Card);
impl vesta_ccid::ReaderCard for Slot {
    fn voltage_support(&self) -> VoltageSupport {
        const { VoltageSupport::from_bits(vesta_card::VOLTAGE_CLASSES).unwrap() }
    }
    fn power_on(&mut self) -> Vec<u8> {
        self.0.power_on()
    }
    fn power_off(&mut self) {
        self.0.power_off()
    }
    fn set_protocol(&mut self, protocol: Protocol) {
        self.0.set_transport(match protocol {
            Protocol::T0 => ApduTransport::T0,
            Protocol::T1 { ifsc, ifsd, nad } => ApduTransport::T1 { ifsc, ifsd, nad },
        });
    }
    fn transmit(&mut self, cmd: &[u8]) -> Vec<u8> {
        self.0.transmit(cmd)
    }
}

fn ccid_exchange(
    reader: &mut Reader<Slot>,
    op: u8,
    seq: u8,
    param: u8,
    data: &[u8],
    expected: [u8; 2],
) -> Vec<u8> {
    let mut frame = vec![op];
    frame.extend(u32::try_from(data.len()).unwrap().to_le_bytes());
    frame.extend([0, seq, param, 0, 0]);
    frame.extend(data);
    let reply = reader.exchange(&frame).unwrap();
    let length = u32::from_le_bytes(reply[1..5].try_into().unwrap());
    assert_eq!(length as usize, reply.len() - 10);
    assert_eq!(reply[0], expected[0]);
    assert_eq!(&reply[5..10], &[0, seq, 0, 0, expected[1]]);
    reply[10..].to_vec()
}

#[test]
fn ccid_can_read_card_identity_after_reset() {
    let eid = vesta_card::Eid::EXAMPLE;
    let mut reader = Reader::new(Slot(Card::new(eid)));
    // The integrated reader rejects 5 V before resetting the card. A host can
    // then explicitly select the highest advertised voltage (3 V) and read the EID.
    let power_on_5v = [0x62, 0, 0, 0, 0, 0, 0, 1, 0, 0];
    assert_eq!(
        reader.exchange(&power_on_5v).unwrap(),
        [0x80, 0, 0, 0, 0, 0, 0, 0x41, 7, 0]
    );
    assert_eq!(ccid_exchange(&mut reader, 0x62, 1, 2, &[], [0x80, 0]), ATR);
    let mut exchange =
        |op, seq, data: &[u8]| ccid_exchange(&mut reader, op, seq, 0, data, [0x80, 0]);
    assert_eq!(
        exchange(0x6f, 2, &[0x80, 0xaa, 0, 0, 5, 0xa9, 3, 0x83, 1, 7]),
        [0x90, 0]
    );
    let mut select = vec![0, 0xa4, 4, 12, 16];
    select.extend(ISDR);
    assert_eq!(exchange(0x6f, 3, &select), [0x90, 0]);
    let response = exchange(
        0x6f,
        4,
        &[0x80, 0xe2, 0x91, 0, 6, 0xbf, 0x3e, 3, 0x5c, 1, 0x5a, 0],
    );
    let mut expected = vec![0xbf, 0x3e, 18, 0x5a, 16];
    expected.extend(eid.into_bytes());
    expected.extend([0x90, 0]);
    assert_eq!(response, expected);
}

#[test]
fn empty_card_serves_omapi_rules_over_t0_and_t1() {
    let policy = include_bytes!("../fixtures/ara-omapi-policy.ber");
    for (protocol, parameters) in [
        (0, &[0x96, 0, 0, 10, 3][..]),
        (1, &[0x96, 0x10, 0, 0x45, 3, 32, 0][..]),
    ] {
        let mut card = Card::new(vesta_card::Eid::EXAMPLE);
        let rules = vesta_card::CardAraPolicy::parse(&policy[3..], [0x42; 8]).unwrap();
        card.set_card_ara(Some(rules));
        let mut reader = Reader::new(Slot(card));
        assert_eq!(ccid_exchange(&mut reader, 0x62, 1, 0, &[], [0x80, 0]), ATR);
        assert_eq!(
            ccid_exchange(&mut reader, 0x61, 2, protocol, parameters, [0x82, protocol]),
            parameters
        );
        let mut exchange =
            |seq, data: &[u8]| ccid_exchange(&mut reader, 0x6f, seq, 0, data, [0x80, 0]);
        assert_eq!(exchange(3, &[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
        let mut select = vec![1, 0xa4, 4, 0x0c, 9];
        select.extend(vesta_card::ARA_M_AID);
        assert_eq!(exchange(4, &select), [0x90, 0]);
        for (index, page) in policy.chunks(12).enumerate() {
            let tag = if index == 0 { 0x40 } else { 0x60 };
            let seq = 5 + u8::try_from(index).unwrap();
            assert_eq!(
                exchange(seq, &[0x81, 0xca, 0xff, tag, 12]),
                [page, &[0x90, 0]].concat()
            );
        }
    }
}

#[test]
fn usim_status_after_ccid_speed_negotiation() {
    let order = include_bytes!("../fixtures/tca/iot-5gs.der");
    for (protocol, parameters) in [
        (0, &[0x96, 0, 0, 10, 3][..]),
        (1, &[0x96, 0x10, 0, 0x45, 3, 32, 0][..]),
    ] {
        let image = vesta_profile::interpret_with_entropy(
            order,
            ApduTransport::T0,
            |bytes| {
                bytes.fill(0x37);
                Ok(())
            },
            |_| {},
        )
        .unwrap();
        let aid = image
            .application_aids()
            .find(|a| vesta_profile::is_usim_aid(a))
            .unwrap()
            .to_vec();
        let mut card = Card::new(vesta_card::Eid::EXAMPLE);
        card.add_profile(vesta_card::CardProfile {
            details: Default::default(),
            image: image.into(),
            isdp_aid: vesta_card::FIRST_ISDP_AID.to_vec(),
            class: 0,
            name: Some("IoT".into()),
            provider: Some(String::new()),
            nickname: String::new(),
            enabled: true,
        })
        .unwrap();
        let mut reader = Reader::new(Slot(card));
        let mut seq = 0;
        let mut exchange = |op, param, data: &[u8], reply_type| {
            seq += 1;
            ccid_exchange(&mut reader, op, seq, param, data, [reply_type, param])
        };
        assert_eq!(exchange(0x62, 0, &[], 0x80), ATR);
        let mut parameters = parameters.to_vec();
        for (fi_di, rate) in [(0x96, 250_000u32), (0x97, 500_000)] {
            parameters[0] = fi_di;
            assert_eq!(exchange(0x61, protocol, &parameters, 0x82), parameters);
            let speed = exchange(0x73, 0, &[0; 8], 0x84);
            assert_eq!(speed[..4], 4_000u32.to_le_bytes());
            assert_eq!(speed[4..], rate.to_le_bytes());
            let mut select = vec![0, 0xa4, 4, 0x0c, u8::try_from(aid.len()).unwrap()];
            select.extend(&aid);
            assert_eq!(exchange(0x6f, 0, &select, 0x80), [0x90, 0]);
            // TS 31.122 §8.2.1.4 requests STATUS with P2=00.
            let status = [0x80, 0xf2, 0, 0, 0];
            let mut reply = exchange(0x6f, 0, &status, 0x80);
            if let [0x6c, length] = reply[..] {
                let mut corrected = status;
                corrected[4] = length;
                reply = exchange(0x6f, 0, &corrected, 0x80);
            }
            assert_eq!(reply[0], 0x62);
            assert!(reply.ends_with(&[0x90, 0]));
        }
    }
}
