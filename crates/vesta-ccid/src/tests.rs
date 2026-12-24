use super::*;
#[derive(Default)]
struct TestCard {
    abandoned: usize,
    powered: bool,
    resets: Vec<(Voltage, bool)>, // supply and whether this was a warm reset
    negotiated: Vec<Protocol>,
    atr: Option<Vec<u8>>,
    reset_sequence: std::collections::VecDeque<Vec<u8>>,
}
impl ReaderCard for TestCard {
    fn response_abandoned(&mut self) {
        self.abandoned += 1;
    }
    fn power_on(&mut self) -> Vec<u8> {
        self.powered = true;
        self.reset_sequence
            .pop_front()
            .or_else(|| self.atr.clone())
            .unwrap_or_else(|| vec![0x3b, 0x80, 0x80, 1, 1])
    }
    fn power_on_at(&mut self, voltage: Voltage) -> Vec<u8> {
        self.resets.push((voltage, self.powered));
        self.power_on()
    }
    fn power_off(&mut self) {
        self.powered = false;
    }
    fn set_protocol(&mut self, protocol: Protocol) {
        assert!(self.powered);
        self.negotiated.push(protocol);
    }
    fn transmit(&mut self, apdu: &[u8]) -> Vec<u8> {
        assert!(self.powered);
        [apdu, &[0x90, 0]].concat()
    }
}
fn message(kind: u8, slot: u8, seq: u8, data: &[u8]) -> Vec<u8> {
    let mut m = vec![kind];
    m.extend_from_slice(&(data.len() as u32).to_le_bytes());
    m.extend_from_slice(&[slot, seq, 0, 0, 0]);
    m.extend_from_slice(data);
    m
}

#[test]
fn only_t0_case_two_retries_a_corrected_length() {
    struct LengthCard;
    impl ReaderCard for LengthCard {
        fn power_on(&mut self) -> Vec<u8> {
            vec![0x3b, 0x80, 0x80, 1, 1] // T=0 default, T=1 offered
        }
        fn power_off(&mut self) {}
        fn transmit(&mut self, command: &[u8]) -> Vec<u8> {
            if command == [3, 0xb0, 0x80, 1, 2] {
                vec![0xfe, 0xed, 0x90, 0]
            } else {
                vec![0x6c, 2]
            }
        }
    }
    let mut reader = Reader::new(LengthCard);
    assert_eq!(reader.exchange(&message(0x62, 0, 0, &[])).unwrap()[7], 0);
    let read = message(0x6f, 0, 1, &[3, 0xb0, 0x80, 1, 0]);
    assert_eq!(
        &reader.exchange(&read).unwrap()[10..],
        &[0xfe, 0xed, 0x90, 0]
    );
    let write = message(0x6f, 0, 2, &[3, 0xb0, 0x80, 1, 1, 9]);
    assert_eq!(&reader.exchange(&write).unwrap()[10..], &[0x6c, 2]);
    let parameters = reader.activation.as_ref().unwrap().parameters(1);
    let mut set = message(0x61, 0, 3, parameters);
    set[7] = 1;
    assert_eq!(reader.exchange(&set).unwrap()[7], 0);
    assert_eq!(&reader.exchange(&read).unwrap()[10..], &[0x6c, 2]);
}

#[test]
fn negotiated_baud_rate_tracks_parameters_and_resets() {
    let mut reader = Reader::new(TestCard {
        // T=0 and T=1, with 512/16 offered in TA1.
        atr: Some(vec![0x3b, 0x90, 0x95, 0x80, 1, 0x84]),
        ..TestCard::default()
    });
    let get_rate = |r: &mut Reader<TestCard>| {
        let answer = r.exchange(&message(0x73, 0, 0, &[0; 8])).unwrap();
        assert_eq!(answer[7] & 0x40, 0);
        assert_eq!(answer[10..14], 4000u32.to_le_bytes());
        u32::from_le_bytes(answer[14..18].try_into().unwrap())
    };
    assert_eq!(reader.exchange(&message(0x62, 0, 0, &[])).unwrap()[7], 0);
    assert_eq!(get_rate(&mut reader), 10_753);
    for proto in [0, 1] {
        let params = reader.activation.as_ref().unwrap().parameters(proto);
        let mut set = message(0x61, 0, 1, params);
        set[7] = proto;
        for (factors, rate) in [(0x94, 62_500), (0x95, 125_000)] {
            set[10] = factors;
            assert_eq!(reader.exchange(&set).unwrap()[7], 0);
            assert_eq!(get_rate(&mut reader), rate);
        }
        set[10] = 0x96;
        assert_eq!(reader.exchange(&set).unwrap()[7..9], [0x40, 10]);
        assert_eq!(get_rate(&mut reader), 125_000);
        reader.exchange(&message(0x6d, 0, 2, &[])).unwrap();
        assert_eq!(get_rate(&mut reader), 10_753);
    }
}

#[test]
fn slot_lifecycle_and_sequence() {
    let mut r = Reader::new(TestCard::default());
    let mut send = |msg: Vec<u8>| r.exchange(&msg).unwrap();
    assert_eq!(send(message(0x65, 0, 1, &[]))[5..10], [0, 1, 1, 0, 1]);
    assert_eq!(
        send(message(0x6f, 0, 2, &[0, 0xa4, 0, 0]))[7..9],
        [0x41, 0xfe]
    );
    for seq in [3, 4] {
        assert_eq!(
            send(message(0x62, 0, seq, &[]))[6..],
            [seq, 0, 0, 0, 0x3b, 0x80, 0x80, 1, 1]
        );
    }
    assert_eq!(
        send(message(0x6f, 0, 5, &[1, 2, 3, 4, 5]))[10..],
        [1, 2, 3, 4, 5, 0x90, 0]
    );
    assert_eq!(send(message(0x63, 0, 6, &[]))[7], 1);
    // This card has no class indication, so it requires class A.
    assert_eq!(
        r.card.resets,
        [
            (Voltage::ClassC, false),
            (Voltage::ClassA, false),
            (Voltage::ClassA, true)
        ]
    );
    assert!(!r.card.powered);
}

#[test]
fn negotiates_and_resets_protocol_parameters() {
    let mut reader = Reader::new(TestCard::default());
    reader.exchange(&message(0x62, 0, 0, &[])).unwrap();
    let initial = reader.exchange(&message(0x6c, 0, 1, &[])).unwrap();
    assert_eq!(initial[9], 0); // test card offers T=0 first
    let settings = [0x11, 2, 1, 12, 0]; // TS still determines convention
    let updated = reader.exchange(&message(0x61, 0, 2, &settings)).unwrap();
    assert_eq!(updated[7..10], [0, 0, 0]);
    assert_eq!(&updated[10..], &[0x11, 0, 1, 12, 0]);
    let current = reader.exchange(&message(0x6c, 0, 3, &[])).unwrap();
    assert_eq!(updated[7..], current[7..]);
    let reset = reader.exchange(&message(0x6d, 0, 4, &[])).unwrap();
    assert_eq!(reset[7..], initial[7..]);
    let t1 = |ifsc| Protocol::T1 {
        ifsc,
        ifsd: 254,
        nad: 0,
    };
    let mut set = message(0x61, 0, 5, &[0x11, 0x10, 0, 0x4d, 0, 64, 0]);
    set[7] = 1;
    assert_eq!(reader.exchange(&set).unwrap()[7..10], [0, 0, 1]);
    set[16] = 1; // nonzero NAD is unsupported
    assert_eq!(reader.exchange(&set).unwrap()[7..10], [0x40, 16, 1]);
    assert_eq!(
        reader.exchange(&message(0x6c, 0, 6, &[])).unwrap()[15..],
        [64, 0]
    );
    reader.exchange(&message(0x62, 0, 7, &[])).unwrap();
    assert_eq!(
        reader.card.negotiated,
        [
            Protocol::T0,
            Protocol::T0,
            Protocol::T0,
            t1(64),
            Protocol::T0
        ]
    );
}

#[test]
fn power_on_recovers_from_corrupted_atrs_before_announcing_activation() {
    let mut reader = Reader::new(TestCard {
        reset_sequence: [vec![0x3b, 0x80], vec![0x3b, 0x80, 1, 0], vec![0, 0]].into(),
        atr: Some(vec![0x3b, 0]),
        ..TestCard::default()
    });
    let mut power_on = message(0x62, 0, 1, &[]);
    power_on[7] = Voltage::ClassA as u8;
    assert_eq!(reader.exchange(&power_on).unwrap()[7..], [0, 0, 0, 0x3b, 0]);
    assert_eq!(
        reader.card.resets,
        [
            (Voltage::ClassA, false),
            (Voltage::ClassA, true),
            (Voltage::ClassA, true),
            (Voltage::ClassA, true)
        ]
    );
    assert_eq!(reader.card.negotiated, [Protocol::T0]);

    for (atr, attempts, error) in [
        (vec![0x3b, 0x80], 4, 0xfe),          // incomplete on every attempt
        (vec![], 1, 0xfe),                    // no ATR
        (vec![0x3b, 0x80, 2, 0x82], 1, 0xf6), // unsupported protocol
    ] {
        let previous = reader.card.resets.len();
        reader.card.atr = Some(atr);
        assert_eq!(reader.exchange(&power_on).unwrap()[7..], [0x41, error, 0]);
        assert_eq!(reader.card.resets.len() - previous, attempts);
        assert!(!reader.card.powered);
    }
}

#[test]
fn unsupported_specific_mode_retries_once_if_the_card_can_change_mode() {
    let mut power = message(0x62, 0, 1, &[]);
    power[7] = Voltage::ClassA as u8;
    // TA1 offers a rate unavailable on this reader. TA2 selects T=0.
    let atr = |ta2| vec![0x3b, 0x90, 0x92, 0x10, ta2];
    let mut reader = Reader::new(TestCard {
        reset_sequence: [atr(0), vec![0x3b, 0]].into(),
        ..TestCard::default()
    });
    assert_eq!(reader.exchange(&power).unwrap()[10..], [0x3b, 0]);
    assert_eq!(
        reader.card.resets,
        [(Voltage::ClassA, false), (Voltage::ClassA, true)]
    );

    for (ta2, attempts) in [(0, 2), (0x80, 1)] {
        reader.disconnect();
        reader.card.atr = Some(atr(ta2));
        reader.card.resets.clear();
        assert_eq!(reader.exchange(&power).unwrap()[7..], [0x41, 0xf6, 0]);
        assert_eq!(reader.card.resets.len(), attempts);
        assert!(!reader.card.powered);
    }
}

#[test]
fn activation_retries_corrupted_t1_parameters_before_rejecting_their_values() {
    // T=1, TB3=40 (BWI=4), TCK=60. A corrupt high bit gives a
    // reserved BWI. Only a valid TCK makes this a protocol error.
    let valid = [0x3b, 0x80, 0x81, 0x21, 0x40, 0x60];
    let mut corrupt = valid;
    corrupt[4] = 0xc0;
    let mut reader = Reader::new(TestCard {
        reset_sequence: [corrupt.to_vec(), valid.to_vec()].into(),
        ..TestCard::default()
    });
    let mut power = message(0x62, 0, 1, &[]);
    power[7] = Voltage::ClassA as u8;
    assert_eq!(reader.exchange(&power).unwrap()[10..], valid);
    assert_eq!(
        reader.card.resets,
        [(Voltage::ClassA, false), (Voltage::ClassA, true)]
    );

    corrupt[5] ^= 0x80;
    reader.card.atr = Some(corrupt.to_vec());
    assert_eq!(reader.exchange(&power).unwrap()[7..], [0x41, 0xf6, 0]);
    assert_eq!(reader.card.resets.len(), 3);
    assert!(!reader.card.powered);
}

#[test]
fn activation_uses_atr_parameters_and_a_failed_warm_reset_powers_off() {
    // T=1, inverse convention, TC1=2, TA3=64, TB3=0x35, TC3=1.
    let mut atr = vec![0x3f, 0xc0, 2, 0x81, 0x71, 64, 0x35, 1];
    atr.push(atr[1..].iter().fold(0, |xor, b| xor ^ b));
    let mut reader = Reader::new(TestCard {
        atr: Some(atr.clone()),
        ..TestCard::default()
    });
    assert_eq!(
        reader.exchange(&message(0x62, 0, 0, &[])).unwrap()[10..],
        atr
    );
    let settings = [0x11, 0x13, 2, 0x35, 0, 64, 0];
    assert_eq!(
        reader.exchange(&message(0x6c, 0, 1, &[])).unwrap()[10..],
        settings
    );
    // T=0 cannot be requested on this card. Keep the T=1 response payload.
    let fail = reader
        .exchange(&message(0x61, 0, 2, &[0x11, 0, 0, 10, 0]))
        .unwrap();
    assert_eq!(fail[7..10], [0x40, 7, 1]);
    assert_eq!(fail[10..], settings);
    let mut invalid = message(0x61, 0, 3, &settings);
    invalid[7] = 1;
    invalid[13] = 0xa0;
    invalid[14] = 4;
    let fail = reader.exchange(&invalid).unwrap();
    assert_eq!(fail[7..10], [0x40, 13, 1]);
    assert_eq!(fail[10..], settings);
    *atr.last_mut().unwrap() ^= 1;
    for (bad_atr, error) in [
        (atr, 0xf7),
        (vec![0x3a, 0], 0xf8),
        (vec![0x3b, 0x80], 0xfe),
        (vec![0x3b, 0x80, 2, 0x82], 0xf6),
    ] {
        reader.card.atr = Some(bad_atr);
        let failure = reader.exchange(&message(0x62, 0, 4, &[])).unwrap();
        assert_eq!(failure[7..], [0x41, error, 0]);
        assert!(!reader.card.powered);
        assert_eq!(reader.exchange(&message(0x65, 0, 5, &[])).unwrap()[7], 1);
    }
    reader.card.atr = Some(vec![0x3b, 0]);
    assert_eq!(reader.exchange(&message(0x62, 0, 6, &[])).unwrap()[7], 0);
    assert_eq!(
        reader.card.negotiated,
        [
            Protocol::T1 {
                ifsc: 64,
                ifsd: 254,
                nad: 0
            },
            Protocol::T0
        ]
    );
}

#[test]
fn first_global_ta_can_follow_a_t15_group_without_ta() {
    // T=0, then three T=15 groups: no TA, B/C with clock stop, then A.
    let mut atr = vec![0x3b, 0x80, 0x80, 0x8f, 0x9f, 0xc6, 0x1f, 1];
    atr.push(atr[1..].iter().fold(0, |tck, byte| tck ^ byte));
    let mut reader = Reader::new(TestCard {
        atr: Some(atr.clone()),
        ..TestCard::default()
    });
    let response = reader.exchange(&message(0x62, 0, 0, &[])).unwrap();
    assert_eq!(response[7], 0);
    assert_eq!(response[10..], atr);
    assert_eq!(reader.card.resets, [(Voltage::ClassC, false)]);
    assert_eq!(reader.exchange(&message(0x6c, 0, 1, &[])).unwrap()[14], 3);
}

#[test]
fn automatic_voltage_reactivates_after_silence_and_reports_the_final_atr() {
    use Voltage::{ClassA, ClassB, ClassC};
    let power = message(0x62, 0, 1, &[]);
    let class_bc = vec![0x3b, 0x80, 0x80, 0x1f, 0xc6, 0xd9];
    let final_atr = vec![0x3b, 1, 0x42]; // class A, one historical byte
    let mut reader = Reader::new(TestCard {
        reset_sequence: [
            vec![],
            class_bc.clone(), // Silence at 1.8 V, success at 3 V.
            vec![],           // Failed warm reset at the active voltage.
            vec![0x3b, 0],
            final_atr.clone(), // ATR requests 5 V directly.
        ]
        .into(),
        atr: Some(vec![]),
        ..TestCard::default()
    });
    assert_eq!(reader.exchange(&power).unwrap()[10..], class_bc);
    assert_eq!(reader.card.resets, [(ClassC, false), (ClassB, false)]);
    assert_eq!(reader.exchange(&power).unwrap()[7..], [0x41, 0xfe, 0]);
    assert_eq!(reader.card.resets.last(), Some(&(ClassB, true)));
    assert!(!reader.card.powered);

    reader.card.resets.clear();
    assert_eq!(reader.exchange(&power).unwrap()[10..], final_atr);
    assert_eq!(reader.card.resets, [(ClassC, false), (ClassA, false)]);
    assert_eq!(reader.card.negotiated, [Protocol::T0, Protocol::T0]);

    reader.exchange(&message(0x63, 0, 2, &[])).unwrap();
    reader.card.resets.clear();
    assert_eq!(reader.exchange(&power).unwrap()[7..], [0x41, 0xfe, 0]);
    assert_eq!(
        reader.card.resets,
        [(ClassC, false), (ClassB, false), (ClassA, false)]
    );
    assert!(!reader.card.powered);

    // An ATR restricted to class B rules out class A, even if the ICC then
    // stays silent when reactivated at its advertised voltage.
    reader.card.resets.clear();
    reader
        .card
        .reset_sequence
        .push_back(vec![0x3b, 0x80, 0x80, 0x1f, 2, 0x1d]);
    assert_eq!(reader.exchange(&power).unwrap()[7..], [0x41, 0xfe, 0]);
    assert_eq!(reader.card.resets, [(ClassC, false), (ClassB, false)]);
    assert!(!reader.card.powered);
}

#[test]
fn voltage_selection_respects_atr_classes_and_preserves_warm_reset_voltage() {
    let mut reader = Reader::new(TestCard {
        // Global TA3 advertises classes B and C.
        atr: Some(vec![0x3b, 0x80, 0x80, 0x1f, 0xc6, 0xd9]),
        ..TestCard::default()
    });
    let power = |voltage| {
        let mut msg = message(0x62, 0, 0, &[]);
        msg[7] = voltage;
        msg
    };
    assert_eq!(reader.exchange(&power(1)).unwrap()[7..], [0x41, 0xf5, 0]);
    assert!(!reader.card.powered);
    assert_eq!(reader.exchange(&power(0)).unwrap()[7], 0);
    assert_eq!(reader.activation.as_ref().unwrap().voltage, Voltage::ClassC);
    let resets = reader.card.resets.len();
    assert_eq!(reader.exchange(&power(2)).unwrap()[7..], [0x41, 7, 0]);
    assert!(!reader.card.powered);
    assert_eq!(reader.card.resets.len(), resets);
    assert_eq!(reader.exchange(&power(2)).unwrap()[7], 0);
    assert_eq!(reader.card.resets.last(), Some(&(Voltage::ClassB, false)));
    assert_eq!(reader.exchange(&power(0)).unwrap()[7], 0);
    assert_eq!(reader.activation.as_ref().unwrap().voltage, Voltage::ClassB);
    assert_eq!(reader.exchange(&power(4)).unwrap()[7..], [0x41, 7, 0]);
    assert!(!reader.card.powered);
    reader.card.atr = Some(vec![0x3b, 0]);
    assert_eq!(reader.exchange(&power(3)).unwrap()[8], 0xf5);
    assert_eq!(reader.exchange(&power(0)).unwrap()[7], 0);
    assert_eq!(reader.activation.as_ref().unwrap().voltage, Voltage::ClassA);
}

#[test]
fn t1_ccid_abort_discards_an_incomplete_apdu_before_card_dispatch() {
    struct CardBoundary(Vec<Vec<u8>>);
    impl ReaderCard for CardBoundary {
        fn power_on(&mut self) -> Vec<u8> {
            vec![0x3b, 0x80, 0x80, 1, 1]
        }
        fn power_off(&mut self) {}
        fn transmit(&mut self, apdu: &[u8]) -> Vec<u8> {
            self.0.push(apdu.to_vec());
            vec![0x90, 0]
        }
    }
    let mut reader = Reader::new(CardBoundary(Vec::new()));
    reader.exchange(&message(0x62, 0, 0, &[])).unwrap();
    let mut set = message(
        0x61,
        0,
        1,
        reader.activation.as_ref().unwrap().parameters(1),
    );
    set[7] = 1;
    assert_eq!(reader.exchange(&set).unwrap()[7..10], [0, 0, 1]);
    let command = [0x00, 0xca, 0x00, 0x00, 0x04];
    let mut first = message(0x6f, 0, 2, &command[..2]);
    first[8] = 1;
    assert_eq!(reader.exchange(&first).unwrap()[7..], [0, 0, 0x10]);
    assert!(reader.card.0.is_empty());

    assert!(reader.abort_request(2).is_none());
    assert_eq!(reader.exchange(&message(0x72, 0, 2, &[])).unwrap()[7], 0);
    let mut end = message(0x6f, 0, 3, &command[2..]);
    end[8] = 2;
    assert_eq!(reader.exchange(&end).unwrap()[7..9], [0x40, 8]);
    assert!(reader.card.0.is_empty());

    first[6] = 4;
    end[6] = 5;
    assert_eq!(reader.exchange(&first).unwrap()[7..], [0, 0, 0x10]);
    assert_eq!(reader.exchange(&end).unwrap()[10..], [0x90, 0]);
    assert_eq!(reader.card.0, [command]);
}

#[test]
fn chained_apdu_and_reset() {
    let mut r = Reader::new(TestCard::default());
    r.exchange(&message(0x62, 0, 0, &[])).unwrap();
    let fragment = |seq, level, data: &[u8]| {
        let mut f = message(0x6f, 0, seq, data);
        f[8] = level;
        f
    };
    for (seq, level) in [(1, 1), (2, 3)] {
        let response = r.exchange(&fragment(seq, level, &[seq])).unwrap();
        assert_eq!(response[6..], [seq, 0, 0, 0x10]);
    }
    assert_eq!(
        r.exchange(&fragment(3, 2, &[3])).unwrap()[9..],
        [0, 1, 2, 3, 0x90, 0]
    );
    r.exchange(&fragment(4, 1, &[0; 16])).unwrap();
    assert_eq!(
        r.exchange(&fragment(5, 3, &vec![0; MAX_DATA])).unwrap()[7..9],
        [0x40, 1]
    );
    r.exchange(&fragment(6, 1, &[1])).unwrap();
    r.exchange(&message(0x62, 0, 7, &[])).unwrap();
    assert_eq!(r.exchange(&fragment(8, 2, &[2])).unwrap()[7..9], [0x40, 8]);
}

#[test]
fn clock_stop_follows_the_atr_and_preserves_the_power_session() {
    // TD2 selects global interface bytes. TA3 permits either clock level.
    let mut reader = Reader::new(TestCard {
        atr: Some(vec![0x3b, 0x80, 0x80, 0x1f, 0xc6, 0xd9]),
        ..TestCard::default()
    });
    let mut clock = message(0x6e, 0, 1, &[]);
    clock[7] = 1;
    assert_eq!(reader.exchange(&clock).unwrap()[7..], [0x41, 0xfe, 1]);
    assert_eq!(reader.exchange(&message(0x62, 0, 2, &[])).unwrap()[7], 0);
    assert_eq!(reader.exchange(&clock).unwrap()[7..], [0, 0, 1]);
    let status = message(0x65, 0, 3, &[]);
    assert_eq!(reader.exchange(&status).unwrap()[9], 1);
    clock[7] = 0;
    assert_eq!(reader.exchange(&clock).unwrap()[9], 0);
    let settings = message(0x61, 0, 4, &[0x11, 0, 0, 10, 2]);
    assert_eq!(reader.exchange(&settings).unwrap()[7], 0);
    clock[7] = 1;
    assert_eq!(reader.exchange(&clock).unwrap()[9], 2);
    let transmit = message(0x6f, 0, 5, &[0, 0x84, 0, 0, 8]);
    assert_eq!(reader.exchange(&transmit).unwrap()[7], 0);
    assert_eq!(reader.exchange(&status).unwrap()[9], 0);
    assert_eq!(reader.card.resets.len(), 1);
}

#[test]
fn malformed_messages_do_not_change_slot_state() {
    let mut r = Reader::new(TestCard::default());
    assert!(r.exchange(&[0x62]).is_none());
    assert_eq!(
        r.exchange(&message(0x62, 2, 1, &[])).unwrap()[7..9],
        [0x42, 5]
    );
    let mut f = message(0x62, 0, 2, &[]);
    f[1] = 2;
    assert_eq!(r.exchange(&f).unwrap()[7..9], [0x41, 1]);
    assert!(r.card.resets.is_empty());
    assert_eq!(
        r.exchange(&message(0xff, 0, 3, &[])).unwrap()[7..9],
        [0x41, 0]
    );
}

#[test]
fn missing_status_trailer_reports_icc_mute_on_both_protocols() {
    struct PartialStatus;
    impl ReaderCard for PartialStatus {
        fn power_on(&mut self) -> Vec<u8> {
            vec![0x3b, 0x80, 0x80, 1, 1]
        }
        fn power_off(&mut self) {}
        fn transmit(&mut self, apdu: &[u8]) -> Vec<u8> {
            match apdu[1] {
                0xb0 => vec![0x61, 1],
                _ => vec![0x90],
            }
        }
    }
    let mut reader = Reader::new(PartialStatus);
    reader.exchange(&message(0x62, 0, 0, &[])).unwrap();
    for protocol in [0, 1] {
        let mut set = message(
            0x61,
            0,
            1,
            reader.activation.as_ref().unwrap().parameters(protocol),
        );
        set[7] = protocol;
        assert_eq!(reader.exchange(&set).unwrap()[7], 0);
        // T=0 encounters the incomplete trailer on GET RESPONSE.
        let ins = if protocol == 0 { 0xb0 } else { 0xa4 };
        let reply = reader
            .exchange(&message(0x6f, 0, 2, &[0, ins, 0, 0, 1]))
            .unwrap();
        assert_eq!(reply, [0x80, 0, 0, 0, 0, 0, 2, 0x40, 0xfe, 0]);
    }
}

#[test]
fn oversized_card_response_reports_transfer_overrun() {
    let mut reader = Reader::new(TestCard::default());
    reader.exchange(&message(0x62, 0, 0, &[])).unwrap();
    let mut set = message(
        0x61,
        0,
        1,
        reader.activation.as_ref().unwrap().parameters(1),
    );
    set[7] = 1;
    assert_eq!(reader.exchange(&set).unwrap()[7], 0);
    let response = reader
        .exchange(&message(0x6f, 0, 2, &vec![0; 65537]))
        .unwrap();
    assert_eq!(&response[7..], &[0x40, 0xfc, 0]);
    assert_eq!(reader.card.abandoned, 1);
}

#[test]
fn earliest_bad_command_field_is_reported() {
    let mut reader = Reader::new(TestCard {
        atr: Some(vec![0x3b, 0]),
        ..TestCard::default()
    });
    reader.exchange(&message(0x62, 0, 1, &[])).unwrap();
    let mut status = message(0x65, 7, 2, &[]);
    status[1] = 1;
    assert_eq!(reader.exchange(&status).unwrap()[7..9], [0x42, 1]);
    let status = message(0x65, 7, 2, &[0]);
    assert_eq!(reader.exchange(&status).unwrap()[7..9], [0x42, 1]);
    let mut set = message(0x61, 0, 3, &[0x11, 0, 0, 10, 0]);
    set[7] = 1;
    let reply = reader.exchange(&set).unwrap();
    assert_eq!(reply[7..], [0x40, 1, 0, 0x11, 0, 0, 10, 0]);
}

#[test]
fn voltage_selection_precedes_protocol_selection() {
    // At 1.8 V the ATR indicates class B, but offers an unsupported protocol.
    let only_b = vec![0x3b, 0x80, 0x82, 0x1f, 0x02, 0x1f];
    let t0_b = vec![0x3b, 0x80, 0x80, 0x1f, 0x02, 0x1d];
    let mut reader = Reader::new(TestCard {
        reset_sequence: [only_b.clone(), t0_b.clone()].into(),
        atr: Some(only_b),
        ..TestCard::default()
    });
    let mut power = message(0x62, 0, 1, &[]);
    let reply = reader.exchange(&power).unwrap();
    assert_eq!(reply[7..10], [0, 0, 0]);
    assert_eq!(reply[10..], t0_b);
    assert_eq!(
        reader.card.resets,
        [(Voltage::ClassC, false), (Voltage::ClassB, false)]
    );
    reader.disconnect();
    power[7] = Voltage::ClassC as u8;
    assert_eq!(reader.exchange(&power).unwrap()[7..10], [0x41, 0xf5, 0]);
}

#[test]
fn abort_takes_precedence_over_command_length_for_its_slot() {
    let mut reader = Reader::new(TestCard::default());
    assert!(reader.abort_request(9).is_none());
    let reply = reader.exchange(&message(0x65, 0, 8, &[0])).unwrap();
    assert_eq!(reply[1..9], [0, 0, 0, 0, 0, 8, 0x41, 0xff]);
    let reply = reader.exchange(&message(0x72, 0, 9, &[])).unwrap();
    assert_eq!(reply[7..9], [1, 0]);
}

#[test]
fn escape_version_and_uicc_pin_verification_use_reader_configuration() {
    struct VerifyCard;
    impl ReaderCard for VerifyCard {
        fn power_on(&mut self) -> Vec<u8> {
            vec![0x3b, 0]
        }
        fn power_off(&mut self) {}
        fn transmit(&mut self, apdu: &[u8]) -> Vec<u8> {
            assert_eq!(
                apdu,
                &[0, 0x20, 0, 1, 8, 49, 50, 51, 52, 255, 255, 255, 255]
            );
            vec![0x90, 0]
        }
    }
    let mut reader = Reader::new(VerifyCard);
    let version = reader.exchange(&message(0x6b, 0, 7, &[0])).unwrap();
    assert_eq!(version[0], 0x83);
    assert_eq!(&version[5..10], &[0, 7, 1, 0, 0]);
    assert_eq!(&version[10..], env!("CARGO_PKG_VERSION").as_bytes());
    reader.exchange(&message(0x62, 0, 0, &[])).unwrap();
    let mut data = vec![
        0, 0, 2, 8, 0, 8, 4, 3, 0xff, 0, 0, 0, 0, 0, 0, 0, 0x20, 0, 1, 8,
    ];
    data.extend([255; 8]);
    let frame = message(0x69, 0, 8, &data);
    assert_eq!(&reader.exchange(&frame).unwrap()[7..10], &[0x40, 0, 0]);
    reader.pin = Some(Arc::new(ReaderPin::new(b"1234").unwrap()));
    assert_eq!(
        &reader.exchange(&frame).unwrap()[5..],
        &[0, 8, 0, 0, 0, 0x90, 0]
    );
    data[15] = 0x80;
    assert_eq!(
        &reader.exchange(&message(0x69, 0, 9, &data)).unwrap()[7..10],
        &[0x40, 1, 0]
    );
    data[15] = 0;
    data[16] = 0xb0;
    assert_eq!(
        &reader.exchange(&message(0x69, 0, 9, &data)).unwrap()[7..10],
        &[0x40, 1, 0]
    );
}
