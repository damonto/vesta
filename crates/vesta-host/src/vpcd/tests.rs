use super::*;
use crate::storage::access::card as card_records;
#[cfg(test)]
use crate::storage::testing::{Fault, Write as RecordWrite};
use std::{
    collections::VecDeque,
    io::{Cursor, Read, Write},
    sync::Arc,
};

struct Wire {
    input: Cursor<Vec<u8>>,
    output: Vec<u8>,
    chunk: usize,
    fail_after: usize,
}

impl Wire {
    fn new(commands: &[&[u8]]) -> Self {
        let mut input = Vec::new();
        for command in commands {
            input.extend((command.len() as u16).to_be_bytes());
            input.extend_from_slice(command);
        }
        Self {
            input: Cursor::new(input),
            output: Vec::new(),
            chunk: usize::MAX,
            fail_after: usize::MAX,
        }
    }

    fn responses(&self) -> Vec<Vec<u8>> {
        let mut responses = Vec::new();
        let mut input = self.output.as_slice();
        while !input.is_empty() {
            responses.push(
                wire::receive(&mut input, &AtomicBool::new(false), FRAME_TIMEOUT)
                    .unwrap()
                    .unwrap(),
            );
        }
        responses
    }
}

impl Read for Wire {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let length = buffer.len().min(self.chunk);
        self.input.read(&mut buffer[..length])
    }
}

impl Write for Wire {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if self.output.len() >= self.fail_after {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let length = buffer
            .len()
            .min(self.chunk)
            .min(self.fail_after - self.output.len());
        self.output.extend_from_slice(&buffer[..length]);
        Ok(length)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Default)]
struct Probe {
    power: Vec<bool>,
    protocols: Vec<vesta_ccid::Protocol>,
    commands: Vec<Vec<u8>>,
    replies: VecDeque<Vec<u8>>,
    delivered: Vec<Vec<u8>>,
    abandoned: usize,
    failed: bool,
    activation: Option<Vec<u8>>,
    fail_on_activation: bool,
    fail_on_delivery: bool,
    stop_on_command: Option<Arc<AtomicBool>>,
}

impl ReaderCard for Probe {
    fn power_on(&mut self) -> Vec<u8> {
        self.power.push(true);
        self.failed |= self.fail_on_activation;
        self.activation
            .clone()
            .unwrap_or_else(|| vesta_card::ATR.to_vec())
    }

    fn power_off(&mut self) {
        self.power.push(false);
    }

    fn set_protocol(&mut self, protocol: vesta_ccid::Protocol) {
        self.protocols.push(protocol);
    }

    fn transmit(&mut self, command: &[u8]) -> Vec<u8> {
        self.commands.push(command.to_vec());
        if let Some(stop) = &self.stop_on_command {
            stop.store(true, Ordering::Relaxed);
        }
        self.replies.pop_front().unwrap_or_else(|| vec![0x90, 0])
    }

    fn response_delivered(&mut self, response: &[u8]) {
        self.delivered.push(response.to_vec());
        self.failed |= self.fail_on_delivery;
    }

    fn response_abandoned(&mut self) {
        self.abandoned += 1;
    }
}

impl VirtualCard for Probe {
    fn cold_atr(&self) -> Vec<u8> {
        vesta_card::ATR.to_vec()
    }
    fn failed(&self) -> bool {
        self.failed
    }
}

fn run(wire: &mut Wire, card: &mut impl VirtualCard, protocol: Protocol) {
    assert_eq!(
        session::run(wire, card, protocol, &AtomicBool::new(false), FRAME_TIMEOUT)
            .unwrap_err()
            .kind(),
        io::ErrorKind::UnexpectedEof
    );
}

#[test]
fn control_frames_poll_atr_without_reset_and_never_acknowledge_power() {
    for protocol in [Protocol::T0, Protocol::T1] {
        for chunk in [1, usize::MAX] {
            let mut peer = Wire::new(&[&[4], &[4], &[1], &[4], &[2], &[4], &[0], &[4]]);
            peer.chunk = chunk;
            let mut card = Probe::default();
            run(&mut peer, &mut card, protocol);
            assert_eq!(card.power, [true, true, false]);
            assert_eq!(card.protocols, [protocol.card_protocol(); 2]);
            assert_eq!(
                peer.responses(),
                vec![atr::for_protocol(vesta_card::ATR, protocol).unwrap(); 5]
            );
            assert!(card.delivered.is_empty());
            assert_eq!(card.abandoned, 0);
        }
    }
}

#[test]
fn activation_failure_preserves_error_kind_and_powers_down() {
    for protocol in [Protocol::T0, Protocol::T1] {
        for (fail_on_activation, kind) in [
            (false, io::ErrorKind::InvalidData),
            (true, io::ErrorKind::Other),
        ] {
            let mut card = Probe {
                activation: Some(Vec::new()),
                fail_on_activation,
                ..Default::default()
            };
            let mut peer = Wire::new(&[&[1], &[4]]);
            let error = session::run(
                &mut peer,
                &mut card,
                protocol,
                &AtomicBool::new(false),
                FRAME_TIMEOUT,
            )
            .unwrap_err();
            assert_eq!(error.kind(), kind);
            assert_eq!(card.power, [true, false]);
            assert!(card.protocols.is_empty());
            assert!(peer.output.is_empty());
            assert!(card.delivered.is_empty());
            assert_eq!(card.abandoned, 0);
        }
    }
}

#[test]
fn failed_cards_never_advertise_presence_or_accept_commands() {
    let mut card = Probe {
        failed: true,
        ..Default::default()
    };
    let mut peer = Wire::new(&[&[4], &[1], &[0, 0x84, 0, 0, 8]]);
    let error = session::run(
        &mut peer,
        &mut card,
        Protocol::T1,
        &AtomicBool::new(false),
        FRAME_TIMEOUT,
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Other);
    assert!(peer.output.is_empty());
    assert!(card.power.is_empty());
    assert!(card.commands.is_empty());
}

#[test]
fn storage_failure_after_delivery_closes_without_abandoning_or_executing_more() {
    for protocol in [Protocol::T0, Protocol::T1] {
        let mut card = Probe {
            fail_on_delivery: true,
            ..Default::default()
        };
        let mut peer = Wire::new(&[&[1], &[0, 0x84, 0, 0, 8], &[4], &[0, 0x84, 0, 0, 8]]);
        let error = session::run(
            &mut peer,
            &mut card,
            protocol,
            &AtomicBool::new(false),
            FRAME_TIMEOUT,
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Other);
        assert_eq!(card.commands.len(), 1);
        assert_eq!(card.delivered, [vec![0x90, 0]]);
        assert_eq!(peer.responses(), card.delivered);
        assert_eq!(card.abandoned, 0);
        assert_eq!(card.power, [true, false]);
    }
}

#[test]
fn response_delivery_waits_for_the_whole_frame_and_shutdown_finishes_it() {
    let stop = Arc::new(AtomicBool::new(false));
    let mut card = Probe {
        stop_on_command: Some(stop.clone()),
        ..Default::default()
    };
    let mut peer = Wire::new(&[&[1], &[0, 0x84, 0, 0, 8], &[0, 0x84, 0, 0, 8]]);
    peer.chunk = 1;
    session::run(&mut peer, &mut card, Protocol::T1, &stop, FRAME_TIMEOUT).unwrap();
    assert_eq!(card.commands.len(), 1);
    assert_eq!(card.delivered, [vec![0x90, 0]]);
    assert_eq!(peer.responses(), card.delivered);
    assert_eq!(card.power, [true, false]);
    assert_eq!(card.abandoned, 0);
}

#[test]
fn failed_writes_abandon_once_and_never_replay_commands() {
    for fail_after in 0..4 {
        let mut peer = Wire::new(&[&[1], &[0, 0x84, 0, 0, 8]]);
        peer.fail_after = fail_after;
        let mut card = Probe::default();
        assert_eq!(
            session::run(
                &mut peer,
                &mut card,
                Protocol::T1,
                &AtomicBool::new(false),
                FRAME_TIMEOUT
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(card.commands.len(), 1);
        assert!(card.delivered.is_empty());
        assert_eq!(card.abandoned, 1);
        run(&mut Wire::new(&[&[4], &[1]]), &mut card, Protocol::T1);
        assert_eq!(card.commands.len(), 1);
        assert_eq!(card.power, [true, false, true, false]);
    }
}

#[test]
fn malformed_frames_and_inactive_apdus_close_the_session() {
    for command in [&[][..], &[3], &[0, 0x84, 0, 0, 8]] {
        let mut card = Probe::default();
        let mut peer = Wire::new(&[command]);
        assert_eq!(
            session::run(
                &mut peer,
                &mut card,
                Protocol::T1,
                &AtomicBool::new(false),
                FRAME_TIMEOUT
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::InvalidData
        );
        assert!(card.commands.is_empty());
        assert!(peer.output.is_empty());
    }
    for bytes in [vec![0], vec![0, 4, 1, 2]] {
        let mut peer = Wire::new(&[&[1]]);
        peer.input.get_mut().extend(bytes);
        let mut card = Probe::default();
        run(&mut peer, &mut card, Protocol::T1);
        assert_eq!(card.power, [true, false]);
    }
}

#[test]
fn full_u16_frames_are_accepted_and_invalid_responses_are_abandoned() {
    for length in [0, 1, 2, 65535, 65536, 65538] {
        let mut peer = Wire::new(&[&[1], &vec![0; u16::MAX as usize]]);
        let mut card = Probe {
            replies: [vec![0x90; length]].into(),
            ..Default::default()
        };
        let error = session::run(
            &mut peer,
            &mut card,
            Protocol::T1,
            &AtomicBool::new(false),
            FRAME_TIMEOUT,
        )
        .unwrap_err();
        assert_eq!(card.commands[0].len(), u16::MAX as usize);
        if (2..=65535).contains(&length) {
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
            assert_eq!(peer.responses(), card.delivered);
            assert_eq!(peer.responses()[0].len(), length);
            assert_eq!(card.abandoned, 0);
        } else {
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert_eq!(card.abandoned, 1);
            assert!(peer.output.is_empty());
        }
    }
}

#[test]
fn t0_converts_case_four_and_preserves_warning_until_reset() {
    let mut card = Probe {
        replies: [
            vec![0x62, 0x81],
            vec![1, 0x61, 1],
            vec![2, 0x90, 0],
            vec![0x90, 0],
        ]
        .into(),
        ..Default::default()
    };
    let mut peer = Wire::new(&[
        &[1],
        &[0, 0x30, 0, 0, 1, 0xab, 1],
        &[4],
        &[0, 0xc0, 0, 0, 1],
        &[2],
        &[0, 0xc0, 0, 0, 1],
    ]);
    run(&mut peer, &mut card, Protocol::T0);
    assert_eq!(
        card.commands,
        [
            vec![0, 0x30, 0, 0, 1, 0xab],
            vec![0, 0xc0, 0, 0, 0],
            vec![0, 0xc0, 0, 0, 1],
            vec![0, 0xc0, 0, 0, 1]
        ]
    );
    assert_eq!(
        card.delivered,
        [vec![1, 0x61, 1], vec![2, 0x62, 0x81], vec![0x90, 0]]
    );
}

#[test]
fn t0_extended_commands_and_corrected_le_use_the_shared_transport() {
    let mut command = vec![0, 0xda, 0, 0, 0, 1, 0];
    command.extend([0x55; 256]);
    let mut card = Probe {
        replies: [
            vec![0x90, 0],
            vec![0x90, 0],
            vec![0x6c, 2],
            vec![1, 2, 0x90, 0],
        ]
        .into(),
        ..Default::default()
    };
    let mut peer = Wire::new(&[&[1], &command, &[0, 0xb0, 0, 0, 0, 1, 0]]);
    run(&mut peer, &mut card, Protocol::T0);
    assert_eq!(card.commands[0][..5], [0, 0xc2, 0, 0, 255]);
    assert_eq!(
        [&card.commands[0][5..], &card.commands[1][5..]].concat(),
        command
    );
    assert_eq!(
        card.commands[2..],
        [vec![0, 0xb0, 0, 0, 0], vec![0, 0xb0, 0, 0, 2]]
    );
    assert_eq!(peer.responses(), [vec![0x90, 0], vec![1, 2, 0x90, 0]]);
}

#[test]
fn atr_preserves_history_global_capabilities_and_validates_input() {
    for protocol in [Protocol::T0, Protocol::T1] {
        for lsi in [false, true] {
            for terminated in [false, true] {
                let mut card = vesta_card::Card::new(vesta_card::Eid::EXAMPLE);
                card.restore_cold_atr_history(vec![0x80, 1, 2]).unwrap();
                if terminated {
                    card.restore_termination();
                }
                for cold in [false, true] {
                    let raw = card.atr_for_reset(cold, lsi);
                    let atr = atr::for_protocol(&raw, protocol).unwrap();
                    let expected_prefix: &[u8] = match protocol {
                        Protocol::T0 => &[0x3b, 0x90, 0x97, 0x80, 0x80, 0x3f, 0xc6, 0x82],
                        Protocol::T1 => &[0x3b, 0x90, 0x97, 0x81, 0xa1, 0x45, 0x3f, 0xc6, 0x82],
                    };
                    let mut prefix = expected_prefix.to_vec();
                    prefix[1] |= raw[1] & 15;
                    *prefix.last_mut().unwrap() |= u8::from(lsi);
                    assert!(atr.starts_with(&prefix));
                    assert_eq!(&atr[prefix.len()..atr.len() - 1], &raw[9..raw.len() - 1]);
                    assert_eq!(atr[1..].iter().fold(0, |checksum, byte| checksum ^ byte), 0);
                }
            }
        }
    }
    for raw in [vec![], vec![0x3b, 0], vec![0; 17]] {
        assert!(atr::for_protocol(&raw, Protocol::T1).is_err());
    }
}

#[test]
fn host_queries_do_not_reset_channels_and_state_survives_reopening() {
    use crate::runtime::personalisation::{personalise, Personalisation};
    use vesta_card::lsi::MepMode;
    for protocol in [Protocol::T0, Protocol::T1] {
        for mode in [None, Some(MepMode::B), Some(MepMode::A1), Some(MepMode::A2)] {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("vesta.redb");
            personalise(
                &path,
                vesta_card::Eid::EXAMPLE.into_bytes(),
                Personalisation {
                    ports: mode.map(|mode| (1, mode)),
                    ..Personalisation::for_test()
                },
            )
            .unwrap();
            for _ in 0..2 {
                let mut host = Host::open(&path, None).unwrap();
                let select = [&[1, 0xa4, 4, 12, 16][..], &vesta_card::ISDR].concat();
                let eid = [0x81, 0xe2, 0x91, 0, 6, 0xbf, 0x3e, 3, 0x5c, 1, 0x5a, 0];
                let profiles = [0x81, 0xe2, 0x91, 0, 3, 0xbf, 0x2d, 0, 0];
                let mut peer = Wire::new(&[
                    &[4],
                    &[1],
                    &[0, 0x70, 0, 0, 1],
                    &select,
                    &[4],
                    &eid,
                    &profiles,
                    &[2],
                    &[4],
                    &eid,
                ]);
                run(&mut peer, &mut host, protocol);
                let responses = peer.responses();
                assert_eq!(responses[1], [1, 0x90, 0]);
                assert_eq!(responses[2], [0x90, 0]);
                assert!(responses[4]
                    .windows(16)
                    .any(|bytes| bytes == vesta_card::Eid::EXAMPLE.into_bytes()));
                assert_eq!(responses[5], [0xbf, 0x2d, 2, 0xa0, 0, 0x90, 0]);
                assert_eq!(responses[7], [0x68, 0x81]);
                assert!(!host.failed);
                assert_eq!(responses[0], responses[3]);
            }
        }
    }
}

#[test]
fn host_storage_failure_during_activation_never_returns_an_atr() {
    let package = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.4.5-v2.der");
    let path = crate::restart_tests::database_with_upp("vpcd-storage", package, None);
    let mut host = Host::open(&path, None).unwrap();
    let iccid = host.card.profiles()[0].wire_iccid();
    host.card
        .restore_switch_state(None, Some((iccid, false)))
        .unwrap();
    host.db
        .fail_write(Fault::new(RecordWrite::Update, "profiles"));
    let mut peer = Wire::new(&[&[1], &[4]]);
    let error = session::run(
        &mut peer,
        &mut host,
        Protocol::T1,
        &AtomicBool::new(false),
        FRAME_TIMEOUT,
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Other);
    assert!(peer.output.is_empty());
    assert!(host.failed);
    drop(host);
    let reopened = Host::open(&path, None).unwrap();
    assert!(reopened.card.profiles()[0].enabled);
    drop(reopened);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn atr_polling_leaves_pending_profile_switches_until_activation() {
    for protocol in [Protocol::T0, Protocol::T1] {
        let package = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.4.5-v2.der");
        let path = crate::restart_tests::database_with_upp("vpcd-refresh", package, None);
        let mut host = Host::open(&path, None).unwrap();
        let iccid = host.card.profiles()[0].wire_iccid();
        host.db
            .execute(
                card_records::SET_CARD_PORTS_PENDING_ICCID_BY_PORT,
                [iccid.as_slice()],
            )
            .unwrap();
        host.card
            .restore_switch_state(None, Some((iccid, false)))
            .unwrap();
        run(&mut Wire::new(&[&[4], &[4]]), &mut host, protocol);
        assert_eq!(host.card.pending_refresh(), Some((iccid, false)));
        assert!(host.card.profiles()[0].enabled);
        run(&mut Wire::new(&[&[1], &[4]]), &mut host, protocol);
        assert!(host.card.pending_refresh().is_none());
        assert!(!host.card.profiles()[0].enabled);
        drop(host);
        let reopened = Host::open(&path, None).unwrap();
        assert!(reopened.card.pending_refresh().is_none());
        assert!(!reopened.card.profiles()[0].enabled);
        drop(reopened);
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
fn frame_deadlines_allow_idle_connections_but_expire_incomplete_frames() {
    use std::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let sender = std::thread::spawn(move || {
        let mut stream = TcpStream::connect(address).unwrap();
        std::thread::sleep(Duration::from_millis(80));
        stream.write_all(&[0, 1, 4, 0]).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut buffer = [0; 1];
        assert_eq!(stream.read(&mut buffer).unwrap(), 0);
    });
    let (mut stream, _) = listener.accept().unwrap();
    stream
        .set_read_timeout(Some(Duration::from_millis(5)))
        .unwrap();
    let timeout = Duration::from_millis(30);
    assert_eq!(
        wire::receive(&mut stream, &AtomicBool::new(false), timeout).unwrap(),
        Some(vec![4])
    );
    assert_eq!(
        wire::receive(&mut stream, &AtomicBool::new(false), timeout)
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut
    );
    drop(stream);
    sender.join().unwrap();
}

#[test]
fn read_cancellation_and_write_deadlines_are_bounded() {
    struct Blocked;
    impl Write for Blocked {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::WouldBlock.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    assert_eq!(
        wire::send(&mut Blocked, &[0x90, 0], Duration::from_millis(1))
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut
    );
    let mut input = &[0, 1, 4][..];
    assert_eq!(
        wire::receive(&mut input, &AtomicBool::new(true), FRAME_TIMEOUT).unwrap(),
        None
    );
    assert_eq!(input, [0, 1, 4]);
}
