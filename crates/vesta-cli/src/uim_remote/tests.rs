//! Drive the native QMUX stream as a proxy/modem peer, using a real redb card.
mod provisioning;
mod recovery;
use super::*;
use crate::reader_tests::{factory, open_reader};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use vesta_host::cli_support::{parse_hex_octets, profile_iccid, seed_notification};
use vesta_rsp::der;

struct Peer {
    socket: UnixStream,
    apdu_id: u32,
}

const OK: &[u8] = &[2, 4, 0, 0, 0, 0, 0];

impl Peer {
    fn allocate(socket: UnixStream, service: u8) -> Self {
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut peer = Self { socket, apdu_id: 0 };
        let open = peer.request();
        assert_eq!(&open[8..10], &[0, 0xff]);
        assert_eq!(wire::field(&open[12..], 1).unwrap(), b"/dev/test");
        peer.reply(&open, OK);
        let allocate = peer.request();
        assert_eq!(&allocate[8..10], &[0x22, 0]);
        assert_eq!(wire::field(&allocate[12..], 1).unwrap(), [service]);
        peer.reply(&allocate, &[OK, &[1, 2, 0, service, 7]].concat());
        peer
    }

    fn open(socket: UnixStream) -> (Self, Vec<u8>) {
        let mut peer = Self::allocate(socket, 0x32);
        let offer = peer.request();
        assert_eq!(
            wire::field(&offer[13..], 1).unwrap(),
            [1, 0, 0, 0, 1, 0, 0, 0]
        );
        (peer, offer)
    }

    fn accept_and_power_up(&mut self, offer: &[u8]) {
        self.reply(offer, OK);
        self.indicate(0x23, &[1, 4, 0, 1, 0, 0, 0]);
        let reset = self.request();
        self.reply(&reset, OK);
    }

    fn withdraw(&mut self) {
        let withdraw = self.request();
        assert_eq!(
            wire::field(&withdraw[13..], 1).unwrap(),
            [0, 0, 0, 0, 1, 0, 0, 0]
        );
        self.reply(&withdraw, OK);
        let release = self.request();
        assert_eq!(&release[8..10], &[0x23, 0]);
    }

    fn request(&mut self) -> Vec<u8> {
        let mut prefix = [0; 3];
        self.socket.read_exact(&mut prefix).unwrap();
        assert_eq!(prefix[0], 1);
        let mut p = vec![0; usize::from(u16::from_le_bytes([prefix[1], prefix[2]])) + 1];
        p[..3].copy_from_slice(&prefix);
        self.socket.read_exact(&mut p[3..]).unwrap();
        assert_eq!(p[3], 0);
        assert_eq!(p[6], 0);
        p
    }

    fn reply(&mut self, request: &[u8], body: &[u8]) {
        let ctl = request[4] == 0;
        let header = if ctl { 12 } else { 13 };
        let mut p = request[..header].to_vec();
        p[1..3].copy_from_slice(&((header + body.len() - 1) as u16).to_le_bytes());
        p[3] = 0x80;
        p[6] = if ctl { 1 } else { 2 };
        p[header - 2..].copy_from_slice(&(body.len() as u16).to_le_bytes());
        p.extend(body);
        self.socket.write_all(&p).unwrap();
    }

    fn indicate(&mut self, message: u16, body: &[u8]) {
        let mut p = vec![1];
        p.extend(((12 + body.len()) as u16).to_le_bytes());
        p.extend([0x80, 0x32, 7, 4, 0, 0]);
        p.extend(message.to_le_bytes());
        p.extend((body.len() as u16).to_le_bytes());
        p.extend(body);
        self.socket.write_all(&p).unwrap();
    }

    fn command(&mut self, command: &[u8]) {
        self.apdu_id += 1;
        let mut b = vec![1, 4, 0, 1, 0, 0, 0, 2, 4, 0];
        b.extend(self.apdu_id.to_le_bytes());
        b.push(3);
        b.extend(((2 + command.len()) as u16).to_le_bytes());
        b.extend((command.len() as u16).to_le_bytes());
        b.extend(command);
        self.indicate(0x22, &b);
    }

    fn response(&mut self) -> Vec<u8> {
        let req = self.request();
        assert_eq!(&req[4..6], &[0x32, 7]);
        assert_eq!(&req[9..11], &[0x22, 0]);
        assert_eq!(wire::field(&req[13..], 1).unwrap(), [0, 0]);
        assert_eq!(
            wire::field(&req[13..], 3).unwrap(),
            self.apdu_id.to_le_bytes()
        );
        req
    }

    fn exchange(&mut self, command: &[u8]) -> Vec<u8> {
        self.command(command);
        let req = self.response();
        let result = wire::field(&req[13..], 0x11).unwrap()[2..].to_vec();
        self.reply(&req, OK);
        result
    }

    fn store(&mut self, command: &str) -> Vec<u8> {
        let result = self.exchange(&parse_hex_octets(command).unwrap());
        match result.as_slice() {
            [0x61, le] => self.exchange(&[1, 0xc0, 0, 0, *le]),
            _ => result,
        }
    }

    fn check_long_notification(&mut self, notification: &[u8]) {
        let expected = der::wrap(0xbf2b, &der::wrap(0xa0, notification));
        let mut status = self.exchange(&parse_hex_octets("81e2910008bf2b05a003800101").unwrap());
        for chunk in expected.chunks(256) {
            assert_eq!(status, [0x61, chunk.len() as u8]);
            let mut reply = self.exchange(&[0x81, 0xc0, 0, 0, status[1]]);
            status = reply.split_off(chunk.len());
            assert_eq!(reply, chunk);
        }
        assert_eq!(status, [0x90, 0]);
    }
}

#[test]
fn modem_reads_eid_and_profile_inventory_from_the_offered_euicc() {
    check_inventory(None);
}

#[test]
#[ignore = "requires the public TS.48 package in VESTA_TS48_DER"]
fn modem_reads_preinstalled_profile_iccid() {
    let file = std::path::PathBuf::from(std::env::var_os("VESTA_TS48_DER").unwrap());
    check_inventory(Some(&file));
}

fn check_inventory(package: Option<&std::path::Path>) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vesta.redb");
    let mut config = factory();
    let eid = config.eid.into_bytes();
    config
        .factory_test_profiles
        .extend(package.map(std::path::Path::to_owned));
    vesta_host::create_card(&path, &config).unwrap();
    let expected_iccid = package.map(|p| {
        vesta_profile::swap_iccid_nibbles(profile_iccid(&std::fs::read(p).unwrap()).unwrap())
    });
    // Match the 1364-byte RetrieveNotificationsList response seen over Remote UIM.
    let payload: Vec<_> = (0..=u8::MAX).cycle().take(1351).collect();
    let notification = der::wrap(0x30, &payload);
    assert_eq!(
        seed_notification(&path, 16, &[0xbf, 0x2f, 0], &notification).unwrap(),
        1
    );
    let mut host = open_reader(&path);
    let (client, modem) = UnixStream::pair().unwrap();
    let stopped = AtomicBool::new(false);
    let mut attempt = Attempt::new("/dev/test", 1);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let (mut peer, offer) = Peer::open(modem);
            peer.indicate(0x23, &[1, 4, 0, 1, 0, 0, 0]); // before offer ACK
            peer.reply(&offer, OK);
            let reset = peer.request();
            let atr = wire::field(&reset[13..], 0x10).unwrap();
            assert_eq!(&atr[1..], vesta_card::ATR);
            peer.indicate(0x26, &[1, 4, 0, 2, 0, 0, 0]); // other slot
            peer.indicate(0x27, &[1, 4, 0, 1, 0, 0, 0]); // supersedes the first ATR
            let warm = peer.request();
            assert_ne!(&warm[7..9], &reset[7..9]);
            assert_eq!(wire::field(&warm[13..], 0x10).unwrap(), atr);
            peer.reply(&reset, &[2, 4, 0, 1, 0, 3, 0]); // stale transaction
            peer.reply(&warm, OK);
            assert_eq!(peer.exchange(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
            assert_eq!(
                peer.exchange(
                    &parse_hex_octets("01a4040c10a0000005591010ffffffff8900000100").unwrap()
                ),
                [0x90, 0]
            );
            assert_eq!(
                peer.store("81e2910006bf3e035c015a"),
                [&[0xbf, 0x3e, 18, 0x5a, 16][..], &eid, &[0x90, 0]].concat()
            );
            let inventory = peer.store("81e2910006bf2d035c015a");
            let list = der::single(inventory.strip_suffix(&[0x90, 0]).unwrap(), 0xbf2d).unwrap();
            let entries = der::single(list, 0xa0).unwrap();
            if let Some(iccid) = expected_iccid {
                let entry = der::single(entries, 0xe3).unwrap();
                assert_eq!(der::single(entry, 0x5a).unwrap(), iccid);
            } else {
                assert!(entries.is_empty());
            }
            peer.check_long_notification(&notification);
            stopped.store(true, Ordering::Relaxed);
            peer.indicate(0x24, &[1, 4, 0, 1, 0, 0, 0]);
            peer.withdraw();
        });
        let mut transport = Transport::attach(client, "/dev/test").unwrap();
        run(
            &mut transport,
            &mut host,
            None,
            &stopped,
            &mut 0,
            &mut attempt,
        )
        .unwrap();
    });
    assert_eq!(attempt.progress, Progress::Activated);
}

#[derive(Default)]
struct Card {
    calls: Vec<&'static str>,
    fail_delivery: bool,
}

impl ReaderBackend for Card {
    fn cold_atr(&self) -> Vec<u8> {
        vec![0x3b, 0]
    }
    fn isdr_selected(&self, _: u8) -> bool {
        false
    }
    fn failed(&self) -> bool {
        self.fail_delivery && self.calls.contains(&"delivered")
    }
}

impl ReaderCard for Card {
    fn power_on(&mut self) -> Vec<u8> {
        vec![0x3b, 0]
    }

    fn power_off(&mut self) {
        self.calls.push("power off");
    }

    fn transmit(&mut self, _: &[u8]) -> Vec<u8> {
        self.calls.push("transmit");
        vec![0x90; 1025]
    }

    fn response_delivered(&mut self, response: &[u8]) {
        assert_eq!(response, [0x90; 1025]);
        self.calls.push("delivered");
    }

    fn response_abandoned(&mut self) {
        self.calls.push("abandoned");
    }
}

#[test]
fn power_up_without_a_first_command_still_times_out() {
    let dir = tempfile::tempdir().unwrap();
    let mut server =
        local::Server::listen(dir.path(), "/dev/null", 1, LocalManagement::default()).unwrap();
    server.set_activation_timeout(Duration::from_millis(500));
    let (client, modem) = UnixStream::pair().unwrap();
    let mut card = Card::default();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let (mut peer, offer) = Peer::open(modem);
            peer.accept_and_power_up(&offer);
            peer.withdraw();
        });
        let mut transport = Transport::attach(client, "/dev/test").unwrap();
        let err = run(
            &mut transport,
            &mut card,
            Some(&mut server),
            &AtomicBool::new(false),
            &mut 0,
            &mut Attempt::new("/dev/test", 1),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(err.to_string().contains("activation stalled"));
    });
    assert_eq!(card.calls, ["power off"]);
}

#[test]
fn storage_failure_withdraws_before_the_next_queued_apdu() {
    let (client, modem) = UnixStream::pair().unwrap();
    let mut card = Card {
        fail_delivery: true,
        ..Default::default()
    };
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let (mut peer, offer) = Peer::open(modem);
            peer.accept_and_power_up(&offer);
            peer.command(&[0, 0x84, 0, 0, 8]);
            let first = peer.response();
            peer.reply(&first, OK);
            let last = peer.response();
            peer.command(&[0, 0x84, 0, 0, 4]);
            peer.reply(&last, OK);
            peer.withdraw();
        });
        let mut transport = Transport::attach(client, "/dev/test").unwrap();
        let err = run(
            &mut transport,
            &mut card,
            None,
            &AtomicBool::new(false),
            &mut 0,
            &mut Attempt::new("/dev/test", 1),
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "card storage failure");
    });
    assert_eq!(card.calls, ["transmit", "delivered", "power off"]);
}

#[test]
fn shutdown_delivers_the_response_acknowledged_after_stop() {
    let (client, modem) = UnixStream::pair().unwrap();
    let stopped = AtomicBool::new(false);
    let mut card = Card::default();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let (mut peer, offer) = Peer::open(modem);
            peer.accept_and_power_up(&offer);

            peer.indicate(
                wire::APDU,
                &[
                    1, 4, 0, 1, 0, 0, 0, 2, 4, 0, 42, 0, 0, 0, 3, 2, 0, 0, 0, 0x10, 3, 0, 1, 0,
                    0xab,
                ],
            );
            let refused = peer.request();
            assert_eq!(&refused[9..11], &wire::APDU.to_le_bytes());
            assert_eq!(&refused[13..], wire::apdu_response(1, 42, None).unwrap());
            peer.reply(&refused, OK);

            peer.command(&[0, 0x84, 0, 0, 8]);
            let response = peer.response();
            stopped.store(true, Ordering::Relaxed);
            // Wake any receive already in progress before sending the final ACK.
            peer.indicate(0x26, &[1, 4, 0, 2, 0, 0, 0]);
            peer.command(&[0, 0x84, 0, 0, 8]);
            peer.reply(&response, OK);
            let final_segment = peer.request();
            assert_eq!(
                wire::field(&final_segment[13..], 3).unwrap(),
                1u32.to_le_bytes()
            );
            assert_eq!(
                wire::field(&final_segment[13..], 0x11).unwrap(),
                [1, 0, 0x90]
            );
            peer.reply(&final_segment, OK);
            peer.withdraw();
        });
        let mut transport = Transport::attach(client, "/dev/test").unwrap();
        run(
            &mut transport,
            &mut card,
            None,
            &stopped,
            &mut 0,
            &mut Attempt::new("/dev/test", 1),
        )
        .unwrap();
    });
    assert_eq!(card.calls, ["transmit", "delivered", "power off"]);
}

#[test]
fn reconnect_drops_unacknowledged_and_queued_commands_and_ignores_stale_replies() {
    let mut card = Card::default();
    let mut transaction = 0;
    let stopped = AtomicBool::new(false);
    let (client, modem) = UnixStream::pair().unwrap();
    let (offer, response) = std::thread::scope(|scope| {
        let modem = scope.spawn(|| {
            let (mut peer, offer) = Peer::open(modem);
            peer.accept_and_power_up(&offer);
            peer.command(&[0, 0x84, 0, 0, 8]);
            let response = peer.response();
            peer.command(&[0, 0x84, 0, 0, 16]);
            // Drop the link mid-response, with another command already queued.
            (offer, response)
        });
        let mut transport = Transport::attach(client, "/dev/test").unwrap();
        let failure = run(
            &mut transport,
            &mut card,
            None,
            &stopped,
            &mut transaction,
            &mut Attempt::new("/dev/test", 1),
        )
        .unwrap_err();
        assert_eq!(failure.kind(), io::ErrorKind::UnexpectedEof);
        modem.join().unwrap()
    });
    assert_eq!(card.calls, ["transmit", "abandoned", "power off"]);

    let (client, modem) = UnixStream::pair().unwrap();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let (mut peer, next_offer) = Peer::open(modem);
            // The proxy has reissued the same CID and may forward old replies.
            assert_ne!(&offer[7..9], &next_offer[7..9]);
            peer.reply(&offer, &[2, 4, 0, 1, 0, 3, 0]);
            peer.accept_and_power_up(&next_offer);
            peer.command(&[0, 0x84, 0, 0, 4]);
            let first = peer.response();
            peer.reply(&response, &[2, 4, 0, 1, 0, 3, 0]);
            peer.reply(&first, OK);
            let last = peer.response();
            stopped.store(true, Ordering::Relaxed);
            peer.reply(&last, OK);
            peer.withdraw();
        });
        let mut transport = Transport::attach(client, "/dev/test").unwrap();
        run(
            &mut transport,
            &mut card,
            None,
            &stopped,
            &mut transaction,
            &mut Attempt::new("/dev/test", 1),
        )
        .unwrap();
    });
    assert_eq!(card.calls[3..], ["transmit", "delivered", "power off"]);
}

// Keep this client independent of the implementation to exercise framing and
// partial requests from an independent client.
struct LocalClient(UnixStream);

impl LocalClient {
    fn send(&mut self, op: u8, body: &[u8]) {
        self.0
            .write_all(&((body.len() + 2) as u32).to_be_bytes())
            .unwrap();
        self.0.write_all(&[1, op]).unwrap();
        self.0.write_all(body).unwrap();
    }

    fn receive(&mut self, status: u8) -> Vec<u8> {
        let mut prefix = [0; 4];
        self.0.read_exact(&mut prefix).unwrap();
        let mut reply = vec![0; u32::from_be_bytes(prefix) as usize];
        self.0.read_exact(&mut reply).unwrap();
        assert_eq!(&reply[..2], &[1, status]);
        reply.split_off(2)
    }

    fn request(&mut self, op: u8, body: &[u8]) -> Vec<u8> {
        self.send(op, body);
        self.receive(0)
    }
}

#[test]
fn local_reads_share_the_live_card_and_switch_only_after_withdrawal() {
    for handoff in [
        Handoff::Rejected,
        Handoff::Contended,
        Handoff::Disconnected,
        Handoff::Accepted,
    ] {
        local_handoff(handoff);
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Handoff {
    Rejected,
    Contended,
    Disconnected,
    Accepted,
}

pub(super) fn create_operational_card(path: &std::path::Path) -> [u8; 10] {
    let mut config = factory();
    let profile = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../vesta-testkit/fixtures/rsp/sgp23-operational1.der");
    let target = vesta_profile::swap_iccid_nibbles(
        profile_iccid(&std::fs::read(&profile).unwrap()).unwrap(),
    );
    config.factory_test_profiles.push(profile);
    vesta_host::create_card(path, &config).unwrap();
    target
}

fn local_handoff(handoff: Handoff) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("card.redb");
    let target = create_operational_card(&path);
    let notification = der::wrap(0x30, &vec![0xab; 4646]);
    seed_notification(&path, 16, &[0xbf, 0x2f, 0], &notification).unwrap();
    let expected = der::wrap(0xbf2b, &der::wrap(0xa0, &notification));
    assert_eq!(expected.len(), 4659);
    let mut card = open_reader(&path);
    let mut server =
        local::Server::listen(dir.path(), "/dev/null", 1, LocalManagement::default()).unwrap();
    let mut client = LocalClient(UnixStream::connect(server.path()).unwrap());
    client
        .0
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let (remote, modem) = UnixStream::pair().unwrap();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let (mut peer, offer) = Peer::open(modem);
            peer.accept_and_power_up(&offer);
            assert_eq!(&client.request(1, &[])[..2], &[1, 0]);
            assert_eq!(peer.exchange(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
            let select = [&[1, 0xa4, 4, 12, 16][..], &vesta_card::ISDR].concat();
            assert_eq!(peer.exchange(&select), [0x69, 0x85]);
            let partial = [&[1, 0xa4, 4, 0, 12][..], &vesta_card::ISDR[..12]].concat();
            assert_eq!(peer.exchange(&partial), [0x69, 0x85]);
            assert_eq!(
                peer.exchange(&[0x80, 0xaa, 0, 0, 5, 0xa9, 3, 0x83, 1, 0]),
                [0x90, 0]
            );
            let description = client.request(1, &[]);
            assert_eq!(&description[..2], &[1, 1]);
            // A card without signing credentials still supports inventory and switching.
            assert_eq!(client.request(5, &[]), [0]);
            assert_eq!(&description[26..42], &factory().eid.into_bytes());
            assert_eq!(&description[42..52], &[0xff; 10]);
            assert_eq!(&description[52..], b"/dev/null");
            let token = &description[2..18];
            client.send(2, &[0; 16]);
            client.receive(2);
            client.request(2, token);
            // A QMI ACK delivers just one TPDU. No local card access is
            // allowed until the modem has collected the MF file control data.
            peer.command(&[0, 0xa4, 0, 4, 2, 0x3f, 0]);
            let select = peer.response();
            let sw = &wire::field(&select[13..], 0x11).unwrap()[2..];
            assert_eq!(sw[0], 0x61);
            client.send(1, &[]);
            client.receive(3);
            peer.reply(&select, OK);
            client.send(5, &[]);
            client.receive(3);
            client.send(3, &parse_hex_octets("81e2910006bf3e035c015a00").unwrap());
            client.receive(3);
            client.request(4, &[]);
            client.send(2, token);
            client.receive(3);
            let fcp = peer.exchange(&[0, 0xc0, 0, 0, sw[1]]);
            let data = fcp.strip_suffix(&[0x90, 0]).unwrap();
            assert_eq!(data.len(), usize::from(sw[1]));
            assert!(!der::single(data, 0x62).unwrap().is_empty());
            client.request(2, token);
            client.send(3, &parse_hex_octets("81e2910003bf2e0000").unwrap());
            client.receive(4);
            let mut response = client.request(
                3,
                &parse_hex_octets("81e2910008bf2b05a00380010100").unwrap(),
            );
            for (index, chunk) in expected.chunks(256).enumerate() {
                let (data, status) = response.split_at(response.len() - 2);
                assert_eq!(data, chunk);
                let remaining = expected.len() - 256 * index - chunk.len();
                if remaining == 0 {
                    assert_eq!(status, [0x90, 0]);
                    break;
                }
                assert_eq!(status, [0x61, remaining.min(256) as u8]);
                if index == 0 {
                    assert_eq!(peer.exchange(&[0, 0x70, 0x80, 1, 0]), [0x90, 0]);
                }
                response = client.request(3, &[0x81, 0xc0, 0, 0, status[1]]);
            }
            let remove = parse_hex_octets("81e2910006bf300380010100").unwrap();
            assert_eq!(
                client.request(3, &remove),
                [0xbf, 0x30, 3, 0x80, 1, 0, 0x90, 0]
            );
            assert_eq!(
                client.request(3, &remove),
                [0xbf, 0x30, 3, 0x80, 1, 1, 0x90, 0]
            );
            peer.indicate(0x27, &[1, 4, 0, 1, 0, 0, 0]);
            let reset = peer.request();
            peer.reply(&reset, OK);
            client.send(3, &[0x81, 0xc0, 0, 0, 0]);
            client.receive(2);
            client.request(4, &[]);
            assert_eq!(peer.exchange(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
            let fresh = client.request(1, &[]);
            assert_ne!(&fresh[2..18], token);
            client.request(2, &fresh[2..18]);
            let mut command = parse_hex_octets("81e2910014bf3111a00c5a0a").unwrap();
            command.extend(target);
            command.extend([0x81, 1, 0, 0]);
            client.send(3, &command);
            match handoff {
                Handoff::Accepted => {
                    peer.withdraw();
                    assert_eq!(client.receive(0), [0xbf, 0x31, 3, 0x80, 1, 0, 0x90, 0]);
                }
                Handoff::Rejected => {
                    let withdraw = peer.request();
                    peer.reply(&withdraw, &[2, 4, 0, 1, 0, 3, 0]);
                    client.receive(3);
                }
                Handoff::Contended => {
                    let _withdraw = peer.request();
                    peer.command(&[0, 0x70, 0, 0, 1]);
                    client.receive(3);
                }
                Handoff::Disconnected => {
                    let withdraw = peer.request();
                    drop(client);
                    peer.reply(&withdraw, OK);
                    let release = peer.request();
                    assert_eq!(&release[8..10], &[0x23, 0]);
                }
            }
        });
        let mut transport = Transport::attach(remote, "/dev/test").unwrap();
        let result = run(
            &mut transport,
            &mut card,
            Some(&mut server),
            &AtomicBool::new(false),
            &mut 0,
            &mut Attempt::new("/dev/test", 1),
        );
        drop(transport);
        server.invalidate().unwrap();
        if matches!(handoff, Handoff::Accepted | Handoff::Disconnected) {
            let change = result.unwrap().unwrap();
            server.complete_handoff(change, &mut card, &AtomicBool::new(false));
        } else {
            assert!(result.is_err());
        }
    });
    drop(card);
    let mut reader = open_reader(&path);
    reader.power_on();
    reader.set_protocol(vesta_ccid::Protocol::T0);
    assert_eq!(
        local::inspect_active(&mut reader),
        (handoff == Handoff::Accepted).then_some(target)
    );
    reader.power_off();
}

#[cfg(feature = "rsp-v3")]
#[test]
fn multi_port_local_management_is_rejected_before_opening_the_modem() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mep.redb");
    let mut config = factory();
    config.ports = Some(vesta_host::MepPorts {
        mode: vesta_host::MepMode::B,
        total: 2,
    });
    vesta_host::create_card(&path, &config).unwrap();
    let card = vesta_host::Card::open(&path, Default::default()).unwrap();
    let err = serve(
        vesta_host::cli_support::into_reader(card),
        "/dev/nonexistent",
        1,
        Some(LocalManagement::default()),
        TransportMode::Proxy,
        &AtomicBool::new(true),
    )
    .unwrap_err();
    assert_eq!(err.to_string(), "local ES10 requires a single-port card");
}

#[test]
fn only_access_denied_on_the_pending_offer_reports_offer_denied() {
    const DENIED: &[u8] = &[2, 4, 0, 1, 0, 0x52, 0];

    fn progress(reply: impl FnOnce(&mut Peer, &[u8]) + Send) -> Progress {
        let (client, modem) = UnixStream::pair().unwrap();
        let mut attempt = Attempt::new("/dev/test", 1);
        std::thread::scope(|scope| {
            scope.spawn(move || {
                let (mut peer, offer) = Peer::open(modem);
                reply(&mut peer, &offer);
                assert_eq!(&peer.request()[8..10], &[0x23, 0]); // Release CID.
            });
            let mut transport = Transport::attach(client, "/dev/test").unwrap();
            run(
                &mut transport,
                &mut Card::default(),
                None,
                &AtomicBool::new(false),
                &mut 0,
                &mut attempt,
            )
            .unwrap_err();
        });
        attempt.progress
    }

    let denied = progress(|peer, offer| peer.reply(offer, DENIED));
    assert_eq!(denied, Progress::OfferDenied);

    let other = progress(|peer, offer| {
        let mut stale = offer.to_vec();
        stale[7] ^= 1;
        peer.reply(&stale, DENIED);
        let mut unrelated = offer.to_vec();
        unrelated[9..11].copy_from_slice(&wire::APDU.to_le_bytes());
        peer.reply(&unrelated, DENIED);
        peer.reply(offer, &[2, 4, 0, 1, 0, 3, 0]);
    });
    assert_eq!(other, Progress::Connecting);

    let reset = progress(|peer, offer| {
        peer.reply(offer, OK);
        peer.indicate(0x23, &[1, 4, 0, 1, 0, 0, 0]);
        let reset = peer.request();
        assert_eq!(&reset[9..11], &wire::EVENT.to_le_bytes());
        peer.reply(&reset, DENIED);
    });
    assert_eq!(reset, Progress::Accepted);

    let apdu = progress(|peer, offer| {
        peer.accept_and_power_up(offer);
        peer.command(&[0, 0x84, 0, 0, 8]);
        let response = peer.response();
        peer.reply(&response, DENIED);
    });
    assert_eq!(apdu, Progress::Accepted);
}
