//! Drive the native QMUX stream as a proxy/modem peer, using a real SQLite card.
use super::*;
use crate::{cli::parse_hex_octets, runtime::personalisation};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;

struct Peer {
    socket: UnixStream,
    apdu_id: u32,
}

const OK: &[u8] = &[2, 4, 0, 0, 0, 0, 0];

impl Peer {
    fn open(socket: UnixStream) -> (Self, Vec<u8>) {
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
        assert_eq!(wire::field(&allocate[12..], 1).unwrap(), [0x32]);
        peer.reply(&allocate, &[OK, &[1, 2, 0, 0x32, 7]].concat());
        let offer = peer.request();
        assert_eq!(
            wire::field(&offer[13..], 1).unwrap(),
            [1, 0, 0, 0, 1, 0, 0, 0]
        );
        (peer, offer)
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
        let expected = crate::der::wrap(0xbf2b, &crate::der::wrap(0xa0, notification));
        let mut status = self.exchange(&parse_hex_octets("81e2910008bf2b05a003800115").unwrap());
        for chunk in expected.chunks(256) {
            assert_eq!(status, [0x61, chunk.len() as u8]);
            let mut reply = self.exchange(&[0x81, 0xc0, 0, 0, status[1]]);
            status = reply.split_off(chunk.len());
            assert_eq!(reply, chunk);
        }
        assert_eq!(status, [0x90, 0]);
    }

    fn check_paged_notification(&mut self, notification: &[u8]) {
        // Reuse the standard channel number with the private AID.
        assert_eq!(self.exchange(&[0, 0x70, 0x80, 1, 0]), [0x90, 0]);
        assert_eq!(self.exchange(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
        assert_eq!(
            self.exchange(b"\x01\xa4\x04\x0c\x10\xf0VESTA-ISDR-QMI\x01"),
            [0x90, 0]
        );
        assert_eq!(
            self.exchange(b"\x81\xe2\x7e\x00\x08VST1\x01\x02\x03\x04"),
            b"VST1\x03\x20\x00\x90\x00"
        );

        let store = parse_hex_octets("81e2910008bf2b05a003800115").unwrap();
        let mut raw = crate::der::wrap(0xbf2b, &crate::der::wrap(0xa0, notification));
        assert_eq!(raw.len(), 1364);
        raw.extend([0x90, 0]);
        let mut page = self.exchange(&store);
        for (index, chunk) in raw.chunks(208).enumerate() {
            let offset = ((index * 208) as u32).to_be_bytes();
            let mut read = vec![0x81, 0xe2, 0x7e, 3, 8, 1, 2, 3, 4];
            read.extend(offset);
            if index == 0 {
                // A reader can recover a lost first page without resending STORE DATA.
                assert_eq!(self.exchange(&read), page);
            } else {
                page = self.exchange(&read);
            }
            let mut expected = b"VST1\x01\x02\x03\x04".to_vec();
            expected.extend((raw.len() as u32).to_be_bytes());
            expected.extend(offset);
            expected.extend(chunk);
            let digest = openssl::sha::sha256(&[&store[..], &expected].concat());
            expected.extend(digest);
            expected.extend([0x90, 0]);
            assert_eq!(page, expected);
        }
    }
}

#[test]
fn modem_reads_eid_and_profile_inventory_from_the_offered_euicc() {
    check_inventory(None, false);
}

#[test]
fn compatibility_keeps_standard_isdr_and_pages_the_private_response() {
    check_inventory(None, true);
}

#[test]
#[ignore = "requires the public TS.48 package in VESTA_TS48_DER"]
fn modem_reads_preinstalled_profile_iccid() {
    let file = std::path::PathBuf::from(std::env::var_os("VESTA_TS48_DER").unwrap());
    check_inventory(Some(&file), false);
}

fn check_inventory(package: Option<&std::path::Path>, compat_enabled: bool) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("card.db");
    let eid = vesta_card::Eid::EXAMPLE.into_bytes();
    let packages: Vec<_> = package.into_iter().collect();
    personalisation::personalise(
        &path,
        eid,
        personalisation::Personalisation {
            factory_tests: &packages,
            ..Default::default()
        },
    )
    .unwrap();
    let expected_iccid = package.map(|p| {
        crate::runtime::wire_iccid(
            &crate::runtime::profile_image(&std::fs::read(p).unwrap()).unwrap(),
        )
    });
    let mut host = Host::open(&path, None).unwrap();
    // Match the 1364-byte RetrieveNotificationsList response seen over Remote UIM.
    let payload: Vec<_> = (0..=u8::MAX).cycle().take(1351).collect();
    let notification = crate::der::wrap(0x30, &payload);
    host.db
        .execute(
            "INSERT INTO notifications VALUES(21,16,x'bf2f00',?)",
            [&notification],
        )
        .unwrap();
    let (client, modem) = UnixStream::pair().unwrap();
    let stopped = AtomicBool::new(false);
    let mut advertised = false;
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
            let list =
                crate::der::single(inventory.strip_suffix(&[0x90, 0]).unwrap(), 0xbf2d).unwrap();
            let entries = crate::der::single(list, 0xa0).unwrap();
            if let Some(iccid) = expected_iccid {
                let entry = crate::der::single(entries, 0xe3).unwrap();
                assert_eq!(crate::der::single(entry, 0x5a).unwrap(), iccid);
            } else {
                assert!(entries.is_empty());
            }
            peer.check_long_notification(&notification);
            if compat_enabled {
                peer.check_paged_notification(&notification);
            }
            stopped.store(true, Ordering::Relaxed);
            peer.indicate(0x24, &[1, 4, 0, 1, 0, 0, 0]);
            peer.withdraw();
        });
        let mut transport = Transport::attach(client, "/dev/test").unwrap();
        run(
            &mut transport,
            &mut host,
            1,
            compat_enabled,
            &stopped,
            &mut 0,
            || advertised = true,
        )
        .unwrap();
    });
    assert!(advertised);
}

#[test]
fn shutdown_delivers_the_response_acknowledged_after_stop() {
    #[derive(Default)]
    struct Card {
        calls: Vec<&'static str>,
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

    let (client, modem) = UnixStream::pair().unwrap();
    let stopped = AtomicBool::new(false);
    let mut card = Card::default();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let (mut peer, offer) = Peer::open(modem);
            peer.reply(&offer, OK);
            peer.indicate(0x23, &[1, 4, 0, 1, 0, 0, 0]);
            let reset = peer.request();
            peer.reply(&reset, OK);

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
        run(&mut transport, &mut card, 1, false, &stopped, &mut 0, || {}).unwrap();
    });
    assert_eq!(card.calls, ["transmit", "delivered", "power off"]);
}
