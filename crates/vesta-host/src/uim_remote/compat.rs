//! Private Remote UIM application. See docs/design/uim-remote-compat.md.
use super::RemoteCard;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};
use vesta_ccid::ReaderCard;
use vesta_profile::apdu::CommandBody;

const AID: &[u8; 16] = b"\xf0VESTA-ISDR-QMI\x01";
const MAGIC: &[u8; 4] = b"VST1";
const MAX_FRAME: usize = 8192;
const OVERHEAD: usize = 16 + 32;
const PAGE: usize = 256 - OVERHEAD;
const TTL: Duration = Duration::from_secs(30);

#[derive(Default)]
pub(super) struct Compat {
    channels: BTreeMap<u8, Channel>,
}

#[derive(Default)]
struct Channel {
    next_id: Option<u32>,
    framed: bool,
    cache: Option<Cached>,
}

struct Cached {
    created: Instant,
    id: u32,
    command: Vec<u8>,
    raw: Vec<u8>,
}

// Only unmodified card responses can acknowledge direct OTA receipts.
// Private ISD-R frames, cached reads and modem replays never do.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Receipt {
    Pending,
    None,
}

fn short_data(cmd: &[u8]) -> Option<&[u8]> {
    let body = CommandBody::parse(cmd.get(4..)?)?;
    (!body.extended && !body.data.is_empty() && matches!(body.le, None | Some(256)))
        .then_some(body.data)
}

fn success(reply: &[u8]) -> bool {
    matches!(reply, [.., 0x61 | 0x91, _] | [.., 0x90, 0])
}

impl Compat {
    pub(super) fn expire(&mut self) {
        for channel in self.channels.values_mut() {
            if channel
                .cache
                .as_ref()
                .is_some_and(|v| v.created.elapsed() >= TTL)
            {
                channel.cache = None;
            }
        }
    }

    pub(super) fn transmit(
        &mut self,
        card: &mut impl RemoteCard,
        cmd: &[u8],
    ) -> (Vec<u8>, Receipt) {
        // REFRESH, termination and receipt delivery can close a channel
        // between requests. Check the card before serving any cached bytes.
        self.channels
            .retain(|&number, _| card.isdr_selected(number));
        let &[cla, ins, p1, p2, ..] = cmd else {
            return (card.transmit(cmd), Receipt::Pending);
        };
        let number = if cla & 0x40 == 0 {
            cla & 3
        } else {
            4 + (cla & 15)
        };
        if ins == 0xe2 && matches!(cla, 0x81..=0x83 | 0xc0..=0xcf) {
            if let Some(channel) = self.channels.get_mut(&number) {
                return (channel.store(card, cmd), Receipt::None);
            }
        }

        let reply = match (cla, ins, p1) {
            (1..=3 | 0x40..=0x4f, 0xa4, _) => {
                let private = p1 == 4 && short_data(cmd) == Some(AID);
                let reply = if private {
                    let mut select = cmd.to_vec();
                    select[5..5 + AID.len()].copy_from_slice(&vesta_card::ISDR);
                    card.transmit(&select)
                } else {
                    card.transmit(cmd)
                };
                if private && success(&reply) {
                    self.channels.insert(number, Channel::default());
                } else if success(&reply) || matches!(reply.as_slice(), [.., 0x62, 0x83 | 0x85]) {
                    // SELECT can change the current file even with a lifecycle warning.
                    self.channels.remove(&number);
                }
                reply
            }
            (0..=3 | 0x40..=0x4f, 0x70, 0x80) => {
                let reply = card.transmit(cmd);
                if success(&reply) {
                    self.channels.remove(&p2);
                }
                reply
            }
            (0x80, 0x7c, 0 | 1 | 4) => {
                let reply = card.transmit(cmd);
                // T=0 RESET LSI has already reset the port when it requests a corrected Le.
                if success(&reply) || p1 == 1 && matches!(reply.as_slice(), [0x6c, _]) {
                    self.channels.clear();
                }
                reply
            }
            _ => card.transmit(cmd),
        };
        (reply, Receipt::Pending)
    }
}

impl Channel {
    fn store(&mut self, card: &mut impl ReaderCard, cmd: &[u8]) -> Vec<u8> {
        let Some(data) = short_data(cmd) else {
            return vec![0x67, 0];
        };
        let cmd = &cmd[..5 + data.len()]; // Case 4S omits Le on the T=0 link.
        if cmd[2] == 0x7e {
            return self.control(cmd);
        }
        let Some(id) = self.next_id else {
            return vec![0x69, 0x85];
        };
        if !matches!(cmd[2], 0x11 | 0x91) {
            return vec![0x6a, 0x86];
        }
        self.cache = None;
        self.next_id = Some(id.wrapping_add(1));
        let Some(raw) = collect(card, cmd) else {
            return Vec::new();
        };
        let mut reply = frame(cmd, id, &raw, 0, self.framed);
        // Allow the modem to FETCH a proactive command once, even in page mode.
        match raw.as_slice() {
            [.., 0x91, le] => reply.extend([0x91, *le]),
            _ => reply.extend([0x90, 0]),
        }
        self.cache = Some(Cached {
            created: Instant::now(),
            id,
            command: cmd.to_vec(),
            raw,
        });
        reply
    }

    fn control(&mut self, cmd: &[u8]) -> Vec<u8> {
        let data = &cmd[5..];
        let mut reply = match (cmd[3], data) {
            (0, [b'V', b'S', b'T', b'1', a, b, c, d]) if self.next_id.is_none() => {
                let id = u32::from_be_bytes([*a, *b, *c, *d]);
                if id == 0 {
                    return vec![0x6a, 0x80];
                }
                self.next_id = Some(id);
                let mut caps = MAGIC.to_vec();
                caps.push(3);
                caps.extend((MAX_FRAME as u16).to_be_bytes());
                caps
            }
            _ if self.next_id.is_none() => return vec![0x69, 0x85],
            (1, data) if data == MAGIC => {
                let mut sample: Vec<u8> = (0..974).map(|i| (i % 251) as u8).collect();
                sample.extend([0x90, 0]);
                frame(cmd, 0, &sample, 0, true)
            }
            (2, [mode @ (1 | 2)]) => {
                self.framed = *mode == 2;
                Vec::new()
            }
            (3, data) if data.len() == 8 => {
                let Some(cache) = &self.cache else {
                    return vec![0x69, 0x85];
                };
                let offset = u32::from_be_bytes(data[4..].try_into().unwrap()) as usize;
                if cache.created.elapsed() >= TTL
                    || data[..4] != cache.id.to_be_bytes()
                    || offset >= cache.raw.len()
                {
                    return vec![0x6a, 0x86];
                }
                frame(&cache.command, cache.id, &cache.raw, offset, false)
            }
            _ => return vec![0x6a, 0x80],
        };
        reply.extend([0x90, 0]);
        reply
    }
}

fn collect(card: &mut impl ReaderCard, cmd: &[u8]) -> Option<Vec<u8>> {
    let mut raw = Vec::new();
    let mut part = card.transmit(cmd);
    // At most 256 GET RESPONSE commands for 65536 bytes, even on a stuck card.
    for reads in 0..=256 {
        let [data @ .., sw1, sw2] = part.as_slice() else {
            return None;
        };
        if raw.len() + data.len() > 65536 {
            return None;
        }
        raw.extend(data);
        if *sw1 != 0x61 {
            raw.extend([*sw1, *sw2]);
            return Some(raw);
        }
        if reads == 256 || raw.len() == 65536 {
            return None;
        }
        part = card.transmit(&[cmd[0], 0xc0, 0, 0, *sw2]);
    }
    None
}

fn frame(cmd: &[u8], id: u32, raw: &[u8], offset: usize, whole: bool) -> Vec<u8> {
    let end = if whole && raw.len() + OVERHEAD <= MAX_FRAME {
        raw.len()
    } else {
        raw.len().min(offset + PAGE)
    };
    let length = OVERHEAD + end - offset;
    let size = if length > 256 {
        length.next_multiple_of(256)
    } else {
        length
    };
    let mut reply = Vec::with_capacity(size + 2);
    reply.extend(MAGIC);
    reply.extend(id.to_be_bytes());
    reply.extend((raw.len() as u32).to_be_bytes());
    reply.extend((offset as u32).to_be_bytes());
    reply.extend(&raw[offset..end]);
    let mut hash = Sha256::new();
    hash.update(cmd);
    hash.update(&reply);
    reply.extend(hash.finalize());
    reply.resize(size, 0);
    reply
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whole_frame_limit_includes_header_and_digest() {
        let cmd = [0x81, 0xe2, 0x91, 0, 1, 0];
        for (len, size) in [(208, 256), (209, 512), (8144, 8192), (8145, 256)] {
            let mut raw = vec![0x55; len - 2];
            raw.extend([0x6a, 0x80]);
            let reply = frame(&cmd, 42, &raw, 0, true);
            assert_eq!(reply.len(), size);
            let end = 16 + if len > 8144 { 208 } else { len };
            assert_eq!(&reply[16..end], &raw[..end - 16]);
            let digest = crate::crypto::sha256(&[&cmd[..], &reply[..end]].concat());
            assert_eq!(&reply[end..end + 32], &digest);
            assert!(reply[end + 32..size].iter().all(|&b| b == 0));
        }
    }

    #[test]
    fn probe_preserves_mode_and_request_id_and_excludes_le_from_digest() {
        let mut channel = Channel::default();
        assert_eq!(
            channel.control(b"\x81\xe2\x7e\x00\x08VST1\0\0\0\0"),
            [0x6a, 0x80]
        );
        assert_eq!(
            channel.control(b"\x81\xe2\x7e\x00\x08VST1\0\0\0\x01"),
            b"VST1\x03\x20\x00\x90\x00"
        );
        let probe = b"\x81\xe2\x7e\x01\x04VST1\0";
        let mut expected = b"VST1\0\0\0\0\0\0\x03\xd0\0\0\0\0".to_vec();
        expected.extend((0..974).map(|i| (i % 251) as u8));
        expected.extend([0x90, 0]);
        let digest = crate::crypto::sha256(&[&probe[..9], &expected].concat());
        expected.extend(digest);
        expected.extend([0x90, 0]);

        struct NoCard;
        impl ReaderCard for NoCard {
            fn power_on(&mut self) -> Vec<u8> {
                unreachable!()
            }
            fn power_off(&mut self) {
                unreachable!()
            }
            fn transmit(&mut self, _: &[u8]) -> Vec<u8> {
                unreachable!()
            }
        }
        assert!(!channel.framed);
        for mode in [2, 1] {
            assert_eq!(channel.control(&[0x81, 0xe2, 0x7e, 2, 1, mode]), [0x90, 0]);
            assert_eq!(channel.store(&mut NoCard, probe), expected);
            assert_eq!(channel.framed, mode == 2);
            assert_eq!(channel.next_id, Some(1));
        }
    }

    #[test]
    fn read_is_bound_to_the_latest_request_and_channel() {
        struct Card;
        impl RemoteCard for Card {
            fn isdr_selected(&self, _: u8) -> bool {
                true
            }
        }
        impl ReaderCard for Card {
            fn power_on(&mut self) -> Vec<u8> {
                unreachable!()
            }
            fn power_off(&mut self) {
                unreachable!()
            }
            fn transmit(&mut self, cmd: &[u8]) -> Vec<u8> {
                match cmd {
                    [0x4f, 0xa4, 4, 12, 16, aid @ ..] if aid == vesta_card::ISDR => vec![0x90, 0],
                    [0xcf, 0xe2, 0x91, 0, 1, 1] => vec![0x6a, 0x80],
                    [0, 0x70, 0x80, 19, 0] => vec![0x90, 0],
                    [0, 0x70, 0x80, 19, 1] => vec![0x67, 0],
                    [0x4f, 0xa4, 4, 12, 1, 1] => vec![0x6a, 0x82],
                    [0xcf, 0xa4, ..] | [0x80, 0x70, ..] | [0x80, 0x7c, 3, ..] => vec![0x90, 0],
                    _ => panic!("unexpected card command {cmd:x?}"),
                }
            }
        }
        let mut compat = Compat::default();
        let mut card = Card;
        let select = b"\x4f\xa4\x04\x0c\x10\xf0VESTA-ISDR-QMI\x01";
        let hello = b"\xcf\xe2\x7e\x00\x08VST1\xff\xff\xff\xff";
        let cmd = [0xcf, 0xe2, 0x91, 0, 1, 1];
        let mut read = [0xcf, 0xe2, 0x7e, 3, 8, 255, 255, 255, 255, 0, 0, 0, 0];
        assert_eq!(compat.transmit(&mut card, select).0, [0x90, 0]);
        assert_eq!(compat.transmit(&mut card, &cmd).0, [0x69, 0x85]);
        assert_eq!(
            compat.transmit(&mut card, hello).0,
            b"VST1\x03\x20\x00\x90\x00"
        );
        let first = compat.transmit(&mut card, &cmd).0;
        assert_eq!(&first[16..18], &[0x6a, 0x80]);
        assert_eq!(compat.transmit(&mut card, &read).0, first);
        for unrelated in [
            &[0, 0x70, 0x80, 19, 1][..],
            &[0x4f, 0xa4, 4, 12, 1, 1],
            &[0xcf, 0xa4, 4, 12, 1, 1],
            &[0x80, 0x70, 0x80, 19, 0],
            &[0x80, 0x7c, 3, 0, 0],
        ] {
            compat.transmit(&mut card, unrelated);
            assert_eq!(compat.transmit(&mut card, &read).0, first);
        }
        let next = compat.transmit(&mut card, &cmd).0;
        assert_eq!(compat.transmit(&mut card, &read).0, [0x6a, 0x86]);
        read[5..9].fill(0);
        assert_eq!(compat.transmit(&mut card, &read).0, next);
        read[12] = 2;
        assert_eq!(compat.transmit(&mut card, &read).0, [0x6a, 0x86]);
        read[12] = 0;
        compat
            .channels
            .get_mut(&19)
            .unwrap()
            .cache
            .as_mut()
            .unwrap()
            .created -= TTL;
        compat.expire();
        assert_eq!(compat.transmit(&mut card, &read).0, [0x69, 0x85]);
        compat.transmit(&mut card, &[0, 0x70, 0x80, 19, 0]);
        assert!(compat.channels.is_empty());
    }

    #[test]
    fn selection_and_port_changes_drop_previous_session() {
        struct Card;
        impl RemoteCard for Card {
            fn isdr_selected(&self, _: u8) -> bool {
                true
            }
        }
        impl ReaderCard for Card {
            fn power_on(&mut self) -> Vec<u8> {
                unreachable!()
            }
            fn power_off(&mut self) {
                unreachable!()
            }
            fn transmit(&mut self, cmd: &[u8]) -> Vec<u8> {
                match cmd {
                    [1, 0xa4, 4, 12, 16, aid @ ..] if aid == vesta_card::ISDR => vec![0x90, 0],
                    [1, 0xa4, 0, 12, ..] => vec![0x62, 0x83],
                    [0x80, 0x7c, 1, ..] => vec![0x6c, 0x10],
                    [0x80, 0x7c, 0, ..] => vec![0x90, 0],
                    [0x80, 0x7c, 4, ..] => vec![0x61, 8],
                    _ => panic!("unexpected card command {cmd:x?}"),
                }
            }
        }
        let mut compat = Compat::default();
        for cmd in [
            &[&[1, 0xa4, 4, 12, 16][..], &vesta_card::ISDR].concat()[..],
            &[1, 0xa4, 0, 12, 2, 0x3f, 0],
            &[0x80, 0x7c, 0, 1, 0],
            &[0x80, 0x7c, 1, 1, 0],
            &[0x80, 0x7c, 4, 0, 1, 1],
        ] {
            compat.transmit(&mut Card, b"\x01\xa4\x04\x0c\x10\xf0VESTA-ISDR-QMI\x01");
            assert!(compat.channels.contains_key(&1));
            compat.transmit(&mut Card, cmd);
            assert!(compat.channels.is_empty());
        }
    }
}
