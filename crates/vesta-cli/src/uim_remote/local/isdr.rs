//! One synchronous ES10 segment on a card-assigned logical channel.
//! Never retain a physical channel or an unread response across socket polls.
use super::Status::{self, Busy, Failed, Invalid};
use vesta_card::{der, ISDR};
use vesta_ccid::T0Transport;
use vesta_host::{cli_support::ReaderBackend, Protocol};

const EID: &[u8] = &[0xbf, 0x3e, 3, 0x5c, 1, 0x5a];
const PROFILE_STATES: &[u8] = &[0xbf, 0x2d, 5, 0x5c, 3, 0x5a, 0x9f, 0x70];
// The card's BF2D can carry a three-octet length, plus tag, length and SW.
const MAX_RESPONSE: usize = 0xff_ffff + 6 + 2;

pub(super) fn eid(reader: &mut impl ReaderBackend) -> Result<[u8; 16], Status> {
    let reply = exchange(reader, Protocol::T0, EID)?;
    let value = der::single(metadata(&reply)?, 0xbf3e).map_err(|_| Failed)?;
    der::single(value, 0x5a)
        .map_err(|_| Failed)?
        .try_into()
        .map_err(|_| Failed)
}

pub(super) fn active_iccid(
    reader: &mut impl ReaderBackend,
    protocol: Protocol,
) -> Result<Option<[u8; 10]>, Status> {
    let reply = exchange(reader, protocol, PROFILE_STATES)?;
    parse_active(metadata(&reply)?).map_err(|_| Failed)
}

fn metadata(reply: &[u8]) -> Result<&[u8], Status> {
    match reply {
        [data @ .., 0x90, 0] => Ok(data),
        [0x69, 0x85] | [0x93, 0] | [.., 0x91, _] => Err(Busy),
        _ => Err(Failed),
    }
}

fn parse_active(data: &[u8]) -> vesta_card::Result<Option<[u8; 10]>> {
    let mut entries = der::single(der::single(data, 0xbf2d)?, 0xa0)?;
    let mut active = None;
    while !entries.is_empty() {
        let mut fields = der::next(&mut entries, 0xe3)?.value;
        let iccid = der::next(&mut fields, 0x5a)?
            .value
            .try_into()
            .map_err(|_| vesta_card::Sw::DATA)?;
        match der::single(fields, 0x9f70)? {
            [0] => (),
            [1] if active.is_none() => active = Some(iccid),
            _ => return Err(vesta_card::Sw::DATA),
        }
    }
    Ok(active)
}

/// Return the complete STORE DATA response, including card-level rejections.
pub(super) fn exchange(
    reader: &mut impl ReaderBackend,
    protocol: Protocol,
    request: &[u8],
) -> Result<Vec<u8>, Status> {
    if !(1..=256 * 255).contains(&request.len()) {
        return Err(Invalid);
    }
    if (0..=19).any(|n| reader.isdr_selected(n)) {
        return Err(Busy);
    }
    let mut link = Link {
        reader,
        t0: (protocol == Protocol::T0).then(T0Transport::default),
    };
    let open = link.command(&[0, 0x70, 0, 0, 1])?;
    let channel = match open.as_slice() {
        [n @ 1..=19, 0x90, 0] | [n @ 1..=19, 0x91, _] => *n,
        [0x6a, 0x81] | [0x69, 0x85] | [0x93, 0] => return Err(Busy),
        _ => return Err(Failed),
    };
    // OPEN may have allocated the channel and simultaneously advertised FETCH.
    // Always close our channel, even if SELECT, STORE DATA or paging failed.
    let result = if open[1] == 0x91 {
        Err(Busy)
    } else {
        link.store(channel, request)
    };
    match link.command(&[0, 0x70, 0x80, channel])?.as_slice() {
        [0x90, 0] | [0x91, _] => result,
        _ => Err(Failed),
    }
}

struct Link<'a, C> {
    reader: &'a mut C,
    t0: Option<T0Transport>,
}

impl<C: ReaderBackend> Link<'_, C> {
    fn command(&mut self, apdu: &[u8]) -> Result<Vec<u8>, Status> {
        let mut send = |tpdu: &[u8]| {
            if self.reader.failed() {
                return Err(Failed);
            }
            let reply = vesta_ccid::PendingResponse::new(self.reader.transmit(tpdu));
            if !(2..=258).contains(&reply.as_bytes().len()) {
                reply.abandon(self.reader);
                return Err(Failed);
            }
            let bytes = reply.deliver(self.reader);
            if self.reader.failed() {
                return Err(Failed);
            }
            Ok(bytes)
        };
        match &mut self.t0 {
            Some(t0) => t0.try_transmit(apdu, send),
            None => send(apdu),
        }
    }

    fn store(&mut self, channel: u8, request: &[u8]) -> Result<Vec<u8>, Status> {
        let cla = if channel < 4 {
            channel
        } else {
            0x40 | (channel - 4)
        };
        let mut command = Vec::with_capacity(261);
        command.extend([cla, 0xa4, 4, 0x0c, ISDR.len() as u8]);
        command.extend(ISDR);
        match self.command(&command)?.as_slice() {
            [0x90, 0] if self.reader.isdr_selected(channel) => (),
            [0x69, 0x85] | [0x93, 0] | [0x91, _] => return Err(Busy),
            _ => return Err(Failed),
        }
        let cla = cla | 0x80;
        let mut blocks = request.chunks(255).enumerate();
        while let Some((index, data)) = blocks.next() {
            let last = blocks.len() == 0;
            command.clear();
            command.extend([
                cla,
                0xe2,
                if last { 0x91 } else { 0x11 },
                index as u8,
                data.len() as u8,
            ]);
            command.extend_from_slice(data);
            command.push(0);
            let reply = self.command(&command)?;
            if last || reply != [0x90, 0] {
                return self.collect(cla, reply);
            }
        }
        Err(Invalid)
    }

    fn collect(&mut self, cla: u8, mut reply: Vec<u8>) -> Result<Vec<u8>, Status> {
        while let [.., 0x61, le] = reply.as_slice() {
            let page = self.command(&[cla, 0xc0, 0, 0, *le])?;
            let limit = if *le == 0 { 256 } else { usize::from(*le) };
            if page.len() > limit + 2 || matches!(page.as_slice(), [0x61, _]) {
                return Err(Failed);
            }
            reply.truncate(reply.len() - 2);
            if reply.len() + page.len() > MAX_RESPONSE {
                return Err(Failed);
            }
            reply.extend(page);
        }
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reader_tests::{factory, open_reader};
    use vesta_ccid::ReaderCard;
    use vesta_host::cli_support::seed_notification;

    #[test]
    fn exhausted_channels_and_an_existing_selection_are_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("card.redb");
        let config = factory();
        vesta_host::create_card(&path, &config).unwrap();
        let mut reader = open_reader(&path);
        reader.power_on();
        reader.set_protocol(Protocol::T0.into());
        let open = [0, 0x70, 0, 0, 1];
        for n in 1..=3 {
            assert_eq!(reader.transmit(&open), [n, 0x90, 0]);
        }
        assert_eq!(eid(&mut reader), Err(Busy));
        assert_eq!(
            reader.transmit(&[0x80, 0xaa, 0, 0, 4, 0xa9, 2, 0x81, 0]),
            [0x90, 0]
        );
        for n in 4..=18 {
            assert_eq!(reader.transmit(&open), [n, 0x90, 0]);
        }
        let select = [&[1, 0xa4, 4, 0x0c, 16][..], &ISDR].concat();
        assert_eq!(reader.transmit(&select), [0x90, 0]);
        assert_eq!(eid(&mut reader), Err(Busy));
        assert!(reader.isdr_selected(1));
        assert_eq!(reader.transmit(&[1, 0xa4, 0, 0x0c, 2, 0x3f, 0]), [0x90, 0]);
        assert_eq!(eid(&mut reader), Ok(config.eid.into_bytes()));
        assert_eq!(reader.transmit(&open), [19, 0x90, 0]);
        reader.power_off();
    }

    #[test]
    fn store_blocks_and_long_responses_finish_before_the_channel_is_returned() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("card.redb");
        vesta_host::create_card(&path, &factory()).unwrap();
        let receipt = der::wrap(0x30, &vec![0x42; 600]);
        seed_notification(&path, 16, &[0xbf, 0x2f, 0], &receipt).unwrap();
        let request = der::wrap(0xbf2d, &der::wrap(0x5c, &vec![0x5a; 510]));
        let expected = der::wrap(0xbf2b, &der::wrap(0xa0, &receipt));
        let mut reader = open_reader(&path);
        for protocol in [Protocol::T0, Protocol::T1] {
            reader.power_on();
            reader.set_protocol(protocol.into());
            assert_eq!(active_iccid(&mut reader, protocol), Ok(None));
            assert_eq!(
                exchange(&mut reader, protocol, &request).unwrap(),
                [0xbf, 0x2d, 2, 0xa0, 0, 0x90, 0]
            );
            let retrieve = [0xbf, 0x2b, 5, 0xa0, 3, 0x80, 1, 1];
            let reply = exchange(&mut reader, protocol, &retrieve).unwrap();
            assert_eq!(metadata(&reply), Ok(expected.as_slice()));
            assert_eq!(
                exchange(&mut reader, protocol, &[0xbf, 0x3e, 0]).unwrap(),
                [0x6a, 0x80]
            );
            assert_eq!(reader.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
            reader.power_off();
        }
    }

    #[test]
    fn proactive_open_releases_the_channel_unless_delivery_poisoned_the_reader() {
        struct Reader {
            delivered: usize,
            fail_on_delivery: bool,
        }

        impl ReaderBackend for Reader {
            fn cold_atr(&self) -> Vec<u8> {
                unreachable!()
            }
            fn failed(&self) -> bool {
                self.fail_on_delivery && self.delivered != 0
            }
            fn isdr_selected(&self, _: u8) -> bool {
                false
            }
        }

        impl ReaderCard for Reader {
            fn power_on(&mut self) -> Vec<u8> {
                unreachable!()
            }
            fn power_off(&mut self) {
                unreachable!()
            }
            fn transmit(&mut self, command: &[u8]) -> Vec<u8> {
                match (self.delivered, command) {
                    (0, [0, 0x70, 0, 0, 1]) => vec![3, 0x91, 9],
                    (1, [0, 0x70, 0x80, 3, 0]) if !self.failed() => vec![0x91, 9],
                    _ => panic!("unexpected TPDU {command:02x?}"),
                }
            }
            fn response_delivered(&mut self, _: &[u8]) {
                self.delivered += 1;
            }
        }

        let mut reader = Reader {
            delivered: 0,
            fail_on_delivery: false,
        };
        assert_eq!(eid(&mut reader), Err(Busy));
        assert_eq!(reader.delivered, 2);
        let mut reader = Reader {
            delivered: 0,
            fail_on_delivery: true,
        };
        assert_eq!(eid(&mut reader), Err(Failed));
        assert_eq!(reader.delivered, 1);
    }

    #[test]
    fn reject_ambiguous_or_malformed_profile_state() {
        let entry = |state| {
            der::wrap(
                0xe3,
                &[der::wrap(0x5a, &[0x12; 10]), der::wrap(0x9f70, &[state])].concat(),
            )
        };
        let states = |entries: &[u8]| der::wrap(0xbf2d, &der::wrap(0xa0, entries));
        assert_eq!(
            parse_active(&states(&[entry(0), entry(1)].concat())),
            Ok(Some([0x12; 10]))
        );
        assert!(parse_active(&states(&[entry(1), entry(1)].concat())).is_err());
        assert!(parse_active(&states(&entry(2))).is_err());
        assert!(parse_active(&states(&der::wrap(0xe3, &der::wrap(0x5a, &[0x12; 10])))).is_err());
    }
}
