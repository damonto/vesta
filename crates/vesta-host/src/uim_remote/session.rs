//! One modem slot and one powered card. QMI acknowledgements are part of delivery.
use super::compat::{Compat, Receipt};
use super::wire::{self, Command, Event};
use super::RemoteCard;
use std::{collections::VecDeque, io};
use vesta_ccid::Protocol;

pub(super) struct Request {
    pub message: u16,
    pub body: Vec<u8>,
}

struct Exchange {
    id: u32,
    command: Command,
    response: Vec<u8>,
    offset: usize,
    receipt: Receipt,
}

pub(super) struct Session<'a, C: RemoteCard> {
    card: &'a mut C,
    slot: u32,
    powered: bool,
    compat: Option<Compat>,
    queue: VecDeque<(u32, Command)>,
    exchange: Option<Exchange>,
    last: Option<Exchange>,
}

impl<'a, C: RemoteCard> Session<'a, C> {
    pub fn new(card: &'a mut C, slot: u32) -> Self {
        Self {
            card,
            slot,
            powered: false,
            compat: None,
            queue: VecDeque::new(),
            exchange: None,
            last: None,
        }
    }

    pub fn with_compat(mut self, enabled: bool) -> Self {
        self.compat = enabled.then(Compat::default);
        self
    }

    fn clear(&mut self) {
        if let Some(compat) = &mut self.compat {
            *compat = Compat::default();
        }
        if self
            .exchange
            .take()
            .is_some_and(|e| e.receipt == Receipt::Pending)
        {
            self.card.response_abandoned();
        }
        self.queue.clear();
        self.last = None;
    }

    pub fn down(&mut self) {
        self.clear();
        if self.powered {
            self.card.power_off();
            self.powered = false;
        }
    }

    pub fn power_up(&mut self, warm_reset: bool) -> io::Result<Request> {
        if warm_reset {
            self.clear();
        } else {
            self.down();
        }
        let atr = self.card.power_on();
        self.powered = true;
        let event = if (1..=32).contains(&atr.len()) {
            self.card.set_protocol(Protocol::T0);
            Event::CardReset(&atr)
        } else {
            self.down();
            Event::CardError
        };
        Ok(Request {
            message: wire::EVENT,
            body: wire::event(self.slot, event)?,
        })
    }

    pub fn enqueue(&mut self, id: u32, command: Command) -> io::Result<()> {
        log::debug!("Remote UIM slot={} APDU id={id}", self.slot);
        if let Some((_, previous)) = self.queue.iter().find(|(queued, _)| *queued == id) {
            return same_command(previous, &command);
        }
        if let Some(current) = self.exchange.as_ref().filter(|e| e.id == id) {
            return same_command(&current.command, &command);
        }
        // The modem chooses the APDU token. Some firmware wraps it after 255
        // even though the wire field is four bytes wide.
        if self.queue.len() >= 32 {
            return Err(io::Error::other("modem APDU queue full"));
        }
        self.queue.push_back((id, command));
        Ok(())
    }

    /// Called only when the preceding request has completed or been superseded.
    pub fn next(&mut self) -> io::Result<Option<Request>> {
        if let Some(compat) = &mut self.compat {
            compat.expire();
        }
        if self.exchange.is_none() {
            let Some((id, command)) = self.queue.pop_front() else {
                return Ok(None);
            };
            let exchange = if let Some(mut last) = self.last.take().filter(|e| e.id == id) {
                same_command(&last.command, &command)?;
                last.offset = 0;
                last
            } else {
                let mut response = Vec::new();
                let mut receipt = Receipt::None;
                if let (true, Command::Plain(bytes)) = (self.powered, &command) {
                    (response, receipt) = match &mut self.compat {
                        Some(compat) => compat.transmit(self.card, bytes),
                        None => (self.card.transmit(bytes), Receipt::Pending),
                    };
                    if !(2..=65538).contains(&response.len()) {
                        if receipt == Receipt::Pending {
                            self.card.response_abandoned();
                            receipt = Receipt::None;
                        }
                        response.clear();
                    }
                }
                Exchange {
                    id,
                    command,
                    response,
                    offset: 0,
                    receipt,
                }
            };
            self.exchange = Some(exchange);
        }
        let e = self.exchange.as_ref().unwrap();
        let segment = (!e.response.is_empty()).then(|| {
            let end = (e.offset + wire::MAX_SEGMENT).min(e.response.len());
            (e.response.len(), e.offset, &e.response[e.offset..end])
        });
        Ok(Some(Request {
            message: wire::APDU,
            body: wire::apdu_response(self.slot, e.id, segment)?,
        }))
    }

    pub fn has_active_exchange(&self) -> bool {
        self.exchange.is_some()
    }

    pub fn acknowledged(&mut self) {
        let mut e = self.exchange.take().expect("pending APDU");
        e.offset = (e.offset + wire::MAX_SEGMENT).min(e.response.len());
        if e.offset < e.response.len() {
            self.exchange = Some(e);
        } else {
            if e.receipt == Receipt::Pending {
                self.card.response_delivered(&e.response);
                e.receipt = Receipt::None;
            }
            self.last = Some(e);
        }
    }
}

fn same_command(previous: &Command, next: &Command) -> io::Result<()> {
    if previous == next {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "modem reused a pending APDU ID with different bytes",
        ))
    }
}

impl<C: RemoteCard> Drop for Session<'_, C> {
    fn drop(&mut self) {
        self.down();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Card {
        executions: u32,
        delivered: u32,
        abandoned: u32,
        down: u32,
    }
    impl RemoteCard for Card {
        fn isdr_selected(&self, channel: u8) -> bool {
            channel == 1
        }
    }
    impl vesta_ccid::ReaderCard for Card {
        fn power_on(&mut self) -> Vec<u8> {
            vec![0x3b, 0]
        }
        fn power_off(&mut self) {
            self.down += 1;
        }
        fn transmit(&mut self, cmd: &[u8]) -> Vec<u8> {
            self.executions += 1;
            match cmd {
                [1, 0xa4, ..] => vec![0x90, 0],
                [0x81, 0xe2, ..] => vec![0x61, 0],
                [0x81, 0xc0, 0, 0, 0] => {
                    let mut raw = vec![0xab; 256];
                    raw.extend([0x91, 0x14]);
                    raw
                }
                _ => vec![0xab; 1025],
            }
        }
        fn response_delivered(&mut self, response: &[u8]) {
            assert!(response == [0x90, 0] || response == vec![0xab; 1025]);
            self.delivered += 1;
        }
        fn response_abandoned(&mut self) {
            self.abandoned += 1;
        }
    }

    #[test]
    fn acknowledgements_cover_all_segments_and_duplicates_reuse_the_response() {
        let mut card = Card::default();
        let mut session = Session::new(&mut card, 1);
        session.power_up(false).unwrap();
        for pass in 0..2 {
            session.enqueue(50, Command::Plain(vec![0xa4])).unwrap();
            for (offset, size) in [(0u32, 1024), (1024, 1)] {
                let req = session.next().unwrap().unwrap();
                assert_eq!(
                    wire::field(&req.body, 0x10).unwrap()[4..],
                    offset.to_le_bytes()
                );
                assert_eq!(wire::field(&req.body, 0x11).unwrap().len(), size + 2);
                assert_eq!(session.card.delivered, pass);
                session.enqueue(50, Command::Plain(vec![0xa4])).unwrap();
                session.acknowledged();
            }
            assert!(session.next().unwrap().is_none());
        }
        drop(session);
        assert_eq!(
            (card.executions, card.delivered, card.abandoned, card.down),
            (1, 1, 0, 1)
        );
    }

    #[test]
    fn private_responses_relay_proactive_status_once_without_card_receipts() {
        let mut card = Card::default();
        let mut session = Session::new(&mut card, 1).with_compat(true);
        session.power_up(false).unwrap();
        let select = b"\x01\xa4\x04\x0c\x10\xf0VESTA-ISDR-QMI\x01";
        let hello = b"\x81\xe2\x7e\x00\x08VST1\x01\x02\x03\x04";
        let store = [0x81, 0xe2, 0x91, 0, 1, 1, 0];
        let read = [0x81, 0xe2, 0x7e, 3, 8, 1, 2, 3, 4, 0, 0, 0, 208];
        for (id, cmd, sw) in [
            (1, &select[..], [0x90, 0]),
            (2, hello, [0x90, 0]),
            (3, &store, [0x91, 0x14]),
            (4, &read, [0x90, 0]),
        ] {
            session.enqueue(id, Command::Plain(cmd.to_vec())).unwrap();
            let req = session.next().unwrap().unwrap();
            let data = wire::field(&req.body, 0x11).unwrap();
            assert!(data.ends_with(&sw));
            if id == 4 {
                // The last page still contains the original status inside its digest.
                assert_eq!(&data[data.len() - 36..data.len() - 34], &[0x91, 0x14]);
            }
            session.acknowledged();
        }
        session.enqueue(5, Command::Plain(read.to_vec())).unwrap();
        session.next().unwrap().unwrap();
        session.down();
        drop(session);
        assert_eq!((card.executions, card.delivered, card.abandoned), (3, 1, 0));
    }

    #[test]
    fn full_queue_coalesces_identical_commands_and_rejects_conflicting_ids() {
        let mut card = Card::default();
        let mut session = Session::new(&mut card, 1);
        session.power_up(false).unwrap();
        let command = || Command::Plain(vec![1, 0xa4, 4, 12]);
        for id in 0..32 {
            session.enqueue(id, command()).unwrap();
        }
        session.enqueue(31, command()).unwrap();
        assert!(session.enqueue(32, command()).is_err());
        for id in 0..32u32 {
            let request = session.next().unwrap().unwrap();
            assert_eq!(wire::field(&request.body, 3).unwrap(), id.to_le_bytes());
            for duplicate in [id, 31] {
                let conflict = session
                    .enqueue(duplicate, Command::Plain(vec![0x88]))
                    .unwrap_err();
                assert_eq!(conflict.kind(), io::ErrorKind::InvalidData);
            }
            session.acknowledged();
        }
        assert!(session.next().unwrap().is_none());
        drop(session);
        assert_eq!((card.executions, card.delivered), (32, 32));
    }

    #[test]
    fn distinct_commands_survive_short_modem_id_rollover() {
        let mut card = Card::default();
        let mut session = Session::new(&mut card, 1);
        session.power_up(false).unwrap();
        session.enqueue(255, Command::Plain(vec![0x20])).unwrap();
        session.enqueue(0, Command::Plain(vec![0x88])).unwrap();
        for _ in 0..4 {
            session.next().unwrap().unwrap();
            session.acknowledged();
        }
        assert!(session.next().unwrap().is_none());
        assert_eq!(session.card.executions, 2);
    }

    #[test]
    fn power_loss_abandons_unacknowledged_data_and_flushes_the_previous_queue() {
        let mut card = Card::default();
        let mut session = Session::new(&mut card, 1);
        session.power_up(false).unwrap();
        session.enqueue(1, Command::Plain(vec![0x20])).unwrap();
        assert!(session.next().unwrap().is_some());
        session.acknowledged();
        session.enqueue(2, Command::Plain(vec![0x88])).unwrap();
        session.down();
        assert!(session.next().unwrap().is_none());
        session.enqueue(1, Command::Plain(vec![0x20])).unwrap();
        let refused = session.next().unwrap().unwrap();
        assert_eq!(wire::field(&refused.body, 1).unwrap(), [1, 0]);
        drop(session);
        assert_eq!(
            (card.executions, card.delivered, card.abandoned, card.down),
            (1, 0, 1, 1)
        );
    }
}
