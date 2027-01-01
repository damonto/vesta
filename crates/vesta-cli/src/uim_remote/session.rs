//! One modem slot and one powered card. QMI acknowledgements are part of delivery.
mod continuity;
mod management;

use super::wire::{self, Command, Event};
use continuity::Continuity;
use std::{collections::VecDeque, io};
use vesta_ccid::{PendingResponse, Protocol};
use vesta_host::cli_support::ReaderBackend;

pub(super) struct Request {
    pub message: u16,
    pub body: Vec<u8>,
}

struct Exchange {
    id: u32,
    command: Command,
    response: Response,
    offset: usize,
}

enum Response {
    Card(PendingResponse),
    // Cached replies and modem-side rejections carry no card acknowledgement.
    Bytes(Vec<u8>),
}

impl Response {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Card(response) => response.as_bytes(),
            Self::Bytes(bytes) => bytes,
        }
    }
}

pub(super) struct Session<'a, C: ReaderBackend> {
    card: &'a mut C,
    slot: u32,
    powered: bool,
    pub(super) local: bool,
    continuity: Continuity,
    queue: VecDeque<(u32, Command)>,
    exchange: Option<Exchange>,
    last: Option<Exchange>,
}

impl<'a, C: ReaderBackend> Session<'a, C> {
    pub fn new(card: &'a mut C, slot: u32) -> Self {
        Self {
            card,
            slot,
            powered: false,
            local: false,
            continuity: Continuity::default(),
            queue: VecDeque::new(),
            exchange: None,
            last: None,
        }
    }

    pub fn reader(&mut self) -> &mut C {
        self.card
    }

    fn clear(&mut self) {
        if let Some(Response::Card(pending)) = self.exchange.take().map(|e| e.response) {
            pending.abandon(self.card);
        }
        self.continuity = Continuity::default();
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
        if self.exchange.is_none() {
            let Some((id, command)) = self.queue.pop_front() else {
                return Ok(None);
            };
            let exchange = if let Some(mut last) = self.last.take().filter(|e| e.id == id) {
                same_command(&last.command, &command)?;
                last.offset = 0;
                last
            } else {
                let response = if let (true, Command::Plain(bytes)) = (self.powered, &command) {
                    if self.local && management::conflicts(self.card, bytes) {
                        Response::Bytes(vesta_card::Sw::CONDITIONS.0.to_be_bytes().to_vec())
                    } else {
                        let terminal = self.local.then(|| management::with_lpa(bytes)).flatten();
                        let pending = PendingResponse::new(
                            self.card.transmit(terminal.as_deref().unwrap_or(bytes)),
                        );
                        if self.local {
                            self.continuity.observe(bytes, pending.as_bytes());
                        }
                        if (2..=65538).contains(&pending.as_bytes().len()) {
                            Response::Card(pending)
                        } else {
                            pending.abandon(self.card);
                            Response::Bytes(Vec::new())
                        }
                    }
                } else {
                    Response::Bytes(Vec::new())
                };
                Exchange {
                    id,
                    command,
                    response,
                    offset: 0,
                }
            };
            self.exchange = Some(exchange);
        }
        let e = self.exchange.as_ref().unwrap();
        let bytes = e.response.bytes();
        let segment = (!bytes.is_empty()).then(|| {
            let end = (e.offset + wire::MAX_SEGMENT).min(bytes.len());
            (bytes.len(), e.offset, &bytes[e.offset..end])
        });
        Ok(Some(Request {
            message: wire::APDU,
            body: wire::apdu_response(self.slot, e.id, segment)?,
        }))
    }

    pub fn busy(&self) -> bool {
        self.has_active_exchange()
            || !self.queue.is_empty()
            || self.powered && self.continuity.busy()
    }

    pub fn has_active_exchange(&self) -> bool {
        self.exchange.is_some()
    }

    pub fn acknowledged(&mut self) -> bool {
        let mut e = self.exchange.take().expect("pending APDU");
        let len = e.response.bytes().len();
        e.offset = (e.offset + wire::MAX_SEGMENT).min(len);
        if e.offset < len {
            self.exchange = Some(e);
            false
        } else {
            if let Response::Card(pending) = e.response {
                e.response = Response::Bytes(pending.deliver(self.card));
            }
            self.last = Some(e);
            len != 0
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

impl<C: ReaderBackend> Drop for Session<'_, C> {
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
        invalid_atr: bool,
    }
    impl ReaderBackend for Card {
        fn cold_atr(&self) -> Vec<u8> {
            vec![0x3b, 0]
        }
        fn failed(&self) -> bool {
            false
        }
        fn isdr_selected(&self, _: u8) -> bool {
            false
        }
    }

    impl vesta_ccid::ReaderCard for Card {
        fn power_on(&mut self) -> Vec<u8> {
            if self.invalid_atr {
                Vec::new()
            } else {
                self.cold_atr()
            }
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
    fn modem_rejection_is_cached_without_a_card_delivery_callback() {
        let mut card = Card::default();
        let mut session = Session::new(&mut card, 1);
        session.local = true;
        session.power_up(false).unwrap();
        let select = [&[1, 0xa4, 4, 12, 16][..], &vesta_card::ISDR].concat();
        for _ in 0..2 {
            session.enqueue(1, Command::Plain(select.clone())).unwrap();
            let request = session.next().unwrap().unwrap();
            assert!(wire::field(&request.body, 0x11)
                .unwrap()
                .ends_with(&[0x69, 0x85]));
            session.acknowledged();
        }
        assert_eq!((session.card.executions, session.card.delivered), (0, 0));
        session.card.invalid_atr = true;
        assert_eq!(
            session.power_up(true).unwrap().body,
            wire::event(1, Event::CardError).unwrap()
        );
        assert_eq!(session.card.down, 1);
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
