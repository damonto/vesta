//! One modem slot and one powered card. QMI acknowledgements are part of delivery.
use super::wire::{self, Command, Event};
use std::{collections::VecDeque, io};
use vesta_ccid::{Protocol, ReaderCard};

pub(super) struct Request {
    pub message: u16,
    pub body: Vec<u8>,
}

struct Exchange {
    id: u32,
    command: Command,
    response: Vec<u8>,
    offset: usize,
    replay: bool,
}

pub(super) struct Session<'a, C: ReaderCard> {
    card: &'a mut C,
    slot: u32,
    powered: bool,
    queue: VecDeque<(u32, Command)>,
    exchange: Option<Exchange>,
    last: Option<Exchange>,
}

impl<'a, C: ReaderCard> Session<'a, C> {
    pub fn new(card: &'a mut C, slot: u32) -> Self {
        Self {
            card,
            slot,
            powered: false,
            queue: VecDeque::new(),
            exchange: None,
            last: None,
        }
    }

    fn clear(&mut self) {
        if self
            .exchange
            .take()
            .is_some_and(|e| !e.replay && !e.response.is_empty())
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
        if self.exchange.is_none() {
            let Some((id, command)) = self.queue.pop_front() else {
                return Ok(None);
            };
            let exchange = if let Some(mut last) = self.last.take().filter(|e| e.id == id) {
                same_command(&last.command, &command)?;
                last.offset = 0;
                last.replay = true;
                last
            } else {
                let mut response = Vec::new();
                if let (true, Command::Plain(bytes)) = (self.powered, &command) {
                    response = self.card.transmit(bytes);
                    if !(2..=65538).contains(&response.len()) {
                        self.card.response_abandoned();
                        response.clear();
                    }
                }
                Exchange {
                    id,
                    command,
                    response,
                    offset: 0,
                    replay: false,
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
            if !e.replay && !e.response.is_empty() {
                self.card.response_delivered(&e.response);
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

impl<C: ReaderCard> Drop for Session<'_, C> {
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
    impl ReaderCard for Card {
        fn power_on(&mut self) -> Vec<u8> {
            vec![0x3b, 0]
        }
        fn power_off(&mut self) {
            self.down += 1;
        }
        fn transmit(&mut self, _: &[u8]) -> Vec<u8> {
            self.executions += 1;
            vec![0xab; 1025]
        }
        fn response_delivered(&mut self, response: &[u8]) {
            assert_eq!(response, vec![0xab; 1025]);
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
