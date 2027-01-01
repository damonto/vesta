use super::{atr, invalid, wire, Protocol, ReaderBackend};
use std::{
    io::{self, Read, Write},
    sync::atomic::AtomicBool,
    time::Duration,
};
use vesta_ccid::{PendingResponse, T0Transport};

struct Session<'a, C: ReaderBackend> {
    card: &'a mut C,
    protocol: Protocol,
    powered: bool,
    atr: Vec<u8>,
    t0: T0Transport,
}

impl<'a, C: ReaderBackend> Session<'a, C> {
    fn new(card: &'a mut C, protocol: Protocol) -> io::Result<Self> {
        check_health(card)?;
        let atr = atr::for_protocol(&card.cold_atr(), protocol)?;
        Ok(Self {
            card,
            protocol,
            powered: false,
            atr,
            t0: Default::default(),
        })
    }

    fn down(&mut self) {
        if self.powered {
            self.card.power_off();
            self.powered = false;
        }
        self.t0 = Default::default();
    }

    fn activate(&mut self) -> io::Result<()> {
        self.t0 = Default::default();
        let raw = self.card.power_on();
        self.powered = true;
        check_health(self.card)?;
        self.atr = atr::for_protocol(&raw, self.protocol)?;
        self.card.set_protocol(self.protocol.into());
        Ok(())
    }

    fn transmit(
        &mut self,
        command: &[u8],
        writer: &mut impl Write,
        timeout: Duration,
    ) -> io::Result<()> {
        if !self.powered {
            return Err(invalid("vpcd APDU while card is powered off"));
        }
        let response = PendingResponse::new(match self.protocol {
            Protocol::T0 => self.t0.transmit(self.card, command),
            Protocol::T1 => self.card.transmit(command),
        });
        let bytes = response.as_bytes();
        log::debug!("vpcd response={bytes:02X?}");
        let result = if bytes.len() < 2 {
            Err(invalid("vpcd response must contain a status word"))
        } else {
            wire::send(writer, bytes, timeout)
        };
        if let Err(error) = result {
            response.abandon(self.card);
            return Err(error);
        }
        response.deliver(self.card);
        Ok(())
    }

    fn command(
        &mut self,
        command: &[u8],
        writer: &mut impl Write,
        timeout: Duration,
    ) -> io::Result<()> {
        log::debug!("vpcd command={command:02X?}");
        match command {
            [0] => {
                self.down();
                self.atr = atr::for_protocol(&self.card.cold_atr(), self.protocol)?;
            }
            [1] => {
                self.down();
                self.activate()?;
            }
            [2] => self.activate()?,
            [4] => wire::send(writer, &self.atr, timeout)?,
            [_] => return Err(invalid("unknown vpcd control command")),
            _ => self.transmit(command, writer, timeout)?,
        }
        check_health(self.card)
    }
}

impl<C: ReaderBackend> Drop for Session<'_, C> {
    fn drop(&mut self) {
        self.down();
    }
}

fn check_health(card: &impl ReaderBackend) -> io::Result<()> {
    if card.failed() {
        Err(io::Error::other("vpcd card storage failure"))
    } else {
        Ok(())
    }
}

pub(super) fn run(
    stream: &mut (impl Read + Write),
    card: &mut impl ReaderBackend,
    protocol: Protocol,
    stop: &AtomicBool,
    timeout: Duration,
) -> io::Result<()> {
    let mut session = Session::new(card, protocol)?;
    while let Some(command) = wire::receive(stream, stop, timeout)? {
        session.command(&command, stream, timeout)?;
    }
    Ok(())
}
