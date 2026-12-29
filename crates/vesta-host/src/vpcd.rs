mod atr;
mod session;
mod wire;

#[cfg(test)]
mod tests;

use crate::{runtime::Host, Error};
use std::{
    io,
    net::{TcpStream, ToSocketAddrs},
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use vesta_ccid::ReaderCard;

const POLL: Duration = Duration::from_millis(250);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const FRAME_TIMEOUT: Duration = Duration::from_secs(10);
static STOP: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum Protocol {
    T0,
    #[default]
    T1,
}

impl Protocol {
    fn card_protocol(self) -> vesta_ccid::Protocol {
        match self {
            Self::T0 => vesta_ccid::Protocol::T0,
            Self::T1 => vesta_ccid::Protocol::T1 {
                ifsc: 32,
                ifsd: 254,
                nad: 0,
            },
        }
    }
}

trait VirtualCard: ReaderCard {
    fn cold_atr(&self) -> Vec<u8>;
    fn failed(&self) -> bool;
}

impl VirtualCard for Host {
    fn cold_atr(&self) -> Vec<u8> {
        self.card.atr_for_reset(true, self.base.is_some())
    }

    fn failed(&self) -> bool {
        self.failed
    }
}

extern "C" fn stop(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

pub(crate) fn serve(mut host: Host, address: &str, protocol: Protocol) -> Result<(), Error> {
    for signal in [libc::SIGINT, libc::SIGTERM] {
        if unsafe { libc::signal(signal, stop as *const () as libc::sighandler_t) } == libc::SIG_ERR
        {
            return Err(io::Error::last_os_error().into());
        }
    }
    let mut connected = false;
    let mut delay = 1;
    while !STOP.load(Ordering::Relaxed) {
        let result = match connect(address, &STOP) {
            Ok(mut stream) => {
                connected = true;
                delay = 1;
                eprintln!("Vesta vpcd connected to {address} ({protocol:?})");
                session::run(&mut stream, &mut host, protocol, &STOP, FRAME_TIMEOUT)
            }
            Err(_) if STOP.load(Ordering::Relaxed) => return Ok(()),
            Err(error) => Err(error),
        };
        if host.failed {
            return Err("vpcd card storage failure".into());
        }
        if STOP.load(Ordering::Relaxed) {
            return result.map_err(Into::into);
        }
        if let Err(error) = result {
            if !connected {
                return Err(format!("vpcd on {address}: {error}").into());
            }
            eprintln!("Vesta vpcd on {address}: {error}. Reconnecting in {delay}s");
        }
        for _ in 0..delay * 4 {
            if STOP.load(Ordering::Relaxed) {
                return Ok(());
            }
            std::thread::sleep(POLL);
        }
        delay = (delay * 2).min(30);
    }
    Ok(())
}

fn connect(address: &str, stop: &AtomicBool) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::InvalidInput, "no vpcd addresses resolved");
    for target in address.to_socket_addrs()? {
        if stop.load(Ordering::Relaxed) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "vpcd stopping"));
        }
        match TcpStream::connect_timeout(&target, CONNECT_TIMEOUT) {
            Ok(stream) => {
                stream.set_nodelay(true)?;
                stream.set_read_timeout(Some(POLL))?;
                stream.set_write_timeout(Some(POLL))?;
                return Ok(stream);
            }
            Err(error) => last = error,
        }
    }
    Err(last)
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
