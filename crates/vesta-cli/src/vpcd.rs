mod atr;
mod session;
mod wire;

#[cfg(test)]
mod tests;

use crate::Error;
use std::{
    io,
    net::{TcpStream, ToSocketAddrs},
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use vesta_host::{cli_support::ReaderBackend, Protocol};

const POLL: Duration = Duration::from_millis(250);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const FRAME_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) fn serve(
    mut card: impl ReaderBackend,
    address: &str,
    protocol: Protocol,
    stop: &AtomicBool,
) -> Result<(), Error> {
    let mut connected = false;
    let mut delay = 1;
    while !stop.load(Ordering::Relaxed) {
        let result = match connect(address, stop) {
            Ok(mut stream) => {
                connected = true;
                delay = 1;
                eprintln!("Vesta vpcd connected to {address} ({protocol:?})");
                session::run(&mut stream, &mut card, protocol, stop, FRAME_TIMEOUT)
            }
            Err(_) if stop.load(Ordering::Relaxed) => return Ok(()),
            Err(error) => Err(error),
        };
        if card.failed() {
            return Err("vpcd card storage failure".into());
        }
        if stop.load(Ordering::Relaxed) {
            return result.map_err(Into::into);
        }
        if let Err(error) = result {
            if !connected {
                return Err(format!("vpcd on {address}: {error}").into());
            }
            eprintln!("Vesta vpcd on {address}: {error}. Reconnecting in {delay}s");
        }
        for _ in 0..delay * 4 {
            if stop.load(Ordering::Relaxed) {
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
