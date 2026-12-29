use super::invalid;
use std::{
    io::{self, Read, Write},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

pub(super) fn receive(
    reader: &mut impl Read,
    stop: &AtomicBool,
    timeout: Duration,
) -> io::Result<Option<Vec<u8>>> {
    let mut header = [0; 2];
    let mut deadline = None;
    if !read(reader, &mut header, stop, &mut deadline, timeout)? {
        return Ok(None);
    }
    let length = usize::from(u16::from_be_bytes(header));
    if length == 0 {
        return Err(invalid("empty vpcd frame"));
    }
    let mut payload = vec![0; length];
    if !read(reader, &mut payload, stop, &mut deadline, timeout)? {
        return Ok(None);
    }
    Ok(Some(payload))
}

fn read(
    reader: &mut impl Read,
    mut buffer: &mut [u8],
    stop: &AtomicBool,
    deadline: &mut Option<Instant>,
    timeout: Duration,
) -> io::Result<bool> {
    while !buffer.is_empty() {
        if stop.load(Ordering::Relaxed) {
            return Ok(false);
        }
        if deadline.is_some_and(|limit| Instant::now() >= limit) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "vpcd frame read timed out",
            ));
        }
        match reader.read(buffer) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "vpcd disconnected",
                ));
            }
            Ok(count) => {
                deadline.get_or_insert_with(|| Instant::now() + timeout);
                buffer = &mut buffer[count..];
            }
            Err(error) if retry(&error) => (),
            Err(error) => return Err(error),
        }
    }
    Ok(true)
}

pub(super) fn send(writer: &mut impl Write, payload: &[u8], timeout: Duration) -> io::Result<()> {
    let length =
        u16::try_from(payload.len()).map_err(|_| invalid("vpcd response exceeds 65535 bytes"))?;
    if length == 0 {
        return Err(invalid("empty vpcd response"));
    }
    let deadline = Instant::now() + timeout;
    for mut bytes in [&length.to_be_bytes()[..], payload] {
        while !bytes.is_empty() {
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "vpcd frame write timed out",
                ));
            }
            match writer.write(bytes) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(count) => bytes = &bytes[count..],
                Err(error) if retry(&error) => (),
                Err(error) => return Err(error),
            }
        }
    }
    Ok(())
}

fn retry(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}
