//! QMUX over a shared qmi-proxy socket or a dedicated Linux QMI control port.
use super::{endpoint::Endpoint, wire};
use rustix::net::SocketAddrUnix;
use std::io;
#[cfg(test)]
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

const REMOTE: u8 = 0x32;
const CTL_GET_CLIENT_ID: u16 = 0x0022;
const CTL_RELEASE_CLIENT_ID: u16 = 0x0023;
const CTL_REVOKE_CLIENT_ID: u16 = 0x0024;
const CTL_INVALID_CLIENT_ID: u16 = 0x0025;
const CTL_SYNC: u16 = 0x0027;
const PROXY_OPEN: u16 = 0xff00;
const CONTROL_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug)]
pub(super) struct Frame {
    pub service: u8,
    pub cid: u8,
    pub flags: u8,
    pub transaction: u16,
    pub message: u16,
    pub body: Vec<u8>,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Extract one complete incoming frame, retaining partial data and any following frames.
fn take_frame(input: &mut Vec<u8>) -> io::Result<Option<Frame>> {
    let Some(&[marker, lo, hi]) = input.first_chunk() else {
        return Ok(None);
    };
    let size = 1 + usize::from(u16::from_le_bytes([lo, hi]));
    if marker != 1 || size < 12 {
        return Err(invalid("invalid QMUX envelope"));
    }
    let Some(packet) = input.get(..size) else {
        return Ok(None);
    };
    let service = packet[4];
    let message_at = if service == 0 { 8 } else { 9 };
    let body_at = message_at + 4;
    if size < body_at || packet[3] != 0x80 {
        return Err(invalid("invalid incoming QMUX header"));
    }
    let word = |i: usize| u16::from_le_bytes([packet[i], packet[i + 1]]);
    if usize::from(word(message_at + 2)) != size - body_at {
        return Err(invalid("inconsistent QMI payload length"));
    }
    let frame = Frame {
        service,
        cid: packet[5],
        flags: packet[6],
        transaction: if service == 0 {
            packet[7].into()
        } else {
            word(7)
        },
        message: word(message_at),
        body: packet[body_at..].to_vec(),
    };
    input.drain(..size);
    Ok(Some(frame))
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum TransportMode {
    #[default]
    Auto,
    Direct,
    Proxy,
}

impl std::fmt::Display for TransportMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Auto => "auto",
            Self::Direct => "direct",
            Self::Proxy => "qmi-proxy",
        })
    }
}

pub(super) struct Transport {
    endpoint: Endpoint,
    input: Vec<u8>,
    partial_deadline: Option<Instant>,
    service: u8,
    cid: Option<u8>,
}

impl Transport {
    pub(super) fn open(device: &str, mode: TransportMode) -> io::Result<Self> {
        let address = SocketAddrUnix::new_abstract_name(b"qmi-proxy")?;
        Self::open_at(device, &address, mode)
    }

    pub(super) fn proxy(device: &str, service: u8) -> io::Result<Self> {
        let address = SocketAddrUnix::new_abstract_name(b"qmi-proxy")?;
        Self::initialize(Endpoint::proxy(&address)?, device, service)
    }

    pub(super) fn open_at(
        device: &str,
        address: &SocketAddrUnix,
        mode: TransportMode,
    ) -> io::Result<Self> {
        if mode == TransportMode::Direct {
            return Self::initialize(Endpoint::direct(device)?, device, REMOTE);
        }
        let endpoint = match Endpoint::proxy(address) {
            Ok(endpoint) => endpoint,
            Err(error)
                if mode == TransportMode::Auto
                    && matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                    ) =>
            {
                Endpoint::direct(device).map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!("opening {device} directly (qmi-proxy unavailable): {e}"),
                    )
                })?
            }
            Err(error) => {
                return Err(io::Error::new(
                    error.kind(),
                    format!("connecting to qmi-proxy: {error}"),
                ))
            }
        };
        Self::initialize(endpoint, device, REMOTE)
    }

    pub(super) fn mode(&self) -> TransportMode {
        match self.endpoint {
            Endpoint::Proxy(_) => TransportMode::Proxy,
            Endpoint::Direct(_) => TransportMode::Direct,
        }
    }

    #[cfg(test)]
    pub(super) fn attach(socket: UnixStream, device: &str) -> io::Result<Self> {
        Self::attach_service(socket, device, REMOTE)
    }

    #[cfg(test)]
    pub(super) fn attach_service(
        socket: UnixStream,
        device: &str,
        service: u8,
    ) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        Self::initialize(Endpoint::Proxy(socket), device, service)
    }

    fn initialize(endpoint: Endpoint, device: &str, service: u8) -> io::Result<Self> {
        let mut transport = Self {
            endpoint,
            input: Vec::new(),
            partial_deadline: None,
            service,
            cid: None,
        };
        match transport.endpoint {
            Endpoint::Proxy(_) => {
                let size =
                    u16::try_from(device.len()).map_err(|_| invalid("device path too long"))?;
                let mut path = vec![1];
                path.extend(size.to_le_bytes());
                path.extend(device.as_bytes());
                transport.control(1, PROXY_OPEN, &path)?;
            }
            Endpoint::Direct(_) => {
                transport.control(1, CTL_SYNC, &[])?;
            }
        }
        let reply = transport.control(2, CTL_GET_CLIENT_ID, &[1, 1, 0, service])?;
        let &[allocated, cid @ 1..=254] = wire::field(&reply, 1)? else {
            return Err(invalid("modem did not allocate a QMI client"));
        };
        if allocated != service {
            return Err(invalid(
                "modem allocated a client for the wrong QMI service",
            ));
        }
        transport.cid = Some(cid);
        Ok(transport)
    }

    fn control(&mut self, txn: u8, message: u16, body: &[u8]) -> io::Result<Vec<u8>> {
        self.write_frame(0, 0, txn.into(), message, body)?;
        let deadline = Instant::now() + CONTROL_TIMEOUT;
        while let Some(frame) = self.read_frame(deadline)? {
            if frame.service == 0
                && frame.cid == 0
                && frame.flags == 1
                && frame.transaction == u16::from(txn)
                && frame.message == message
            {
                wire::check_result(&frame.body)
                    .map_err(io::Error::from)
                    .map_err(|e| io::Error::other(format!("QMI CTL {message:#06x}: {e}")))?;
                return Ok(frame.body);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "QMI control request timed out",
        ))
    }

    fn write_frame(
        &mut self,
        service: u8,
        cid: u8,
        txn: u16,
        message: u16,
        body: &[u8],
    ) -> io::Result<()> {
        let header = if service == 0 { 12 } else { 13 };
        let length =
            u16::try_from(body.len() + header - 1).map_err(|_| invalid("oversize QMUX frame"))?;
        let mut frame = Vec::with_capacity(usize::from(length) + 1);
        frame.push(1);
        frame.extend(length.to_le_bytes());
        frame.extend([0, service, cid, 0, txn as u8]);
        if service != 0 {
            frame.push((txn >> 8) as u8);
        }
        frame.extend(message.to_le_bytes());
        frame.extend((body.len() as u16).to_le_bytes());
        frame.extend(body);
        self.endpoint.write_packet(&frame, CONTROL_TIMEOUT)
    }

    fn read_frame(&mut self, deadline: Instant) -> io::Result<Option<Frame>> {
        loop {
            if let Some(frame) = take_frame(&mut self.input)? {
                self.partial_deadline = None;
                return Ok(Some(frame));
            }
            // An idle stream is healthy. A partial QMUX frame blocks local
            // management, so bound its lifetime across successive poll calls.
            let until = if self.input.is_empty() {
                deadline
            } else {
                let now = Instant::now();
                let expires = *self.partial_deadline.get_or_insert(now + CONTROL_TIMEOUT);
                if now >= expires {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "incomplete QMUX frame",
                    ));
                }
                deadline.min(expires)
            };
            let mut bytes = [0; 4096];
            match self.endpoint.read_until(&mut bytes, until) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "QMI transport disconnected",
                    ))
                }
                Ok(n) => self.input.extend(&bytes[..n]),
                Err(e) if e.kind() == io::ErrorKind::TimedOut => return Ok(None),
                Err(e) => return Err(e),
            }
        }
    }

    pub(super) fn fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.endpoint.fd()
    }

    pub(super) fn buffered(&self) -> bool {
        !self.input.is_empty()
    }

    fn client_id(&self) -> io::Result<u8> {
        self.cid.ok_or_else(client_invalidated)
    }

    pub(super) fn send(&mut self, txn: u16, message: u16, body: &[u8]) -> io::Result<()> {
        self.write_frame(self.service, self.client_id()?, txn, message, body)
    }

    /// Synchronous service request for clients that do not consume indications.
    pub(super) fn request(
        &mut self,
        last: &mut u16,
        message: u16,
        body: &[u8],
    ) -> Result<Vec<u8>, wire::ReplyError> {
        let txn = next_transaction(last);
        self.send(txn, message, body)?;
        let deadline = Instant::now() + super::REQUEST_TIMEOUT;
        while let Some(frame) = self.receive(deadline)? {
            if frame.flags == 2 && frame.transaction == txn && frame.message == message {
                wire::check_result(&frame.body)?;
                return Ok(frame.body);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "QMI service {:#04x} request {message:#06x} timed out",
                self.service
            ),
        )
        .into())
    }

    pub(super) fn receive(&mut self, deadline: Instant) -> io::Result<Option<Frame>> {
        let cid = self.client_id()?;
        while let Some(frame) = self.read_frame(deadline)? {
            if frame.service == self.service
                && (frame.cid == cid || (frame.cid == 255 && frame.flags == 4))
            {
                return Ok(Some(frame));
            }
            if frame.service == 0 && frame.flags == 2 {
                let revoked = matches!(frame.message, CTL_REVOKE_CLIENT_ID | CTL_INVALID_CLIENT_ID)
                    && wire::field(&frame.body, 1)? == [self.service, cid];
                if revoked {
                    self.cid = None;
                    return Err(client_invalidated());
                }
            }
        }
        Ok(None)
    }
}

// A shared proxy can retain outstanding transactions after releasing a CID.
// Keep the sequence across connections and reserve zero for indications.
pub(super) fn next_transaction(last: &mut u16) -> u16 {
    *last = last.wrapping_add(1).max(1);
    *last
}

fn client_invalidated() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionReset,
        "modem invalidated QMI client",
    )
}

impl Drop for Transport {
    fn drop(&mut self) {
        if let Some(cid) = self.cid.take() {
            let _ = self.write_frame(
                0,
                0,
                3,
                CTL_RELEASE_CLIENT_ID,
                &[1, 2, 0, self.service, cid],
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    const INDICATION: &[u8] = &[
        1, 14, 0, 0x80, REMOTE, 7, 4, 0x34, 0x12, 0x22, 0, 2, 0, 1, 2,
    ];
    const REVOKE: &[u8] = &[
        1, 16, 0, 0x80, 0, 0, 2, 0, 0x24, 0, 5, 0, 1, 2, 0, REMOTE, 7,
    ];

    #[test]
    fn fragmented_and_coalesced_qmux_frames() {
        for split in 0..INDICATION.len() {
            let mut input = INDICATION[..split].to_vec();
            assert!(take_frame(&mut input).unwrap().is_none());
            input.extend_from_slice(&INDICATION[split..]);
            input.extend_from_slice(REVOKE);
            let first = take_frame(&mut input).unwrap().unwrap();
            assert_eq!((first.transaction, first.message), (0x1234, 0x22));
            assert_eq!(first.body, [1, 2]);
            let second = take_frame(&mut input).unwrap().unwrap();
            assert_eq!((second.service, second.message), (0, 0x24));
            assert_eq!(second.body, [1, 2, 0, REMOTE, 7]);
            assert!(input.is_empty());
        }
    }

    #[test]
    fn only_incomplete_frames_expire_across_polls() {
        let (socket, mut proxy) = UnixStream::pair().unwrap();
        let mut transport = Transport {
            endpoint: Endpoint::Proxy(socket),
            input: Vec::new(),
            partial_deadline: None,
            service: REMOTE,
            cid: Some(7),
        };
        assert!(transport.receive(Instant::now()).unwrap().is_none());
        assert!(transport.partial_deadline.is_none());
        transport.input.extend(&INDICATION[..2]);
        assert!(transport.receive(Instant::now()).unwrap().is_none());
        let expires = transport.partial_deadline.unwrap();
        transport.input.push(INDICATION[2]);
        assert!(transport.receive(Instant::now()).unwrap().is_none());
        assert_eq!(transport.partial_deadline, Some(expires));
        proxy.write_all(&INDICATION[3..]).unwrap();
        assert!(transport.receive(expires).unwrap().is_some());
        assert!(transport.partial_deadline.is_none());
        transport.input.push(1);
        transport.partial_deadline = Some(Instant::now());
        assert_eq!(
            transport.receive(expires).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn revoked_client_rejects_further_io_and_skips_release() {
        let (socket, mut proxy) = UnixStream::pair().unwrap();
        let mut transport = Transport {
            endpoint: Endpoint::Proxy(socket),
            input: Vec::new(),
            partial_deadline: None,
            service: REMOTE,
            cid: Some(7),
        };
        // Ordinary CTL SYNC is broadcast to live clients and keeps their CIDs.
        proxy
            .write_all(&[1, 11, 0, 0x80, 0, 0, 2, 0, 0x27, 0, 0, 0])
            .unwrap();
        proxy.write_all(INDICATION).unwrap();
        let indication = transport
            .receive(Instant::now() + Duration::from_secs(1))
            .unwrap()
            .unwrap();
        assert_eq!(indication.transaction, 0x1234);
        proxy.write_all(REVOKE).unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        for _ in 0..2 {
            assert_eq!(
                transport.receive(deadline).unwrap_err().kind(),
                io::ErrorKind::ConnectionReset
            );
        }
        assert_eq!(
            transport.send(1, 1, &[]).unwrap_err().kind(),
            io::ErrorKind::ConnectionReset
        );
        drop(transport);
        assert_eq!(proxy.read(&mut [0]).unwrap(), 0);
    }
}
