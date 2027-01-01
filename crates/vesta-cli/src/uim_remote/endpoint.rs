//! Linux I/O for a QMUX stream or a packet-oriented modem control port.
use rustix::net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

pub(super) enum Endpoint {
    Proxy(UnixStream),
    Direct(File),
}

impl Endpoint {
    pub(super) fn proxy(address: &SocketAddrUnix) -> io::Result<Self> {
        // A full Linux Unix socket backlog can block connect itself. Return
        // WouldBlock to the reconnect loop without treating the proxy as absent.
        let socket = net::socket_with(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
            None,
        )?;
        net::connect(&socket, address)?;
        Ok(Self::Proxy(socket.into()))
    }

    pub(super) fn direct(path: &str) -> io::Result<Self> {
        let device = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_EXCL | libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(path)?;
        if !device.metadata()?.file_type().is_char_device() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a QMI character device",
            ));
        }
        Ok(Self::Direct(device))
    }

    pub(super) fn fd(&self) -> BorrowedFd<'_> {
        match self {
            Self::Proxy(socket) => socket.as_fd(),
            Self::Direct(device) => device.as_fd(),
        }
    }

    pub(super) fn read_until(&mut self, buffer: &mut [u8], deadline: Instant) -> io::Result<usize> {
        loop {
            wait_ready(self.fd(), libc::POLLIN, deadline)?;
            let result = match self {
                Self::Proxy(socket) => socket.read(buffer),
                Self::Direct(device) => device.read(buffer),
            };
            match result {
                Err(e) if retry(&e) => continue,
                result => return result,
            }
        }
    }

    pub(super) fn write_packet(&mut self, mut packet: &[u8], timeout: Duration) -> io::Result<()> {
        let deadline = Instant::now() + timeout;
        while !packet.is_empty() {
            wait_ready(self.fd(), libc::POLLOUT, deadline)?;
            let result = match self {
                Self::Proxy(socket) => socket.write(packet),
                Self::Direct(device) => device.write(packet),
            };
            match result {
                Ok(n) if n == 0 || (matches!(self, Self::Direct(_)) && n != packet.len()) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "incomplete QMUX packet write",
                    ));
                }
                Ok(n) => packet = &packet[n..],
                Err(e) if retry(&e) => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

fn retry(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
    )
}

fn wait_ready(fd: BorrowedFd<'_>, events: libc::c_short, deadline: Instant) -> io::Result<()> {
    let mut entry = libc::pollfd {
        fd: fd.as_raw_fd(),
        events,
        revents: 0,
    };
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let millis = remaining
            .as_nanos()
            .div_ceil(1_000_000)
            .min(i32::MAX as u128) as i32;
        // The borrowed descriptor and this single pollfd remain live throughout poll.
        match unsafe { libc::poll(&mut entry, 1, millis) } {
            -1 => {
                let e = io::Error::last_os_error();
                if e.kind() != io::ErrorKind::Interrupted {
                    return Err(e);
                }
            }
            0 => continue,
            _ if entry.revents & events != 0 => return Ok(()),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "QMI endpoint disconnected",
                ))
            }
        }
    }
}
