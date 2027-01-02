//! Local ES10 endpoint. Only the reader loop touches the card. Socket clients
//! hold a virtual channel and a copy of their own pending response, never a
//! borrow of the powered T=0 session.
mod channel;
mod handoff;
mod isdr;
mod protocol;

use super::{transport::Transport, LocalManagement, REQUEST_TIMEOUT};
use channel::{Channel, Reply};
use handoff::Mutation;
use protocol::Request;
pub(super) use protocol::Status;
use rustix::event::{poll, PollFd, PollFlags, Timespec};
use rustix::process::geteuid;
use std::fs::{self, DirBuilder, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use vesta_host::{cli_support::ReaderBackend, Protocol};

use Status::{Busy, Invalid, Stale};

// A modem can acknowledge the offer and later leave a powered-down slot
// uninitialized forever. Only a pending activation has a deadline. An
// initialized SIM can remain idle indefinitely.
const ACTIVATION_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_CLIENTS: usize = 16;
const DISCONNECTED: PollFlags = PollFlags::HUP.union(PollFlags::ERR).union(PollFlags::NVAL);

fn nonce() -> io::Result<[u8; 16]> {
    let mut token = [0; 16];
    getrandom::fill(&mut token).map_err(io::Error::other)?;
    Ok(token)
}

pub(super) struct Server {
    listener: UnixListener,
    accept_after: Instant,
    activation_timeout: Duration,
    _ownership: fs::File,
    path: PathBuf,
    peers: Vec<Peer>,
    state: State,
}

struct State {
    config: LocalManagement,
    device: String,
    rdev: u64,
    filesystem: u64,
    inode: u64,
    slot: u8,
    token: [u8; 16],
    waiting_since: Option<Instant>,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

impl Server {
    pub fn bind(device: &str, slot: u32, config: LocalManagement) -> io::Result<Self> {
        Self::listen(Path::new("/run/vesta"), device, slot, config)
    }

    pub(super) fn listen(
        dir: &Path,
        device: &str,
        slot: u32,
        config: LocalManagement,
    ) -> io::Result<Self> {
        let dev = fs::metadata(device)?;
        if !dev.file_type().is_char_device() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if let Err(e) = DirBuilder::new().mode(0o700).create(dir) {
            if e.kind() != io::ErrorKind::AlreadyExists {
                return Err(e);
            }
        }
        let meta = fs::symlink_metadata(dir)?;
        if !meta.is_dir() || meta.uid() != geteuid().as_raw() || meta.mode() & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unsafe Vesta socket directory",
            ));
        }
        // Serialize offers before allocating a QMI client. Never unlink the
        // lock file: a second process could otherwise lock a different inode.
        let key = format!("{:016x}-{slot}", dev.rdev());
        let ownership = fs::File::options()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(dir.join(format!("{key}.lock")))?;
        ownership.try_lock().map_err(|error| match error {
            fs::TryLockError::WouldBlock => io::Error::new(
                io::ErrorKind::AddrInUse,
                format!("another local reader owns {device} slot {slot}"),
            ),
            fs::TryLockError::Error(e) => e,
        })?;
        let path = dir.join(format!("{key}-{:032x}.sock", u128::from_be_bytes(nonce()?)));
        let state = State {
            config,
            device: device.to_owned(),
            rdev: dev.rdev(),
            filesystem: dev.dev(),
            inode: dev.ino(),
            slot: slot as u8,
            token: nonce()?,
            waiting_since: Some(Instant::now()),
        };
        let listener = UnixListener::bind(&path)?;
        let server = Self {
            listener,
            accept_after: Instant::now(),
            activation_timeout: ACTIVATION_TIMEOUT,
            _ownership: ownership,
            path,
            peers: Vec::new(),
            state,
        };
        fs::set_permissions(&server.path, Permissions::from_mode(0o600))?;
        server.listener.set_nonblocking(true)?;
        Ok(server)
    }

    #[cfg(test)]
    pub fn set_activation_timeout(&mut self, timeout: Duration) {
        self.activation_timeout = timeout;
    }

    #[cfg(test)]
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn invalidate(&mut self) -> io::Result<()> {
        for channel in self.peers.iter_mut().filter_map(|p| p.channel.as_mut()) {
            channel.abort();
        }
        self.state.waiting_since.get_or_insert_with(Instant::now);
        self.state.token = nonce()?;
        Ok(())
    }

    pub fn confirmed(&mut self) {
        if self.state.waiting_since.take().is_some() {
            eprintln!(
                "Remote UIM slot={} first APDU acknowledged",
                self.state.slot
            );
        }
    }

    pub fn offered(&mut self) {
        self.state.waiting_since = Some(Instant::now());
    }

    pub fn stalled(&self, now: Instant) -> bool {
        self.state
            .waiting_since
            .is_some_and(|since| now.saturating_duration_since(since) >= self.activation_timeout)
    }

    pub fn same_device(&self) -> bool {
        fs::metadata(&self.state.device).is_ok_and(|m| {
            m.file_type().is_char_device()
                && m.dev() == self.state.filesystem
                && m.ino() == self.state.inode
                && m.rdev() == self.state.rdev
        })
    }

    // Multiplex on the reader thread. A slow socket must never hold up a modem
    // transaction. Buffered QMUX data always goes first.
    pub fn poll(
        &mut self,
        transport: &Transport,
        reader: &mut impl ReaderBackend,
        deadline: Instant,
        modem_busy: bool,
    ) -> io::Result<Action> {
        if transport.buffered() {
            return Ok(Action::Modem);
        }
        let now = Instant::now();
        self.peers.retain(|p| !p.expired(now, self.state.token));
        let count = self.peers.len();
        let mut fds: [_; MAX_CLIENTS + 2] =
            std::array::from_fn(|_| PollFd::new(&self.listener, PollFlags::IN));
        fds[0] = PollFd::from_borrowed_fd(transport.fd(), PollFlags::IN);
        if now < self.accept_after {
            fds[1] = PollFd::new(&self.listener, PollFlags::empty());
        }
        for (p, entry) in self.peers.iter().zip(&mut fds[2..]) {
            let interest = if p.output.is_empty() {
                PollFlags::IN
            } else {
                PollFlags::OUT
            };
            *entry = PollFd::new(&p.stream, interest);
        }
        let timeout = Timespec::try_from(deadline.saturating_duration_since(Instant::now()))
            .map_err(io::Error::other)?;
        match poll(&mut fds[..count + 2], Some(&timeout)) {
            Err(rustix::io::Errno::INTR) => return Ok(Action::Continue),
            Err(error) => return Err(error.into()),
            Ok(_) => (),
        }
        let ready = fds.map(|fd| fd.revents());
        if !ready[0].is_empty() {
            return Ok(Action::Modem);
        }
        if ready[1].contains(PollFlags::IN) {
            self.accept();
        }
        if !self.same_device() {
            return Err(io::Error::other("Remote UIM control port changed"));
        }
        for i in (0..count).rev() {
            if ready[2 + i].is_empty() {
                continue;
            }
            // HUP can coexist with unread command bytes. Do not execute
            // buffered writes on behalf of a client that has already left.
            if ready[2 + i].intersects(DISCONNECTED) {
                self.peers.swap_remove(i);
                continue;
            }
            // A single port shares one RSP session across all logical channels.
            let other_provisioning = self.peers.iter().enumerate().any(|(j, peer)| {
                i != j && peer.channel.as_ref().is_some_and(Channel::provisioning)
            });
            match self.peers[i].step(&self.state, reader, modem_busy, other_provisioning) {
                Ok(Some(mutation)) => return Ok(Action::Write(Change { index: i, mutation })),
                Ok(None) => (),
                Err(_) => {
                    self.peers.swap_remove(i);
                }
            }
            if reader.failed() {
                break;
            }
        }
        Ok(Action::Continue)
    }

    fn accept(&mut self) {
        let stream = match self.listener.accept() {
            Ok((stream, _)) => stream,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::Interrupted
                        | io::ErrorKind::ConnectionAborted
                ) =>
            {
                return
            }
            Err(error) => {
                // Descriptor pressure on the local endpoint must not tear
                // down a working modem session or spin on a queued client.
                self.accept_after = Instant::now() + Duration::from_secs(1);
                log::warn!("local ES10 accept: {error}");
                return;
            }
        };
        if self.peers.len() < MAX_CLIENTS
            && rustix::net::sockopt::socket_peercred(&stream)
                .is_ok_and(|cred| cred.uid == geteuid() || cred.uid.is_root())
            && stream.set_nonblocking(true).is_ok()
        {
            self.peers.push(Peer::new(stream));
        }
    }

    /// A withdrawal can outlast the request. Check the caller once more
    /// before touching the card. A disconnect after this point is ambiguous.
    pub fn complete_handoff(
        &mut self,
        change: Change,
        card: &mut impl ReaderBackend,
        stop: &AtomicBool,
    ) {
        let mut peer = [PollFd::new(
            &self.peers[change.index].stream,
            PollFlags::empty(),
        )];
        let connected = matches!(poll(&mut peer, Some(&Timespec::default())), Ok(0));
        let result = if connected && self.same_device() && !stop.load(Ordering::Relaxed) {
            change.mutation.execute(card)
        } else {
            Err(Stale)
        };
        self.finish(change, result);
    }

    pub fn finish(&mut self, change: Change, result: Result<Vec<u8>, Status>) {
        let peer = &mut self.peers[change.index];
        protocol::reply(&mut peer.output, result);
        if peer.flush().is_err() {
            self.peers.swap_remove(change.index);
        }
    }
}

pub(super) enum Action {
    Modem,
    Continue,
    Write(Change),
}

#[derive(Debug)]
pub(super) struct Change {
    index: usize,
    mutation: Mutation,
}

struct Peer {
    last_progress: Instant,
    stream: UnixStream,
    input: Vec<u8>,
    output: Vec<u8>,
    channel: Option<Channel>,
}

impl Peer {
    fn new(stream: UnixStream) -> Self {
        Self {
            stream,
            last_progress: Instant::now(),
            input: Vec::new(),
            output: Vec::new(),
            channel: None,
        }
    }

    fn expired(&self, now: Instant, token: [u8; 16]) -> bool {
        // A live lease may be idle during notification delivery. Bound
        // handshakes, stale leases and stalled reads/writes separately.
        let idle = self.channel.as_ref().is_some_and(|c| c.token == token)
            && self.input.is_empty()
            && self.output.is_empty();
        let timeout = if idle {
            Duration::from_secs(300)
        } else {
            REQUEST_TIMEOUT
        };
        now.saturating_duration_since(self.last_progress) >= timeout
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.stream.write(&self.output) {
            Ok(0) => Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => {
                self.last_progress = Instant::now();
                self.output.drain(..n);
                Ok(())
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn step(
        &mut self,
        state: &State,
        reader: &mut impl ReaderBackend,
        modem_busy: bool,
        other_provisioning: bool,
    ) -> io::Result<Option<Mutation>> {
        if !self.output.is_empty() {
            self.flush()?;
            return Ok(None);
        }
        let frame = protocol::read_frame(&mut self.stream, &mut self.input)?;
        self.last_progress = Instant::now();
        let Some(frame) = frame else {
            return Ok(None);
        };
        let response = match self.handle(&frame, state, reader, modem_busy, other_provisioning) {
            Ok(Reply::Write(cmd)) => return Ok(Some(cmd)),
            Ok(Reply::Data(data)) => Ok(data),
            Err(status) => Err(status),
        };
        protocol::reply(&mut self.output, response);
        self.flush()?;
        Ok(None)
    }

    fn handle(
        &mut self,
        frame: &[u8],
        state: &State,
        reader: &mut impl ReaderBackend,
        modem_busy: bool,
        other_provisioning: bool,
    ) -> Result<Reply, Status> {
        match Request::decode(frame)? {
            Request::Close => {
                self.channel = None;
                Ok(Reply::Data(Vec::new()))
            }
            Request::Describe if state.waiting_since.is_some() => Ok(state.describe(None, None)),
            Request::Exchange(_) | Request::Capabilities
                if self
                    .channel
                    .as_ref()
                    .is_some_and(|c| c.token != state.token) =>
            {
                Err(Stale)
            }
            _ if modem_busy => Err(Busy),
            Request::Describe => {
                let eid = isdr::eid(reader)?;
                let active = isdr::active_iccid(reader, Protocol::T0)?;
                Ok(state.describe(Some(eid), active))
            }
            Request::Open(token) => {
                if self.channel.is_some() {
                    return Err(Invalid);
                }
                if token != state.token {
                    return Err(Stale);
                }
                if state.waiting_since.is_some() {
                    return Err(Busy);
                }
                let active = isdr::active_iccid(reader, Protocol::T0)?;
                self.channel = Some(Channel::new(state.token, active));
                Ok(Reply::Data(Vec::new()))
            }
            Request::Exchange(apdu) => {
                let channel = self.channel.as_mut().ok_or(Invalid)?;
                channel.exchange(reader, apdu, state.config.provisioning, other_provisioning)
            }
            Request::Capabilities => {
                if let Some(channel) = &self.channel {
                    channel.check_active(reader)?;
                    if other_provisioning {
                        return Err(Busy);
                    }
                }
                if state.waiting_since.is_some() {
                    return Err(Busy);
                }
                Ok(Reply::Data(vec![u8::from(state.config.provisioning)]))
            }
        }
    }
}

impl State {
    fn describe(&self, eid: Option<[u8; 16]>, active: Option<[u8; 10]>) -> Reply {
        Reply::Data(protocol::describe(
            self.slot,
            self.token,
            self.rdev,
            eid,
            active,
            &self.device,
        ))
    }
}

#[cfg(test)]
pub(super) fn inspect_active(reader: &mut impl ReaderBackend) -> Option<[u8; 10]> {
    isdr::active_iccid(reader, Protocol::T0).unwrap()
}

#[cfg(test)]
pub(super) fn inspect(reader: &mut impl ReaderBackend, query: &[u8]) -> Vec<u8> {
    let reply = isdr::exchange(reader, Protocol::T0, query).unwrap();
    reply.strip_suffix(&[0x90, 0]).unwrap().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stalled_peers_release_capacity_without_expiring_live_operations() {
        let (stream, _client) = UnixStream::pair().unwrap();
        let mut peer = Peer::new(stream);
        let later = peer.last_progress + REQUEST_TIMEOUT;
        assert!(peer.expired(later, [1; 16]));
        peer.channel = Some(Channel::new([1; 16], None));
        assert!(!peer.expired(later, [1; 16]));
        assert!(peer.expired(later, [2; 16]));
        peer.input.push(0);
        assert!(peer.expired(later, [1; 16]));
    }

    #[test]
    fn only_one_local_reader_can_offer_a_device_slot() {
        let dir = tempfile::tempdir().unwrap();
        let listen =
            |slot| Server::listen(dir.path(), "/dev/null", slot, LocalManagement::default());
        let owner = listen(1).unwrap();
        let other = listen(2).unwrap();
        assert!(matches!(listen(1), Err(e) if e.kind() == io::ErrorKind::AddrInUse));
        drop(owner);
        let replacement = listen(1).unwrap();
        assert!(replacement.path().exists());
        assert!(other.path().exists());
    }

    #[test]
    fn a_retargeted_device_path_cannot_inherit_an_active_reader() {
        let dir = tempfile::tempdir().unwrap();
        let port = dir.path().join("modem");
        std::os::unix::fs::symlink("/dev/null", &port).unwrap();
        let server = Server::listen(
            dir.path(),
            port.to_str().unwrap(),
            1,
            LocalManagement::default(),
        )
        .unwrap();
        assert!(server.same_device());
        fs::remove_file(&port).unwrap();
        assert!(!server.same_device());
        std::os::unix::fs::symlink("/dev/zero", &port).unwrap();
        assert!(!server.same_device());
    }

    #[test]
    fn only_an_unfinished_activation_expires() {
        let dir = tempfile::tempdir().unwrap();
        let mut server =
            Server::listen(dir.path(), "/dev/null", 1, LocalManagement::default()).unwrap();
        server.offered();
        let now = Instant::now();
        assert!(!server.stalled(now));
        assert!(server.stalled(now + ACTIVATION_TIMEOUT));
        server.confirmed();
        assert!(!server.stalled(now + Duration::from_secs(86400)));
        server.invalidate().unwrap();
        let down = server.state.waiting_since.unwrap();
        server.invalidate().unwrap();
        assert!(server.stalled(down + ACTIVATION_TIMEOUT));
        server.confirmed();
        assert!(!server.stalled(down + ACTIVATION_TIMEOUT));
    }
}
