//! One CAT-TP association on a terminal-provided UDP channel per logical port.
use super::{proactive, take, wire, Card, Result, Sw, ToolkitEvent};
use crate::cat_tp_session::{OpenMode, Session};
mod scp81;
use alloc::{boxed::Box, vec, vec::Vec};
use core::net::IpAddr;
pub use scp81::{Scp81Checkpoint, Scp81Client, Scp81Connection, Scp81Delivery, Scp81Script};
use vesta_profile::security_domain::CatTpParameters;

mod push;
pub(crate) use push::PendingPush;
pub use push::PushReceipt;

// One PDU plus its CAT TLVs fits a short FETCH or TERMINAL RESPONSE.
const MAX_PDU: u16 = 224;
const DEFAULT_SDU: u16 = 4096;

/// Network and CAT-TP addresses for a trusted local application's UDP channel.
#[derive(Clone, Copy)]
pub struct CatTpEndpoint {
    pub address: IpAddr,
    pub udp_port: u16,
    /// Zero requests dynamic allocation for an active open.
    pub local_cat_tp_port: u16,
    /// Zero accepts any client port for a passive open.
    pub remote_cat_tp_port: u16,
}

/// An authenticated command resumed on its original, non-multiplexed PUSH link.
pub type DeferredCatTpCommand = Box<dyn FnOnce(&mut Card) -> Result<Vec<u8>> + Send>;

/// Deferred OTA work with access to the backend of the resuming APDU transaction.
pub type DeferredCatTpOta =
    Box<dyn FnOnce(&mut Card, &mut dyn crate::CardBackend) -> Result<Vec<u8>> + Send>;

struct SuspendedCommand {
    iccid: [u8; 10],
    tar: [u8; 3],
    recipient: Vec<u8>,
    domain: Vec<u8>,
    command: PendingCommand,
}

impl SuspendedCommand {
    fn resume(self, card: &mut Card, backend: &mut impl crate::CardBackend) -> Result<Vec<u8>> {
        let profile = card
            .active_profile()
            .filter(|p| p.wire_iccid() == self.iccid)
            .ok_or(Sw::CONDITIONS)?;
        let target = profile.ota_target(self.tar)?;
        if target.domain.aid != self.domain || target.recipient_aid() != self.recipient {
            return Err(Sw::CONDITIONS);
        }
        match self.command {
            PendingCommand::File(command) => backend.resume_secured_cat_tp(card, command),
            PendingCommand::Ota(command) => backend.resume_cat_tp_ota(card, command),
        }
    }
}

enum PendingCommand {
    File(DeferredCatTpCommand),
    Ota(DeferredCatTpOta),
}

struct ApplicationOpen {
    mode: OpenMode,
    endpoint: CatTpEndpoint,
    identification: Vec<u8>,
    initial_sequence: u16,
    max_retries: u8,
    limits: CatTpParameters,
}

impl ApplicationOpen {
    fn connected(&self, id: u8, max_pdu: u16) -> Result<Link> {
        let session = Session::new(
            self.mode,
            self.endpoint.local_cat_tp_port,
            self.endpoint.remote_cat_tp_port,
            self.initial_sequence,
            CatTpParameters {
                max_pdu_size: max_pdu,
                ..self.limits
            },
            &self.identification,
            self.max_retries,
        )?;
        Ok(Link::Active {
            id,
            session,
            deferred: None,
            max_pdu,
        })
    }

    fn command(&self) -> Vec<u8> {
        let mut fields = vec![0xb5, 1, 3];
        wire::put(&mut fields, 0xb9, &self.limits.max_pdu_size.to_be_bytes());
        let [hi, lo] = self.endpoint.udp_port.to_be_bytes();
        wire::put(&mut fields, 0xbc, &[1, hi, lo]);
        let mut address = Vec::new();
        match self.endpoint.address {
            IpAddr::V4(ip) => {
                address.push(0x21);
                address.extend(ip.octets());
            }
            IpAddr::V6(ip) => {
                address.push(0x57);
                address.extend(ip.octets());
            }
        }
        wire::put(&mut fields, 0xbe, &address);
        command(0x40, 1, 0x82, &fields)
    }
}

fn command(kind: u8, qualifier: u8, destination: u8, fields: &[u8]) -> Vec<u8> {
    let mut body = vec![0x81, 3, 1, kind, qualifier, 0x82, 2, 0x81, destination];
    body.extend(fields);
    wire::tlv(0xd0, &body)
}

enum Opening {
    Application(ApplicationOpen),
    Push { command: Vec<u8>, max_pdu: u16 },
}

impl Opening {
    fn connected(&self, id: u8, bearer: Option<&[u8]>, buffer: Option<&[u8]>) -> Result<Link> {
        let (Some([_, ..]), Some([hi, lo, ..])) = (bearer, buffer) else {
            return Err(Sw::DATA);
        };
        let granted = u16::from_be_bytes([*hi, *lo]);
        if granted == 0 {
            return Err(Sw::DATA);
        }
        match self {
            Self::Application(open) => open.connected(id, granted.min(open.limits.max_pdu_size)),
            Self::Push { max_pdu, .. } => Ok(Link::Ready {
                id,
                max_pdu: granted.min(*max_pdu),
            }),
        }
    }
}

enum Link {
    Tcp(scp81::Tcp),
    Opening(Opening),
    Ready {
        id: u8,
        max_pdu: u16,
    },
    Active {
        id: u8,
        session: Session,
        deferred: Option<Box<SuspendedCommand>>,
        max_pdu: u16,
    },
    Closing(u8),
    CloseFailed(u8),
}

pub(crate) struct CatTpBearer {
    link: Link,
    owner: Option<Vec<u8>>,
    available: u8,
    incoming: Vec<u8>,
    // A terminal may report a datagram larger than the negotiated size. Drain
    // its fragments before processing a subsequent UDP datagram.
    discard: bool,
}

impl CatTpBearer {
    pub(crate) fn uses_rfm(&self, aid: &[u8]) -> bool {
        self.owner.as_deref() == Some(aid)
    }

    fn channel(&self) -> Option<u8> {
        match self.link {
            Link::Tcp(ref tcp) => tcp.channel(),
            Link::Opening(_) => None,
            Link::Ready { id, .. }
            | Link::Active { id, .. }
            | Link::Closing(id)
            | Link::CloseFailed(id) => Some(id),
        }
    }

    fn link_lost(&mut self) {
        if let Some(id) = self
            .channel()
            .filter(|_| !matches!(self.link, Link::CloseFailed(_)))
        {
            self.link = Link::Closing(id);
        }
    }

    fn connection_failed(&mut self, now_ms: u64) -> Result<()> {
        if let Link::Tcp(tcp) = &mut self.link {
            self.available = 0;
            match tcp.retry(now_ms) {
                Ok(true) => return Ok(()),
                Err(error) => {
                    self.link_lost();
                    return Err(error);
                }
                Ok(false) => (),
            }
        }
        self.link_lost();
        Ok(())
    }

    fn next(&mut self, now_ms: u64) -> Option<Vec<u8>> {
        match &mut self.link {
            Link::Tcp(tcp) => tcp.next(self.available, now_ms),
            Link::Opening(Opening::Application(open)) => Some(open.command()),
            Link::Opening(Opening::Push { command, .. }) => Some(command.clone()),
            Link::Ready { .. } | Link::CloseFailed(_) => None,
            Link::Active {
                id,
                session,
                max_pdu,
                ..
            } => {
                if let Some(packet) = session.next_pdu(now_ms) {
                    return Some(command(0x43, 1, 0x20 | *id, &wire::tlv(0xb6, &packet)));
                }
                if session.is_closed() {
                    let id = *id;
                    self.link = Link::Closing(id);
                    return Some(command(0x41, 0, 0x20 | id, &[]));
                }
                (self.available != 0).then(|| {
                    command(
                        0x42,
                        0,
                        0x20 | *id,
                        &[0xb7, 1, self.available.min(*max_pdu as u8)],
                    )
                })
            }
            Link::Closing(id) => Some(command(0x41, 0, 0x20 | *id, &[])),
        }
    }

    fn respond(&mut self, kind: u8, mut data: &[u8], in_use: impl Fn(u8) -> bool) -> Result<()> {
        let mut servers = Vec::new();
        let mut status = None;
        let mut buffer = None;
        let mut count = None;
        let mut bytes = None;
        let mut bearer = None;
        while let Some((tag, required, value)) = take(&mut data)? {
            match tag {
                1..=3 => (),
                0x35 => {
                    bearer.get_or_insert(value);
                }
                0x36 => {
                    bytes.get_or_insert(value);
                }
                0x37 => {
                    count.get_or_insert(value);
                }
                0x38 => {
                    status.get_or_insert(value);
                }
                0x40 if kind == 0x40
                    && matches!(&self.link, Link::Tcp(tcp) if tcp.discovering()) =>
                {
                    servers.push(value);
                }
                0x39 => {
                    buffer.get_or_insert(value);
                }
                _ if !required || super::conditional_response_object(tag) => (),
                _ => return Err(Sw::DATA),
            }
        }
        match (kind, &mut self.link) {
            (0x40, Link::Tcp(tcp)) if tcp.channel().is_none() => {
                let Some([channel @ 0x81..=0x87, _]) = status else {
                    return Err(Sw::DATA);
                };
                let id = channel & 7;
                if in_use(id) {
                    return Err(Sw::DATA);
                }
                tcp.connected(id, bearer, buffer, servers)?;
            }
            (0x42, Link::Tcp(tcp)) => tcp.received(&mut self.available, count, bytes)?,
            (0x43, Link::Tcp(_)) if matches!(count, Some([_])) => (),
            (0x40, Link::Opening(opening)) => {
                let Some([channel @ 0x81..=0x87, _, ..]) = status else {
                    return Err(Sw::DATA);
                };
                let id = channel & 7;
                if in_use(id) {
                    return Err(Sw::DATA);
                }
                // Once the terminal assigns this ID, even negotiation failure
                // must release its buffer with a CLOSE CHANNEL command.
                match opening.connected(id, bearer, buffer) {
                    Ok(link) => self.link = link,
                    Err(error) => {
                        self.link = Link::Closing(id);
                        return Err(error);
                    }
                }
            }
            (
                0x42,
                Link::Active {
                    session, max_pdu, ..
                },
            ) => {
                let Some([remaining, ..]) = count else {
                    return Err(Sw::DATA);
                };
                let bytes = bytes.ok_or(Sw::DATA)?;
                if bytes.len() > usize::from(self.available.min(*max_pdu as u8))
                    || (bytes.is_empty() && *remaining > 0)
                {
                    return Err(Sw::DATA);
                }
                self.available = *remaining;
                self.discard |= self.incoming.len() + bytes.len() > usize::from(*max_pdu);
                if !self.discard {
                    self.incoming.extend(bytes);
                }
                if *remaining == 0 {
                    if !self.discard {
                        session.receive(&self.incoming);
                    }
                    self.incoming.clear();
                    self.discard = false;
                }
            }
            (0x43, Link::Active { .. }) if matches!(count, Some([_, ..])) => (),
            _ => return Err(Sw::DATA),
        }
        Ok(())
    }
}

fn terminal_supports_cat_tp(profile: &[u8]) -> bool {
    terminal_supports_bip(profile, 2)
}
fn terminal_supports_bip(profile: &[u8], transport_bit: u8) -> bool {
    profile.get(4).is_some_and(|bits| bits & 1 != 0) // SET UP EVENT LIST
        && profile.get(5).is_some_and(|bits| bits & 0x0c == 0x0c) // Data Available, Channel Status
        && profile.get(11).is_some_and(|bits| bits & 15 == 15) // OPEN, CLOSE, RECEIVE, SEND
        && profile.get(12).is_some_and(|bits| bits >> 5 != 0) // number of BIP channels
        && profile.get(16).is_some_and(|bits| bits & transport_bit != 0)
}

impl Card {
    fn cat_tp_limits(&self) -> CatTpParameters {
        let mut limits = self.cat_tp_parameters().unwrap_or(CatTpParameters {
            max_pdu_size: MAX_PDU,
            max_sdu_size: DEFAULT_SDU,
        });
        limits.max_pdu_size = limits.max_pdu_size.min(MAX_PDU);
        limits
    }

    /// Begin a version-zero CAT-TP connection over remote UDP on the current port.
    /// The caller chooses a fresh initial sequence number for this association.
    pub fn open_cat_tp(
        &mut self,
        endpoint: CatTpEndpoint,
        identification: &[u8],
        initial_sequence: u16,
        max_retries: u8,
    ) -> Result<()> {
        // Each logical port has one association over its own UDP bearer.
        let mut endpoint = endpoint;
        if endpoint.local_cat_tp_port == 0 {
            const FIRST: u16 = 1024;
            endpoint.local_cat_tp_port = FIRST + initial_sequence % (u16::MAX - FIRST + 1);
        }
        self.start_cat_tp(
            OpenMode::Active,
            endpoint,
            identification,
            initial_sequence,
            max_retries,
        )
    }

    /// Wait for a CAT-TP SYN over a terminal-provided UDP channel to this peer.
    /// A zero remote CAT-TP port accepts the first valid client port on the channel.
    pub fn listen_cat_tp(
        &mut self,
        endpoint: CatTpEndpoint,
        identification: &[u8],
        initial_sequence: u16,
        max_retries: u8,
    ) -> Result<()> {
        self.start_cat_tp(
            OpenMode::Passive,
            endpoint,
            identification,
            initial_sequence,
            max_retries,
        )
    }

    fn start_cat_tp(
        &mut self,
        mode: OpenMode,
        endpoint: CatTpEndpoint,
        identification: &[u8],
        initial_sequence: u16,
        max_retries: u8,
    ) -> Result<()> {
        let terminal = &self.port.terminal_profile;
        if self.port.cat_tp.is_some()
            || self.port.terminated
            || self.profile_change_pending()
            || self.port.clock.is_none()
            || !self.profiles.iter().any(|p| p.enabled_on(self.port.number))
            || !terminal_supports_cat_tp(terminal)
        {
            return Err(Sw::CONDITIONS);
        }
        let limits = self.cat_tp_limits();
        if max_retries == 0
            || endpoint.local_cat_tp_port == 0
            || (mode == OpenMode::Active && endpoint.remote_cat_tp_port == 0)
            || endpoint.udp_port == 0
            || identification.len().saturating_add(23) > usize::from(limits.max_pdu_size)
        {
            return Err(Sw::DATA);
        }
        self.port.event_list.request_cat_tp();
        self.port.cat_tp = Some(Box::new(CatTpBearer {
            owner: None,
            link: Link::Opening(Opening::Application(ApplicationOpen {
                mode,
                endpoint,
                identification: identification.into(),
                initial_sequence,
                max_retries,
                limits,
            })),
            available: 0,
            incoming: Vec::new(),
            discard: false,
        }));
        self.schedule_toolkit_commands();
        Ok(())
    }

    /// Whether the CAT-TP handshake on this port is complete.
    pub fn cat_tp_is_open(&self) -> bool {
        self.cat_tp_connection_info().is_some()
    }

    /// Port and identification supplied by the established peer during the handshake.
    pub fn cat_tp_peer(&self) -> Option<(u16, &[u8])> {
        let Link::Active { session, .. } = &self.port.cat_tp.as_deref()?.link else {
            return None;
        };
        session.peer()
    }

    /// TS 102 127 Annex B. Report negotiated SDU limits and any complete
    /// incoming SDU without consuming it or changing the receive window.
    pub fn cat_tp_connection_info(&self) -> Option<crate::CatTpConnectionInfo> {
        let Link::Active { session, .. } = &self.port.cat_tp.as_deref()?.link else {
            return None;
        };
        session.connection_info()
    }

    /// Send one opaque application SDU. The CAT-TP transport performs no remote administration.
    pub fn send_cat_tp(&mut self, sdu: &[u8]) -> Result<()> {
        if self.cat_tp_script_suspended() || self.waiting_for_cat_tp_receipt() {
            return Err(Sw::CONDITIONS);
        }
        self.queue_cat_tp_sdu(sdu)
    }

    fn queue_cat_tp_sdu(&mut self, sdu: &[u8]) -> Result<()> {
        let tp = self.port.cat_tp.as_mut().ok_or(Sw::CONDITIONS)?;
        let Link::Active { session, .. } = &mut tp.link else {
            return Err(Sw::CONDITIONS);
        };
        session.send(sdu)?;
        self.schedule_toolkit_commands();
        Ok(())
    }

    /// Send a reliable NUL on the current connection, including at zero peer credit.
    pub fn send_cat_tp_nul(&mut self) -> Result<()> {
        let tp = self.port.cat_tp.as_mut().ok_or(Sw::CONDITIONS)?;
        let Link::Active { session, .. } = &mut tp.link else {
            return Err(Sw::CONDITIONS);
        };
        session.send_nul()?;
        self.schedule_toolkit_commands();
        Ok(())
    }

    /// Consume one complete incoming application SDU and reopen the receive window.
    pub fn take_cat_tp_sdu(&mut self) -> Option<Vec<u8>> {
        let tp = self.port.cat_tp.as_mut()?;
        let Link::Active { session, .. } = &mut tp.link else {
            return None;
        };
        let sdu = session.take_sdu()?;
        self.schedule_toolkit_commands();
        Some(sdu)
    }

    pub(crate) fn cat_tp_script_suspended(&self) -> bool {
        matches!(self.port.cat_tp.as_deref().map(|tp| &tp.link),
            Some(Link::Active { session, deferred: Some(_), .. }) if session.is_open())
    }

    /// Reserve the link's response slot until the proactive session ends. A
    /// reset, a closed association, or a different Profile discards the command.
    pub fn suspend_cat_tp_rfm(
        &mut self,
        tar: [u8; 3],
        script: &[u8],
        command: impl FnOnce(&mut Card) -> Result<Vec<u8>> + Send + 'static,
    ) -> Result<bool> {
        self.suspend_push_command(tar, script, true, || {
            PendingCommand::File(Box::new(command))
        })
    }

    /// Reserve a RAM or RFM command until the active proactive session completes.
    pub fn suspend_cat_tp_ota(
        &mut self,
        tar: [u8; 3],
        script: &[u8],
        command: impl FnOnce(&mut Card, &mut dyn crate::CardBackend) -> Result<Vec<u8>> + Send + 'static,
    ) -> Result<bool> {
        self.suspend_push_command(tar, script, false, || {
            PendingCommand::Ota(Box::new(command))
        })
    }

    fn suspend_push_command(
        &mut self,
        tar: [u8; 3],
        script: &[u8],
        files_only: bool,
        make_command: impl FnOnce() -> PendingCommand,
    ) -> Result<bool> {
        let Some((iccid, target)) = self.suspension_owner(tar, script)? else {
            return Ok(false);
        };
        if files_only && target.rfm_aid().is_none() {
            return Err(Sw::CONDITIONS);
        }
        let recipient = target.recipient_aid().to_vec();
        let domain = target.domain.aid.to_vec();
        let Some(tp) = self
            .port
            .cat_tp
            .as_deref_mut()
            .filter(|tp| tp.owner.as_ref() == Some(&recipient))
        else {
            return Ok(false);
        };
        let Link::Active {
            session, deferred, ..
        } = &mut tp.link
        else {
            return Ok(false);
        };
        if session.response_limit().is_none() {
            return Ok(false);
        }
        *deferred = Some(Box::new(SuspendedCommand {
            iccid,
            tar,
            recipient,
            domain,
            command: make_command(),
        }));
        Ok(true)
    }

    /// Native PUSH links route received data to the application that opened the bearer.
    pub(crate) fn dispatch_cat_tp_sdu(
        &mut self,
        backend: &mut impl crate::CardBackend,
    ) -> Result<()> {
        if self.waiting_for_cat_tp_receipt() {
            let delivered = match self.port.cat_tp.as_deref().map(|tp| &tp.link) {
                Some(Link::Active { session, .. }) if session.sdu_acknowledged() => true,
                Some(Link::Active { session, .. }) if session.is_open() => return Ok(()),
                _ => false,
            };
            self.finish_receipt_tail(delivered, backend);
        }
        let busy = self.proactive_pending();
        let Some(tp) = self.port.cat_tp.as_mut() else {
            return Ok(());
        };
        let (
            Some(owner),
            Link::Active {
                session, deferred, ..
            },
        ) = (&tp.owner, &mut tp.link)
        else {
            return Ok(());
        };
        let Some(limit) = session.response_limit() else {
            return Ok(());
        };
        let response = if deferred.is_some() && busy {
            return Ok(());
        } else if let Some(command) = deferred.take() {
            command.resume(self, backend)
        } else {
            let Some(packet) = session.take_sdu() else {
                return Ok(());
            };
            let owner = owner.clone();
            let profile = self.active_profile().ok_or(Sw::CONDITIONS)?;
            backend.process_secured_cat_tp(self, profile.wire_iccid(), &owner, &packet, limit)
        };
        match response {
            Ok(response) if !response.is_empty() => {
                let result = self.queue_cat_tp_sdu(&response);
                if result.is_err() && self.waiting_for_cat_tp_receipt() {
                    self.finish_receipt_tail(false, backend);
                }
                result
            }
            Err(sw @ Sw(0x6581)) => Err(sw),
            // Discard rejected packets without exposing a remote error via the terminal APDU.
            _ => Ok(()),
        }
    }

    /// Request a CAT-TP reset followed by a BIP channel close, or retry a rejected close.
    pub fn close_cat_tp(&mut self) -> Result<()> {
        let tp = self.port.cat_tp.as_mut().ok_or(Sw::CONDITIONS)?;
        match &mut tp.link {
            Link::Active { session, .. } => session.close(),
            Link::Ready { id, .. } | Link::CloseFailed(id) => tp.link = Link::Closing(*id),
            _ => return Err(Sw::CONDITIONS),
        }
        self.schedule_toolkit_commands();
        Ok(())
    }

    pub(super) fn cat_tp_channel(&self) -> Option<u8> {
        self.port.cat_tp.as_ref()?.channel()
    }

    pub(super) fn cat_tp_events_unavailable(&mut self, rejected: bool) {
        if self.port.event_list.active.has_cat_tp_events() {
            return;
        }
        if let Some(tp) = &mut self.port.cat_tp {
            if rejected && tp.channel().is_none() {
                self.port.cat_tp = None;
            } else {
                tp.link_lost();
            }
        }
    }

    pub(super) fn next_cat_tp_command(&mut self) -> Option<Vec<u8>> {
        let tcp = matches!(&self.port.cat_tp.as_deref()?.link, Link::Tcp(tcp) if !tcp.resolving());
        if !terminal_supports_bip(&self.port.terminal_profile, if tcp { 1 } else { 2 }) {
            let tp = self.port.cat_tp.as_mut()?;
            if tp.channel().is_none() {
                self.port.cat_tp = None;
                return None;
            }
            tp.link_lost();
        }
        let tp = self.port.cat_tp.as_mut()?;
        if !self.port.event_list.active.has_cat_tp_events() && !matches!(tp.link, Link::Closing(_))
        {
            return None;
        }
        let now = self.port.clock.map_or(0, |c| c.elapsed() as u64 / 1000);
        if matches!(&tp.link, Link::Tcp(tcp) if tcp.timed_out(now)) {
            let _ = tp.connection_failed(now);
        }
        let cmd = tp.next(now);
        if matches!(&tp.link, Link::Active {session,..} if session.is_closing()) {
            if let Some(push) = &mut self.port.push {
                push.fail(&[]);
            }
        }
        cmd
    }

    // The response handler owns the bearer while decoding a terminal response.
    // Keep an assigned ID reachable until the terminal confirms CLOSE, even
    // when preparing a fresh TLS context or the next OPEN command fails.
    fn failed_scp81_response(&mut self, mut tp: Box<CatTpBearer>) -> Result<()> {
        let now = self.port.clock.map_or(0, |c| c.elapsed() as u64 / 1000);
        let result = tp.connection_failed(now);
        if tp.channel().is_some() || matches!(&tp.link, Link::Tcp(tcp) if tcp.switching_channel()) {
            self.port.cat_tp = Some(tp);
        }
        result
    }

    pub(super) fn cat_tp_response(&mut self, command: &[u8], data: &[u8]) -> Result<()> {
        let mut tp = self.port.cat_tp.take().ok_or(Sw::CONDITIONS)?;
        let (_, body) = wire::single(command)?;
        let kind = body[3];
        let result = proactive::terminal_result(command, data).map_err(|_| Sw::DATA);
        if kind == 0x41 {
            if result.is_ok_and(|code| code < 0x10) {
                if let Link::Tcp(tcp) = &mut tp.link {
                    if tcp.closed_for_retry() {
                        tp.available = 0;
                        self.port.cat_tp = Some(tp);
                    }
                }
            } else if matches!(result, Ok(0x20 | 0x21 | 0x3a)) && matches!(tp.link, Link::Tcp(_)) {
                let due = self
                    .port
                    .clock
                    .map_or(0, |c| c.elapsed() as u64 / 1000 + 1000);
                if let Link::Tcp(tcp) = &mut tp.link {
                    tcp.defer_close(due);
                }
                self.port.cat_tp = Some(tp);
            } else {
                // TS 102 223 §7.5.11.1 reserves the ID until CLOSE succeeds.
                let id = tp.channel().ok_or(Sw::CONDITIONS)?;
                tp.link = Link::CloseFailed(id);
                self.port.cat_tp = Some(tp);
            }
            return result.map(|_| ());
        }
        // A link-loss event can precede the response to an outstanding SEND or
        // RECEIVE. That response belongs to the channel already being closed.
        if matches!(kind, 0x42 | 0x43)
            && matches!(&tp.link, Link::Tcp(tcp) if tcp.switching_channel())
        {
            self.port.cat_tp = Some(tp);
            return result.map(|_| ());
        }
        let outcome = match result {
            Ok(code) if code < 0x10 => tp.respond(kind, data, |id| {
                self.terminal_launch_channel() == Some(id)
                    || self.active_profile().is_some_and(|p| {
                        p.image
                            .applets
                            .iter()
                            .any(|app| app.bip_channels().contains(id))
                    })
            }),
            Ok(code) => {
                if let Link::Tcp(tcp) = &mut tp.link {
                    if kind == 0x40 && code == 0x30 && tcp.discovering() {
                        tcp.discovery_unsupported();
                        return self.failed_scp81_response(tp);
                    }
                    if matches!(code, 0x20 | 0x21 | 0x3a) {
                        return self.failed_scp81_response(tp);
                    }
                }
                if let Some(push) = &mut self.port.push {
                    if kind == 0x43 {
                        push.send_failed();
                    }
                    push.fail(data);
                }
                if let Some(id) = tp.channel() {
                    tp.link = Link::Closing(id);
                    self.port.cat_tp = Some(tp);
                }
                return Ok(());
            }
            Err(sw) => Err(sw),
        };
        if outcome.is_ok() {
            if let Link::Tcp(tcp) = &mut tp.link {
                tcp.active(self.port.clock.map_or(0, |c| c.elapsed() as u64 / 1000));
            }
        }
        if outcome.is_ok() && kind == 0x43 {
            if let Link::Tcp(tcp) = &mut tp.link {
                let (_, bytes) = wire::single(&body[9..])?;
                tcp.sent(bytes.len());
            }
            if let (Link::Active { session, .. }, Some(clock)) = (&mut tp.link, self.port.clock) {
                // Our SEND DATA always carries command details, device identities, then channel data.
                let (_, packet) = wire::single(&body[9..])?;
                session.confirm_send(packet, clock.elapsed() as u64 / 1000);
            }
        }
        if let Some(push) = &mut self.port.push {
            if outcome.is_ok() {
                push.responded(
                    kind,
                    matches!(&tp.link, Link::Active {session, ..} if session.is_open()),
                );
            } else {
                push.fail(&[]);
            }
        }
        if outcome.is_err() && matches!(&tp.link, Link::Tcp(tcp) if tcp.resolving()) {
            return self.failed_scp81_response(tp);
        }
        if outcome.is_ok() {
            self.port.cat_tp = Some(tp);
        } else if let Some(id) = tp.channel() {
            tp.link = Link::Closing(id);
            self.port.cat_tp = Some(tp);
        }
        outcome
    }

    pub(super) fn cat_tp_event(&mut self, event: ToolkitEvent, mut fields: &[u8]) -> Result<()> {
        let tp = self.port.cat_tp.as_mut().ok_or(Sw::CONDITIONS)?;
        while let Some((tag, _, value)) = take(&mut fields)? {
            match (event, tag, value) {
                (ToolkitEvent::DataAvailable, 0x37, [length, ..]) => {
                    tp.available = *length;
                    break;
                }
                (ToolkitEvent::ChannelStatus, 0x38, [status, _, ..]) => {
                    if status & 0x80 != 0 {
                        break;
                    }
                    let now = self.port.clock.map_or(0, |c| c.elapsed() as u64 / 1000);
                    tp.connection_failed(now)?;
                    break;
                }
                _ => (),
            }
        }
        Ok(())
    }
}
