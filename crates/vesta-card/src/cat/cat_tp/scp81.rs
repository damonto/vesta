//! GP Amendment B administration over a terminal-provided TCP channel.
use super::{command, push, terminal_supports_bip, wire, Card, CatTpBearer, Link, Result, Sw};
use alloc::{boxed::Box, collections::BTreeMap, vec::Vec};

mod dns;

/// A complete HTTP administration script and its optional instance AID.
pub struct Scp81Script {
    pub target: Option<Vec<u8>>,
    pub commands: Vec<u8>,
}

/// Delivery of the authenticated HTTP message, separate from individual APDU statuses.
pub enum Scp81Delivery {
    Delivered(Vec<u8>),
    UnknownApplication,
    NotSecurityDomain,
    SecurityError,
}

/// Platform TLS and HTTP state retained by the owning port until CLOSE CHANNEL.
pub trait Scp81Client: Send {
    /// Advance the TLS stream with bytes delivered by BIP. An empty input starts the handshake.
    fn receive(&mut self, bytes: &[u8]) -> Result<()>;
    /// Ciphertext pending transmission, including any TLS close alert.
    fn output(&self) -> &[u8];
    fn sent(&mut self, count: usize);
    /// Only a fully authenticated HTTP message may yield a script.
    fn take_script(&mut self) -> Option<Scp81Script>;
    fn script_result(&mut self, response: &Scp81Delivery) -> Result<()>;
    fn finished(&self) -> bool;
    /// A PC3ch session reports acceptance only after authenticating its matching response.
    fn take_prose_response(&mut self) -> Option<crate::ProseResponse> {
        None
    }
    /// Export the administration request and HTTP progress. TLS state is transient.
    fn checkpoint(&self) -> Option<Vec<u8>> {
        None
    }
    /// True once a complete HTTP request was transmitted to the RAS.
    fn http_started(&self) -> bool {
        false
    }
    /// Drop the previous secure connection and prepare a fresh handshake.
    fn reconnect(&mut self) -> Result<()> {
        Err(Sw(0x6a81))
    }
}

/// State needed for a new, independently authenticated connection after reset.
#[derive(PartialEq, Eq)]
pub struct Scp81Checkpoint {
    pub iccid: [u8; 10],
    pub domain: Vec<u8>,
    pub tar: [u8; 3],
    pub attempts: u16,
    /// Resolved RAS addresses, in retry order.
    pub addresses: Vec<core::net::IpAddr>,
    /// Platform-specific HTTP progress and credential reference.
    pub client: Vec<u8>,
}

enum TcpPurpose {
    Administration([u8; 3]),
    Prose { row: i64, server: Vec<u8> },
}

pub(super) struct Tcp {
    connection: Scp81Connection,
    ip_retries: u16,
    session_retries: u16,
    retry_at: Option<u64>,
    close_after: Option<u64>,
    reserved_session_retry: bool,
    last_activity: u64,
    id: Option<u8>,
    limit: u8,
    client: Box<dyn Scp81Client>,
    iccid: [u8; 10],
    domain: Vec<u8>,
    purpose: TcpPurpose,
    inner: crate::security_domain::http::InnerChannel,
}

impl Tcp {
    pub(super) fn switching_channel(&self) -> bool {
        self.retry_at.is_some()
    }

    pub(super) fn channel(&self) -> Option<u8> {
        self.id
    }

    fn waiting(&self, now: u64) -> bool {
        self.id.is_none() && self.retry_at.is_some_and(|due| now < due)
    }

    pub(super) fn resolving(&self) -> bool {
        self.connection
            .resolver
            .as_deref()
            .is_some_and(dns::Resolver::resolving)
    }

    pub(super) fn discovering(&self) -> bool {
        self.connection
            .resolver
            .as_deref()
            .is_some_and(dns::Resolver::discovering)
    }

    fn refresh_open(&mut self) -> Result<()> {
        if let Some(resolver) = &self.connection.resolver {
            (self.connection.command, self.connection.fragment) = resolver.open()?;
            if self.id.is_none() {
                self.limit = self.connection.fragment;
            }
        }
        Ok(())
    }

    // A channel with a pending retry keeps its ID until CLOSE succeeds.
    pub(super) fn retry(&mut self, now: u64) -> Result<bool> {
        if self.client.finished() {
            return Ok(false);
        }
        if self.retry_at.is_some() {
            return Ok(true);
        }
        let delay = if !self.resolving() && !self.client.http_started() && self.ip_retries > 0 {
            self.ip_retries -= 1;
            self.connection.ip_retry.delay_ms
        } else if let Some(delay) = self
            .connection
            .resolver
            .as_deref_mut()
            .filter(|r| r.resolving() || !self.client.http_started())
            .and_then(dns::Resolver::failed)
        {
            self.ip_retries = self.connection.ip_retry.count;
            delay
        } else if self.session_retries > 0 {
            self.session_retries -= 1;
            self.reserved_session_retry = true;
            if let Some(resolver) = &mut self.connection.resolver {
                resolver.restart()?;
            }
            self.ip_retries = self.connection.ip_retry.count;
            self.connection.session_retry.delay_ms
        } else {
            return Ok(false);
        };
        self.refresh_open()?;
        self.inner = Default::default();
        self.client.reconnect()?;
        self.retry_at = Some(now.saturating_add(delay));
        Ok(true)
    }

    pub(super) fn closed_for_retry(&mut self) -> bool {
        if self.retry_at.is_none() {
            return false;
        }
        self.id = None;
        self.limit = self.connection.fragment;
        true
    }

    pub(super) fn discovery_unsupported(&mut self) {
        if let Some(resolver) = &mut self.connection.resolver {
            resolver.discovery_unsupported();
        }
    }

    pub(super) fn defer_close(&mut self, due: u64) {
        self.close_after = Some(due);
    }

    pub(super) fn active(&mut self, now: u64) {
        self.last_activity = now;
    }

    pub(super) fn timed_out(&self, now: u64) -> bool {
        self.id.is_some()
            && self.retry_at.is_none()
            && !self.client.finished()
            && self
                .connection
                .timeout
                .is_some_and(|ms| now.saturating_sub(self.last_activity) >= ms)
    }

    pub(super) fn next(&mut self, available: u8, now: u64) -> Option<Vec<u8>> {
        if let Some(due) = self.close_after {
            if now < due {
                return None;
            }
            self.close_after = None;
            return self.id.map(|id| command(0x41, 0, 0x20 | id, &[]));
        }
        if let Some(due) = self.retry_at {
            if let Some(id) = self.id {
                return Some(command(0x41, 0, 0x20 | id, &[]));
            }
            if now < due {
                return None;
            }
            self.retry_at = None;
        }
        let Some(id) = self.id else {
            self.reserved_session_retry = false;
            return Some(self.connection.command.clone());
        };
        let dns = self
            .connection
            .resolver
            .as_deref()
            .filter(|r| r.resolving());
        let bytes = dns.map_or_else(|| self.client.output(), dns::Resolver::output);
        if !bytes.is_empty() {
            let count = bytes.len().min(usize::from(self.limit));
            return Some(command(
                0x43,
                u8::from(dns.is_none() || count == bytes.len()),
                0x20 | id,
                &wire::tlv(0xb6, &bytes[..count]),
            ));
        }
        if self.client.finished() {
            return Some(command(0x41, 0, 0x20 | id, &[]));
        }
        (available != 0).then(|| command(0x42, 0, 0x20 | id, &[0xb7, 1, available.min(self.limit)]))
    }

    pub(super) fn connected(
        &mut self,
        id: u8,
        bearer: Option<&[u8]>,
        buffer: Option<&[u8]>,
        servers: Vec<&[u8]>,
    ) -> Result<()> {
        self.id = Some(id);
        let (Some([_, ..]), Some([hi, lo])) = (bearer, buffer) else {
            return Err(Sw::DATA);
        };
        let size = u16::from_be_bytes([*hi, *lo]);
        if size == 0 {
            return Err(Sw::DATA);
        }
        self.limit = u16::from(self.limit).min(size) as u8;
        if let Some(resolver) = self
            .connection
            .resolver
            .as_deref_mut()
            .filter(|r| r.resolving())
        {
            if resolver.discovering() {
                resolver.discovered(servers.into_iter().map(dns::ip).collect::<Result<_>>()?)?;
                self.refresh_open()?;
                self.retry_at = Some(0);
            }
            return Ok(());
        }
        self.client.receive(&[])
    }

    pub(super) fn received(
        &mut self,
        available: &mut u8,
        count: Option<&[u8]>,
        bytes: Option<&[u8]>,
    ) -> Result<()> {
        let Some([remaining]) = count else {
            return Err(Sw::DATA);
        };
        let bytes = bytes.ok_or(Sw::DATA)?;
        if bytes.len() > usize::from((*available).min(self.limit))
            || (bytes.is_empty() && *remaining != 0)
        {
            return Err(Sw::DATA);
        }
        *available = *remaining;
        if let Some(resolver) = self
            .connection
            .resolver
            .as_deref_mut()
            .filter(|r| r.resolving())
        {
            if resolver.receive(bytes, *remaining)? {
                self.refresh_open()?;
                self.retry_at = Some(0);
            }
            return Ok(());
        }
        self.client.receive(bytes)
    }

    pub(super) fn sent(&mut self, count: usize) {
        if self.retry_at.is_some() {
            return;
        }
        if let Some(resolver) = self
            .connection
            .resolver
            .as_deref_mut()
            .filter(|r| r.resolving())
        {
            resolver.sent(count);
        } else {
            self.client.sent(count);
        }
    }
}

#[derive(Default)]
struct Retry {
    count: u16,
    delay_ms: u64,
}

impl Retry {
    fn parse(value: Option<&[u8]>) -> Result<Self> {
        let Some(raw) = value else {
            return Ok(Self::default());
        };
        let [hi, lo, delay @ ..] = raw else {
            return Err(Sw::DATA);
        };
        if delay.len() > 5 {
            return Err(Sw(0x6a81));
        }
        Ok(Self {
            count: u16::from_be_bytes([*hi, *lo]),
            delay_ms: timer_ms(delay)?,
        })
    }
}

fn timer_ms(bytes: &[u8]) -> Result<u64> {
    let [0x25 | 0xa5, 3, hours, minutes, seconds] = *bytes else {
        return Err(Sw::DATA);
    };
    let decimal = |v: u8, max| {
        let ones = v >> 4;
        let tens = v & 15;
        let number = tens * 10 + ones;
        (ones < 10 && tens < 10 && number <= max)
            .then_some(u64::from(number))
            .ok_or(Sw::DATA)
    };
    Ok(1000 * (3600 * decimal(hours, 23)? + 60 * decimal(minutes, 59)? + decimal(seconds, 59)?))
}

/// RAS OPEN CHANNEL request, completed from ISD, SD and temporary parameters
/// in increasing order of priority, per GP Amendment B §3.7.
pub struct Scp81Connection {
    resolver: Option<Box<dns::Resolver>>,
    session_retry: Retry,
    ip_retry: Retry,
    timeout: Option<u64>,
    command: Vec<u8>,
    fragment: u8,
}

impl Scp81Connection {
    /// Apply the GP Amendment B session and per-RAS-address retry policies.
    pub fn with_retry(
        mut self,
        session: Option<&[u8]>,
        ip: Option<&[u8]>,
        timeout: Option<&[u8]>,
    ) -> Result<Self> {
        self.session_retry = Retry::parse(session)?;
        self.ip_retry = Retry::parse(ip)?;
        self.timeout = timeout.map(timer_ms).transpose()?;
        Ok(self)
    }

    /// Start a fresh connection after a reset, charging one session attempt.
    pub fn after_reset(mut self, checkpoint: &Scp81Checkpoint) -> Result<Self> {
        if checkpoint.attempts > self.session_retry.count {
            return Err(Sw::DATA);
        }
        self.session_retry.count = checkpoint.attempts.checked_sub(1).ok_or(Sw::DATA)?;
        if !checkpoint.addresses.is_empty() {
            let resolver = self.resolver.as_deref_mut().ok_or(Sw::DATA)?;
            resolver.restore_addresses(&checkpoint.addresses)?;
            (self.command, self.fragment) = resolver.open()?;
        }
        Ok(self)
    }

    pub fn from_layers(layers: &[&[u8]]) -> Result<Self> {
        Self::from_network(layers, &[], 0, false)
    }

    /// Prepare the first BIP connection. A RAS address supplied by any layer
    /// takes precedence over all DNS settings (GP Amendment B §3.7).
    pub fn from_network(
        layers: &[&[u8]],
        dns_layers: &[&[u8]],
        query_id: u16,
        me_dns: bool,
    ) -> Result<Self> {
        let merged = merge_fields(layers)?;
        let (resolver, command, fragment) = if merged.contains_key(&(2, 0x3e)) {
            let fields = merged.into_values().flatten().collect::<Vec<_>>();
            let (command, size) = push::bip_open_command(&fields, 224, 2)?;
            (None, command, size as u8)
        } else {
            let fields = merged.into_values().flatten().collect();
            let resolver = dns::Resolver::new(fields, dns_layers, query_id, me_dns)?;
            let (command, size) = resolver.open()?;
            (Some(Box::new(resolver)), command, size)
        };
        Ok(Self {
            session_retry: Retry::default(),
            ip_retry: Retry::default(),
            timeout: None,
            resolver,
            command,
            fragment,
        })
    }
}

type OpenFields = BTreeMap<(u8, u16), Vec<u8>>;
fn merge_fields(layers: &[&[u8]]) -> Result<OpenFields> {
    let mut merged = BTreeMap::new();
    for &fields in layers {
        let mut fields = fields;
        let mut layer = BTreeMap::new();
        while !fields.is_empty() {
            let raw = fields;
            let (tag, _, _) = super::take(&mut fields)?.ok_or(Sw::DATA)?;
            if tag == 0x3c && layer.contains_key(&(2, 0x3e)) {
                // An address before the transport level is a local address,
                // which this bearer cannot reinterpret as a remote endpoint.
                return Err(Sw::DATA);
            }
            let encoded = &raw[..raw.len() - fields.len()];
            // The transport level precedes the remote address, and follows
            // the bearer parameters, network access name and optional login pair.
            let order = match tag {
                0x3c => 1,
                0x3e => 2,
                _ => 0,
            };
            layer
                .entry((order, tag))
                .or_insert_with(Vec::new)
                .extend_from_slice(encoded);
        }
        merged.append(&mut layer);
    }
    Ok(merged)
}

impl Card {
    /// Snapshot resumable jobs for this port in scheduling order.
    pub fn scp81_checkpoints(&self) -> Vec<Scp81Checkpoint> {
        self.port
            .cat_tp
            .iter()
            .chain(&self.port.pending_scp81)
            .filter_map(|bearer| {
                let Link::Tcp(tcp) = &bearer.link else {
                    return None;
                };
                let TcpPurpose::Administration(tar) = tcp.purpose else {
                    return None;
                };
                let attempts = tcp.session_retries + u16::from(tcp.reserved_session_retry);
                if attempts == 0 || tcp.client.finished() {
                    return None;
                }
                Some(Scp81Checkpoint {
                    iccid: tcp.iccid,
                    domain: tcp.domain.clone(),
                    tar,
                    attempts,
                    client: tcp.client.checkpoint()?,
                    addresses: tcp
                        .connection
                        .resolver
                        .as_deref()
                        .map(dns::Resolver::retry_order)
                        .unwrap_or_default(),
                })
            })
            .collect()
    }

    /// The terminal has initialized the BIP facilities required by a RAS connection.
    fn can_start_scp81(&self) -> bool {
        self.powered
            && !self.port.terminated
            && self.port.push.is_none()
            && !self.profile_change_pending()
            && !self.remote_script_busy()
            && terminal_supports_bip(&self.port.terminal_profile, 1)
    }

    /// Terminal Profile byte 33 advertises DNS server discovery with OPEN CHANNEL.
    pub fn supports_scp81_dns_discovery(&self) -> bool {
        self.port
            .terminal_profile
            .get(32)
            .is_some_and(|b| b & 1 != 0)
    }

    /// Called only after authentication of an administration trigger for this RAM TAR.
    pub fn start_scp81(
        &mut self,
        tar: [u8; 3],
        connection: Scp81Connection,
        client: Box<dyn Scp81Client>,
    ) -> Result<()> {
        if self.port.pending_scp81.len() >= 8 {
            return Err(Sw(0x6a84));
        }
        if self.port.scp81_restore_pending || !self.can_start_scp81() {
            return Err(Sw::CONDITIONS);
        }
        let profile = self.active_profile().ok_or(Sw::CONDITIONS)?;
        let target = profile.ota_target(tar)?;
        if !matches!(
            target.application,
            crate::OtaApplication::ApplicationManagement
        ) {
            return Err(Sw::CONDITIONS);
        }
        self.queue_tcp(
            profile.wire_iccid(),
            target.domain.aid.into(),
            TcpPurpose::Administration(tar),
            connection,
            client,
        );
        Ok(())
    }

    fn queue_tcp(
        &mut self,
        iccid: [u8; 10],
        domain: Vec<u8>,
        purpose: TcpPurpose,
        connection: Scp81Connection,
        client: Box<dyn Scp81Client>,
    ) {
        let tcp = Tcp {
            limit: connection.fragment,
            ip_retries: connection.ip_retry.count,
            session_retries: connection.session_retry.count,
            retry_at: None,
            close_after: None,
            reserved_session_retry: false,
            last_activity: 0,
            connection,
            id: None,
            client,
            iccid,
            domain,
            purpose,
            inner: Default::default(),
        };
        let bearer = Box::new(CatTpBearer {
            owner: Some(tcp.domain.clone()),
            link: Link::Tcp(tcp),
            available: 0,
            incoming: Vec::new(),
            discard: false,
        });
        self.port.pending_scp81.push_back(bearer);
        self.activate_scp81();
        self.schedule_toolkit_commands();
    }

    fn schedule_prose(&mut self, backend: &mut impl crate::CardBackend) -> Result<()> {
        if self.port.cat_tp.is_some() || !self.can_start_scp81() {
            return Ok(());
        }
        let Ok((profile, aid, server)) = self.prose_recipient(true) else {
            return Ok(());
        };
        if self.port.prose_blocked.iter().any(|blocked| blocked == aid) {
            return Ok(());
        }
        let Some(upload) = backend.next_prose_report(profile, aid, server)? else {
            return Ok(());
        };
        let crate::ProseUpload::Ready { row, client } = upload else {
            if !self.proactive_pending()
                && self
                    .port
                    .terminal_profile
                    .get(2)
                    .is_some_and(|bits| bits & 0x80 != 0)
                && self
                    .port
                    .terminal_profile
                    .get(21)
                    .is_some_and(|bits| bits & 0x10 != 0)
                && !self
                    .port
                    .prose_bootstrap
                    .iter()
                    .any(|requested| requested == aid)
            {
                let mut fields = alloc::vec![0x92, 7, 1, 0x3f, 0, 0x7f, 0xff, 0x6f, 0xd6];
                wire::put(&mut fields, 0xaf, aid);
                let aid = aid.to_vec();
                self.port.system_command = Some(crate::cat::SystemCommand::GbaRefresh(command(
                    1, 1, 0x82, &fields,
                )));
                self.port.prose_bootstrap.push(aid);
            }
            return Ok(());
        };
        let ip = core::str::from_utf8(server)
            .ok()
            .and_then(|s| s.parse::<core::net::IpAddr>().ok())
            .ok_or(Sw::DATA)?;
        let mut fields = alloc::vec![0xbc, 3, 2, 1, 0xbb];
        match ip {
            core::net::IpAddr::V4(a) => {
                fields.extend([0xbe, 5, 0x21]);
                fields.extend(a.octets());
            }
            core::net::IpAddr::V6(a) => {
                fields.extend([0xbe, 17, 0x57]);
                fields.extend(a.octets());
            }
        }
        let connection = Scp81Connection::from_layers(&[&fields])?;
        let iccid = profile.wire_iccid();
        let server = server.to_vec();
        let aid = aid.to_vec();
        self.port.prose_bootstrap.retain(|a| *a != aid);
        self.queue_tcp(
            iccid,
            aid,
            TcpPurpose::Prose { row, server },
            connection,
            client,
        );
        Ok(())
    }

    /// Run triggers received during another session in arrival order.
    fn activate_scp81(&mut self) {
        let now = self.port.clock.map_or(0, |c| c.elapsed() as u64 / 1000);
        let waiting =
            |bearer: &CatTpBearer| matches!(&bearer.link, Link::Tcp(tcp) if tcp.waiting(now));
        if self.port.cat_tp.as_deref().is_some_and(waiting)
            && self.port.pending_scp81.iter().any(|b| !waiting(b))
        {
            if let Some(bearer) = self.port.cat_tp.take() {
                self.port.pending_scp81.push_back(bearer);
            }
        }
        if self.port.cat_tp.is_none() {
            if let Some(index) = self.port.pending_scp81.iter().position(|b| !waiting(b)) {
                self.port.cat_tp = self.port.pending_scp81.remove(index);
                self.port.event_list.request_cat_tp();
            }
        }
    }

    pub(crate) fn dispatch_scp81(&mut self, backend: &mut impl crate::CardBackend) -> Result<()> {
        if self.port.scp81_restore_pending && self.port.cat_tp.is_none() && self.can_start_scp81() {
            self.port.scp81_restore_pending = false;
            backend.resume_scp81(self)?;
        }
        self.activate_scp81();
        self.schedule_prose(backend)?;
        let Some(Link::Tcp(tcp)) = self.port.cat_tp.as_deref().map(|b| &b.link) else {
            return Ok(());
        };
        let valid = match &tcp.purpose {
            TcpPurpose::Administration(tar) => self.active_profile().is_some_and(|p| {
                p.wire_iccid() == tcp.iccid
                    && p.ota_target(*tar).is_ok_and(|t| {
                        t.domain.aid == tcp.domain
                            && matches!(t.application, crate::OtaApplication::ApplicationManagement)
                    })
            }),
            TcpPurpose::Prose { server, .. } => {
                self.prose_recipient(true).is_ok_and(|(p, aid, dest)| {
                    p.wire_iccid() == tcp.iccid && aid == tcp.domain && dest == server
                })
            }
        };
        if !valid {
            if tcp.channel().is_none() {
                self.port.cat_tp = None;
            } else if let Some(bearer) = self.port.cat_tp.as_deref_mut() {
                bearer.link_lost();
            }
            return Ok(());
        }
        let Some(Link::Tcp(tcp)) = self.port.cat_tp.as_deref_mut().map(|b| &mut b.link) else {
            return Ok(());
        };
        let tar = match &tcp.purpose {
            TcpPurpose::Administration(tar) => *tar,
            TcpPurpose::Prose { row, server } => {
                match tcp.client.take_prose_response() {
                    Some(crate::ProseResponse::Accepted) => {
                        backend.confirm_prose_report(&tcp.iccid, &tcp.domain, server, *row)?
                    }
                    Some(crate::ProseResponse::InvalidMessageFormat) => {
                        self.port.prose_blocked.push(tcp.domain.clone())
                    }
                    None => (),
                }
                return Ok(());
            }
        };
        let Some(script) = tcp.client.take_script() else {
            return Ok(());
        };
        let mut inner = core::mem::take(&mut tcp.inner);
        let result = self.execute_scp81_script(tar, &script, &mut inner, backend);
        if let Some(bearer) = self.port.cat_tp.as_deref_mut() {
            if let Link::Tcp(tcp) = &mut bearer.link {
                tcp.inner = inner;
                let result = result.and_then(|delivery| tcp.client.script_result(&delivery));
                if let Err(sw) = result {
                    bearer.link_lost();
                    if sw == Sw(0x6581) {
                        return Err(sw);
                    }
                }
            }
        }
        Ok(())
    }
}
