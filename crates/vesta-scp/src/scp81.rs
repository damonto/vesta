//! GP Amendment B. Trigger authorization, HTTP exchange and cold restart.
use crate::http::Config;
use alloc::{boxed::Box, vec, vec::Vec};
use subtle::ConstantTimeEq;
use vesta_card::{der, Card, Result, Scp81Client, Scp81Delivery, Scp81Script, Sw};

/// A nonblocking TLS-PSK transport. Only release plaintext after authenticating
/// the configured PSK. A reconnect must discard the entire old TLS session.
pub trait Tls: Send + Sized + 'static {
    fn new(identity: &[u8], psk: &[u8], versions: u8) -> Result<Self>;
    fn input(&mut self, data: &[u8]);
    /// False means more records are needed to complete authentication.
    fn handshake(&mut self) -> Result<bool>;
    /// None means the peer has not supplied another complete record yet.
    fn read(&mut self, buffer: &mut [u8]) -> Result<Option<usize>>;
    fn write(&mut self, bytes: &[u8]) -> Result<()>;
    fn output(&self) -> &[u8];
    fn sent(&mut self, count: usize);
    fn close(&mut self) -> Result<()>;
    fn reconnect(&mut self) -> Result<()>;
}

struct HttpState<'a> {
    pub trigger: &'a [u8],
    pub binding: &'a [u8],
    pub uri: &'a [u8],
    pub resume: bool,
}

impl HttpState<'_> {
    fn encode(&self) -> Vec<u8> {
        let mut out = der::wrap(0x80, self.trigger);
        out.extend(der::wrap(0x81, self.binding));
        out.extend(der::wrap(0x82, self.uri));
        out.extend([0x83, 1, self.resume.into()]);
        out
    }

    fn decode(mut data: &[u8]) -> Result<HttpState<'_>> {
        let trigger = der::next(&mut data, 0x80)?.value;
        let binding = der::next(&mut data, 0x81)?.value;
        let uri = der::next(&mut data, 0x82)?.value;
        let resume = match der::single(data, 0x83)? {
            [0] => false,
            [1] => true,
            _ => return Err(Sw::DATA),
        };
        if binding.len() != 32 {
            return Err(Sw::DATA);
        }
        Ok(HttpState {
            trigger,
            binding,
            uri,
            resume,
        })
    }
}

// A key or configuration replacement invalidates the old request. Length
// prefixes keep adjacent parameter sets unambiguous, including empty ones.
fn binding(key: &[u8], versions: u8, fields: &[&[u8]]) -> Result<Vec<u8>> {
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha256;
    let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| Sw(0x6581))?;
    mac.update(b"Vesta SCP81 checkpoint v1");
    mac.update(&[versions]);
    for field in fields {
        mac.update(&(field.len() as u64).to_be_bytes());
        mac.update(field);
    }
    Ok(mac.finalize().into_bytes().to_vec())
}

pub fn restore<T: Tls>(
    card: &mut Card,
    job: &vesta_card::Scp81Checkpoint,
    query_id: impl FnOnce() -> Result<u16>,
) -> Result<()> {
    let state = HttpState::decode(&job.client).map_err(|_| Sw(0x6581))?;
    start::<T>(card, job.tar, state.trigger, Some((job, &state)), query_id)
}

#[derive(Default)]
struct Parameters<'a> {
    connection: Vec<&'a [u8]>,
    security: Option<&'a [u8]>,
    session_retry: Option<&'a [u8]>,
    ip_retry: Option<&'a [u8]>,
    timeout: Option<&'a [u8]>,
    host: Option<&'a [u8]>,
    from: Option<&'a [u8]>,
    uri: Option<&'a [u8]>,
}

impl<'a> Parameters<'a> {
    fn read(mut data: &'a [u8]) -> Result<Self> {
        let mut set = Self::default();
        let mut seen = Vec::new();
        while !data.is_empty() {
            let field = der::take(&mut data)?;
            if field.value.is_empty() || seen.contains(&field.tag) {
                return Err(Sw::DATA);
            }
            seen.push(field.tag);
            match field.tag {
                0x84 => set.connection.push(field.value),
                0x85 if set.security.is_none() => set.security = Some(field.value),
                0xa5 if set.security.is_none() => {
                    let mut list = field.value;
                    set.security = Some(der::next(&mut list, 0x85)?.value);
                    while !list.is_empty() {
                        parse_security(der::next(&mut list, 0x85)?.value)?;
                    }
                }
                0x86 => set.session_retry = Some(field.value),
                0x8a => set.ip_retry = Some(field.value),
                0x8b => set.timeout = Some(field.value),
                0x89 => {
                    let mut fields = field.value;
                    while !fields.is_empty() {
                        let field = der::take(&mut fields)?;
                        let slot = match field.tag {
                            0x8a => &mut set.host,
                            0x8b => &mut set.from,
                            0x8c => &mut set.uri,
                            _ => return Err(Sw::DATA),
                        };
                        if field.value.is_empty() || slot.replace(field.value).is_some() {
                            return Err(Sw::DATA);
                        }
                    }
                }
                _ => return Err(Sw(0x6a81)),
            }
        }
        Ok(set)
    }

    fn overlay(&mut self, source: Self) {
        self.connection.extend(source.connection);
        self.security = source.security.or(self.security);
        self.session_retry = source.session_retry.or(self.session_retry);
        self.ip_retry = source.ip_retry.or(self.ip_retry);
        self.timeout = source.timeout.or(self.timeout);
        self.host = source.host.or(self.host);
        self.from = source.from.or(self.from);
        self.uri = source.uri.or(self.uri);
    }
}

/// Return application response data for an authenticated trigger. Delivery of
/// the packet itself succeeded even when the requested session cannot start.
pub fn trigger<T: Tls>(
    card: &mut Card,
    tar: [u8; 3],
    trigger: &[u8],
    query_id: impl FnOnce() -> Result<u16>,
) -> Result<Vec<u8>> {
    match start::<T>(card, tar, trigger, None, query_id) {
        Ok(()) => Ok(Vec::new()),
        Err(sw @ Sw(0x6581)) => Err(sw),
        Err(sw) => {
            let [hi, lo] = sw.0.to_be_bytes();
            Ok(vec![1, hi, lo])
        }
    }
}

fn start<T: Tls>(
    card: &mut Card,
    tar: [u8; 3],
    raw: &[u8],
    restored: Option<(&vesta_card::Scp81Checkpoint, &HttpState<'_>)>,
    query_id: impl FnOnce() -> Result<u16>,
) -> Result<()> {
    let trigger = der::single(raw, 0x81)?;
    let mut fields = trigger;
    let mut overrides = None;
    let mut dns_override = None;
    while !fields.is_empty() {
        let field = der::take(&mut fields)?;
        let slot = match field.tag {
            0x83 => &mut overrides,
            0xb3 => &mut dns_override,
            _ => return Err(Sw::DATA),
        };
        if slot.replace(field.value).is_some() || field.value.is_empty() {
            return Err(Sw::DATA);
        }
    }
    let mut dns = Vec::new();
    let profile = card.active_profile().ok_or(Sw::CONDITIONS)?;
    let domain = profile.ota_target(tar)?.domain;
    let mut parameters = Parameters::default();
    let mut sources = vec![raw];
    if let Some(issuer) = profile
        .image
        .security_domains()
        .next()
        .filter(|sd| sd.aid != domain.aid)
    {
        let data = profile
            .image
            .management_data(&issuer)
            .map_err(|_| Sw::DATA)?;
        sources.extend([
            data.administration_session.unwrap_or_default(),
            data.dns_resolution.unwrap_or_default(),
        ]);
        dns.extend(data.dns_resolution);
        parameters.overlay(Parameters::read(
            data.administration_session.unwrap_or_default(),
        )?);
    }
    let data = profile
        .image
        .management_data(&domain)
        .map_err(|_| Sw::DATA)?;
    parameters.overlay(Parameters::read(
        data.administration_session.unwrap_or_default(),
    )?);
    sources.extend([
        data.administration_session.unwrap_or_default(),
        data.dns_resolution.unwrap_or_default(),
    ]);
    let temporary = Parameters::read(overrides.unwrap_or_default())?;
    if temporary.ip_retry.is_some() || temporary.timeout.is_some() {
        return Err(Sw::DATA);
    }
    parameters.overlay(temporary);
    if let Some(mut fields) = dns_override {
        let mut seen = Vec::new();
        while !fields.is_empty() {
            let field = der::take(&mut fields)?;
            if !matches!(field.tag, 0xd6 | 0xfa)
                || field.value.is_empty()
                || seen.contains(&field.tag)
            {
                return Err(Sw::DATA);
            }
            seen.push(field.tag);
        }
    }
    dns.extend(data.dns_resolution);
    dns.extend(dns_override);
    let (identity, version, id, sha) = parse_security(parameters.security.ok_or(Sw::DATA)?)?;
    let (mut versions, psk) = domain.scp81_psk(version, id).ok_or(Sw(0x6982))?;
    if sha.is_some_and(|hash| hash != 2) {
        versions &= !8; // Both supported TLS 1.3 suites use SHA-256.
    }
    let config = Config::new(
        parameters.host.ok_or(Sw::DATA)?,
        parameters.from.ok_or(Sw::DATA)?,
        parameters.uri.ok_or(Sw::DATA)?,
    )?;
    let mut client = Client::new(T::new(identity, psk, versions)?, config);
    if parameters.session_retry.is_some() {
        // Revalidate the original SD, parameters, and key on every cold resume.
        sources.extend([domain.aid, &tar, identity]);
        let binding = binding(psk, versions, &sources)?;
        if let Some((checkpoint, state)) = restored {
            if checkpoint.iccid != profile.wire_iccid()
                || checkpoint.domain != domain.aid
                || !bool::from(state.binding.ct_eq(&binding))
            {
                return Err(Sw::CONDITIONS);
            }
            client.http.restore_uri(state.uri)?;
            client.resume = state.resume;
        }
        client.source = Some((raw.into(), binding));
    } else if restored.is_some() {
        return Err(Sw::CONDITIONS);
    }
    let query_id = query_id()?;
    let connection = vesta_card::Scp81Connection::from_network(
        &parameters.connection,
        &dns,
        query_id,
        card.supports_scp81_dns_discovery()
            || restored.is_some_and(|(job, _)| !job.addresses.is_empty()),
    )?
    .with_retry(
        parameters.session_retry,
        parameters.ip_retry,
        parameters.timeout,
    )?;
    let connection = match restored {
        Some((job, _)) => connection.after_reset(job)?,
        None => connection,
    };
    card.start_scp81(tar, connection, Box::new(client))
}

fn parse_security(data: &[u8]) -> Result<(&[u8], u8, u8, Option<u8>)> {
    let (&length, rest) = data.split_first().ok_or(Sw::DATA)?;
    let (identity, reference) = rest.split_at_checked(usize::from(length)).ok_or(Sw::DATA)?;
    let [2, version, id, sha @ ..] = reference else {
        return Err(Sw::DATA);
    };
    if identity.is_empty() || identity.contains(&0) || sha.len() > 1 {
        return Err(Sw::DATA);
    }
    Ok((identity, *version, *id, sha.first().copied()))
}

pub struct Client<T> {
    tls: T,
    first_request_sent: bool,
    source: Option<(Vec<u8>, Vec<u8>)>,
    resume: bool,
    http: Config,
    script: Option<Scp81Script>,
    established: bool,
    next: bool,
    closed: bool,
}
impl<T: Tls> Client<T> {
    pub fn new(tls: T, http: Config) -> Self {
        Self {
            tls,
            http,
            first_request_sent: false,
            source: None,
            resume: false,
            script: None,
            established: false,
            next: false,
            closed: false,
        }
    }
    pub fn established(&self) -> bool {
        self.established
    }
    fn post(&mut self, response: Option<&Scp81Delivery>, resume: bool) -> Result<()> {
        self.tls.write(&self.http.post(response, resume))
    }
    fn close(&mut self) -> Result<()> {
        self.closed = true;
        self.tls.close()
    }
}
impl<T: Tls> Scp81Client for Client<T> {
    fn receive(&mut self, bytes: &[u8]) -> Result<()> {
        self.tls.input(bytes);
        if !self.established {
            if !self.tls.handshake()? {
                return Ok(());
            }
            self.established = true;
            self.post(None, self.resume)?;
        }
        let mut buf = [0; 4096];
        while let Some(n) = self.tls.read(&mut buf)? {
            if n == 0 || n > buf.len() {
                return Err(Sw::DATA);
            }
            if let Some(reply) = self.http.read_response(&buf[..n])? {
                self.next = reply.next;
                if !reply.script.is_empty() {
                    self.script = Some(Scp81Script {
                        commands: reply.script,
                        target: reply.target,
                    });
                    return Ok(());
                }
                if !reply.next {
                    return self.close();
                }
                self.post(None, false)?;
            }
        }
        Ok(())
    }
    fn output(&self) -> &[u8] {
        self.tls.output()
    }
    fn sent(&mut self, count: usize) {
        self.tls.sent(count);
        if self.tls.output().is_empty() {
            self.first_request_sent |= self.established;
        }
    }
    fn take_script(&mut self) -> Option<Scp81Script> {
        self.script.take()
    }
    fn script_result(&mut self, response: &Scp81Delivery) -> Result<()> {
        if self.next {
            self.post(Some(response), false)
        } else {
            self.close()
        }
    }
    fn checkpoint(&self) -> Option<Vec<u8>> {
        let (trigger, binding) = self.source.as_ref()?;
        Some(
            HttpState {
                trigger,
                binding,
                uri: self.http.uri.as_bytes(),
                resume: self.resume || self.first_request_sent,
            }
            .encode(),
        )
    }
    fn http_started(&self) -> bool {
        self.first_request_sent
    }

    fn reconnect(&mut self) -> Result<()> {
        self.tls.reconnect()?;
        self.resume |= core::mem::take(&mut self.first_request_sent);
        self.http.discard_partial_response();
        self.established = false;
        self.next = false;
        self.script = None;
        Ok(())
    }

    fn finished(&self) -> bool {
        self.closed
    }
}
