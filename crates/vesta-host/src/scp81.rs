//! GlobalPlatform Amendment B administration over the card's BIP stream.
pub(super) mod http;
pub(super) mod recovery;
use crate::der;
use http::Config;
use openssl::ssl::{
    ErrorCode, Ssl, SslContext, SslMethod, SslOptions, SslStream, SslVerifyMode, SslVersion,
};
use std::{
    collections::VecDeque,
    io::{self, Read, Write},
};
use vesta_card::{Card, Result, Scp81Client, Scp81Delivery, Scp81Script, Sw};
use zeroize::Zeroizing;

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
pub(super) fn trigger(card: &mut Card, tar: [u8; 3], trigger: &[u8]) -> Result<Vec<u8>> {
    match start(card, tar, trigger, None) {
        Ok(()) => Ok(Vec::new()),
        Err(sw @ Sw(0x6581)) => Err(sw),
        Err(sw) => {
            let [hi, lo] = sw.0.to_be_bytes();
            Ok(vec![1, hi, lo])
        }
    }
}

fn start(
    card: &mut Card,
    tar: [u8; 3],
    raw: &[u8],
    restored: Option<(&vesta_card::Scp81Checkpoint, &recovery::HttpState<'_>)>,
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
    let mut client = Client::new(identity, psk, versions, config)?;
    if parameters.session_retry.is_some() {
        // Revalidate the original SD, parameters, and key on every cold resume.
        sources.extend([domain.aid, &tar, identity]);
        let binding = recovery::binding(psk, versions, &sources)?;
        if let Some((checkpoint, state)) = restored {
            if checkpoint.iccid != profile.wire_iccid()
                || checkpoint.domain != domain.aid
                || state.binding != binding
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
    let mut query_id = [0; 2];
    openssl::rand::rand_bytes(&mut query_id).map_err(|_| Sw(0x6581))?;
    let connection = vesta_card::Scp81Connection::from_network(
        &parameters.connection,
        &dns,
        u16::from_be_bytes(query_id),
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

// OpenSSL reads and writes TLS records here. Only BIP terminal responses and
// proactive SEND DATA commands move bytes across the card boundary.
#[derive(Default)]
pub(super) struct Records {
    pub(super) input: VecDeque<u8>,
    pub(super) output: Vec<u8>,
    pub(super) sent: usize,
}

impl Read for Records {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if self.input.is_empty() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.input.read(bytes)
    }
}
impl Write for Records {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() + self.output.len() > 160 * 1024 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.output.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Client {
    context: SslContext,
    stream: SslStream<Records>,
    first_request_sent: bool,
    source: Option<(Vec<u8>, Vec<u8>)>,
    resume: bool,
    http: Config,
    script: Option<Scp81Script>,
    established: bool,
    next: bool,
    closed: bool,
}
impl Client {
    fn new(identity: &[u8], psk: &[u8], versions: u8, http: Config) -> Result<Self> {
        let err = |_| Sw(0x6581);
        let mut ctx = SslContext::builder(SslMethod::tls_client()).map_err(err)?;
        let (min, max) = match versions {
            4 => (SslVersion::TLS1_2, SslVersion::TLS1_2),
            8 => (SslVersion::TLS1_3, SslVersion::TLS1_3),
            12 => (SslVersion::TLS1_2, SslVersion::TLS1_3),
            _ => return Err(Sw(0x6a81)),
        };
        ctx.set_min_proto_version(Some(min)).map_err(err)?;
        ctx.set_max_proto_version(Some(max)).map_err(err)?;
        ctx.set_cipher_list("PSK-AES128-CBC-SHA256").map_err(err)?;
        ctx.set_ciphersuites("TLS_AES_128_GCM_SHA256:TLS_AES_128_CCM_SHA256")
            .map_err(err)?;
        // A certificate-based full handshake must never authorize a RAM script.
        ctx.set_verify_callback(SslVerifyMode::PEER, |_, _| false);
        ctx.set_options(SslOptions::NO_RENEGOTIATION | SslOptions::NO_COMPRESSION);
        let identity = identity.to_vec();
        let key = Zeroizing::new(psk.to_vec());
        ctx.set_psk_client_callback(move |_, _, id, secret| {
            if identity.len() >= id.len() || key.len() > secret.len() {
                return Ok(0);
            }
            id[..identity.len()].copy_from_slice(&identity);
            id[identity.len()] = 0;
            secret[..key.len()].copy_from_slice(&key);
            Ok(key.len())
        });
        let context = ctx.build();
        let ssl = Ssl::new(&context).map_err(err)?;
        let stream = SslStream::new(ssl, Records::default()).map_err(err)?;
        Ok(Self {
            context,
            first_request_sent: false,
            source: None,
            resume: false,
            stream,
            http,
            script: None,
            established: false,
            next: false,
            closed: false,
        })
    }
    fn post(&mut self, response: Option<&Scp81Delivery>, resume: bool) -> Result<()> {
        self.stream
            .write_all(&self.http.post(response, resume))
            .map_err(|_| Sw::DATA)
    }
    fn close(&mut self) -> Result<()> {
        self.closed = true;
        match self.stream.shutdown() {
            Ok(_) => Ok(()),
            Err(e) if e.code() == ErrorCode::WANT_READ => Ok(()),
            Err(_) => Err(Sw::DATA),
        }
    }
}
impl Scp81Client for Client {
    fn receive(&mut self, bytes: &[u8]) -> Result<()> {
        self.stream.get_mut().input.extend(bytes);
        if !self.established {
            match self.stream.connect() {
                Ok(()) => {
                    let ssl = self.stream.ssl();
                    // OpenSSL reports external-PSK handshakes as resumed in TLS 1.3.
                    if ssl.version2() == Some(SslVersion::TLS1_3) && !ssl.session_reused() {
                        return Err(Sw(0x6982));
                    }
                    self.established = true;
                    self.post(None, self.resume)?;
                }
                Err(e) if e.code() == ErrorCode::WANT_READ => return Ok(()),
                Err(_) => return Err(Sw::DATA),
            }
        }
        let mut buf = [0; 4096];
        loop {
            match self.stream.ssl_read(&mut buf) {
                Ok(0) => return Err(Sw::DATA),
                Ok(n) => {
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
                Err(e) if e.code() == ErrorCode::WANT_READ => return Ok(()),
                Err(_) => return Err(Sw::DATA),
            }
        }
    }
    fn output(&self) -> &[u8] {
        let io = self.stream.get_ref();
        &io.output[io.sent..]
    }
    fn sent(&mut self, count: usize) {
        let io = self.stream.get_mut();
        io.sent += count;
        if io.sent == io.output.len() {
            self.first_request_sent |= self.established;
            io.output.clear();
            io.sent = 0;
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
            recovery::HttpState {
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
        let ssl = Ssl::new(&self.context).map_err(|_| Sw(0x6581))?;
        self.stream = SslStream::new(ssl, Records::default()).map_err(|_| Sw(0x6581))?;
        self.resume |= std::mem::take(&mut self.first_request_sent);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls13_psk_authentication_before_first_post() {
        let psk = [0x42; 32];
        let mut ctx = SslContext::builder(SslMethod::tls_server()).unwrap();
        ctx.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
        ctx.set_max_proto_version(Some(SslVersion::TLS1_3)).unwrap();
        ctx.set_ciphersuites("TLS_AES_128_GCM_SHA256").unwrap();
        ctx.set_psk_server_callback(move |_, identity, secret| {
            if identity != Some(b"test".as_slice()) {
                return Ok(0);
            }
            secret[..psk.len()].copy_from_slice(&psk);
            Ok(psk.len())
        });
        let ctx = ctx.build();
        for (key, accepted) in [([0x42; 32], true), ([0x51; 32], false)] {
            let mut server = SslStream::new(Ssl::new(&ctx).unwrap(), Records::default()).unwrap();
            let config = Config::new(b"localhost", b"test", b"/admin").unwrap();
            let mut client = Client::new(b"test", &key, 8, config).unwrap();
            client.receive(&[]).unwrap();
            let mut authenticated = false;
            for _ in 0..16 {
                let bytes = client.output();
                server.get_mut().input.extend(bytes);
                client.sent(bytes.len());
                match server.accept() {
                    Ok(()) => {
                        authenticated = true;
                        break;
                    }
                    Err(e) if e.code() == ErrorCode::WANT_READ => (),
                    Err(_) if !accepted => break,
                    Err(e) => panic!("{e}"),
                }
                let records = std::mem::take(&mut server.get_mut().output);
                for chunk in records.chunks(79) {
                    client.receive(chunk).unwrap();
                }
            }
            assert_eq!(authenticated, accepted);
            assert_eq!(client.established, accepted);
            if accepted {
                let mut bytes = [0u8; 512];
                let n = server.ssl_read(&mut bytes).unwrap();
                assert!(bytes[..n].starts_with(b"POST /admin HTTP/1.1\r\n"));
                assert!(server.ssl().session_reused());
            }
        }
    }
}
