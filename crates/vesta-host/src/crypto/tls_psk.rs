//! The BIP client's external-PSK profiles for SCP81 and TS 33.222 PC3ch.
mod hello;
mod record;
#[cfg(test)]
mod tests;
mod tls12;
mod tls13;
mod wire;

use hmac::{Hmac, KeyInit, Mac};
use record::{Cipher, Direction};
use sha2::{Digest, Sha256};
use std::{collections::VecDeque, io::Read, mem};
use subtle::ConstantTimeEq;
use vesta_card::{Result, Sw};
use vesta_scp::scp81::Tls;
use x25519_dalek::StaticSecret;
use zeroize::Zeroizing;

const INVALID: Sw = Sw(0x6982);
const MAX_PLAIN: usize = 1 << 14;
const BUFFER_LIMIT: usize = 160 * 1024;

#[cfg(test)]
std::thread_local! {
    pub(crate) static PC3CH_REPLAY_RANDOM: std::cell::Cell<Option<[u8; 32]>> = const { std::cell::Cell::new(None) };
}

fn mac(key: &[u8], fields: &[&[u8]]) -> [u8; 32] {
    let mut hmac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts keys of any length");
    for field in fields {
        hmac.update(field);
    }
    hmac.finalize().into_bytes().into()
}

struct Config {
    identity: Vec<u8>,
    psk: Zeroizing<Vec<u8>>,
    profile: Profile,
}

enum Profile {
    Scp81Tls12,
    Scp81Tls13,
    Scp81Tls12And13,
    Prose {
        server_name: String,
        required_hint: &'static [u8],
    },
}

impl Profile {
    fn tls12_suite(&self) -> Option<tls12::Suite> {
        match self {
            Self::Scp81Tls12 | Self::Scp81Tls12And13 => Some(tls12::Suite::Cbc),
            Self::Scp81Tls13 => None,
            Self::Prose { .. } => Some(tls12::Suite::Gcm),
        }
    }

    fn offers_tls13(&self) -> bool {
        matches!(self, Self::Scp81Tls13 | Self::Scp81Tls12And13)
    }
}

#[derive(Default)]
enum Phase {
    #[default]
    Start,
    ServerHello(Option<StaticSecret>),
    ServerFlight12(tls12::Hello),
    ChangeCipherSpec12(Zeroizing<[u8; 48]>, tls12::Keys),
    Finished12(Zeroizing<[u8; 48]>),
    Extensions13(tls13::Handshake),
    Finished13(tls13::Handshake),
    Connected,
    Closed,
    Failed,
}

#[derive(Default)]
struct Session {
    phase: Phase,
    random: [u8; 32],
    transcript: Sha256,
    incoming: Direction,
    outgoing: Direction,
    input: VecDeque<u8>,
    fragments: Vec<u8>,
    plaintext: VecDeque<u8>,
    output: Vec<u8>,
    sent: usize,
}

pub(crate) struct Transport {
    config: Config,
    session: Session,
}

impl Transport {
    pub(crate) fn prose(
        identity: &[u8],
        psk: &[u8],
        host: &str,
        hint: &'static [u8],
    ) -> Result<Self> {
        Self::with_profile(
            identity,
            psk,
            Profile::Prose {
                server_name: host.to_owned(),
                required_hint: hint,
            },
        )
    }

    fn with_profile(identity: &[u8], psk: &[u8], profile: Profile) -> Result<Self> {
        if identity.is_empty()
            || psk.is_empty()
            || u16::try_from(identity.len()).is_err()
            || u16::try_from(psk.len()).is_err()
        {
            return Err(Sw::DATA);
        }
        Ok(Self {
            config: Config {
                identity: identity.to_vec(),
                psk: Zeroizing::new(psk.to_vec()),
                profile,
            },
            session: Session::default(),
        })
    }

    fn step<T>(&mut self, operation: impl FnOnce(&mut Session, &Config) -> Result<T>) -> Result<T> {
        if matches!(self.session.phase, Phase::Failed) {
            return Err(INVALID);
        }
        let result = operation(&mut self.session, &self.config);
        if result.is_err() {
            self.session = Session {
                phase: Phase::Failed,
                ..Session::default()
            };
        }
        result
    }
}

impl Session {
    fn start(&mut self, config: &Config) -> Result<()> {
        getrandom::fill(&mut self.random).map_err(|_| Sw(0x6581))?;
        #[cfg(test)]
        if matches!(config.profile, Profile::Prose { .. }) {
            if let Some(random) = PC3CH_REPLAY_RANDOM.take() {
                self.random = random;
            }
        }
        let ephemeral = if config.profile.offers_tls13() {
            let mut bytes = Zeroizing::new([0; 32]);
            getrandom::fill(bytes.as_mut_slice()).map_err(|_| Sw(0x6581))?;
            Some(StaticSecret::from(*bytes))
        } else {
            None
        };
        self.client_hello(config, ephemeral)
    }

    fn client_hello(&mut self, config: &Config, ephemeral: Option<StaticSecret>) -> Result<()> {
        let message = hello::client(config, &self.random, ephemeral.as_ref())?;
        self.send_handshake(&message)?;
        self.phase = Phase::ServerHello(ephemeral);
        Ok(())
    }

    fn send(&mut self, kind: u8, data: &[u8]) -> Result<()> {
        if self.sent > 0 {
            self.output.drain(..self.sent);
            self.sent = 0;
        }
        for chunk in data.chunks(MAX_PLAIN) {
            let record = self.outgoing.seal(kind, chunk)?;
            if self.output.len() + record.len() > BUFFER_LIMIT {
                return Err(INVALID);
            }
            self.output.extend(record);
        }
        Ok(())
    }

    fn send_handshake(&mut self, message: &[u8]) -> Result<()> {
        self.transcript.update(message);
        self.send(22, message)
    }

    fn client_flight12(&mut self, config: &Config, hello: tls12::Hello) -> Result<Phase> {
        if matches!(config.profile, Profile::Prose { .. }) && !hello.received_hint {
            return Err(INVALID);
        }
        let mut identity = Vec::new();
        wire::put_vector(&mut identity, &config.identity)?;
        self.send_handshake(&wire::handshake(16, &identity)?)?;
        let (master, client, server) = hello.keys(&config.psk, &self.random, &self.transcript)?;
        self.send(20, &[1])?;
        self.outgoing.install(Cipher::Tls12(client));
        let finished = tls12::finished(
            &master,
            b"client finished",
            &self.transcript.clone().finalize(),
        );
        self.send_handshake(&wire::handshake(20, &finished)?)?;
        Ok(Phase::ChangeCipherSpec12(master, server))
    }

    fn message(&mut self, config: &Config, message: &[u8], ends_record: bool) -> Result<()> {
        let kind = message[0];
        let body = &message[4..];
        if matches!(self.phase, Phase::Connected) {
            return self.post_handshake(kind, body, ends_record);
        }
        let previous_hash = self.transcript.clone().finalize();
        self.transcript.update(message);
        let phase = mem::replace(&mut self.phase, Phase::Failed);
        self.phase = match (phase, kind) {
            (Phase::ServerHello(ephemeral), 2) => match hello::server(config, body)? {
                hello::Negotiated::Tls12(hello) => Phase::ServerFlight12(hello),
                hello::Negotiated::Tls13(suite, peer) if ends_record => {
                    let private = ephemeral.ok_or(INVALID)?;
                    let shared = peer.map(|public| private.diffie_hellman(&public));
                    if shared.as_ref().is_some_and(|key| !key.was_contributory()) {
                        return Err(INVALID);
                    }
                    let input = shared.as_ref().map_or(&[0; 32], |key| key.as_bytes());
                    let (schedule, client, server) = tls13::Handshake::new(
                        suite,
                        &config.psk,
                        input,
                        &self.transcript.clone().finalize(),
                    )?;
                    self.incoming.install(Cipher::Tls13(server));
                    self.outgoing.install(Cipher::Tls13(client));
                    Phase::Extensions13(schedule)
                }
                _ => return Err(INVALID),
            },
            (Phase::ServerFlight12(mut hello), 12) if !hello.received_hint => {
                let mut fields = body;
                let hint = wire::vector16(&mut fields)?;
                wire::end(fields)?;
                if let Profile::Prose { required_hint, .. } = &config.profile {
                    if !hint
                        .split(|&byte| byte == b';')
                        .any(|token| token == *required_hint)
                    {
                        return Err(INVALID);
                    }
                }
                hello.received_hint = true;
                Phase::ServerFlight12(hello)
            }
            (Phase::ServerFlight12(hello), 14) if body.is_empty() && ends_record => {
                self.client_flight12(config, hello)?
            }
            (Phase::Finished12(master), 20) if ends_record => {
                let expected = tls12::finished(&master, b"server finished", &previous_hash);
                if !bool::from(body.ct_eq(&expected)) {
                    return Err(INVALID);
                }
                Phase::Connected
            }
            (Phase::Extensions13(schedule), 8) => {
                hello::encrypted_extensions(body)?;
                Phase::Finished13(schedule)
            }
            (Phase::Finished13(schedule), 20) if ends_record => {
                let expected = self.incoming.tls13()?.finished(&previous_hash)?;
                if !bool::from(body.ct_eq(&expected)) {
                    return Err(INVALID);
                }
                let hash = self.transcript.clone().finalize();
                let (client, server) = schedule.application_keys(&hash)?;
                let finished = self.outgoing.tls13()?.finished(&hash)?;
                self.send_handshake(&wire::handshake(20, &finished)?)?;
                self.incoming.install(Cipher::Tls13(server));
                self.outgoing.install(Cipher::Tls13(client));
                Phase::Connected
            }
            _ => return Err(INVALID),
        };
        Ok(())
    }

    fn post_handshake(&mut self, kind: u8, mut body: &[u8], ends_record: bool) -> Result<()> {
        self.incoming.tls13()?;
        match kind {
            4 => {
                wire::take(&mut body, 8)?;
                wire::vector8(&mut body)?;
                if wire::vector16(&mut body)?.is_empty() {
                    return Err(INVALID);
                }
                wire::extensions(body)?;
            }
            24 if ends_record && matches!(body, [0] | [1]) => {
                self.incoming.update()?;
                if body == [1] {
                    self.send(22, &wire::handshake(24, &[0])?)?;
                    self.outgoing.update()?;
                }
            }
            _ => return Err(INVALID),
        }
        Ok(())
    }

    fn handshake_fragment(&mut self, config: &Config, data: &[u8]) -> Result<()> {
        if data.is_empty() || self.fragments.len() + data.len() > BUFFER_LIMIT {
            return Err(INVALID);
        }
        self.fragments.extend_from_slice(data);
        let mut cursor = 0;
        let mut fragments = mem::take(&mut self.fragments);
        while let Some(header) = fragments[cursor..].first_chunk::<4>() {
            let length = u32::from_be_bytes([0, header[1], header[2], header[3]]) as usize;
            if length > BUFFER_LIMIT - 4 {
                return Err(INVALID);
            }
            let end = cursor + 4 + length;
            if end > fragments.len() {
                break;
            }
            self.message(config, &fragments[cursor..end], end == fragments.len())?;
            cursor = end;
        }
        fragments.drain(..cursor);
        self.fragments = fragments;
        Ok(())
    }

    fn record(&mut self, config: &Config) -> Result<bool> {
        if self.input.len() < 5 {
            return Ok(false);
        }
        let kind = self.input[0];
        let len = usize::from(u16::from_be_bytes([self.input[3], self.input[4]]));
        if self.input[1] != 3 || self.input[2] != 3 || len > self.incoming.max_record() {
            return Err(INVALID);
        }
        if self.input.len() < len + 5 {
            return Ok(false);
        }
        self.input.drain(..5);
        let bytes: Vec<_> = self.input.drain(..len).collect();
        if kind == 20
            && bytes == [1]
            && matches!(
                self.phase,
                Phase::ServerHello(Some(_)) | Phase::Extensions13(_) | Phase::Finished13(_)
            )
        {
            return Ok(true);
        }
        let (kind, data) = self.incoming.open(kind, bytes)?;
        if kind != 22 && !self.fragments.is_empty() {
            return Err(INVALID);
        }
        match kind {
            20 if data == [1] => {
                let Phase::ChangeCipherSpec12(master, keys) =
                    mem::replace(&mut self.phase, Phase::Failed)
                else {
                    return Err(INVALID);
                };
                self.incoming.install(Cipher::Tls12(keys));
                self.phase = Phase::Finished12(master);
            }
            21 if data == [1, 0] && matches!(self.phase, Phase::Connected) => {
                self.phase = Phase::Closed
            }
            22 => self.handshake_fragment(config, &data)?,
            23 if matches!(self.phase, Phase::Connected) => self.plaintext.extend(data),
            _ => return Err(INVALID),
        }
        Ok(true)
    }
}

impl Tls for Transport {
    fn new(identity: &[u8], psk: &[u8], versions: u8) -> Result<Self> {
        let profile = match versions {
            0x04 => Profile::Scp81Tls12,
            0x08 => Profile::Scp81Tls13,
            0x0c => Profile::Scp81Tls12And13,
            _ => return Err(Sw(0x6a81)),
        };
        Self::with_profile(identity, psk, profile)
    }

    fn input(&mut self, bytes: &[u8]) {
        let _ = self.step(|session, _| {
            if bytes.len() > BUFFER_LIMIT - session.input.len() {
                return Err(INVALID);
            }
            session.input.extend(bytes);
            Ok(())
        });
    }

    fn handshake(&mut self) -> Result<bool> {
        self.step(|session, config| {
            if matches!(session.phase, Phase::Start) {
                session.start(config)?;
            }
            while !matches!(session.phase, Phase::Connected) {
                if matches!(session.phase, Phase::Closed) {
                    return Err(INVALID);
                }
                if !session.record(config)? {
                    return Ok(false);
                }
            }
            Ok(true)
        })
    }

    fn read(&mut self, buffer: &mut [u8]) -> Result<Option<usize>> {
        self.step(|session, config| {
            while session.plaintext.is_empty() {
                match session.phase {
                    Phase::Closed => return Ok(Some(0)),
                    Phase::Connected => (),
                    _ => return Err(INVALID),
                }
                if !session.record(config)? {
                    return Ok(None);
                }
            }
            session
                .plaintext
                .read(buffer)
                .map(Some)
                .map_err(|_| INVALID)
        })
    }

    fn write(&mut self, bytes: &[u8]) -> Result<()> {
        self.step(|session, _| {
            if !matches!(session.phase, Phase::Connected) {
                return Err(INVALID);
            }
            session.send(23, bytes)
        })
    }

    fn output(&self) -> &[u8] {
        &self.session.output[self.session.sent..]
    }

    fn sent(&mut self, count: usize) {
        let _ = self.step(|session, _| {
            if count > session.output.len() - session.sent {
                return Err(INVALID);
            }
            session.sent += count;
            if session.sent == session.output.len() {
                session.sent = 0;
                session.output.clear();
            }
            Ok(())
        });
    }

    fn close(&mut self) -> Result<()> {
        self.step(|session, _| {
            if !matches!(session.phase, Phase::Connected) {
                return Err(INVALID);
            }
            session.send(21, &[1, 0])?;
            session.phase = Phase::Closed;
            Ok(())
        })
    }

    fn reconnect(&mut self) -> Result<()> {
        self.session = Session::default();
        Ok(())
    }
}
