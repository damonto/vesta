//! EAP-SIM and EAP-AKA share packet sequencing, notifications and key export.
use super::ClientState;
use crate::{CardBackend, CardProfile, EapSimReauth, EapSimState, Result, Sw};
use alloc::vec::Vec;
mod aka;
mod prf;
mod wire;

use prf::expand;
use sha1::{Digest, Sha1};
use vesta_profile::split_eap_type;
use wire::{actual, encrypted_counter, packet, response, signed_response, verify, Attributes};
use zeroize::Zeroizing;

const DISCARD: Sw = Sw(0x6200);

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Method {
    #[default]
    Sim = 18,
    Aka = 23,
}

#[derive(Default, PartialEq, Eq)]
enum FastPhase {
    #[default]
    Idle,
    Offered,
    CounterRejected,
    Authenticated(u16),
}

#[derive(Default)]
pub(super) struct Client {
    pub aid: Vec<u8>,
    pub df: u16,
    pub key: u8,
    pub identity: Vec<u8>,
    permanent: Vec<u8>,
    method: Method,
    // RFC 4187 §10.13 hashes method-specific identity round trips only.
    checkcode: Option<Sha1>,
    saved: EapSimState,
    pending: Option<EapSimState>,
    fast: FastPhase,
    pub(super) state: ClientState,
    last_request: Vec<u8>,
    last_response: Vec<u8>,
    nonce: [u8; 16],
    versions: Vec<u8>,
    // Increasing identity request strength: any, full, permanent/no request.
    start_round: u8,
    keys: Option<Zeroizing<[u8; 160]>>,
    result_indication: bool,
    notified: bool,
}

impl Client {
    pub fn new(aid: &[u8], df: u16, key: u8, permanent: Vec<u8>, saved: EapSimState) -> Self {
        Self {
            aid: aid.to_vec(),
            df,
            key,
            identity: saved
                .reauth
                .as_ref()
                .map(|r| &r.identity)
                .or(saved.pseudonym.as_ref())
                .unwrap_or(&permanent)
                .clone(),
            permanent,
            saved,
            ..Default::default()
        }
    }

    pub fn aka(aid: &[u8], df: u16, key: u8, permanent: Vec<u8>) -> Self {
        Self {
            method: Method::Aka,
            ..Self::new(aid, df, key, permanent, EapSimState::default())
        }
    }

    pub fn matches(&self, method: &[u8], image: &vesta_profile::InstalledProfile) -> bool {
        method == [self.method as u8]
            && (self.method != Method::Aka
                || image.eap_aka_identity(&self.aid).as_deref() == Some(&self.permanent))
    }

    pub fn key_byte(&self, offset: usize, file_len: usize) -> u8 {
        let Some(keys) = self
            .keys
            .as_ref()
            .filter(|_| self.state == ClientState::Authenticated)
        else {
            return 0xff;
        };
        let index = offset / 66;
        if index >= 2 || (index + 1) * 66 > file_len {
            return 0xff;
        }
        match offset % 66 {
            0 => 0x80 + index as u8,
            1 => 64,
            pos => keys[32 + index * 64 + pos - 2],
        }
    }

    pub fn process(
        &mut self,
        input: &[u8],
        profile: &CardProfile,
        backend: &mut impl CardBackend,
    ) -> Result<Vec<u8>> {
        if matches!(self.state, ClientState::Authenticated | ClientState::Held) {
            return Err(DISCARD);
        }
        let id = input[1];
        if matches!(input[0], 3 | 4) {
            if self.last_request.get(1) != Some(&id) {
                return Err(DISCARD);
            }
            return match (input[0], self.state) {
                (3, ClientState::Authenticating)
                    if self.keys.is_some() && !self.result_indication =>
                {
                    if let Some(state) = &self.pending {
                        backend.save_eap_sim_state(profile, &self.aid, self.df, self.key, state)?;
                        self.pending = None;
                    }
                    self.state = ClientState::Authenticated;
                    Ok(Vec::new())
                }
                (4, ClientState::AwaitingFailure) => {
                    self.state = ClientState::Held;
                    Err(Sw(0x9862))
                }
                _ => Err(DISCARD),
            };
        }
        if self.last_request.get(1) == Some(&id) {
            return if input == self.last_request {
                Ok(self.last_response.clone())
            } else {
                Err(DISCARD)
            };
        }
        if self.state == ClientState::AwaitingFailure {
            return Err(DISCARD);
        }
        let (kind, payload) = split_eap_type(&input[4..]).ok_or(DISCARD)?;
        let header_end = input.len() - payload.len();
        let response = match (input[0], kind) {
            (1, [1])
                if self.start_round == 0
                    && self.keys.is_none()
                    && self.fast != FastPhase::CounterRejected =>
            {
                self.offer_identity();
                packet(id, &input[4..header_end], &self.identity)
            }
            (2, [1])
                if self.start_round == 0
                    && self.last_request.is_empty()
                    && !payload.is_empty()
                    && payload.len() <= 253 =>
            {
                self.identity = payload.to_vec();
                self.offer_identity();
                Vec::new()
            }
            (1, [2]) => packet(id, &input[4..header_end], &[]),
            (1, [n]) if *n == self.method as u8 => {
                let result = self.method(input, header_end, profile, backend);
                match result {
                    Ok(response) => response,
                    Err(MethodError::Backend(sw)) => return Err(sw),
                    Err(MethodError::Client(code)) => {
                        self.fail();
                        response(self.method, id, 14, &[22, 1, 0, code])
                    }
                }
            }
            _ => return Err(DISCARD),
        };
        self.last_request = input.to_vec();
        self.last_response.clone_from(&response);
        Ok(response)
    }

    fn offer_identity(&mut self) {
        self.fast = if self
            .saved
            .reauth
            .as_ref()
            .is_some_and(|r| r.identity == self.identity)
        {
            FastPhase::Offered
        } else {
            FastPhase::Idle
        };
    }

    fn fail(&mut self) {
        self.state = ClientState::AwaitingFailure;
        self.keys = None;
        self.pending = None;
        self.saved.reauth = None;
    }

    fn method(
        &mut self,
        input: &[u8],
        header_end: usize,
        profile: &CardProfile,
        backend: &mut impl CardBackend,
    ) -> MethodResult<Vec<u8>> {
        let id = input[1];
        let [subtype, _, _, fields @ ..] = &input[header_end..] else {
            return Err(INVALID);
        };
        match (self.method, *subtype) {
            (Method::Aka, 5) if self.keys.is_none() => self.aka_identity(input, fields),
            (Method::Aka, 1) if self.keys.is_none() => {
                self.aka_challenge(input, fields, profile, backend)
            }
            (Method::Sim, 10) if self.keys.is_none() => self.start(id, fields, backend),
            (Method::Sim, 11) if !self.versions.is_empty() && self.keys.is_none() => {
                self.challenge(id, input, fields, profile, backend)
            }
            (_, 12) if !self.notified => self.notification(id, input, fields, backend),
            (Method::Sim, 13) if self.fast == FastPhase::Offered && self.keys.is_none() => {
                self.reauthenticate(id, input, fields, backend)
            }
            _ => Err(INVALID),
        }
    }

    fn start(
        &mut self,
        id: u8,
        fields: &[u8],
        backend: &mut impl CardBackend,
    ) -> MethodResult<Vec<u8>> {
        let attrs = Attributes::parse(self.method, fields, &[10, 13, 15, 17])?;
        let versions = actual(attrs.required(15)?)?;
        let (offers, tail) = versions.as_chunks::<2>();
        if !tail.is_empty() {
            return Err(INVALID);
        }
        if !offers.contains(&[0, 1]) {
            return Err(MethodError::Client(1));
        }
        let round = attrs.identity_request()?;
        let next = round.unwrap_or(3);
        if next <= self.start_round {
            return Err(INVALID);
        }
        if self.fast == FastPhase::CounterRejected && round.is_some() {
            return Err(INVALID);
        }
        let fast = round == Some(1) && self.saved.reauth.is_some();
        let mut out = Vec::new();
        if !fast {
            if self.versions.is_empty() {
                backend
                    .random_bytes(&mut self.nonce)
                    .map_err(MethodError::Backend)?;
            }
            out.extend([7, 5, 0, 0]);
            out.extend(self.nonce);
            out.extend([16, 1, 0, 1]);
            self.versions = versions.to_vec();
        }
        self.fast = if fast {
            FastPhase::Offered
        } else {
            FastPhase::Idle
        };
        self.start_round = next;
        if let Some(strength) = round {
            self.identity = if fast {
                self.saved.reauth.as_ref().ok_or(INVALID)?.identity.clone()
            } else if strength < 3 {
                self.saved
                    .pseudonym
                    .as_ref()
                    .unwrap_or(&self.permanent)
                    .clone()
            } else {
                self.permanent.clone()
            };
            wire::identity(&mut out, &self.identity)?;
        }
        Ok(response(self.method, id, 10, &out))
    }

    fn challenge(
        &mut self,
        id: u8,
        input: &[u8],
        fields: &[u8],
        profile: &CardProfile,
        backend: &mut impl CardBackend,
    ) -> MethodResult<Vec<u8>> {
        let attrs = Attributes::parse(self.method, fields, &[1, 11, 129, 130, 135])?;
        let rands = &attrs.required(1)?[4..];
        if rands.len() < 32 {
            return Err(MethodError::Client(2));
        }
        if !matches!(rands.len(), 32 | 48) {
            return Err(INVALID);
        }
        let signature = attrs.required(11)?;
        if signature.len() != 20 {
            return Err(INVALID);
        }
        let rands = rands.as_chunks::<16>().0;
        for (i, rand) in rands.iter().enumerate() {
            if rands[..i].contains(rand) {
                return Err(INVALID);
            }
        }
        let mut mk = Sha1::new();
        mk.update(&self.identity);
        let mut responses = Zeroizing::new(Vec::new());
        for rand in rands {
            let mut command = [16; 17];
            command[1..].copy_from_slice(rand);
            let triplet = Zeroizing::new(
                backend
                    .authenticate_naa(profile, &self.aid, 0x80, &command)
                    .map_err(MethodError::Backend)?,
            );
            if triplet.len() != 14 || triplet[0] != 4 || triplet[5] != 8 {
                return Err(MethodError::Backend(Sw::DATA));
            }
            responses.extend_from_slice(&triplet[1..5]);
            mk.update(&triplet[6..]);
        }
        mk.update(self.nonce);
        mk.update(&self.versions);
        mk.update([0, 1]);
        let mk = Zeroizing::new(mk.finalize().into());
        let keys = expand(&mk);
        verify(&keys[16..32], input, signature, &self.nonce)?;
        let mut state = EapSimState {
            pseudonym: self.saved.pseudonym.clone(),
            reauth: None,
        };
        if attrs.encrypted() {
            let plain = attrs.decrypt(&keys[..16])?;
            let inner = Attributes::nested(self.method, &plain, &[6, 132, 133])?;
            if let Some(name) = inner.identity(132)? {
                if name.contains(&b'@') {
                    return Err(INVALID);
                }
                let mut name = name.to_vec();
                if let Some(start) = self.permanent.iter().position(|&b| b == b'@') {
                    name.extend_from_slice(&self.permanent[start..]);
                }
                if name.len() > 1016 {
                    return Err(INVALID);
                }
                state.pseudonym = Some(name);
            }
            state.reauth = inner.identity(133)?.map(|identity| EapSimReauth {
                identity: identity.to_vec(),
                mk: *mk,
                counter: 0,
            });
        }
        let mut out = Vec::new();
        self.result_indication = attrs.result_indication(&mut out);
        self.pending = Some(state);
        let reply = signed_response(self.method, &keys[16..32], id, 11, &mut out, &responses)?;
        self.keys = Some(keys);
        Ok(reply)
    }

    fn reauthenticate(
        &mut self,
        id: u8,
        input: &[u8],
        fields: &[u8],
        backend: &mut impl CardBackend,
    ) -> MethodResult<Vec<u8>> {
        let credential = self.saved.reauth.as_ref().ok_or(INVALID)?;
        let mut keys = expand(&credential.mk);
        let attrs = Attributes::parse(self.method, fields, &[11, 129, 130, 135])?;
        verify(&keys[16..32], input, attrs.required(11)?, &[])?;
        let plain = attrs.decrypt(&keys[..16])?;
        let inner = Attributes::nested(self.method, &plain, &[6, 19, 21, 133])?;
        let counter = inner.counter()?;
        let nonce = inner.required(21)?;
        if nonce.len() != 20 {
            return Err(INVALID);
        }
        let stale = counter <= credential.counter;
        let mut out = encrypted_counter(&keys[..16], counter, stale, backend)?;
        let result_indication = attrs.result_indication(&mut out);
        let reply = signed_response(self.method, &keys[16..32], id, 13, &mut out, &nonce[4..])?;
        if stale {
            self.fast = FastPhase::CounterRejected;
        } else {
            let mut digest = Sha1::new();
            digest.update(&self.identity);
            digest.update(counter.to_be_bytes());
            digest.update(&nonce[4..]);
            digest.update(credential.mk);
            let seed = Zeroizing::new(digest.finalize().into());
            keys[32..].copy_from_slice(&expand(&seed)[..128]);
            self.pending = Some(EapSimState {
                pseudonym: self.saved.pseudonym.clone(),
                reauth: inner.identity(133)?.map(|identity| EapSimReauth {
                    identity: identity.to_vec(),
                    mk: credential.mk,
                    counter,
                }),
            });
            self.keys = Some(keys);
            self.fast = FastPhase::Authenticated(counter);
            self.result_indication = result_indication;
        }
        self.saved.reauth = None;
        Ok(reply)
    }

    fn notification(
        &mut self,
        id: u8,
        input: &[u8],
        fields: &[u8],
        backend: &mut impl CardBackend,
    ) -> MethodResult<Vec<u8>> {
        let attrs = Attributes::parse(self.method, fields, &[11, 12, 129, 130])?;
        let note = attrs.required(12)?;
        if note.len() != 4 {
            return Err(INVALID);
        }
        let value = u16::from_be_bytes([note[2], note[3]]);
        let reply = match (&self.keys, value & 0x4000 != 0) {
            (Some(keys), false) => {
                verify(&keys[16..32], input, attrs.required(11)?, &[])?;
                if value == 0x8000 && !self.result_indication {
                    return Err(INVALID);
                }
                let mut out = if let FastPhase::Authenticated(counter) = self.fast {
                    let plain = attrs.decrypt(&keys[..16])?;
                    if Attributes::nested(self.method, &plain, &[6, 19])?.counter()? != counter {
                        return Err(INVALID);
                    }
                    encrypted_counter(&keys[..16], counter, false, backend)?
                } else {
                    if attrs.encrypted() {
                        return Err(INVALID);
                    }
                    Vec::new()
                };
                signed_response(self.method, &keys[16..32], id, 12, &mut out, &[])?
            }
            (None, true)
                if attrs.get(11).is_none() && !attrs.encrypted() && value & 0x8000 == 0 =>
            {
                response(self.method, id, 12, &[])
            }
            _ => return Err(INVALID),
        };
        self.notified = true;
        if value & 0x8000 == 0 {
            self.fail();
        }
        if value == 0x8000 {
            self.result_indication = false;
        }
        Ok(reply)
    }
}

enum MethodError {
    Client(u8),
    Backend(Sw),
}
const INVALID: MethodError = MethodError::Client(0);
type MethodResult<T> = core::result::Result<T, MethodError>;
