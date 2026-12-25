//! ETSI TS 102 484 §§7.2–7.3, 11, 12. Strong PSK and protected eCAT.
use super::{
    accepted_profile, name::ClientName, take, wire, Card, EcatClient, Result, Sw, SystemCommand,
};
use crate::CardBackend;
use aes::cipher::{block_padding::Iso7816, BlockModeDecrypt, BlockModeEncrypt, KeyInit, KeyIvInit};
use alloc::{boxed::Box, vec, vec::Vec};
use cmac::{Cmac, Mac};
use hmac::Hmac;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub(in crate::cat) const SECURED_PROFILE: u8 = 0x1b;
const STRONG_PSK: u8 = 2;

const AUTH_ERROR: Sw = Sw(0x9862);

pub(crate) struct Endpoint {
    iccid: [u8; 10],
    aid: Vec<u8>,
    terminal: Vec<u8>,
    name: ClientName,
    psk: Option<Zeroizing<[u8; 32]>>,
    remaining_masters: u16,
    encrypted: bool,
}

impl Endpoint {
    fn suite(&self) -> &'static [u8; 2] {
        if self.encrypted {
            &[4, 4]
        } else {
            &[0, 4]
        }
    }

    pub(crate) fn owner(&self, profile: &crate::CardProfile) -> Option<&[u8]> {
        (self.iccid == profile.wire_iccid() && Self::installed(profile, &self.aid))
            .then_some(&self.aid)
    }

    fn installed(profile: &crate::CardProfile, aid: &[u8]) -> bool {
        profile.image.application_aids().any(|id| id == aid)
            || profile.image.applets.iter().any(|app| app.aid() == aid)
    }

    // A locked application remains installed. Keep the binding so its
    // Profile cannot switch to ordinary eCAT while the owner is unavailable.
    fn available(&self, profile: &crate::CardProfile) -> bool {
        let image = &profile.image;
        if let Some(adf) = image.adf(&self.aid) {
            return !image.file_tree().is_directory_terminated(&adf.path);
        }
        image
            .applets
            .iter()
            .any(|app| app.aid() == self.aid && app.menu_selectable())
    }

    // TS 102 484 §5.1.4.5. Charge at derivation, including setups that
    // subsequently fail. Retain the binding after expiry to prevent fallback.
    fn derive_master(&mut self, id: &[u8; 16]) -> Result<Zeroizing<[u8; 32]>> {
        let psk = self.psk.as_ref().ok_or(Sw::CONDITIONS)?;
        let master = hmac(psk.as_slice(), &[id]);
        self.remaining_masters -= 1;
        if self.remaining_masters == 0 {
            self.psk = None;
        }
        Ok(master)
    }
}

impl Card {
    /// Bind one eCAT endpoint before power-on. Use EF.ICCID byte order, a
    /// nonempty UCS-2 client name without control characters, and a dedicated
    /// strong PSK. The UTF-8 name must fit a 127-byte Master SA label.
    /// CAT names use packed GSM, unpacked GSM or UCS-2 (DCS 00, 04 or 08).
    /// The endpoint is volatile. Supply a secure RNG through CardBackend.
    /// Only integrity protection is negotiated. Messages remain visible.
    /// Use a fresh key for each configuration. Up to 65,535 Master SAs can
    /// be derived, each for one connection with at most 4,194,303 exchanges.
    pub fn configure_ecat_integrity(
        &mut self,
        iccid: [u8; 10],
        aid: &[u8],
        terminal: &[u8],
        client: &str,
        psk: [u8; 32],
    ) -> Result<()> {
        self.configure_ecat(iccid, aid, terminal, client, psk, false)
    }

    /// Require AES-128-CBC and AES-128-CMAC for the endpoint described in
    /// [Self::configure_ecat_integrity]. Both peers must agree to ISO 7816
    /// padding. An offer without encryption fails the handshake.
    pub fn configure_ecat_encrypted(
        &mut self,
        iccid: [u8; 10],
        aid: &[u8],
        terminal: &[u8],
        client: &str,
        psk: [u8; 32],
    ) -> Result<()> {
        self.configure_ecat(iccid, aid, terminal, client, psk, true)
    }

    fn configure_ecat(
        &mut self,
        iccid: [u8; 10],
        aid: &[u8],
        terminal: &[u8],
        client: &str,
        psk: [u8; 32],
        encrypted: bool,
    ) -> Result<()> {
        if self.powered || self.suspension != crate::suspension::State::Idle {
            return Err(Sw::CONDITIONS);
        }
        // The full Master SA response must fit a short TERMINAL RESPONSE.
        if !(5..=16).contains(&aid.len())
            || terminal.is_empty()
            || terminal.len() > 127
            || client.len() > 127
            || terminal.len() + client.len() + aid.len() > 219
            || !self
                .profile_by_iccid(&iccid)
                .is_some_and(|p| Endpoint::installed(p, aid))
        {
            return Err(Sw::DATA);
        }
        self.ecat_endpoint = Some(Endpoint {
            iccid,
            aid: aid.into(),
            terminal: terminal.into(),
            name: ClientName::new(client, encrypted).ok_or(Sw::DATA)?,
            psk: Some(Zeroizing::new(psk)),
            remaining_masters: u16::MAX,
            encrypted,
        });
        Ok(())
    }

    // A new installation may reuse both identifiers. Its credentials must
    // come from the issuer again, even when no card reset intervened.
    pub(crate) fn reconcile_ecat_endpoint(&mut self) {
        let Some(endpoint) = &self.ecat_endpoint else {
            return;
        };
        let Some(profile) = self
            .profiles
            .by_iccid(&endpoint.iccid)
            .map(|i| &self.profiles[i])
            .filter(|p| endpoint.owner(p).is_some())
        else {
            self.ecat_endpoint = None;
            return;
        };
        if !profile.enabled_on(self.port.number) || endpoint.available(profile) {
            return;
        }
        // Discard commands tied to the old association, including one already
        // fetched. A locked applet must not resume on a late response.
        let cancel = self.port.system_command.as_ref().is_some_and(|cmd| {
            matches!(cmd, SystemCommand::EcatSetup(_))
                || cmd.protected_recipient(&self.port.ecat_clients).is_some()
        });
        if let [client] = self.port.ecat_clients.as_mut_slice() {
            if matches!(client.security, Security::Active(_)) {
                client.close_security();
            }
        }
        if cancel {
            if let Some(SystemCommand::Applet(pending)) = self.port.system_command.take() {
                if let Some(app) = profile
                    .image
                    .applets
                    .iter()
                    .find(|app| app.aid() == pending.owner)
                {
                    app.cancel_toolkit_event();
                }
            }
            if !self.port.pairing_fetched {
                self.port.fetched = false;
            }
        }
    }

    fn endpoint(&self) -> Option<&Endpoint> {
        let endpoint = self.ecat_endpoint.as_ref()?;
        endpoint.owner(self.active_profile()?)?;
        Some(endpoint)
    }

    pub(in crate::cat) fn secured_ecat_configured(&self) -> bool {
        self.endpoint().is_some()
    }

    // Only the application identified by the Master SA template owns
    // authenticated traffic, even if other applets subscribe to this event.
    pub(in crate::cat) fn dispatch_ecat_event(
        &mut self,
        event: super::super::ToolkitEvent,
        envelope: (u8, &[u8]),
    ) -> Result<Option<super::super::PostedEnvelope>> {
        let Some(endpoint) = self.endpoint() else {
            return self.dispatch_toolkit_event(event, Some(envelope));
        };
        let subscribed = self.active_profile().is_some_and(|profile| {
            profile
                .image
                .applets
                .iter()
                .any(|app| app.aid() == endpoint.aid && app.subscribes_to(event))
        });
        if !subscribed {
            return Ok(None);
        }
        self.run_toolkit_subscribers(event, Some(envelope), vec![endpoint.aid.clone()], true)
    }

    pub(super) fn secure_profile(&mut self, original: &[u8]) -> Result<Vec<u8>> {
        if !self.port.event_list.active.has_secured_profile() {
            return Err(Sw::CONDITIONS);
        }
        let mut fields = original;
        let (Some((0x19, _, [event])), Some((2, _, [source, 0x81]))) =
            (take(&mut fields)?, take(&mut fields)?)
        else {
            return Err(Sw::DATA);
        };
        let mut request = fields;
        let first = take(&mut request)?;
        if *event != SECURED_PROFILE || matches!(first, Some((0x0d, _, _))) {
            if let Some(client) = self
                .port
                .ecat_clients
                .iter_mut()
                .find(|c| c.identity == *source && matches!(c.security, Security::Active(_)))
            {
                client.require_profile()?;
                return Err(Sw::CONDITIONS);
            }
            if *event != SECURED_PROFILE {
                return Err(Sw::CONDITIONS);
            }
        }
        if let Some((0x0d, _, name)) = first {
            let endpoint = self.endpoint().ok_or(Sw::CONDITIONS)?;
            if !request.is_empty() {
                return Err(Sw::DATA);
            }
            if self.proactive_pending() {
                return Err(Sw::CONDITIONS);
            }
            if !endpoint.name.matches(name)
                || endpoint.psk.is_none()
                || !self.active_profile().is_some_and(|p| endpoint.available(p))
            {
                return Ok(wire::tlv(0x8f, &[]));
            }
            let id = 0x31;
            let command = Handshake::request(1, wire::tlv(0x86, &endpoint.aid), Phase::Master);
            match self.port.ecat_clients.as_slice() {
                [] if *source == 0x82 => {
                    self.port
                        .ecat_clients
                        .push(EcatClient::new(id, name, &[], Security::Closed))
                }
                [client] if *source == id && client.security == Security::Closed => {}
                _ => return Err(Sw::CONDITIONS),
            }
            self.port.system_command = Some(command);
            return Ok(wire::tlv(0x8f, &[id]));
        }
        let endpoint = self.ecat_endpoint.as_ref().ok_or(Sw::CONDITIONS)?;
        let [client] = self.port.ecat_clients.as_mut_slice() else {
            return Err(Sw::CONDITIONS);
        };
        if client.identity != *source {
            return Err(Sw::CONDITIONS);
        }
        let Security::Active(link) = &mut client.security else {
            return Err(Sw::CONDITIONS);
        };
        let opened = link.open_envelope(original, fields)?;
        let mut content = opened.as_slice();
        let (Some((0x0d, _, name)), Some((0x0e, _, profile))) =
            (take(&mut content)?, take(&mut content)?)
        else {
            return Err(Sw::DATA);
        };
        // The same client can use different CAT Text String encodings for
        // registration and the authenticated profile (TS 102 223 §8.15).
        if !content.is_empty()
            || !endpoint.name.matches(name)
            || profile.get(31).is_none_or(|b| b & 0x40 == 0)
        {
            return Err(Sw::DATA);
        }
        let response = link.reply(&accepted_profile(*source, profile), true);
        client.update_profile(profile);
        Ok(response)
    }

    pub(in crate::cat) fn finish_setup(
        &mut self,
        setup: Handshake,
        data: &[u8],
        backend: &mut impl CardBackend,
    ) -> Result<()> {
        let profile = self
            .profiles
            .active(self.port.number)
            .ok_or(Sw::CONDITIONS)?;
        let endpoint = self
            .ecat_endpoint
            .as_mut()
            .filter(|endpoint| endpoint.owner(profile).is_some() && endpoint.available(profile))
            .ok_or(Sw::CONDITIONS)?;
        let [client] = self.port.ecat_clients.as_slice() else {
            return Err(Sw::CONDITIONS);
        };
        if client.security != Security::Closed || !endpoint.name.matches(&client.name) {
            return Err(Sw::CONDITIONS);
        }
        match setup.advance(endpoint, data, backend)? {
            Some(Next::Request(command)) => self.port.system_command = Some(command),
            Some(Next::Established(link)) => {
                self.port.ecat_clients[0].security = Security::Active(link)
            }
            None => (),
        }
        Ok(())
    }
}

pub(crate) struct Handshake {
    pub(in crate::cat) command: Vec<u8>,
    phase: Phase,
}

enum Phase {
    Master,
    Connection {
        master_id: [u8; 16],
        master: Zeroizing<[u8; 32]>,
    },
    Start {
        id: [u8; 16],
        proof: Zeroizing<[u8; 32]>,
        link: Link,
    },
}

enum Next {
    Request(SystemCommand),
    Established(Link),
}

fn hmac(key: &[u8], fields: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts all key lengths");
    for field in fields {
        mac.update(field);
    }
    Zeroizing::new(mac.finalize().into_bytes().into())
}

impl Handshake {
    fn request(qualifier: u8, template: Vec<u8>, phase: Phase) -> SystemCommand {
        let mut body = vec![0x81, 3, 1, 0x73, qualifier, 0x82, 2, 0x81, 0x31];
        wire::put(&mut body, 0xa3, &template);
        SystemCommand::EcatSetup(Box::new(Self {
            command: wire::tlv(0xd0, &body),
            phase,
        }))
    }

    fn advance(
        self,
        endpoint: &mut Endpoint,
        mut data: &[u8],
        backend: &mut impl CardBackend,
    ) -> Result<Option<Next>> {
        // TS 102 223 §§6.8.27, 8.101. No transition on a rejected request.
        let Some((1, true, details)) = take(&mut data)? else {
            return Err(Sw::DATA);
        };
        if details != &self.command[4..7]
            || !matches!(take(&mut data)?, Some((2, _, [0x82 | 0x31, 0x81])))
        {
            return Err(Sw::DATA);
        }
        let Some((3, _, [code, ..])) = take(&mut data)? else {
            return Err(Sw::DATA);
        };
        if *code >= 0x10 {
            return Ok(None);
        }
        let Some((0x23, _, mut fields)) = take(&mut data)? else {
            return Err(Sw::DATA);
        };
        if !data.is_empty() {
            return Err(Sw::DATA);
        }
        let suite = endpoint.suite();
        let command = match self.phase {
            Phase::Master => {
                let [mechanisms, ..] = wire::field(&mut fields, 0x87)? else {
                    return Err(Sw::DATA);
                };
                if mechanisms & STRONG_PSK == 0
                    || wire::field(&mut fields, 0x83)? != endpoint.terminal
                    || wire::field(&mut fields, 0x84)? != endpoint.name.label()
                    || wire::field(&mut fields, 0x85)? != endpoint.iccid
                    || wire::field(&mut fields, 0x86)? != endpoint.aid
                    || !fields.is_empty()
                {
                    return Err(Sw::DATA);
                }
                let mut master_id = [0; 16];
                backend.random_bytes(&mut master_id)?;
                // TS 102 221 Table 11.24, b8 confirms the selected PSK exists.
                let mut request = wire::tlv(0x87, &[0x80 | STRONG_PSK]);
                wire::put(&mut request, 0x88, &master_id);
                let master = endpoint.derive_master(&master_id)?;
                Self::request(2, request, Phase::Connection { master_id, master })
            }
            Phase::Connection { master_id, master } => {
                let offered = wire::field(&mut fields, 0x89)?;
                if !matches!(offered, [cipher, integrity] if integrity & 4 != 0 && cipher & suite[0] == suite[0])
                    || wire::field(&mut fields, 0x88)? != master_id
                {
                    return Err(Sw::DATA);
                }
                let terminal_nonce = wire::field(&mut fields, 0x8a)?;
                if terminal_nonce.len() != 16 || !fields.is_empty() {
                    return Err(Sw::DATA);
                }
                let mut id = [0; 16];
                let mut nonce = [0; 16];
                backend.random_bytes(&mut id)?;
                backend.random_bytes(&mut nonce)?;
                // TS 102 484 §§7.3, 11. K_MAC occupies the first 16 bytes.
                // KID follows KIC when encryption is selected, else it follows K_MAC.
                let t1 = hmac(master.as_slice(), &[&nonce, terminal_nonce, &[1]]);
                let csa = hmac(
                    &t1[..16],
                    &[&master_id, terminal_nonce, offered, &id, &nonce, suite],
                );
                let proof = hmac(&t1[..16], &[&id, &nonce, suite, &csa[..16]]);
                let mut request = wire::tlv(0x89, suite);
                wire::put(&mut request, 0x8b, &id);
                wire::put(&mut request, 0x8c, &nonce);
                wire::put(&mut request, 0x8f, &csa[..16]);
                let mut key = Zeroizing::new([0; 16]);
                let cipher_key = if endpoint.encrypted {
                    let t2 = hmac(
                        master.as_slice(),
                        &[t1.as_slice(), &nonce, terminal_nonce, &[2]],
                    );
                    key.copy_from_slice(&t2[..16]);
                    let mut kic = Zeroizing::new([0; 16]);
                    kic.copy_from_slice(&t1[16..]);
                    Some(kic)
                } else {
                    key.copy_from_slice(&t1[16..]);
                    None
                };
                Self::request(
                    3,
                    request,
                    Phase::Start {
                        id,
                        proof,
                        link: Link {
                            key,
                            cipher_key,
                            commands: 0,
                            envelopes: 0,
                        },
                    },
                )
            }
            Phase::Start { id, proof, link } => {
                if wire::field(&mut fields, 0x89)? != suite || wire::field(&mut fields, 0x8b)? != id
                {
                    return Err(Sw::DATA);
                }
                let supplied = wire::field(&mut fields, 0x8d)?;
                if !wire::field(&mut fields, 0x8e)?.is_empty() || !fields.is_empty() {
                    return Err(Sw::DATA);
                }
                if !bool::from(proof[..16].ct_eq(supplied)) {
                    return Err(AUTH_ERROR);
                }
                return Ok(Some(Next::Established(link)));
            }
        };
        Ok(Some(Next::Request(command)))
    }
}

// ETSI TS 102 223 §§8.98, 8.100. The two high bits identify the
// direction and the exchange. The counters must never wrap under a key.
const LIMIT: u32 = 0x3f_ffff;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Security {
    Plain,
    Closed,
    Active(Link),
}

pub(super) struct Link {
    key: Zeroizing<[u8; 16]>,
    cipher_key: Option<Zeroizing<[u8; 16]>>,
    commands: u32,
    envelopes: u32,
}

impl core::fmt::Debug for Link {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Link")
            .field("commands", &self.commands)
            .field("envelopes", &self.envelopes)
            .finish_non_exhaustive()
    }
}

impl PartialEq for Link {
    fn eq(&self, other: &Self) -> bool {
        self.commands == other.commands
            && self.envelopes == other.envelopes
            && bool::from(self.key.as_slice().ct_eq(other.key.as_slice()))
            && match (&self.cipher_key, &other.cipher_key) {
                (Some(a), Some(b)) => bool::from(a.as_slice().ct_eq(b.as_slice())),
                (None, None) => true,
                _ => false,
            }
    }
}
impl Eq for Link {}

fn sequence(kind: u8, counter: u32) -> [u8; 3] {
    let [_, hi, mid, lo] = counter.to_be_bytes();
    [kind << 6 | hi, mid, lo]
}

fn padded_length(len: usize) -> usize {
    (len / 16 + 1) * 16
}

fn tlv_length(len: usize) -> usize {
    len + 2 + usize::from(len >= 128)
}

impl EcatClient {
    // TS 102 484 §12.4. For an active link any other command from this
    // client before its authenticated profile terminates the association.
    fn require_profile(&mut self) -> Result<()> {
        if self.profile.is_empty() {
            self.close_security();
            return Err(Sw::CONDITIONS);
        }
        Ok(())
    }

    fn encrypted(&self) -> bool {
        matches!(&self.security, Security::Active(link) if link.cipher_key.is_some())
    }

    // Largest unwrapped BER command that fits a short FETCH, including
    // the container header. At most 224 ciphertext bytes fit, leaving
    // 218 inner bytes after the sequence number and minimum padding.
    pub(in crate::cat) fn command_limit(&self, fetch: usize) -> usize {
        debug_assert!(matches!(fetch, 255 | 256));
        if self.encrypted() {
            230
        } else if self.integrity_protected() {
            fetch - 15
        } else {
            fetch
        }
    }
}

impl Link {
    // One transmission limit across both independently sequenced directions.
    fn exhausted(&self) -> bool {
        self.commands + self.envelopes >= LIMIT
    }

    fn mac(&self, input: &[u8]) -> [u8; 8] {
        let mut mac =
            Cmac::<aes::Aes128>::new_from_slice(self.key.as_slice()).expect("AES-128 key");
        mac.update(input);
        let mut value = [0; 8];
        value.copy_from_slice(&mac.finalize().into_bytes()[..8]);
        value
    }

    // §8.100 includes the clear event and device TLVs for a profile.
    // Verify the received bytes before CBC decryption or padding checks.
    fn open(
        &self,
        authenticated: &[u8],
        fields: &[u8],
        expected: [u8; 3],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let (mut body, tag) = fields.split_last_chunk::<10>().ok_or(Sw::DATA)?;
        let [0x60 | 0xe0, 8, signature @ ..] = tag else {
            return Err(Sw::DATA);
        };
        let (signed, _) = authenticated.split_last_chunk::<10>().ok_or(Sw::DATA)?;
        if !bool::from(self.mac(signed).as_slice().ct_eq(signature)) {
            return Err(AUTH_ERROR);
        }

        let mut plaintext;
        let mut contents = if let Some(key) = &self.cipher_key {
            let Some((0x22, _, ciphertext)) = take(&mut body)? else {
                return Err(Sw::DATA);
            };
            if !body.is_empty() || ciphertext.is_empty() {
                return Err(Sw::DATA);
            }
            plaintext = Zeroizing::new(ciphertext.to_vec());
            cbc::Decryptor::<aes::Aes128>::new((&**key).into(), &Default::default())
                .decrypt_padded::<Iso7816>(&mut plaintext)
                .map_err(|_| AUTH_ERROR)?
        } else {
            body
        };
        let Some((0x21, _, seq)) = take(&mut contents)? else {
            return Err(Sw::DATA);
        };
        if seq != expected {
            return Err(AUTH_ERROR);
        }
        Ok(Zeroizing::new(contents.to_vec()))
    }

    fn open_envelope(&mut self, authenticated: &[u8], fields: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if self.exhausted() {
            return Err(Sw::CONDITIONS);
        }
        let content = self.open(authenticated, fields, sequence(2, self.envelopes + 1))?;
        self.envelopes += 1;
        Ok(content)
    }

    fn seal(&self, seq: [u8; 3], fields: &[u8], profile: bool) -> Vec<u8> {
        let mut encoded = wire::tlv(0xa1, &seq);
        encoded.extend(fields);
        if let Some(key) = &self.cipher_key {
            // TS 102 225 defines a zero IV. Both endpoints agree to use
            // ISO 7816 padding for the TLV list (TS 102 223 §8.99).
            let len = encoded.len();
            encoded.resize(padded_length(len), 0);
            let ciphertext =
                cbc::Encryptor::<aes::Aes128>::new((&**key).into(), &Default::default())
                    .encrypt_padded::<Iso7816>(&mut encoded, len)
                    .expect("buffer includes one full padding block when aligned");
            encoded = wire::tlv(0xa2, ciphertext);
        }
        // §8.100 covers only the client identity TLV on a profile response.
        let mac = self.mac(if profile { &fields[..3] } else { &encoded });
        wire::put(&mut encoded, 0xe0, &mac);
        encoded
    }

    fn reply(&self, fields: &[u8], profile: bool) -> Vec<u8> {
        self.seal(sequence(3, self.envelopes), fields, profile)
    }

    fn wrap_command(&mut self, command: &[u8]) -> Result<Vec<u8>> {
        let Some((_, 0x72, _, inner)) = super::applet_container(command) else {
            return Err(Sw::DATA);
        };
        if self.exhausted() {
            return Err(Sw::CONDITIONS);
        }
        let (_, body) = wire::single(command)?;
        let mut protected = body[..body.len() - inner.len()].to_vec();
        protected.extend(self.seal(sequence(0, self.commands + 1), inner, false));
        let command = wire::tlv(0xd0, &protected);
        if command.len() > 256 {
            return Err(Sw::LENGTH);
        }
        self.commands += 1;
        Ok(command)
    }

    fn unwrap_response(&self, data: &[u8]) -> Result<Vec<u8>> {
        let mut fields = data;
        if !matches!(take(&mut fields)?, Some((1, true, [_, 0x72, _])))
            || !matches!(take(&mut fields)?, Some((2, _, [0x82, 0x81])))
        {
            return Err(Sw::DATA);
        }
        let Some((3, _, [result, ..])) = take(&mut fields)? else {
            return Err(Sw::DATA);
        };
        if *result >= 0x10 && fields.is_empty() {
            return Ok(data.to_vec());
        }
        let inner = self.open(fields, fields, sequence(1, self.commands))?;
        let mut details = inner.as_slice();
        if !matches!(take(&mut details)?, Some((1, _, _))) {
            return Err(Sw::DATA);
        }
        Ok([&data[..data.len() - fields.len()], inner.as_slice()].concat())
    }
}

impl Card {
    // Allow an already issued command to receive its authenticated reply
    // before retiring the connection, even if an envelope used the last slot.
    pub(in crate::cat) fn retire_expired_ecat_channel(&mut self) {
        let [client] = self.port.ecat_clients.as_mut_slice() else {
            return;
        };
        if matches!(&client.security, Security::Active(link) if link.exhausted())
            && !(self.port.fetched
                && !self.port.pairing_fetched
                && self
                    .port
                    .system_command
                    .as_ref()
                    .and_then(SystemCommand::ecat_recipient)
                    == Some(client.identity))
        {
            client.close_security();
        }
    }

    pub(in crate::cat) fn secured_command_length(
        &self,
        command: &SystemCommand,
        len: usize,
    ) -> usize {
        let Some(index) = command.protected_recipient(&self.port.ecat_clients) else {
            return len;
        };
        // Strip outer BER tag/length and the 9-byte container header.
        let inner = len - 2 - usize::from(len > 129) - 9;
        let list = if self.port.ecat_clients[index].encrypted() {
            tlv_length(padded_length(5 + inner))
        } else {
            5 + inner
        };
        tlv_length(9 + list + 10).min(256)
    }

    pub(in crate::cat) fn protect_command(&mut self, bytes: Vec<u8>) -> Result<Vec<u8>> {
        let Some(command) = self.port.system_command.as_ref() else {
            return Ok(bytes);
        };
        let Some(client) = command.protected_recipient(&self.port.ecat_clients) else {
            // An applet can address any client identifier. An unknown recipient
            // must not turn a protected endpoint into a plain session.
            if command.ecat_recipient().is_some()
                && !matches!(command, SystemCommand::EcatEnd(_))
                && self.secured_ecat_configured()
            {
                return Err(Sw::CONDITIONS);
            }
            return Ok(bytes);
        };
        let endpoint = self.endpoint().ok_or(Sw::CONDITIONS)?;
        if matches!(command, SystemCommand::Applet(pending) if pending.owner != endpoint.aid)
            || self.port.ecat_clients[client].profile.is_empty()
        {
            return Err(Sw::CONDITIONS);
        }
        let Security::Active(link) = &mut self.port.ecat_clients[client].security else {
            return Err(Sw::CONDITIONS);
        };
        link.wrap_command(&bytes)
    }

    pub(in crate::cat) fn unprotect_response(
        &self,
        command: &SystemCommand,
        data: &[u8],
    ) -> Option<Result<Vec<u8>>> {
        let index = command.protected_recipient(&self.port.ecat_clients)?;
        match &self.port.ecat_clients[index].security {
            Security::Active(link) => Some(link.unwrap_response(data)),
            _ => Some(Err(Sw::CONDITIONS)),
        }
    }

    pub(super) fn secured_envelope(&mut self, index: usize, payload: &[u8]) -> Result<Vec<u8>> {
        self.endpoint().ok_or(Sw::CONDITIONS)?;
        let client = &mut self.port.ecat_clients[index];
        client.require_profile()?;
        let Security::Active(link) = &mut client.security else {
            return Err(Sw::CONDITIONS);
        };
        let content = link.open_envelope(payload, payload)?;
        if matches!(content.as_slice(), [0x10 | 0x90, 0]) {
            if self
                .port
                .system_command
                .as_ref()
                .is_some_and(|c| c.ecat_recipient() == Some(client.identity))
            {
                return Err(Sw::CONDITIONS);
            }
            let reply = link.reply(&[], false);
            client.close_security();
            return Ok(reply);
        }
        let response = self.dispatch_ecat_envelope(index, &content)?;
        let Security::Active(link) = &self.port.ecat_clients[index].security else {
            return Err(Sw::CONDITIONS);
        };
        Ok(link.reply(&response, false))
    }
}

impl SystemCommand {
    fn protected_recipient(&self, clients: &[EcatClient]) -> Option<usize> {
        let id = self.ecat_recipient()?;
        clients.iter().position(|c| {
            c.identity == id
                && match c.security {
                    Security::Plain => false,
                    Security::Closed => !matches!(self, Self::EcatEnd(_)),
                    Security::Active(_) => true,
                }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn master_budget_survives_power_cycles_and_drops_the_psk_at_expiry() {
        let mut card = Card::new(crate::Eid::EXAMPLE);
        card.ecat_endpoint = Some(Endpoint {
            iccid: [0; 10],
            aid: vec![1; 5],
            terminal: vec![2],
            name: ClientName::new("A", false).unwrap(),
            psk: Some(Zeroizing::new([3; 32])),
            remaining_masters: 2,
            encrypted: false,
        });
        card.ecat_endpoint
            .as_mut()
            .unwrap()
            .derive_master(&[1; 16])
            .unwrap();
        card.power_on();
        card.power_off();
        let endpoint = card.ecat_endpoint.as_mut().unwrap();
        assert_eq!(endpoint.remaining_masters, 1);
        endpoint.derive_master(&[2; 16]).unwrap();
        assert!(endpoint.psk.is_none());
        assert_eq!(endpoint.derive_master(&[3; 16]), Err(Sw::CONDITIONS));
    }

    #[test]
    fn exhausted_link_retains_only_the_client_identity() {
        let mut card = Card::new(crate::Eid::EXAMPLE);
        let mut link = Link {
            cipher_key: None,
            key: Zeroizing::new([7; 16]),
            commands: 1,
            envelopes: LIMIT - 2,
        };
        let command = super::super::close_command(0x31);
        link.wrap_command(&command).unwrap();
        assert_eq!(link.wrap_command(&command), Err(Sw::CONDITIONS));
        card.port.ecat_clients.push(EcatClient::new(
            0x31,
            &[4, 65],
            &[1],
            Security::Active(link),
        ));
        card.port.fetched = true;
        card.port.system_command = Some(SystemCommand::EcatClose(0x31));
        card.retire_expired_ecat_channel();
        assert!(card.ecat_clients()[0].integrity_protected());
        card.port.fetched = false;
        card.port.system_command = None;
        card.retire_expired_ecat_channel();
        assert_eq!(card.ecat_clients()[0].security, Security::Closed);
        assert!(card.ecat_clients()[0].profile.is_empty());
    }

    #[test]
    fn ecat_counters_stop_at_the_last_22_bit_value() {
        let mut link = Link {
            cipher_key: None,
            key: Zeroizing::new([7; 16]),
            commands: LIMIT - 1,
            envelopes: 0,
        };
        let command = super::super::close_command(0x31);
        let last = link.wrap_command(&command).unwrap();
        assert_eq!(&last[11..16], &[0xa1, 3, 0x3f, 0xff, 0xff]);
        assert_eq!(link.wrap_command(&command), Err(Sw::CONDITIONS));
        link.commands = 0;
        link.envelopes = LIMIT - 1;
        let mut envelope = vec![0xa1, 3, 0xbf, 0xff, 0xff, 0x90, 0];
        let mac = link.mac(&envelope);
        wire::put(&mut envelope, 0xe0, &mac);
        assert_eq!(
            link.open_envelope(&envelope, &envelope).unwrap().as_slice(),
            &[0x90, 0]
        );
        assert_eq!(&link.reply(&[], false)[..5], &[0xa1, 3, 0xff, 0xff, 0xff]);
        assert_eq!(
            link.open_envelope(&envelope, &envelope),
            Err(Sw::CONDITIONS)
        );
        assert_eq!((link.commands, link.envelopes), (0, LIMIT));
        assert_eq!(link.wrap_command(&command), Err(Sw::CONDITIONS));
    }

    fn display_text(size: usize) -> Vec<u8> {
        let mut body = super::super::container_header(0x31).to_vec();
        body.extend([0x81, 3, 1, 0x21, 0, 0x82, 2, 0x81, 2]);
        wire::put(&mut body, 0x8d, &vec![4; size]);
        wire::tlv(0xd0, &body)
    }

    #[test]
    fn encrypted_fetch_accounts_for_full_block_padding_and_ber_length_boundaries() {
        let mut card = Card::new(crate::Eid::EXAMPLE);
        let link = Link {
            cipher_key: Some(Zeroizing::new([7; 16])),
            key: Zeroizing::new([8; 16]),
            commands: 0,
            envelopes: 0,
        };
        card.port.ecat_clients.push(EcatClient::new(
            0x31,
            &[4, 65],
            &[1],
            Security::Active(link),
        ));
        // All system commands to this recipient use the same length calculation.
        let recipient = SystemCommand::EcatClose(0x31);
        for size in 1..=207 {
            let command = display_text(size);
            let predicted = card.secured_command_length(&recipient, command.len());
            let client = &mut card.port.ecat_clients[0];
            let limit = client.command_limit(256);
            let Security::Active(link) = &mut client.security else {
                unreachable!()
            };
            let result = link.wrap_command(&command);
            if size == 207 {
                assert_eq!(command.len(), limit + 1);
                assert_eq!(result, Err(Sw::LENGTH));
                assert_eq!(link.commands, 206);
                break;
            }
            let actual = result.unwrap().len();
            assert_eq!(actual, predicted);
            match size {
                // 111 bytes fit seven blocks, 112 require eight and a longer TLV.
                95 => assert_eq!(actual, 136),
                96 => assert_eq!(actual, 153),
                206 => {
                    assert_eq!(command.len(), limit);
                    assert_eq!(actual, 249);
                }
                _ => (),
            }
        }
    }

    #[test]
    fn ecat_fetch_length_includes_ber_growth_and_rejects_oversize_before_counting() {
        let mut link = Link {
            cipher_key: None,
            key: Zeroizing::new([8; 16]),
            commands: 0,
            envelopes: 0,
        };
        assert_eq!(link.wrap_command(&display_text(92)).unwrap().len(), 129);
        assert_eq!(link.wrap_command(&display_text(93)).unwrap().len(), 131);
        assert_eq!(link.wrap_command(&display_text(218)), Err(Sw::LENGTH));
        assert_eq!(link.commands, 2);
        assert_eq!(link.wrap_command(&display_text(217)).unwrap().len(), 256);
        assert_eq!(link.commands, 3);
    }
}
