//! ETSI TS 102 310 §§5.2 and 6.1. The application and current DF identify
//! the EAP method. P2 alone can also name a native NAA authentication context.
mod sim;
use crate::{
    naa, wire, ApduTransport, CardBackend, CardProfile, Channel, ChannelSlot, Command, Result, Sw,
};
use alloc::{boxed::Box, vec::Vec};
use vesta_profile::{split_eap_type, InstalledProfile};

pub(super) struct Client<'a> {
    method: &'a [u8],
    fid: u16,
}

pub(super) fn selected<'a>(
    image: &'a InstalledProfile,
    ch: &Channel,
) -> Result<Option<Client<'a>>> {
    let [_, _, hi, lo] = ch.directory.as_slice() else {
        return Ok(None);
    };
    if !image
        .adf(&ch.aid)
        .is_some_and(|d| ch.directory.starts_with(&d.path))
    {
        return Ok(None);
    }
    let fid = u16::from_be_bytes([*hi, *lo]);
    image
        .eap_method(&ch.aid, fid)
        .map(|method| method.map(|method| Client { method, fid }))
        .map_err(|error| match error {
            vesta_profile::Error::Conflict => Sw::CONDITIONS,
            _ => Sw::DATA,
        })
}

// INS 89 can start before a client session exists. INS 88 can leave
// unread bytes in the channel's ordinary GET RESPONSE buffer.
pub(crate) struct Transfer {
    delivery: Delivery,
    method: Vec<u8>,
    aka_identity: Option<Vec<u8>>,
}

enum Delivery {
    Blocks(naa::AuthenticationBlocks),
    GetResponse,
}

impl Channel {
    fn pending_eap_response(&self) -> bool {
        self.eap_transfer
            .as_ref()
            .is_some_and(|t| matches!(t.delivery, Delivery::GetResponse))
    }

    // Finishing or interrupting GET RESPONSE must leave an independent
    // INS 89 transfer available for its next block or retransmission.
    pub(super) fn finish_eap_response(&mut self) {
        if self.pending_eap_response() {
            self.eap_transfer = None;
        }
    }

    pub(crate) fn cancel_eap_transfer(&mut self) {
        if self.pending_eap_response() {
            self.response.clear_buffer();
        }
        self.eap_transfer = None;
    }
}

fn packet(data: &[u8]) -> Result<&[u8]> {
    let [_, _, hi, lo, ..] = data else {
        return Err(Sw::LENGTH);
    };
    let len = usize::from(u16::from_be_bytes([*hi, *lo]));
    data.get(..len).filter(|p| p.len() >= 4).ok_or(Sw::LENGTH)
}

// TS 102 310 §§5.3, 7.2 and 7.5. One volatile state per AID and DF.
// The Linux lab method returns the permanent identity as its CHAP Name.
#[derive(Default)]
pub(crate) struct Sessions {
    md5: Vec<Md5Session>,
    sim: Vec<sim::Client>,
}

struct Md5Session {
    aid: Vec<u8>,
    df: u16,
    key: u8,
    state: ClientState,
    last: Vec<u8>,
    identity: Vec<u8>,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum ClientState {
    #[default]
    Authenticating,
    AwaitingFailure,
    Authenticated,
    Held,
}

impl ClientState {
    fn ef_status(self) -> u8 {
        match self {
            Self::Authenticating | Self::AwaitingFailure => 1,
            Self::Authenticated => 2,
            Self::Held => 3,
        }
    }
}

impl Sessions {
    pub(crate) fn is_empty(&self) -> bool {
        self.md5.is_empty() && self.sim.is_empty()
    }

    pub(crate) fn reset(&mut self, aid: &[u8], channels: &mut [ChannelSlot]) {
        self.md5.retain(|s| s.aid != aid);
        self.sim.retain(|s| s.aid != aid);
        for ch in channels.iter_mut().flatten().filter(|ch| ch.aid == aid) {
            ch.cancel_eap_transfer();
        }
    }

    // A file update on any channel can change a binding and a later update
    // can restore it. Drop stale state at the end of the first APDU.
    pub(super) fn reconcile(&mut self, image: &InstalledProfile, channels: &mut [ChannelSlot]) {
        if self.is_empty()
            && !channels
                .iter()
                .flatten()
                .any(|ch| ch.eap_transfer.is_some())
        {
            return;
        }
        if !image.has_file_changes() {
            return;
        }
        self.md5
            .retain(|s| matches!(image.eap_method(&s.aid, s.df), Ok(Some([4]))));
        self.sim.retain(|s| {
            matches!(image.eap_method(&s.aid, s.df), Ok(Some(method)) if s.matches(method, image))
        });
        for ch in channels.iter_mut().flatten() {
            let Some(transfer) = &ch.eap_transfer else {
                continue;
            };
            if !matches!(selected(image, ch), Ok(Some(client)) if client.method == transfer.method
                && client.aka_identity(image, &ch.aid) == transfer.aka_identity)
            {
                ch.cancel_eap_transfer();
            }
        }
    }

    pub(crate) fn read(
        &self,
        image: &InstalledProfile,
        ch: &Channel,
        fid: u16,
        start: usize,
        out: &mut [u8],
    ) {
        let Ok(Some(Client { method, fid: df })) = selected(image, ch) else {
            return;
        };
        let length = image.content(&ch.directory, fid).map_or(0, |v| v.len());
        let session = match method {
            [4] => {
                if fid == 0x4f01 {
                    return;
                }
                self.md5
                    .iter()
                    .find(|s| s.aid == ch.aid && s.df == df)
                    .map(|s| (s.state, s.identity.as_slice()))
            }
            [18 | 23] => {
                let client = self.sim.iter().find(|s| s.aid == ch.aid && s.df == df);
                if fid == 0x4f01 {
                    if let Some(client) = client {
                        for (byte, offset) in out.iter_mut().zip(start..) {
                            *byte = client.key_byte(offset, length);
                        }
                    }
                    return;
                }
                client.map(|s| (s.state, s.identity.as_slice()))
            }
            _ => return,
        };
        if fid == 0x4f02 {
            out.fill(session.map_or(0, |(state, _)| state.ef_status()));
            return;
        }
        out.fill(0xff);
        let Some((ClientState::Authenticated, name)) = session else {
            return;
        };
        // §7.5 permits suppressing the identity when it cannot be disclosed.
        let name = if name.len() <= 255 && name.len() + 2 <= length {
            name
        } else {
            &[]
        };
        for (byte, offset) in out.iter_mut().zip(start..) {
            *byte = match offset {
                0 => 0,
                1 => name.len() as u8,
                n => name.get(n - 2).copied().unwrap_or(0xff),
            };
        }
    }

    fn record(
        &mut self,
        aid: &[u8],
        df: u16,
        key: u8,
        input: &[u8],
        name: Option<&[u8]>,
    ) -> Result<()> {
        let ignored = Sw(0x6200);
        let existing = self.md5.iter_mut().find(|s| s.aid == aid && s.df == df);
        let client = if let Some(client) = existing {
            if client.key != key || client.state != ClientState::Authenticating {
                return Err(ignored);
            }
            if matches!(input[0], 3 | 4) {
                if input[1] != client.last[1] || input[0] == 3 && client.identity.is_empty() {
                    return Err(ignored);
                }
                client.state = if input[0] == 3 {
                    ClientState::Authenticated
                } else {
                    ClientState::Held
                };
                return Ok(());
            }
            // RFC 3748 §4.1 permits retransmitting the same request.
            if input[1] == client.last[1] {
                return if input == client.last {
                    Ok(())
                } else {
                    Err(ignored)
                };
            }
            client
        } else {
            if matches!(input[0], 3 | 4) {
                return Err(ignored);
            }
            self.md5.push(Md5Session {
                aid: aid.to_vec(),
                df,
                key,
                state: ClientState::Authenticating,
                last: Vec::new(),
                identity: Vec::new(),
            });
            self.md5.last_mut().unwrap()
        };
        if let Some(name) = name {
            client.identity = name.to_vec();
        } else if !matches!(split_eap_type(&input[4..]), Some(([2], _))) {
            client.identity.clear();
        }
        client.last = input.to_vec();
        Ok(())
    }
}

impl Client<'_> {
    fn transfer(&self, image: &InstalledProfile, aid: &[u8], delivery: Delivery) -> Box<Transfer> {
        Box::new(Transfer {
            delivery,
            method: self.method.to_vec(),
            aka_identity: self.aka_identity(image, aid),
        })
    }

    fn aka_identity(&self, image: &InstalledProfile, aid: &[u8]) -> Option<Vec<u8>> {
        if self.method == [23] {
            image.eap_aka_identity(aid)
        } else {
            None
        }
    }

    pub(super) fn authenticate(
        self,
        c: &Command,
        transport: ApduTransport,
        profile: &CardProfile,
        ch: &mut Channel,
        sessions: &mut Sessions,
        backend: &mut impl CardBackend,
    ) -> Result<(Vec<u8>, u16)> {
        if !matches!(c.p2, 0 | 0x81..=0x9f) {
            return Err(Sw::PARAM);
        }
        if c.ins == 0x89 {
            // TS 102 310 §6.1.1 and TS 102 221 §11.1.16. EAP packets
            // are opaque octets. The BER header is outside the EAP length.
            let limit = usize::from(u16::MAX);
            let transfer = ch.eap_transfer.get_or_insert_with(|| {
                self.transfer(
                    &profile.image,
                    &ch.aid,
                    Delivery::Blocks(Default::default()),
                )
            });
            let Delivery::Blocks(frames) = &mut transfer.delivery else {
                return Err(Sw::CONDITIONS);
            };
            let result = frames.exchange_framed(c, transport, (0x53, limit + 4), |frame| {
                let (_, data) = wire::single(frame)?;
                let reply = self.process(data, c.p2, profile, &ch.aid, sessions, backend)?;
                match reply.len() {
                    0 => Ok(reply),
                    n if n <= limit => Ok(wire::tlv(0x53, &reply)),
                    _ => Err(Sw::LENGTH),
                }
            });
            if frames.context().is_none() {
                ch.eap_transfer = None;
            }
            return result;
        }
        ch.cancel_eap_transfer();
        if c.p1 != 0 {
            return Err(Sw::PARAM);
        }
        if c.data.is_empty() || c.extended || transport != ApduTransport::T0 && c.le.is_none() {
            return Err(Sw::LENGTH);
        }
        let reply = self.process(c.data, c.p2, profile, &ch.aid, sessions, backend)?;
        if reply.len() > 256 {
            return Err(Sw::DATA);
        }
        if reply.len() > c.le.unwrap_or(0) {
            ch.eap_transfer = Some(self.transfer(&profile.image, &ch.aid, Delivery::GetResponse));
        }
        Ok((reply, 0x9000))
    }

    fn process(
        &self,
        data: &[u8],
        key: u8,
        profile: &CardProfile,
        aid: &[u8],
        sessions: &mut Sessions,
        backend: &mut impl CardBackend,
    ) -> Result<Vec<u8>> {
        // RFC 3748 §4.1 and TS 102 310 §6.2 distinguish a discarded
        // EAP packet from an incorrectly framed APDU.
        let input = packet(data).map_err(|_| Sw(0x6200))?;
        let kind = match (input[0], split_eap_type(&input[4..])) {
            (1, Some((kind, _))) if matches!(kind, [1 | 2]) || kind == self.method => kind,
            (2, Some(([1], _))) => &[1][..],
            (3 | 4, None) if input.len() == 4 => &[],
            _ => return Err(Sw(0x6200)),
        };
        if matches!(self.method, [18 | 23]) {
            if let Some(client) = sessions
                .sim
                .iter_mut()
                .find(|s| s.aid == aid && s.df == self.fid)
            {
                if client.key != key {
                    return Err(Sw(0x6200));
                }
                return client.process(input, profile, backend);
            }
        }
        if self.method == [23] && matches!(key, 0 | 0x81) {
            if let Some(identity) = profile.image.eap_aka_identity(aid) {
                let mut client = sim::Client::aka(aid, self.fid, key, identity);
                let response = client.process(input, profile, backend)?;
                sessions.sim.push(client);
                return Ok(response);
            }
        }
        if self.method == [18] {
            match backend.eap_sim_identity(profile, aid, self.fid, key) {
                Ok(identity) => {
                    if !matches!(input[0], 1 | 2) {
                        return Err(Sw(0x6200));
                    }
                    let saved = backend.eap_sim_state(profile, aid, self.fid, key)?;
                    if saved.reauth.is_some() {
                        let consumed = crate::EapSimState {
                            pseudonym: saved.pseudonym.clone(),
                            reauth: None,
                        };
                        backend.save_eap_sim_state(profile, aid, self.fid, key, &consumed)?;
                    }
                    let mut client = sim::Client::new(aid, self.fid, key, identity, saved);
                    let response = client.process(input, profile, backend)?;
                    sessions.sim.push(client);
                    return Ok(response);
                }
                // Issuers can supply their own method through authenticate_eap.
                Err(Sw(0x6a81)) => (),
                Err(other) => return Err(other),
            }
        }
        let reply = backend.authenticate_eap(profile, aid, self.fid, self.method, key, data)?;
        if self.method == [4] && input[0] != 1 && reply.is_empty() {
            sessions.record(aid, self.fid, key, input, None)?;
        }
        if input[0] == 4 {
            return Err(Sw(0x9862));
        }
        if reply.is_empty() && input[0] != 1 {
            return Ok(reply);
        }
        if input[0] != 1 {
            return Err(Sw::DATA);
        }
        let output = packet(&reply).map_err(|_| Sw::DATA)?;
        if !matches!(output, [2, id, _, _, _, ..] if *id == input[1]) {
            return Err(Sw::DATA);
        }
        let (response_type, payload) = split_eap_type(&output[4..]).ok_or(Sw::DATA)?;
        if response_type != kind
            && (matches!(kind, [1 | 2]) || !valid_nak(input[4], response_type, payload))
        {
            return Err(Sw::DATA);
        }
        if self.method == [4] {
            let name = match (response_type, payload) {
                ([4], [16, value @ ..]) if value.len() > 16 => Some(&value[16..]),
                ([4], _) => return Err(Sw::DATA),
                _ => None,
            };
            sessions.record(aid, self.fid, key, input, name)?;
        }
        Ok(reply)
    }
}

// RFC 3748 §§5.3.1–2. A peer can indicate no alternatives with one
// zero type. Expanded Nak carries an entire expanded header per choice.
fn valid_nak(request: u8, kind: &[u8], data: &[u8]) -> bool {
    match kind {
        [3] => data == [0] || !data.is_empty() && data.iter().all(|&n| n >= 4),
        [254, 0, 0, 0, 0, 0, 0, 3] if request == 254 => {
            let (choices, tail) = data.as_chunks::<8>();
            data == [254, 0, 0, 0, 0, 0, 0, 0]
                || !choices.is_empty()
                    && tail.is_empty()
                    && choices.iter().all(|chunk| {
                        chunk[0] == 254 && !matches!(chunk, [254, 0, 0, 0, 0, 0, 0, 0..=3 | 254])
                    })
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::valid_nak;

    #[test]
    fn nak_lists_preserve_legacy_and_expanded_framing() {
        let nak = [254, 0, 0, 0, 0, 0, 0, 3];
        let none = [254, 0, 0, 0, 0, 0, 0, 0];
        let md5 = [254, 0, 0, 0, 0, 0, 0, 4];
        assert!(valid_nak(13, &[3], &[0]));
        assert!(valid_nak(13, &[3], &[4, 254]));
        assert!(!valid_nak(13, &[3], &[0, 4]));
        assert!(!valid_nak(13, &[3], &[]));
        assert!(!valid_nak(13, &nak, &md5));
        assert!(valid_nak(254, &nak, &md5));
        assert!(valid_nak(254, &nak, &none));
        assert!(!valid_nak(254, &nak, &nak));
        assert!(!valid_nak(254, &nak, &[none, md5].concat()));
        for n in 0..8 {
            assert!(!valid_nak(254, &nak, &md5[..n]));
        }
    }
}
