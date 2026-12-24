//! USIM/ISIM authentication and ETSI TS 102 221 §11.1.16 odd-INS block transport.
use super::{has_service, verified_adf, ISIM_PREFIX};
use crate::{wire, ApduTransport, Card, CardBackend, CardProfile, Command, Result, Sw};
use alloc::vec::Vec;
use vesta_profile::ber_file::{object_size, ObjectError};
use vesta_profile::is_usim_aid;

// All TS 31.102 table 4 fields fit, including a 255-octet FQDN and its
// five-octet Ua protocol identifier. Do not allocate from a claimed BER length.
const MAX_LOCAL_REQUEST: usize = 512;

fn frame_parameters(context: u8) -> Result<(u8, usize)> {
    match context {
        0x85 => Ok((0x53, crate::MAX_SEGMENT)),
        0x86 => Ok((0x73, MAX_LOCAL_REQUEST)),
        _ => Err(Sw::DATA),
    }
}

/// Validate a prefix without allocating against the advertised object length.
fn frame_complete(context: u8, bytes: &[u8]) -> Result<bool> {
    complete_object(frame_parameters(context)?, bytes)
}

fn complete_object((tag, limit): (u8, usize), bytes: &[u8]) -> Result<bool> {
    if bytes.first() != Some(&tag) {
        return Err(Sw::DATA);
    }
    match object_size(bytes, 1) {
        Ok(size) if bytes.len() <= size && size <= limit => Ok(bytes.len() == size),
        Err(ObjectError::Length) => Ok(false), // fragmented BER header
        Ok(_) => Err(Sw::LENGTH),
        Err(ObjectError::Data) => Err(Sw::DATA),
    }
}

fn valid_response(context: u8, bytes: &[u8]) -> bool {
    if frame_complete(context, bytes) != Ok(true) {
        return false;
    }
    matches!(
        (context, wire::single(bytes)),
        (0x85, Ok((0x53, [0xdb, ..]))) | (0x86, Ok((0x73, [0x80, 1, 0xdb, ..])))
    )
}

#[derive(Default)]
pub(crate) enum AuthenticationBlocks {
    #[default]
    Idle,
    Request {
        context: u8,
        bytes: Vec<u8>,
        last_start: usize,
        complete: bool,
    },
    Response {
        context: u8,
        bytes: Vec<u8>,
        next: usize,
        last: Option<(usize, usize)>, // start and requested Le
    },
}

impl AuthenticationBlocks {
    pub(crate) fn context(&self) -> Option<u8> {
        match self {
            Self::Request { context, bytes, .. } if !bytes.is_empty() => Some(*context),
            Self::Response { context, .. } => Some(*context),
            _ => None,
        }
    }

    pub(crate) fn allowed_on(context: u8, profile: &CardProfile, aid: &[u8]) -> bool {
        match context {
            0x85 => {
                is_usim_aid(aid) && has_service(profile.image.application_content(aid, 0x6f38), 69)
            }
            0x86 => {
                (is_usim_aid(aid) || aid.starts_with(ISIM_PREFIX))
                    && supports_gba(profile, aid, true)
            }
            _ => false,
        }
    }

    /// Store the last transfer, including a computed response awaiting a corrected Le.
    /// The full payload follows the small cursor field to avoid copying it twice here.
    pub(crate) fn checkpoint(&self, out: &mut Vec<u8>) -> Result<()> {
        match self {
            Self::Request {
                context,
                bytes,
                last_start,
                ..
            } if !bytes.is_empty() => {
                let length = bytes
                    .len()
                    .checked_sub(*last_start)
                    .and_then(|n| u8::try_from(n).ok())
                    .filter(|n| *n != 0)
                    .ok_or(Sw::DATA)?;
                wire::put(out, 0x8a, &[*context, 0, length]);
                wire::put(out, 0x8b, bytes);
            }
            Self::Response {
                context,
                bytes,
                last,
                ..
            } => {
                if !valid_response(*context, bytes) {
                    return Err(Sw::DATA);
                }
                let (start, le) = last.unwrap_or_default();
                let mut cursor = [*context, 1, 0, 0, 0, 0, 0, 0];
                cursor[2..6]
                    .copy_from_slice(&u32::try_from(start).map_err(|_| Sw::DATA)?.to_be_bytes());
                cursor[6..]
                    .copy_from_slice(&u16::try_from(le).map_err(|_| Sw::DATA)?.to_be_bytes());
                wire::put(out, 0x8a, &cursor);
                wire::put(out, 0x8b, bytes);
            }
            _ => (),
        }
        Ok(())
    }

    pub(crate) fn from_checkpoint(header: &[u8], bytes: &[u8]) -> Result<Self> {
        let (&context, cursor) = header.split_first().ok_or(Sw::DATA)?;
        let complete = frame_complete(context, bytes).map_err(|_| Sw::DATA)?;
        match *cursor {
            [0, length @ 1..=255] => {
                let last_start = bytes
                    .len()
                    .checked_sub(usize::from(length))
                    .ok_or(Sw::DATA)?;
                Ok(Self::Request {
                    context,
                    bytes: bytes.into(),
                    last_start,
                    complete,
                })
            }
            [1, a, b, c, d, hi, lo] if valid_response(context, bytes) => {
                let start =
                    usize::try_from(u32::from_be_bytes([a, b, c, d])).map_err(|_| Sw::DATA)?;
                let le = usize::from(u16::from_be_bytes([hi, lo]));
                let last = match (start, le) {
                    (0, 0) => None,
                    (_, 1..=256) if start < bytes.len() => Some((start, le)),
                    _ => return Err(Sw::DATA),
                };
                Ok(Self::Response {
                    context,
                    bytes: bytes.into(),
                    next: (start + le).min(bytes.len()),
                    last,
                })
            }
            _ => Err(Sw::DATA),
        }
    }

    fn receive(&mut self, c: &Command, frame: (u8, usize)) -> Result<u16> {
        if c.le.is_some() || c.data.is_empty() || c.data.len() > 255 {
            return Err(Sw::LENGTH);
        }
        if c.p1 == 0x80 {
            *self = Self::Request {
                context: c.p2,
                bytes: Vec::new(),
                last_start: 0,
                complete: false,
            };
        }
        let Self::Request {
            context,
            bytes,
            last_start,
            complete,
        } = self
        else {
            return Err(Sw::CONDITIONS);
        };
        if *context != c.p2 {
            return Err(Sw::CONDITIONS);
        }
        if c.p1 == 0x40 {
            if bytes.is_empty() || bytes[*last_start..] != *c.data {
                return Err(Sw::CONDITIONS);
            }
        } else {
            if *complete || c.p1 == 0 && bytes.is_empty() {
                return Err(Sw::CONDITIONS);
            }
            let start = bytes.len();
            if start + c.data.len() > frame.1 {
                return Err(Sw::LENGTH);
            }
            bytes.extend_from_slice(c.data);
            *complete = match complete_object(frame, bytes) {
                Ok(complete) => complete,
                Err(sw) => {
                    bytes.truncate(start);
                    return Err(sw);
                }
            };
            *last_start = start;
        }
        Ok(if *complete { 0x62f3 } else { 0x63f1 })
    }

    fn exchange(
        &mut self,
        c: &Command,
        transport: ApduTransport,
        authenticate: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
    ) -> Result<(Vec<u8>, u16)> {
        self.exchange_framed(c, transport, frame_parameters(c.p2)?, authenticate)
    }

    pub(crate) fn exchange_framed(
        &mut self,
        c: &Command,
        transport: ApduTransport,
        frame: (u8, usize),
        authenticate: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
    ) -> Result<(Vec<u8>, u16)> {
        if c.extended {
            return Err(Sw::LENGTH);
        }
        match c.p1 {
            0x80 | 0x00 | 0x40 => return Ok((Vec::new(), self.receive(c, frame)?)),
            0xa0 | 0x20 | 0x60 => (),
            _ => return Err(Sw::PARAM),
        }
        let le = c.le.filter(|_| c.data.is_empty()).ok_or(Sw::LENGTH)?;
        if let Self::Request {
            bytes,
            context,
            complete: true,
            ..
        } = self
        {
            if c.p1 != 0xa0 || *context != c.p2 {
                return Err(Sw::CONDITIONS);
            }
            let result = authenticate(bytes);
            *self = Self::Idle;
            let bytes = result?;
            if bytes.is_empty() {
                return Ok((bytes, 0x9000));
            }
            *self = Self::Response {
                context: c.p2,
                bytes,
                next: 0,
                last: None,
            };
        }
        let Self::Response {
            bytes,
            next,
            last,
            context,
        } = self
        else {
            return Err(Sw::CONDITIONS);
        };
        if *context != c.p2 {
            return Err(Sw::CONDITIONS);
        }
        let start = match c.p1 {
            0xa0 if last.is_none() => 0,
            0x20 if last.is_some() && *next < bytes.len() => *next,
            0x60 => {
                last.filter(|(_, previous_le)| *previous_le == le)
                    .ok_or(Sw::CONDITIONS)?
                    .0
            }
            _ => return Err(Sw::CONDITIONS),
        };
        let remaining = bytes.len() - start;
        if transport == ApduTransport::T0 && le > remaining {
            // Annex M.2: retain the computed result for the corrected TPDU.
            return Err(Sw::correct_length(remaining));
        }
        *next = start + le.min(remaining);
        *last = Some((start, le));
        let status = if *next == bytes.len() { 0x9000 } else { 0x62f1 };
        Ok((bytes[start..*next].into(), status))
    }
}

// TS 31.103 §7.1.2.2 uses one-octet field lengths rather than BER lengths.
fn digest_field<'a>(input: &mut &'a [u8]) -> Result<&'a [u8]> {
    let (&length, bytes) = input.split_first().ok_or(Sw::LENGTH)?;
    let (value, rest) = bytes
        .split_at_checked(usize::from(length))
        .ok_or(Sw::LENGTH)?;
    *input = rest;
    Ok(value)
}

fn supports_gba(profile: &CardProfile, aid: &[u8], require_local_keys: bool) -> bool {
    let (fid, gba, local) = if aid.starts_with(ISIM_PREFIX) {
        (0x6f07, 2, 4)
    } else {
        (0x6f38, 68, 76)
    };
    let table = profile.image.application_content(aid, fid);
    has_service(table, gba) && (!require_local_keys || has_service(table, local))
}

impl Card {
    pub(crate) fn naa_authentication(
        &mut self,
        channel: usize,
        c: &Command,
        rsp: &mut impl CardBackend,
    ) -> Result<(Vec<u8>, u16)> {
        let identity = c.ins == 0x78;
        match (c.ins, c.p1, c.p2) {
            (0x78, 0, p2) if matches!(p2 & 0x7f, 1 | 2) => {
                if !c.data.is_empty() || c.le.is_none() {
                    return Err(Sw::LENGTH);
                }
            }
            (0x88, 0, 0x80..=0x82 | 0x84) | (0x89, _, 0x85 | 0x86) => (),
            _ => return Err(Sw::PARAM),
        }
        let ch = self.port.channels[channel].as_mut().ok_or(Sw::CONDITIONS)?;
        let aid = &ch.aid;
        if !(is_usim_aid(aid) || !identity && aid.starts_with(ISIM_PREFIX)) {
            return Err(Sw::CONDITIONS);
        }
        let isim_digest = c.ins == 0x88 && c.p2 == 0x82 && aid.starts_with(ISIM_PREFIX);
        if c.ins == 0x88 && c.p2 == 0x80 && aid.starts_with(ISIM_PREFIX) {
            // TS 31.103 §7.1.2: the GSM context is reserved for an ISIM.
            return Err(Sw(0x9864));
        }
        let profile = self
            .profiles
            .iter_mut()
            .find(|p| p.enabled_on(self.port.number))
            .ok_or(Sw::CONDITIONS)?;
        if !identity && !crate::pairing::permits(&profile.image, aid, &self.port.pairing_identities)
        {
            return Err(Sw::CONDITIONS);
        }
        if isim_digest && !has_service(profile.image.application_content(aid, 0x6f07), 3) {
            return Err(Sw(0x9864));
        }
        if c.ins == 0x88
            && (c.data.len() > 255
                || c.p2 == 0x82 && c.extended
                || self.transport != ApduTransport::T0 && c.le.is_none())
        {
            return Err(Sw::LENGTH);
        }
        verified_adf(profile, ch, &self.pin_sets)?;
        if c.ins == 0x89 {
            if c.p2 == 0x85 && !is_usim_aid(aid) {
                return Err(Sw(0x9864));
            }
            if !AuthenticationBlocks::allowed_on(c.p2, profile, aid) {
                return Err(Sw(0x6a81));
            }
            return ch
                .auth_blocks
                .exchange(c, self.transport, |request| match c.p2 {
                    0x85 => rsp.authenticate_mbms(profile, aid, request),
                    _ => rsp.authenticate_gba_local(profile, aid, request),
                });
        }
        ch.auth_blocks = AuthenticationBlocks::Idle;
        let response = if identity {
            let context = c.p2 & 0x7f;
            super::suci_service_table(&profile.image, aid, context)?;
            let mut provider = None;
            for (index, app) in profile.image.applets.iter().enumerate() {
                if app.has_suci_calculator(aid).map_err(Sw)? && provider.replace(index).is_some() {
                    return Err(Sw::CONDITIONS);
                }
            }
            if let Some(index) = provider {
                let app = &profile.image.applets[index];
                let issuer = profile.image.security_domains().next();
                if app
                    .security_domain()
                    .is_some_and(|sd| Some(sd) != issuer.as_ref().map(|sd| sd.aid))
                    || issuer.is_some_and(|sd| !matches!(sd.life_cycle, 7 | 15))
                {
                    return Err(Sw::CONDITIONS);
                }
                let aid = aid.clone();
                let channels = self.other_applet_channels(channel);
                let result = self.with_applets(&channels, |apps, session| {
                    apps[index]
                        .calculate_suci(&aid, channel as u8, session)
                        .map_err(Sw)
                })?;
                let profile = self.active_profile().ok_or(Sw::CONDITIONS)?;
                rsp.format_applet_identity(profile, &aid, context, result)?
            } else {
                rsp.get_identity(profile, aid, context)?
            }
        } else if isim_digest {
            let mut data = c.data;
            let realm = digest_field(&mut data)?;
            let nonce = digest_field(&mut data)?;
            let cnonce = digest_field(&mut data)?;
            if !data.is_empty() {
                return Err(Sw::LENGTH);
            }
            let result = rsp.authenticate_isim_digest(profile, aid, realm, nonce, cnonce)?;
            let response_len = u8::try_from(result.response.len()).map_err(|_| Sw::LENGTH)?;
            let key_len = u8::try_from(result.session_key.len()).map_err(|_| Sw::LENGTH)?;
            let mut out = Vec::with_capacity(3 + result.response.len() + result.session_key.len());
            out.extend([0xdb, response_len]);
            out.extend_from_slice(&result.response);
            out.push(key_len);
            out.extend_from_slice(&result.session_key);
            out
        } else if c.p2 == 0x84 {
            if !supports_gba(profile, aid, false) {
                return Err(Sw(0x6a81));
            }
            rsp.authenticate_gba(profile, aid, c.data)?
        } else {
            rsp.authenticate_naa(profile, aid, c.p2, c.data)?
        };
        Ok((response, 0x9000))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    #[test]
    fn checkpoint_validates_framing_and_retransmission_cursors() {
        let received = [0x53, 1, 3];
        let sent = [0x53, 1, 0xdb];
        for (header, packet) in [
            (&[0x85, 0, 0][..], &received[..]),
            (&[0x85, 0, 4], &received),
            (&[0x86, 0, 3], &received),
            (&[0x85, 1, 0, 0, 0, 3, 0, 1], &sent),
            (&[0x85, 1, 0, 0, 0, 1, 0, 0], &sent),
            (&[0x85, 1, 0, 0, 0, 0, 1, 1], &sent),
            (&[0x85, 1, 0, 0, 0, 0, 0, 1], &sent[..2]),
            (&[0x85, 1, 0, 0, 0, 0, 0, 1], &received),
            (&[0x85, 0, 3], &[0x53, 0x83, 1, 0, 0]),
        ] {
            assert!(AuthenticationBlocks::from_checkpoint(header, packet).is_err());
        }
        // T=0 has already executed the command and returned 6Cxx before it
        // has sent any response data. Correcting Le must never execute it again.
        let mut blocks =
            AuthenticationBlocks::from_checkpoint(&[0x85, 1, 0, 0, 0, 0, 0, 0], &sent).unwrap();
        let corrected = Command::parse(&[0, 0x89, 0xa0, 0x85, 3]).unwrap();
        assert_eq!(
            blocks
                .exchange(&corrected, ApduTransport::T0, |_| panic!(
                    "already executed"
                ))
                .unwrap(),
            (sent.into(), 0x9000)
        );
    }

    #[test]
    fn partial_requests_and_responses_are_scoped_to_the_authentication_context() {
        let mut blocks = AuthenticationBlocks::default();
        let mut send = |input: &[u8]| {
            blocks.exchange(&Command::parse(input).unwrap(), ApduTransport::T0, |_| {
                Ok(alloc::vec![0x53, 1, 0xdb])
            })
        };
        assert_eq!(send(&[0, 0x89, 0x80, 0x85, 1, 0x53]).unwrap().1, 0x63f1);
        assert_eq!(send(&[0, 0x89, 0, 0x86, 2, 1, 3]), Err(Sw::CONDITIONS));
        assert_eq!(send(&[0, 0x89, 0, 0x85, 2, 1, 3]).unwrap().1, 0x62f3);
        assert_eq!(send(&[0, 0x89, 0xa0, 0x86, 1]), Err(Sw::CONDITIONS));
        assert_eq!(send(&[0, 0x89, 0xa0, 0x85, 1]).unwrap().1, 0x62f1);
        assert_eq!(send(&[0, 0x89, 0x60, 0x86, 1]), Err(Sw::CONDITIONS));
        assert_eq!(send(&[0, 0x89, 0x20, 0x86, 2]), Err(Sw::CONDITIONS));
        assert_eq!(send(&[0, 0x89, 0x20, 0x85, 2]).unwrap().0, [1, 0xdb]);
    }

    #[test]
    fn t0_length_correction_and_retransmission_execute_once() {
        let mut blocks = AuthenticationBlocks::default();
        let calls = Cell::new(0);
        let mut send = |command: &[u8]| {
            let c = Command::parse(command).unwrap();
            blocks.exchange(&c, ApduTransport::T0, |body| {
                calls.set(calls.get() + 1);
                assert_eq!(body, [0x73, 2, 1, 2]);
                Ok(alloc::vec![0x73, 3, 0x80, 1, 0xdb])
            })
        };
        assert_eq!(send(&[0, 0x89, 0, 0x86, 1, 1]), Err(Sw::CONDITIONS));
        assert_eq!(send(&[0, 0x89, 0x80, 0x86, 1, 0x73]).unwrap().1, 0x63f1);
        assert_eq!(send(&[0, 0x89, 0xa0, 0x86, 0]), Err(Sw::CONDITIONS));
        assert_eq!(send(&[0, 0x89, 0x40, 0x86, 1, 0x53]), Err(Sw::CONDITIONS));
        assert_eq!(send(&[0, 0x89, 0, 0x86, 3, 2, 1, 2]).unwrap().1, 0x62f3);
        assert_eq!(send(&[0, 0x89, 0xa0, 0x86, 0]), Err(Sw(0x6c05)));
        assert_eq!(
            send(&[0, 0x89, 0xa0, 0x86, 2]).unwrap(),
            (alloc::vec![0x73, 3], 0x62f1)
        );
        assert_eq!(
            send(&[0, 0x89, 0x60, 0x86, 2]).unwrap(),
            (alloc::vec![0x73, 3], 0x62f1)
        );
        assert_eq!(send(&[0, 0x89, 0x20, 0x86, 0]), Err(Sw(0x6c03)));
        assert_eq!(
            send(&[0, 0x89, 0x20, 0x86, 3]).unwrap(),
            (alloc::vec![0x80, 1, 0xdb], 0x9000)
        );
        assert_eq!(send(&[0, 0x89, 0x20, 0x86, 3]), Err(Sw::CONDITIONS));
        assert_eq!(calls.get(), 1);
    }
}
