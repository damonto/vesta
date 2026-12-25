//! Receive the independently framed segments of an ES10b LoadBoundProfilePackage.
mod metadata;

use crate::der::{end, header, next};
use alloc::{boxed::Box, vec::Vec};
use vesta_card::Sw;
use zeroize::Zeroizing;

pub use metadata::Metadata;

/// Values from SGP.22 table 4a, carried inside the signed installation result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Reason {
    Input = 1,
    Signature = 2,
    Transaction = 3,
    Crt = 4,
    Operation = 5,
    Class = 6,
    Structure = 7,
    Security = 8,
    Duplicate = 9,
    InsufficientMemory = 10,
    Profile = 12,
    Mismatch = 13,
    InvalidTestKey = 14,
    PolicyNotAllowed = 15,
    EnterpriseRulesNotAllowed = 18,
    EnterpriseProfileNotAllowed = 19,
    EnterpriseOidMismatch = 20,
    EnterpriseRulesError = 21,
    EnterpriseProfilesOnly = 22,
    LprUnsupported = 23,
    UnknownMetadata = 26,
    Unknown = 127,
}
impl From<Sw> for Reason {
    fn from(_: Sw) -> Self {
        Self::Input
    }
}
pub type InstallResult<T> = core::result::Result<T, Reason>;
pub enum Progress<'a, S> {
    More,
    /// Bind an ISD-P with `Download::assign_isdp` before sending metadata.
    Configured,
    Metadata(&'a Metadata),
    Complete([u8; 16], Box<Metadata>, S),
}

// SGP.22 §5.5.2. The 128-byte limit includes the B8 tag and length.
fn dp_proprietary_data(raw: &[u8]) -> InstallResult<&[u8]> {
    vesta_card::validate_dp_proprietary_data(raw)?;
    Ok(raw)
}

#[derive(Debug)]
enum Phase {
    Config,
    AssignAid,
    MetaHeader,
    MetaData,
    KeysOrProfile,
    ProfileHeader,
    ProfileData,
    Closed,
}

// One transition table for APDU preflight and actual segment delivery.
enum Segment {
    Configure,
    MetadataHeader,
    MetadataBlock,
    ReplaceKeys,
    ProfileHeader,
    ProfileBlock,
}

impl Phase {
    fn segment(&self, tag: u16) -> Option<Segment> {
        match (self, tag) {
            (Self::Config, 0xa0) => Some(Segment::Configure),
            (Self::MetaHeader, 0xa1) => Some(Segment::MetadataHeader),
            (Self::MetaData, 0x88) => Some(Segment::MetadataBlock),
            (Self::KeysOrProfile, 0xa2) => Some(Segment::ReplaceKeys),
            (Self::KeysOrProfile | Self::ProfileHeader, 0xa3) => Some(Segment::ProfileHeader),
            (Self::ProfileData, 0x86) => Some(Segment::ProfileBlock),
            _ => None,
        }
    }
}

pub(crate) struct ControlRefTemplate<'a> {
    key_type: &'a [u8],
    key_len: &'a [u8],
    host: &'a [u8],
}

impl<'a> ControlRefTemplate<'a> {
    pub fn parse(mut fields: &'a [u8]) -> crate::der::Result<Self> {
        let crt = Self {
            key_type: next(&mut fields, 0x80)?.value,
            key_len: next(&mut fields, 0x81)?.value,
            host: next(&mut fields, 0x84)?.value,
        };
        end(fields)?;
        Ok(crt)
    }

    pub fn aes128_host(&self) -> Option<&'a [u8]> {
        (self.key_type == [0x88] && self.key_len == [16] && (1..=16).contains(&self.host.len()))
            .then_some(self.host)
    }
}

/// SGP.22 §2.6.4. Verify the exact signed initialization bytes before
/// accepting the operation, transaction and AES-128 control reference.
pub fn initialize_channel<'a>(
    input: &'a [u8],
    transaction: &[u8],
    otpk: &[u8],
    verify: impl FnOnce(&[u8], &[u8]) -> bool,
) -> InstallResult<(&'a [u8], &'a [u8])> {
    use crate::der::wrap;
    let mut fields = input;
    let op = next(&mut fields, 0x82)?.value;
    let tx = next(&mut fields, 0x80)?.value;
    let crt = ControlRefTemplate::parse(next(&mut fields, 0xa6)?.value)?;
    let point = next(&mut fields, 0x5f49)?.value;
    let len = input.len() - fields.len();
    let signature = next(&mut fields, 0x5f37)?.value;
    end(fields)?;
    if !verify(&[&input[..len], &wrap(0x5f49, otpk)].concat(), signature) {
        return Err(Reason::Signature);
    }
    if op != [1] {
        return Err(Reason::Operation);
    }
    if tx != transaction {
        return Err(Reason::Transaction);
    }
    let host = crt.aes128_host().ok_or(Reason::Crt)?;
    Ok((point, host))
}

/// Authenticated segment operations provided by the platform's BSP session.
pub trait SecureChannel {
    fn open(&mut self, raw: &[u8], expected: u16) -> Result<Zeroizing<Vec<u8>>, Sw>;
    fn replace(&mut self, raw: &[u8]) -> Result<(), Sw>;
}

/// Private staging for a single download. Discard the contents unless installation
/// succeeds. An append error terminates the session.
pub trait Stage {
    fn append(&mut self, plaintext: &[u8]) -> InstallResult<()>;
}

pub struct Download<C, S> {
    isdp_aid: Option<[u8; 16]>,
    bsp: C,
    phase: Phase,
    remaining: usize,
    inner: usize,
    dp_proprietary_data: Option<Vec<u8>>,
    metadata: Vec<u8>,
    parsed: Option<Box<Metadata>>,
    staged: usize,
    stage: Option<S>,
    metadata_limit: usize,
}
impl<C: SecureChannel, S: Stage> Download<C, S> {
    pub fn start(
        raw: &[u8],
        metadata_limit: usize,
        stage: S,
        initialize: impl FnOnce(&[u8]) -> InstallResult<C>,
    ) -> InstallResult<Self> {
        let (tag, h, n) = header(raw)?;
        if tag != 0xbf36 {
            return Err(Reason::Input);
        }
        let mut part = &raw[h..];
        let init = next(&mut part, 0xbf23)?;
        end(part)?;
        let remaining = n.checked_sub(init.raw.len()).ok_or(Sw::DATA)?;
        log::trace!(
            "BPP header declared_bytes={n} initialisation_bytes={} remaining={remaining}",
            init.raw.len(),
        );
        Ok(Self {
            bsp: initialize(init.value)?,
            isdp_aid: None,
            phase: Phase::Config,
            remaining,
            inner: 0,
            dp_proprietary_data: None,
            metadata: Vec::new(),
            parsed: None,
            staged: 0,
            stage: Some(stage),
            metadata_limit,
        })
    }
    /// Bind the reserved ISD-P exactly once after ConfigureISDP.
    pub fn assign_isdp(&mut self, aid: [u8; 16]) -> InstallResult<()> {
        if !matches!(self.phase, Phase::AssignAid) {
            return Err(Reason::Structure);
        }
        if vesta_card::isdp_aid_slot(&aid).is_none() {
            return Err(Reason::Input);
        }
        self.isdp_aid = Some(aid);
        self.phase = Phase::MetaHeader;
        Ok(())
    }

    /// Unexpected segments are transport-level conditions (SGP.22 §5.7.6).
    pub fn command(&self, tag: u16) -> Option<u32> {
        Some(match self.phase.segment(tag)? {
            Segment::Configure => 1,
            Segment::MetadataHeader | Segment::MetadataBlock => 2,
            Segment::ReplaceKeys => 4,
            Segment::ProfileHeader | Segment::ProfileBlock => 5,
        })
    }

    /// The metadata buffer contains only bytes whose MAC has been verified.
    pub fn known_iccid(&self) -> Option<[u8; 10]> {
        if let Some(parsed) = &self.parsed {
            return Some(parsed.iccid);
        }
        let (tag, h, len) = header(&self.metadata).ok()?;
        if tag != 0xbf25 {
            return None;
        }
        let mut available = &self.metadata[h..self.metadata.len().min(h + len)];
        next(&mut available, 0x5a).ok()?.value.try_into().ok()
    }
    /// Check the tag with `command` first for transport-level rejections.
    /// A failed push or a completed package permanently closes the receiver.
    pub fn push(&mut self, raw: &[u8], free_nvm: usize) -> InstallResult<Progress<'_, S>> {
        log::trace!(
            "BPP segment phase={:?} wire_bytes={} package_remaining={} block_remaining={} staged_metadata={} staged_profile={} free_nvm={free_nvm}",
            self.phase,
            raw.len(),
            self.remaining,
            self.inner,
            self.metadata.len(),
            self.staged,
        );
        // Only a successful transition reopens the receiver. An error may
        // already have advanced the channel counter or written staged bytes.
        let phase = core::mem::replace(&mut self.phase, Phase::Closed);
        if matches!(phase, Phase::Closed) {
            return Err(Reason::Structure);
        }
        self.remaining = self.remaining.checked_sub(raw.len()).ok_or_else(|| {
            log::debug!(
                "BPP segment exceeds package remaining={} received={}",
                self.remaining,
                raw.len()
            );
            Reason::Structure
        })?;
        let (tag, h, len) = header(raw)?;
        let segment = phase.segment(tag).ok_or(Reason::Input)?;
        let next_phase = match segment {
            Segment::Configure | Segment::ReplaceKeys => {
                if h + len != raw.len() {
                    return Err(Reason::Input);
                }
                let buf = open_control_blocks(&mut self.bsp, &raw[h..])?;
                if matches!(segment, Segment::Configure) {
                    let mut cfg = buf.as_slice();
                    let data = next(&mut cfg, 0xbf24)?.value;
                    end(cfg)?;
                    if !data.is_empty() {
                        self.dp_proprietary_data = Some(dp_proprietary_data(data)?.to_vec());
                    }
                    if self.remaining == 0 {
                        return Err(Reason::Structure);
                    }
                    self.phase = Phase::AssignAid;
                    return Ok(Progress::Configured);
                }
                self.bsp.replace(&buf)?;
                Phase::ProfileHeader
            }
            Segment::MetadataHeader | Segment::ProfileHeader => {
                let profile = matches!(segment, Segment::ProfileHeader);
                if h != raw.len()
                    || len == 0
                    || len > self.remaining
                    || (profile && len != self.remaining)
                {
                    return Err(Reason::Structure);
                }
                self.inner = len;
                if profile {
                    Phase::ProfileData
                } else {
                    Phase::MetaData
                }
            }
            Segment::MetadataBlock => {
                let data = self.open_block(raw, tag)?;
                self.append_metadata(&data)?;
                if self.inner == 0 {
                    let mut metadata = Metadata::parse(&self.metadata)?;
                    metadata.dp_proprietary_data = self.dp_proprietary_data.take();
                    if self.remaining == 0 {
                        return Err(Reason::Structure);
                    }
                    self.phase = Phase::KeysOrProfile;
                    self.metadata = Vec::new();
                    return Ok(Progress::Metadata(self.parsed.insert(Box::new(metadata))));
                }
                Phase::MetaData
            }
            Segment::ProfileBlock => {
                let data = self.open_block(raw, tag)?;
                let total = self
                    .staged
                    .checked_add(data.len())
                    .filter(|n| *n <= free_nvm)
                    .ok_or(Reason::InsufficientMemory)?;
                self.stage
                    .as_mut()
                    .ok_or(Reason::Structure)?
                    .append(&data)?;
                self.staged = total;
                if self.inner == 0 && self.remaining == 0 {
                    return Ok(Progress::Complete(
                        self.isdp_aid.ok_or(Reason::Structure)?,
                        self.parsed.take().ok_or(Reason::Structure)?,
                        self.stage.take().ok_or(Reason::Structure)?,
                    ));
                }
                Phase::ProfileData
            }
        };
        if self.remaining == 0 {
            return Err(Reason::Structure);
        }
        self.phase = next_phase;
        Ok(Progress::More)
    }

    fn open_block(&mut self, raw: &[u8], tag: u16) -> InstallResult<Zeroizing<Vec<u8>>> {
        self.inner = self.inner.checked_sub(raw.len()).ok_or(Reason::Structure)?;
        self.bsp.open(raw, tag).map_err(segment_error)
    }

    fn append_metadata(&mut self, data: &[u8]) -> InstallResult<()> {
        // Bound the plaintext buffer separately from the on-wire BPP.
        if data.len() > self.metadata_limit - self.metadata.len() {
            return Err(Reason::InsufficientMemory);
        }
        self.metadata
            .try_reserve_exact(data.len())
            .map_err(|_| Reason::InsufficientMemory)?;
        self.metadata.extend_from_slice(data);
        Ok(())
    }
}

/// ConfigureISDP, ReplaceSessionKeys and Device Change use the same sequence
/// of BSP-protected control blocks. Preserve segment authentication errors.
pub(crate) fn open_control_blocks(
    channel: &mut impl SecureChannel,
    mut blocks: &[u8],
) -> InstallResult<Zeroizing<Vec<u8>>> {
    let mut plaintext = Zeroizing::new(Vec::new());
    plaintext
        .try_reserve_exact(blocks.len())
        .map_err(|_| Reason::InsufficientMemory)?;
    while !blocks.is_empty() {
        let block = next(&mut blocks, 0x87)?;
        let part = channel.open(block.raw, 0x87).map_err(segment_error)?;
        plaintext.extend_from_slice(&part);
    }
    Ok(plaintext)
}

fn segment_error(sw: Sw) -> Reason {
    if sw == Sw(0x6982) {
        Reason::Security
    } else {
        Reason::Structure
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::der::wrap;
    use alloc::vec;

    #[test]
    fn configured_dp_data_checks_oid_and_complete_object_size() {
        let tagged = wrap(0xb8, &wrap(0x80, &[0x88, 0x37, 10]));
        assert_eq!(dp_proprietary_data(&tagged), Ok(tagged.as_slice()));
        let mut body = wrap(6, &[0x88, 0x37, 10]);
        // 126 bytes of value plus the B8 tag and length.
        body.extend(wrap(0x84, &[0; 119]));
        let full = wrap(0xb8, &body);
        assert_eq!(full.len(), 128);
        assert_eq!(dp_proprietary_data(&full), Ok(full.as_slice()));
        body.push(0);
        assert_eq!(dp_proprietary_data(&wrap(0xb8, &body)), Err(Reason::Input));
        for malformed in [
            vec![],
            vec![0x81, 1, 42],
            vec![0x80, 1, 0x81],
            vec![6, 0],
            vec![6, 1, 0x81],
            vec![6, 2, 0x80, 1],
            vec![6, 1, 42, 0xdf, 0x81],
            vec![6, 1, 42, 0x84, 2, 1],
        ] {
            assert_eq!(
                dp_proprietary_data(&wrap(0xb8, &malformed)),
                Err(Reason::Input)
            );
        }
    }
}
