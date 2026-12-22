//! CSIM service provisioning and parameter administration (C.S0065-C §9.4.2).
pub(super) mod derivation;
mod key_exchange;
pub(in crate::naa) use key_exchange::Agreement;
mod mms;
mod mmss;
mod nam;
mod otapa;
mod packet_secrets;
mod pap;
pub(super) use nam::authentication_imsi;
pub(super) use otapa::{NetworkSession, EF_NAMLOCK};
pub(super) use packet_secrets::PacketUpdate;
mod puzl;
mod roaming;
mod secure_mode;
pub(in crate::naa) use secure_mode::mask as privacy_mask;
pub(in crate::naa) use secure_mode::{KeySource, SecureMode};
mod segments;
mod service_keys;
pub(in crate::naa) use service_keys::ServiceKeys;
mod spc;
mod system_tag;
use super::{files, verified_adf, ApduTransport, Card, Channel, Command, PinSet, Result, Sw};
use crate::{CardBackend, CardProfile, CsimPacketData};
use alloc::{vec, vec::Vec};
pub(super) use mms::MmsUpdates;
pub(super) use mmss::ListDownload;
pub(super) use nam::RadioNam;
pub(super) use puzl::{Pages as ZonePages, Updates as ZoneUpdates};
pub(super) use segments::SegmentedDownload;
pub(super) use spc::ServiceProgrammingCode;
use vesta_profile::{InstalledFile, InstalledProfile};

const DF_MMSS: &[u8] = &[0x7f, 0x10, 0x5f, 0x3c];
const EF_MMSS_MODE: u16 = 0x4f22;

// C.S0016-D tables 4.5.7-1 and 4.5.11-1 distinguish download and query IDs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Parameter {
    DirectoryNumber,
    TrueImsi,
    OperationMode,
    SimpleIpProfile,
    SimpleIpPap(secure_mode::KeySource),
    MobileIpProfile,
    SimpleIpStatus,
    MobileIpStatus,
    HrpdUserProfile,
    MmssMode,
}

impl Parameter {
    fn target(self, adf: &[u8]) -> (&[u8], u16) {
        match self {
            Self::DirectoryNumber => (adf, nam::EF_MDN),
            Self::TrueImsi => (adf, nam::EF_IMSI_T),
            Self::OperationMode => (adf, 0x6f49),
            Self::SimpleIpProfile => (adf, 0x6f4c),
            Self::SimpleIpPap(_) => (adf, pap::EF_SIPPAPSS),
            Self::MobileIpProfile => (adf, 0x6f4d),
            Self::SimpleIpStatus => (adf, 0x6f4e),
            Self::MobileIpStatus => (adf, 0x6f4f),
            Self::HrpdUserProfile => (adf, 0x6f57),
            Self::MmssMode => (DF_MMSS, EF_MMSS_MODE),
        }
    }
}

pub(super) struct Change {
    parameter: Parameter,
    data: zeroize::Zeroizing<Vec<u8>>,
}

enum Request<'a> {
    Secure(secure_mode::Control),
    KeyExchange(key_exchange::Request<'a>),
    ServiceKeys(u8),
    Configuration(u8, Query),
    Download(u8, Download, &'a [u8]),
    Validate(u8, &'a [u8]),
    Commit,
}

enum Query {
    Nam,
    Mms,
    Packet,
    Zones(puzl::Query),
    Roaming(u16, u8),
    SystemTag(u16, u8),
    Mmss(u16, u8),
}

enum Download {
    Nam,
    Roaming,
    Zones,
    Packet,
    Mms,
    SystemTag,
    Mmss,
}

impl<'a> Request<'a> {
    fn parse(c: &Command<'a>, transport: ApduTransport) -> Result<Self> {
        if matches!(c.ins, 0x4a | 0x4c) {
            return Ok(Self::Secure(secure_mode::Control::parse(c, transport)?));
        }
        if c.p1 != 0
            || !matches!(
                (c.ins, c.p2),
                (0x50, 0..=2) | (0x54 | 0x56, 0..=6) | (0xcc | 0xce, 0)
            )
        {
            return Err(Sw::PARAM);
        }
        if c.extended || c.le.is_none() && transport != ApduTransport::T0 {
            return Err(Sw::LENGTH);
        }
        match (c.ins, c.data) {
            (0x50, data) if c.p2 == 2 => {
                let &[mask, reserved] = data else {
                    return Err(Sw::LENGTH);
                };
                if c.le.is_some_and(|le| le != 1) {
                    return Err(Sw::correct_length(1));
                }
                if mask & 0x1f != 0 || reserved != 0 {
                    return Err(Sw::DATA);
                }
                Ok(Self::ServiceKeys(mask))
            }
            (0x50, _) => Ok(Self::KeyExchange(key_exchange::Request::parse(c)?)),
            (0x54, data) if c.p2 == 2 => {
                let query = puzl::Query::parse(data)?;
                Ok(Self::Configuration(query.block(), Query::Zones(query)))
            }
            (0x54, &[block]) if c.p2 == 0 => Ok(Self::Configuration(block, Query::Nam)),
            (0x54, &[block]) if c.p2 == 4 => Ok(Self::Configuration(block, Query::Mms)),
            (0x54, &[block]) if c.p2 == 3 => Ok(Self::Configuration(block, Query::Packet)),
            (0x54, &[block, high, low, maximum]) => {
                let offset = u16::from_be_bytes([high, low]);
                let query = match c.p2 {
                    1 => Query::Roaming(offset, maximum),
                    5 => Query::SystemTag(offset, maximum),
                    6 => Query::Mmss(offset, maximum),
                    _ => return Err(Sw::LENGTH),
                };
                Ok(Self::Configuration(block, query))
            }
            (0x56 | 0xce, &[block, length, ref data @ ..]) if usize::from(length) == data.len() => {
                let expected = if matches!(c.p2, 1 | 2 | 5 | 6) { 5 } else { 2 };
                // MMSS specifies Nr or greater. The other commands specify exact Le.
                if c.le
                    .is_some_and(|le| le < expected || c.p2 != 6 && le != expected)
                {
                    return Err(Sw::correct_length(expected));
                }
                if c.ins == 0xce {
                    return Ok(Self::Validate(block, data));
                }
                let target = match c.p2 {
                    0 => Download::Nam,
                    1 => Download::Roaming,
                    2 => Download::Zones,
                    3 => Download::Packet,
                    4 => Download::Mms,
                    5 => Download::SystemTag,
                    6 => Download::Mmss,
                    _ => return Err(Sw::PARAM),
                };
                Ok(Self::Download(block, target, data))
            }
            (0xcc, []) if c.le == Some(1) => Ok(Self::Commit),
            (0xcc, []) if c.le.is_some() => Err(Sw(0x6c01)),
            _ => Err(Sw::LENGTH),
        }
    }
}

struct ProgrammingFiles<'a> {
    image: &'a InstalledProfile,
    path: &'a [u8],
    channels: &'a [Option<Channel>],
    origin: usize,
    channel: &'a Channel,
    pins: Option<&'a PinSet>,
    cla: u8,
}

#[derive(Clone, Copy)]
enum FilePart {
    Binary,
    FirstRecord(u8),
    AllRecords(u8),
}

impl<'a> ProgrammingFiles<'a> {
    fn selected(
        profile: &'a crate::CardProfile,
        channels: &'a [Option<Channel>],
        origin: usize,
        cla: u8,
        pin_sets: &'a [PinSet],
    ) -> Result<Self> {
        let channel = channels[origin].as_ref().ok_or(Sw::CONDITIONS)?;
        let adf = verified_adf(profile, channel, pin_sets)?;
        if !matches!(adf.life_cycle, 5 | 7) {
            return Err(Sw::CONDITIONS);
        }
        Ok(Self {
            image: &profile.image,
            path: &adf.path,
            channel,
            channels,
            origin,
            pins: pin_sets
                .iter()
                .find(|pins| pins.iccid == profile.wire_iccid()),
            cla,
        })
    }

    fn features(&self) -> Result<&'a [[u8; 2]]> {
        let (&count, pairs) = self.binary(0x6f36, false)?.split_first().ok_or(Sw::DATA)?;
        pairs
            .as_chunks::<2>()
            .0
            .get(..usize::from(count))
            .ok_or(Sw::DATA)
    }

    fn binary(&self, fid: u16, write: bool) -> Result<&'a [u8]> {
        self.binary_at(self.path, fid, write)
    }

    fn binary_at(&self, path: &[u8], fid: u16, write: bool) -> Result<&'a [u8]> {
        self.file_part(path, fid, FilePart::Binary, write)
    }

    fn file_part(&self, path: &[u8], fid: u16, part: FilePart, write: bool) -> Result<&'a [u8]> {
        let file = self.image.entry(path, fid).ok_or(Sw::NOT_FOUND)?;
        let (ins, p1, p2) = match (part, write) {
            (FilePart::Binary, false) => (0xb0, 0, 0),
            (FilePart::Binary, true) => (0xd6, 0, 0),
            (_, false) => (0xb2, 1, 4),
            (_, true) => (0xdc, 1, 4),
        };
        let command = Command {
            ins,
            cla: self.cla & 0x7f,
            p1,
            p2,
            data: &[],
            le: None,
            extended: false,
        };
        let check = |p1| {
            self.channel.check_file_access(
                self.image,
                path,
                file,
                self.pins,
                &Command { p1, ..command },
                if write { 2 } else { 1 },
            )
        };
        check(p1)?;
        let bytes = self.file_contents(path, file, part)?;
        if let FilePart::AllRecords(width) = part {
            let count = u8::try_from(bytes.len() / usize::from(width)).map_err(|_| Sw::DATA)?;
            if count == 255 {
                return Err(Sw::DATA);
            }
            for record in 2..=count {
                check(record)?;
            }
        }
        Ok(bytes)
    }

    fn file_contents(&self, path: &[u8], file: &InstalledFile, part: FilePart) -> Result<&'a [u8]> {
        if file.is_terminated()
            || self
                .image
                .file_tree()
                .file_in_terminated_subtree(path, file)
        {
            return Err(Sw(0x6900));
        }
        if !matches!(file.life_cycle, 5 | 7) {
            return Err(Sw(0x6984));
        }
        files::check_sharing(self.channels, self.origin, self.image, path, Some(file.fid))?;
        let bytes = self.image.content(path, file.fid).ok_or(Sw::DATA)?;
        match (part, file.descriptor.as_slice()) {
            (FilePart::Binary, [d, _]) if d & 0x3f == 1 => Ok(bytes),
            (FilePart::FirstRecord(size) | FilePart::AllRecords(size), [d, _, hi, lo])
                if d & 0x3f == 2 =>
            {
                if u16::from_be_bytes([*hi, *lo]) != u16::from(size)
                    || !bytes.len().is_multiple_of(usize::from(size))
                {
                    return Err(Sw::DATA);
                }
                if matches!(part, FilePart::FirstRecord(_)) {
                    bytes.get(..usize::from(size)).ok_or(Sw(0x6a83))
                } else {
                    Ok(bytes)
                }
            }
            _ => Err(Sw(0x6981)),
        }
    }

    fn service(&self, number: usize) -> Result<bool> {
        Ok(super::has_service(
            Some(self.binary(0x6f32, false)?),
            number,
        ))
    }

    fn operation_capabilities(&self) -> Result<Option<u8>> {
        let table = self.binary(0x6f32, false)?;
        let services = table.get(1).copied().unwrap_or_default();
        let simple = services & 0x20 != 0;
        let mobile = services & 0x40 != 0;
        if !simple && !mobile {
            return Ok(None);
        }
        let &[me] = self.binary(0x6f48, false)? else {
            return Err(Sw::DATA);
        };
        let supported =
            u8::from(simple) | (u8::from(mobile) << 1) | (u8::from(simple && mobile) << 2);
        Ok(Some(me & supported))
    }

    fn configuration(
        &self,
        block: u8,
        revision: u8,
        locked: bool,
        protected: bool,
        profile: &CardProfile,
        rsp: &mut impl CardBackend,
    ) -> Result<Vec<u8>> {
        if matches!(block, 8..=10 | 13 | 15) && !protected {
            return Err(Sw(0x6982));
        }
        if locked {
            return Ok(vec![block, 0, 10]);
        }
        if matches!(block, 14 | 15) && revision >= 3 {
            let supported = rsp.supports_csim_ehrpd_milenage();
            if block == 14 {
                return Ok(vec![14, 1, 0, u8::from(supported) << 7]);
            }
            if !supported {
                return Ok(vec![15, 0, 7]);
            }
            let Some(operator) = rsp.csim_ehrpd_operator(profile, &self.channel.aid)? else {
                return Ok(vec![15, 0, 7]);
            };
            let mut response = vec![15, 17, 0];
            response.extend_from_slice(operator.as_slice());
            return Ok(response);
        }
        if block == 8 {
            return self.pap_configuration();
        }
        if let Some(kind) = CsimPacketData::from_configuration_block(block) {
            return self.packet_secret_configuration(kind, profile, rsp);
        }
        if matches!(block, 0 | 1) {
            // C.S0065-C §§5.2.39–40 store these fields in the low bits.
            // C.S0016-D §§3.5.8.1–2 transmit the first field MSB first.
            let parameter = if block == 0 {
                let Some(capabilities) = self.operation_capabilities()? else {
                    return Ok(vec![block, 0, 7]);
                };
                capabilities.reverse_bits()
            } else {
                if !self.service(14)? && !self.service(15)? {
                    return Ok(vec![block, 0, 7]);
                }
                let &[stored] = self.binary(0x6f49, false)? else {
                    return Err(Sw::DATA);
                };
                if stored & 3 == 3 {
                    return Err(Sw::DATA);
                }
                stored << 6
            };
            return Ok(vec![block, 1, 0, parameter]);
        }
        let (service, fid) = match block {
            2 => (14, 0x6f4a),
            3 => (15, 0x6f4b),
            4 => (14, 0x6f4c),
            5 => (15, 0x6f4d),
            6 => (14, 0x6f4e),
            7 => (15, 0x6f4f),
            11 => (8, 0x6f56),
            12 => (8, 0x6f57),
            _ => return Ok(vec![block, 0, 7]),
        };
        if !self.service(service)? {
            return Ok(vec![block, 0, 7]);
        }
        let mut data = self.binary(fid, false)?;
        let (size, spare_nibble) = match (block, data) {
            // C.S0065-C §§5.2.43–44, 5.2.54. These EFs hold the
            // air-interface block preceded by its octet count. The response
            // already has a length field and three header octets.
            (4 | 5 | 12, &[size @ 1..=253, ref body @ ..]) => {
                data = body.get(..usize::from(size)).ok_or(Sw::DATA)?;
                if block == 12 && usize::from(data[0]) + 2 != data.len() {
                    return Err(Sw::DATA);
                }
                (size, block == 12)
            }
            (2, [_, _, _, _]) => (4, false),
            (3, [_, _, _, _, _]) => (5, false),
            (11, [_, _, _]) => (3, false),
            (6, [_]) => (1, true),
            (7, [status, ..]) => status_layout(block, *status),
            _ => return Err(Sw::DATA),
        };
        let mut reply = vec![block, size, 0];
        reply.extend_from_slice(data.get(..usize::from(size)).ok_or(Sw::DATA)?);
        // C.S0016-D §§3.5.8.3–4 and 3.5.8.12. Return the length fields
        // and defined algorithm bits, with all reserved bits cleared.
        let capability_bits: &[u8] = match block {
            2 => &[0xff, 0xff, 0xe0, 0],
            3 => &[0xff, 0xff, 0xc0, 0x7e, 0],
            11 => &[0xff, 0xf8, 0x80],
            _ => &[],
        };
        for (byte, mask) in reply[3..].iter_mut().zip(capability_bits) {
            *byte &= mask;
        }
        if spare_nibble {
            reply[2 + usize::from(size)] &= 0xf0;
        }
        Ok(reply)
    }

    // Protocol-level rejections are returned as OTASP result codes, file access
    // failures as APDU status words. Repeat these checks at COMMIT.
    fn validate(&self, parameter: Parameter, data: &[u8]) -> Result<u8> {
        let (path, fid) = parameter.target(self.path);
        let (block, service, cap_fid, cap_size, mismatch) = match parameter {
            Parameter::TrueImsi => {
                if self.binary(fid, true)?.len() != 10 {
                    return Err(Sw::DATA);
                }
                return Ok(nam::decode_imsi_t(data).err().unwrap_or(0));
            }
            Parameter::DirectoryNumber => {
                if self.image.entry(path, fid).is_none() {
                    return Ok(7);
                }
                self.file_part(path, fid, FilePart::FirstRecord(11), true)?;
                return Ok(nam::decode_mdn(data).err().unwrap_or(0));
            }
            Parameter::SimpleIpPap(_) => return self.validate_pap(data),
            Parameter::MmssMode => {
                if self.image.entry(path, fid).is_none() {
                    return Ok(7);
                }
                if self.binary_at(path, fid, true)?.len() != 1 {
                    return Err(Sw::DATA);
                }
                // C.S0074-B §3.1.3 uses the C.S0016-D §3.5.13.2 bit layout.
                return Ok(match data {
                    [0..=7] => 0,
                    [_] => 4,
                    _ => 2,
                });
            }
            Parameter::SimpleIpProfile | Parameter::MobileIpProfile => {
                let mobile = parameter == Parameter::MobileIpProfile;
                let (service, cap_fid, size) = if mobile {
                    (15, 0x6f4b, 5)
                } else {
                    (14, 0x6f4a, 4)
                };
                if !self.service(service)? {
                    return Ok(7);
                }
                if data.len() >= self.binary_at(path, fid, true)?.len() {
                    return Ok(2);
                }
                let caps = self.binary(cap_fid, false)?;
                if caps.len() != size {
                    return Err(Sw::DATA);
                }
                return Ok(super::ip_profile::validate(data, caps, mobile)
                    .err()
                    .unwrap_or(0));
            }
            Parameter::HrpdUserProfile => {
                if !self.service(8)? {
                    return Ok(7);
                }
                let target = self.binary_at(path, fid, true)?;
                let [length, nai @ .., algorithm] = data else {
                    return Ok(2);
                };
                if usize::from(*length) != nai.len() || data.len() >= target.len() {
                    return Ok(2);
                }
                let &[max_nai, _, supported] = self.binary(0x6f56, false)? else {
                    return Err(Sw::DATA);
                };
                if *length > max_nai {
                    return Ok(0x24);
                }
                // C.S0016-D §4.5.7.9. None and PPP CHAP are the defined
                // algorithm values. The low nibble is reserved.
                if !nai.is_ascii()
                    || !matches!(algorithm, 0 | 0x10)
                    || *algorithm == 0x10 && supported & 0x80 == 0
                {
                    return Ok(4);
                }
                return Ok(0);
            }
            Parameter::OperationMode => {
                let Some(capabilities) = self.operation_capabilities()? else {
                    return Ok(7);
                };
                if self.binary_at(path, fid, true)?.len() != 1 {
                    return Err(Sw::DATA);
                }
                let &[value] = data else { return Ok(2) };
                if value & 0x3f != 0 {
                    return Ok(4);
                }
                // The mode enum orders fallback before Mobile IP, while the
                // EF.ME3GPDOPC bitmap orders Mobile IP before fallback.
                let required = match value >> 6 {
                    0 => 1,
                    1 => 4,
                    2 => 2,
                    _ => return Ok(4),
                };
                return Ok(if capabilities & required != 0 {
                    0
                } else {
                    0x12
                });
            }
            Parameter::SimpleIpStatus => (6, 14, 0x6f4a, 4, 0x1d),
            Parameter::MobileIpStatus => (7, 15, 0x6f4b, 5, 0x1e),
        };
        if !self.service(service)? {
            return Ok(7);
        }
        let Some(&first) = data.first() else {
            return Ok(2);
        };
        let (size, spare_nibble) = status_layout(block, first);
        let target = self.binary_at(path, fid, true)?;
        if block == 6 && target.len() != 1 {
            return Err(Sw::DATA);
        }
        if data.len() != usize::from(size) || data.len() > target.len() {
            return Ok(2);
        }
        if spare_nibble && data[data.len() - 1] & 15 != 0 {
            return Ok(4);
        }
        let caps = self.binary(cap_fid, false)?;
        if caps.len() != cap_size {
            return Err(Sw::DATA);
        }
        let limit = caps[0] >> 4;
        let extra = if block == 7 { first & 15 } else { 0 };
        let indices = data[1..]
            .iter()
            .flat_map(|b| [b >> 4, b & 15])
            .take(usize::from(extra));
        if first >> 4 >= limit || indices.into_iter().any(|v| v >= limit) {
            return Ok(mismatch);
        }
        Ok(0)
    }

    // Replace a previous download only after validating the entire new block.
    fn stage(&self, staged: &mut Vec<Change>, parameter: Parameter, data: &[u8]) -> Result<u8> {
        let result = self.validate(parameter, data)?;
        if result == 0 {
            let new = Change {
                parameter,
                data: zeroize::Zeroizing::new(data.to_vec()),
            };
            if let Some(old) = staged
                .iter_mut()
                .find(|c| c.parameter.target(self.path) == parameter.target(self.path))
            {
                *old = new;
            } else {
                staged.push(new);
            }
        }
        Ok(result)
    }
}

fn status_layout(block: u8, first: u8) -> (u8, bool) {
    if block == 6 {
        (1, true)
    } else {
        let extra = first & 15;
        (1 + extra.div_ceil(2), extra % 2 == 1)
    }
}

impl Card {
    pub(crate) fn csim_programming_command(
        &mut self,
        i: usize,
        c: &Command,
        rsp: &mut impl crate::CardBackend,
    ) -> Result<Vec<u8>> {
        let request = Request::parse(c, self.transport)?;
        let profile = self
            .profiles
            .iter_mut()
            .find(|p| p.enabled_on(self.port.number))
            .ok_or(Sw::CONDITIONS)?;
        let files = ProgrammingFiles::selected(
            profile,
            self.port.channels.file_contexts(),
            i,
            c.cla,
            &self.pin_sets,
        )?;
        let ch = files.channel;
        let session = self
            .port
            .csim_programming
            .iter_mut()
            .find(|s| s.aid == ch.aid)
            .ok_or(Sw::CONDITIONS)?;
        let features = files.features()?;
        let revision = |wanted, supported: fn(u8) -> bool| {
            features
                .iter()
                .filter(|[feature, rev]| *feature == wanted && supported(*rev))
                .map(|pair| pair[1])
                .max()
                .ok_or(Sw(0x6a81))
        };
        // C.S0016-D table 3.5.1.7-1 reserves SSPR revision 2. A CSIM can
        // advertise both revisions 1 and 3 in separate EF.OTA records.
        let nam_download = revision(0, |rev| rev >= 2);
        let service_keys = revision(1, |rev| rev == 6);
        let sspr = revision(2, |rev| matches!(rev, 1 | 3..));
        let spl = revision(3, |_| true);
        let puzl = revision(5, |rev| rev == 2);
        let packet_data = revision(6, |_| true);
        let tag_revision = revision(9, |rev| rev == 1);
        let mms = revision(10, |rev| rev == 1);
        let mmss = revision(11, |rev| rev >= 1);
        let &[nam] = files.binary(EF_NAMLOCK, false)? else {
            return Err(Sw::DATA);
        };
        if (nam & 4 != 0) != session.network.is_some() {
            return Err(Sw::CONDITIONS);
        }
        if let Some(network) = &session.network {
            network.check(&files, nam)?;
        }
        let locked = nam & 1 != 0 || spl.is_ok() && session.spc.locked(&files)?;
        match request {
            Request::Secure(control) => control.execute(session, i, features, locked, profile, rsp),
            Request::KeyExchange(key) => key.execute(session, features, locked, profile, c.le, rsp),
            Request::ServiceKeys(mask) => {
                service_keys?;
                let status = session
                    .service_keys
                    .generate(profile, &session.aid, mask, rsp)?;
                Ok(vec![status])
            }
            Request::Validate(block, data) => {
                let result = match block {
                    0 | 1 if spl.is_ok() => session.spc.validate(&files, block, data)?,
                    2 => match session.network.as_mut() {
                        Some(network) => {
                            let result = network.validate(data);
                            if result == 0 && nam & 1 != 0 {
                                let path = files.path.to_vec();
                                profile
                                    .image
                                    .contents_mut(&path, EF_NAMLOCK)
                                    .expect("validated NAM lock")[0] &= !1;
                            }
                            result
                        }
                        None => 0x0e,
                    },
                    _ => 7,
                };
                if session.spc.exhausted()
                    || session
                        .network
                        .as_ref()
                        .is_some_and(NetworkSession::exhausted)
                {
                    let aid = session.aid.clone();
                    self.port.csim_programming.retain(|s| s.aid != aid);
                    self.barred_csim.push((profile.wire_iccid(), aid));
                }
                Ok(vec![block, result])
            }
            Request::Configuration(block, query) => {
                let protected = session.secure_mode.is_some();
                let mut render = || match query {
                    Query::Nam => {
                        nam_download?;
                        files.nam_configuration(block, locked)
                    }
                    Query::Packet => {
                        files.configuration(block, packet_data?, locked, protected, profile, rsp)
                    }
                    Query::Mms => {
                        mms?;
                        files.mms_configuration(block, locked)
                    }
                    Query::Zones(query) => {
                        puzl?;
                        files.query_zones(&mut session.zone_pages, query, locked)
                    }
                    Query::Roaming(offset, maximum) => {
                        let revision = sspr?;
                        if locked {
                            return Ok(vec![block, 10, 0]);
                        }
                        files.roaming(block, offset, maximum, revision)
                    }
                    Query::SystemTag(offset, maximum) => {
                        tag_revision?;
                        if locked {
                            return Ok(vec![block, 10, 0]);
                        }
                        files.system_tag(block, offset, maximum)
                    }
                    Query::Mmss(offset, maximum) => {
                        mmss?;
                        if locked {
                            return Ok(vec![block, 10, 0]);
                        }
                        files.mmss(block, offset, maximum)
                    }
                };
                if let Some(mode) = &mut session.secure_mode {
                    mode.check_feature(features)?;
                    mode.configuration(i, block, render)
                } else {
                    render()
                }
            }
            Request::Download(block, target, data) => {
                let decrypted;
                let data = if let Some(mode) = &session.secure_mode {
                    mode.check_feature(features)?;
                    decrypted = mode.download(i, block, data)?;
                    decrypted.as_slice()
                } else {
                    data
                };
                match target {
                    Download::Nam => {
                        nam_download?;
                        let result = match block {
                            0 | 2 => files.stage_radio(&mut session.radio, block, data)?,
                            1 => files.stage(
                                &mut session.staged,
                                Parameter::DirectoryNumber,
                                data,
                            )?,
                            3 => files.stage(&mut session.staged, Parameter::TrueImsi, data)?,
                            _ => 7,
                        };
                        Ok(vec![block, result])
                    }
                    Download::Mms => {
                        mms?;
                        files.download_mms(&mut session.mms, block, data)
                    }
                    Download::SystemTag => {
                        tag_revision?;
                        files.download_system_tag(&mut session.system_tag, block, data)
                    }
                    Download::Roaming => {
                        files.download_roaming(&mut session.roaming, sspr?, block, data)
                    }
                    Download::Zones => {
                        puzl?;
                        files.download_zone(&mut session.zones, block, data)
                    }
                    Download::Mmss => {
                        mmss?;
                        if block != 0 {
                            return files.download_list(&mut session.mmss_lists, block, data);
                        }
                        let result = files.stage(&mut session.staged, Parameter::MmssMode, data)?;
                        Ok(vec![block, result, 0, 0, 0])
                    }
                    Download::Packet => {
                        let revision = packet_data?;
                        if block == 13 {
                            let source = session.secure_mode.as_ref().ok_or(Sw(0x6982))?.source();
                            let result = if revision < 3 || !rsp.supports_csim_ehrpd_milenage() {
                                7
                            } else if let Ok(operator) = <&[u8; 17]>::try_from(data) {
                                if operator[16] & 0x7f != 0 {
                                    4
                                } else {
                                    session.ehrpd_operator =
                                        Some((source, zeroize::Zeroizing::new(*operator)));
                                    0
                                }
                            } else {
                                2
                            };
                            return Ok(vec![block, result]);
                        }
                        if let Some(kind) = CsimPacketData::from_download_block(block) {
                            let source = session.secure_mode.as_ref().ok_or(Sw(0x6982))?.source();
                            let result = files.stage_packet_secret(
                                &mut session.packet_updates,
                                kind,
                                source,
                                data,
                            )?;
                            return Ok(vec![block, result]);
                        }
                        let parameter = match block {
                            0 => Parameter::OperationMode,
                            1 => Parameter::SimpleIpProfile,
                            2 => Parameter::MobileIpProfile,
                            6 => Parameter::SimpleIpStatus,
                            7 => Parameter::MobileIpStatus,
                            11 => Parameter::HrpdUserProfile,
                            8 => Parameter::SimpleIpPap(
                                session.secure_mode.as_ref().ok_or(Sw(0x6982))?.source(),
                            ),
                            _ => return Ok(vec![block, 7]),
                        };
                        let result = files.stage(&mut session.staged, parameter, data)?;
                        Ok(vec![block, result])
                    }
                }
            }
            Request::Commit => {
                if locked {
                    return Ok(vec![10]);
                }
                if session.spc.has_change() {
                    spl?;
                    if !session.spc.can_commit(&files)? {
                        return Ok(vec![1]);
                    }
                }
                let roaming = session.roaming.as_ref().filter(|d| d.has_segments());
                let system_tag = session.system_tag.as_ref().filter(|d| d.has_segments());
                if !session.service_keys.is_empty() {
                    service_keys?;
                }
                if let Some((source, _)) = &session.ehrpd_operator {
                    revision(6, |rev| rev >= 3)?;
                    source.supported(features)?;
                    if !rsp.supports_csim_ehrpd_milenage() {
                        return Err(Sw(0x6a81));
                    }
                }
                for update in &session.packet_updates {
                    packet_data?;
                    update.source.supported(features)?;
                    if files.validate_packet_secret(update.kind, &update.data)? != 0 {
                        return Ok(vec![1]);
                    }
                }
                if [
                    session.staged_a_key.as_ref().map(|key| key.revision),
                    session.staged_root_key.as_ref().map(|key| key.revision),
                    session.staged_ehrpd_key.as_ref().map(|key| key.revision),
                ]
                .into_iter()
                .flatten()
                .any(|rev| !features.contains(&[1, rev]))
                {
                    return Err(Sw(0x6a81));
                }
                if !session.mmss_lists.is_empty() {
                    mmss?;
                } else if session.staged_a_key.is_none()
                    && session.staged_root_key.is_none()
                    && session.staged_ehrpd_key.is_none()
                    && session.staged.is_empty()
                    && session.packet_updates.is_empty()
                    && roaming.is_none()
                    && system_tag.is_none()
                {
                    packet_data
                        .or(sspr)
                        .or(puzl)
                        .or(mmss)
                        .or(spl)
                        .or(nam_download)
                        .or(mms)
                        .or(revision(1, |rev| matches!(rev, 2..=5 | 7 | 8)))
                        .or(service_keys)
                        .or(revision(4, |rev| rev == 1))
                        .or(tag_revision)?;
                }
                for change in &session.staged {
                    match change.parameter {
                        Parameter::DirectoryNumber | Parameter::TrueImsi => nam_download?,
                        Parameter::MmssMode => mmss?,
                        Parameter::SimpleIpPap(source) => {
                            source.supported(features)?;
                            packet_data?
                        }
                        _ => packet_data?,
                    };
                }
                // Several FIDs can link to the same physical file, including
                // across the CSIM ADF and DF.TELECOM. Check all before writing.
                let mut identities =
                    Vec::with_capacity(session.staged.len() + session.mmss_lists.len());
                let mut reserve = |parent: &[u8], fid| -> Result<bool> {
                    let id = files.image.content_id(parent, fid).ok_or(Sw::NOT_FOUND)?;
                    if identities.contains(&id) {
                        return Ok(false);
                    }
                    identities.push(id);
                    Ok(true)
                };
                if session.network.is_some() {
                    reserve(files.path, EF_NAMLOCK)?;
                    if !reserve(files.path, otapa::EF_OTAPASPC)? {
                        return Ok(vec![1]);
                    }
                }
                if session.spc.has_change()
                    && (!reserve(files.path, spc::EF_SPC)? || !reserve(files.path, spc::EF_SPCS)?)
                {
                    return Ok(vec![1]);
                }
                for change in &session.staged {
                    if files.validate(change.parameter, &change.data)? != 0 {
                        return Ok(vec![1]);
                    }
                    let (parent, fid) = change.parameter.target(files.path);
                    if !reserve(parent, fid)? {
                        return Ok(vec![1]);
                    }
                }
                let radio_writes = if let Some(radio) = &session.radio {
                    nam_download?;
                    let Some(writes) = files.radio_writes(radio)? else {
                        return Ok(vec![1]);
                    };
                    for (fid, _) in &writes {
                        if !reserve(files.path, *fid)? {
                            return Ok(vec![1]);
                        }
                    }
                    writes
                } else {
                    Vec::new()
                };
                let roaming_writes = if let Some(download) = roaming {
                    let Some(writes) = files.roaming_writes(download, sspr?)? else {
                        return Ok(vec![1]);
                    };
                    for &(fid, _) in &writes {
                        if !reserve(files.path, fid)? {
                            return Ok(vec![1]);
                        }
                    }
                    writes
                } else {
                    Vec::new()
                };
                let mut list_writes = Vec::with_capacity(session.mmss_lists.len());
                for list in &session.mmss_lists {
                    let Some((fid, bytes)) = list.write(&files)? else {
                        return Ok(vec![1]);
                    };
                    if !reserve(DF_MMSS, fid)? {
                        return Ok(vec![1]);
                    }
                    list_writes.push((fid, bytes));
                }
                let tag_write = if let Some(download) = system_tag {
                    tag_revision?;
                    let Some((fid, bytes)) = files.system_tag_write(download)? else {
                        return Ok(vec![1]);
                    };
                    if !reserve(files.path, fid)? {
                        return Ok(vec![1]);
                    }
                    Some((fid, bytes))
                } else {
                    None
                };
                let mms_write = if session.mms.is_empty() {
                    None
                } else {
                    mms?;
                    let Some(bytes) = files.mms_write(&session.mms)? else {
                        return Ok(vec![1]);
                    };
                    if !reserve(files.path, mms::EF_MMSICP)? {
                        return Ok(vec![1]);
                    }
                    Some(bytes)
                };
                let zone_write = if session.zones.is_empty() {
                    None
                } else {
                    puzl?;
                    let Some(bytes) = files.zone_write(&session.zones)? else {
                        return Ok(vec![1]);
                    };
                    if !reserve(files.path, puzl::EF_PUZL)? {
                        return Ok(vec![1]);
                    }
                    // The capacity used by the planner must remain valid when
                    // another programming target is an alias of EF.MAXPUZL.
                    if files.image.entry(files.path, puzl::EF_MAXPUZL).is_some()
                        && !reserve(files.path, puzl::EF_MAXPUZL)?
                    {
                        return Ok(vec![1]);
                    }
                    Some(bytes)
                };
                let path = files.path.to_vec();
                session.service_keys.store(profile, &session.aid, rsp)?;
                if let Some(root_key) = &session.staged_root_key {
                    rsp.store_csim_root_key(profile, &session.aid, &root_key.value)?;
                }
                if session.staged_ehrpd_key.is_some() || session.ehrpd_operator.is_some() {
                    rsp.store_csim_ehrpd(
                        &profile.wire_iccid(),
                        &session.aid,
                        session.staged_ehrpd_key.as_ref().map(|k| &*k.value),
                        session.ehrpd_operator.as_ref().map(|(_, op)| &**op),
                    )?;
                }
                if let Some(a_key) = &session.staged_a_key {
                    rsp.store_csim_a_key(&profile.wire_iccid(), &session.aid, &a_key.value)?;
                }
                if let Some(ssd) = &session.staged_ssd {
                    rsp.store_csim_ssd(&profile.wire_iccid(), &session.aid, ssd)?;
                }
                for update in &session.packet_updates {
                    rsp.store_csim_packet_update(
                        &profile.wire_iccid(),
                        &session.aid,
                        update.kind,
                        &update.data,
                    )?;
                }
                session.packet_updates.clear();
                session.staged_a_key = None;
                session.staged_root_key = None;
                session.staged_ehrpd_key = None;
                session.ehrpd_operator = None;
                session.service_keys = ServiceKeys::default();
                session.pending_ssd = None;
                session.staged_ssd = None;
                if let Some(network) = &mut session.network {
                    network.commit(&mut profile.image, &path);
                }
                if let Some(bytes) = zone_write {
                    let target = profile
                        .image
                        .contents_mut(&path, puzl::EF_PUZL)
                        .expect("validated user zone list");
                    target.copy_from_slice(&bytes);
                    session.zones = ZoneUpdates::default();
                    session.zone_pages = ZonePages::default();
                }
                if let Some(bytes) = mms_write {
                    let target = profile
                        .image
                        .contents_mut(&path, mms::EF_MMSICP)
                        .expect("validated MMS connectivity file");
                    let (data, unused) = target.split_at_mut(bytes.len());
                    data.copy_from_slice(&bytes);
                    unused.fill(0xff);
                    session.mms = MmsUpdates::default();
                }
                session.spc.commit(&mut profile.image, &path);
                if let Some((fid, bytes)) = tag_write {
                    let target = profile
                        .image
                        .contents_mut(&path, fid)
                        .expect("validated system tag file");
                    system_tag::write(target, fid, bytes);
                }
                if let Some(download) = &mut session.system_tag {
                    download.discard_segments();
                }
                for (fid, bytes) in radio_writes {
                    profile
                        .image
                        .contents_mut(&path, fid)
                        .expect("validated radio NAM file")
                        .copy_from_slice(&bytes);
                }
                session.radio = None;
                for (fid, bytes) in list_writes {
                    let file = profile
                        .image
                        .contents_mut(DF_MMSS, fid)
                        .expect("validated MMSS file");
                    let (list, unused) = file.split_at_mut(bytes.len());
                    list.copy_from_slice(bytes);
                    unused.fill(0xff);
                }
                session.mmss_lists.clear();
                for (fid, bytes) in roaming_writes {
                    profile
                        .image
                        .contents_mut(&path, fid)
                        .expect("validated roaming file")[..bytes.len()]
                        .copy_from_slice(bytes);
                }
                if let Some(download) = &mut session.roaming {
                    download.discard_segments();
                }
                for change in session.staged.drain(..) {
                    // Preflight checked every target and its length before any write.
                    let (parent, fid) = change.parameter.target(&path);
                    let target = profile
                        .image
                        .contents_mut(parent, fid)
                        .expect("validated programming file");
                    match change.parameter {
                        Parameter::TrueImsi => {
                            nam::decode_imsi_t(&change.data)
                                .expect("validated IMSI_T")
                                .program(target);
                        }
                        Parameter::DirectoryNumber => {
                            let digits = nam::decode_mdn(&change.data).expect("validated MDN");
                            target[0] = (target[0] & 0xf0) | digits[0];
                            target[1..9].copy_from_slice(&digits[1..]);
                        }
                        Parameter::OperationMode => {
                            target[0] = (target[0] & !3) | (change.data[0] >> 6);
                        }
                        Parameter::SimpleIpProfile
                        | Parameter::MobileIpProfile
                        | Parameter::HrpdUserProfile => {
                            let (length, contents) = target.split_at_mut(1);
                            length[0] = change.data.len() as u8;
                            contents[..change.data.len()].copy_from_slice(&change.data);
                        }
                        Parameter::SimpleIpPap(_) => {
                            target[0] = change.data.len() as u8;
                            let (body, unused) = target[1..].split_at_mut(change.data.len());
                            body.copy_from_slice(&change.data);
                            unused.fill(0xff);
                        }
                        Parameter::SimpleIpStatus
                        | Parameter::MobileIpStatus
                        | Parameter::MmssMode => {
                            target[..change.data.len()].copy_from_slice(&change.data);
                        }
                    }
                }
                Ok(vec![0])
            }
        }
    }
}
