//! Receive the independently framed segments of an ES10b LoadBoundProfilePackage.
use crate::{
    bsp::Bsp,
    der::{end, header, next, take},
};
use openssl::{ec::EcKey, pkey::Private, x509::X509};
use vesta_card::{profile_metadata_text, ProfilePolicyRules, Sw};
use zeroize::Zeroizing;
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
pub enum Progress<'a> {
    More,
    Configured,
    Metadata(&'a Metadata),
    Complete([u8; 16], Box<Metadata>, Zeroizing<Vec<u8>>),
}

pub struct Metadata {
    pub enterprise: Option<vesta_card::EnterpriseConfiguration>,
    pub device_change: Option<vesta_card::DeviceChangeConfiguration>,
    pub lpr: Option<vesta_card::LprConfiguration>,
    pub rpm_configuration: Option<vesta_card::RpmConfiguration>,
    pub vendor_services: Option<Vec<u8>>,
    pub android_carrier_rules: Option<Vec<u8>>,
    pub dp_proprietary_data: Option<Vec<u8>>,
    pub hri_server_address: Option<String>,
    pub service_description: Option<vesta_card::ServiceDescription>,
    pub owner: Option<Vec<u8>>,
    pub policy: ProfilePolicyRules,
    pub iccid: [u8; 10],
    pub provider: String,
    pub name: String,
    pub class: u8,
    pub icon_type: Option<u8>,
    pub icon: Option<Vec<u8>>,
    pub subscriptions: Option<Vec<(u8, String)>>,
}

// SGP.22 §5.5.3 distinguishes a complete unknown TLV from damaged input or
// a recognised field that appears out of order. Known tags fit in two octets.
fn unexpected_metadata(mut data: &[u8]) -> Reason {
    match crate::der::skip_der_object(&mut data) {
        Ok(Some(
            0x5a
            | 0x91..=0x95
            | 0xb6
            | 0xb7
            | 0x99
            | 0xbf22
            | 0xbf23
            | 0xba
            | 0x9b
            | 0xbe
            | 0xbc
            | 0xbd
            | 0x9f1f
            | 0xbf20
            | 0x9f21
            | 0xbf76,
        ))
        | Err(_) => Reason::Input,
        Ok(_) if vesta_card::RSP_V3 => Reason::UnknownMetadata,
        Ok(_) => Reason::Input,
    }
}

fn required_metadata<'a>(data: &mut &'a [u8], tag: u8) -> InstallResult<&'a [u8]> {
    if data.first() != Some(&tag) {
        return Err(unexpected_metadata(data));
    }
    Ok(next(data, u16::from(tag))?.value)
}

impl Metadata {
    pub(crate) fn parse(raw: &[u8]) -> InstallResult<Self> {
        let mut s = raw;
        let mut f = next(&mut s, 0xbf25)?.value;
        end(s)?;
        let iccid = required_metadata(&mut f, 0x5a)?
            .try_into()
            .map_err(|_| Sw::DATA)?;
        let provider = profile_metadata_text(required_metadata(&mut f, 0x91)?, 32)?;
        let name = profile_metadata_text(required_metadata(&mut f, 0x92)?, 64)?;
        let icon_type = if f.first() == Some(&0x93) {
            match next(&mut f, 0x93)?.value {
                [kind @ 0..=1] => Some(*kind),
                _ => return Err(Reason::Input),
            }
        } else {
            None
        };
        let icon = if f.first() == Some(&0x94) {
            let bytes = next(&mut f, 0x94)?.value;
            if icon_type.is_none() || bytes.len() > 1024 {
                return Err(Reason::Input);
            }
            Some(bytes.to_vec())
        } else {
            None
        };
        let class = if f.first() == Some(&0x95) {
            let field = next(&mut f, 0x95)?;
            match field.value {
                [n @ 0..=2] => *n,
                _ => return Err(Reason::Class),
            }
        } else {
            2
        };
        let subscriptions = if f.first() == Some(&0xb6) {
            Some(vesta_card::parse_subscriptions(next(&mut f, 0xb6)?.value)?)
        } else {
            None
        };
        let owner = if f.first() == Some(&0xb7) {
            let data = next(&mut f, 0xb7)?.value;
            vesta_card::OperatorId::parse(data)?;
            Some(data.to_vec())
        } else {
            None
        };
        let policy = if f.first() == Some(&0x99) {
            let rules = ProfilePolicyRules::from_der_value(next(&mut f, 0x99)?.value)
                .ok_or(Reason::Input)?;
            if rules.mask() & (ProfilePolicyRules::PPR1 | ProfilePolicyRules::PPR2) == 0 {
                return Err(Reason::Input);
            }
            rules
        } else {
            ProfilePolicyRules::default()
        };
        if !vesta_card::RSP_V3 && !f.is_empty() && !f.starts_with(&[0xbf, 0x76]) {
            return Err(Reason::Input);
        }
        let vendor_services = if f.starts_with(&[0xbf, 0x22]) {
            let value = next(&mut f, 0xbf22)?.value;
            validate_vendor_services(value)?;
            Some(value.to_vec())
        } else {
            None
        };
        if f.starts_with(&[0xbf, 0x23]) {
            validate_vendor_services(next(&mut f, 0xbf23)?.value)?;
        }
        let rpm_configuration = if f.first() == Some(&0xba) {
            Some(vesta_card::RpmConfiguration::parse(
                next(&mut f, 0xba)?.value,
            )?)
        } else {
            None
        };
        let hri_server_address = if f.first() == Some(&0x9b) {
            Some(
                std::str::from_utf8(next(&mut f, 0x9b)?.value)
                    .map_err(|_| Reason::Input)?
                    .to_owned(),
            )
        } else {
            None
        };
        // SGP.22 §§2.4a.1.4 and 5.5.3: this message is for the LPA.
        // Validate its wire encoding and discard it before committing Metadata.
        if f.first() == Some(&0xbe) {
            let mut message = next(&mut f, 0xbe)?.value;
            if message.first() == Some(&0x80) {
                let language = std::str::from_utf8(next(&mut message, 0x80)?.value)
                    .map_err(|_| Reason::Input)?;
                oxilangtag::LanguageTag::parse(language).map_err(|_| Reason::Input)?;
            }
            std::str::from_utf8(next(&mut message, 0x81)?.value).map_err(|_| Reason::Input)?;
            end(message)?;
        }
        let lpr = if f.first() == Some(&0xbc) {
            Some(vesta_card::LprConfiguration::parse(
                next(&mut f, 0xbc)?.value,
            )?)
        } else {
            None
        };
        let enterprise = if f.first() == Some(&0xbd) {
            Some(vesta_card::EnterpriseConfiguration::parse(
                next(&mut f, 0xbd)?.value,
            )?)
        } else {
            None
        };
        let service_description = if f.starts_with(&[0x9f, 0x1f]) {
            Some(
                vesta_card::ServiceDescription::from_der_value(next(&mut f, 0x9f1f)?.value)
                    .ok_or(Reason::Input)?,
            )
        } else {
            None
        };
        let device_change = if f.starts_with(&[0xbf, 0x20]) {
            Some(vesta_card::DeviceChangeConfiguration::parse(
                next(&mut f, 0xbf20)?.value,
            )?)
        } else {
            None
        };
        if f.starts_with(&[0x9f, 0x21]) {
            // SGP.22 §5.5.3 leaves the estimate unbounded and discards it after receipt.
            crate::der::unsigned_magnitude(next(&mut f, 0x9f21)?.value)?;
        }
        let android_carrier_rules = if f.starts_with(&[0xbf, 0x76]) {
            let records = next(&mut f, 0xbf76)?.value;
            vesta_profile::ara::validate_carrier_records(records).map_err(|_| Reason::Input)?;
            Some(records.to_vec())
        } else {
            None
        };
        if !f.is_empty() {
            return Err(unexpected_metadata(f));
        }
        Ok(Self {
            iccid,
            vendor_services,
            android_carrier_rules,
            rpm_configuration,
            device_change,
            lpr,
            enterprise,
            dp_proprietary_data: None,
            policy,
            provider: provider.into(),
            name: name.into(),
            class,
            owner,
            hri_server_address,
            service_description,
            subscriptions,
            icon_type,
            icon,
        })
    }
}
// SGP.22 §5.5.2. The 128-byte limit includes the B8 tag and length.
pub(crate) fn dp_proprietary_data(raw: &[u8]) -> InstallResult<&[u8]> {
    vesta_card::validate_dp_proprietary_data(raw)?;
    Ok(raw)
}

pub(crate) use vesta_card::validate_vendor_services;

#[derive(Debug)]
enum Phase {
    Config,
    MetaHeader,
    MetaData,
    KeysOrProfile,
    ProfileHeader,
    ProfileData,
}
pub struct Download {
    pub isdp_aid: Option<[u8; 16]>,
    bsp: Bsp,
    phase: Phase,
    remaining: usize,
    inner: usize,
    dp_proprietary_data: Option<Vec<u8>>,
    metadata: Vec<u8>,
    parsed: Option<Box<Metadata>>,
    plain: Zeroizing<Vec<u8>>,
}
impl Download {
    pub fn start(
        raw: &[u8],
        tx: &[u8],
        key: &EcKey<Private>,
        otpk: &[u8],
        binding: &X509,
        eid: &[u8; 16],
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
            "BPP header transaction={tx:02X?} declared_bytes={n} initialisation_bytes={} remaining={remaining}",
            init.raw.len(),
        );
        Ok(Self {
            bsp: Bsp::start(init.value, tx, key, otpk, binding, eid)?,
            isdp_aid: None,
            phase: Phase::Config,
            remaining,
            inner: 0,
            dp_proprietary_data: None,
            metadata: vec![],
            parsed: None,
            plain: Zeroizing::default(),
        })
    }
    /// Unexpected segments are transport-level conditions (SGP.22 §5.7.6).
    pub fn command(&self, tag: u16) -> Option<u32> {
        match (&self.phase, tag) {
            (Phase::Config, 0xa0) => Some(1),
            (Phase::MetaHeader, 0xa1) | (Phase::MetaData, 0x88) => Some(2),
            (Phase::KeysOrProfile, 0xa2) => Some(4),
            (Phase::KeysOrProfile | Phase::ProfileHeader, 0xa3) | (Phase::ProfileData, 0x86) => {
                Some(5)
            }
            _ => {
                log::debug!(
                    "BPP unexpected segment phase={:?} tag={tag:04X} remaining={} block_remaining={}",
                    self.phase,
                    self.remaining,
                    self.inner,
                );
                None
            }
        }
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
    pub fn push(&mut self, raw: &[u8], free_nvm: usize) -> InstallResult<Progress<'_>> {
        log::trace!(
            "BPP segment phase={:?} wire_bytes={} package_remaining={} block_remaining={} staged_metadata={} staged_profile={} free_nvm={free_nvm}",
            self.phase,
            raw.len(),
            self.remaining,
            self.inner,
            self.metadata.len(),
            self.plain.len(),
        );
        self.remaining = self.remaining.checked_sub(raw.len()).ok_or_else(|| {
            log::debug!(
                "BPP segment exceeds package remaining={} received={}",
                self.remaining,
                raw.len()
            );
            Reason::Structure
        })?;
        let (tag, h, len) = header(raw)?;
        match (&self.phase, tag) {
            (Phase::Config, 0xa0) | (Phase::KeysOrProfile, 0xa2) => {
                let mut input = raw;
                let mut body = take(&mut input)?.value;
                end(input)?;
                let mut buf = Zeroizing::new(Vec::with_capacity(body.len()));
                while !body.is_empty() {
                    buf.extend_from_slice(
                        &self
                            .bsp
                            .open(next(&mut body, 0x87)?.raw, 0x87)
                            .map_err(segment_error)?,
                    );
                }
                if tag == 0xa0 {
                    log::debug!("BPP configureISDP plaintext={:02X?}", buf.as_slice());
                    let mut cfg = buf.as_slice();
                    let data = next(&mut cfg, 0xbf24)?.value;
                    end(cfg)?;
                    if !data.is_empty() {
                        self.dp_proprietary_data = Some(dp_proprietary_data(data)?.to_vec());
                    }
                    if self.remaining == 0 {
                        return Err(Reason::Structure);
                    }
                    self.phase = Phase::MetaHeader;
                    return Ok(Progress::Configured);
                } else {
                    self.bsp.replace(&buf)?;
                    self.phase = Phase::ProfileHeader;
                }
            }
            (Phase::MetaHeader, 0xa1) | (Phase::KeysOrProfile | Phase::ProfileHeader, 0xa3) => {
                if h != raw.len()
                    || len == 0
                    || len > self.remaining
                    || (tag == 0xa3 && len != self.remaining)
                {
                    log::debug!(
                        "BPP invalid block header tag={tag:04X} header_bytes={h} received={} declared={len} package_remaining={}",
                        raw.len(),
                        self.remaining,
                    );
                    return Err(Reason::Structure);
                }
                self.inner = len;
                self.phase = if tag == 0xa1 {
                    Phase::MetaData
                } else {
                    Phase::ProfileData
                };
                log::trace!(
                    "BPP block opened phase={:?} block_bytes={len} package_remaining={}",
                    self.phase,
                    self.remaining
                );
            }
            (Phase::MetaData, 0x88) | (Phase::ProfileData, 0x86) => {
                self.inner = self.inner.checked_sub(raw.len()).ok_or_else(|| {
                    log::debug!(
                        "BPP segment exceeds block tag={tag:04X} remaining={} received={}",
                        self.inner,
                        raw.len()
                    );
                    Reason::Structure
                })?;
                let data = self.bsp.open(raw, tag).map_err(segment_error)?;
                if tag == 0x88 {
                    // Bound the actual staging buffer separately from the on-wire BPP.
                    if self.metadata.len() + data.len() > crate::host::PROFILE_CAPACITY as usize {
                        log::debug!(
                            "BPP metadata exceeds capacity staged={} additional={} capacity={}",
                            self.metadata.len(),
                            data.len(),
                            crate::host::PROFILE_CAPACITY
                        );
                        return Err(Reason::InsufficientMemory);
                    }
                    self.metadata
                        .try_reserve(data.len())
                        .map_err(|_| Reason::InsufficientMemory)?;
                    self.metadata.extend_from_slice(&data);
                    log::trace!(
                        "BPP metadata appended bytes={} staged={} block_remaining={}",
                        data.len(),
                        self.metadata.len(),
                        self.inner
                    );
                    if self.inner == 0 {
                        let mut metadata = Metadata::parse(&self.metadata)?;
                        metadata.dp_proprietary_data = self.dp_proprietary_data.take();

                        self.phase = Phase::KeysOrProfile;
                        if self.remaining == 0 {
                            return Err(Reason::Structure);
                        }
                        // Retain only the parsed fields while receiving the profile elements.
                        self.metadata = Vec::new();
                        return Ok(Progress::Metadata(self.parsed.insert(Box::new(metadata))));
                    }
                } else {
                    if self.plain.len() + data.len() > free_nvm {
                        log::debug!(
                            "BPP profile exceeds capacity staged={} additional={} available={free_nvm}",
                            self.plain.len(),
                            data.len(),
                        );
                        return Err(Reason::InsufficientMemory);
                    }
                    self.plain
                        .try_reserve(data.len())
                        .map_err(|_| Reason::InsufficientMemory)?;
                    self.plain.extend_from_slice(&data);
                    log::trace!(
                        "BPP profile appended bytes={} staged={} block_remaining={} package_remaining={}",
                        data.len(),
                        self.plain.len(),
                        self.inner,
                        self.remaining,
                    );
                    if self.inner == 0 && self.remaining == 0 {
                        return Ok(Progress::Complete(
                            self.isdp_aid.ok_or(Reason::Structure)?,
                            self.parsed.take().ok_or(Reason::Structure)?,
                            std::mem::take(&mut self.plain),
                        ));
                    }
                }
            }
            _ => return Err(Reason::Input),
        }
        if self.remaining == 0 {
            return Err(Reason::Structure);
        }
        Ok(Progress::More)
    }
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

    fn with_optional_fields(fields: &[u8]) -> InstallResult<Metadata> {
        let mut data = wrap(0x5a, &[0x12; 10]);
        data.extend(wrap(0x91, b"provider"));
        data.extend(wrap(0x92, b"profile"));
        data.extend(fields);
        Metadata::parse(&wrap(0xbf25, &data))
    }

    #[test]
    fn android_carrier_privileges_in_store_metadata() {
        let reference = wrap(0xe1, &wrap(0xc1, &[0x42; 20]));
        let permission = wrap(0xe3, &wrap(0xdb, &1u64.to_be_bytes()));
        let record = wrap(0xe2, &[reference, permission].concat());
        let rules = wrap(0xbf76, &record);
        let metadata = with_optional_fields(&rules).unwrap();
        assert_eq!(
            metadata.android_carrier_rules.as_deref(),
            Some(record.as_slice())
        );
        assert_eq!(
            with_optional_fields(&[rules.clone(), rules].concat()).err(),
            Some(Reason::Input)
        );
        assert_eq!(
            with_optional_fields(&wrap(0xbf76, &[0xe2, 0])).err(),
            Some(Reason::Input)
        );
    }

    #[test]
    fn carrier_metadata_preserves_package_octets() {
        for size in [0, 1, 127, 128] {
            let reference = [wrap(0xc1, &[0x52; 32]), wrap(0xca, &vec![0x42; size])].concat();
            let record = wrap(
                0xe2,
                &[wrap(0xe1, &reference), wrap(0xe3, &wrap(0xdb, &[0; 8]))].concat(),
            );
            let result = with_optional_fields(&wrap(0xbf76, &record));
            if size <= 127 {
                assert_eq!(result.unwrap().android_carrier_rules, Some(record));
            } else {
                assert_eq!(result.err(), Some(Reason::Input));
            }
        }
    }

    #[test]
    fn carrier_metadata_preserves_permission_position_and_rejects_ambiguous_records() {
        let cert = wrap(0xc1, &[0x52; 20]);
        let package = wrap(0xca, b"org.example.test");
        let permission = wrap(0xe3, &wrap(0xdb, &1u64.to_be_bytes()));
        let reference = [cert, package].concat();
        let nested =
            |access: &[u8]| wrap(0xe2, &wrap(0xe1, &[reference.as_slice(), access].concat()));
        let embedded = nested(&permission);
        assert!(vesta_profile::ara::validate_records(&embedded).is_err());
        let stored = |records: &[u8]| {
            with_optional_fields(&wrap(0xbf76, records)).map(|meta| meta.android_carrier_rules)
        };
        assert_eq!(stored(&embedded), Ok(Some(embedded.clone())));
        let sibling = wrap(0xe2, &[wrap(0xe1, &reference), permission.clone()].concat());
        assert_eq!(
            stored(&[embedded.clone(), sibling].concat()),
            Err(Reason::Input)
        );
        let both = wrap(
            0xe2,
            &[
                wrap(0xe1, &[reference.clone(), permission.clone()].concat()),
                permission.clone(),
            ]
            .concat(),
        );
        assert_eq!(stored(&both), Err(Reason::Input));
        let valid = wrap(
            0xe2,
            &[wrap(0xe1, &wrap(0xc1, &[0x63; 32])), permission].concat(),
        );
        let mixed = [embedded, valid.clone()].concat();
        assert_eq!(stored(&mixed), Ok(Some(mixed.clone())));
        assert_eq!(stored(&[valid.clone(), valid].concat()), Err(Reason::Input));
        assert_eq!(
            stored(&nested(&wrap(0xe3, &wrap(0xdb, &[1])))),
            Err(Reason::Input)
        );
        assert_eq!(stored(&nested(&[])), Err(Reason::Input));
    }

    #[test]
    fn store_metadata_text_uses_character_limits() {
        let parse = |provider: &[u8], name: &[u8]| {
            let fields = [
                wrap(0x5a, &[0x12; 10]),
                wrap(0x91, provider),
                wrap(0x92, name),
            ];
            Metadata::parse(&wrap(0xbf25, &fields.concat()))
        };
        let provider = "🌍".repeat(32);
        let name = "🌍".repeat(64);
        let metadata = parse(provider.as_bytes(), name.as_bytes()).unwrap();
        assert_eq!(metadata.provider, provider);
        assert_eq!(metadata.name, name);
        assert_eq!(
            parse(format!("{provider}a").as_bytes(), b"").err(),
            Some(Reason::Input)
        );
        assert_eq!(
            parse(b"", format!("{name}a").as_bytes()).err(),
            Some(Reason::Input)
        );
        assert_eq!(parse(&[0xf0], b"").err(), Some(Reason::Input));
        assert_eq!(parse(b"", &[0xf0]).err(), Some(Reason::Input));
    }

    #[test]
    fn unknown_metadata_requires_a_complete_object() {
        let mandatory = [wrap(0x5a, &[0x12; 10]), wrap(0x91, b""), wrap(0x92, b"")];
        for unknown in [&[0x85, 0][..], &[0x9f, 0x81, 1, 1, 0x42]] {
            for index in 0..=mandatory.len() {
                let mut fields = mandatory.to_vec();
                fields.insert(index, unknown.to_vec());
                assert_eq!(
                    Metadata::parse(&wrap(0xbf25, &fields.concat())).err(),
                    Some(if vesta_card::RSP_V3 {
                        Reason::UnknownMetadata
                    } else {
                        Reason::Input
                    })
                );
            }
        }
        for damaged in [
            &[0x9f, 0x80, 1, 0][..],
            &[0x9f, 0x81],
            &[0x9f, 0x81, 1, 1],
            &[0x9f, 1, 0],
        ] {
            assert_eq!(with_optional_fields(damaged).err(), Some(Reason::Input));
        }
        assert_eq!(
            with_optional_fields(&wrap(0x91, b"duplicate")).err(),
            Some(Reason::Input)
        );
    }

    #[test]
    fn estimated_profile_size_accepts_wide_canonical_integers() {
        for size in [&[0][..], &[0, 128], &[1, 0, 0, 0, 0], &[0, 255, 0, 0, 0, 0]] {
            assert_eq!(
                with_optional_fields(&wrap(0x9f21, size)).is_ok(),
                vesta_card::RSP_V3
            );
        }
        for invalid in [&[][..], &[0xff], &[0, 0x7f]] {
            assert_eq!(
                with_optional_fields(&wrap(0x9f21, invalid)).err(),
                Some(Reason::Input)
            );
        }
    }

    #[test]
    fn notification_configuration_accepts_v3_event_bits() {
        let subscriptions = |bits: &[u8]| {
            let entry = [wrap(0x80, bits), wrap(0x81, b"notify.example")].concat();
            with_optional_fields(&wrap(0xb6, &wrap(0x30, &entry)))
        };
        for (bits, mask) in [
            (&[0][..], 0),
            (&[4, 0xf0], 0xf0),
            (&[1, 0x0e], 0x0e),
            (&[0, 0x81], 0x81),
        ] {
            if !vesta_card::RSP_V3 && mask & 0x0f != 0 {
                assert!(matches!(subscriptions(bits), Err(Reason::Input)));
                continue;
            }
            assert_eq!(
                subscriptions(bits).unwrap().subscriptions.unwrap(),
                [(mask, "notify.example".into())]
            );
        }
        for bits in [&[0, 0][..], &[8, 0], &[2, 0x0e], &[0, 0x0e]] {
            assert!(matches!(subscriptions(bits), Err(Reason::Input)));
        }
    }

    #[test]
    fn vendor_service_open_types_preserve_order_and_check_object_boundaries() {
        let entry =
            |oid: &[u8], object: &[u8]| wrap(0x30, &[wrap(0x80, oid), wrap(0xa1, object)].concat());
        let oid = [0x88, 0x37, 16];
        let mut long = vec![0xdf, 0x81, 0x22, 0x81, 0x80];
        long.extend_from_slice(&[0x7e; 128]);
        let list = [entry(&oid, &[0xc1, 2, 3, 4]), entry(&[42, 3], &long)].concat();
        for valid in [&[][..], list.as_slice()] {
            let fields = [wrap(0xbf22, valid), wrap(0xbf23, valid)].concat();
            if !vesta_card::RSP_V3 {
                assert!(matches!(with_optional_fields(&fields), Err(Reason::Input)));
                continue;
            }
            let meta = with_optional_fields(&fields).unwrap();
            assert_eq!(meta.vendor_services.as_deref(), Some(valid));
        }
        for invalid in [
            entry(&[], &[4, 0]),
            entry(&oid, &[]),
            entry(&oid, &[0xdf, 0x81]),
            entry(&oid, &[4, 0x81, 1, 0]),
            entry(&oid, &[4, 2, 0]),
            entry(&oid, &[4, 0, 4, 0]),
            wrap(0x30, &[wrap(0x80, &oid), wrap(4, &[])].concat()),
        ] {
            for tag in [0xbf22, 0xbf23] {
                assert!(matches!(
                    with_optional_fields(&wrap(tag, &invalid)),
                    Err(Reason::Input)
                ));
            }
        }
    }

    #[test]
    fn profile_classes_and_localised_provider_message() {
        assert_eq!(with_optional_fields(&[]).unwrap().class, 2);
        for class in 0..=2 {
            let mut fields = wrap(0x95, &[class]);
            if vesta_card::RSP_V3 {
                fields.extend(wrap(0xbe, &wrap(0x81, b"Hello")));
            }
            assert_eq!(with_optional_fields(&fields).unwrap().class, class);
        }
        assert!(matches!(
            with_optional_fields(&wrap(0x95, &[3])),
            Err(Reason::Class)
        ));
        let zh = [wrap(0x80, b"zh-Hant"), wrap(0x81, "你好".as_bytes())].concat();
        for language in [b"x-private".as_slice(), b"i-klingon", b"de-DE-u-co-phonebk"] {
            let fields = [wrap(0x80, language), wrap(0x81, b"hi")].concat();
            assert_eq!(
                with_optional_fields(&wrap(0xbe, &fields)).is_ok(),
                vesta_card::RSP_V3
            );
        }
        for language in [b"1".as_slice(), b"en-x", b"en-a", b"en-123456789"] {
            let fields = [wrap(0x80, language), wrap(0x81, b"hi")].concat();
            assert!(matches!(
                with_optional_fields(&wrap(0xbe, &fields)),
                Err(Reason::Input)
            ));
        }
        let message = wrap(0xbe, &zh);
        assert_eq!(with_optional_fields(&message).is_ok(), vesta_card::RSP_V3);
        assert!(with_optional_fields(&message.repeat(2)).is_err());
        for invalid in [
            vec![],
            wrap(0x80, b"fr"),
            wrap(0x81, &[0xff]),
            [wrap(0x80, b"en__GB"), wrap(0x81, b"hi")].concat(),
            [wrap(0x81, b"hi"), wrap(0x81, b"again")].concat(),
        ] {
            assert!(matches!(
                with_optional_fields(&wrap(0xbe, &invalid)),
                Err(Reason::Input)
            ));
        }
    }

    #[test]
    fn optional_profile_services_accept_only_canonical_values_in_order() {
        let absent = with_optional_fields(&[]).unwrap();
        assert_eq!(absent.service_description, None);
        assert_eq!(absent.hri_server_address, None);
        let address = "hri.example/mno-icon";
        for bits in [&[0][..], &[7, 0x80], &[6, 0x40], &[6, 0xc0]] {
            let mut fields = wrap(0x9b, address.as_bytes());
            fields.extend(wrap(0x9f1f, bits));
            if !vesta_card::RSP_V3 {
                assert!(matches!(with_optional_fields(&fields), Err(Reason::Input)));
                continue;
            }
            let meta = with_optional_fields(&fields).unwrap();
            assert_eq!(meta.hri_server_address.as_deref(), Some(address));
            assert_eq!(meta.service_description.unwrap().der_value(), bits);
        }
        for invalid in [
            vec![],
            vec![8, 0],
            vec![0, 0x80],
            vec![5, 0x20],
            vec![6, 0x41],
        ] {
            assert!(matches!(
                with_optional_fields(&wrap(0x9f1f, &invalid)),
                Err(Reason::Input)
            ));
        }
        assert!(matches!(
            with_optional_fields(&wrap(0x9b, &[0xff])),
            Err(Reason::Input)
        ));
        let service = wrap(0x9f1f, &[0]);
        for extra in [wrap(0x9b, b"late"), service.clone()] {
            assert!(with_optional_fields(&[service.clone(), extra].concat()).is_err());
        }
    }
}
