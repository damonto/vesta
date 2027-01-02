//! SGP.22 §5.4.1. Validate an entire metadata update before publishing any edit.
use super::*;
use alloc::boxed::Box;

use wire::field;

/// Decode a Profile metadata UTF8String with a character limit (SGP.22 §2.4a.2).
pub fn profile_metadata_text(value: &[u8], limit: usize) -> Result<&str> {
    let s = core::str::from_utf8(value).map_err(|_| Sw::DATA)?;
    if s.chars().count() > limit {
        return Err(Sw::DATA);
    }
    Ok(s)
}

pub fn parse_subscriptions(mut list: &[u8]) -> Result<Vec<(u8, String)>> {
    let mut subscriptions = Vec::new();
    while !list.is_empty() {
        let mut entry = field(&mut list, 0x30)?;
        let mask = match field(&mut entry, 0x80)? {
            [0] => 0,
            [unused, mask] if *mask != 0 && *unused == mask.trailing_zeros() as u8 => *mask,
            _ => return Err(Sw::DATA),
        };
        if !RSP_V3 && mask & 0x0f != 0 {
            return Err(Sw::DATA);
        }
        let address = core::str::from_utf8(field(&mut entry, 0x81)?).map_err(|_| Sw::DATA)?;
        Addresses::validate_name(address)?;
        if !entry.is_empty() {
            return Err(Sw::DATA);
        }
        subscriptions.push((mask, address.into()));
    }
    Ok(subscriptions)
}

/// SGP.22 §5.5.2 limits the complete B8 object, including its tag and length.
pub fn validate_dp_proprietary_data(raw: &[u8]) -> Result<()> {
    if raw.len() > 128 {
        return Err(Sw::DATA);
    }
    let (0xb8, mut items) = wire::single(raw)? else {
        return Err(Sw::DATA);
    };
    // AUTOMATIC TAGS assigns [0] to dpOid. Also accept the universal OID
    // encoding already supported in installed profiles.
    let (0x80 | 0x06, oid) = wire::take(&mut items)? else {
        return Err(Sw::DATA);
    };
    wire::validate_oid(oid)?;
    while !items.is_empty() {
        wire::skip_der_object(&mut items)?;
    }
    Ok(())
}

/// Validated contents of BF76, returned verbatim to the local LPA by GetProfilesInfo.
#[derive(Clone, PartialEq, Eq)]
pub struct Bf76Metadata(Box<[u8]>);

impl Bf76Metadata {
    /// Accept Android carrier rules or the three fixed-width issuer fields.
    /// The issuer fields are opaque and grant no access rights.
    pub fn parse(value: &[u8]) -> Result<Self> {
        if !matches!(value, [0x80, 1, _, 0x81, 1, _, 0x82, 3, _, _, _]) {
            vesta_profile::ara::validate_carrier_records(value).map_err(|_| Sw::DATA)?;
        }
        Ok(Self(value.into()))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// The explicitly tagged open type encloses one vendor-defined TLV (§2.4a.1.8).
pub fn validate_vendor_services(mut list: &[u8]) -> Result<()> {
    while !list.is_empty() {
        let mut entry = field(&mut list, 0x30)?;
        wire::validate_oid(field(&mut entry, 0x80)?)?;
        let mut object = field(&mut entry, 0xa1)?;
        wire::skip_der_object(&mut object)?;
        if !entry.is_empty() || !object.is_empty() {
            return Err(Sw::DATA);
        }
    }
    Ok(())
}

/// Values returned in UpdateMetadataResponse (§5.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum UpdateMetadataError {
    EnterpriseConfigurationNotAllowed = 6,
    CommandError = 7,
    PprUpdateInvalidSetting = 12,
    InvalidRpmConfiguration = 14,
    DeleteNotAllowed = 15,
    InsufficientStorage = 127,
}

use UpdateMetadataError::*;

impl From<UpdateMetadataError> for Sw {
    fn from(error: UpdateMetadataError) -> Self {
        match error {
            EnterpriseConfigurationNotAllowed => Sw::CONDITIONS,
            InsufficientStorage => Sw(0x6a84),
            PprUpdateInvalidSetting | InvalidRpmConfiguration => Sw(0x6a81),
            CommandError | DeleteNotAllowed => Sw::DATA,
        }
    }
}

enum Edit {
    Provider(Option<String>),
    Name(Option<String>),
    IconType(Option<u8>),
    Icon(Option<Vec<u8>>),
    Policy(ProfilePolicyRules),
    Services(Option<Vec<u8>>),
    Subscriptions {
        recipients: Vec<(u8, String)>,
        present_when_empty: bool,
    },
    Configuration(Option<RpmConfiguration>),
    Address(Option<String>),
    Lpr(Option<LprConfiguration>),
    DeviceChange(Option<DeviceChangeConfiguration>),
    Enterprise(Option<EnterpriseConfiguration>),
}

const ORDER: &[u16] = &[
    0x91, 0x92, 0x93, 0x94, 0x99, 0xbf22, 0xb6, 0x5c, 0xba, 0x9b, 0xbc, 0xbd, 0xbf20,
];

// ES6 v2.5 has its own ordered field set and no deletion tag list.
const V2_ES6_ORDER: &[u16] = &[0x91, 0x92, 0x93, 0x94, 0x99, 0xbf22];

/// Changed metadata on one port, coalesced while CAT is busy.
#[derive(Clone, Copy, Default)]
pub(super) struct MetadataTags(u16);

impl MetadataTags {
    fn insert(&mut self, tag: u16) {
        if let Some(bit) = ORDER.iter().position(|&t| t == tag) {
            self.0 |= 1 << bit;
        }
    }
    pub(super) fn extend(&mut self, other: Self) {
        self.0 |= other.0;
    }
    pub(super) fn is_empty(self) -> bool {
        self.0 == 0
    }
    pub(super) fn encode(self) -> Vec<u8> {
        let mut bytes = Vec::new();
        for (bit, &tag) in ORDER.iter().enumerate() {
            if self.0 & (1 << bit) != 0 {
                if tag > 255 {
                    bytes.push((tag >> 8) as u8);
                }
                bytes.push(tag as u8);
            }
        }
        bytes
    }
}

pub(crate) struct MetadataAlert {
    iccid: Option<[u8; 10]>,
    tags: MetadataTags,
}

impl MetadataAlert {
    pub(super) fn refresh(self) -> Vec<u8> {
        let mut fields = self.iccid.map_or_else(Vec::new, |id| wire::tlv(0x5a, &id));
        wire::put(&mut fields, 0x5c, &self.tags.encode());
        let alert = wire::tlv(0xbf4a, &wire::tlv(0xa0, &fields));
        let mut command = vec![0x81, 3, 1, 1, 0x0a, 0x82, 2, 0x81, 0x82];
        wire::put(&mut command, 0xaf, &ISDR);
        wire::put(&mut command, 0xbb, &alert);
        wire::tlv(0xd0, &command)
    }
}

impl PortSession {
    pub(super) fn enqueue_metadata(&mut self, alert: MetadataAlert) {
        if let Some(previous) = self
            .metadata_alerts
            .iter_mut()
            .find(|a| a.iccid == alert.iccid)
        {
            previous.tags.extend(alert.tags);
        } else {
            self.metadata_alerts.push_back(alert);
        }
    }
}

impl Card {
    pub(super) fn queue_metadata_alert(&mut self, iccid: [u8; 10], tags: MetadataTags) {
        if !RSP_V3 {
            return;
        }
        let target = if self.mep_mode.dedicated_isdr() {
            if !self.port.supports_session_request() {
                return;
            }
            self.other_ports.iter().find(|p| p.number == 0)
        } else {
            Some(&self.port)
        };
        if tags.is_empty()
            || !target.is_some_and(|p| {
                !p.terminated
                    && p.lpa_capabilities & 0x10 != 0
                    && p.terminal_profile.get(34).is_some_and(|b| b & 8 != 0)
            })
        {
            return;
        }
        self.port.enqueue_metadata(MetadataAlert {
            iccid: self.mep_mode.dedicated_isdr().then_some(iccid),
            tags,
        });
    }
}

fn edits(
    mut fields: &[u8],
    allowed: Option<&[u16]>,
    owner: Option<&[u8]>,
    details: &ProfileDetails,
) -> core::result::Result<(Vec<Edit>, MetadataTags), UpdateMetadataError> {
    let mut changes = Vec::new();
    let mut deleted = Vec::new();
    // RPM authorisation is checked by its caller. Only ES6 has a v2.5 wire format.
    let legacy_es6 = !RSP_V3 && allowed.is_none();
    let mut order = if legacy_es6 { V2_ES6_ORDER } else { ORDER };
    if fields.is_empty() {
        return Err(CommandError);
    }
    while !fields.is_empty() {
        let (tag, value) = wire::take(&mut fields).map_err(|_| CommandError)?;
        let i = order.iter().position(|&t| t == tag).ok_or(CommandError)?;
        order = &order[i + 1..];
        if tag == 0x5c {
            let mut tags = value;
            while !tags.is_empty() {
                deleted.push(
                    wire::read_tag(&mut tags)
                        .map_err(|_| CommandError)?
                        .ok_or(CommandError)?,
                );
            }
        } else {
            changes.push((tag, Some(value)));
        }
    }
    if legacy_es6 {
        // Both icon fields must be omitted, both empty (delete), or both non-empty.
        let empty = |tag| {
            changes
                .iter()
                .find(|(t, _)| *t == tag)
                .and_then(|(_, value)| *value)
                .map(<[u8]>::is_empty)
        };
        if empty(0x93) != empty(0x94) {
            return Err(CommandError);
        }
    }
    if changes
        .iter()
        .map(|(t, _)| t)
        .chain(&deleted)
        .any(|tag| allowed.is_some_and(|allow| !allow.contains(tag)))
    {
        return Err(CommandError);
    }
    for tag in deleted {
        if let Some((_, value)) = changes.iter().find(|(t, _)| *t == tag) {
            if value.is_some() {
                return Err(CommandError);
            }
            continue;
        }
        if !ORDER.contains(&tag) || matches!(tag, 0x91 | 0x92 | 0x5c) {
            return Err(DeleteNotAllowed);
        }
        changes.push((tag, None));
    }
    let mut edits = Vec::new();
    let mut updated = MetadataTags::default();
    let name = |value: Option<&[u8]>, limit| match value {
        Some([]) if legacy_es6 => Ok(None),
        Some(bytes) => profile_metadata_text(bytes, limit)
            .map(|text| Some(String::from(text)))
            .map_err(|_| CommandError),
        None => Err(DeleteNotAllowed),
    };
    for (tag, value) in changes {
        // §5.4.1: deleting an absent optional object is silently ignored.
        // In particular this must not add its tag to a later ES6 REFRESH.
        if value.is_none() && !details.contains_optional_metadata(tag) {
            continue;
        }
        let edit = match tag {
            0x91 => Edit::Provider(name(value, 32)?),
            0x92 => Edit::Name(name(value, 64)?),
            0x93 => Edit::IconType(match value {
                Some([v @ 0..=1]) => Some(*v),
                Some([]) if legacy_es6 => None,
                None => None,
                _ => return Err(CommandError),
            }),
            0x94 => {
                if value.is_some_and(|v| v.len() > 1024) {
                    return Err(CommandError);
                }
                Edit::Icon(
                    value
                        .filter(|v| !legacy_es6 || !v.is_empty())
                        .map(Vec::from),
                )
            }
            0x99 => {
                let mask = match value {
                    Some([]) if legacy_es6 => 0,
                    Some(v) => ProfilePolicyRules::from_der_value(v)
                        .ok_or(CommandError)?
                        .mask(),
                    None => 0,
                };
                if mask & 0x80 != 0 {
                    return Err(PprUpdateInvalidSetting);
                }
                Edit::Policy(
                    ProfilePolicyRules::from_mask(details.policy.mask() & mask)
                        .ok_or(CommandError)?,
                )
            }
            0xbf22 => {
                if let Some(v) = value {
                    validate_vendor_services(v).map_err(|_| CommandError)?;
                }
                Edit::Services(
                    value
                        .filter(|v| !legacy_es6 || !v.is_empty())
                        .map(Vec::from),
                )
            }
            0xb6 => Edit::Subscriptions {
                recipients: value
                    .map(parse_subscriptions)
                    .transpose()
                    .map_err(|_| CommandError)?
                    .unwrap_or_default(),
                present_when_empty: value.is_some_and(<[u8]>::is_empty),
            },
            0xba => {
                let config = value
                    .map(RpmConfiguration::parse)
                    .transpose()
                    .map_err(|_| InvalidRpmConfiguration)?;
                if owner
                    .is_some_and(|owner| config.as_ref().is_some_and(|c| c.owner() != Ok(owner)))
                {
                    return Err(InvalidRpmConfiguration);
                }
                Edit::Configuration(config)
            }
            0x9b => Edit::Address(
                value
                    .map(core::str::from_utf8)
                    .transpose()
                    .map_err(|_| CommandError)?
                    .map(String::from),
            ),
            0xbf20 => Edit::DeviceChange(
                value
                    .map(DeviceChangeConfiguration::parse)
                    .transpose()
                    .map_err(|_| CommandError)?,
            ),
            0xbc => Edit::Lpr(
                value
                    .map(LprConfiguration::parse)
                    .transpose()
                    .map_err(|_| CommandError)?,
            ),
            0xbd => Edit::Enterprise(
                value
                    .map(EnterpriseConfiguration::parse)
                    .transpose()
                    .map_err(|_| EnterpriseConfigurationNotAllowed)?,
            ),
            _ => return Err(CommandError),
        };
        updated.insert(tag);
        edits.push(edit);
    }
    Ok((edits, updated))
}

impl Card {
    /// Return the updated record for persistence in the RPM result transaction.
    pub fn rpm_update_metadata(
        &mut self,
        iccid: &[u8; 10],
        manager: &[u8],
        ci: &[u8; 20],
        fields: &[u8],
    ) -> core::result::Result<&CardProfile, UpdateMetadataError> {
        let index = self.profiles.by_iccid(iccid).ok_or(CommandError)?;
        let p = &self.profiles[index];
        let (tags, owner) = p
            .details
            .rpm_configuration
            .as_ref()
            .and_then(|c| c.metadata_permissions(manager, ci))
            .ok_or(CommandError)?;
        let (edits, _) = edits(fields, Some(&tags), Some(owner), &p.details)?;
        self.apply_profile_metadata::<UpdateMetadataError>(index, edits, |_| Ok(()))?;
        Ok(&self.profiles[index])
    }

    fn apply_profile_metadata<E: From<UpdateMetadataError>>(
        &mut self,
        index: usize,
        mut edits: Vec<Edit>,
        persist: impl FnOnce(&CardProfile) -> core::result::Result<(), E>,
    ) -> core::result::Result<(), E> {
        let profile = &self.profiles[index];
        let mut size = profile.details.size;
        let mut free = self.free_nvm_bytes;
        let mut enterprise_modified = profile.details.enterprise_modified;
        let mut kind = profile.details.icon_type;
        let mut has_icon = profile.details.icon.is_some();
        for edit in &edits {
            match edit {
                Edit::IconType(value) => kind = *value,
                Edit::Icon(value) => has_icon = value.is_some(),
                Edit::Enterprise(_) => enterprise_modified = true,
                _ => (),
            }
            if let Edit::Services(value) = edit {
                let old = profile.details.vendor_services.as_ref().map_or(0, Vec::len);
                let new = value.as_ref().map_or(0, Vec::len);
                let delta =
                    i32::try_from(new as i64 - old as i64).map_err(|_| InsufficientStorage)?;
                size = profile
                    .details
                    .size
                    .checked_add_signed(delta)
                    .ok_or(InsufficientStorage)?;
                free = self
                    .free_nvm_bytes
                    .checked_sub_signed(delta)
                    .ok_or(InsufficientStorage)?;
            }
            if let Edit::Enterprise(Some(next)) = edit {
                if !self.valid_enterprise_update(index, next) {
                    return Err(EnterpriseConfigurationNotAllowed.into());
                }
            }
        }
        if kind.is_none() && has_icon {
            return Err(CommandError.into());
        }
        let profile = &mut self.profiles[index];
        profile.swap_metadata(&mut edits);
        let old_size = core::mem::replace(&mut profile.details.size, size);
        let old_modified = core::mem::replace(
            &mut profile.details.enterprise_modified,
            enterprise_modified,
        );
        if let Err(error) = persist(profile) {
            profile.swap_metadata(&mut edits);
            profile.details.size = old_size;
            profile.details.enterprise_modified = old_modified;
            return Err(error);
        }
        self.free_nvm_bytes = free;
        if enterprise_modified {
            self.profiles.update_enterprise(index);
        }
        Ok(())
    }

    pub(super) fn update_operator_metadata(
        &mut self,
        index: usize,
        fields: &[u8],
        persist: impl FnOnce(&CardProfile) -> Result<()>,
    ) -> Result<MetadataTags> {
        let p = &self.profiles[index];
        let owner = p
            .details
            .rpm_configuration
            .as_ref()
            .map(RpmConfiguration::owner)
            .transpose()?;
        let (edits, tags) = edits(fields, None, owner, &p.details)?;
        self.apply_profile_metadata(index, edits, persist)?;
        Ok(tags)
    }
}

impl CardProfile {
    // Each edit targets a distinct field. Swapping again restores its old
    // value without copying the Profile or its metadata buffers.
    fn swap_metadata(&mut self, edits: &mut [Edit]) {
        use core::mem::swap;
        for edit in edits {
            match edit {
                Edit::Enterprise(v) => swap(&mut self.details.enterprise, v),
                Edit::DeviceChange(v) => swap(&mut self.details.device_change, v),
                Edit::Lpr(v) => swap(&mut self.details.lpr, v),
                Edit::Name(v) => swap(&mut self.name, v),
                Edit::Provider(v) => swap(&mut self.provider, v),
                Edit::IconType(v) => swap(&mut self.details.icon_type, v),
                Edit::Icon(v) => swap(&mut self.details.icon, v),
                Edit::Policy(v) => swap(&mut self.details.policy, v),
                Edit::Services(v) => swap(&mut self.details.vendor_services, v),
                Edit::Subscriptions {
                    recipients,
                    present_when_empty,
                } => {
                    swap(&mut self.details.subscriptions, recipients);
                    swap(
                        &mut self.details.empty_notification_configuration,
                        present_when_empty,
                    );
                }
                Edit::Configuration(v) => swap(&mut self.details.rpm_configuration, v),
                Edit::Address(v) => swap(&mut self.details.hri_server_address, v),
            }
        }
    }
}

impl ProfileDetails {
    /// Recipients in Profile Metadata order, including an explicitly empty configuration.
    pub fn notification_configuration(&self) -> Option<&[(u8, String)]> {
        (self.empty_notification_configuration || !self.subscriptions.is_empty())
            .then_some(self.subscriptions.as_slice())
    }

    fn contains_optional_metadata(&self, tag: u16) -> bool {
        match tag {
            0x93 => self.icon_type.is_some(),
            0x94 => self.icon.is_some(),
            0x99 => self.policy.mask() != 0,
            0xbf22 => self.vendor_services.is_some(),
            0xb6 => self.notification_configuration().is_some(),
            0xba => self.rpm_configuration.is_some(),
            0x9b => self.hri_server_address.is_some(),
            0xbc => self.lpr.is_some(),
            0xbf20 => self.device_change.is_some(),
            0xbd => self.enterprise.is_some(),
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a2_metadata_alert_uses_management_port_and_identifies_profile() {
        let mut card = Card::new(crate::Eid::EXAMPLE);
        card.set_port_layout(2, lsi::MepMode::A2).unwrap();
        card.power_on();
        let mut terminal = vec![0x80, 0x10, 0, 0, 35];
        terminal.resize(40, 0);
        terminal[39] = 8; // Application Update on the ISD-R port
        assert_eq!(card.transmit(&terminal), [0x90, 0]);
        assert_eq!(
            card.transmit(&[0x80, 0xaa, 0, 0, 5, 0xa9, 3, 0x83, 1, 0x17]),
            [0x90, 0]
        );

        let poll = [0x80, 0xf2, 0, 0x0c];
        let fetch = [0x80, 0x12, 0, 0, 0];
        let mut ack = [
            0x80, 0x14, 0, 0, 12, 0x81, 3, 1, 0x79, 0, 0x82, 2, 0x82, 0x81, 0x83, 1, 0,
        ];
        let mut tags = MetadataTags::default();
        tags.insert(0x92);
        for port in [1, 2] {
            card.select_port(port).unwrap();
            terminal[39] = 0x10; // LSI COMMAND on each Profile port
            assert_eq!(card.transmit(&terminal), [0x90, 0]);
            card.queue_metadata_alert([port; 10], tags);
            if !RSP_V3 {
                assert_eq!(card.transmit(&poll), [0x90, 0]);
                return;
            }
            assert_eq!(card.transmit(&poll), [0x91, 14]);
            assert_eq!(
                card.transmit(&fetch),
                [0xd0, 12, 0x81, 3, 1, 0x79, 0, 0x82, 2, 0x81, 0x82, 0x92, 1, 0, 0x90, 0]
            );
            assert_eq!(card.transmit(&ack), [0x90, 0]);
        }
        ack[8] = 1;
        ack[9] = 0x0a;
        card.select_port(0).unwrap();
        let offered = card.transmit(&poll);
        assert_eq!(offered[0], 0x91);
        for port in [1, 2] {
            let command = card.transmit(&fetch);
            let detail = [
                vec![0xbf, 0x4a, 17, 0xa0, 15, 0x5a, 10],
                vec![port; 10],
                vec![0x5c, 1, 0x92, 0x90, 0],
            ]
            .concat();
            assert!(command.ends_with(&detail));
            assert_eq!(
                card.transmit(&ack),
                if port == 1 {
                    offered.as_slice()
                } else {
                    &[0x90, 0]
                }
            );
        }
    }

    #[test]
    fn es6_icon_update_and_deletion_follow_the_compiled_edition() {
        let details = ProfileDetails {
            icon_type: Some(1),
            icon: Some(vec![1]),
            ..Default::default()
        };
        let parse = |fields: &[u8]| edits(fields, None, None, &details);
        assert!(parse(&[0x93, 1, 0, 0x94, 1, 2]).is_ok());
        for fields in [&[0x93, 1, 0][..], &[0x94, 1, 1], &[0x93, 1, 0, 0x94, 0]] {
            assert_eq!(parse(fields).is_ok(), RSP_V3);
        }
        let empty_pair = parse(&[0x93, 0, 0x94, 0]);
        if RSP_V3 {
            assert_eq!(empty_pair.err(), Some(CommandError));
        } else {
            assert!(matches!(
                empty_pair.unwrap().0.as_slice(),
                [Edit::IconType(None), Edit::Icon(None)]
            ));
        }
        for fields in [&[0x5c, 2, 0x93, 0x94][..], &[0xb6, 0]] {
            assert_eq!(parse(fields).is_ok(), RSP_V3);
        }
    }

    #[test]
    fn es6_service_specific_metadata_validates_and_deletes_by_edition() {
        let details = ProfileDetails::default();
        let services = [0x30, 7, 0x80, 1, 42, 0xa1, 2, 4, 0];
        let request = wire::tlv(0xbf22, &services);
        let (changes, _) = edits(&request, None, None, &details).unwrap();
        assert!(matches!(changes.as_slice(), [Edit::Services(Some(value))] if value == &services));
        let malformed = wire::tlv(0xbf22, &[0x30, 3, 0x80, 1, 42]);
        assert_eq!(
            edits(&malformed, None, None, &details).err(),
            Some(CommandError)
        );
        let (changes, _) = edits(&[0xbf, 0x22, 0], None, None, &details).unwrap();
        assert!(matches!(changes.as_slice(), [Edit::Services(value)] if value.is_some() == RSP_V3));
    }

    #[test]
    fn notification_configuration_accepts_only_edition_events() {
        for (unused, mask) in [(4, 0xf0), (3, 0x18), (0, 1)] {
            let entry = [0x30, 7, 0x80, 2, unused, mask, 0x81, 1, b'a'];
            assert_eq!(parse_subscriptions(&entry).is_ok(), RSP_V3 || mask == 0xf0);
        }
    }

    #[test]
    fn update_metadata_text_uses_character_limits() {
        let details = ProfileDetails::default();
        for (tag, limit) in [(0x91, 32), (0x92, 64)] {
            let parse = |value: &[u8]| edits(&wire::tlv(tag, value), None, None, &details);
            let mut text = "🌍".repeat(limit);
            let (_, tags) = parse(text.as_bytes()).unwrap();
            assert_eq!(tags.encode(), [tag as u8]);
            text.push('a');
            assert_eq!(parse(text.as_bytes()).err(), Some(CommandError));
            assert_eq!(parse(&[0xf0]).err(), Some(CommandError));
        }
    }

    #[cfg(feature = "rsp-v3")]
    #[test]
    fn absent_deletions_are_ignored_but_explicit_updates_are_always_reported() {
        let details = ProfileDetails {
            hri_server_address: Some("hri.example".into()),
            ..Default::default()
        };
        let (_, tags) = edits(&[0x5c, 3, 0x93, 0x9b, 0xbc], None, None, &details).unwrap();
        assert_eq!(tags.encode(), [0x9b]);
        let (_, tags) = edits(&[0x5c, 1, 0x93], None, None, &details).unwrap();
        assert!(tags.is_empty());
        let (_, tags) = edits(&wire::tlv(0x9b, b"hri.example"), None, None, &details).unwrap();
        assert_eq!(tags.encode(), [0x9b]);
    }

    #[cfg(feature = "rsp-v3")]
    #[test]
    fn repeated_metadata_deletions_only_remove_present_objects_once() {
        let delete_icons = [0x5c, 3, 0x94, 0x93, 0x94];
        let details = ProfileDetails {
            icon_type: Some(1),
            icon: Some(vec![1]),
            ..Default::default()
        };
        let (changes, tags) = edits(&delete_icons, None, None, &details).unwrap();
        assert_eq!(changes.len(), 2);
        assert_eq!(tags.encode(), [0x93, 0x94]);

        let (changes, tags) = edits(&delete_icons, None, None, &ProfileDetails::default()).unwrap();
        assert!(changes.is_empty());
        assert!(tags.is_empty());

        let conflicting = [0x94, 1, 1, 0x5c, 1, 0x94];
        assert_eq!(
            edits(&conflicting, None, None, &details).err(),
            Some(CommandError)
        );
    }
}
