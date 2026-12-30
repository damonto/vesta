//! ProfileInfo queries for the local LPA and remote Profile managers.
use super::*;

/// SGP.22 §5.7.15. Store only the supported fields, even when the request
/// repeats a tag or names objects from a later specification.
#[derive(Default)]
struct ProfileInfoTags(u32);

impl ProfileInfoTags {
    const SUPPORTED: [u16; 23] = [
        0x4f, 0x5a, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x99, 0x9b, 0xb6, 0xb7, 0xb8, 0xba, 0xbc,
        0xbd, 0x9f1f, 0x9f24, 0x9f25, 0x9f70, 0xbf20, 0xbf22, 0xbf76,
    ];

    fn mask(tag: u16) -> u32 {
        Self::SUPPORTED.binary_search(&tag).map_or(0, |i| 1 << i)
    }

    fn parse(mut bytes: &[u8]) -> Result<Self> {
        let mut tags = Self::default();
        while !bytes.is_empty() {
            if let Some(tag) = wire::read_tag(&mut bytes)? {
                tags.0 |= Self::mask(tag);
            }
        }
        Ok(tags)
    }

    fn contains(&self, tag: u16) -> bool {
        self.0 & Self::mask(tag) != 0
    }
}

impl Card {
    /// Maximum cumulative DER size of RPM command results for one package.
    pub const MAX_RPM_RESULTS: usize = 2048;

    /// Called by the RSP backend after verifying the RPM package and its session binding.
    pub fn rpm_profile_list(
        &self,
        input: &[u8],
        manager_oid: &[u8],
        ci: &[u8; 20],
    ) -> Result<Vec<u8>> {
        self.profile_list(input, Some((manager_oid, ci)))
    }

    /// Return the PCMP address only to a manager authorised by this Profile.
    pub fn rpm_contact_pcmp(
        &self,
        iccid: &[u8; 10],
        manager: &[u8],
        ci: &[u8; 20],
    ) -> core::result::Result<&str, u8> {
        let profile = self
            .profile_by_iccid(iccid)
            .filter(|p| {
                p.details.rpm_configuration.as_ref().is_some_and(|config| {
                    config.allows(rpm::RpmOperation::ContactPcmp, manager, ci, None)
                })
            })
            .ok_or(7u8)?;
        if !profile.enabled {
            return Err(2);
        }
        profile
            .details
            .lpr
            .as_ref()
            .map(LprConfiguration::pcmp_address)
            .ok_or(13)
    }

    pub(super) fn profile_list(
        &self,
        input: &[u8],
        manager: Option<(&[u8], &[u8; 20])>,
    ) -> Result<Vec<u8>> {
        let mut data = input;
        let criterion = if data.first() == Some(&0xa0) {
            let (_, c) = wire::take(&mut data)?;
            let (tag, value) = only(c)?;
            Some((tag, value))
        } else {
            None
        };
        let tags = if data.is_empty() {
            None
        } else {
            let (tag, bytes) = only(data)?;
            if tag != 0x5c {
                return Err(DATA);
            }
            Some(ProfileInfoTags::parse(bytes)?)
        };
        let invalid_criterion = criterion.is_some_and(|(tag, value)| match tag {
            0x5a => value.len() != 10,
            0x80 if manager.is_some() => wire::validate_oid(value).is_err(),
            0x4f if manager.is_none() => !(1..=16).contains(&value.len()),
            0x95 if manager.is_none() => !matches!(value, [0..=2]),
            _ => true,
        });
        if invalid_criterion || (manager.is_some() && criterion.is_none()) {
            return Ok(tlv(0x81, &[1]));
        }
        let include = |tag, default| {
            let supported = RSP_V3
                || matches!(tag, 0x4f | 0x5a | 0x90..=0x95 | 0x99 | 0xb6..=0xb8 | 0x9f70 | 0xbf22 | 0xbf76);
            supported && tags.as_ref().map_or(default, |q| q.contains(tag))
        };
        if include(0x9f70, true)
            && core::iter::once(&self.port)
                .chain(&self.other_ports)
                .any(PortSession::profile_change_pending)
        {
            return if manager.is_some() {
                Ok(tlv(0x81, &[11]))
            } else {
                Err(Sw::CONDITIONS)
            };
        }
        // §5.7.15 ICCID and ISD-P AID select at most one entry. Preserve
        // installation order for class, owner and unfiltered requests.
        let entries = match criterion {
            Some((tag @ (0x5a | 0x4f), id)) => self
                .profile_index(tag, id)
                .map_or(&[][..], |i| core::slice::from_ref(&self.profiles[i])),
            _ => self.profiles(),
        };
        // The outer BF2D length must fit the three long-form octets
        // supported by the card. GET RESPONSE can span many APDUs.
        let limit = if manager.is_some() {
            Self::MAX_RPM_RESULTS
        } else {
            0xff_ffff
        };
        let mut list = Vec::new();
        let mut fields = Vec::new();
        for entry in entries {
            if let Some((oid, ci)) = manager {
                let owner = criterion.and_then(|(tag, value)| (tag == 0x80).then_some(value));
                if !entry
                    .details
                    .rpm_configuration
                    .as_ref()
                    .is_some_and(|c| c.allows(rpm::RpmOperation::ListProfileInfo, oid, ci, owner))
                {
                    continue;
                }
            }
            if matches!(criterion, Some((0x95, [class])) if entry.class != *class) {
                continue;
            }
            fields.clear();
            for (tag, value) in [
                (0x5a, entry.wire_iccid().as_slice()),
                (0x4f, entry.isdp_aid.as_slice()),
                (0x9f70, &[u8::from(entry.enabled)][..]),
            ] {
                if include(tag, true) {
                    write_tlv(&mut fields, tag, value);
                }
            }
            for (tag, name) in [
                (
                    0x90,
                    (!entry.nickname.is_empty()).then_some(entry.nickname.as_str()),
                ),
                (0x91, entry.provider.as_deref()),
                (0x92, entry.name.as_deref()),
            ] {
                if let Some(name) = name.filter(|_| include(tag, true)) {
                    write_tlv(&mut fields, tag, name.as_bytes());
                }
            }
            if let Some(kind) = entry.details.icon_type.filter(|_| include(0x93, true)) {
                write_tlv(&mut fields, 0x93, &[kind]);
            }
            if include(0x94, true) {
                if let Some(icon) = &entry.details.icon {
                    write_tlv(&mut fields, 0x94, icon);
                }
            }
            if include(0x95, true) {
                write_tlv(&mut fields, 0x95, &[entry.class]);
            }
            if let Some(subscriptions) = entry
                .details
                .notification_configuration()
                .filter(|_| include(0xb6, false))
            {
                let mut config = Vec::new();
                for (stored_mask, address) in subscriptions {
                    // v2.5 NotificationEvent defines install, enable, disable and delete.
                    let mask = if RSP_V3 {
                        *stored_mask
                    } else {
                        *stored_mask & 0xf0
                    };
                    if mask == 0 && *stored_mask != 0 {
                        continue;
                    }
                    let mut item = if mask == 0 {
                        tlv(0x80, &[0])
                    } else {
                        tlv(0x80, &[mask.trailing_zeros() as u8, mask])
                    };
                    write_tlv(&mut item, 0x81, address.as_bytes());
                    write_tlv(&mut config, 0x30, &item);
                }
                write_tlv(&mut fields, 0xb6, &config);
            }
            if include(0xb7, false) {
                if let Some(owner) = &entry.details.owner {
                    write_tlv(&mut fields, 0xb7, owner);
                } else if let Some(owner) = policy::public_profile_owner(&entry.image) {
                    write_tlv(&mut fields, 0xb7, &owner);
                }
            }
            if include(0xb8, false) {
                if let Some(raw) = &entry.details.dp_proprietary_data {
                    fields.extend_from_slice(raw);
                }
            }
            if include(0x99, false) && entry.details.policy.mask() != 0 {
                write_tlv(&mut fields, 0x99, entry.details.policy.der_value());
            }
            if include(0xbf22, false) {
                if let Some(services) = &entry.details.vendor_services {
                    write_tlv(&mut fields, 0xbf22, services);
                }
            }
            if include(0xba, false) {
                if let Some(config) = &entry.details.rpm_configuration {
                    write_tlv(&mut fields, 0xba, config.as_bytes());
                }
            }
            if let Some(address) = entry
                .details
                .hri_server_address
                .as_ref()
                .filter(|_| include(0x9b, false))
            {
                write_tlv(&mut fields, 0x9b, address.as_bytes());
            }
            if let Some(config) = entry.details.lpr.as_ref().filter(|_| include(0xbc, false)) {
                write_tlv(&mut fields, 0xbc, config.as_bytes());
            }
            if let Some(config) = entry
                .details
                .enterprise
                .as_ref()
                .filter(|_| include(0xbd, false))
            {
                write_tlv(&mut fields, 0xbd, &config.as_bytes());
            }
            if let Some(service) = entry
                .details
                .service_description
                .filter(|_| include(0x9f1f, false))
            {
                write_tlv(&mut fields, 0x9f1f, service.der_value());
            }
            if let Some(config) = entry
                .details
                .device_change
                .as_ref()
                .filter(|_| include(0xbf20, false))
            {
                write_tlv(&mut fields, 0xbf20, config.as_bytes());
            }
            if manager.is_none() && self.mep_limit.is_some() && include(0x9f24, false) {
                if let Some(port) = entry.assigned_port() {
                    write_tlv(&mut fields, 0x9f24, &[port]);
                }
            }
            if include(0x9f25, false) {
                wire::put_der_uint(&mut fields, 0x9f25, u64::from(entry.details.size));
            }
            if manager.is_none() && include(0xbf76, false) {
                if let Some(records) = &entry.details.android_carrier_rules {
                    write_tlv(&mut fields, 0xbf76, records);
                }
            }
            write_tlv(&mut list, 0xe3, &fields);
            if list.len() > limit {
                return Err(Sw::LENGTH);
            }
        }
        let response = tlv(0xa0, &list);
        if response.len() > limit {
            return Err(Sw::LENGTH);
        }
        Ok(response)
    }
}
