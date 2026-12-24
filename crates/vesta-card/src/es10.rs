use super::*;
use wire::{put as write_tlv, single as only};
const DATA: Sw = Sw::DATA;
pub(super) const CAT_BUSY: u8 = 5;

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

pub(super) fn allowed_during_refresh(segment: &[u8], block: &[u8], case3: bool) -> bool {
    let mut tag = segment.iter().chain(block);
    match (tag.next(), tag.next()) {
        (Some(0xbf), Some(0x31 | 0x32)) => true,
        (Some(0xbf), Some(0x2d | 0x34) | None) => !case3,
        _ => false,
    }
}

pub(super) fn extended_resources(count: &[u8], free_nvm: u32, free_ram: u32) -> Vec<u8> {
    let mut value = tlv(0x81, count);
    write_tlv(&mut value, 0x82, &free_nvm.to_be_bytes());
    write_tlv(&mut value, 0x83, &free_ram.to_be_bytes());
    value
}

/// SGP.22 §4.3 TRE properties. The default describes a discrete TRE.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TreInfo {
    product_reference: Option<String>,
    uses_remote_memory: bool,
}

impl TreInfo {
    /// An integrated TRE has a GlobalPlatform DLOA platform label. A discrete
    /// TRE has no integrated product reference and uses local memory.
    pub fn new(product_reference: Option<&str>, uses_remote_memory: bool) -> Result<Self> {
        match product_reference {
            Some(label) if !certification::valid_platform_label(label) => return Err(Sw::DATA),
            None if uses_remote_memory => return Err(Sw::DATA),
            _ => (),
        }
        Ok(Self {
            product_reference: product_reference.map(String::from),
            uses_remote_memory,
        })
    }

    pub fn product_reference(&self) -> Option<&str> {
        self.product_reference.as_deref()
    }

    pub fn uses_remote_memory(&self) -> bool {
        self.uses_remote_memory
    }

    fn encode(&self, data: &mut Vec<u8>) {
        // Named BIT STRINGs omit all trailing zero bits in DER.
        let bits = match (&self.product_reference, self.uses_remote_memory) {
            (None, _) => [7, 0x80],
            (Some(_), false) => [6, 0x40],
            (Some(_), true) => [5, 0x60],
        };
        write_tlv(data, 0x8d, &bits);
        if let Some(reference) = &self.product_reference {
            write_tlv(data, 0x8e, reference.as_bytes());
        }
    }
}

impl Card {
    // Device-side LPA functions are negotiated per card session (SGP.22 §3.4.2).
    pub(super) fn require_lpa(&self, tag: u16) -> Result<()> {
        let required = match tag {
            0xbf3c | 0xbf3f | 0xbf45 => 4, // ES10a, LDSd
            0xbf20..=0xbf22
            | 0xbf28
            | 0xbf2b
            | 0xbf2e
            | 0xbf30
            | 0xbf36
            | 0xbf38
            | 0xbf41
            | 0xbf43
            | 0xbf44
            | 0xbf4b
            | 0xbf4d
            | 0xbf60
            | 0xbf62 => 2, // ES10b, LPDd
            0xbf29 | 0xbf2d | 0xbf31..=0xbf34 | 0xbf3e => 1, // ES10c, LUId
            _ => return Ok(()),
        };
        if self.port.lpa_capabilities & required == 0 {
            return Err(Sw::CONDITIONS);
        }
        Ok(())
    }

    pub(super) fn es10(&mut self, segment: &[u8], rsp: &mut impl RspBackend) -> Result<Vec<u8>> {
        if matches!(
            segment,
            [0xbf, 0x36, ..] | [0xa0..=0xa3, ..] | [0x86..=0x88, ..]
        ) {
            log::trace!("ES10 download segment bytes={}", segment.len());
            self.require_lpa(0xbf36)?;
            return rsp.exchange_download(
                segment,
                &self.port.terminal_profile,
                self.free_nvm_bytes,
                self.port.lpa_capabilities,
            );
        }
        let mut remaining = segment;
        let tag = wire::read_der_tag(&mut remaining)?;
        let value = wire::take_value(&mut remaining)?;
        if !remaining.is_empty() {
            return Err(DATA);
        }
        // SGP.22 §5.7.2 assigns 6A88 to an unrecognised command tag.
        let tag = tag.ok_or(Sw::UNKNOWN)?;
        log::trace!("ES10 command tag={tag:04X} value_bytes={}", value.len());
        if !RSP_V3 && matches!(tag, 0xbf44 | 0xbf45 | 0xbf4b | 0xbf4d | 0xbf60 | 0xbf62) {
            return Err(Sw::UNKNOWN);
        }
        self.require_lpa(tag)?;
        let data = match tag {
            0xbf3e if value == [0x5c, 1, 0x5a] => tlv(0x5a, &self.eid),
            0xbf20 | 0xbf22 if value.is_empty() => self.info(tag == 0xbf22)?,
            0xbf3c if value.is_empty() => self.addresses.encode(&self.verification_ids),
            0xbf3f => self.addresses.set_default(value, &self.verification_ids)?,
            // SGP.22 §5.7.1 requires one set bit. X.680 §22.6 permits unnamed
            // bits, and DER omits trailing zero bits for a named BIT STRING.
            0xbf42 => match only(value)? {
                (0x80, [unused, prefix @ .., last])
                    if last.is_power_of_two()
                        && last.trailing_zeros() == u32::from(*unused)
                        && prefix.iter().all(|&octet| octet == 0) =>
                {
                    tlv(0x80, &[1]) // notSupported
                }
                _ => return Err(DATA),
            },
            0xbf43 if value.is_empty() => return Ok(self.rat.as_der().to_vec()),
            0xbf43 | 0xbf3c | 0xbf3e | 0xbf20 | 0xbf22 => return Err(DATA),
            0xbf2d => self.profile_list(value, None)?,
            0xbf4b => return rsp.verify_device_change(self, value),
            0xbf44 => return rsp.load_rpm_package(self, value),
            0xbf31..=0xbf33 => self.manage_profile(tag, value)?,
            0xbf34 => {
                let response = self.memory_reset(value, rsp)?;
                if response <= 1 {
                    rsp.discard_session();
                }
                tlv(0x80, &[response])
            }
            0xbf29 => self.nickname(value)?,
            _ => return rsp.exchange(segment),
        };
        Ok(tlv(tag, &data))
    }
    /// TCA 3.3.1 UICCCapability in ASN.1 bit order, without DER padding metadata.
    pub fn uicc_capabilities(&self) -> [u8; 4] {
        self.uicc_capabilities
    }

    pub fn set_uicc_capabilities(&mut self, bits: [u8; 4]) -> Result<()> {
        // Bit 9 is RFU. Bits 30 and 31 are eaka and iotminimal in TCA 3.3.1.
        if bits[1] & 0x40 != 0 {
            return Err(Sw::DATA);
        }
        self.uicc_capabilities = bits;
        Ok(())
    }

    /// Set the optional EUM-specific octets in EUICCInfo2 (SGP.22 §4.3).
    pub fn set_additional_euicc_info(&mut self, info: Option<&[u8]>) -> Result<()> {
        if info.is_some_and(|value| value.len() > 32) {
            return Err(Sw::DATA);
        }
        self.additional_euicc_info = info.map(Vec::from);
        Ok(())
    }

    /// Complete EUICCInfo2 object used in the signed AuthenticateServer response.
    pub fn info2(&self) -> Result<Vec<u8>> {
        Ok(tlv(0xbf22, &self.info(true)?))
    }

    fn info(&self, full: bool) -> Result<Vec<u8>> {
        // SGP.22 §4.3 requires a signing CI in at least one list on a v3 card.
        if self.signing_ids.is_empty() && (!crate::RSP_V3 || self.signing_ids_v3.is_empty()) {
            return Err(Sw::CONDITIONS);
        }
        // Bits 18 and 20–23 cover Info1, cancellation, metadata updates and v3 contexts.
        let device_change = if self.encrypted_device_change {
            0x18
        } else {
            0
        };
        // The compact IoT UPP needs 35 bytes for its header (including the
        // USIM PIX), 20 for PE-IoT and 7 for PE-End. A generic filesystem
        // needs FCPs for both MF and EF.ICCID. PE-MF also needs EF.DIR and
        // EF.ARR record geometry. Neither encoding is smaller.
        const MIN_INSTALLABLE_UPP: u32 = 35 + 20 + 7;
        let has_profile_capacity = self.installation_receipt_available
            && self.free_nvm_bytes >= MIN_INSTALLABLE_UPP
            && self.profiles.len() < usize::from(ISDP_SLOT_COUNT);
        let capabilities = [
            if self.push_registration { 7 } else { 0 },
            0x1f | (u8::from(self.remote_profile_management) << 5)
                | (u8::from(has_profile_capacity) << 7),
            // Bits 11 and 12 advertise Device Change and its encrypted response.
            0xe7 | device_change,
            0xef | (u8::from(self.managed_firmware.is_some()) << 4), // osUpdateSupport(19)
            0x80, // Bit 24: push service registration.
        ];
        let capabilities = &capabilities[..4 + usize::from(self.push_registration)];
        let mut data = vec![];
        if full {
            write_tlv(&mut data, 0x81, &[2, 3, 1]);
        }
        write_tlv(&mut data, 0x82, &[2, 1, 0]);
        if full {
            write_tlv(&mut data, 0x83, &self.managed_firmware.unwrap_or([0, 1, 0]));
            // SGP.22 requires zero installed applications in EUICCInfo2.
            let res = extended_resources(&[0], self.free_nvm_bytes, self.free_ram_bytes);
            write_tlv(&mut data, 0x84, &res);
            // DER named bit strings end at the last set bit (X.690 §11.2.2).
            let mut bits = self.uicc_capabilities;
            if !RSP_V3 {
                // SGP.22 v2.1 Annex H reserves bits 8/9 and ends at multipleCsimSupport(18).
                bits[1] &= 0x3f;
                bits[2] &= 0xe0;
                bits[3] = 0;
            }
            let mut value = [0; 5];
            let count = bits.iter().rposition(|&byte| byte != 0).map_or(0, |last| {
                value[0] = bits[last].trailing_zeros() as u8;
                last + 1
            });
            value[1..1 + count].copy_from_slice(&bits[..count]);
            write_tlv(&mut data, 0x85, &value[..1 + count]);
            write_tlv(&mut data, 0x87, &[2, 3, 0]);
            if crate::RSP_V3 {
                write_tlv(&mut data, 0x88, capabilities);
            } else {
                // SGP.22 v2.1 §5.7.8: additionalProfile and testProfileSupport.
                write_tlv(
                    &mut data,
                    0x88,
                    &[4, 0x10 | (u8::from(has_profile_capacity) << 7)],
                );
            }
        }
        for (tag, ids) in [(0xa9, &self.verification_ids), (0xaa, &self.signing_ids)] {
            let mut list = Vec::new();
            for id in ids {
                write_tlv(&mut list, 0x04, id);
            }
            write_tlv(&mut data, tag, &list);
        }
        if full {
            let mut forbidden = self.rat.forbidden_mask();
            if self.profiles.iter().any(|profile| profile.class == 2) {
                forbidden |= ProfilePolicyRules::PPR1;
            }
            if forbidden != 0 {
                write_tlv(
                    &mut data,
                    0x99,
                    &[forbidden.trailing_zeros() as u8, forbidden],
                );
            }
            write_tlv(&mut data, 0x04, &[0xff; 3]);
            write_tlv(&mut data, 0x0c, self.sas_accreditation_number.as_bytes());
        }
        if !crate::RSP_V3 {
            return Ok(data);
        }
        if full {
            self.certification.encode(&mut data);
            if let Some(tre) = &self.tre {
                tre.encode(&mut data);
            }
            // §4.3: one highest minor/revision per additional major version.
            write_tlv(&mut data, 0xaf, &tlv(0x04, &[3, 3, 1]));
            write_tlv(&mut data, 0x90, &[0]);
        }
        if !self.signing_ids_v3.is_empty() {
            let mut ids = Vec::new();
            for id in &self.signing_ids_v3 {
                write_tlv(&mut ids, 4, id);
            }
            write_tlv(&mut data, 0xb1, &ids);
        }
        if full {
            if let Some(info) = &self.additional_euicc_info {
                write_tlv(&mut data, 0x92, info);
            }
        } else {
            write_tlv(&mut data, 0x88, capabilities);
        }
        write_tlv(&mut data, 0x93, &[3, 1, 0]);
        Ok(data)
    }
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
            .profiles
            .iter()
            .find(|p| p.wire_iccid() == *iccid)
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

    /// Delete after authenticating the SM-DP+ DeviceChangeData (§5.7.27).
    pub fn delete_for_device_change(&mut self, iccid: &[u8; 10]) -> Result<u8> {
        let Some(index) = self.profiles.iter().position(|p| p.wire_iccid() == *iccid) else {
            return Ok(127);
        };
        Ok(match self.manage_profile_at_port(0xbf33, index, false)? {
            0 => 0,
            2 => 8,
            3 => 3,
            _ => 127,
        })
    }

    fn profile_list(&self, input: &[u8], manager: Option<(&[u8], &[u8; 20])>) -> Result<Vec<u8>> {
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
                || matches!(tag, 0x4f | 0x5a | 0x90..=0x95 | 0x99 | 0xb6..=0xb8 | 0x9f70 | 0xbf76);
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
        let mut list = Vec::new();
        for entry in &self.profiles {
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
            if criterion.is_some_and(|(t, v)| t != 0x80 && !entry.matches(t, v)) {
                continue;
            }
            let mut fields = Vec::new();
            for (tag, value) in [
                (0x5a, entry.wire_iccid().as_slice()),
                (0x4f, entry.isdp_aid.as_slice()),
                (0x9f70, &[u8::from(entry.enabled)][..]),
                (0x90, entry.nickname.as_bytes()),
                (0x91, entry.provider.as_bytes()),
                (0x92, entry.name.as_bytes()),
            ] {
                if tag == 0x90 && value.is_empty() {
                    continue;
                }
                if include(tag, true) {
                    write_tlv(&mut fields, tag, value);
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
                    // v2.1 NotificationEvent defines install, enable, disable and delete.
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
            // Bound the remote result even for an owner with many installed Profiles.
            if manager.is_some() && list.len() + fields.len() > Self::MAX_RPM_RESULTS {
                return Err(Sw::LENGTH);
            }
            write_tlv(&mut list, 0xe3, &fields);
        }
        let response = tlv(0xa0, &list);
        if manager.is_some() && response.len() > Self::MAX_RPM_RESULTS {
            return Err(Sw::LENGTH);
        }
        Ok(response)
    }
    pub(super) fn remove_profile(&mut self, index: usize) {
        let iccid = self.profiles.remove(index).wire_iccid();
        self.reconcile_ecat_endpoint();
        self.pin_sets.remove(index);
        self.barred_csim.retain(|(owner, _)| *owner != iccid);
        for port in core::iter::once(&mut self.port).chain(&mut self.other_ports) {
            port.remove_file_updates(|id| id == iccid);
            if port.prior_operational_iccid == Some(iccid) {
                port.prior_operational_iccid = None;
            }
        }
    }

    fn nickname(&mut self, mut input: &[u8]) -> Result<Vec<u8>> {
        let (t, id) = wire::take(&mut input)?;
        let (s, value) = only(input)?;
        if t != 0x5a || id.len() != 10 || s != 0x90 {
            return Err(DATA);
        }
        let nick = profile_metadata_text(value, 64)?;
        for e in &mut self.profiles {
            if e.wire_iccid() == id {
                e.nickname = nick.into();
                return Ok(tlv(0x80, &[0]));
            }
        }
        Ok(tlv(0x80, &[1]))
    }
    fn memory_reset(&mut self, input: &[u8], rsp: &mut impl RspBackend) -> Result<u8> {
        let (tag, bits) = only(input)?;
        if tag != 0x82 {
            return Err(DATA);
        }
        let supported = if RSP_V3 { 0xf8 } else { 0xe0 };
        let mask = match bits {
            [0] => 0,
            [unused, mask]
                if mask & !supported == 0
                    && *unused == mask.trailing_zeros() as u8
                    && *unused < 8 =>
            {
                *mask
            }
            _ => return Err(DATA),
        };
        if self.port.proactive_pending() {
            return Ok(CAT_BUSY);
        }
        // Deleting an enabled profile resets the whole platform. A disabled
        // profile can be removed during another port's CAT session unless
        // that port has already scheduled a switch involving the profile.
        for port in self.other_ports.iter().filter(|p| p.proactive_pending()) {
            for profile in self.profiles.iter().filter(|p| p.selected_for_reset(mask)) {
                let id = profile.wire_iccid();
                if profile.enabled
                    || port.refresh.is_some_and(|(target, _)| target == id)
                    || port.pending_rpm.is_some_and(|plan| plan.contains(&id))
                {
                    return Ok(CAT_BUSY);
                }
            }
        }
        rsp.begin_memory_reset(mask)?;
        Ok(self.apply_memory_reset(mask))
    }

    /// Finish an accepted ES10c reset, including one restored after power loss.
    /// The caller restores the command port and the validated reset-options mask.
    pub fn apply_memory_reset(&mut self, mask: u8) -> u8 {
        let restored_dp = mask & 0x20 != 0 && self.addresses.reset_default_dp();
        let before = self.profiles.len();
        let mut affected = 0u32;
        self.profiles.retain(|p| {
            let selected = p.selected_for_reset(mask);
            if selected {
                if let Some(number) = p.assigned_port() {
                    affected |= 1u32 << number;
                }
            }
            !selected
        });
        if self.profiles.len() == before {
            // SGP.22 §5.7.19 permits both codes for an address reset.
            // SGP.23-1 §§4.2.24.2.3/05 and 4.2.24.2.5/05 expect ok on change.
            return u8::from(!restored_dp);
        }
        self.reconcile_ecat_endpoint();
        let remaining: alloc::collections::BTreeSet<_> =
            self.profiles.iter().map(CardProfile::wire_iccid).collect();
        self.pin_sets.retain(|set| remaining.contains(&set.iccid));
        self.barred_csim.retain(|(id, _)| remaining.contains(id));
        let deleted = |id| !remaining.contains(&id);
        for port in core::iter::once(&mut self.port).chain(&mut self.other_ports) {
            port.remove_file_updates(deleted);
            if port.prior_operational_iccid.is_some_and(deleted) {
                port.prior_operational_iccid = None;
            }
            if port.refresh.is_some_and(|(id, _)| deleted(id)) {
                port.refresh = None;
                if !port.pairing_fetched {
                    port.fetched = false;
                }
            }
            if affected & (1u32 << port.number) == 0 {
                continue;
            }
            if let Some(prior) = port.prior_operational_iccid.take() {
                if let Some((profile, pins)) = self
                    .profiles
                    .iter_mut()
                    .zip(&mut self.pin_sets)
                    .find(|(p, _)| !p.enabled && p.wire_iccid() == prior)
                {
                    profile.enabled = true;
                    profile.details.esim_port = port.number;
                    pins.reset();
                }
            }
            port.refresh = None;
            port.fetched = false;
            port.clear_profile_session();
            for ch in port
                .channels
                .iter_mut()
                .flatten()
                .filter(|ch| ch.platform.is_none())
            {
                *ch = Channel::default();
            }
        }
        if affected != 0 {
            self.port.reset_requested = true;
            self.port.refresh_qualifier = 4;
        }
        0
    }

    pub(super) fn manage_profile(&mut self, tag: u16, mut input: &[u8]) -> Result<Vec<u8>> {
        let mut requested_port = None;
        let (selector, refresh) = if tag == 0xbf33 {
            (only(input)?, false)
        } else {
            let (p, sub) = wire::take(&mut input)?;
            let (r, flag) = wire::take(&mut input)?;
            if !input.is_empty() {
                let (0x82, [port]) = only(input)? else {
                    return Err(DATA);
                };
                if !RSP_V3 || tag != 0xbf31 || self.mep_mode != lsi::MepMode::A1 {
                    return Err(DATA);
                }
                requested_port = Some(*port);
            }
            if p != 0xa0 || r != 0x81 || !matches!(flag, [0] | [0xff]) {
                return Err(DATA);
            }
            (only(sub)?, flag == [0xff])
        };
        let (t, id) = selector;
        if !matches!((t, id.len()), (0x5a, 10) | (0x4f, 1..=16)) {
            return Err(DATA);
        }
        let index = self.profiles.iter().position(|p| p.matches(t, id));
        let command_port = self.current_port();
        let peer = index
            .and_then(|i| self.profiles[i].assigned_port())
            .filter(|&p| p != command_port && tag == 0xbf32 && !self.mep_mode.dedicated_isdr());
        // SGP.22 §§5.7.16–17 check CAT on the Target Port. A separate
        // Command Port is needed only when it must issue an LSI COMMAND.
        if tag != 0xbf33
            && (self.profile_change_pending()
                || (peer.is_none()
                    && !self.mep_mode.dedicated_isdr()
                    && self.port.system_command_pending()))
        {
            return Ok(tlv(0x80, &[CAT_BUSY]));
        }
        let Some(i) = index else {
            return Ok(tlv(0x80, &[1]));
        };
        if !RSP_V3 {
            // SGP.22 v2.1 §§5.7.16–18 operate on a single enabled profile.
            // A persisted MEP layout may require a v3 command to change it.
            if tag != 0xbf33
                && (self.mep_mode.dedicated_isdr()
                    || self
                        .profiles
                        .iter()
                        .any(|p| p.enabled && !p.enabled_on(command_port)))
            {
                return Ok(tlv(0x80, &[127]));
            }
            let code = self.manage_profile_at_port(tag, i, refresh)?;
            return Ok(tlv(0x80, &[if code <= 5 { code } else { 127 }]));
        }
        if let Some(target) = peer {
            self.select_port(target)?;
            let result = if self.port.terminal_profile.is_empty() {
                self.manage_profile_at_port(tag, i, refresh)
                    .map(|code| tlv(0x80, &[code]))
            } else {
                Ok(tlv(0x80, &[7]))
            };
            self.select_port(command_port)?;
            return result;
        }
        if self.mep_mode.dedicated_isdr() && tag != 0xbf33 {
            return self.manage_profile_from_isdr(tag, i, refresh, requested_port);
        }
        self.manage_profile_at_port(tag, i, refresh)
            .map(|code| tlv(0x80, &[code]))
    }

    fn manage_profile_from_isdr(
        &mut self,
        tag: u16,
        index: usize,
        refresh: bool,
        requested: Option<u8>,
    ) -> Result<Vec<u8>> {
        let enable = tag == 0xbf31;
        let automatic = self.mep_mode == lsi::MepMode::A2;
        if self.profiles[index].enabled == enable {
            return Ok(tlv(0x80, &[2]));
        }
        if self.mep_limit.is_none() || refresh && automatic {
            return Ok(tlv(0x80, &[7]));
        }
        let target = match (enable, automatic) {
            (false, _) => self.profiles[index].assigned_port(),
            (true, true) => self.available_profile_port(None),
            (true, false) => requested,
        };
        let Some(target) = target.filter(|n| (1..=self.highest_negotiated_port).contains(n)) else {
            return Ok(tlv(0x80, &[if enable && automatic { 10 } else { 7 }]));
        };
        let command_port_busy = self.port.system_command_pending();
        self.select_port(target)?;
        let result = if self.port.terminated {
            Ok(7)
        } else if command_port_busy && refresh && !self.port.terminal_profile.is_empty() {
            // Preserve the outstanding command until its TERMINAL RESPONSE.
            Ok(CAT_BUSY)
        } else {
            self.manage_profile_at_port(tag, index, refresh)
        };
        let pending = self.port.refresh.is_some();
        self.select_port(0)?;
        let code = result?;
        let mut reply = tlv(0x80, &[code]);
        if code == 0 {
            if pending {
                self.port.system_command = Some(cat::SystemCommand::LsiRequest(target));
            }
            if enable && automatic {
                write_tlv(&mut reply, 0x81, &[target]);
            }
        }
        Ok(reply)
    }

    pub(super) fn manage_profile_at_port(
        &mut self,
        tag: u16,
        i: usize,
        refresh: bool,
    ) -> Result<u8> {
        let iccid = self.profiles[i].wire_iccid();
        let reserved = self
            .port_states()
            .any(|p| p.pending_rpm.is_some_and(|plan| plan.contains(&iccid)))
            || self
                .other_ports
                .iter()
                .any(|port| port.refresh.is_some_and(|(id, _)| id == iccid));
        if tag != 0xbf33
            && (self.proactive_pending()
                || reserved
                || self.lsi_request_pending_for(self.port.number))
        {
            return Ok(CAT_BUSY);
        }
        if tag == 0xbf31
            && self
                .other_ports
                .iter()
                .any(|p| p.prior_operational_iccid == Some(iccid))
        {
            return Ok(4);
        }
        let enable = tag == 0xbf31;
        if (tag == 0xbf33 && self.profiles[i].enabled)
            || (tag != 0xbf33 && self.profiles[i].enabled == enable)
        {
            return Ok(2);
        }
        let target = &self.profiles[i];
        let active = crate::CardProfile::active_on(&self.profiles, self.port.number);
        if enable && active.is_none() && self.profile_limit_reached() {
            return Ok(10);
        }
        let forbidden = match tag {
            0xbf31 => active.is_some_and(|current| current.prevents_replacement_by(target)),
            0xbf32 => {
                target.class != 0 && target.details.policy.mask() & ProfilePolicyRules::PPR1 != 0
            }
            0xbf33 => target.details.policy.mask() & ProfilePolicyRules::PPR2 != 0,
            _ => return Err(DATA),
        };
        if forbidden {
            return Ok(3);
        }
        if tag != 0xbf33 && !self.enterprise_permits_switch(target, self.port.number, enable) {
            return Ok(6);
        }
        if (enable || RSP_V3 && tag == 0xbf33)
            && target.class != 0
            && active.is_some_and(|p| p.class == 0)
            && (tag == 0xbf33 || self.port.prior_operational_iccid != Some(target.wire_iccid()))
        {
            return Ok(4);
        }
        if tag == 0xbf33 {
            if reserved {
                return Ok(7);
            }
            self.remove_profile(i);
        } else {
            // MEP-A1 signals the target port's REFRESH via LSI COMMAND on port 0.
            let qualifier = self
                .port
                .terminal_refresh()
                .or((!RSP_V3).then_some(4))
                .filter(|_| {
                    !self.mep_mode.dedicated_isdr()
                        || self
                            .other_ports
                            .iter()
                            .any(|p| p.number == 0 && p.supports_session_request())
                });
            match (refresh, qualifier) {
                (true, Some(qualifier)) => {
                    self.port.refresh_qualifier = qualifier;
                    self.port.refresh = Some((target.wire_iccid(), enable));
                }
                // SGP.22 §5.7.17 permits immediate disable with refreshFlag set
                // only when CAT has not been initialised on the target port.
                (true, None) if enable || !self.port.terminal_profile.is_empty() => return Ok(7),
                _ => self.switch_profile(i, enable),
            }
        }
        Ok(0)
    }
}
impl CardProfile {
    fn selected_for_reset(&self, mask: u8) -> bool {
        let subset = match self.class {
            0 if self.details.preloaded_test => 0x10,
            0 => 0x40,
            1 => 0x08,
            _ => 0x80,
        };
        mask & subset != 0
    }

    pub(super) fn prevents_replacement_by(&self, target: &Self) -> bool {
        // SGP.22 §2.4.5.2 permits a provisioning Profile to replace a protected
        // operational Profile. Test Profiles are also exempt (§2.9.3.3.2).
        self.details.policy.mask() & ProfilePolicyRules::PPR1 != 0
            && target.class != 0
            && !(self.class == 2 && target.class == 1)
    }

    pub fn assigned_port(&self) -> Option<u8> {
        self.enabled.then_some(self.details.esim_port)
    }

    pub(crate) fn active_on(profiles: &[Self], port: u8) -> Option<&Self> {
        profiles.iter().find(|profile| profile.enabled_on(port))
    }

    pub(crate) fn enabled_on(&self, port: u8) -> bool {
        self.assigned_port() == Some(port)
    }

    pub fn wire_iccid(&self) -> [u8; 10] {
        vesta_profile::swap_iccid_nibbles(self.image.iccid)
    }
    fn matches(&self, t: u16, id: &[u8]) -> bool {
        match t {
            0x5a => self.wire_iccid() == id,
            0x4f => self.isdp_aid == id,
            0x95 => id == [self.class],
            _ => false,
        }
    }
}
