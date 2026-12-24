//! SAIP PE-SecurityDomain. Registry metadata and key lookup borrow the
//! installed PE so that a second long-lived copy of its keys is unnecessary.
mod ca_kloc;
pub use ca_kloc::{Scp11Dek, Scp11Domain};
mod load_security;
mod management_signature;
pub use load_security::{load_hash_matches, DapPublicKey};
mod parameters;
pub use parameters::{valid_dns_name, ParameterSet};
mod objects;
pub use objects::dgi_header;

use super::{required, take, unsigned, Error, InstalledProfile, Result};

/// TCA §8.6.7 CAT-TP limits in octets, for both transmission and reception.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CatTpParameters {
    pub max_sdu_size: u16,
    pub max_pdu_size: u16,
}

impl CatTpParameters {
    fn parse(mut value: &[u8]) -> Result<Self> {
        let max_sdu_size = unsigned(required(&mut value, 0x80)?)?;
        let max_pdu_size = unsigned(required(&mut value, 0x81)?)?;
        if !value.is_empty() {
            return Err(Error::Encoding);
        }
        Ok(Self {
            max_sdu_size,
            max_pdu_size,
        })
    }
}

pub struct SecurityDomain<'a> {
    pub aid: &'a [u8],
    pub package: &'a [u8],
    pub module: &'a [u8],
    /// Application Provider identifier from the Profile instance's control reference template.
    pub provider: Option<&'a [u8]>,
    pub privileges: &'a [u8],
    pub life_cycle: u8,
    /// OPEN content-management restrictions from SAIP openPersoData (GP tag D9).
    pub open_restrictions: Option<u8>,
    personalization: &'a [u8],
    pub parent: Option<&'a [u8]>,
    pub management_data: ManagementData<'a>,
    /// C9 supplied Administration Session or DNS Resolution parameters.
    parameters: &'a [u8],
    pub(super) instance_options: &'a [u8],
    keys: &'a [u8],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExtraditionContent {
    Application,
    LoadFile,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExtraditionDirection {
    Incoming,
    Outgoing,
}

fn valid_management_policy(bits: u8) -> bool {
    matches!(bits & !0x08, 0x00 | 0x20 | 0x80 | 0xa0 | 0xc0 | 0xe0 | 0xf0)
}

/// Management objects borrowed from SAIP sdPersoData, GlobalPlatform DGI 0070.
#[derive(Clone, Copy, Default)]
pub struct ManagementData<'a> {
    pub provider_id: Option<&'a [u8]>,
    pub image_number: Option<&'a [u8]>,
    pub capabilities: Option<&'a [u8]>,
    pub recognition: Option<&'a [u8]>,
    pub manager_url: Option<&'a [u8]>,
    pub administration_session: Option<&'a [u8]>,
    pub dns_resolution: Option<&'a [u8]>,
}

impl<'a> ManagementData<'a> {
    /// GP Amendment B §§3.8 and 3.11. During installation either tag denotes
    /// an initial set. Removing a field with a zero length is a STORE DATA operation.
    pub fn from_install_parameters(mut parameters: &'a [u8]) -> Result<Self> {
        let mut data = Self::default();
        while !parameters.is_empty() {
            let (tag, value) = take(&mut parameters)?;
            let Some(set) = ParameterSet::from_tag(tag) else {
                continue;
            };
            let destination = match set {
                ParameterSet::Administration => &mut data.administration_session,
                ParameterSet::Dns => &mut data.dns_resolution,
            };
            if value.is_empty() || destination.replace(value).is_some() {
                return Err(Error::Encoding);
            }
            set.validate(value)?;
        }
        Ok(data)
    }

    fn read_records(&mut self, mut records: &'a [u8]) -> Result<()> {
        while !records.is_empty() {
            let mut raw = required(&mut records, 4)?;
            let (id, body) = objects::take_dgi(&mut raw)?;
            if !raw.is_empty() {
                return Err(Error::Encoding);
            }
            if id == 0x0070 {
                self.read_objects(body)?;
            }
        }
        Ok(())
    }

    fn read_objects(&mut self, mut body: &'a [u8]) -> Result<()> {
        while !body.is_empty() {
            let (tag, value) = take(&mut body)?;
            match tag {
                0x42 => self.provider_id = Some(value),
                0x45 => self.image_number = Some(value),
                0x66 => self.recognition = Some(value),
                0x67 => self.capabilities = Some(value),
                // GP Amendment B §3.8, §3.11: zero length removes the full set.
                0x85 => self.administration_session = (!value.is_empty()).then_some(value),
                0xf4 => self.dns_resolution = (!value.is_empty()).then_some(value),
                0x5f50 => self.manager_url = Some(value),
                _ => (),
            }
        }
        Ok(())
    }
}

fn aid<'a>(data: &mut &'a [u8]) -> Result<&'a [u8]> {
    required(data, 0x4f).and_then(|v| {
        (5..=16)
            .contains(&v.len())
            .then_some(v)
            .ok_or(Error::Encoding)
    })
}

/// Transport keys borrowed from the provisioned security domain.
pub struct Scp80Key<'a> {
    pub bytes: &'a [u8],
    pub aes: bool,
    pub mac_len: usize,
}

pub struct Scp80Keyset<'a> {
    pub integrity: Scp80Key<'a>,
    pub cipher: Option<Scp80Key<'a>>,
    pub initial_counter: u64,
}

struct KeyObject<'a> {
    usage: &'a [u8],
    access: &'a [u8],
    id: u8,
    version: u8,
    counter: Option<&'a [u8]>,
    components: &'a [u8],
}

// GP Table 11-16. FF introduces the extended encoding of the same type.
fn component_type(encoded: &[u8]) -> Option<u8> {
    let kind = match encoded {
        [kind] | [0xff, kind] => *kind,
        _ => return None,
    };
    matches!(kind, 0x80 | 0x85 | 0x88 | 0x90 | 0x91 | 0xa0..=0xa8 | 0xb0..=0xb7 | 0xf0)
        .then_some(kind)
}

struct KeyComponent<'a> {
    kind: u8,
    value: &'a [u8],
    mac_len: u8,
}

impl<'a> KeyComponent<'a> {
    fn read(list: &mut &'a [u8]) -> Result<Self> {
        let mut entry = required(list, 0x30)?;
        let kind = component_type(required(&mut entry, 0x80)?).ok_or(Error::Unsupported)?;
        let value = required(&mut entry, 0x86)?;
        let mac_len = if entry.first() == Some(&0x87) {
            u8::try_from(unsigned(required(&mut entry, 0x87)?)?).map_err(|_| Error::Encoding)?
        } else {
            8
        };
        if value.is_empty() || !entry.is_empty() {
            return Err(Error::Encoding);
        }
        Ok(Self {
            kind,
            value,
            mac_len,
        })
    }

    fn single(mut list: &'a [u8]) -> Result<Self> {
        let component = Self::read(&mut list)?;
        if !list.is_empty() {
            return Err(Error::Encoding);
        }
        Ok(component)
    }
}

impl<'a> KeyObject<'a> {
    fn read(list: &mut &'a [u8]) -> Result<Self> {
        let mut record = required(list, 0x30)?;
        let usage = required(&mut record, 0x95)?;
        let access = if record.first() == Some(&0x96) {
            required(&mut record, 0x96)?
        } else {
            &[0][..]
        };
        let [id] = required(&mut record, 0x82)? else {
            return Err(Error::Encoding);
        };
        let [version] = required(&mut record, 0x83)? else {
            return Err(Error::Encoding);
        };
        let counter = (record.first() == Some(&0x85))
            .then(|| required(&mut record, 0x85))
            .transpose()?;
        let components = required(&mut record, 0x30)?;
        if !record.is_empty()
            || components.is_empty()
            || !(1..=2).contains(&usage.len())
            || access.len() != 1
        {
            return Err(Error::Encoding);
        }
        Ok(Self {
            usage,
            access,
            id: *id,
            version: *version,
            counter,
            components,
        })
    }
}

fn ram_lv<'a>(data: &mut &'a [u8]) -> Result<&'a [u8]> {
    let (len, rest) = data.split_first().ok_or(Error::Encoding)?;
    let (value, tail) = rest
        .split_at_checked(usize::from(*len))
        .ok_or(Error::Encoding)?;
    *data = tail;
    Ok(value)
}

impl<'a> SecurityDomain<'a> {
    pub(super) fn parse(pe: &'a [u8]) -> Result<Self> {
        Self::parse_profile(pe, None)
    }

    pub(super) fn parse_profile(
        mut pe: &'a [u8],
        mut position: Option<&mut super::PePosition>,
    ) -> Result<Self> {
        let mut instance = required(&mut pe, 0xa1)?;
        let package = aid(&mut instance)?;
        let module = aid(&mut instance)?;
        let instance_aid = aid(&mut instance)?;
        let parent = if instance.first() == Some(&0x4f) {
            Some(aid(&mut instance)?)
        } else {
            None
        };
        let privileges = required(&mut instance, 0x82)?;
        if !matches!(privileges.len(), 1 | 3) || privileges[0] & 0x80 == 0 {
            return Err(Error::Encoding);
        }
        let life_cycle = if instance.first() == Some(&0x83) {
            let [state] = required(&mut instance, 0x83)? else {
                return Err(Error::Encoding);
            };
            // TCA §8.7.3 assigns GP Security Domain life cycle states.
            if !matches!(state, 0x03 | 0x07 | 0x0f | 0x83 | 0x87 | 0x8b | 0x8f) {
                if let Some(position) = position {
                    position.mark(core::slice::from_ref(state));
                }
                return Err(Error::Conflict);
            }
            *state
        } else {
            7
        };
        let parameters = required(&mut instance, 0xc9)?;
        let (instance, provider) = crate::application::split_profile_provider(instance)?;
        let mut list = |input: &mut &'a [u8], tag| -> Result<&'a [u8]> {
            let start = *input;
            let entries = required(input, tag)?;
            if entries.is_empty() {
                if let Some(position) = position.as_deref_mut() {
                    position.mark(start);
                }
                return Err(Error::Encoding);
            }
            Ok(entries)
        };
        let keys = if pe.first() == Some(&0xa2) {
            list(&mut pe, 0xa2)?
        } else {
            &[]
        };
        let mut management_data = ManagementData::from_install_parameters(parameters)?;
        if pe.first() == Some(&0xa3) {
            management_data.read_records(list(&mut pe, 0xa3)?)?;
        }
        let mut open_restrictions = None;
        let personalization = pe;
        while !pe.is_empty() {
            let start = pe;
            let (tag, mut value) = take(&mut pe)?;
            if matches!(tag, 0xa2 | 0xa3) {
                if let Some(position) = position.as_deref_mut() {
                    position.mark(start);
                }
                return Err(Error::Encoding);
            }
            if tag == 0xa4 {
                if open_restrictions.is_some() {
                    return Err(Error::Encoding);
                }
                let mut restriction = None;
                while !value.is_empty() {
                    let (parameter, data) = take(&mut value)?;
                    if parameter == 0xd9 {
                        let [bits] = data else {
                            return Err(Error::Encoding);
                        };
                        if bits & 0x80 != 0 || restriction.replace(*bits).is_some() {
                            return Err(Error::Encoding);
                        }
                    }
                }
                open_restrictions = Some(restriction.unwrap_or(0));
            }
        }
        Ok(Self {
            aid: instance_aid,
            provider,
            package,
            module,
            privileges,
            life_cycle,
            open_restrictions,
            personalization,
            parent,
            management_data,
            parameters,
            instance_options: instance,
            keys,
        })
    }

    pub(super) fn profile_process_data(&self, issuer: bool) -> Result<Option<alloc::vec::Vec<u8>>> {
        let mut options = self.instance_options;
        while !options.is_empty() {
            let (tag, value) = take(&mut options)?;
            if tag == 0x30 {
                if !options.is_empty() {
                    return Err(Error::Encoding);
                }
                return objects::process_data_objects(value, issuer, self).map(Some);
            }
        }
        Ok(None)
    }

    /// GP UICC Configuration §4.3.2, tables 4-2 and 4-3. The caller must
    /// establish that the requesting parent has Authorized Management.
    pub fn accepts_extradition_from_parent(
        &self,
        content: ExtraditionContent,
        parent_is_issuer: bool,
    ) -> Result<bool> {
        let policy = self.extradition_policy(ExtraditionDirection::Incoming, content)?;
        Ok(policy & 0x80 != 0 || (parent_is_issuer && policy & 0x20 != 0))
    }

    /// UICC Configuration §4.3.2. C9 tag 83 is one shared deletion policy.
    fn deletion_policy(&self) -> Result<u8> {
        let mut fields = self.parameters;
        let mut policy = None;
        while !fields.is_empty() {
            let (tag, value) = take(&mut fields)?;
            if tag == 0x83 {
                let [bits] = value else {
                    return Err(Error::Encoding);
                };
                if !valid_management_policy(*bits) || policy.replace(*bits).is_some() {
                    return Err(Error::Encoding);
                }
            }
        }
        Ok(policy.unwrap_or(0))
    }

    fn extradition_policy(
        &self,
        direction: ExtraditionDirection,
        content: ExtraditionContent,
    ) -> Result<u8> {
        let mut fields = self.parameters;
        let mut incoming = None;
        let mut outgoing = None;
        while !fields.is_empty() {
            let (tag, value) = take(&mut fields)?;
            let slot = match tag {
                0x82 => &mut incoming,
                0x87 => &mut outgoing,
                _ => continue,
            };
            let policies = match value {
                [shared] => [*shared; 2],
                [app, file] => [*app, *file],
                _ => return Err(Error::Encoding),
            };
            // b4 adds a separate Delegated Management rule. b1-b3 are RFU.
            if policies.iter().any(|bits| !valid_management_policy(*bits))
                || slot.replace(policies).is_some()
            {
                return Err(Error::Encoding);
            }
        }
        let policies = match direction {
            ExtraditionDirection::Incoming => incoming,
            ExtraditionDirection::Outgoing => outgoing,
        }
        .unwrap_or_default();
        Ok(policies[match content {
            ExtraditionContent::Application => 0,
            ExtraditionContent::LoadFile => 1,
        }])
    }

    /// TCA §8.6.5 and ETSI TS 102 226 §8.2.1.3.2. An explicit TAR list
    /// takes precedence over bytes 13–15 of the Security Domain AID.
    pub(super) fn ram_parameters(&self) -> Result<(&'a [u8], &'a [[u8; 3]])> {
        let mut options = self.instance_options;
        let mut policy = None;
        let mut has_uicc = false;
        let mut has_sim = false;
        while !options.is_empty() {
            let (tag, mut fields) = take(&mut options)?;
            if !matches!(tag, 0xea | 0xef) {
                continue;
            }
            has_uicc |= tag == 0xea;
            while !fields.is_empty() {
                let (field, mut value) = take(&mut fields)?;
                match (tag, field) {
                    (0xef, 0xca) => {
                        has_sim = true;
                        ram_lv(&mut value)?; // Legacy SIM access domain.
                    }
                    (0xea, 0x80) => (),
                    _ => continue,
                }
                let [_, _, _, menus, rest @ ..] = value else {
                    return Err(Error::Encoding);
                };
                let mut rest = rest
                    .get(2 * usize::from(*menus) + 1..)
                    .ok_or(Error::Encoding)?;
                let minimum = ram_lv(&mut rest)?;
                let addresses = ram_lv(&mut rest)?;
                if addresses.len() % 3 != 0
                    || (tag == 0xea && rest.is_empty())
                    || policy.replace((minimum, addresses)).is_some()
                {
                    return Err(Error::Encoding);
                }
            }
        }
        if has_uicc && has_sim {
            return Err(Error::Encoding);
        }
        let (minimum, addresses) = policy.unwrap_or((&[], &[]));
        let addresses = if addresses.is_empty() {
            self.aid.get(12..15).unwrap_or_default()
        } else {
            addresses
        };
        Ok((minimum, addresses.as_chunks::<3>().0))
    }

    /// Ordinary MF file grant provisioned in the SD's UICC access parameters.
    /// An administrative grant alone does not authorize READ RECORD.
    pub fn ram_mf_access(&self) -> Result<crate::access::FileAccessDomain> {
        let mut options = self.instance_options;
        let mut grant = None;
        while !options.is_empty() {
            let (tag, mut fields) = take(&mut options)?;
            if tag != 0xea {
                continue;
            }
            while !fields.is_empty() {
                let (tag, value) = take(&mut fields)?;
                if tag == 0x81 && grant.replace(value).is_some() {
                    return Err(Error::Encoding);
                }
            }
        }
        grant.map_or(Ok(Default::default()), |value| {
            crate::application::provisioned_mf_access(value, self.aid)
        })
    }

    pub fn ram_minimum(&self, tar: [u8; 3]) -> Result<Option<u8>> {
        let (minimum, addresses) = self.ram_parameters()?;
        if !addresses.contains(&tar) {
            return Ok(None);
        }
        // §8.0 requires at least CC or DS even without a stronger installed MSL.
        match minimum {
            [] => Ok(Some(2)),
            [1, spi] if spi & 0xe0 == 0 => Ok(Some((spi & !3) | (spi & 3).max(2))),
            _ => Err(Error::Unsupported),
        }
    }

    pub(super) fn implicit_parameter(&self) -> Result<Option<u8>> {
        let mut options = self.instance_options;
        if options.first() != Some(&0xef) {
            return Ok(None);
        }
        let mut system = required(&mut options, 0xef)?;
        let mut parameter = None;
        while !system.is_empty() {
            let (tag, data) = take(&mut system)?;
            if tag == 0xcf {
                let [raw] = data else {
                    return Err(Error::Encoding);
                };
                if parameter.replace(*raw).is_some() {
                    return Err(Error::Encoding);
                }
            }
        }
        Ok(parameter)
    }

    pub(super) fn cat_tp_parameters(&self) -> Result<Option<CatTpParameters>> {
        let mut fields = self.personalization;
        let mut parameters = None;
        while !fields.is_empty() {
            let (tag, value) = take(&mut fields)?;
            match tag {
                0xa5 if parameters.is_none() => parameters = Some(CatTpParameters::parse(value)?),
                0x85 | 0xa5 => return Err(Error::Encoding),
                0xa1..=0xa4 if parameters.is_some() => return Err(Error::Encoding),
                _ => (),
            }
        }
        Ok(parameters)
    }

    pub(super) fn has_card_reset_privilege(&self) -> bool {
        self.privileges[0] & 0x04 != 0
    }

    /// GP §6.6.2 forbids assigning issuer authorization and delegated management
    /// to the same Security Domain.
    pub fn conflicting_management_privileges(&self) -> bool {
        self.privileges[0] & 0x20 != 0
            && (self.privileges.get(1).is_some_and(|b| b & 0x60 != 0)
                || self.privileges.get(2).is_some_and(|b| b & 0x80 != 0))
    }

    /// Check new key objects at admission, before publishing the domain.
    pub(super) fn validate_keys(&self, position: &mut super::PePosition) -> Result<()> {
        let mut keys = self.keys;
        let mut slots = alloc::collections::BTreeSet::new();
        while !keys.is_empty() {
            position.mark(keys);
            let key = KeyObject::read(&mut keys)?;
            if !slots.insert((key.version, key.id)) {
                return Err(Error::Conflict);
            }
            let mut components = key.components;
            let mut seen = [0u8; 32];
            while !components.is_empty() {
                let mut component = position.required(&mut components, 0x30)?;
                let encoded = position.required(&mut component, 0x80)?;
                let kind = component_type(encoded).ok_or_else(|| {
                    position.mark(encoded);
                    Error::UnsupportedKey
                })?;
                let slot = &mut seen[usize::from(kind / 8)];
                let mask = 1 << (kind % 8);
                if *slot & mask != 0 {
                    position.mark(encoded);
                    return Err(Error::Conflict);
                }
                *slot |= mask;
                let value = position.required(&mut component, 0x86)?;
                if value.is_empty() {
                    position.mark(value);
                    return Err(Error::Encoding);
                }
                if kind == 0x88 && !matches!(value.len(), 16 | 24 | 32) {
                    position.mark(value);
                    return Err(Error::UnsupportedKey);
                }
                if component.first() == Some(&0x87) {
                    let encoded = position.required(&mut component, 0x87)?;
                    position.mark(encoded);
                    let len = u8::try_from(unsigned(encoded)?).map_err(|_| Error::Encoding)?;
                    if (1..=15).contains(&key.version)
                        && key.id == 2
                        && kind == 0x88
                        && !matches!(len, 4 | 8)
                    {
                        return Err(Error::UnsupportedKey);
                    }
                }
                if !component.is_empty() {
                    position.mark(component);
                    return Err(Error::Encoding);
                }
            }
        }
        Ok(())
    }

    /// True even when the key objects are for an unrelated secure channel.
    pub fn has_provisioned_keys(&self) -> bool {
        !self.keys.is_empty()
    }

    /// Includes incomplete key sets, which still reserve their version number.
    pub fn has_key_version(&self, version: u8) -> Result<bool> {
        let mut list = self.keys;
        while !list.is_empty() {
            if KeyObject::read(&mut list)?.version == version {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// GP §11.3.3.1.1 basic key information, without key values.
    pub fn key_information(&self) -> Result<alloc::vec::Vec<alloc::vec::Vec<u8>>> {
        let mut list = self.keys;
        let mut records = alloc::vec::Vec::new();
        while !list.is_empty() {
            let key = KeyObject::read(&mut list)?;
            let mut components = key.components;
            let mut info = alloc::vec![key.id, key.version];
            while !components.is_empty() {
                let mut component = required(&mut components, 0x30)?;
                let kind =
                    component_type(required(&mut component, 0x80)?).ok_or(Error::Unsupported)?;
                let value = required(&mut component, 0x86)?;
                if component.first() == Some(&0x87) {
                    required(&mut component, 0x87)?;
                }
                if !component.is_empty() || value.is_empty() {
                    return Err(Error::Encoding);
                }
                match (kind, value) {
                    (0x80 | 0x85 | 0x88 | 0x90 | 0x91 | 0xa0..=0xa8, _) => {
                        // Table 11-28 uses 00 for components of 256 bytes or more.
                        info.extend([kind, u8::try_from(value.len()).unwrap_or(0)]);
                    }
                    (0xb0, [4, point @ ..]) if matches!(point.len(), 64 | 96 | 128 | 132) => {
                        info.extend([kind, point.len() as u8]);
                    }
                    (0xb1, _) if matches!(value.len(), 32 | 48 | 64 | 66) => {
                        info.extend([kind, value.len() as u8]);
                    }
                    (0xf0, [_] | [_, _]) => {
                        // The parameter reference replaces the component length.
                        info.push(kind);
                        info.extend_from_slice(value);
                    }
                    (0xb2..=0xb7, _) => (), // Explicit curve parameters are omitted.
                    (0xb0 | 0xb1 | 0xf0, _) => return Err(Error::Encoding),
                    _ => return Err(Error::Unsupported),
                }
            }
            records.push(info);
        }
        Ok(records)
    }

    pub(crate) fn parameter_dap_key(&self) -> Result<Option<crate::parameter_dap::Key<'a>>> {
        use crate::parameter_dap::Key;
        let mut list = self.keys;
        let mut result = None;
        while !list.is_empty() {
            let key = KeyObject::read(&mut list)?;
            if (key.id, key.version) != (2, 0x11) {
                continue;
            }
            let component = KeyComponent::single(key.components)?;
            let bytes = component.value;
            let mac_len = usize::from(component.mac_len);
            if result.is_some() {
                return Err(Error::Encoding);
            }
            result = Some(match component.kind {
                0x88 if matches!(bytes.len(), 16 | 24 | 32) && matches!(mac_len, 4 | 8) => {
                    Key::Aes { bytes, mac_len }
                }
                0x80 if matches!(bytes.len(), 16 | 24) => Key::TripleDes(bytes),
                _ => return Err(Error::Unsupported),
            });
        }
        Ok(result)
    }

    /// Return the enabled TLS version bitmap and the PSK provisioned for this security domain.
    pub fn scp81_psk(&self, version: u8, id: u8) -> Option<(u8, &'a [u8])> {
        let mut versions = 0;
        self.for_each_supported_protocol(|scp, option| {
            if scp == 0x81 {
                versions |= option;
            }
        })
        .ok()?;
        if versions == 0 || !(0x40..=0x4f).contains(&version) {
            return None;
        }
        let mut list = self.keys;
        let mut selected = None;
        while !list.is_empty() {
            let key = KeyObject::read(&mut list).ok()?;
            if (key.version, key.id) != (version, id) {
                continue;
            }
            let component = KeyComponent::single(key.components).ok()?;
            if component.kind != 0x85
                || key.usage != [0x3c]
                || !matches!(key.access, [0 | 1])
                || selected.replace(component.value).is_some()
            {
                return None;
            }
        }
        Some((versions, selected?))
    }

    /// Whether C9 advertises the SCP80 transport protocol.
    pub fn supports_scp80(&self) -> bool {
        let mut supported = false;
        self.for_each_supported_protocol(|scp, _| supported |= scp == 0x80)
            .is_ok()
            && supported
    }

    /// TCA §8.6.2 and TS 102 225 Annex A. Each KVN has one counter
    /// shared by all TARs in this domain. KIc and KID have fixed key IDs.
    pub fn scp80_keyset(&self, version: u8) -> Option<Scp80Keyset<'a>> {
        if !(1..=15).contains(&version) || !self.supports_scp80() {
            return None;
        }
        let mut list = self.keys;
        let mut keys = [None, None];
        let mut seen = 0u8;
        let mut counter = None;
        while !list.is_empty() {
            let key = KeyObject::read(&mut list).ok()?;
            if key.version != version {
                continue;
            }
            if !(1..=3).contains(&key.id) || seen & (1 << key.id) != 0 {
                return None;
            }
            seen |= 1 << key.id;
            if let Some(raw) = key.counter {
                let bytes: &[u8; 5] = raw.try_into().ok()?;
                let value = bytes.iter().fold(0u64, |n, b| (n << 8) | u64::from(*b));
                if counter.replace(value).is_some_and(|old| old != value) {
                    return None;
                }
            }
            if key.id == 3 {
                continue;
            }
            let component = KeyComponent::single(key.components).ok()?;
            let bytes = component.value;
            // SAIP §8.6.3 assigns macLength only to AES KID.
            let mac_len = if component.kind == 0x88 && key.id == 2 {
                usize::from(component.mac_len)
            } else {
                8
            };
            let aes = match component.kind {
                0x80 if matches!(bytes.len(), 16 | 24) => false,
                0x88 if matches!(bytes.len(), 16 | 24 | 32) && matches!(mac_len, 4 | 8) => true,
                _ => return None,
            };
            keys[usize::from(key.id - 1)] = Some(Scp80Key {
                bytes,
                aes,
                mac_len,
            });
        }
        let [cipher, integrity] = keys;
        Some(Scp80Keyset {
            integrity: integrity?,
            cipher,
            initial_counter: counter.unwrap_or(0),
        })
    }

    /// Static AES data-encryption key for creating a key set through an
    /// authenticated SCP80 command (TS 102 226 §8.2.1.5). Slot 3 is
    /// independent of the transport encryption and integrity slots.
    pub fn scp80_aes_dek(&self, version: u8) -> Option<&'a [u8]> {
        self.scp80_keyset(version)?;
        let mut list = self.keys;
        while !list.is_empty() {
            let key = KeyObject::read(&mut list).ok()?;
            if (key.version, key.id) != (version, 3) {
                continue;
            }
            let component = KeyComponent::single(key.components).ok()?;
            return (component.kind == 0x88 && matches!(component.value.len(), 16 | 24 | 32))
                .then_some(component.value);
        }
        None
    }

    /// Borrow the ENC, MAC and DEK of the selected AES key set.
    pub fn scp03_keyset(&self, requested: u8) -> Option<(u8, [&'a [u8]; 3])> {
        self.initial_scp03_keyset(requested, &[])
    }

    /// Select from the Profile while skipping versions now managed in persistent storage.
    pub fn initial_scp03_keyset(
        &self,
        requested: u8,
        managed: &[u8],
    ) -> Option<(u8, [&'a [u8]; 3])> {
        self.key_versions(requested)?
            .into_iter()
            .rev()
            .filter(|(version, _)| !managed.contains(version))
            .find_map(|(version, keys)| match keys {
                [Some(enc), Some(mac), Some(dek)]
                    if enc.len() == mac.len() && mac.len() == dek.len() =>
                {
                    Some((version, [enc, mac, dek]))
                }
                _ => None,
            })
    }

    /// Return the installed ENC, MAC and DEK slots of one SCP03 version.
    /// An empty array denotes an unused version. Invalid key usage, key format
    /// or an unsupported SCP03 mode prevents adding keys to that version.
    pub fn scp03_key_slots(&self, version: u8) -> Option<[Option<&'a [u8]>; 3]> {
        if !(0x30..=0x3f).contains(&version) {
            return None;
        }
        Some(
            self.key_versions(version)?
                .remove(&version)
                .unwrap_or_default(),
        )
    }

    /// GP Common Implementation Configuration §3.3.2. For a simple SSD
    /// with only SCP03, its first complete set satisfies all required keys.
    pub fn personalized_by_first_scp03_set(&self) -> Result<bool> {
        Ok(initial_scp03_personalization(self.parameters)?
            && matches!(self.privileges, [0x80] | [0x80, 0 | 0x80, 0]))
    }

    /// Visit the supported secure channel options declared by this SD's C9.
    pub fn for_each_supported_protocol(&self, mut visit: impl FnMut(u8, u8)) -> Result<()> {
        let mut parameters = self.parameters;
        while !parameters.is_empty() {
            if let (0x81, [scp, option]) = take(&mut parameters)? {
                match (*scp, *option) {
                    (3, 0 | 1 | 0x20 | 0x21 | 0x60 | 0x61) | (0x80, 0) => visit(*scp, *option),
                    // GP Amendment F v1.3 §4.2. Advertise the implemented a/c variants.
                    (0x11, bits) if bits & 0x80 == 0 && bits & 0x11 != 0 => visit(0x11, bits & !2),
                    (0x81, bits) if bits & 12 != 0 && bits & !15 == 0 => visit(0x81, bits & 12),
                    _ => (),
                }
            }
        }
        Ok(())
    }

    /// Most capable configured random-challenge option for the requested S8/S16 width.
    pub fn scp03_option(&self, length: usize) -> Option<u8> {
        let s16 = match length {
            8 => 0,
            16 => 1,
            _ => return None,
        };
        let mut selected = None;
        self.for_each_supported_protocol(|scp, option| {
            if scp == 3 && option & 1 == s16 {
                selected = selected.max(Some(option));
            }
        })
        .ok()?;
        selected
    }

    pub fn supports_scp03_challenge(&self, length: usize) -> bool {
        self.scp03_option(length).is_some()
    }

    fn key_versions(
        &self,
        requested: u8,
    ) -> Option<alloc::collections::BTreeMap<u8, [Option<&'a [u8]>; 3]>> {
        if !self.supports_scp03_challenge(8) && !self.supports_scp03_challenge(16) {
            return None;
        }
        let mut list = self.keys;
        let mut versions = alloc::collections::BTreeMap::new();
        while !list.is_empty() {
            let key = KeyObject::read(&mut list).ok()?;
            if !(1..=3).contains(&key.id)
                || !(0x30..=0x3f).contains(&key.version)
                || requested != 0 && key.version != requested
            {
                continue;
            }
            let slot = usize::from(key.id - 1);
            let keys = versions.entry(key.version).or_insert([None; 3]);
            let [bits] = key.usage else { return None };
            let required_usage = [0x18, 0x14, 0x48][slot];
            if key.counter.is_some_and(|c| c.len() != 3)
                || !matches!(key.access, [0] | [1])
                || bits & required_usage != required_usage
            {
                return None;
            }
            let component = KeyComponent::single(key.components).ok()?;
            if component.kind != 0x88
                || !matches!(component.value.len(), 16 | 24 | 32)
                || keys[slot].replace(component.value).is_some()
            {
                return None;
            }
        }
        Some(versions)
    }
}

/// CIC Table 3-4: an empty 84 requests explicit personalization. An initial
/// SCP03 key set alone cannot complete a multi-protocol domain.
pub fn initial_scp03_personalization(mut parameters: &[u8]) -> Result<bool> {
    let mut explicit = false;
    let mut scp03 = false;
    let mut other_protocol = false;
    while !parameters.is_empty() {
        match take(&mut parameters)? {
            (0x81, [3, _]) => scp03 = true,
            (0x81, [_, _]) => other_protocol = true,
            (0x84, []) if !explicit => explicit = true,
            (0x81 | 0x84, _) => return Err(Error::Encoding),
            _ => (),
        }
    }
    Ok(scp03 && !other_protocol && !explicit)
}

/// Internal GP journal record carrying the AID of a newly personalized SD.
pub const PERSONALIZE_RECORD: u8 = 0x83;
/// Presence of this journal record keeps an SSD locked across card resets.
pub const LOCK_RECORD: u8 = 0x84;
/// Make an INSTALLED applet selectable with a new Application Provider identifier.
pub const MAKE_SELECTABLE_RECORD: u8 = 0xa5;
/// Additional irreversible OPEN restrictions imposed by INSTALL [for registry update].
pub const RESTRICT_OPEN_RECORD: u8 = 0x85;
/// Replace the management restrictions of one SD (instance AID followed by the mask).
pub const RESTRICT_DOMAIN_RECORD: u8 = 0x86;
/// A contact supplementary channel followed by its GP application's AID.
pub const IMPLICIT_CHANNEL_RECORD: u8 = 0x87;
/// Transfer an existing Java applet to a new associated security domain.
pub const EXTRADITE_APPLET_RECORD: u8 = 0xa6;
/// Install a native supplementary Security Domain through its issuer.
pub const INSTALL_DOMAIN_RECORD: u8 = 0xab;
/// Install a native SSD whose creation during SCP11c authorizes subsequent self-deletion.
pub const SCP11C_INSTALL_DOMAIN_RECORD: u8 = 0x8f;
/// Transition an installed supplementary Security Domain to SELECTABLE.
pub const SELECT_DOMAIN_RECORD: u8 = 0xac;
/// Retire a dynamically installed SSD after earlier journal references have replayed.
pub const DELETE_DOMAIN_RECORD: u8 = 0xad;
/// Abort a pending online SSD installation after its lifecycle or keys may have changed.
pub const ROLLBACK_DOMAIN_RECORD: u8 = 0xaf;
/// Remove a provisioned or installed supplementary domain during cumulative deletion.
pub const CUMULATIVE_DOMAIN_RECORD: u8 = 0x8d;
pub(crate) const CUMULATIVE_LOAD_RECORD: u8 = 0x8e;
/// INSTALL [for registry update] changes an existing domain grant.
pub const RESIZE_DOMAIN_GRANT_RECORD: u8 = 0xae;
/// Move an existing executable load file without moving any of its instances.
pub const EXTRADITE_LOAD_RECORD: u8 = 0xa7;
/// Atomically change an applet's owner and implicit selection assignment.
pub const EXTRADITE_CHANNEL_RECORD: u8 = 0xa8;
/// Binds a non-parental change of association to the previous owner during journal replay.
pub const EXTRADITE_FROM_RECORD: u8 = 0xa9;
/// Change the authenticated owner of a native RFM instance, optionally assigning a channel.
pub const EXTRADITE_RFM_RECORD: u8 = 0xaa;

/// GP Card Specification §11.5.2.3.2 and Table 6-2 assign Trusted Path
/// when the installer supplies only the first SSD privilege byte.
pub fn default_ssd_privileges(privileges: &[u8]) -> Option<[u8; 3]> {
    match privileges {
        [first] => Some([*first, 0x80, 0]),
        _ => None,
    }
}

pub(super) fn registry<'a>(
    records: &'a [super::ProvisioningRecord],
    states: &'a alloc::collections::BTreeMap<u16, u8>,
) -> impl DoubleEndedIterator<Item = SecurityDomain<'a>> + Clone {
    records.iter().filter(|p| p.tag == 0xa6).filter_map(|p| {
        let mut sd = SecurityDomain::parse(&p.encoded_fields).ok()?;
        if let Some(assigned) = &p.assigned_ssd_privileges {
            sd.privileges = assigned;
        }
        if let Some(provider) = p.assigned_sd_provider.as_deref() {
            sd.provider = Some(provider);
        }
        if let Some(state) = states.get(&p.identification) {
            sd.life_cycle = *state;
        }
        Some(sd)
    })
}

/// Available memory for GP INSTALL [for load] (Card Specification §9.7).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LoadMemory {
    pub nonvolatile: u32,
    pub volatile: u32,
}

impl LoadMemory {
    pub const ZERO: Self = Self {
        nonvolatile: 0,
        volatile: 0,
    };
    pub fn checked_sub(self, rhs: Self) -> Result<Self> {
        Ok(Self {
            nonvolatile: self
                .nonvolatile
                .checked_sub(rhs.nonvolatile)
                .ok_or(Error::InsufficientMemory)?,
            volatile: self
                .volatile
                .checked_sub(rhs.volatile)
                .ok_or(Error::InsufficientMemory)?,
        })
    }

    pub fn saturating_add(self, rhs: Self) -> Self {
        Self {
            nonvolatile: self.nonvolatile.saturating_add(rhs.nonvolatile),
            volatile: self.volatile.saturating_add(rhs.volatile),
        }
    }

    /// C6 and C8 share the same nonvolatile pool. Minima do not reserve memory.
    pub fn check(self, mut fields: &[u8]) -> Result<()> {
        let mut minima = [None; 3];
        while !fields.is_empty() {
            let (tag, value) = take(&mut fields)?;
            let id = match tag {
                0xc6..=0xc8 => usize::from(tag - 0xc6),
                _ => return Err(Error::Encoding),
            };
            let bytes = memory_bytes(value)?;
            if minima[id].replace(bytes).is_some() {
                return Err(Error::Encoding);
            }
        }
        let [code, ram, data] = minima.map(Option::unwrap_or_default);
        if code.checked_add(data).is_none_or(|n| n > self.nonvolatile) || ram > self.volatile {
            return Err(Error::InsufficientMemory);
        }
        Ok(())
    }
}

fn memory_bytes(value: &[u8]) -> Result<u32> {
    match value {
        [hi @ 0..=0x7f, lo] => Ok(u32::from(u16::from_be_bytes([*hi, *lo]))),
        [a, b, c, d] => {
            let n = u32::from_be_bytes([*a, *b, *c, *d]);
            if n <= 32767 {
                return Err(Error::Encoding);
            }
            Ok(n)
        }
        _ => Err(Error::Encoding),
    }
}

/// Limits on the instance's data allocations (GP §9.7).
#[derive(Default, Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemoryQuota {
    pub reserved_volatile: Option<u32>,
    pub reserved_nonvolatile: Option<u32>,
    pub volatile: Option<u32>,
    pub nonvolatile: Option<u32>,
}

impl MemoryQuota {
    pub(crate) fn read_parameter(&mut self, tag: u16, value: &[u8]) -> Result<()> {
        let slot = match tag {
            0xc7 => &mut self.volatile,
            0xc8 => &mut self.nonvolatile,
            0xd7 => &mut self.reserved_volatile,
            0xd8 => &mut self.reserved_nonvolatile,
            _ => return Err(Error::Unsupported),
        };
        if slot.replace(memory_bytes(value)?).is_some() {
            return Err(Error::Encoding);
        }
        Ok(())
    }

    /// GP Amendment C §9: a zero memory quota imposes no limit.
    pub(crate) fn normalize(self) -> Self {
        Self {
            volatile: self.volatile.filter(|limit| *limit != 0),
            nonvolatile: self.nonvolatile.filter(|limit| *limit != 0),
            ..self
        }
    }

    pub(crate) fn validate(self) -> Result<()> {
        if self
            .volatile
            .zip(self.reserved_volatile)
            .is_some_and(|(max, min)| max < min)
            || self
                .nonvolatile
                .zip(self.reserved_nonvolatile)
                .is_some_and(|(max, min)| max < min)
        {
            return Err(Error::Encoding);
        }
        Ok(())
    }

    pub(crate) fn charge(self, usage: LoadMemory) -> LoadMemory {
        LoadMemory {
            volatile: usage.volatile.max(self.reserved_volatile.unwrap_or(0)),
            nonvolatile: usage
                .nonvolatile
                .max(self.reserved_nonvolatile.unwrap_or(0)),
        }
    }
    pub fn specified(self) -> bool {
        self.volatile.is_some()
            || self.nonvolatile.is_some()
            || self.reserved_volatile.is_some()
            || self.reserved_nonvolatile.is_some()
    }
}

/// GP implicit selection (CF) and TS 102 226 SIM Toolkit parameters (CA)
/// carried in an application's INSTALL system template (EF).
#[derive(Default)]
pub struct ApplicationSystemParameters<'a> {
    pub implicit: Option<u8>,
    pub quota: MemoryQuota,
    pub sim: Option<&'a [u8]>,
    /// GP §8.1.3 two-byte service names from the CB install parameter.
    pub global_services: Option<&'a [[u8; 2]]>,
}

impl<'a> ApplicationSystemParameters<'a> {
    pub fn take(fields: &mut &'a [u8]) -> Result<Option<Self>> {
        if fields.first() != Some(&0xef) {
            return Ok(None);
        }
        let mut system = required(fields, 0xef)?;
        let mut params = Self::default();
        while !system.is_empty() {
            match take(&mut system)? {
                (tag @ (0xc7 | 0xc8 | 0xd7 | 0xd8), value) => {
                    params.quota.read_parameter(tag, value)?
                }
                (0xcf, [raw]) if params.implicit.is_none() => params.implicit = Some(*raw),
                (0xca, value) if params.sim.is_none() => params.sim = Some(value),
                (0xcb, value) if params.global_services.is_none() && !value.is_empty() => {
                    let (names, rest) = value.as_chunks::<2>();
                    if !rest.is_empty()
                        || names
                            .iter()
                            .any(|[family, _]| matches!(family, 0x80 | 0xff))
                    {
                        return Err(Error::Encoding);
                    }
                    params.global_services = Some(names);
                }
                (0xcf | 0xca | 0xcb, _) => return Err(Error::Encoding),
                _ => return Err(Error::Unsupported),
            }
        }
        params.quota = params.quota.normalize();
        params.quota.validate()?;
        Ok(Some(params))
    }
}

/// GP §11.1.7 as implemented by the contact UICC. The MF owns channel zero.
pub fn contact_implicit_channel(parameter: u8) -> Result<Option<u8>> {
    let channel = parameter & 0x1f;
    if parameter & 0xc0 == 0 {
        return Ok(None);
    }
    if channel > 19 {
        return Err(Error::Encoding);
    }
    if channel == 0 || parameter & 0x80 != 0 {
        return Err(Error::Unsupported);
    }
    Ok(Some(channel))
}

#[derive(Default)]
pub(super) struct ImplicitApplications {
    pub(super) channels: alloc::collections::BTreeMap<u8, alloc::vec::Vec<u8>>,
    // RFM assignments that first introduced their channel into the registry.
    pub(super) new_rfm_channels: u32,
}

impl ImplicitApplications {
    // GP §6.4.1 permits an assignment to replace the Issuer Security Domain.
    fn available(&self, channel: u8, issuer: Option<&[u8]>) -> bool {
        self.channels
            .get(&channel)
            .is_none_or(|registered| Some(registered.as_slice()) == issuer)
    }

    pub(super) fn record_profile_parameter(
        &mut self,
        aid: &[u8],
        channel: Option<u8>,
        issuer: Option<&[u8]>,
    ) -> Result<()> {
        if let Some(channel) = channel {
            if !self.available(channel, issuer) {
                return Err(Error::Conflict);
            }
            self.channels.insert(channel, aid.into());
        }
        Ok(())
    }
}

impl InstalledProfile {
    /// CAT-TP personalization of this profile's MNO-SD, when supplied.
    pub fn cat_tp_parameters(&self) -> Option<CatTpParameters> {
        self.security_domains()
            .next()?
            .cat_tp_parameters()
            .ok()
            .flatten()
    }

    /// GP can replace a channel assignment only while the issuer holds it.
    pub fn implicit_channel_available(&self, channel: u8) -> bool {
        self.implicit_apps
            .available(channel, self.security_domains().next().map(|sd| sd.aid))
    }

    /// Whether this Profile's issuer can transfer its Card Reset privilege.
    pub fn can_grant_card_reset(&self) -> bool {
        self.security_domains()
            .next()
            .is_some_and(|sd| sd.has_card_reset_privilege())
    }

    pub(super) fn set_domain_reset(&mut self, aid: &[u8], enabled: bool) {
        for record in self.provisioning.iter_mut().filter(|r| r.tag == 0xa6) {
            let Ok(sd) = SecurityDomain::parse(&record.encoded_fields) else {
                continue;
            };
            if sd.aid == aid {
                let mut privileges = record.assigned_ssd_privileges.unwrap_or_else(|| {
                    let mut bytes = [0; 3];
                    bytes[..sd.privileges.len()].copy_from_slice(sd.privileges);
                    bytes
                });
                if enabled {
                    privileges[0] |= 4
                } else {
                    privileges[0] &= !4
                }
                record.assigned_ssd_privileges = Some(privileges);
                break;
            }
        }
    }

    pub(super) fn transfer_reset_from_issuer(&mut self, target: &[u8], implicit: bool) {
        let issuer = self
            .security_domains()
            .next()
            .expect("validated issuer")
            .aid
            .to_vec();
        if implicit && self.implicit_channel_available(0) {
            self.implicit_apps.channels.insert(0, target.into());
        }
        self.set_domain_reset(&issuer, false);
    }

    pub(super) fn return_card_reset(&mut self, target: &[u8]) {
        let issuer = self
            .security_domains()
            .next()
            .expect("validated issuer")
            .aid
            .to_vec();
        if self.implicit_application(0) == Some(target) {
            self.implicit_apps.channels.remove(&0);
        }
        self.set_domain_reset(&issuer, true);
    }

    /// Contact interface registration for a supplementary logical channel.
    pub fn implicit_application(&self, channel: u8) -> Option<&[u8]> {
        self.implicit_apps
            .channels
            .get(&channel)
            .map(alloc::vec::Vec::as_slice)
    }

    /// GP Table 11-36 uses one CF per registered interface/channel pair.
    pub fn implicit_selection_parameters<'a>(
        &'a self,
        aid: &'a [u8],
    ) -> impl Iterator<Item = u8> + 'a {
        self.implicit_apps
            .channels
            .iter()
            .filter_map(move |(&channel, owner)| (owner == aid).then_some(0x40 | channel))
    }

    /// Effective GP content management restrictions, including the MNO-SD's openPersoData.
    pub fn open_restrictions(&self) -> u8 {
        self.security_domains()
            .next()
            .and_then(|domain| domain.open_restrictions)
            .unwrap_or_default()
            | self.additional_open_restrictions
    }

    /// Restrictions set specifically on the requesting Security Domain.
    pub fn domain_restrictions(&self, aid: &[u8]) -> u8 {
        self.domain_restrictions.get(aid).copied().unwrap_or(0)
    }

    /// GP checks both OPEN and the requesting domain before a management operation.
    pub fn management_restrictions(&self, aid: &[u8]) -> u8 {
        self.open_restrictions() | self.domain_restrictions(aid)
    }

    /// Return the domain and its ancestors, ending at the root of its own hierarchy.
    /// Installation validates that each non-root parent precedes its child in the UPP.
    pub fn domain_ancestry(&self, aid: &[u8]) -> Result<alloc::vec::Vec<&[u8]>> {
        let issuer = self.security_domains().next().ok_or(Error::Conflict)?.aid;
        let mut chain = alloc::vec::Vec::new();
        let mut next = aid;
        for sd in self.security_domains().rev() {
            if sd.aid == next {
                chain.push(sd.aid);
                next = sd.parent.unwrap_or(issuer);
                if sd.aid == next {
                    return Ok(chain);
                }
            }
        }
        Err(Error::Conflict)
    }

    /// Find the nearest Authorized Management ancestor in this domain's own hierarchy.
    pub fn management_root(&self, aid: &[u8]) -> Result<Option<&[u8]>> {
        let ancestors = self.domain_ancestry(aid)?;
        Ok(self
            .security_domains()
            .rev()
            .find(|domain| {
                domain
                    .privileges
                    .get(1)
                    .is_some_and(|bits| bits & 0x40 != 0)
                    && ancestors.contains(&domain.aid)
            })
            .map(|domain| domain.aid))
    }

    /// CIC Table 3-5. The caller has authenticated the actor and verified
    /// its AM privilege or its DM authorization token.
    pub fn accepts_extradition(
        &self,
        domain: &SecurityDomain<'_>,
        actor: &[u8],
        direction: ExtraditionDirection,
        content: ExtraditionContent,
    ) -> Result<bool> {
        if domain.aid == actor {
            return Ok(true);
        }
        let issuer = self.security_domains().next().ok_or(Error::Conflict)?.aid;
        if domain.aid == issuer {
            return Ok(false);
        }
        self.accepts_management_policy(
            domain,
            actor,
            domain.extradition_policy(direction, content)?,
            issuer,
        )
    }

    /// Check the associated domain's deletion policy after the caller has
    /// checked global deletion rights and the scope of any DM token.
    pub fn accepts_deletion(&self, domain: &SecurityDomain<'_>, actor: &[u8]) -> Result<bool> {
        let issuer = self.security_domains().next().ok_or(Error::Conflict)?.aid;
        let policy = if domain.aid == issuer {
            0x08
        } else {
            domain.deletion_policy()?
        };
        self.accepts_management_policy(domain, actor, policy, issuer)
    }

    fn accepts_management_policy(
        &self,
        domain: &SecurityDomain<'_>,
        actor: &[u8],
        policy: u8,
        issuer: &[u8],
    ) -> Result<bool> {
        let requester = self
            .security_domains()
            .find(|sd| sd.aid == actor)
            .ok_or(Error::Conflict)?;
        if requester.privileges[0] & 0x20 != 0 {
            if policy & 0x08 == 0 {
                return Ok(false);
            }
            let Some(authority) = self.management_root(actor)? else {
                return Ok(false);
            };
            return Ok(self.domain_ancestry(domain.aid)?.contains(&authority));
        }
        if policy & 0xf0 == 0xf0 || (policy & 0x20 != 0 && actor == issuer) {
            return Ok(true);
        }
        if policy & 0x80 == 0 {
            return Ok(false);
        }
        let ancestors = self.domain_ancestry(domain.aid)?;
        Ok(ancestors.contains(&actor)
            || (policy & 0x40 != 0 && ancestors.last() == self.domain_ancestry(actor)?.last()))
    }

    pub fn security_domains(&self) -> impl DoubleEndedIterator<Item = SecurityDomain<'_>> {
        registry(&self.provisioning, &self.registry_states)
    }

    /// Whether a secured download bearer has a provisioned Toolkit, RFM or RAM recipient.
    /// The complete packet is still routed and authorized against its exact TAR.
    pub fn has_ota_recipient(&self) -> bool {
        self.applets
            .iter()
            .any(|app| !app.toolkit_addresses().is_empty())
            || self.rfm_instances().next().is_some()
            || self.security_domains().any(|sd| {
                sd.ram_parameters()
                    .is_ok_and(|(_, addresses)| !addresses.is_empty())
            })
    }

    fn native_application(&self, aid: &[u8]) -> Option<(u16, u8)> {
        if aid == crate::ARA_M_AID {
            return Some((self.ara_element?, 7));
        }
        self.provisioning.iter().find_map(|p| {
            let rfm = p.rfm_instance()?;
            (rfm.aid == aid).then_some((p.identification, 3))
        })
    }

    /// Current GP lifecycle of a native ARA-M or RFM instance installed by a PE.
    pub fn native_application_state(&self, aid: &[u8]) -> Option<u8> {
        let (id, initial) = self.native_application(aid)?;
        Some(self.registry_states.get(&id).copied().unwrap_or(initial))
    }

    fn lock_target(&self, aid: &[u8]) -> Result<(u16, u8, bool)> {
        if let Some((id, initial)) = self.native_application(aid) {
            return Ok((
                id,
                self.registry_states.get(&id).copied().unwrap_or(initial),
                false,
            ));
        }
        self.supplementary_domain_state(aid)
    }

    fn supplementary_domain_state(&self, aid: &[u8]) -> Result<(u16, u8, bool)> {
        // The first PE-SecurityDomain represents the MNO-SD.
        for record in self.provisioning.iter().filter(|p| p.tag == 0xa6).skip(1) {
            let domain = SecurityDomain::parse(&record.encoded_fields)?;
            if domain.aid == aid {
                let state = self
                    .registry_states
                    .get(&record.identification)
                    .copied()
                    .unwrap_or(domain.life_cycle);
                let final_application = domain.privileges.get(1).is_some_and(|p| p & 2 != 0);
                return Ok((record.identification, state, final_application));
            }
        }
        Err(Error::Conflict)
    }

    pub(super) fn update_domain_state(&mut self, aid: &[u8], operation: u8) -> Result<()> {
        let (id, state, final_application) = if operation == LOCK_RECORD {
            self.lock_target(aid)?
        } else {
            self.supplementary_domain_state(aid)?
        };
        let next = match (operation, state) {
            (SELECT_DOMAIN_RECORD, 3) => 7,
            (PERSONALIZE_RECORD, 7) => 15,
            (LOCK_RECORD, 3 | 7 | 15) if !final_application => state | 0x80,
            _ => return Err(Error::Conflict),
        };
        self.registry_states.insert(id, next);
        Ok(())
    }

    /// Commit SSD and native application locks together after validating every target.
    pub fn set_registry_locks<'a>(
        &mut self,
        aids: impl IntoIterator<Item = &'a [u8]>,
        lock: bool,
    ) -> Result<()> {
        let mut changes = alloc::collections::BTreeMap::new();
        for aid in aids {
            let (id, state, final_application) = self.lock_target(aid)?;
            let next = match (lock, state) {
                (true, 3 | 7 | 15) if !final_application => state | 0x80,
                (false, 0x83 | 0x87 | 0x8f) if self.registry_states.contains_key(&id) => {
                    state & 0x7f
                }
                _ => return Err(Error::Conflict),
            };
            let mut record = alloc::vec![LOCK_RECORD, aid.len() as u8];
            record.extend_from_slice(aid);
            if changes.insert(id, (next, record)).is_some() {
                return Err(Error::Conflict);
            }
        }
        for (id, (next, record)) in changes {
            if lock {
                self.pending_gp.push(record);
            } else {
                self.remove_gp_record(record);
            }
            self.registry_states.insert(id, next);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn personalization_records_have_independent_dgi_boundaries() {
        let read = |records| {
            let mut data = ManagementData::default();
            data.read_records(records)?;
            Ok::<_, Error>(data)
        };
        let short = [4, 6, 0, 0x70, 3, 0x42, 1, 1];
        let ignored = [4, 5, 0x81, 1, 2, 0xde, 0xad];
        let replacement = [4, 11, 0, 0x70, 8, 0x42, 2, 2, 3, 0x5f, 0x50, 1, 4];
        let records = [short.as_slice(), &ignored, &replacement].concat();
        let data = read(&records).unwrap();
        assert_eq!(data.provider_id, Some([2, 3].as_slice()));
        assert_eq!(data.manager_url, Some([4].as_slice()));
        assert!(data.image_number.is_none());

        // An extended DGI length includes the inner TLV size.
        let mut extended = alloc::vec![4, 0x82, 1, 7, 0, 0x70, 0xff, 1, 2, 0x45, 0x81, 255];
        extended.resize(extended.len() + 255, 5);
        assert_eq!(read(&extended).unwrap().image_number.unwrap().len(), 255);
        for invalid in [
            &[4, 2, 0, 0x70][..],
            &[4, 4, 0, 0x70, 255, 0],
            &[4, 4, 0, 0x70, 2, 0x45],
            &[4, 5, 0, 0x70, 2, 0x45, 1],
        ] {
            assert!(read(invalid).is_err());
        }
    }

    #[test]
    fn install_parameter_aliases_and_personalization_precedence() {
        let session = [0x8b, 5, 0x25, 3, 0, 0x10, 0];
        let dns = [0xd6, 3, 1, b'a', 0];
        for (session_tag, dns_tag) in [(0x85, 0xf4), (0xa5, 0xf5)] {
            let c9 = [field(session_tag, &session), field(dns_tag, &dns)].concat();
            let mut data = ManagementData::from_install_parameters(&c9).unwrap();
            assert_eq!(data.administration_session, Some(session.as_slice()));
            assert_eq!(data.dns_resolution, Some(dns.as_slice()));
            data.read_records(&[4, 5, 0, 0x70, 2, 0xf4, 0]).unwrap();
            assert_eq!(data.administration_session, Some(session.as_slice()));
            assert!(data.dns_resolution.is_none());
        }
        let ambiguous = [field(0xf4, &dns), field(0xf5, &dns)].concat();
        assert!(ManagementData::from_install_parameters(&ambiguous).is_err());
    }

    #[test]
    fn process_data_requires_sequential_complete_store_data_blocks() {
        let command =
            |p1, p2, b: &[u8]| field(4, &[&[0x80, 0xe2, p1, p2, b.len() as u8], b].concat());
        let mut pe = include_bytes!("../../vesta-testkit/fixtures/security-domain.der").as_slice();
        let mut fields = required(&mut pe, 0xa6).unwrap();
        required(&mut fields, 0xa0).unwrap();
        let domain = SecurityDomain::parse(fields).unwrap();
        let first = command(0x10, 0, &[0x42, 2, 1]);
        let last = command(0x90, 1, &[2]);
        let combined = [&first[..], &last[..]].concat();
        assert_eq!(
            objects::process_data_objects(&combined, false, &domain).unwrap(),
            [0x42, 2, 1, 2]
        );
        for bad in [
            first.clone(),
            last,
            [first.clone(), command(0x90, 0, &[2])].concat(),
            [first.clone(), command(0x88, 1, &[2])].concat(),
            command(0x10, 0, &[0x42]),
            command(0x90, 0, &[0x42, 2, 1]),
            command(0x88, 0, &[0, 0x70, 5, 0x42, 1, 1]),
            command(0x90, 0, &[0x67, 0]),
            command(0x90, 0, &[0xa6, 0]),
        ] {
            assert_eq!(
                objects::process_data_objects(&bad, false, &domain),
                Err(Error::Encoding)
            );
        }
        assert_eq!(
            objects::process_data_objects(&command(0x90, 0, &[0xaa, 0]), false, &domain),
            Err(Error::Unsupported)
        );
    }

    fn field(tag: u8, data: &[u8]) -> alloc::vec::Vec<u8> {
        let mut encoded = alloc::vec![tag];
        match data.len() {
            n @ 0..=127 => encoded.push(n as u8),
            n @ 128..=255 => encoded.extend([0x81, n as u8]),
            n => {
                encoded.push(0x82);
                encoded.extend(u16::try_from(n).unwrap().to_be_bytes());
            }
        }
        encoded.extend(data);
        encoded
    }

    #[test]
    fn key_information_reports_asymmetric_metadata_without_key_values() {
        use alloc::{vec, vec::Vec};

        fn record(id: u8, parts: &[(&[u8], usize)]) -> Vec<u8> {
            let mut components = Vec::new();
            for &(kind, size) in parts {
                let mut component = field(0x80, kind);
                let mut value = vec![0x5a; size];
                if kind == [0xb0] {
                    value[0] = 4;
                }
                component.extend(field(0x86, &value));
                components.extend(field(0x30, &component));
            }
            let mut key = vec![0x95, 1, 0x10, 0x82, 1, id, 0x83, 1, 0x20];
            key.extend(field(0x30, &components));
            field(0x30, &key)
        }

        let mut fixture =
            include_bytes!("../../vesta-testkit/fixtures/security-domain.der").as_slice();
        let mut fields = required(&mut fixture, 0xa6).unwrap();
        required(&mut fields, 0xa0).unwrap();
        let instance = required(&mut fields, 0xa1).unwrap();
        let keys = [
            record(1, &[(&[0xa0], 3), (&[0xff, 0xa1], 256)]),
            record(2, &[(&[0xa2], 255), (&[0xa3], 255)]),
            record(
                3,
                &[
                    (&[0xa4], 128),
                    (&[0xa5], 128),
                    (&[0xa6], 128),
                    (&[0xa7], 128),
                    (&[0xa8], 128),
                ],
            ),
            record(4, &[(&[0xb0], 133), (&[0xf0], 2)]),
            record(5, &[(&[0xb1], 32), (&[0xb2], 32)]),
        ]
        .concat();
        let pe = [field(0xa1, instance), field(0xa2, &keys)].concat();
        let domain = SecurityDomain::parse(&pe).unwrap();
        assert!(domain.parameter_dap_key().unwrap().is_none());
        assert_eq!(
            domain.key_information().unwrap(),
            [
                vec![1, 0x20, 0xa0, 3, 0xa1, 0],
                vec![2, 0x20, 0xa2, 255, 0xa3, 255],
                vec![3, 0x20, 0xa4, 128, 0xa5, 128, 0xa6, 128, 0xa7, 128, 0xa8, 128],
                vec![4, 0x20, 0xb0, 132, 0xf0, 0x5a, 0x5a],
                vec![5, 0x20, 0xb1, 32],
            ]
        );
    }

    #[test]
    fn extradition_requires_an_incoming_grant_for_the_content_and_parent() {
        use ExtraditionContent::{Application, LoadFile};
        let mut pe = include_bytes!("../../vesta-testkit/fixtures/security-domain.der").as_slice();
        let mut fields = required(&mut pe, 0xa6).unwrap();
        required(&mut fields, 0xa0).unwrap();
        let mut sd = SecurityDomain::parse(fields).unwrap();
        sd.parameters = &[0x81, 2, 3, 0, 0x87, 1, 0xf0];
        assert_eq!(
            sd.accepts_extradition_from_parent(Application, true),
            Ok(false)
        );
        sd.parameters = &[0x87, 1, 0, 0x82, 2, 0x80, 0x28];
        assert_eq!(
            sd.accepts_extradition_from_parent(Application, false),
            Ok(true)
        );
        assert_eq!(
            sd.accepts_extradition_from_parent(LoadFile, false),
            Ok(false)
        );
        assert_eq!(sd.accepts_extradition_from_parent(LoadFile, true), Ok(true));
        for policy in [0x00, 0x08, 0x20, 0x80, 0xa8, 0xc0, 0xe0, 0xf8] {
            let parameters = [0x82, 1, policy];
            let mut sd = SecurityDomain::parse(fields).unwrap();
            sd.parameters = &parameters;
            for content in [Application, LoadFile] {
                assert_eq!(
                    sd.accepts_extradition_from_parent(content, false),
                    Ok(policy >= 0x80)
                );
            }
        }
    }

    #[test]
    fn malformed_extradition_policies_fail_closed() {
        let mut pe = include_bytes!("../../vesta-testkit/fixtures/security-domain.der").as_slice();
        let mut fields = required(&mut pe, 0xa6).unwrap();
        required(&mut fields, 0xa0).unwrap();
        let mut sd = SecurityDomain::parse(fields).unwrap();
        for invalid in [
            &[0x82, 0][..],
            &[0x82, 3, 0, 0, 0],
            &[0x82, 2, 0x80],
            &[0x82, 2, 0x80, 0x90],
            &[0x82, 1, 0x80, 0x82, 1, 0x80],
            &[0x82, 1, 0x80, 0x87, 1, 0x81],
            &[0x87, 1, 0, 0x87, 1, 0],
        ] {
            sd.parameters = invalid;
            assert_eq!(
                sd.accepts_extradition_from_parent(ExtraditionContent::Application, true),
                Err(Error::Encoding),
            );
        }
    }

    #[test]
    fn ram_action_records_require_an_unambiguous_ordinary_mf_grant() {
        use crate::access::FileAccessDomain::{Absent, Uicc};
        let mut pe = include_bytes!("../../vesta-testkit/fixtures/security-domain.der").as_slice();
        let mut fields = required(&mut pe, 0xa6).unwrap();
        required(&mut fields, 0xa0).unwrap();
        let mut sd = SecurityDomain::parse(fields).unwrap();
        let grant = [0, 4, 2, 0, 1, 0, 0];
        let ordinary = field(0x81, &grant);
        let admin = field(0x82, &grant);
        let both = field(0xea, &[ordinary.as_slice(), &admin].concat());
        sd.instance_options = &both;
        assert_eq!(sd.ram_mf_access(), Ok(Uicc([0, 1, 0])));
        let admin_only = field(0xea, &admin);
        sd.instance_options = &admin_only;
        assert_eq!(sd.ram_mf_access(), Ok(Absent));
        let duplicate = field(0xea, &[ordinary.as_slice(), &ordinary].concat());
        sd.instance_options = &duplicate;
        assert_eq!(sd.ram_mf_access(), Err(Error::Encoding));
    }

    #[test]
    fn ram_uses_explicit_addresses_or_aid_and_requires_integrity() {
        let mut pe = include_bytes!("../../vesta-testkit/fixtures/security-domain.der").as_slice();
        let mut fields = required(&mut pe, 0xa6).unwrap();
        required(&mut fields, 0xa0).unwrap();
        let mut sd = SecurityDomain::parse(fields).unwrap();
        sd.aid = b"abcdefghijklTARx";
        assert_eq!(sd.ram_minimum(*b"TAR"), Ok(Some(2)));
        let uicc = [
            0xea, 18, 0x80, 16, 1, 0, 0, 0, 0, 2, 1, 0x16, 6, 1, 2, 3, 3, 2, 1, 0,
        ];
        sd.instance_options = &uicc;
        assert_eq!(sd.ram_minimum(*b"TAR"), Ok(None));
        for address in [[1, 2, 3], [3, 2, 1]] {
            assert_eq!(sd.ram_minimum(address), Ok(Some(0x16)));
        }
        let mut unsupported = uicc;
        unsupported[10] = 0x80;
        sd.instance_options = &unsupported;
        assert_eq!(sd.ram_minimum([1, 2, 3]), Err(Error::Unsupported));
        assert_eq!(sd.ram_minimum(*b"TAR"), Ok(None));
        let mut malformed = uicc;
        malformed[12] = 7;
        sd.instance_options = &malformed;
        assert_eq!(sd.ram_minimum([1, 2, 3]), Err(Error::Encoding));
        sd.instance_options = &[0xef, 14, 0xca, 12, 1, 0, 1, 0, 0, 0, 0, 1, 0x80, 2, 1, 2];
        assert_eq!(sd.ram_minimum([1, 2, 3]), Err(Error::Encoding));
    }

    #[test]
    fn scp80_personalized_counter_and_transport_key_roles() {
        let mut pe = include_bytes!("../../vesta-testkit/fixtures/security-domain.der").as_slice();
        let mut fields = required(&mut pe, 0xa6).unwrap();
        required(&mut fields, 0xa0).unwrap();
        let mut domain = SecurityDomain::parse(fields).unwrap();
        fn record(id: u8, counter: Option<u8>) -> alloc::vec::Vec<u8> {
            // TCA SAIP §8.6.3 ignores Key Usage Qualifier and Key Access for SCP80 keys.
            let mut body = alloc::vec![0x95, 1, 0, 0x96, 1, 2, 0x82, 1, id, 0x83, 1, 1];
            if let Some(low) = counter {
                body.extend([0x85, 5, 0x10, 0, 0, 0, low]);
            }
            body.extend([0x30, 26, 0x30, 24, 0x80, 1, 0x88, 0x86, 16]);
            body.extend([id; 16]);
            body.extend([0x87, 1, 4]);
            [alloc::vec![0x30, body.len() as u8], body].concat()
        }
        let valid = [record(1, None), record(2, Some(3))].concat();
        domain.keys = &valid;
        assert!(domain.scp80_keyset(1).is_none()); // SCP03-only SD
        domain.parameters = &[0x81, 2, 0x80, 0];
        assert!(domain.scp80_keyset(2).is_none());
        let keys = domain.scp80_keyset(1).unwrap();
        assert_eq!(keys.cipher.unwrap().bytes, [1; 16]);
        assert_eq!(keys.integrity.bytes, [2; 16]);
        assert_eq!(keys.integrity.mac_len, 4);
        assert_eq!(keys.initial_counter, 0x1000000003);
        for invalid in [
            [record(1, Some(1)), record(2, Some(2))].concat(),
            [record(2, None), record(2, None)].concat(),
        ] {
            let mut duplicate = SecurityDomain::parse(fields).unwrap();
            duplicate.keys = &invalid;
            duplicate.parameters = domain.parameters;
            assert!(duplicate.scp80_keyset(1).is_none());
        }
    }

    #[test]
    fn negotiate_complete_version_without_combining_keysets() {
        let mut pe = include_bytes!("../../vesta-testkit/fixtures/security-domain.der").as_slice();
        let mut fields = required(&mut pe, 0xa6).unwrap();
        required(&mut fields, 0xa0).unwrap();
        let mut domain = SecurityDomain::parse(fields).unwrap();
        assert_eq!(
            domain.key_information().unwrap(),
            [
                [1, 0x30, 0x88, 16],
                [2, 0x30, 0x88, 16],
                [3, 0x30, 0x88, 16]
            ]
        );
        let mut modern = domain.keys.to_vec();
        // Replace the KVN in all three key records of a second complete set.
        let kvn_positions: alloc::vec::Vec<_> = modern
            .windows(3)
            .enumerate()
            .filter(|(_, v)| *v == [0x83, 1, 0x30])
            .map(|(i, _)| i + 2)
            .collect();
        assert_eq!(kvn_positions.len(), 3);
        for i in kvn_positions {
            modern[i] = 0x3e;
        }
        let mut rest = modern.as_slice();
        required(&mut rest, 0x30).unwrap();
        let incomplete = [domain.keys, rest].concat();
        let complete = [domain.keys, modern.as_slice()].concat();
        domain.keys = &incomplete;
        assert_eq!(domain.scp03_keyset(0).unwrap().0, 0x30);
        assert!(domain.scp03_keyset(0x3e).is_none());
        domain.keys = &complete;
        assert_eq!(domain.scp03_keyset(0).unwrap().0, 0x3e);
        assert_eq!(domain.scp03_keyset(0x30).unwrap().0, 0x30);
        assert!(domain.scp03_keyset(0x31).is_none());
        // Negotiation selects the highest complete set across supported AES widths.
        let mut wide = alloc::vec::Vec::new();
        for (slot, record) in modern.as_chunks::<36>().0.iter().enumerate() {
            let start = wide.len();
            wide.extend_from_slice(record);
            for offset in [1, 12, 14, 19] {
                wide[start + offset] += 8;
            }
            wide.extend([slot as u8; 8]);
        }
        let both_widths = [domain.keys.get(..modern.len()).unwrap(), &wide].concat();
        domain.keys = &both_widths;
        let (version, keys) = domain.scp03_keyset(0).unwrap();
        assert_eq!(version, 0x3e);
        assert!(keys.iter().all(|key| key.len() == 24));
        let duplicates = [modern.as_slice(), modern.as_slice()].concat();
        domain.keys = &duplicates;
        assert!(domain.scp03_keyset(0x3e).is_none());
        domain.parameters = &[0x81, 2, 3, 1];
        assert!(domain.supports_scp03_challenge(16));
        assert!(!domain.supports_scp03_challenge(8));
        domain.parameters = &[0x81, 2, 3, 0, 0x81, 2, 3, 1];
        assert!(domain.supports_scp03_challenge(8));
        assert!(domain.supports_scp03_challenge(16));
        domain.parameters = &[0x81, 2, 3, 1, 0x81];
        assert!(!domain.supports_scp03_challenge(16));
        domain.parameters = &[0x81, 2, 3, 0x70];
        domain.keys = &complete;
        assert!(domain.scp03_keyset(0).is_none());
    }
}
