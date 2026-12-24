//! Validated GlobalPlatform access rules, including Android carrier privilege objects.
use super::{required, take, Error, Result};
use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    vec,
    vec::Vec,
};

/// Decode the native ARA-M's ApplicationInstance.processData values (SAIP §8.7.3).
/// In a STORE DATA session each
/// OCTET STRING carries a command and P2 numbers the blocks until P1 ends it.
pub(super) fn personalisation(mut commands: &[u8]) -> Result<RuleSet> {
    let mut records = Vec::new();
    let mut segment = Vec::new();
    let mut next_block = 0u8;
    if commands.is_empty() {
        return Err(Error::Encoding);
    }
    while !commands.is_empty() {
        let command = required(&mut commands, 4)?;
        let mut object = match command {
            [0x80, 0xe2, p1 @ (0x10 | 0x90), p2, body @ ..] => {
                let body = crate::apdu::CommandBody::parse(body).ok_or(Error::Encoding)?;
                if *p2 != next_block || body.le.is_some() || body.data.is_empty() {
                    return Err(Error::Encoding);
                }
                if segment.len() + body.data.len() > 65536 {
                    return Err(Error::Limit);
                }
                segment.extend_from_slice(body.data);
                if *p1 == 0x10 {
                    next_block = p2.checked_add(1).ok_or(Error::Encoding)?;
                    if take(&mut segment.as_slice()).is_err() {
                        continue;
                    }
                } else {
                    next_block = 0;
                }
                segment.as_slice()
            }
            [0xf0, ..] | [] => return Err(Error::Encoding),
            _ => return Err(Error::Unsupported),
        };
        let item = required(&mut object, 0xf0)?;
        let mut rule = item;
        required(&mut rule, 0xe2)?;
        if !object.is_empty() || !rule.is_empty() || records.len() + item.len() > 65535 {
            return Err(Error::Encoding);
        }
        records.extend_from_slice(item);
        segment.clear();
    }
    if next_block != 0 {
        return Err(Error::Encoding);
    }
    RuleSet::parse(&records, [0; 8])
}

#[derive(Clone)]
enum ClientRules {
    Registered(core::ops::Range<usize>),
    Unregistered(Vec<u8>),
}

/// The read-only policy of a card-wide ARA-M, shared by all ports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CardPolicy {
    records: Box<[u8]>,
    /// The eight-byte value returned by GET DATA (DF20).
    pub refresh: [u8; 8],
}

impl CardPolicy {
    /// Parse the E2 records inside an FF40 object and associate its DF20 refresh tag.
    pub fn parse(records: &[u8], refresh: [u8; 8]) -> Result<Self> {
        validate_records(records)?;
        Ok(Self {
            records: records.into(),
            refresh,
        })
    }

    /// The encoded E2 records returned as the value of FF40.
    pub fn records(&self) -> &[u8] {
        &self.records
    }
}

#[derive(Clone, Default)]
pub struct RuleSet {
    encoded: Vec<u8>,
    master_len: usize,
    detached: bool,
    client_storage: usize,
    clients: BTreeMap<Vec<u8>, ClientRules>,
    pub refresh: [u8; 8],
}

#[derive(PartialEq, Eq)]
struct Reference<'a> {
    // None is an Android carrier privilege reference with no SE application.
    application: Option<(u16, &'a [u8])>,
    device: &'a [u8],
    package: Option<&'a [u8]>,
}

fn reference(mut fields: &[u8]) -> Result<Reference<'_>> {
    let application = if matches!(fields.first(), Some(0x4f | 0xc0)) {
        let (tag, aid) = take(&mut fields)?;
        if !(aid.is_empty() || tag == 0x4f && (5..=16).contains(&aid.len())) {
            return Err(Error::Encoding);
        }
        Some((tag, aid))
    } else {
        None
    };
    let device = required(&mut fields, 0xc1)?;
    if !matches!(device.len(), 0 | 20 | 32) || application.is_none() && device.is_empty() {
        return Err(Error::Encoding);
    }
    let package = if fields.is_empty() {
        None
    } else {
        let name = required(&mut fields, 0xca)?;
        if name.is_empty() || name.len() > 127 || !name.iter().all(u8::is_ascii_graphic) {
            return Err(Error::Encoding);
        }
        Some(name)
    };
    if !fields.is_empty() {
        return Err(Error::Encoding);
    }
    Ok(Reference {
        application,
        device,
        package,
    })
}

fn access(mut fields: &[u8], carrier_only: bool) -> Result<()> {
    if fields.is_empty() {
        return Err(Error::Encoding);
    }
    let mut previous = 0;
    while !fields.is_empty() {
        let (tag, value) = take(&mut fields)?;
        let valid = match tag {
            0xd0 if !carrier_only => {
                matches!(value, [0 | 1]) || !value.is_empty() && value.len().is_multiple_of(8)
            }
            0xd1 if !carrier_only => matches!(value, [0 | 1]),
            0xdb => value.len() == 8,
            _ => false,
        };
        if !valid || tag <= previous {
            return Err(Error::Encoding);
        }
        previous = tag;
    }
    Ok(())
}

/// Validate the complete E2 record sequence in an FF40 policy.
pub fn validate_records(records: &[u8]) -> Result<()> {
    validate_policy(records, &mut BTreeSet::new())
}

/// Check the BF76 bytes stored for GetProfilesInfo. The eUICC returns these
/// records verbatim. Only the terminal interprets their carrier permissions.
pub fn validate_carrier_records(mut rest: &[u8]) -> Result<()> {
    if rest.len() > u16::MAX as usize {
        return Err(Error::Limit);
    }
    let mut targets = BTreeSet::new();
    while !rest.is_empty() {
        let mut record = required(&mut rest, 0xe2)?;
        let mut reference = required(&mut record, 0xe1)?;
        let digest = required(&mut reference, 0xc1)?;
        if !matches!(digest.len(), 20 | 32) {
            return Err(Error::Encoding);
        }
        let package = if reference.first() == Some(&0xca) {
            let value = required(&mut reference, 0xca)?;
            if value.len() > 127 {
                return Err(Error::Encoding);
            }
            Some(value)
        } else {
            None
        };
        // Android specifies E3 beside E1. Some issuers put E3 inside E1.
        // Keep its position: moving it would change Android's accessType.
        // Require exactly one complete permission object in either encoding.
        let fields = if reference.is_empty() {
            &mut record
        } else if record.is_empty() {
            &mut reference
        } else {
            return Err(Error::Encoding);
        };
        access(required(fields, 0xe3)?, true)?;
        if !fields.is_empty() {
            return Err(Error::Encoding);
        }
        if !targets.insert((digest, package)) {
            return Err(Error::Conflict);
        }
    }
    Ok(())
}

fn validate_policy<'a>(mut rest: &'a [u8], targets: &mut BTreeSet<&'a [u8]>) -> Result<()> {
    if rest.len() > u16::MAX as usize {
        return Err(Error::Limit);
    }
    while !rest.is_empty() {
        let mut record = required(&mut rest, 0xe2)?;
        let target = required(&mut record, 0xe1)?;
        access(
            required(&mut record, 0xe3)?,
            reference(target)?.application.is_none(),
        )?;
        if !record.is_empty() {
            return Err(Error::Encoding);
        }
        if !targets.insert(target) {
            return Err(Error::Conflict);
        }
    }
    Ok(())
}

/// Charged private storage of the native ARA-M. Client policies belong to their own providers.
#[derive(Default)]
pub(crate) struct MasterMemory {
    quota: crate::security_domain::MemoryQuota,
    records: u32,
    deferred: bool,
}

impl MasterMemory {
    pub(crate) fn new(quota: crate::security_domain::MemoryQuota, bytes: usize) -> Result<Self> {
        let records = u32::try_from(bytes).map_err(|_| Error::Limit)?;
        if quota.nonvolatile.is_some_and(|limit| records > limit) {
            return Err(Error::InsufficientMemory);
        }
        Ok(Self {
            quota,
            records,
            deferred: false,
        })
    }

    pub(crate) fn charge(&self) -> crate::security_domain::LoadMemory {
        if self.deferred || !self.quota.specified() {
            return crate::security_domain::LoadMemory::ZERO;
        }
        self.quota.charge(crate::security_domain::LoadMemory {
            nonvolatile: self.records,
            volatile: 0,
        })
    }
}

impl crate::InstalledProfile {
    /// Whether restoring this native application requires instance quota support.
    pub fn has_ara_master_quota(&self) -> bool {
        self.ara_memory.quota.specified()
    }

    /// Bytes available for ARA-M records including its unused reservation.
    pub fn ara_master_limit(&self, free_nvm: u32) -> Option<u32> {
        let memory = &self.ara_memory;
        memory.quota.specified().then(|| {
            // The owner was validated when the instance was installed.
            let pool = self
                .ara_grant_remaining()
                .expect("installed ARA-M owner")
                .unwrap_or(free_nvm);
            pool.saturating_add(memory.charge().nonvolatile)
                .min(memory.quota.nonvolatile.unwrap_or(u32::MAX))
        })
    }

    /// Update the allocation after successful personalization or database recovery.
    pub fn set_ara_master_size(&mut self, bytes: usize) -> Result<()> {
        let next = MasterMemory::new(self.ara_memory.quota, bytes)?;
        self.replace_ara_memory(next)
    }

    pub(crate) fn replace_ara_memory(&mut self, next: MasterMemory) -> Result<()> {
        self.charge_ara_grants(self.ara_memory.charge(), next.charge())?;
        self.ara_memory = next;
        Ok(())
    }

    /// The host replays grant changes before loading the final ARA-M policy.
    /// Release the UPP's initial charge so intermediate grant sizes can be replayed.
    pub fn defer_ara_memory_restore(&mut self) -> Result<()> {
        self.charge_ara_grants(
            self.ara_memory.charge(),
            crate::security_domain::LoadMemory::ZERO,
        )?;
        self.ara_memory.deferred = true;
        Ok(())
    }

    /// Bytes charged for the master instance including reserved transient memory.
    pub fn ara_master_charge(&self) -> crate::security_domain::LoadMemory {
        self.ara_memory.charge()
    }
}

impl RuleSet {
    /// Accept the value of FF40 (a sequence of complete E2 records).
    pub fn parse(encoded: &[u8], refresh: [u8; 8]) -> Result<Self> {
        Self::with_clients(encoded, refresh, core::iter::empty())
    }

    /// Validate all installed providers together, including those awaiting registration.
    /// Only registered providers contribute records to the device response.
    pub fn with_clients<'a>(
        master: &'a [u8],
        refresh: [u8; 8],
        clients: impl IntoIterator<Item = (&'a [u8], &'a [u8], bool)>,
    ) -> Result<Self> {
        let mut targets = BTreeSet::new();
        let mut size = master.len();
        validate_policy(master, &mut targets)?;
        let mut rules = Self {
            encoded: master.into(),
            master_len: size,
            detached: false,
            client_storage: 0,
            clients: BTreeMap::new(),
            refresh,
        };
        for (aid, records, registered) in clients {
            if !(5..=16).contains(&aid.len()) || aid == crate::ARA_M_AID {
                return Err(Error::Encoding);
            }
            if records.len() > 65535 - size || rules.clients.len() >= 255 {
                return Err(Error::Limit);
            }
            size += records.len();
            rules.client_storage += aid.len() + records.len() + 1;
            validate_policy(records, &mut targets)?;
            let client = if registered {
                let start = rules.encoded.len();
                rules.encoded.extend_from_slice(records);
                ClientRules::Registered(start..rules.encoded.len())
            } else {
                ClientRules::Unregistered(records.into())
            };
            if rules.clients.insert(aid.into(), client).is_some() {
                return Err(Error::Conflict);
            }
        }
        Ok(rules)
    }
    pub fn has_master(&self) -> bool {
        !self.detached
    }

    /// SEAC §2.2.2: a replacement ARA-M must register the surviving ARA-Cs again.
    pub fn remove_master(&mut self) {
        for provider in self.clients.values_mut() {
            if let ClientRules::Registered(range) = provider {
                *provider = ClientRules::Unregistered(self.encoded[range.clone()].to_vec());
            }
        }
        self.encoded.clear();
        self.master_len = 0;
        self.refresh = [0; 8];
        self.detached = true;
    }

    pub fn master(&self) -> &[u8] {
        &self.encoded[..self.master_len]
    }
    pub fn client(&self, aid: &[u8]) -> Option<&[u8]> {
        match self.clients.get(aid)? {
            ClientRules::Registered(range) => Some(&self.encoded[range.clone()]),
            ClientRules::Unregistered(_) => None,
        }
    }
    /// Rules retrievable by this provider through its own authenticated interface.
    pub fn provider_rules(&self, aid: &[u8]) -> Option<&[u8]> {
        match self.clients.get(aid)? {
            ClientRules::Registered(range) => Some(&self.encoded[range.clone()]),
            ClientRules::Unregistered(records) => Some(records),
        }
    }
    /// Replace one installed provider's records, checking conflicts across all instances.
    pub fn with_provider_rules(
        &self,
        aid: &[u8],
        records: &[u8],
        refresh: [u8; 8],
    ) -> Result<Self> {
        if !self.has_client(aid) {
            return Err(Error::Encoding);
        }
        let mut updated = Self::with_clients(
            self.master(),
            refresh,
            self.clients.iter().map(|(id, client)| {
                let (previous, registered) = match client {
                    ClientRules::Registered(range) => (&self.encoded[range.clone()], true),
                    ClientRules::Unregistered(data) => (data.as_slice(), false),
                };
                (
                    id.as_slice(),
                    if id == aid { records } else { previous },
                    registered,
                )
            }),
        )?;
        updated.detached = self.detached;
        Ok(updated)
    }
    pub fn provider_aids(&self) -> impl Iterator<Item = &[u8]> {
        self.clients.keys().map(Vec::as_slice)
    }
    /// NVM bytes charged for the AIDs, rules and registration flags of all clients.
    pub fn client_storage(&self) -> usize {
        self.client_storage
    }
    pub fn has_client(&self, aid: &[u8]) -> bool {
        self.clients.contains_key(aid)
    }
    pub fn client_aids(&self) -> impl Iterator<Item = &[u8]> {
        self.clients
            .iter()
            .filter(|(_, client)| matches!(client, ClientRules::Registered(_)))
            .map(|(aid, _)| aid.as_slice())
    }
    pub fn all(&self) -> &[u8] {
        &self.encoded
    }

    /// Omit locked providers while preserving the published order of all other records.
    pub fn visible(&self, locked: impl Fn(&[u8]) -> bool) -> alloc::borrow::Cow<'_, [u8]> {
        let mut hidden: Vec<_> = self
            .clients
            .iter()
            .filter_map(|(aid, client)| match client {
                ClientRules::Registered(range) if !range.is_empty() && locked(aid) => {
                    Some(range.clone())
                }
                _ => None,
            })
            .collect();
        if hidden.is_empty() {
            return self.all().into();
        }
        hidden.sort_unstable_by_key(|range| range.start);
        let mut records = Vec::new();
        let mut start = 0;
        for range in hidden {
            records.extend_from_slice(&self.encoded[start..range.start]);
            start = range.end;
        }
        records.extend_from_slice(&self.encoded[start..]);
        records.into()
    }

    /// GP §4.3. The enforcer queries each specificity separately. A generic
    /// device query must deny access when this AID has a device-specific rule.
    pub fn specific(&self, fields: &[u8]) -> Result<Vec<u8>> {
        Self::specific_in(self.all(), fields)
    }

    pub fn specific_in(mut rest: &[u8], fields: &[u8]) -> Result<Vec<u8>> {
        let query = reference(fields)?;
        let mut found = &[][..];
        while !rest.is_empty() {
            let mut record = required(&mut rest, 0xe2)?;
            let target = reference(required(&mut record, 0xe1)?)?;
            if target.application == query.application {
                if query.device.is_empty() && !target.device.is_empty() {
                    return Ok(vec![0xe3, 6, 0xd0, 1, 0, 0xd1, 1, 0]);
                }
                if query == target {
                    found = record;
                }
            }
        }
        Ok(found.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn specific_generic_and_invalid_permissions() {
        let generic = [0xe2, 11, 0xe1, 4, 0x4f, 0, 0xc1, 0, 0xe3, 3, 0xd0, 1, 1];
        let mut both = generic.to_vec();
        both.extend([0xe2, 31, 0xe1, 24, 0x4f, 0, 0xc1, 20]);
        both.extend([7; 20]);
        both.extend([0xe3, 3, 0xd0, 1, 1]);
        let rules = RuleSet::parse(&both, [1; 8]).unwrap();
        assert_eq!(
            rules.specific(&generic[4..8]).unwrap(),
            [0xe3, 6, 0xd0, 1, 0, 0xd1, 1, 0]
        );
        assert_eq!(rules.specific(&both[17..41]).unwrap(), &generic[8..]);
        assert!(RuleSet::parse(&[generic, generic].concat(), [0; 8]).is_err());
        let mut invalid = generic;
        invalid[12] = 2;
        assert!(RuleSet::parse(&invalid, [0; 8]).is_err());
    }
}
