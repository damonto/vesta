//! TCA §8.8 personalized Remote File Management instances.
use crate::{access::FileAccessDomain, required, required_aid, Error, InstalledProfile, Result};
use alloc::vec::Vec;

#[derive(Default)]
pub(crate) struct RegistryChanges {
    pub(super) owner: Option<Vec<u8>>,
    pub(super) records: Vec<Vec<u8>>,
    pub(super) bytes: i32,
}

#[derive(Clone, Copy)]
pub struct RfmInstance<'a> {
    pub aid: &'a [u8],
    pub life_cycle: u8,
    pub security_domain: Option<&'a [u8]>,
    pub minimum_security_level: u8,
    pub mf_access: FileAccessDomain,
    pub mf_admin_access: FileAccessDomain,
    pub adf: Option<RfmAdf<'a>>,
    // Each explicit TAR is a validated five-byte DER OCTET STRING.
    targets: Option<&'a [[u8; 5]]>,
}

#[derive(Clone, Copy)]
pub struct RfmAdf<'a> {
    pub aid: &'a [u8],
    pub access: FileAccessDomain,
    pub admin_access: FileAccessDomain,
}

impl<'a> RfmInstance<'a> {
    fn parse(fields: &'a [u8]) -> Result<Self> {
        Self::parse_profile(fields, &mut crate::PePosition::default())
    }

    pub(super) fn parse_profile(
        mut fields: &'a [u8],
        position: &mut crate::PePosition,
    ) -> Result<Self> {
        let instance = required_aid(&mut fields, 0x4f)?;
        let security_domain = (fields.first() == Some(&0x4f))
            .then(|| required_aid(&mut fields, 0x4f))
            .transpose()?;
        let targets = if fields.first() == Some(&0xa0) {
            let values = required(&mut fields, 0xa0)?;
            let (records, tail) = values.as_chunks::<5>();
            if records.is_empty() || !tail.is_empty() || records.iter().any(|r| r[..2] != [4, 3]) {
                return Err(Error::Encoding);
            }
            Some(records)
        } else {
            None
        };
        let [minimum_security_level] = required(&mut fields, 0x81)? else {
            return Err(Error::Encoding);
        };
        let mf_access = FileAccessDomain::parse(required(&mut fields, 4)?)?;
        let mf_admin_access = FileAccessDomain::parse(required(&mut fields, 4)?)?;
        let adf = if fields.first() != Some(&0x30) {
            None
        } else {
            let mut data = required(&mut fields, 0x30)?;
            let adf = RfmAdf {
                aid: required_aid(&mut data, 0x80)?,
                access: FileAccessDomain::parse(required(&mut data, 0x81)?)?,
                admin_access: FileAccessDomain::parse(required(&mut data, 0x82)?)?,
            };
            position.finish_sequence(data, 2)?;
            Some(adf)
        };
        // RFM explicitly tags tarList [0] and minimumSecurityLevel [1].
        position.finish_sequence(fields, 1)?;
        Ok(Self {
            aid: instance,
            life_cycle: 3,
            security_domain,
            minimum_security_level: *minimum_security_level,
            mf_access,
            mf_admin_access,
            adf,
            targets,
        })
    }

    /// Without an explicit list, bytes 13–15 of a long enough instance AID supply the TAR.
    pub fn target_addresses(&self) -> impl Iterator<Item = &'a [u8]> {
        self.targets
            .unwrap_or_default()
            .iter()
            .map(|r| &r[2..])
            .chain(self.aid.get(12..15).filter(|_| self.targets.is_none()))
    }
}

impl crate::ProvisioningRecord {
    pub(super) fn rfm_instance(&self) -> Option<RfmInstance<'_>> {
        if self.tag != 0xa7 {
            return None;
        }
        RfmInstance::parse(&self.encoded_fields).ok()
    }
}

impl InstalledProfile {
    /// A remote script has no terminal channel of its own and shares storage with applet views.
    pub fn rfm_view_available(&self, path: &[u8], fid: Option<u16>) -> bool {
        let tree = self.file_tree();
        self.applets
            .iter()
            .all(|a| a.can_share_file_views(tree, path, fid))
    }

    pub(super) fn restore_rfm_transfer(&mut self, mut body: &[u8], record: &[u8]) -> Result<()> {
        let instance = required_aid(&mut body, 0x4f)?;
        let destination = required_aid(&mut body, 0x4f)?;
        let source = required_aid(&mut body, 0x4f)?;
        let (provider, channel) = self.install_registry_metadata(body)?;
        if provider.is_some() || source == destination {
            return Err(Error::Encoding);
        }
        {
            let mut domains = self.security_domains();
            let issuer = domains.next().ok_or(Error::Conflict)?.aid;
            if !domains.any(|domain| domain.aid == destination)
                || !self.rfm_instances().any(|rfm| {
                    rfm.aid == instance && rfm.security_domain.unwrap_or(issuer) == source
                })
            {
                return Err(Error::Conflict);
            }
        }
        self.record_rfm_change(instance, record, channel, Some(destination))
    }

    pub(super) fn record_rfm_change(
        &mut self,
        instance: &[u8],
        record: &[u8],
        channel: Option<u8>,
        owner: Option<&[u8]>,
    ) -> Result<()> {
        let history = self.rfm_changes.get(instance).map_or(0, |c| c.bytes);
        let next = history
            .checked_add(i32::try_from(record.len()).map_err(|_| Error::Limit)?)
            .ok_or(Error::Limit)?;
        if self.domain_memory.has_grants() {
            let (source, base) = self.rfm_storage(instance)?;
            self.move_domain_nvm(
                &source,
                base + history as u32,
                owner.unwrap_or(&source),
                base + next as u32,
            )?;
        }
        let changes = self.rfm_changes.entry(instance.into()).or_default();
        changes.bytes = next;
        changes.records.push(record.into());
        if let Some(owner) = owner {
            changes.owner = Some(owner.into());
        }
        if let Some(channel) = channel {
            if !self.implicit_apps.channels.contains_key(&channel) {
                self.implicit_apps.new_rfm_channels |= 1 << channel;
            }
            self.implicit_apps.channels.insert(channel, instance.into());
        }
        Ok(())
    }

    pub(crate) fn rfm_storage(&self, aid: &[u8]) -> Result<(Vec<u8>, u32)> {
        let record = self
            .provisioning
            .iter()
            .find(|r| r.rfm_instance().is_some_and(|i| i.aid == aid))
            .ok_or(Error::Conflict)?;
        let owner = self
            .rfm_instances()
            .find(|r| r.aid == aid)
            .and_then(|r| r.security_domain)
            .or_else(|| self.security_domains().next().map(|d| d.aid))
            .ok_or(Error::Conflict)?;
        Ok((
            owner.into(),
            u32::try_from(record.encoded_fields.len()).map_err(|_| Error::Limit)?,
        ))
    }

    pub fn rfm_instances(&self) -> impl Iterator<Item = RfmInstance<'_>> {
        self.provisioning.iter().filter_map(|record| {
            let mut instance = record.rfm_instance()?;
            if let Some(state) = self.registry_states.get(&record.element) {
                instance.life_cycle = *state;
            }
            if let Some(owner) = self
                .rfm_changes
                .get(instance.aid)
                .and_then(|c| c.owner.as_deref())
            {
                instance.security_domain = Some(owner);
            }
            Some(instance)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn omitted_tar_uses_instance_bytes_only_if_present() {
        let instance = [0xa0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0xb0, 0, 0x20];
        for length in [5, 14, 15] {
            let fields = [
                &[0x4f, length as u8][..],
                &instance[..length],
                &[0x81, 1, 6, 4, 1, 0, 4, 1, 0xff],
            ]
            .concat();
            let rfm = RfmInstance::parse(&fields).unwrap();
            assert_eq!(
                rfm.target_addresses().next(),
                instance.get(12..length).filter(|v| v.len() == 3)
            );
            assert_eq!(rfm.mf_access, FileAccessDomain::Full);
            assert_eq!(rfm.mf_admin_access, FileAccessDomain::NoAccess);
        }
    }
}
