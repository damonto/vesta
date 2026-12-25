//! StoreMetadata admission. Recheck against the committed directory before publication.
use crate::{
    download::{Metadata, Reason},
    provisioning::DeviceCapabilities,
};
use alloc::borrow::Cow;
use vesta_card::{
    Card, EnterpriseConfiguration, ProfilePolicyRules, Result, RulesAuthorisationTable,
};

/// Read one consistent view of installed Profiles. Stop scanning at the first refusal.
pub trait Directory {
    fn contains(&self, iccid: &[u8; 10]) -> Result<bool>;
    fn isdp_in_use(&self, aid: &[u8; 16]) -> Result<bool>;
    fn rat(&self) -> Result<Cow<'_, RulesAuthorisationTable>>;
    fn has_operational(&self) -> Result<bool>;
    fn has_ppr1(&self) -> Result<bool>;
    fn scan_enterprise(
        &self,
        check: impl FnMut(&EnterpriseConfiguration) -> Option<Reason>,
    ) -> Result<Option<Reason>>;
}

impl Directory for Card {
    fn contains(&self, iccid: &[u8; 10]) -> Result<bool> {
        Ok(self.profiles().iter().any(|p| p.wire_iccid() == *iccid))
    }
    fn isdp_in_use(&self, aid: &[u8; 16]) -> Result<bool> {
        Ok(self.profiles().iter().any(|p| p.isdp_aid == *aid))
    }
    fn rat(&self) -> Result<Cow<'_, RulesAuthorisationTable>> {
        Ok(Cow::Borrowed(self.rat()))
    }
    fn has_operational(&self) -> Result<bool> {
        Ok(self.profiles().iter().any(|p| p.class == 2))
    }
    fn has_ppr1(&self) -> Result<bool> {
        Ok(self
            .profiles()
            .iter()
            .any(|p| p.details.policy.mask() & ProfilePolicyRules::PPR1 != 0))
    }
    fn scan_enterprise(
        &self,
        check: impl FnMut(&EnterpriseConfiguration) -> Option<Reason>,
    ) -> Result<Option<Reason>> {
        Ok(self
            .profiles()
            .iter()
            .filter_map(|p| p.details.enterprise.as_ref())
            .find_map(check))
    }
}

pub fn metadata_rejection(
    directory: &impl Directory,
    data: &Metadata,
    capabilities: DeviceCapabilities,
) -> Result<Option<Reason>> {
    if data.class > 2 {
        return Ok(Some(Reason::Class));
    }
    if directory.contains(&data.iccid)? {
        return Ok(Some(Reason::Duplicate));
    }
    if data.policy.mask() != 0 {
        let rat = directory.rat()?;
        if !data
            .owner
            .as_deref()
            .is_some_and(|owner| rat.allows(data.policy, owner))
            || data.policy.mask() & ProfilePolicyRules::PPR1 != 0 && directory.has_operational()?
        {
            return Ok(Some(Reason::PolicyNotAllowed));
        }
    }
    let candidate = data.enterprise.as_ref();
    if let Some(config) = candidate {
        if data.class != 2 {
            return Ok(Some(Reason::Class));
        }
        if config.rules().is_some() && !capabilities.enterprise {
            return Ok(Some(Reason::EnterpriseRulesNotAllowed));
        }
        if directory.has_ppr1()? {
            return Ok(Some(Reason::EnterpriseProfileNotAllowed));
        }
    }
    if let Some(reason) = directory.scan_enterprise(|current| {
        if candidate.is_some_and(|config| config.oid() != current.oid()) {
            return Some(Reason::EnterpriseOidMismatch);
        }
        if candidate.is_none()
            && current
                .rules()
                .is_some_and(|rule| rule.is_reference() && rule.enterprise_only())
        {
            return Some(Reason::EnterpriseProfilesOnly);
        }
        None
    })? {
        return Ok(Some(reason));
    }
    if candidate
        .and_then(EnterpriseConfiguration::rules)
        .is_some_and(|r| r.is_reference())
    {
        return Ok(Some(Reason::EnterpriseRulesError));
    }
    Ok((data.lpr.is_some() && !capabilities.lpa_proxy).then_some(Reason::LprUnsupported))
}

/// Recheck both the metadata and the ISD-P reservation against the same
/// directory view. Keep that view stable until publication.
pub fn installation_rejection(
    directory: &impl Directory,
    data: &Metadata,
    capabilities: DeviceCapabilities,
    aid: &[u8; 16],
) -> Result<Option<Reason>> {
    if let Some(reason) = metadata_rejection(directory, data, capabilities)? {
        return Ok(Some(reason));
    }
    Ok(directory.isdp_in_use(aid)?.then_some(Reason::Profile))
}

/// Bind the authenticated metadata to the interpreted UPP before publication.
pub fn matches_profile(data: &Metadata, image: &vesta_profile::InstalledProfile) -> Result<bool> {
    if let Some(owner) = &data.owner {
        if !vesta_card::OperatorId::parse(owner)?.matches_profile(image) {
            return Ok(false);
        }
    }
    Ok(vesta_profile::swap_iccid_nibbles(image.iccid) == data.iccid)
}
