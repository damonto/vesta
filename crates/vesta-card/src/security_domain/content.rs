//! GlobalPlatform Card Specification §9.3 and §11.5–11.6.
use super::{tlv, wire, CardProfile, Command, Result, SecurityDomain, Sw};
use alloc::vec::Vec;

use vesta_profile::security_domain::{ExtraditionContent, ExtraditionDirection};

mod delegated;
pub(super) use delegated::{presents_token, Prepared};

pub(super) struct Load {
    // The signed INSTALL authorization is checked again before publishing a LOAD.
    delegated_request: Option<Vec<u8>>,
    pub(super) ciphered: bool,
    aid: Vec<u8>,
    owner: Vec<u8>,
    hash: Vec<u8>,
    provider: Option<Vec<u8>>,
    next: u8,
    data: Vec<u8>,
    phase: LoadPhase,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LoadPhase {
    Separate,
    Combined,
    AwaitingInstall,
}

// GP permits both 80 and 81 80 for a field of 128 bytes.
fn field<'a>(data: &mut &'a [u8]) -> Result<&'a [u8]> {
    if data.first() == Some(&0x80) {
        let (value, tail) = data[1..].split_at_checked(128).ok_or(Sw::DATA)?;
        *data = tail;
        Ok(value)
    } else {
        wire::take_value(data)
    }
}

fn aid<'a>(data: &mut &'a [u8]) -> Result<&'a [u8]> {
    let id = field(data)?;
    (5..=16).contains(&id.len()).then_some(id).ok_or(Sw::DATA)
}

impl CardProfile {
    /// Whether a new application instance or ARA policy provider may use this AID.
    pub fn gp_aid_available(&self, id: &[u8]) -> bool {
        let image = &self.image;
        !(crate::platform_aid(id)
            || id == self.isdp_aid
            || id == crate::ARA_M_AID
            || id == &crate::ARA_M_AID[..8]
            || image.has_aid(id)
            || image.rfm_instances().any(|rfm| rfm.aid == id)
            || image.applets.iter().any(|a| a.aid() == id)
            || image
                .security_domains()
                .any(|s| s.aid == id || s.package == id)
            || image
                .load_files()
                .chain(image.logically_deleted_load_files())
                .any(|f| f.aid == id)
            || self
                .details
                .ara
                .as_ref()
                .is_some_and(|rules| rules.has_client(id)))
    }
}

fn vacant_load_aid(profile: &CardProfile, id: &[u8]) -> Result<()> {
    if !profile.gp_aid_available(id)
        || profile.image.security_domains().any(|sd| sd.module == id)
        || profile
            .image
            .load_files()
            .any(|file| file.modules.iter().any(|module| module == id))
    {
        Err(Sw::CONDITIONS)
    } else {
        Ok(())
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(super) enum RegistryChange {
    ProfileRecord(Vec<u8>),
    LoadAndInstall { load: Vec<u8>, instance: Vec<u8> },
    AraClientTransfer { aid: Vec<u8>, destination: Vec<u8> },
}

impl RegistryChange {
    pub(super) fn mark_scp11c_creation(&mut self) {
        use vesta_profile::security_domain::{INSTALL_DOMAIN_RECORD, SCP11C_INSTALL_DOMAIN_RECORD};
        let record = match self {
            Self::ProfileRecord(record) => record,
            Self::LoadAndInstall { instance, .. } => instance,
            Self::AraClientTransfer { .. } => return,
        };
        if record.first() == Some(&INSTALL_DOMAIN_RECORD) {
            record[0] = SCP11C_INSTALL_DOMAIN_RECORD;
        }
    }
}

#[cfg(test)]
pub(super) fn command(
    rsp: &mut dyn crate::SecurityDomainBackend,
    sd: &SecurityDomain<'_>,
    profile: &CardProfile,
    c: &Command,
    data: &[u8],
    memory: (u32, u32),
    next_load: &mut Option<Load>,
) -> Result<Option<RegistryChange>> {
    let prepared = Prepared::new(rsp, profile, sd, c, data, next_load.as_ref(), false)?;
    command_prepared(rsp, sd, profile, c, &prepared, memory, next_load)
}

pub(super) fn command_prepared(
    rsp: &mut dyn crate::SecurityDomainBackend,
    sd: &SecurityDomain<'_>,
    profile: &CardProfile,
    c: &Command,
    prepared: &Prepared<'_>,
    memory: (u32, u32),
    next_load: &mut Option<Load>,
) -> Result<Option<RegistryChange>> {
    let mut data = prepared.data.as_ref();
    let operation = match (c.ins, c.p1, c.p2) {
        (0xe6, 0x0e, 1 | 3) => 0x0e,
        (0xe8, _, _)
            if next_load
                .as_ref()
                .is_some_and(|l| l.phase != LoadPhase::Separate) =>
        {
            0x0e
        }
        (0xe6, 2, 0) | (0xe8, _, _) => 2,
        (0xe6, 4 | 8 | 12 | 0x10 | 0x40, 0) => c.p1,
        _ => return Err(Sw::PARAM),
    };
    if profile.image.management_restrictions(sd.aid) & operation != 0 {
        return Err(Sw::CONDITIONS);
    }
    if operation == 0x40 {
        if data.first().is_some_and(|&len| len != 0) {
            return extradition(sd, profile, data, true).map(Some);
        }
        return update_registry(sd, profile, data).map(|r| r.map(RegistryChange::ProfileRecord));
    }
    if operation == 0x10 {
        return extradition(sd, profile, data, false).map(Some);
    }
    if operation == 8 {
        return make_selectable(sd, profile, data).map(|r| r.map(RegistryChange::ProfileRecord));
    }
    if !matches!(operation, 2 | 0x0e) {
        return install(sd, profile, c.p1, data, None)
            .map(|(record, _)| Some(RegistryChange::ProfileRecord(record)));
    }
    if (c.ins, c.p2) == (0xe6, 3) {
        let load = next_load
            .take()
            .filter(|l| l.phase == LoadPhase::AwaitingInstall)
            .ok_or(Sw::CONDITIONS)?;
        let mut record = verified_record(rsp, sd, profile, &load, operation)?;
        let (_, mut fields) = wire::take(&mut record.as_slice())?;
        let package = wire::field(&mut fields, 0x4f)?;
        let owner = wire::field(&mut fields, 0x4f)?;
        let cap = wire::field(&mut fields, 0xc4)?;
        let modules = vesta_profile::load_file_module_aids(cap).map_err(super::registry_error)?;
        let (instance, final_provider) = install(
            sd,
            profile,
            12,
            data,
            Some(CombinedFile {
                package,
                owner,
                modules: &modules,
                provider: load.provider.as_deref(),
            }),
        )?;
        if load.provider.is_none() {
            append_registry_parameters(&mut record, final_provider, None);
        }
        return Ok(Some(RegistryChange::LoadAndInstall {
            load: record,
            instance,
        }));
    }
    if c.ins == 0xe6 {
        let id = aid(&mut data)?;
        vacant_load_aid(profile, id)?;
        let owner = field(&mut data)?;
        let other = receiving_domain(profile, sd, owner, operation, ExtraditionContent::LoadFile)?;
        let owner = other.as_ref().unwrap_or(sd);
        let ciphered = requires_ciphered_load(owner);
        let hash = field(&mut data)?;
        if hash.is_empty()
            && (ciphered
                || owner.privileges[0] & 0x40 != 0
                || profile.image.security_domains().any(mandates_dap))
        {
            return Err(Sw(0x6982));
        }
        if !matches!(hash.len(), 0 | 20 | 32 | 48 | 64) {
            return Err(Sw::DATA);
        }
        let provider = load_parameters(field(&mut data)?, memory)?;
        if !field(&mut data)?.is_empty() || !data.is_empty() {
            return Err(Sw::DATA);
        }
        *next_load = Some(Load {
            delegated_request: prepared.load_request.map(Vec::from),
            ciphered,
            aid: id.into(),
            owner: owner.aid.into(),
            hash: hash.into(),
            provider: provider.map(Vec::from),
            next: 0,
            data: Vec::new(),
            phase: if operation == 2 {
                LoadPhase::Separate
            } else {
                LoadPhase::Combined
            },
        });
        return Ok(None);
    }

    let mut load = next_load.take().ok_or(Sw::CONDITIONS)?;
    if load.phase == LoadPhase::AwaitingInstall {
        return Err(Sw::CONDITIONS);
    }
    if c.p2 != load.next || data.is_empty() {
        return Err(Sw::DATA);
    }
    if load.data.len() + data.len() > crate::MAX_SEGMENT {
        return Err(Sw(0x6a84));
    }
    load.data.extend_from_slice(data);
    if c.p1 & 0x80 == 0 {
        load.next = load.next.checked_add(1).ok_or(Sw::PARAM)?;
        *next_load = Some(load);
        return Ok(None);
    }
    let record = verified_record(rsp, sd, profile, &load, operation)?;
    if load.phase == LoadPhase::Combined {
        load.phase = LoadPhase::AwaitingInstall;
        *next_load = Some(load);
        return Ok(None);
    }
    Ok(Some(RegistryChange::ProfileRecord(record)))
}

fn verified_record(
    rsp: &mut dyn crate::SecurityDomainBackend,
    sd: &SecurityDomain<'_>,
    profile: &CardProfile,
    load: &Load,
    operation: u8,
) -> Result<Vec<u8>> {
    vacant_load_aid(profile, &load.aid)?;
    let other = receiving_domain(
        profile,
        sd,
        &load.owner,
        operation,
        ExtraditionContent::LoadFile,
    )?;
    let owner = other.as_ref().unwrap_or(sd);
    let mut block = verified_load_block(rsp, profile, owner, &load.data, &load.hash)?;
    let plaintext;
    let cap = if requires_ciphered_load(owner) {
        let iv = (block.first() == Some(&0xd3))
            .then(|| wire::field(&mut block, 0xd3))
            .transpose()?;
        let encrypted = wire::field(&mut block, 0xd4)?;
        plaintext = owner
            .decrypt_load_file(iv, encrypted, load.hash.len())
            .map_err(|_| Sw(0x6982))?;
        plaintext.as_slice()
    } else {
        wire::field(&mut block, 0xc4)?
    };
    if !block.is_empty() || cap.is_empty() {
        return Err(Sw::DATA);
    }
    if !load.hash.is_empty() && !vesta_profile::security_domain::load_hash_matches(&load.hash, cap)
    {
        return Err(Sw(0x6982));
    }
    let check_access = |aid| {
        profile
            .image
            .check_load_access(aid, cap)
            .map_err(|error| match error {
                vesta_profile::Error::Conflict => Sw::CONDITIONS,
                _ => Sw::DATA,
            })
    };
    check_access(sd.aid)?;
    if other.is_some() {
        check_access(owner.aid)?;
    }
    let mut fields = tlv(0x4f, &load.aid);
    wire::put(&mut fields, 0x4f, owner.aid);
    wire::put(&mut fields, 0xc4, cap);
    let mut record = tlv(0xa1, &fields);
    if let Some(provider) = &load.provider {
        wire::put(&mut record, 0x5f20, provider);
    }
    Ok(record)
}

// The PERSONALIZED destination must accept this requester and content type.
// Recheck at completion after other channels have had a chance to update the registry.
fn receiving_domain<'a>(
    profile: &'a CardProfile,
    actor: &SecurityDomain<'_>,
    aid: &[u8],
    operation: u8,
    content: ExtraditionContent,
) -> Result<Option<SecurityDomain<'a>>> {
    if aid.is_empty() || aid == actor.aid {
        return Ok(None);
    }
    let issuer = profile
        .image
        .security_domains()
        .next()
        .ok_or(Sw::CONDITIONS)?;
    let target = profile
        .image
        .security_domains()
        .find(|d| d.aid == aid)
        .ok_or(Sw::CONDITIONS)?;
    if target.aid == issuer.aid
        || target.life_cycle != 15
        || profile.image.management_restrictions(target.aid) & operation != 0
        || !profile
            .image
            .accepts_extradition(&target, actor.aid, ExtraditionDirection::Incoming, content)
            .map_err(|_| Sw::CONDITIONS)?
    {
        return Err(Sw::CONDITIONS);
    }
    Ok(Some(target))
}

// GP §9.4.1. OPEN obtains acceptance from both domains on behalf of the requester.
fn extradition(
    sd: &SecurityDomain<'_>,
    profile: &CardProfile,
    mut data: &[u8],
    registry_update: bool,
) -> Result<RegistryChange> {
    use vesta_profile::security_domain::{
        EXTRADITE_APPLET_RECORD, EXTRADITE_CHANNEL_RECORD, EXTRADITE_LOAD_RECORD,
    };

    let destination = aid(&mut data)?;
    if !field(&mut data)?.is_empty() {
        return Err(Sw::DATA);
    }
    let id = aid(&mut data)?;
    if !field(&mut data)?.is_empty() {
        return Err(Sw::DATA);
    }
    let mut params = field(&mut data)?;
    let implicit = if registry_update {
        install_implicit_parameter(&mut params)?
    } else {
        None
    };
    reference_provider(params)?;
    if !field(&mut data)?.is_empty() || !data.is_empty() {
        return Err(Sw::DATA);
    }
    if profile
        .details
        .ara
        .as_ref()
        .is_some_and(|rules| rules.has_client(id))
    {
        if implicit.is_some() {
            return Err(Sw::CONDITIONS);
        }
        authorize_transfer(
            sd,
            profile,
            destination,
            profile.details.ara_client_registry.owner(id),
            ExtraditionContent::Application,
            registry_update,
        )?;
        return Ok(RegistryChange::AraClientTransfer {
            aid: id.into(),
            destination: destination.into(),
        });
    }
    let mut body = tlv(0x4f, id);
    wire::put(&mut body, 0x4f, destination);
    let mut rfm_channel = None;
    let (owner, tag, content) =
        if let Some(app) = profile.image.applets.iter().find(|app| app.aid() == id) {
            let tag = match implicit_assignment(profile, id, implicit)? {
                Some(channel) => {
                    wire::put(&mut body, 0xcf, &[0x40 | channel]);
                    EXTRADITE_CHANNEL_RECORD
                }
                None => EXTRADITE_APPLET_RECORD,
            };
            (app.security_domain(), tag, ExtraditionContent::Application)
        } else if let Some(instance) = profile
            .image
            .rfm_instances()
            .find(|instance| instance.aid == id)
        {
            rfm_channel = implicit_assignment(profile, id, implicit)?;
            (
                instance.security_domain,
                vesta_profile::security_domain::EXTRADITE_RFM_RECORD,
                ExtraditionContent::Application,
            )
        } else {
            if registry_update {
                return Err(Sw::UNKNOWN);
            }
            let file = profile
                .image
                .load_files()
                .find(|file| file.aid == id)
                .ok_or(Sw::UNKNOWN)?;
            (
                file.security_domain,
                EXTRADITE_LOAD_RECORD,
                ExtraditionContent::LoadFile,
            )
        };
    let (source, parent) =
        authorize_transfer(sd, profile, destination, owner, content, registry_update)?;
    if tag == vesta_profile::security_domain::EXTRADITE_RFM_RECORD {
        wire::put(&mut body, 0x4f, source);
        if let Some(channel) = rfm_channel {
            wire::put(&mut body, 0xcf, &[0x40 | channel]);
        }
        return Ok(RegistryChange::ProfileRecord(tlv(u16::from(tag), &body)));
    }
    let mutation = tlv(u16::from(tag), &body);
    if source == parent {
        return Ok(RegistryChange::ProfileRecord(mutation));
    }
    let mut fields = tlv(0x4f, source);
    fields.extend(mutation);
    Ok(RegistryChange::ProfileRecord(tlv(
        u16::from(vesta_profile::security_domain::EXTRADITE_FROM_RECORD),
        &fields,
    )))
}

fn authorize_transfer<'a>(
    sd: &SecurityDomain<'a>,
    profile: &'a CardProfile,
    destination: &[u8],
    owner: Option<&'a [u8]>,
    content: ExtraditionContent,
    registry_update: bool,
) -> Result<(&'a [u8], &'a [u8])> {
    let restrictions = if registry_update { 0x50 } else { 0x10 };
    if profile.image.management_restrictions(sd.aid) & restrictions != 0 {
        return Err(Sw::CONDITIONS);
    }
    let issuer = profile
        .image
        .security_domains()
        .next()
        .ok_or(Sw::CONDITIONS)?
        .aid;
    let source = owner.unwrap_or(issuer);
    if source == destination {
        return Err(Sw(0x6982));
    }
    let other = receiving_domain(profile, sd, destination, restrictions, content)?;
    let target = other.as_ref().unwrap_or(sd);
    // UICC configuration excludes transfers to the ISD, and GP §9.4.1
    // excludes existing load files from a DAP verification domain.
    if target.aid == issuer
        || content == ExtraditionContent::LoadFile && target.privileges[0] & 0x40 != 0
    {
        return Err(Sw::CONDITIONS);
    }
    if source != sd.aid {
        let source_domain = profile
            .image
            .security_domains()
            .find(|d| d.aid == source)
            .ok_or(Sw::CONDITIONS)?;
        if source_domain.life_cycle != 15
            || profile.image.management_restrictions(source) & restrictions != 0
            || !profile
                .image
                .accepts_extradition(
                    &source_domain,
                    sd.aid,
                    ExtraditionDirection::Outgoing,
                    content,
                )
                .map_err(|_| Sw::CONDITIONS)?
            || registry_update
                && !profile
                    .image
                    .domain_ancestry(source)
                    .map_err(|_| Sw::CONDITIONS)?
                    .contains(&sd.aid)
        {
            return Err(Sw::CONDITIONS);
        }
    }
    Ok((source, target.parent.unwrap_or(issuer)))
}

fn requires_ciphered_load(domain: &SecurityDomain<'_>) -> bool {
    domain
        .privileges
        .get(2)
        .is_some_and(|bits| bits & 0x40 != 0)
}

fn mandates_dap(domain: SecurityDomain<'_>) -> bool {
    domain.privileges[0] & 0xc1 == 0xc1 && domain.life_cycle == 15
}

// GP §9.3.1 and Table 11-58. Only the following C4 enters the registry.
fn verified_load_block<'a>(
    rsp: &mut dyn crate::SecurityDomainBackend,
    profile: &CardProfile,
    owner: &SecurityDomain<'_>,
    mut data: &'a [u8],
    hash: &[u8],
) -> Result<&'a [u8]> {
    let mut verified = alloc::collections::BTreeSet::new();
    while data.first() == Some(&0xe2) {
        let mut dap = wire::field(&mut data, 0xe2)?;
        let aid = wire::field(&mut dap, 0x4f)?;
        let signature = wire::field(&mut dap, 0xc3)?;
        if !dap.is_empty() || !verified.insert(aid) {
            return Err(Sw::DATA);
        }
        let domain = profile
            .image
            .security_domains()
            .find(|d| d.aid == aid && d.privileges[0] & 0xc0 == 0xc0 && d.life_cycle == 15)
            .ok_or(Sw(0x6982))?;
        match domain.dap_public_key().map_err(|_| Sw(0x6982))? {
            Some(key) => rsp.verify_public_dap(key, hash, signature)?,
            None => domain
                .verify_load_dap(hash, signature)
                .map_err(|_| Sw(0x6982))?,
        }
    }
    if owner.privileges[0] & 0x40 != 0 && !verified.contains(owner.aid)
        || profile
            .image
            .security_domains()
            .any(|d| !verified.contains(d.aid) && mandates_dap(d))
    {
        return Err(Sw(0x6982));
    }
    Ok(data)
}

// GP Table 11-48 permits both EF and a B6 token reference template.
fn load_parameters(mut params: &[u8], memory: (u32, u32)) -> Result<Option<&[u8]>> {
    let mut provider = None;
    let mut system_seen = false;
    let mut reference_seen = false;
    while !params.is_empty() {
        let (tag, value) = wire::take(&mut params)?;
        match tag {
            0xef if !system_seen => {
                check_load_memory(value, memory)?;
                system_seen = true;
            }
            0xb6 if !reference_seen => {
                provider = provider_id(value)?;
                reference_seen = true;
            }
            _ => return Err(Sw::DATA),
        }
    }
    Ok(provider)
}

fn provider_id(mut value: &[u8]) -> Result<Option<&[u8]>> {
    let mut provider = None;
    // Only the provider ID is meaningful without delegated management.
    let mut seen = [false; 4];
    while !value.is_empty() {
        let (tag, field) = wire::take(&mut value)?;
        let index = match tag {
            0x42 => 0,
            0x45 => 1,
            0x5f20 => 2,
            0x93 => 3,
            _ => return Err(Sw::DATA),
        };
        if field.is_empty() || core::mem::replace(&mut seen[index], true) {
            return Err(Sw::DATA);
        }
        if tag == 0x5f20 {
            provider = Some(field);
        }
    }
    Ok(provider)
}

// Minimum memory is checked at INSTALL. Only committed LOAD records consume it.
fn check_load_memory(fields: &[u8], (free_nvm, free_ram): (u32, u32)) -> Result<()> {
    vesta_profile::security_domain::LoadMemory {
        nonvolatile: free_nvm,
        volatile: free_ram,
    }
    .check(fields)
    .map_err(|error| {
        if error == vesta_profile::Error::InsufficientMemory {
            Sw(0x6a84)
        } else {
            Sw::DATA
        }
    })
}

fn reference_provider(parameters: &[u8]) -> Result<Option<&[u8]>> {
    if parameters.is_empty() {
        return Ok(None);
    }
    let (tag, reference) = wire::single(parameters)?;
    if tag != 0xb6 {
        return Err(Sw::DATA);
    }
    provider_id(reference)
}

// GP §§9.4.2.1, 11.5.2.3.5. An empty AID addresses OPEN.
fn update_registry(
    sd: &SecurityDomain<'_>,
    profile: &CardProfile,
    mut data: &[u8],
) -> Result<Option<Vec<u8>>> {
    if !field(&mut data)?.is_empty() || !field(&mut data)?.is_empty() {
        return Err(Sw::DATA);
    }
    let target = field(&mut data)?;
    if (!target.is_empty() && !(5..=16).contains(&target.len())) || !field(&mut data)?.is_empty() {
        return Err(Sw::DATA);
    }
    let mut params = field(&mut data)?;
    let parameters = params;
    let (0xef, system) = wire::take(&mut params)? else {
        return Err(Sw::DATA);
    };
    let system_tlv = &parameters[..parameters.len() - params.len()];
    reference_provider(params)?;
    if !field(&mut data)?.is_empty() || !data.is_empty() {
        return Err(Sw::DATA);
    }
    if matches!(system.first(), Some(0x82 | 0x83)) {
        let issuer = profile
            .image
            .security_domains()
            .next()
            .ok_or(Sw::CONDITIONS)?;
        let domain = profile
            .image
            .security_domains()
            .find(|d| d.aid == target)
            .ok_or(Sw::UNKNOWN)?;
        if domain.parent.unwrap_or(issuer.aid) != sd.aid {
            return Err(Sw(0x6982));
        }
        let mut body = tlv(0x4f, target);
        body.extend_from_slice(system_tlv);
        return Ok(Some(tlv(
            u16::from(vesta_profile::security_domain::RESIZE_DOMAIN_GRANT_RECORD),
            &body,
        )));
    }
    let (tag, [bits]) = wire::single(system)? else {
        return Err(Sw::DATA);
    };
    if tag == 0xcf {
        return assign_implicit_channel(sd, profile, target, *bits);
    }
    if tag != 0xd9 {
        return Err(Sw::DATA);
    }
    // Table 11-53 reserves b8. Only OPEN restrictions are irreversible.
    let bits = bits & 0x7f;
    if !target.is_empty() {
        let issuer = profile
            .image
            .security_domains()
            .next()
            .ok_or(Sw::CONDITIONS)?;
        let domain = profile
            .image
            .security_domains()
            .find(|d| d.aid == target)
            .ok_or(Sw::UNKNOWN)?;
        // The associated SD authorizes a change to its directly managed application.
        if domain.parent.unwrap_or(issuer.aid) != sd.aid {
            return Err(Sw(0x6982));
        }
        return Ok(
            (profile.image.domain_restrictions(target) != bits).then(|| {
                tlv(
                    u16::from(vesta_profile::security_domain::RESTRICT_DOMAIN_RECORD),
                    &[target, &[bits]].concat(),
                )
            }),
        );
    }
    if !sd.privileges.get(1).is_some_and(|bits| bits & 0x08 != 0) {
        return Err(Sw(0x6982));
    }
    let added = bits & !profile.image.open_restrictions();
    Ok((added != 0).then(|| {
        tlv(
            u16::from(vesta_profile::security_domain::RESTRICT_OPEN_RECORD),
            &[added],
        )
    }))
}

/// GP §§6.4.1, 11.1.7. Linux exposes a contact UICC. Its basic channel
/// starts at the MF (TS 102 221 §8.4), which a GP update cannot replace.
fn assign_implicit_channel(
    sd: &SecurityDomain<'_>,
    profile: &CardProfile,
    target: &[u8],
    parameter: u8,
) -> Result<Option<Vec<u8>>> {
    if target.is_empty() {
        return Err(Sw::DATA);
    }
    let image = &profile.image;
    let issuer = image.security_domains().next().ok_or(Sw::UNKNOWN)?;
    let parent = if let Some(domain) = image.security_domains().find(|d| d.aid == target) {
        domain.parent
    } else if target == crate::ARA_M_AID && image.native_application_state(target).is_some() {
        image.ara_security_domain()
    } else if let Some(instance) = image.rfm_instances().find(|rfm| rfm.aid == target) {
        instance.security_domain
    } else {
        image
            .applets
            .iter()
            .find(|app| app.aid() == target)
            .ok_or(Sw::UNKNOWN)?
            .security_domain()
    };
    if !accepts_instance_management(profile, sd, parent.unwrap_or(issuer.aid), 0x40)? {
        return Err(Sw(0x6982));
    }
    Ok(
        implicit_assignment(profile, target, Some(parameter))?.map(|channel| {
            tlv(
                u16::from(vesta_profile::security_domain::IMPLICIT_CHANNEL_RECORD),
                &[&[channel][..], target].concat(),
            )
        }),
    )
}

fn implicit_assignment(
    profile: &CardProfile,
    target: &[u8],
    parameter: Option<u8>,
) -> Result<Option<u8>> {
    let Some(parameter) = parameter else {
        return Ok(None);
    };
    let image = &profile.image;
    let channel =
        vesta_profile::security_domain::contact_implicit_channel(parameter).map_err(|error| {
            if error == vesta_profile::Error::Unsupported {
                Sw(0x6a81)
            } else {
                Sw::DATA
            }
        })?;
    let Some(channel) = channel else {
        return if image.implicit_selection_parameters(target).next().is_none() {
            Ok(None)
        } else {
            Err(Sw::CONDITIONS)
        };
    };
    match image.implicit_application(channel) {
        Some(registered) if registered == target => Ok(None),
        _ if image.implicit_channel_available(channel) => Ok(Some(channel)),
        _ => Err(Sw::CONDITIONS),
    }
}

fn install_implicit_parameter(data: &mut &[u8]) -> Result<Option<u8>> {
    if data.first() != Some(&0xef) {
        return Ok(None);
    }
    let (_, fields) = wire::take(data)?;
    if fields.is_empty() {
        return Ok(None);
    }
    match wire::single(fields)? {
        (0xcf, [parameter]) => Ok(Some(*parameter)),
        _ => Err(Sw::DATA),
    }
}

// Store provider and CF next to the mutation so snapshot replay is atomic.
fn append_registry_parameters(record: &mut Vec<u8>, provider: Option<&[u8]>, channel: Option<u8>) {
    if let Some(id) = provider {
        wire::put(record, 0x5f20, id);
    }
    if let Some(channel) = channel {
        wire::put(record, 0xcf, &[0x40 | channel]);
    }
}

/// CIC §3.3.3. A personalized associated domain accepts a delegated
/// installation or registry update authorized in its own AM subtree.
fn accepts_instance_management(
    profile: &CardProfile,
    actor: &SecurityDomain<'_>,
    owner: &[u8],
    operation: u8,
) -> Result<bool> {
    if actor.aid == owner {
        return Ok(true);
    }
    if !super::delegation::delegated(actor) {
        return Ok(false);
    }
    let scope = super::delegation::root(profile, actor.aid)?.ok_or(Sw(0x6982))?;
    Ok(profile
        .image
        .security_domains()
        .any(|sd| sd.aid == owner && sd.life_cycle == 15)
        && profile.image.management_restrictions(owner) & operation == 0
        && super::delegation::root(profile, owner)? == Some(scope))
}

fn make_selectable(
    sd: &SecurityDomain<'_>,
    profile: &CardProfile,
    mut data: &[u8],
) -> Result<Option<Vec<u8>>> {
    if !field(&mut data)?.is_empty() || !field(&mut data)?.is_empty() {
        return Err(Sw::DATA);
    }
    let id = aid(&mut data)?;
    let privileges = field(&mut data)?;
    // GP §11.5.2.3.3 considers only Card Reset for an existing application.
    if !matches!(privileges.len(), 1 | 3) {
        return Err(Sw::DATA);
    }
    let reset = privileges[0] & 4 != 0;
    if reset && !profile.image.can_grant_card_reset() {
        return Err(Sw::CONDITIONS);
    }
    let mut parameters = field(&mut data)?;
    let implicit = install_implicit_parameter(&mut parameters)?;
    let provider = reference_provider(parameters)?;
    if !field(&mut data)?.is_empty() || !data.is_empty() {
        return Err(Sw::DATA);
    }
    if let Some(target) = profile.image.security_domains().find(|s| s.aid == id) {
        if target.parent != Some(sd.aid)
            || target.life_cycle != 3
            || provider
                .zip(target.provider)
                .is_some_and(|(requested, existing)| requested != existing)
            || implicit.is_some()
        {
            return Err(Sw::CONDITIONS);
        }
        let mut record = tlv(
            u16::from(vesta_profile::security_domain::SELECT_DOMAIN_RECORD),
            id,
        );
        if reset {
            wire::put(&mut record, 0xc5, &[4]);
        }
        append_registry_parameters(
            &mut record,
            provider.filter(|_| target.provider.is_none()),
            None,
        );
        return Ok(Some(record));
    }
    let app = profile
        .image
        .applets
        .iter()
        .find(|app| app.aid() == id)
        .ok_or(Sw::UNKNOWN)?;
    let mno = profile.image.security_domains().next().ok_or(Sw::UNKNOWN)?;
    if !accepts_instance_management(profile, sd, app.security_domain().unwrap_or(mno.aid), 8)?
        || app.life_cycle() != 3
    {
        return Err(Sw::CONDITIONS);
    }
    let provider = provider.filter(|value| Some(*value) != app.provider());
    let channel = implicit_assignment(profile, id, implicit)?;
    if reset || provider.is_some() || channel.is_some() {
        // The caller charges this record before applying the registry changes.
        let mut fields = tlv(0x4f, app.aid());
        if reset {
            wire::put(&mut fields, 0xc5, &[4]);
        }
        append_registry_parameters(&mut fields, provider, channel);
        return Ok(Some(tlv(
            u16::from(vesta_profile::security_domain::MAKE_SELECTABLE_RECORD),
            &fields,
        )));
    }
    app.make_selectable().then_some(None).ok_or(Sw::CONDITIONS)
}

struct CombinedFile<'a> {
    package: &'a [u8],
    modules: &'a [Vec<u8>],
    owner: &'a [u8],
    provider: Option<&'a [u8]>,
}

fn install<'a>(
    sd: &SecurityDomain<'_>,
    profile: &CardProfile,
    mode: u8,
    mut data: &'a [u8],
    combined: Option<CombinedFile<'_>>,
) -> Result<(Vec<u8>, Option<&'a [u8]>)> {
    let package = if let Some(file) = &combined {
        let id = field(&mut data)?;
        if !id.is_empty() && id != file.package {
            return Err(Sw::DATA);
        }
        file.package
    } else {
        aid(&mut data)?
    };
    let requested_module = field(&mut data)?;
    if !matches!(requested_module.len(), 0 | 5..=16) {
        return Err(Sw::DATA);
    }
    let instance = aid(&mut data)?;
    if !profile.gp_aid_available(instance) || package == instance {
        return Err(Sw::CONDITIONS);
    }
    let privileges = field(&mut data)?;
    // GP §11.5.2.3.2 forbids granting Card Reset in an install-only command.
    if mode == 4 && privileges.first().is_some_and(|bits| bits & 0x04 != 0) {
        return Err(Sw::DATA);
    }
    if privileges.first().is_some_and(|bits| bits & 4 != 0) && !profile.image.can_grant_card_reset()
    {
        return Err(Sw::CONDITIONS);
    }
    let params = field(&mut data)?;
    let mut remaining = params;
    let (tag, args) = wire::take(&mut remaining)?;
    if tag != 0xc9 || args.len() > 127 || !field(&mut data)?.is_empty() || !data.is_empty() {
        return Err(Sw::DATA);
    }
    if privileges.first().is_some_and(|b| b & 0x80 != 0) {
        let issuer = profile.image.security_domains().next().ok_or(Sw::UNKNOWN)?;
        if sd.aid != issuer.aid {
            return Err(Sw::CONDITIONS);
        }
        if package != issuer.package
            || !requested_module.is_empty() && requested_module != issuer.module
        {
            return Err(Sw::UNKNOWN);
        }
        vesta_profile::security_domain::initial_scp03_personalization(args)
            .map_err(|_| Sw::DATA)?;
        vesta_profile::security_domain::ManagementData::from_install_parameters(args)
            .map_err(|_| Sw::DATA)?;
        let mut fields = Vec::new();
        for id in [package, issuer.module, instance, sd.aid] {
            wire::put(&mut fields, 0x4f, id);
        }
        // Store effective privileges so replay preserves the original assignment.
        let assigned = vesta_profile::security_domain::default_ssd_privileges(privileges);
        wire::put(
            &mut fields,
            0x82,
            assigned.as_ref().map_or(privileges, |v| v.as_slice()),
        );
        wire::put(&mut fields, 0x83, &[if mode == 4 { 3 } else { 7 }]);
        let mut options = remaining;
        for tag in [0xef, 0xea] {
            if options.first() == Some(&tag) {
                wire::take(&mut options)?;
            }
        }
        let provider = reference_provider(options)?;
        fields.extend_from_slice(&params[..params.len() - options.len()]);
        let mut record = tlv(
            u16::from(vesta_profile::security_domain::INSTALL_DOMAIN_RECORD),
            &tlv(0xa1, &fields),
        );
        append_registry_parameters(&mut record, provider, None);
        return Ok((record, provider));
    }
    if !matches!(privileges, [0 | 4] | [0 | 4, 0 | 1, 0]) {
        return Err(Sw::DATA);
    }
    let constructor = &params[..params.len() - remaining.len()];
    let system_start = remaining;
    let system = vesta_profile::security_domain::ApplicationSystemParameters::take(&mut remaining)
        .map_err(|_| Sw::DATA)?
        .unwrap_or_default();
    let system_tlv = &system_start[..system_start.len() - remaining.len()];
    let implicit = system.implicit;
    if implicit.is_some() && mode != 12 {
        return Err(Sw::DATA);
    }
    let toolkit_params = remaining;
    if remaining.first() == Some(&0xea) {
        wire::take(&mut remaining)?;
    }
    let toolkit_params = &toolkit_params[..toolkit_params.len() - remaining.len()];
    let final_provider = reference_provider(remaining)?;
    let initial_provider = combined.as_ref().and_then(|file| file.provider);
    if matches!((initial_provider, final_provider), (Some(first), Some(last)) if first != last) {
        return Err(Sw::DATA);
    }
    let provider = initial_provider.or(final_provider);
    let (owner, module) = if let Some(file) = combined {
        (file.owner, install_module(file.modules, requested_module)?)
    } else {
        let file = profile
            .image
            .load_files()
            .find(|f| f.aid == package)
            .ok_or(Sw::UNKNOWN)?;
        let module = install_module(file.modules, requested_module)?;
        let mno = profile.image.security_domains().next().ok_or(Sw::UNKNOWN)?;
        let owner = file.security_domain.unwrap_or(mno.aid);
        if !accepts_instance_management(profile, sd, owner, mode)? {
            return Err(Sw::CONDITIONS);
        }
        (owner, module)
    };
    let mut fields = Vec::new();
    for id in [package, module, instance, owner] {
        wire::put(&mut fields, 0x4f, id);
    }
    wire::put(&mut fields, 0x82, privileges);
    wire::put(&mut fields, 0x83, &[if mode == 4 { 3 } else { 7 }]);
    fields.extend_from_slice(constructor);
    if system.sim.is_some() && !toolkit_params.is_empty() {
        return Err(Sw::DATA);
    }
    if system.quota.specified() || system.sim.is_some() {
        // CF is recorded separately by implicit_assignment. Preserve the
        // installation parameters required for relinking the committed instance.
        let (_, mut body) = wire::take(&mut &system_tlv[..])?;
        let mut retained = Vec::new();
        while !body.is_empty() {
            let (tag, value) = wire::take(&mut body)?;
            if tag != 0xcf {
                wire::put(&mut retained, tag, value);
            }
        }
        wire::put(&mut fields, 0xef, &retained);
    }
    fields.extend_from_slice(toolkit_params);
    let mut record = tlv(0xa2, &tlv(0x30, &fields));
    let channel = implicit_assignment(profile, instance, implicit)?;
    append_registry_parameters(&mut record, provider, channel);
    Ok((record, final_provider))
}

fn install_module<'a>(modules: &'a [Vec<u8>], requested: &[u8]) -> Result<&'a [u8]> {
    // GP Table 11-43 permits an empty module AID. A single applet CAP
    // identifies its installer unambiguously. Journal its concrete AID.
    if requested.is_empty() {
        return match modules {
            [only] => Ok(only),
            [] => Err(Sw::UNKNOWN),
            _ => Err(Sw::DATA),
        };
    }
    modules
        .iter()
        .find(|aid| aid.as_slice() == requested)
        .map(Vec::as_slice)
        .ok_or(Sw::UNKNOWN)
}

fn authorized(sd: &SecurityDomain<'_>) -> Result<()> {
    if sd.privileges.get(1).is_some_and(|bits| bits & 0x40 != 0)
        && sd.privileges[0] & 0x20 == 0
        && sd.life_cycle == 15
    {
        Ok(())
    } else {
        Err(Sw(0x6982))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum DeleteTarget {
    Hierarchy,
    Domain,
    Instance,
    Rfm,
    AraMaster,
    AraClient,
    LoadFile,
    LoadFileWithInstances,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Deletion {
    pub aid: Vec<u8>,
    pub target: DeleteTarget,
    pub size_change: i32,
    // Original indices in ascending order for channel and Toolkit cursor compaction.
    pub slots: Vec<usize>,
}

pub(super) fn managed_deletion(
    backend: &mut dyn crate::SecurityDomainBackend,
    sd: &SecurityDomain<'_>,
    profile: &CardProfile,
    c: &Command,
    data: &[u8],
    token_present: bool,
) -> Result<(Deletion, Option<super::delegation::Confirmation>)> {
    use super::delegation::{append_lv, delegated, Authorities};
    if !delegated(sd) && !token_present {
        return deletion(sd, profile, c, data).map(|plan| (plan, None));
    }
    let authorities = Authorities::resolve(profile, sd)?;
    let mut tail = data;
    let aid = wire::field(&mut tail, 0x4f)?;
    let target = &data[..data.len() - tail.len()];
    let token_id = if tail.first() == Some(&0xb6) {
        authorities.token_id(profile, wire::field(&mut tail, 0xb6)?)?
    } else {
        None
    };
    let signed = &data[..data.len() - tail.len()];
    let (0x9e, token) = wire::single(tail).map_err(|_| Sw(0x6982))? else {
        return Err(Sw(0x6982));
    };
    authorities.verify(backend, c, signed, token)?;
    let plan = deletion_plan(sd, profile, c, target)?;
    let mut context = Vec::new();
    append_lv(&mut context, aid)?;
    let receipt = authorities.receipt(backend, profile, token_id, &context)?;
    Ok((plan, receipt))
}

pub(super) fn deletion(
    sd: &SecurityDomain<'_>,
    profile: &CardProfile,
    c: &Command,
    data: &[u8],
) -> Result<Deletion> {
    if c.p2 != 0x40 {
        authorized(sd)?;
    }
    deletion_plan(sd, profile, c, data)
}

fn deletion_plan(
    sd: &SecurityDomain<'_>,
    profile: &CardProfile,
    c: &Command,
    data: &[u8],
) -> Result<Deletion> {
    // GP Tables 11-21/22 and Amendment C Table 11-8.
    let p2 = c.p2 & 0xe0;
    if c.p1 & 0x80 != 0 || p2 & 0x60 != 0 && (c.p1, c.p2) != (0, 0x40) {
        return Err(Sw::PARAM);
    }
    let image = &profile.image;
    if image.management_restrictions(sd.aid) & 1 != 0 {
        return Err(Sw::CONDITIONS);
    }
    let (tag, aid) = wire::single(data)?;
    if tag != 0x4f || !(5..=16).contains(&aid.len()) {
        return Err(Sw::DATA);
    }
    let issuer = image.security_domains().next().ok_or(Sw::CONDITIONS)?;
    let global_delete = sd.privileges.get(1).is_some_and(|bits| bits & 0x10 != 0);
    if p2 == 0x40 {
        if !global_delete || sd.life_cycle != 15 {
            return Err(Sw(0x6982));
        }
        let root = image
            .security_domains()
            .find(|domain| domain.aid == aid)
            .ok_or(Sw::UNKNOWN)?;
        // Amendment C §10.3 targets a self-associated hierarchy root.
        if root.parent != Some(aid) || aid == issuer.aid {
            return Err(Sw::CONDITIONS);
        }
        return Ok(Deletion {
            aid: aid.to_vec(),
            target: DeleteTarget::Hierarchy,
            size_change: 0,
            slots: Vec::new(),
        });
    }
    let check_owner = |owner: Option<&[u8]>| {
        let owner = owner.unwrap_or(issuer.aid);
        let within_scope = !super::delegation::delegated(sd)
            || super::delegation::root(profile, sd.aid)?
                == super::delegation::root(profile, owner)?;
        if !within_scope {
            return Err(Sw(0x6982));
        }
        if global_delete || owner == sd.aid {
            return Ok(());
        }
        let domain = image
            .security_domains()
            .find(|d| d.aid == owner)
            .ok_or(Sw::CONDITIONS)?;
        if domain.life_cycle == 15
            && image
                .accepts_deletion(&domain, sd.aid)
                .map_err(|_| Sw::DATA)?
        {
            Ok(())
        } else {
            Err(Sw(0x6982))
        }
    };
    let mut slots = Vec::new();
    let target;
    let mut size_change;
    if let Some((slot, app)) = image
        .applets
        .iter()
        .enumerate()
        .find(|(_, app)| app.aid() == aid)
    {
        if p2 != 0 {
            return Err(Sw::CONDITIONS);
        }
        check_owner(app.security_domain())?;
        size_change = app.deletion_size_change().ok_or(Sw::CONDITIONS)?;
        slots.push(slot);
        target = DeleteTarget::Instance;
    } else if let Some(target_sd) = image.security_domains().find(|s| s.aid == aid) {
        if p2 != 0
            || aid == issuer.aid
            || super::delegation::delegated(sd)
                && super::delegation::root(profile, aid)?
                    != super::delegation::root(profile, sd.aid)?
            || profile.details.ara.as_ref().is_some_and(|rules| {
                rules
                    .provider_aids()
                    .any(|client| profile.details.ara_client_registry.owner(client) == Some(aid))
            })
        {
            return Err(Sw::CONDITIONS);
        }
        check_owner(target_sd.parent)?;
        size_change = image
            .domain_deletion_size_change(aid)
            .map_err(|_| Sw::CONDITIONS)?;
        target = DeleteTarget::Domain;
    } else if aid == crate::ARA_M_AID && profile.has_ara_master() {
        if p2 != 0 {
            return Err(Sw::CONDITIONS);
        }
        check_owner(image.ara_security_domain())?;
        size_change = 2;
        target = DeleteTarget::AraMaster;
    } else if let Some(records) = profile
        .details
        .ara
        .as_ref()
        .and_then(|rules| rules.provider_rules(aid))
    {
        if p2 != 0 {
            return Err(Sw::CONDITIONS);
        }
        let owner = profile.details.ara_client_registry.owner(aid);
        check_owner(owner)?;
        size_change = -i32::try_from(records.len() + aid.len() + 1 + owner.map_or(0, <[u8]>::len))
            .map_err(|_| Sw::CONDITIONS)?;
        target = DeleteTarget::AraClient;
    } else if let Some(instance) = image.rfm_instances().find(|instance| instance.aid == aid) {
        if p2 != 0 {
            return Err(Sw::CONDITIONS);
        }
        check_owner(instance.security_domain)?;
        size_change = image.rfm_deletion_size_change(instance);
        target = DeleteTarget::Rfm;
    } else {
        let file = image
            .load_files()
            .find(|f| f.aid == aid)
            .ok_or(Sw::UNKNOWN)?;
        check_owner(file.security_domain)?;
        // The host can also provision ARA-M directly, outside the original UPP.
        if profile.has_ara_master() && aid == &crate::ARA_M_AID[..8] {
            return Err(Sw::CONDITIONS);
        }
        size_change = image.load_deletion_size_change(aid).ok_or(Sw::CONDITIONS)?;
        target = if p2 == 0x80 {
            for (slot, app) in image
                .applets
                .iter()
                .enumerate()
                .filter(|(_, app)| app.package_aid() == aid)
            {
                check_owner(app.security_domain())?;
                size_change = size_change
                    .checked_add(app.deletion_size_change().ok_or(Sw::CONDITIONS)?)
                    .ok_or(Sw::CONDITIONS)?;
                slots.push(slot);
            }
            DeleteTarget::LoadFileWithInstances
        } else {
            DeleteTarget::LoadFile
        };
    }
    Ok(Deletion {
        aid: aid.to_vec(),
        target,
        size_change,
        slots,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_resolves_only_an_unambiguous_module() {
        let modules = [b"first".to_vec(), b"second".to_vec()];
        assert_eq!(install_module(&[], &[]), Err(Sw::UNKNOWN));
        assert_eq!(install_module(&modules, &[]), Err(Sw::DATA));
        assert_eq!(install_module(&modules[..1], &[]), Ok(b"first".as_slice()));
        assert_eq!(
            install_module(&modules, b"second"),
            Ok(b"second".as_slice())
        );
        assert_eq!(install_module(&modules, b"absent"), Err(Sw::UNKNOWN));
    }

    #[test]
    fn load_parameters_extract_only_the_provider_from_the_reference_template() {
        let metadata = [0x42, 1, 8, 0x5f, 0x20, 2, 3, 4, 0x93, 2, 5, 6];
        let reference = tlv(0xb6, &metadata);
        let system = tlv(0xef, &[0xc6, 2, 0, 1]);
        let memory = (1, 0);
        for params in [
            reference.clone(),
            [system.as_slice(), &reference].concat(),
            [reference.as_slice(), &system].concat(),
        ] {
            assert_eq!(load_parameters(&params, memory), Ok(Some(&[3, 4][..])));
        }
        for params in [
            [reference.as_slice(), &reference].concat(),
            tlv(0xb6, &[0x5f, 0x20, 0]),
            tlv(0xb6, &[0x5f, 0x20, 1, 1, 0x5f, 0x20, 1, 2]),
        ] {
            assert_eq!(load_parameters(&params, memory), Err(Sw::DATA));
        }
    }

    #[test]
    fn load_memory_checks_encoding_and_combined_capacity() {
        let check = |fields: &[u8]| check_load_memory(fields, (u32::MAX, 32768));
        assert_eq!(check(&[0xc7, 2, 0x7f, 0xff]), Ok(()));
        assert_eq!(check(&[0xc7, 4, 0, 0, 0x80, 0]), Ok(()));
        assert_eq!(check(&[0xc7, 2, 0x80, 0]), Err(Sw::DATA));
        assert_eq!(check(&[0xc7, 4, 0, 0, 0x7f, 0xff]), Err(Sw::DATA));
        assert_eq!(check(&[0xc7, 2, 0, 0, 0xc7, 2, 0, 0]), Err(Sw::DATA));
        assert_eq!(
            check(&[0xc6, 4, 0xff, 0xff, 0xff, 0xff, 0xc8, 2, 0, 1]),
            Err(Sw(0x6a84))
        );
    }
}
