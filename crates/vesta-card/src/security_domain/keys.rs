//! GlobalPlatform AES key set selection and terminal PUT KEY.
use super::{wire, Command, Result, SecurityDomain, Sw, Vec};
use crate::SecurityDomainBackend;
use crate::{AraManagement, AraSession};

enum DomainKeys<'a> {
    Provisioned([&'a [u8]; 3]),
    Added(zeroize::Zeroizing<Vec<u8>>),
}

impl DomainKeys<'_> {
    fn components(&self) -> Result<[&[u8]; 3]> {
        match self {
            Self::Provisioned(keys) => Ok(*keys),
            Self::Added(bytes) if matches!(bytes.len(), 48 | 72 | 96) => {
                let width = bytes.len() / 3;
                let (enc, tail) = bytes.split_at(width);
                let (mac, dek) = tail.split_at(width);
                Ok([enc, mac, dek])
            }
            Self::Added(_) => Err(Sw(0x6581)),
        }
    }
}

fn resolve_keyset<'a>(
    domain: &SecurityDomain<'a>,
    iccid: &[u8; 10],
    requested: u8,
    rsp: &mut dyn SecurityDomainBackend,
) -> Result<(u8, DomainKeys<'a>)> {
    let managed = rsp.managed_key_versions(iccid, domain.aid)?;
    let initial = domain.initial_scp03_keyset(requested, &managed);
    if requested != 0 {
        if let Some((version, keys)) = initial {
            return Ok((version, DomainKeys::Provisioned(keys)));
        }
    }
    let stored = rsp
        .stored_domain_keysets(iccid, domain.aid)?
        .into_iter()
        .filter(|(v, _)| requested == 0 || requested == *v)
        .max_by_key(|(v, _)| *v);
    if let Some((version, width)) = stored {
        if initial.is_none_or(|(v, _)| version > v) {
            let keys = rsp.added_domain_keys(iccid, domain.aid, version, width.into())?;
            return Ok((version, DomainKeys::Added(keys)));
        }
    }
    initial
        .map(|(v, keys)| (v, DomainKeys::Provisioned(keys)))
        .ok_or(Sw::UNKNOWN)
}

/// Any committed key or key-management history disables initial issuer access.
pub(super) fn has_stored_keys(
    iccid: &[u8; 10],
    aid: &[u8],
    backend: &mut dyn SecurityDomainBackend,
) -> Result<bool> {
    Ok(!backend.stored_domain_keysets(iccid, aid)?.is_empty()
        || !backend.incomplete_domain_keysets(iccid, aid)?.is_empty()
        || !backend.managed_key_versions(iccid, aid)?.is_empty()
        || !backend.transport_key_slots(iccid, aid)?.is_empty())
}

/// GP Common Implementation Configuration: an empty SELECTABLE SSD may
/// establish its initial secure channel through its directly associated SD.
pub(super) fn initial_owner<'a>(
    profile: &'a super::CardProfile,
    domain: &SecurityDomain<'_>,
    rsp: &mut dyn SecurityDomainBackend,
) -> Result<Option<SecurityDomain<'a>>> {
    let mut domains = profile.image.security_domains();
    let issuer = domains.next().ok_or(Sw::CONDITIONS)?;
    let owner = domain.parent.unwrap_or(issuer.aid);
    if domain.life_cycle != 7
        || domain.aid == owner
        || profile.image.management_restrictions(domain.aid) & 0x20 != 0
        || profile.image.management_restrictions(owner) & 0x20 != 0
        || domain.has_provisioned_keys()
        || has_stored_keys(&profile.wire_iccid(), domain.aid, rsp)?
    {
        return Ok(None);
    }
    let parent = core::iter::once(issuer)
        .chain(domains)
        .find(|sd| sd.aid == owner && sd.life_cycle == 15);
    Ok(parent)
}

pub(super) fn start(
    domain: &SecurityDomain<'_>,
    iccid: &[u8; 10],
    c: &Command,
    rsp: &mut dyn SecurityDomainBackend,
) -> Result<(AraSession, Vec<u8>)> {
    if !matches!(c.data.len(), 8 | 16) {
        return Err(Sw::LENGTH);
    }
    let (version, selected) = resolve_keyset(domain, iccid, c.p1, rsp)?;
    let option = domain.scp03_option(c.data.len()).ok_or(Sw::LENGTH)?;
    let provisioned = matches!(selected, DomainKeys::Provisioned(_)).then_some((iccid, domain.aid));
    rsp.start_domain_scp03(provisioned, version, selected.components()?, c.data, option)
}

pub(super) struct UpdateLimits {
    pub available: u32,
    pub initial: bool,
}

pub(super) fn put(
    domain: &SecurityDomain<'_>,
    iccid: &[u8; 10],
    c: &Command,
    plain: &[u8],
    session: &dyn AraManagement,
    rsp: &mut dyn SecurityDomainBackend,
    limits: UpdateLimits,
) -> Result<(Vec<u8>, u32)> {
    let first = usize::from((c.p2 & 0x7f) - 1);
    let (&version, mut fields) = plain.split_first().ok_or(Sw::DATA)?;
    let mut count = 0;
    let mut width = 0;
    while !fields.is_empty() {
        let (kind, component) = wire::take(&mut fields)?;
        let component_width = match component {
            bytes if matches!(bytes.len(), 16 | 32) => bytes.len(),
            [length @ (16 | 24 | 32), ..] => usize::from(*length),
            _ => return Err(Sw::DATA),
        };
        if kind != 0x88 || count > 0 && component_width != width {
            return Err(Sw::DATA);
        }
        let [3, _, _, _, rest @ ..] = fields else {
            return Err(Sw::DATA);
        };
        fields = rest;
        width = component_width;
        count += 1;
    }
    if count == 0 || first + count > 3 || (count > 1) != (c.p2 & 0x80 != 0) {
        return Err(Sw::DATA);
    }
    if limits.initial && (c.p1 != 0 || count != 3) {
        return Err(Sw(0x6982));
    }
    let slots = first..first + count;
    let mut provisioned = [None; 3];
    let moving = c.p1 != 0 && c.p1 != version;
    let existing = if moving {
        None
    } else if c.p1 == 0 {
        if !rsp
            .managed_key_versions(iccid, domain.aid)?
            .contains(&version)
        {
            provisioned = domain.scp03_key_slots(version).ok_or(Sw::DATA)?;
        }
        if provisioned[slots.clone()].iter().any(Option::is_some)
            || provisioned.iter().flatten().any(|key| key.len() != width)
        {
            return Err(Sw::DATA);
        }
        None
    } else {
        Some(resolve_keyset(domain, iccid, c.p1, rsp)?.1)
    };
    if let Some(ref existing) = existing {
        if existing.components()?[first].len() != width {
            return Err(Sw::DATA);
        }
    }
    let mut keys = zeroize::Zeroizing::new(alloc::vec![0; count * width]);
    let checks = session.unwrap_scp03_keyset(c.p1, plain, width, &mut keys)?;
    let charge = if c.p1 == 0 { keys.len() as u32 } else { 0 };
    if charge > limits.available {
        return Err(Sw(0x6a84));
    }
    match existing {
        None if moving => {
            rsp.move_domain_keys(iccid, domain, [c.p1, version], first, width, &keys)?
        }
        Some(existing) => rsp.replace_domain_keys(
            iccid,
            domain.aid,
            c.p1,
            existing.components()?,
            first,
            &keys,
        )?,
        None => rsp.add_domain_keys(iccid, domain.aid, version, slots, &keys, provisioned)?,
    }
    let mut response = alloc::vec![version];
    response.extend_from_slice(&checks[..3 * count]);
    Ok((response, charge))
}
