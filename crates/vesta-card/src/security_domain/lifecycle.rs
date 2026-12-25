//! SET STATUS, group locks, and Security Domain life cycle changes.
use super::*;

impl Card {
    /// Apply SET STATUS after either direct GP authentication or addressed
    /// packet authentication. Both transports share the same authorization,
    /// resource accounting and channel invalidation.
    pub(crate) fn set_registry_status(
        &mut self,
        index: usize,
        actor: &[u8],
        c: &Command,
        rsp: &mut dyn CardBackend,
    ) -> Result<()> {
        // Table 11-86 selects the target with b8 through b6.
        let c = &Command {
            p1: c.p1 & 0xe0,
            ..*c
        };
        let profile = &mut self.profiles[index];
        let domain = profile
            .image
            .security_domains()
            .find(|sd| sd.aid == actor)
            .ok_or(Sw::CONDITIONS)?;
        let group = if c.p1 == 0x60 {
            Some(GroupLock::plan(&domain, profile, c, c.data)?)
        } else if let Some(state) = profile
            .ara_client_state(c.data)
            .or_else(|| profile.image.native_application_state(c.data))
        {
            if c.p1 != 0x40 {
                return Err(Sw::PARAM);
            }
            if c.le.is_some() {
                return Err(Sw::LENGTH);
            }
            if domain.life_cycle != 15 || !may_lock(&domain, profile, c.data) {
                return Err(Sw(0x6982));
            }
            let lock = c.p2 & 0x80 != 0;
            if lock == (state & 0x80 != 0) {
                return Err(Sw::CONDITIONS);
            }
            let mut group = GroupLock::new(lock);
            if profile.ara_client_state(c.data).is_some() {
                group.clients.push(c.data.to_vec());
            } else {
                group.journaled.insert(c.data.to_vec());
            }
            Some(group)
        } else {
            None
        };
        if let Some(group) = group {
            let refresh = if let Some(rules) = profile.details.ara.as_ref().filter(|rules| {
                group
                    .clients
                    .iter()
                    .any(|aid| rules.client(aid).is_some_and(|records| !records.is_empty()))
            }) {
                let mut next = [0; 8];
                rsp.random_bytes(&mut next)?;
                if next == rules.refresh {
                    return Err(Sw(0x6581));
                }
                Some(next)
            } else {
                None
            };
            group.apply(profile, &mut self.free_nvm_bytes)?;
            if let (Some(rules), Some(refresh)) = (&mut profile.details.ara, refresh) {
                rules.refresh = refresh;
                self.port.channels.invalidate_ara_readers();
            }
            if group.lock {
                clear_locked_sessions(&mut self.port.channels, &group.journaled, profile);
                self.port.channels.discard_locked(profile);
                self.reconcile_ecat_endpoint();
            }
            return Ok(());
        }
        let change = domain_change(&domain, profile, c, c.data)?;
        match change {
            Some(change) => {
                change.apply(profile, c.data, self.transport, &mut self.free_nvm_bytes)?;
                if matches!(change, DomainChange::Lock) {
                    self.port.channels.discard_locked(profile);
                    // Terminate all sessions and queued responses of the locked SSD.
                    for ch in self.port.channels.iter_mut().flatten().filter(|ch| {
                        ch.aid == c.data
                            || ch
                                .domain
                                .as_ref()
                                .and_then(|sd| sd.initial_owner.as_deref())
                                == Some(c.data)
                    }) {
                        clear_locked_domain(ch);
                    }
                }
            }
            None => {
                set_applet_status(&domain, profile, c, c.data)?;
                self.reconcile_ecat_endpoint();
            }
        }
        Ok(())
    }
}

fn clear_locked_sessions(
    channels: &mut [crate::ChannelSlot],
    locked: &BTreeSet<Vec<u8>>,
    profile: &CardProfile,
) {
    for ch in channels.iter_mut().flatten() {
        if ch.domain.as_ref().is_some_and(|sd| {
            locked.contains(&ch.aid)
                || sd
                    .initial_owner
                    .as_ref()
                    .is_some_and(|owner| locked.contains(owner))
        }) {
            clear_locked_domain(ch);
        } else if let Some(sd) = ch
            .domain
            .as_mut()
            .filter(|sd| profile.ara_target_locked(&sd.ara_recipient))
        {
            sd.interrupt_ara();
        }
    }
}

fn clear_locked_domain(ch: &mut Channel) {
    *ch = Channel {
        aid: core::mem::take(&mut ch.aid),
        domain: Some(Default::default()),
        ..Default::default()
    };
}

#[derive(Default)]
struct GroupLock {
    lock: bool,
    journaled: BTreeSet<Vec<u8>>,
    clients: Vec<Vec<u8>>,
    applets: Vec<usize>,
}

impl GroupLock {
    fn new(lock: bool) -> Self {
        Self {
            lock,
            ..Default::default()
        }
    }

    fn plan(
        actor: &SecurityDomain<'_>,
        profile: &CardProfile,
        c: &Command<'_>,
        aid: &[u8],
    ) -> Result<Self> {
        if c.le.is_some() {
            return Err(Sw::LENGTH);
        }
        if !(5..=16).contains(&aid.len()) {
            return Err(Sw::DATA);
        }
        let mut domains = profile.image.security_domains();
        if domains.next().is_some_and(|issuer| issuer.aid == aid) {
            return Err(Sw::CONDITIONS);
        }
        if !domains.any(|sd| sd.aid == aid) {
            return Err(Sw::UNKNOWN);
        }
        let lock = c.p2 & 0x80 != 0;
        if actor.aid == aid {
            if !matches!(actor.life_cycle, 7 | 15) || c.p2 & 0xf3 != 0x83 {
                return Err(Sw::CONDITIONS);
            }
        } else if actor.life_cycle != 15 || !may_lock(actor, profile, aid) {
            return Err(Sw(0x6982));
        }
        let mut group = Self::new(lock);
        for entry in visible_entries(profile, Some(aid), 0x40) {
            if (entry.state & 0x80 != 0) == lock {
                continue;
            }
            if matches!(entry.object, RegistryObject::Application { privileges, .. }
                if privileges.first().is_some_and(|p| p & 0x80 != 0))
                || profile.image.native_application_state(entry.aid).is_some()
            {
                group.journaled.insert(entry.aid.into());
            } else if profile.ara_client_state(entry.aid).is_some() {
                group.clients.push(entry.aid.into());
            } else {
                let index = profile
                    .image
                    .applets
                    .iter()
                    .position(|app| app.aid() == entry.aid)
                    .ok_or(Sw::CONDITIONS)?;
                group.applets.push(index);
            }
        }
        Ok(group)
    }

    fn apply(&self, profile: &mut CardProfile, free: &mut u32) -> Result<()> {
        let charge = self.journaled.iter().try_fold(0u32, |total, aid| {
            total.checked_add(2 + aid.len() as u32).ok_or(Sw(0x6a84))
        })?;
        let size = profile.details.size;
        let (size, available) = if self.lock {
            (
                size.checked_add(charge).ok_or(Sw(0x6a84))?,
                free.checked_sub(charge).ok_or(Sw(0x6a84))?,
            )
        } else {
            (
                size.checked_sub(charge).ok_or(Sw::CONDITIONS)?,
                free.checked_add(charge).ok_or(Sw::CONDITIONS)?,
            )
        };
        profile
            .image
            .set_registry_locks(self.journaled.iter().map(Vec::as_slice), self.lock)
            .map_err(|_| Sw::CONDITIONS)?;
        for aid in &self.clients {
            profile
                .details
                .ara_client_registry
                .set_locked(aid, self.lock);
        }
        for &index in &self.applets {
            profile.image.applets[index].set_locked(self.lock);
        }
        profile.details.size = size;
        *free = available;
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(super) enum DomainChange {
    Personalize,
    Lock,
    Unlock,
}

impl DomainChange {
    pub(super) fn apply(
        self,
        profile: &mut CardProfile,
        aid: &[u8],
        transport: vesta_profile::ApduTransport,
        free: &mut u32,
    ) -> Result<()> {
        use vesta_profile::security_domain::{LOCK_RECORD, PERSONALIZE_RECORD};
        let tag = match self {
            Self::Personalize => PERSONALIZE_RECORD,
            Self::Lock | Self::Unlock => LOCK_RECORD,
        };
        let record = tlv(u16::from(tag), aid);
        let charge = record.len() as u32;
        if matches!(self, Self::Unlock) {
            let size = profile
                .details
                .size
                .checked_sub(charge)
                .ok_or(Sw::CONDITIONS)?;
            let available = free.checked_add(charge).ok_or(Sw::CONDITIONS)?;
            profile
                .image
                .set_registry_locks([aid], false)
                .map_err(|_| Sw::CONDITIONS)?;
            profile.details.size = size;
            *free = available;
        } else {
            let quota = crate::FileQuota::new(
                profile,
                i32::try_from(charge).map_err(|_| Sw(0x6a84))?,
                *free,
            )?;
            profile
                .image
                .apply_gp_record(&record, transport)
                .map_err(|_| Sw::CONDITIONS)?;
            quota.settle(profile, free);
        }
        Ok(())
    }
}

fn domain_change(
    actor: &SecurityDomain<'_>,
    profile: &CardProfile,
    c: &Command<'_>,
    aid: &[u8],
) -> Result<Option<DomainChange>> {
    let mut domains = profile.image.security_domains();
    let issuer = domains.next().ok_or(Sw::CONDITIONS)?;
    if aid == issuer.aid {
        return Err(Sw::CONDITIONS);
    }
    let Some(target) = domains.find(|sd| sd.aid == aid) else {
        return Ok(None);
    };
    if c.p1 != 0x40 {
        return Err(Sw::PARAM);
    }
    if c.le.is_some() {
        return Err(Sw::LENGTH);
    }
    let state = target.life_cycle;
    if c.p2 & 0x80 != 0 && target.privileges.get(1).is_some_and(|p| p & 2 != 0) {
        return Err(Sw::CONDITIONS);
    }
    if actor.aid == aid {
        return match (state, c.p2) {
            (7, 15) => Ok(Some(DomainChange::Personalize)),
            (7 | 15, next) if next & 0xf3 == 0x83 => Ok(Some(DomainChange::Lock)),
            _ => Err(Sw::CONDITIONS),
        };
    }
    // GP §§5.3.2.4, 9.6.2. An authorized ancestor or Global Lock holder
    // may change the lock bit. The other bits in P2 are ignored.
    if actor.life_cycle != 15 || !may_lock(actor, profile, aid) {
        return Err(Sw(0x6982));
    }
    match (state & 0x80 != 0, c.p2 & 0x80 != 0) {
        (false, true) => Ok(Some(DomainChange::Lock)),
        (true, false) => Ok(Some(DomainChange::Unlock)),
        _ => Err(Sw::CONDITIONS),
    }
}

fn may_lock(domain: &SecurityDomain<'_>, profile: &CardProfile, aid: &[u8]) -> bool {
    domain
        .privileges
        .get(1)
        .is_some_and(|byte| byte & 0x08 != 0)
        || visible_entries(profile, Some(domain.aid), 0x40)
            .iter()
            .any(|entry| entry.aid == aid)
}

fn set_applet_status(
    domain: &SecurityDomain<'_>,
    profile: &CardProfile,
    c: &Command<'_>,
    aid: &[u8],
) -> Result<()> {
    if c.p1 != 0x40 {
        return Err(Sw::PARAM);
    }
    if c.le.is_some() {
        return Err(Sw::LENGTH);
    }
    if !(5..=16).contains(&aid.len()) {
        return Err(Sw::DATA);
    }
    let app = profile
        .image
        .applets
        .iter()
        .find(|app| app.aid() == aid)
        .ok_or(Sw::UNKNOWN)?;
    // GP §9.6.2: an ancestor SD or a holder of Global Lock may lock/unlock.
    // The installer currently accepts only ordinary, unprivileged Java Card instances.
    if !may_lock(domain, profile, aid) {
        return Err(Sw(0x6982));
    }
    app.set_locked(c.p2 & 0x80 != 0)
        .then_some(())
        .ok_or(Sw::CONDITIONS)
}

#[cfg(test)]
mod tests;
