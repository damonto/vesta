//! GlobalPlatform Amendment C §9. A child grant consumes the parent's grant
//! independently for each memory type. The encoded domain record already
//! occupies NVM in the profile package or GP journal.
use super::{required, take, Error, InstalledProfile, Result};
use crate::security_domain::{LoadMemory, MemoryQuota, SecurityDomain};
use alloc::{collections::BTreeMap, vec::Vec};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DomainGrant {
    pub nonvolatile: Option<u32>,
    pub volatile: Option<u32>,
}

#[derive(Clone, Copy)]
pub(crate) enum DomainParameterMode {
    Profile,
    Install,
    Resize,
}

struct DomainParameters {
    grant: DomainGrant,
    quota: MemoryQuota,
}

impl DomainParameters {
    fn parse(mut fields: &[u8], purpose: DomainParameterMode) -> Result<Self> {
        let mut grant = DomainGrant::default();
        let mut quota = MemoryQuota::default();
        let quotas = matches!(
            purpose,
            DomainParameterMode::Install | DomainParameterMode::Profile
        );
        if fields.first() == Some(&0xef) {
            let mut system = required(&mut fields, 0xef)?;
            while !system.is_empty() {
                let (tag, value) = take(&mut system)?;
                let slot = match tag {
                    0x82 => &mut grant.volatile,
                    0x83 => &mut grant.nonvolatile,
                    0xc7 | 0xc8 | 0xd7 | 0xd8 if quotas => {
                        quota.read_parameter(tag, value)?;
                        continue;
                    }
                    _ if !matches!(purpose, DomainParameterMode::Profile) => {
                        return Err(Error::Unsupported)
                    }
                    _ => continue,
                };
                let bytes = match value {
                    [a, b] => u16::from_be_bytes([*a, *b]).into(),
                    [a, b, c, d] => u32::from_be_bytes([*a, *b, *c, *d]),
                    _ => return Err(Error::Encoding),
                };
                if slot.replace(bytes).is_some() {
                    return Err(Error::Encoding);
                }
            }
        }
        let quota = quota.normalize();
        quota.validate()?;
        Ok(Self { grant, quota })
    }
}

// Card commands serialize changes to an account. Standard builds allow the
// card and its Java objects to move between executor threads.
#[derive(Default)]
struct Remaining {
    #[cfg(feature = "std")]
    bytes: core::sync::atomic::AtomicU32,
    #[cfg(not(feature = "std"))]
    bytes: core::cell::Cell<u32>,
}

impl Remaining {
    fn get(&self) -> u32 {
        #[cfg(feature = "std")]
        {
            self.bytes.load(core::sync::atomic::Ordering::Relaxed)
        }
        #[cfg(not(feature = "std"))]
        {
            self.bytes.get()
        }
    }

    fn set(&self, value: u32) {
        #[cfg(feature = "std")]
        self.bytes
            .store(value, core::sync::atomic::Ordering::Relaxed);
        #[cfg(not(feature = "std"))]
        self.bytes.set(value);
    }
}

#[derive(Clone, Default)]
pub(crate) struct JavaGrant {
    nonvolatile: Option<crate::Shared<Remaining>>,
    volatile: Option<crate::Shared<Remaining>>,
}

impl JavaGrant {
    pub(crate) fn limit(&self, previous: LoadMemory) -> DomainGrant {
        DomainGrant {
            nonvolatile: self
                .nonvolatile
                .as_ref()
                .map(|r| r.get() + previous.nonvolatile),
            volatile: self.volatile.as_ref().map(|r| r.get() + previous.volatile),
        }
    }

    pub(crate) fn replace(&self, previous: LoadMemory, next: LoadMemory) -> Result<()> {
        let capacity = self.limit(previous);
        if capacity.nonvolatile.is_some_and(|n| next.nonvolatile > n)
            || capacity.volatile.is_some_and(|n| next.volatile > n)
        {
            return Err(Error::InsufficientMemory);
        }
        if let (Some(account), Some(limit)) = (&self.nonvolatile, capacity.nonvolatile) {
            account.set(limit - next.nonvolatile);
        }
        if let (Some(account), Some(limit)) = (&self.volatile, capacity.volatile) {
            account.set(limit - next.volatile);
        }
        Ok(())
    }
}

#[derive(Default)]
struct Ledger {
    // AID -> (assigned amount, unused bytes).
    accounts: BTreeMap<Vec<u8>, (u32, crate::Shared<Remaining>)>,
}

struct Allocation {
    parent: Option<Vec<u8>>,
    debit: u32,
    grant: Option<(u32, u32)>,
    unused: u32,
}

impl Ledger {
    fn unused(&self) -> u32 {
        self.accounts
            .values()
            .map(|(_, remaining)| remaining.get())
            .sum()
    }

    fn read(&self, aid: &[u8]) -> Option<(u32, u32)> {
        self.accounts
            .get(aid)
            .map(|(amount, free)| (*amount, free.get()))
    }

    fn change_usage(&self, chain: &[&[u8]], old: u32, new: u32) -> Result<Option<(Vec<u8>, u32)>> {
        let Some((aid, (amount, remaining))) = chain
            .iter()
            .find_map(|aid| self.accounts.get_key_value(*aid))
        else {
            return Ok(None);
        };
        let free = i64::from(remaining.get()) + i64::from(old) - i64::from(new);
        if !(0..=i64::from(*amount)).contains(&free) {
            return Err(Error::InsufficientMemory);
        }
        Ok(Some((aid.clone(), free as u32)))
    }

    fn commit_usage(&mut self, change: Option<(Vec<u8>, u32)>) {
        if let Some((aid, next)) = change {
            let (_, free) = self.accounts.get_mut(&aid).expect("validated grant");
            free.set(next);
        }
    }

    fn allocate(&self, ancestors: &[&[u8]], grant: Option<u32>, bytes: u32) -> Result<Allocation> {
        let parent = ancestors
            .iter()
            .find(|aid| self.accounts.contains_key(**aid))
            .copied();
        let debit = grant.unwrap_or(bytes);
        let mut unused = self.unused();
        if let Some((amount, free)) = parent.and_then(|aid| self.accounts.get(aid)) {
            if debit > free.get() || grant.is_some_and(|g| g >= *amount) {
                return Err(Error::InsufficientMemory);
            }
            unused -= debit;
        }
        let grant = grant
            .map(|amount| {
                let free = amount.checked_sub(bytes).ok_or(Error::InsufficientMemory)?;
                unused = unused.checked_add(free).ok_or(Error::InsufficientMemory)?;
                Ok((amount, free))
            })
            .transpose()?;
        Ok(Allocation {
            parent: parent.map(Vec::from),
            debit,
            grant,
            unused,
        })
    }

    fn resize(&self, aid: &[u8], ancestors: &[&[u8]], updated: Option<u32>) -> Result<Allocation> {
        let Some(amount) = updated else {
            return Ok(Allocation {
                parent: None,
                debit: 0,
                grant: None,
                unused: self.unused(),
            });
        };
        let (previous, free) = self.read(aid).ok_or(Error::Unsupported)?;
        let consumed = previous - free;
        let next_free = amount
            .checked_sub(consumed)
            .ok_or(Error::InsufficientMemory)?;
        let parent = ancestors
            .iter()
            .find(|aid| self.accounts.contains_key(**aid))
            .copied();
        let extra = amount.saturating_sub(previous);
        let unused = if let Some((limit, balance)) = parent.and_then(|p| self.accounts.get(p)) {
            if amount >= *limit || extra > balance.get() {
                return Err(Error::InsufficientMemory);
            }
            self.unused()
        } else {
            (self.unused() - free)
                .checked_add(next_free)
                .ok_or(Error::InsufficientMemory)?
        };
        Ok(Allocation {
            parent: parent.map(Vec::from),
            debit: extra,
            grant: Some((amount, next_free)),
            unused,
        })
    }

    fn commit_resize(&mut self, aid: &[u8], change: Allocation) {
        if let (Some(parent), Some((amount, _))) = (&change.parent, change.grant) {
            let previous = self.accounts[aid].0;
            let balance = &self.accounts[parent].1;
            balance.set(balance.get() + previous.saturating_sub(amount));
        }
        self.commit(aid, change);
    }

    fn commit(&mut self, aid: &[u8], change: Allocation) {
        if let Some(parent) = change.parent {
            let free = &self.accounts[&parent].1;
            free.set(free.get() - change.debit);
        }
        if let Some((amount, remaining)) = change.grant {
            let account = self.accounts.entry(aid.to_vec()).or_default();
            account.0 = amount;
            account.1.set(remaining);
        }
    }

    fn release(&mut self, aid: &[u8], ancestors: &[Vec<u8>], bytes: u32) {
        let debit = self
            .accounts
            .remove(aid)
            .map_or(bytes, |(amount, _)| amount);
        if let Some((_, remaining)) = ancestors.iter().find_map(|id| self.accounts.get(id)) {
            remaining.set(remaining.get() + debit);
        }
    }
}

#[derive(Clone, Copy)]
struct PrivateNvm {
    limit: u32,
    reserved: u32,
    used: u32,
}

impl PrivateNvm {
    fn unused(self) -> u32 {
        self.reserved.saturating_sub(self.used)
    }
}

#[derive(Default)]
struct KeyAllocation {
    bytes: u32,
    modified: bool,
}

#[derive(Default)]
pub(crate) struct DomainMemory {
    nonvolatile: Ledger,
    volatile: Ledger,
    private_ram: BTreeMap<Vec<u8>, u32>,
    reserved_ram: u32,
    private_nvm: BTreeMap<Vec<u8>, PrivateNvm>,
    unused_private_nvm: u32,
    key_allocations: BTreeMap<Vec<u8>, KeyAllocation>,
}

impl DomainMemory {
    pub(crate) fn java_grant<'a>(
        &self,
        owner: Option<&[u8]>,
        domains: impl Iterator<Item = SecurityDomain<'a>>,
    ) -> Result<JavaGrant> {
        if !self.has_grants() {
            return Ok(JavaGrant::default());
        }
        let parents: Vec<_> = domains.map(|sd| (sd.aid, sd.parent)).collect();
        let issuer = parents.first().ok_or(Error::Conflict)?.0;
        let mut aid = owner.unwrap_or(issuer);
        let mut grant = JavaGrant::default();
        for _ in 0..parents.len() {
            if grant.nonvolatile.is_none() {
                grant.nonvolatile = self.nonvolatile.accounts.get(aid).map(|(_, r)| r.clone());
            }
            if grant.volatile.is_none() {
                grant.volatile = self.volatile.accounts.get(aid).map(|(_, r)| r.clone());
            }
            if aid == issuer || (grant.nonvolatile.is_some() && grant.volatile.is_some()) {
                return Ok(grant);
            }
            let (_, parent) = parents
                .iter()
                .find(|(id, _)| *id == aid)
                .ok_or(Error::Conflict)?;
            aid = parent.unwrap_or(issuer);
        }
        Err(Error::Conflict)
    }

    pub(crate) fn has_grants(&self) -> bool {
        !self.volatile.accounts.is_empty() || !self.nonvolatile.accounts.is_empty()
    }
}

impl InstalledProfile {
    /// True when an installed security domain declares private memory requirements.
    pub fn has_domain_instance_quota(&self) -> bool {
        !self.domain_memory.private_ram.is_empty() || !self.domain_memory.private_nvm.is_empty()
    }

    pub fn domain_grant(&self, aid: &[u8]) -> Option<DomainGrant> {
        self.domain_grant_amounts(aid, |(granted, _)| granted)
    }

    /// Unspent cumulative grants assigned to this domain, after reservations
    /// and allocations charged to it and its descendants (GP Amendment C §9).
    pub fn remaining_domain_grant(&self, aid: &[u8]) -> Option<DomainGrant> {
        self.domain_grant_amounts(aid, |(_, remaining)| remaining)
    }

    fn domain_grant_amounts(
        &self,
        aid: &[u8],
        amount: fn((u32, u32)) -> u32,
    ) -> Option<DomainGrant> {
        let grant = DomainGrant {
            nonvolatile: self.domain_memory.nonvolatile.read(aid).map(amount),
            volatile: self.domain_memory.volatile.read(aid).map(amount),
        };
        (grant != DomainGrant::default()).then_some(grant)
    }

    /// Unconsumed reservations, additional to the UPP, journal and instance heap.
    pub fn domain_memory_reservation(&self) -> LoadMemory {
        LoadMemory {
            nonvolatile: self.domain_memory.nonvolatile.unused()
                + self.domain_memory.unused_private_nvm,
            volatile: self.domain_memory.volatile.unused() + self.domain_memory.reserved_ram,
        }
    }

    /// Persistent space a domain may allocate, including its unspent private
    /// reservation. A domain covered by a cumulative grant can spend only
    /// that grant, even when other card memory is free.
    pub fn domain_private_nvm_capacity(&self, aid: &[u8], free: u32) -> Result<u32> {
        let enclosed = self.enclosing_nvm_grant(aid)?;
        let pool = enclosed.map_or(free, |id| {
            self.domain_memory.nonvolatile.accounts[id].1.get()
        });
        Ok(self.domain_memory.private_nvm.get(aid).map_or(pool, |own| {
            (own.limit - own.used).min(pool.saturating_add(own.unused()))
        }))
    }

    /// Apply the difference in private key or object storage. The UPP,
    /// GP journal and host key tables already account for the occupied bytes.
    pub(crate) fn resize_private_nvm(&mut self, aid: &[u8], old: u32, new: u32) -> Result<()> {
        let Some(mut own) = self.domain_memory.private_nvm.get(aid).copied() else {
            return self.charge_domain_nvm(aid, old, new);
        };
        let previous_unused = own.unused();
        let previous_total = own.used.max(own.reserved);
        own.used = own
            .used
            .checked_sub(old)
            .and_then(|n| n.checked_add(new))
            .ok_or(Error::InsufficientMemory)?;
        if own.used > own.limit {
            return Err(Error::InsufficientMemory);
        }
        let unused = (self.domain_memory.unused_private_nvm - previous_unused)
            .checked_add(own.unused())
            .ok_or(Error::InsufficientMemory)?;
        self.charge_domain_nvm(aid, previous_total, own.used.max(own.reserved))?;
        self.domain_memory.unused_private_nvm = unused;
        *self
            .domain_memory
            .private_nvm
            .get_mut(aid)
            .expect("existing private allocation") = own;
        Ok(())
    }

    /// Additional physical bytes consumed by committing the authenticated PUT KEY.
    pub fn charge_domain_keys(&mut self, aid: &[u8], bytes: u32) -> Result<u32> {
        if bytes == 0 {
            return Ok(0);
        }
        if !self.domain_memory.private_nvm.contains_key(aid) && !self.has_nvm_grant_in_chain(aid)? {
            return Ok(bytes);
        }
        let total = self
            .domain_memory
            .key_allocations
            .get(aid)
            .map_or(0, |entry| entry.bytes)
            .checked_add(bytes)
            .ok_or(Error::InsufficientMemory)?;
        let previous = self.domain_memory_reservation().nonvolatile;
        self.resize_private_nvm(aid, 0, bytes)?;
        self.domain_memory.key_allocations.insert(
            aid.into(),
            KeyAllocation {
                bytes: total,
                modified: true,
            },
        );
        Ok(bytes - (previous - self.domain_memory_reservation().nonvolatile))
    }

    /// Updated per-domain key totals to persist with the key changes.
    pub fn changed_domain_key_allocations(&self) -> impl Iterator<Item = (&[u8], u32)> {
        self.domain_memory
            .key_allocations
            .iter()
            .filter(|(_, entry)| entry.modified)
            .map(|(aid, entry)| (aid.as_slice(), entry.bytes))
    }

    /// Recover online key storage after restoring the provisioned and GP records.
    pub fn restore_domain_key_allocation(&mut self, aid: &[u8], bytes: u32) -> Result<()> {
        if bytes == 0
            || self.domain_memory.key_allocations.contains_key(aid)
            || !self.domain_memory.private_nvm.contains_key(aid)
                && !self.has_nvm_grant_in_chain(aid)?
        {
            return Err(Error::Encoding);
        }
        self.charge_domain_keys(aid, bytes).map(|_| ())
    }

    pub(crate) fn clear_domain_key_changes(&mut self) {
        for entry in self.domain_memory.key_allocations.values_mut() {
            entry.modified = false;
        }
    }

    pub(crate) fn clear_removed_domain_keys(&mut self, aid: &[u8]) {
        self.domain_memory.key_allocations.remove(aid);
    }

    pub(crate) fn has_charged_domain_keys(&self, aid: &[u8]) -> bool {
        self.domain_memory.key_allocations.contains_key(aid)
    }

    /// Private objects occupy a replaceable GP journal record. Changes to its
    /// size can consume a reservation even when the global free count is zero.
    pub fn private_domain_object_owner<'a>(&self, record: &'a [u8]) -> Result<Option<&'a [u8]>> {
        let Some((aid, _)) = Self::domain_record(record)? else {
            return Ok(None);
        };
        Ok((self.domain_memory.private_nvm.contains_key(aid)
            || self.has_nvm_grant_in_chain(aid)?)
        .then_some(aid))
    }

    fn enclosing_nvm_grant(&self, aid: &[u8]) -> Result<Option<&[u8]>> {
        if self.domain_memory.nonvolatile.accounts.is_empty() {
            return Ok(None);
        }
        Ok(self
            .domain_ancestry(aid)?
            .into_iter()
            .find(|id| self.domain_memory.nonvolatile.accounts.contains_key(*id)))
    }

    fn ara_domain_ancestry(&self) -> Result<Vec<&[u8]>> {
        let owner = self
            .ara_security_domain()
            .or_else(|| self.security_domains().next().map(|sd| sd.aid))
            .ok_or(Error::Conflict)?;
        self.domain_ancestry(owner)
    }

    pub(crate) fn ara_grant_remaining(&self) -> Result<Option<u32>> {
        if self.domain_memory.nonvolatile.accounts.is_empty() {
            return Ok(None);
        }
        Ok(self.ara_domain_ancestry()?.iter().find_map(|id| {
            self.domain_memory
                .nonvolatile
                .accounts
                .get(*id)
                .map(|a| a.1.get())
        }))
    }

    pub(crate) fn charge_ara_grants(
        &mut self,
        before: LoadMemory,
        after: LoadMemory,
    ) -> Result<()> {
        if !self.domain_memory.has_grants() || before == after {
            return Ok(());
        }
        let owners = self.ara_domain_ancestry()?;
        let nv = self.domain_memory.nonvolatile.change_usage(
            &owners,
            before.nonvolatile,
            after.nonvolatile,
        )?;
        let ram =
            self.domain_memory
                .volatile
                .change_usage(&owners, before.volatile, after.volatile)?;
        self.domain_memory.nonvolatile.commit_usage(nv);
        self.domain_memory.volatile.commit_usage(ram);
        Ok(())
    }

    pub(crate) fn has_nvm_grant_in_chain(&self, aid: &[u8]) -> Result<bool> {
        Ok(self.enclosing_nvm_grant(aid)?.is_some())
    }

    /// A provisioned RFM record and a deleted SSD's install record remain in
    /// the UPP or journal. Releasing their bytes back to an enclosing grant
    /// requires free NVM until that grant itself is returned.
    pub fn deletion_reservation_growth(&self, aid: &[u8]) -> Result<u32> {
        if self.domain_memory.nonvolatile.accounts.is_empty() {
            return Ok(0);
        }
        if self.rfm_instances().any(|i| i.aid == aid) {
            return self.rfm_reservation_growth(aid, None);
        }
        if let Some(domain) = self.security_domains().find(|sd| sd.aid == aid) {
            if domain
                .parent
                .is_some_and(|p| p != aid && self.has_nvm_grant_in_chain(p).unwrap_or(false))
            {
                let record = self
                    .provisioning
                    .iter()
                    .find(|r| {
                        r.tag == 0xa6
                            && SecurityDomain::parse(&r.encoded_fields)
                                .is_ok_and(|sd| sd.aid == aid)
                    })
                    .ok_or(Error::Conflict)?;
                return u32::try_from(record.encoded_fields.len()).map_err(|_| Error::Limit);
            }
        }
        Ok(0)
    }

    pub fn record_reservation_growth(&self, mut record: &[u8]) -> Result<u32> {
        if self.domain_memory.nonvolatile.accounts.is_empty()
            || record.first() != Some(&crate::security_domain::EXTRADITE_RFM_RECORD)
        {
            return Ok(0);
        }
        let mut fields = required(
            &mut record,
            u16::from(crate::security_domain::EXTRADITE_RFM_RECORD),
        )?;
        let instance = required(&mut fields, 0x4f)?;
        let destination = required(&mut fields, 0x4f)?;
        self.rfm_reservation_growth(instance, Some(destination))
    }

    fn rfm_reservation_growth(&self, aid: &[u8], destination: Option<&[u8]>) -> Result<u32> {
        let (source, bytes) = self.rfm_storage(aid)?;
        if self.has_nvm_grant_in_chain(&source)?
            && !destination
                .map(|d| self.has_nvm_grant_in_chain(d))
                .transpose()?
                .unwrap_or(false)
        {
            return Ok(bytes + self.rfm_changes.get(aid).map_or(0, |c| c.bytes as u32));
        }
        Ok(0)
    }

    /// Apply a change in registry or content storage to the closest enclosing
    /// NVM grant. The journal already includes the same bytes in global NVM.
    pub(crate) fn charge_domain_nvm(
        &mut self,
        owner: &[u8],
        before: u32,
        after: u32,
    ) -> Result<()> {
        self.move_domain_nvm(owner, before, owner, after)
    }

    pub(crate) fn move_domain_nvm(
        &mut self,
        source: &[u8],
        before: u32,
        destination: &[u8],
        after: u32,
    ) -> Result<()> {
        if self.domain_memory.nonvolatile.accounts.is_empty() {
            return Ok(());
        }
        let mut deltas = BTreeMap::<Vec<u8>, i64>::new();
        if let Some(owner) = self.enclosing_nvm_grant(source)? {
            deltas.insert(owner.into(), i64::from(before));
        }
        if let Some(owner) = self.enclosing_nvm_grant(destination)? {
            *deltas.entry(owner.into()).or_default() -= i64::from(after);
        }
        let ledger = &mut self.domain_memory.nonvolatile;
        let mut total = i64::from(ledger.unused());
        for (aid, delta) in &deltas {
            let (amount, free) = ledger.read(aid).expect("existing account");
            if !(0..=i64::from(amount)).contains(&(i64::from(free) + delta)) {
                return Err(Error::InsufficientMemory);
            }
            total += delta;
        }
        u32::try_from(total).map_err(|_| Error::InsufficientMemory)?;
        for (aid, delta) in deltas {
            let account = ledger.accounts.get_mut(&aid).expect("existing ancestor");
            account.1.set((i64::from(account.1.get()) + delta) as u32);
        }
        Ok(())
    }

    pub(crate) fn record_domain_grant(
        &mut self,
        domain: &SecurityDomain<'_>,
        encoded_size: usize,
        mode: DomainParameterMode,
        available: Option<LoadMemory>,
    ) -> Result<()> {
        let params = DomainParameters::parse(domain.instance_options, mode)?;
        let grant = params.grant;
        let quota = params.quota;
        let ram_reservation = quota.reserved_volatile.or(quota.volatile.map(|_| 0));
        if grant == DomainGrant::default() && !quota.specified() && !self.domain_memory.has_grants()
        {
            return Ok(());
        }
        let parent = domain
            .parent
            .or_else(|| self.security_domains().next().map(|d| d.aid));
        let ancestors = parent
            .filter(|aid| *aid != domain.aid)
            .map(|aid| self.domain_ancestry(aid))
            .transpose()?
            .unwrap_or_default();
        let base = u32::try_from(encoded_size).map_err(|_| Error::Limit)?;
        let own = (quota.nonvolatile.is_some() || quota.reserved_nonvolatile.is_some()).then_some(
            PrivateNvm {
                limit: quota.nonvolatile.unwrap_or(u32::MAX),
                reserved: quota.reserved_nonvolatile.unwrap_or(0),
                used: base,
            },
        );
        if own.is_some_and(|p| p.used > p.limit) {
            return Err(Error::InsufficientMemory);
        }
        let private_unused = self
            .domain_memory
            .unused_private_nvm
            .checked_add(own.map_or(0, PrivateNvm::unused))
            .ok_or(Error::InsufficientMemory)?;
        let nv = self.domain_memory.nonvolatile.allocate(
            &ancestors,
            grant.nonvolatile,
            own.map_or(base, |p| p.used.max(p.reserved)),
        )?;
        let total_nv = nv
            .unused
            .checked_add(private_unused)
            .ok_or(Error::InsufficientMemory)?;
        let ram = self.domain_memory.volatile.allocate(
            &ancestors,
            grant.volatile,
            ram_reservation.unwrap_or(0),
        )?;
        let reserved_ram = self
            .domain_memory
            .reserved_ram
            .checked_add(ram_reservation.unwrap_or(0))
            .ok_or(Error::InsufficientMemory)?;
        let total_ram = ram
            .unused
            .checked_add(reserved_ram)
            .ok_or(Error::InsufficientMemory)?;
        if let Some(pool) = available {
            pool.checked_sub(LoadMemory {
                nonvolatile: total_nv,
                volatile: total_ram,
            })?;
        }
        if let Some(own) = own {
            self.domain_memory
                .private_nvm
                .insert(domain.aid.into(), own);
            self.domain_memory.unused_private_nvm = private_unused;
        }
        if let Some(bytes) = ram_reservation {
            self.domain_memory
                .private_ram
                .insert(domain.aid.into(), bytes);
            self.domain_memory.reserved_ram = reserved_ram;
        }
        self.domain_memory.nonvolatile.commit(domain.aid, nv);
        self.domain_memory.volatile.commit(domain.aid, ram);
        Ok(())
    }

    pub(crate) fn resize_domain_grant(
        &mut self,
        mut record: &[u8],
        pool: Option<LoadMemory>,
    ) -> Result<()> {
        let aid = required(&mut record, 0x4f)?;
        let parameters = record;
        required(&mut record, 0xef)?;
        let update = DomainParameters::parse(parameters, DomainParameterMode::Resize)?.grant;
        if !record.is_empty() || update == DomainGrant::default() {
            return Err(Error::Encoding);
        }
        let chain = self.domain_ancestry(aid)?;
        let parents = &chain[1..];
        let nv = self
            .domain_memory
            .nonvolatile
            .resize(aid, parents, update.nonvolatile)?;
        let ram = self
            .domain_memory
            .volatile
            .resize(aid, parents, update.volatile)?;
        // A direct child grant must remain strictly smaller, even when no
        // additional overhead is charged to the parent's volatile account.
        for child in self
            .security_domains()
            .filter(|d| d.aid != aid && self.domain_grant(d.aid).is_some())
        {
            if self.domain_ancestry(child.aid)?.contains(&aid) {
                let g = self.domain_grant(child.aid).expect("filtered grant");
                if g.volatile.zip(update.volatile).is_some_and(|(c, p)| c >= p)
                    || g.nonvolatile
                        .zip(update.nonvolatile)
                        .is_some_and(|(c, p)| c >= p)
                {
                    return Err(Error::InsufficientMemory);
                }
            }
        }
        let total_nv = nv
            .unused
            .checked_add(self.domain_memory.unused_private_nvm)
            .ok_or(Error::InsufficientMemory)?;
        let total_ram = ram
            .unused
            .checked_add(self.domain_memory.reserved_ram)
            .ok_or(Error::InsufficientMemory)?;
        if let Some(pool) = pool {
            pool.checked_sub(LoadMemory {
                nonvolatile: total_nv,
                volatile: total_ram,
            })?;
        }
        self.domain_memory.nonvolatile.commit_resize(aid, nv);
        self.domain_memory.volatile.commit_resize(aid, ram);
        Ok(())
    }

    pub(crate) fn release_domain_grant(&mut self, aid: &[u8], bytes: usize) -> Result<()> {
        if self.domain_memory.has_grants() {
            let ancestors: Vec<Vec<u8>> = self
                .domain_ancestry(aid)?
                .into_iter()
                .skip(1)
                .map(Vec::from)
                .collect();
            self.domain_memory.nonvolatile.release(
                aid,
                &ancestors,
                self.domain_memory
                    .private_nvm
                    .get(aid)
                    .map(|p| p.used.max(p.reserved))
                    .unwrap_or(u32::try_from(bytes).map_err(|_| Error::Limit)?),
            );
            self.domain_memory.volatile.release(
                aid,
                &ancestors,
                self.domain_memory
                    .private_ram
                    .get(aid)
                    .copied()
                    .unwrap_or(0),
            );
        }
        if let Some(own) = self.domain_memory.private_nvm.remove(aid) {
            self.domain_memory.unused_private_nvm -= own.unused();
        }
        if let Some(reserved) = self.domain_memory.private_ram.remove(aid) {
            self.domain_memory.reserved_ram -= reserved;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_and_java_allocations_share_the_same_remaining_grant() {
        let mut nvm = Ledger::default();
        let mut ram = Ledger::default();
        nvm.commit(b"owner", nvm.allocate(&[], Some(100), 10).unwrap());
        ram.commit(b"owner", ram.allocate(&[], Some(50), 0).unwrap());
        let owner = b"owner".as_slice();
        let client = JavaGrant {
            nonvolatile: Some(nvm.accounts[owner].1.clone()),
            volatile: Some(ram.accounts[owner].1.clone()),
        };
        let charged = LoadMemory {
            nonvolatile: 21,
            volatile: 7,
        };
        client.replace(LoadMemory::ZERO, charged).unwrap();
        assert_eq!((nvm.unused(), ram.unused()), (69, 43));
        assert!(matches!(
            nvm.allocate(&[owner], None, 70),
            Err(Error::InsufficientMemory)
        ));
        let excessive = LoadMemory {
            nonvolatile: 32,
            volatile: 51,
        };
        assert_eq!(
            client.replace(charged, excessive),
            Err(Error::InsufficientMemory)
        );
        assert_eq!((nvm.unused(), ram.unused()), (69, 43));
        assert!(matches!(
            nvm.resize(owner, &[], Some(30)),
            Err(Error::InsufficientMemory)
        ));
        nvm.commit_resize(owner, nvm.resize(owner, &[], Some(50)).unwrap());
        assert_eq!(client.limit(charged).nonvolatile, Some(40));
        client.replace(charged, LoadMemory::ZERO).unwrap();
        assert_eq!((nvm.unused(), ram.unused()), (40, 50));
    }

    #[test]
    fn child_domains_share_the_ancestor_reservation() {
        let mut ledger = Ledger::default();
        ledger.commit(b"root", ledger.allocate(&[], Some(100), 10).unwrap());
        ledger.commit(b"first", ledger.allocate(&[b"root"], Some(50), 8).unwrap());
        assert_eq!(ledger.unused(), 82);
        assert!(matches!(
            ledger.allocate(&[b"root"], Some(45), 5),
            Err(Error::InsufficientMemory)
        ));
        ledger.commit(
            b"leaf",
            ledger.allocate(&[b"first", b"root"], None, 32).unwrap(),
        );
        assert_eq!(ledger.unused(), 50);
        ledger.release(b"leaf", &[b"first".to_vec(), b"root".to_vec()], 32);
        ledger.release(b"first", &[b"root".to_vec()], 8);
        assert_eq!(ledger.unused(), 90);
        assert_eq!(ledger.accounts[b"root".as_slice()].1.get(), 90);
    }
}
