//! Amendment F §8 binds pending installations to one secure session.
use super::{content::RegistryChange, wire, Card, Result, Sw};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};

type ChannelKey = (u8, u8);

#[derive(Default)]
pub(crate) struct Transactions {
    channels: BTreeMap<ChannelKey, Pending>,
    pub(crate) modified: bool,
}

struct Pending {
    iccid: [u8; 10],
    objects: Vec<Installation>,
}

pub(super) struct Installation {
    aid: Vec<u8>,
    // Reserve the journal entry needed to retire a pending SSD even on a full card.
    reserve: u32,
}

struct Dependencies<'a> {
    local: &'a [Installation],
    foreign: BTreeSet<&'a [u8]>,
}

impl Dependencies<'_> {
    fn check(&self, aid: &[u8]) -> Result<()> {
        if self.foreign.contains(aid) {
            Err(Sw::CONDITIONS)
        } else {
            Ok(())
        }
    }

    fn transfer(&self, aid: &[u8], destination: &[u8]) -> Result<()> {
        self.check(destination)?;
        // The destination must still exist when a dependent is rolled back.
        if let Some(i) = self.local.iter().position(|o| o.aid == destination) {
            if !self.local[i + 1..].iter().any(|o| o.aid == aid) {
                return Err(Sw::CONDITIONS);
            }
        }
        Ok(())
    }

    fn inspect(&self, mut record: &[u8]) -> Result<Option<Installation>> {
        use vesta_profile::security_domain as sd;
        let (tag, mut fields) = wire::take(&mut record)?;
        if tag == u16::from(sd::EXTRADITE_FROM_RECORD) {
            wire::field(&mut fields, 0x4f)?;
            return self.inspect(fields);
        }
        let (aid, reserve) = match u8::try_from(tag).ok() {
            Some(0xa1) => {
                let aid = wire::field(&mut fields, 0x4f)?;
                self.check(wire::field(&mut fields, 0x4f)?)?;
                if !self.foreign.is_empty() {
                    let cap = wire::field(&mut fields, 0xc4)?;
                    vesta_profile::check_import_access(cap, &self.foreign)
                        .map_err(super::registry_error)?;
                }
                (aid, 0)
            }
            Some(0xa2 | sd::INSTALL_DOMAIN_RECORD | sd::SCP11C_INSTALL_DOMAIN_RECORD) => {
                let domain = tag != 0xa2;
                let mut object = wire::field(&mut fields, if domain { 0xa1 } else { 0x30 })?;
                self.check(wire::field(&mut object, 0x4f)?)?; // package
                wire::field(&mut object, 0x4f)?; // module
                let aid = wire::field(&mut object, 0x4f)?;
                self.check(wire::field(&mut object, 0x4f)?)?; // associated SD
                (aid, if domain { 2 + aid.len() as u32 } else { 0 })
            }
            Some(
                sd::EXTRADITE_APPLET_RECORD
                | sd::EXTRADITE_LOAD_RECORD
                | sd::EXTRADITE_CHANNEL_RECORD
                | sd::EXTRADITE_RFM_RECORD,
            ) => {
                let aid = wire::field(&mut fields, 0x4f)?;
                self.transfer(aid, wire::field(&mut fields, 0x4f)?)?;
                return Ok(None);
            }
            _ => return Ok(None),
        };
        Ok(Some(Installation {
            aid: aid.into(),
            reserve,
        }))
    }
}

impl Transactions {
    // Prevent new external dependencies on objects that another session can roll back.
    pub(super) fn prepare(
        &self,
        iccid: [u8; 10],
        actor: Option<ChannelKey>,
        change: &RegistryChange,
    ) -> Result<Vec<Installation>> {
        if self.channels.is_empty() {
            return Ok(Vec::new());
        }
        let mut deps = Dependencies {
            local: &[],
            foreign: BTreeSet::new(),
        };
        for (&channel, p) in &self.channels {
            if p.iccid == iccid {
                if Some(channel) == actor {
                    deps.local = &p.objects;
                } else {
                    deps.foreign
                        .extend(p.objects.iter().map(|o| o.aid.as_slice()));
                }
            }
        }
        let mut created = Vec::new();
        let mut inspect = |record: &[u8]| -> Result<()> {
            let installation = deps.inspect(record)?;
            if actor.is_some() {
                created.extend(installation);
            }
            Ok(())
        };
        match change {
            RegistryChange::ProfileRecord(record) => inspect(record)?,
            RegistryChange::LoadAndInstall { load, instance } => {
                inspect(load)?;
                inspect(instance)?;
            }
            RegistryChange::AraClientTransfer { aid, destination } => {
                deps.transfer(aid, destination)?
            }
        }
        Ok(created)
    }
}

pub(super) fn reserve(objects: &[Installation]) -> u32 {
    objects.iter().map(|o| o.reserve).sum()
}

impl Transactions {
    pub(super) fn begin(&mut self, channel: ChannelKey, iccid: [u8; 10]) {
        self.channels.insert(
            channel,
            Pending {
                iccid,
                objects: Vec::new(),
            },
        );
    }

    pub(super) fn mark(&mut self, channel: ChannelKey, objects: Vec<Installation>) {
        if !objects.is_empty() {
            self.channels
                .get_mut(&channel)
                .expect("active content transaction")
                .objects
                .extend(objects);
            self.modified = true;
        }
    }

    pub(super) fn commit(&mut self, channel: ChannelKey) -> u32 {
        self.channels.remove(&channel).map_or(0, |pending| {
            self.modified |= !pending.objects.is_empty();
            reserve(&pending.objects)
        })
    }
}

impl Card {
    /// Ordered objects that must be removed on recovery if their session has ended.
    pub fn pending_content(&self) -> impl Iterator<Item = ([u8; 10], &[u8])> {
        self.content_transactions
            .channels
            .values()
            .flat_map(|pending| {
                pending
                    .objects
                    .iter()
                    .map(|o| (pending.iccid, o.aid.as_slice()))
            })
    }

    /// NVM reserved for rollback records while the corresponding installation is pending.
    pub fn pending_content_reservation(&self) -> u32 {
        self.content_transactions
            .channels
            .values()
            .map(|p| reserve(&p.objects))
            .sum()
    }

    /// Whether the host must checkpoint pending installations in the APDU transaction.
    pub fn pending_content_modified(&self) -> bool {
        self.content_transactions.modified
    }

    /// Remove one persisted pending installation after a cold restart.
    pub fn rollback_pending_content(&mut self, iccid: [u8; 10], aid: &[u8]) -> Result<()> {
        let Some(index) = self.profiles.iter().position(|p| p.wire_iccid() == iccid) else {
            return Ok(());
        };
        let img = &self.profiles[index].image;
        let app = img.applets.iter().position(|app| app.aid() == aid);
        let charge = if let Some(slot) = app {
            img.applets[slot]
                .deletion_size_change()
                .ok_or(Sw::CONDITIONS)?
        } else if let Some(change) = img.load_deletion_size_change(aid) {
            change
        } else if img.security_domains().any(|domain| domain.aid == aid) {
            (2 + aid.len()) as i32
        } else {
            return Ok(());
        };
        let active = self.profiles[index].enabled_on(self.port.number);
        if active {
            for channel in self
                .port
                .channels
                .iter_mut()
                .flatten()
                .filter(|ch| ch.aid == aid)
            {
                *channel = Default::default();
            }
        }
        let profile = &mut self.profiles[index];
        let quota = crate::FileQuota::new(profile, charge, self.free_nvm_bytes)?;
        let old_ram = profile.image.profile_memory_charge().volatile;
        if app.is_some() {
            profile.image.rollback_gp_instance(aid)
        } else if profile.image.dynamic_load_size(aid).is_some() {
            profile.image.delete_gp_load(aid)
        } else {
            profile.image.rollback_gp_domain(aid)
        }
        .map_err(|_| Sw::CONDITIONS)?;
        self.free_ram_bytes = self
            .free_ram_bytes
            .saturating_add(old_ram.saturating_sub(profile.image.profile_memory_charge().volatile));
        quota.settle(profile, &mut self.free_nvm_bytes);
        if let Some(slot) = app.filter(|_| active) {
            self.reindex_applet_channels(&[slot]);
        }
        Ok(())
    }

    pub(crate) fn reconcile_content_transactions(&mut self) -> Result<()> {
        if self.content_transactions.channels.is_empty() {
            return Ok(());
        }
        let keys: Vec<_> = self.content_transactions.channels.keys().copied().collect();
        for key @ (port, channel) in keys {
            let live = core::iter::once(&self.port)
                .chain(&self.other_ports)
                .find(|p| p.number == port)
                .and_then(|p| p.channels[usize::from(channel)].as_ref())
                .and_then(|ch| ch.domain.as_ref())
                .is_some_and(|sd| sd.content_transaction && sd.secure.is_some());
            if live {
                // A later install may reuse an AID deleted during the script.
                let pending = self.content_transactions.channels.get_mut(&key).unwrap();
                let n = pending.objects.len();
                if let Some(p) = self
                    .profiles
                    .iter()
                    .find(|p| p.wire_iccid() == pending.iccid)
                {
                    pending.objects.retain(|object| {
                        let present = !p.gp_aid_available(&object.aid);
                        if !present {
                            self.free_nvm_bytes += object.reserve;
                        }
                        present
                    });
                }
                self.content_transactions.modified |= n != pending.objects.len();
            } else {
                let current = self.port.number;
                self.select_port(port)?;
                let result = self.abort_content(key);
                self.select_port(current)?;
                result?;
            }
        }
        Ok(())
    }

    fn abort_content(&mut self, key: ChannelKey) -> Result<()> {
        while let Some((iccid, aid, reserved)) =
            self.content_transactions.channels.get(&key).and_then(|p| {
                p.objects
                    .last()
                    .map(|o| (p.iccid, o.aid.clone(), o.reserve))
            })
        {
            self.free_nvm_bytes += reserved;
            if let Err(error) = self.rollback_pending_content(iccid, &aid) {
                self.free_nvm_bytes -= reserved;
                return Err(error);
            }
            self.content_transactions
                .channels
                .get_mut(&key)
                .unwrap()
                .objects
                .pop();
            self.content_transactions.modified = true;
        }
        self.content_transactions.commit(key);
        Ok(())
    }
}
