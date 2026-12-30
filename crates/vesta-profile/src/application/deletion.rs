//! GP instance and load file removal and the corresponding registry journal changes.
use super::*;

// The UPP remains immutable. Replay deletions before any LOAD or INSTALL
// that reuses the original AID.
const DELETE_PROFILE_INSTANCE: u8 = 0x89;
const DELETE_PROFILE_LOAD: u8 = 0x8a;
const DELETE_PROFILE_RFM: u8 = 0x8b;
// The fixed ARA-M AID needs no payload in its deletion record.
pub(crate) const DELETE_ARA_MASTER: [u8; 2] = [0x8c, 0];

fn deletion_record(tag: u8, aid: &[u8]) -> Vec<u8> {
    let mut record = alloc::vec![tag, aid.len() as u8];
    record.extend_from_slice(aid);
    record
}

fn deleted_aid(record: &[u8], tag: u8) -> Result<Option<&[u8]>> {
    if record.first() != Some(&tag) {
        return Ok(None);
    }
    let [_, len @ 5..=16, aid @ ..] = record else {
        return Err(Error::Encoding);
    };
    if aid.len() != usize::from(*len) {
        return Err(Error::Encoding);
    }
    Ok(Some(aid))
}

#[derive(Default)]
pub(super) struct InstanceRecords {
    // The online INSTALL (if any), then make-selectable and registry updates.
    records: Vec<Vec<u8>>,
    new_implicit_channels: Vec<u8>,
}

impl Applet {
    pub(crate) fn installed_online(&self) -> bool {
        self.gp_records
            .records
            .first()
            .is_some_and(|record| record.first() == Some(&0xa2))
    }

    /// Signed change to journal size, including replacement ISD registrations.
    pub fn deletion_size_change(&self) -> Option<i32> {
        let mut change = if self.installed_online() {
            0
        } else {
            2 + i32::try_from(self.aid().len()).ok()?
        };
        change += i32::try_from(self.gp_records.new_implicit_channels.len()).ok()? * 3;
        self.gp_records.records.iter().try_fold(change, |sum, r| {
            sum.checked_sub(i32::try_from(r.len()).ok()?)
        })
    }
}

impl InstalledProfile {
    fn dynamic_domain(&self, aid: &[u8]) -> Result<(usize, u8, bool)> {
        self.provisioning
            .iter()
            .enumerate()
            .find_map(|(i, rec)| {
                let &created_in_scp11c = self.dynamic_domains.get(&rec.element)?;
                let sd = crate::security_domain::SecurityDomain::parse(&rec.encoded_fields).ok()?;
                (sd.aid == aid).then_some((i, sd.life_cycle, created_in_scp11c))
            })
            .ok_or(Error::Conflict)
    }

    /// Amendment F v1.3 Annex B.5 restricts self-deletion to an SSD created through SCP11c.
    pub fn domain_created_in_scp11c(&self, aid: &[u8]) -> bool {
        matches!(self.dynamic_domain(aid), Ok((_, _, true)))
    }

    fn removable_native_domain(&self, aid: &[u8]) -> Result<usize> {
        let (index, initial, _) = self.dynamic_domain(aid)?;
        let current = self
            .registry_states
            .get(&self.provisioning[index].element)
            .copied()
            .unwrap_or(initial);
        // A SELECTABLE SSD has not yet received personalization. It may still
        // have a channel assignment or content transferred by its issuer.
        if !matches!(current, 3 | 7)
            || self.implicit_selection_parameters(aid).any(|parameter| {
                parameter != 0x40
                    || !self
                        .security_domains()
                        .any(|sd| sd.aid == aid && sd.has_card_reset_privilege())
            })
            || self.domain_objects.contains_key(aid)
            || self.has_charged_domain_keys(aid)
            || self.domain_restrictions(aid) != 0
            || self.ara_security_domain() == Some(aid)
            || self.security_domains().any(|s| s.parent == Some(aid))
            || self.rfm_instances().any(|r| r.security_domain == Some(aid))
            || self.load_files().any(|f| f.security_domain == Some(aid))
            || self
                .applets
                .iter()
                .any(|a| a.security_domain() == Some(aid))
        {
            return Err(Error::Conflict);
        }
        Ok(index)
    }

    pub fn domain_deletion_size_change(&self, aid: &[u8]) -> Result<i32> {
        self.removable_native_domain(aid)?;
        // Keep historical ownership transfers replayable even after the last
        // associated application moves away. The journal charges the DELETE.
        i32::try_from(2 + aid.len()).map_err(|_| Error::Limit)
    }

    pub(super) fn remove_native_domain(&mut self, aid: &[u8]) -> Result<()> {
        let index = self.removable_native_domain(aid)?;
        self.remove_domain_at(index, aid)
    }

    fn remove_domain_at(&mut self, index: usize, aid: &[u8]) -> Result<()> {
        self.release_domain_grant(aid, self.provisioning[index].encoded_fields.len())?;
        if self
            .security_domains()
            .any(|sd| sd.aid == aid && sd.has_card_reset_privilege())
        {
            self.return_card_reset(aid);
        }
        let id = self.provisioning.remove(index).element;
        self.dynamic_domains.remove(&id);
        self.registry_states.remove(&id);
        Ok(())
    }

    /// Journal the removal of an online-installed SSD, including personalization
    /// applied after its installation, when an SCP11c transaction aborts.
    pub fn rollback_gp_domain(&mut self, aid: &[u8]) -> Result<()> {
        self.remove_pending_domain(aid)?;
        self.pending_gp.push(deletion_record(
            crate::security_domain::ROLLBACK_DOMAIN_RECORD,
            aid,
        ));
        Ok(())
    }

    pub(super) fn remove_pending_domain(&mut self, aid: &[u8]) -> Result<()> {
        let (index, _, _) = self.dynamic_domain(aid)?;
        self.remove_domain_resources(index, aid)
    }

    pub fn delete_hierarchy_domain(&mut self, aid: &[u8]) -> Result<()> {
        self.remove_hierarchy_domain(aid)?;
        self.pending_gp.push(deletion_record(
            crate::security_domain::CUMULATIVE_DOMAIN_RECORD,
            aid,
        ));
        Ok(())
    }

    pub(super) fn remove_hierarchy_domain(&mut self, aid: &[u8]) -> Result<()> {
        if self
            .security_domains()
            .next()
            .is_none_or(|mno| mno.aid == aid)
        {
            return Err(Error::Conflict);
        }
        let index = self
            .provisioning
            .iter()
            .position(|r| {
                r.tag == 0xa6
                    && crate::security_domain::SecurityDomain::parse(&r.encoded_fields)
                        .is_ok_and(|d| d.aid == aid)
            })
            .ok_or(Error::Conflict)?;
        self.remove_domain_resources(index, aid)
    }

    fn remove_domain_resources(&mut self, index: usize, aid: &[u8]) -> Result<()> {
        self.remove_domain_at(index, aid)?;
        self.domain_process_data.remove(aid);
        self.domain_objects.remove(aid);
        self.domain_restrictions.remove(aid);
        self.clear_removed_domain_keys(aid);
        let issuer = self.security_domains().next().map(|sd| sd.aid.to_vec());
        self.release_implicit_channels(aid, issuer.as_deref())
    }

    /// Undo an online installation without executing an uninstall callback
    /// or replaying application code during host recovery.
    pub fn rollback_gp_instance(&mut self, aid: &[u8]) -> Result<()> {
        let index = self
            .applets
            .iter()
            .position(|app| app.aid() == aid && app.installed_online())
            .ok_or(Error::Conflict)?;
        let issuer = self.security_domains().next().map(|sd| sd.aid.to_vec());
        self.remove_instance(index, issuer.as_deref());
        self.reindex_after_removal(1 << index);
        Ok(())
    }

    /// Withdraw an unpersonalized SSD after checking channels and stored keys.
    pub fn delete_gp_domain(&mut self, aid: &[u8]) -> Result<()> {
        self.remove_native_domain(aid)?;
        self.pending_gp.push(deletion_record(
            crate::security_domain::DELETE_DOMAIN_RECORD,
            aid,
        ));
        Ok(())
    }

    /// Net NVM released by deleting an online installation.
    pub fn dynamic_instance_size(&self, aid: &[u8]) -> Option<u32> {
        let app = self
            .applets
            .iter()
            .find(|app| app.aid() == aid && app.installed_online())?;
        u32::try_from(app.deletion_size_change()?.checked_neg()?).ok()
    }

    pub(crate) fn deleted_profile_rfm(record: &[u8]) -> Result<Option<&[u8]>> {
        deleted_aid(record, DELETE_PROFILE_RFM)
    }

    pub(crate) fn deleted_profile_instance(record: &[u8]) -> Result<Option<&[u8]>> {
        deleted_aid(record, DELETE_PROFILE_INSTANCE)
    }

    pub(crate) fn deleted_profile_load(record: &[u8]) -> Result<Option<&[u8]>> {
        deleted_aid(record, DELETE_PROFILE_LOAD)
    }

    /// Instance snapshots to remove before saving subsequent installs in this transaction.
    pub fn removed_applet_fields(&self) -> &[Vec<u8>] {
        &self.removed_applet_fields
    }

    /// Static images whose load files were deleted since the last commit.
    pub fn removed_package_fields(&self) -> &[Vec<u8>] {
        &self.removed_package_fields
    }

    pub(super) fn record_instance_change(
        &mut self,
        aid: &[u8],
        fields: &[u8],
        channel: Option<u8>,
    ) {
        if let Some(app) = self.applets.iter_mut().find(|app| app.aid() == aid) {
            let entry = &mut app.gp_records;
            entry.records.push(fields.into());
            if let Some(channel) =
                channel.filter(|ch| !self.implicit_apps.channels.contains_key(ch))
            {
                entry.new_implicit_channels.push(channel);
            }
        }
        if let Some(channel) = channel {
            self.implicit_apps.channels.insert(channel, aid.into());
        }
    }

    /// Remove an instance after the caller verifies GP privileges and active channels.
    pub fn delete_gp_instance(&mut self, aid: &[u8]) -> Result<()> {
        self.delete_gp_instance_with_session(aid, 0, ApduTransport::default().into())
    }

    /// Notify the target in its selected context before testing remaining references.
    pub fn delete_gp_instance_with_session(
        &mut self,
        aid: &[u8],
        channel: u8,
        session: AppletSession<'_>,
    ) -> Result<()> {
        let index = self
            .applets
            .iter()
            .position(|app| app.aid() == aid)
            .ok_or(Error::Conflict)?;
        self.notify_uninstall(1 << index, channel, session)?;
        let issuer = self.security_domains().next().map(|sd| sd.aid.to_vec());
        self.check_instance_removal(1 << index, None, issuer.as_deref())?;
        self.remove_instance(index, issuer.as_deref());
        self.reindex_after_removal(1 << index);
        Ok(())
    }

    /// The host already compacted this instance's online updates. Apply its
    /// deletion to the relinked UPP without touching pending writes or snapshots.
    pub(crate) fn replay_profile_instance_deletion(&mut self, aid: &[u8]) -> Result<()> {
        let index = self
            .applets
            .iter()
            .position(|app| app.aid() == aid)
            .ok_or(Error::Conflict)?;
        if !self.applets[index].gp_records.records.is_empty() {
            return Err(Error::Conflict);
        }
        let issuer = self.security_domains().next().map(|sd| sd.aid.to_vec());
        self.release_implicit_channels(aid, issuer.as_deref())?;
        if self.applets[index].card_reset {
            self.return_card_reset(aid);
        }
        self.applets.remove(index);
        self.reindex_after_removal(1 << index);
        Ok(())
    }

    /// Remove the lock and implicit assignments. A channel with an earlier
    /// issuer registration needs no new journal record when returned to the ISD.
    pub fn rfm_deletion_size_change(&self, instance: crate::rfm::RfmInstance<'_>) -> i32 {
        let len = instance.aid.len() as i32;
        let marker = if instance.life_cycle & 0x80 == 0 {
            len + 2
        } else {
            0
        };
        let replacements = self
            .rfm_implicit_channels(instance.aid)
            .filter(|(_, new)| *new)
            .count();
        let retired = self
            .rfm_changes
            .get(instance.aid)
            .map_or(0, |changes| changes.bytes);
        marker + 3 * replacements as i32 - retired
    }

    /// Withdraw both PE and offline masters. Keep prior lock and channel
    /// records in order so recovery can return PE assignments to the ISD too.
    pub fn delete_ara_master(&mut self) -> Result<()> {
        self.replay_ara_master_deletion()?;
        self.pending_gp.push(DELETE_ARA_MASTER.to_vec());
        Ok(())
    }

    pub fn has_pending_ara_master_deletion(&self) -> bool {
        self.pending_gp
            .iter()
            .any(|record| record == &DELETE_ARA_MASTER)
    }

    pub(crate) fn replay_ara_master_deletion(&mut self) -> Result<()> {
        let issuer = self
            .security_domains()
            .next()
            .ok_or(Error::Conflict)?
            .aid
            .to_vec();
        self.release_implicit_channels(ARA_M_AID, Some(&issuer))?;
        if let Some(id) = self.ara_element.take() {
            self.registry_states.remove(&id);
        }
        self.ara = None;
        self.replace_ara_memory(Default::default())?;
        self.ara_domain = None;
        self.ara_provider = None;
        Ok(())
    }

    pub fn delete_gp_rfm(&mut self, aid: &[u8]) -> Result<()> {
        let channels: Vec<_> = self.rfm_implicit_channels(aid).collect();
        let issuer = self
            .security_domains()
            .next()
            .ok_or(Error::Conflict)?
            .aid
            .to_vec();
        let locked = self.remove_profile_rfm(aid)?;
        if locked {
            self.remove_gp_record(deletion_record(crate::security_domain::LOCK_RECORD, aid));
        }
        self.release_implicit_channels(aid, Some(&issuer))?;
        if let Some(changes) = self.rfm_changes.remove(aid) {
            for record in changes.records {
                self.remove_gp_record(record);
            }
        }
        for (channel, new) in channels {
            let tag = crate::security_domain::IMPLICIT_CHANNEL_RECORD;
            if new {
                self.pending_gp.push(alloc::vec![tag, 1, channel]);
                self.implicit_apps.new_rfm_channels &= !(1 << channel);
            }
        }
        self.pending_gp
            .push(deletion_record(DELETE_PROFILE_RFM, aid));
        Ok(())
    }

    fn rfm_implicit_channels<'a>(&'a self, aid: &'a [u8]) -> impl Iterator<Item = (u8, bool)> + 'a {
        self.implicit_apps
            .channels
            .iter()
            .filter_map(move |(&channel, owner)| {
                (owner == aid).then_some((
                    channel,
                    self.implicit_apps.new_rfm_channels & (1 << channel) != 0,
                ))
            })
    }

    /// A committed deletion already retired its lock record.
    pub(crate) fn replay_profile_rfm_deletion(&mut self, aid: &[u8]) -> Result<()> {
        if self.rfm_changes.contains_key(aid)
            || self.implicit_selection_parameters(aid).next().is_some()
            || self.remove_profile_rfm(aid)?
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    fn remove_profile_rfm(&mut self, aid: &[u8]) -> Result<bool> {
        if self.domain_memory.has_grants() {
            let (owner, base) = self.rfm_storage(aid)?;
            let history = self.rfm_changes.get(aid).map_or(0, |c| c.bytes) as u32;
            self.charge_domain_nvm(&owner, base + history, 0)?;
        }
        let index = self
            .provisioning
            .iter()
            .position(|p| p.rfm_instance().is_some_and(|instance| instance.aid == aid))
            .ok_or(Error::Conflict)?;
        let id = self.provisioning.remove(index).element;
        Ok(self
            .registry_states
            .remove(&id)
            .is_some_and(|state| state & 0x80 != 0))
    }

    /// Suspended contexts retain live VM references that cannot be renumbered.
    pub fn can_remove_hierarchy_instances(&self) -> bool {
        self.applets
            .iter()
            .all(|a| a.suspended.borrow().is_none() && Shared::strong_count(&a.heap_pin) == 1)
    }

    /// Clear references and remove every targeted instance in a single renumbering pass.
    /// Slots must be validated, unique and ascending.
    pub fn delete_hierarchy_instances(&mut self, slots: &[usize]) -> Result<()> {
        if slots.is_empty() {
            return Ok(());
        }
        if slots.windows(2).any(|w| w[0] >= w[1])
            || slots.last().is_some_and(|&i| i >= self.applets.len())
            || !self.can_remove_hierarchy_instances()
        {
            return Err(Error::Conflict);
        }
        let issuer = self
            .security_domains()
            .next()
            .ok_or(Error::Conflict)?
            .aid
            .to_vec();
        let mut removed = 0;
        for &slot in slots.iter().rev() {
            self.remove_instance(slot, Some(&issuer));
            removed |= 1 << slot;
        }
        self.reindex_after_removal(removed);
        Ok(())
    }

    pub fn delete_gp_load(&mut self, aid: &[u8]) -> Result<()> {
        self.remove_load(aid, 0)
    }

    /// Remove a load file and all its instances as one registry change.
    /// The caller checks GP privileges, active channels and Toolkit resources first.
    pub fn delete_gp_load_with_instances(&mut self, aid: &[u8]) -> Result<()> {
        self.delete_gp_load_and_instances_with_session(aid, 0, ApduTransport::default().into())
    }

    pub fn delete_gp_load_and_instances_with_session(
        &mut self,
        aid: &[u8],
        channel: u8,
        session: AppletSession<'_>,
    ) -> Result<()> {
        let removed = self
            .applets
            .iter()
            .enumerate()
            .filter(|(_, app)| app.package_aid() == aid)
            .fold(0, |mask, (slot, _)| mask | 1 << slot);
        self.notify_uninstall(removed, channel, session)?;
        self.remove_load(aid, removed)
    }

    fn notify_uninstall(
        &mut self,
        removed: u64,
        channel: u8,
        session: AppletSession<'_>,
    ) -> Result<()> {
        if removed == 0 {
            return Ok(());
        }
        let targeted = |app: &&Applet| removed & (1 << app.current) != 0;
        // JCRE §11.3.4.1 checks every target before invoking the first callback.
        if self.applets.iter().filter(targeted).any(|app| {
            app.context_active(session)
                || app.suspended.borrow().is_some()
                || Shared::strong_count(&app.heap_pin) != 1
        }) {
            return Err(Error::Conflict);
        }
        let (apps, files) = self.applet_files();
        let session = AppletSession {
            writable_files: Some(&files),
            ..session
        };
        for app in apps.iter().filter(targeted) {
            app.uninstall(channel, session)?;
        }
        Ok(())
    }

    /// Reclaim an online LOAD record or reserve a deletion record for a file in the UPP.
    /// Associated instances account for their own journal entries independently.
    pub fn load_deletion_size_change(&self, aid: &[u8]) -> Option<i32> {
        let file = self.packages.iter().find(|p| p.aid == aid)?;
        let change = match self.dynamic_load_size(aid) {
            Some(size) => i32::try_from(size).ok()?.checked_neg()?,
            None => i32::try_from(file.aid.len()).ok()?.checked_add(2)?,
        };
        file.extraditions.iter().try_fold(change, |sum, record| {
            sum.checked_sub(i32::try_from(record.len()).ok()?)
        })
    }

    /// Cumulative deletion releases the modules once their final importer disappears.
    pub fn delete_hierarchy_load(&mut self, aid: &[u8]) -> Result<()> {
        self.retire_hierarchy_load(aid, true)
    }

    pub(super) fn retire_hierarchy_load(&mut self, aid: &[u8], journal: bool) -> Result<()> {
        let p = self
            .packages
            .iter_mut()
            .find(|p| !p.logically_deleted && p.aid == aid)
            .ok_or(Error::Conflict)?;
        p.logically_deleted = true;
        p.security_domain = None;
        if journal {
            self.pending_gp.push(deletion_record(
                crate::security_domain::CUMULATIVE_LOAD_RECORD,
                aid,
            ));
        }
        self.release_retired_loads(journal);
        Ok(())
    }

    fn release_retired_loads(&mut self, journal: bool) {
        while let Some(index) = self
            .packages
            .iter()
            .filter(|p| p.logically_deleted)
            .find_map(|p| self.check_load_removal(&p.aid, 0).ok())
        {
            let p = self.packages.remove(index);
            if let Some(load) = self.dynamic_loads.remove(&p.aid).filter(|_| journal) {
                // Its importers and instances are gone. Retire the online LOAD
                // and its own marker together so a later LOAD may reuse the AID.
                let marker =
                    deletion_record(crate::security_domain::CUMULATIVE_LOAD_RECORD, &p.aid);
                self.reclaimed_load_bytes += load.size + marker.len() as u32;
                self.remove_gp_record(load.prefix);
                self.remove_gp_record(marker);
                for transfer in &p.extraditions {
                    self.reclaimed_load_bytes += transfer.len() as u32;
                    self.remove_gp_record(transfer.clone());
                }
            }
            if journal && p.has_static_image() {
                self.removed_package_fields.push(p.aid);
            }
        }
    }

    /// Journal bytes returned when deleting an importer also frees retired online libraries.
    pub fn take_reclaimed_load_bytes(&mut self) -> u32 {
        core::mem::take(&mut self.reclaimed_load_bytes)
    }

    fn check_load_removal(&self, aid: &[u8], removed: u64) -> Result<usize> {
        let index = self
            .packages
            .iter()
            .position(|p| p.aid == aid)
            .ok_or(Error::Conflict)?;
        if self.packages.iter().any(|p| {
            p.exports().static_dependencies.contains(aid)
                || p.exports()
                    .imported
                    .values()
                    .any(|(dependency, _)| dependency.as_ref() == aid)
        }) || self.security_domains().any(|sd| sd.package == aid)
            || self.ara_element.is_some() && aid == &ARA_M_AID[..8]
        {
            return Err(Error::Conflict);
        }
        for module in self.packages[index].code.modules() {
            let owners = 1 + self
                .applets
                .iter()
                .enumerate()
                .filter(|(slot, app)| {
                    removed & (1 << slot) != 0 && Shared::ptr_eq(module, &app.package)
                })
                .count();
            if Shared::strong_count(module) != owners {
                return Err(Error::Conflict);
            }
        }
        Ok(index)
    }

    fn remove_load(&mut self, aid: &[u8], removed: u64) -> Result<()> {
        let index = self.check_load_removal(aid, removed)?;
        let issuer = self.security_domains().next().map(|sd| sd.aid.to_vec());
        if removed != 0 {
            self.check_instance_removal(removed, Some(aid), issuer.as_deref())?;
        }
        // Removing in descending order keeps the preflight indices stable.
        for slot in (0..self.applets.len()).rev() {
            if removed & (1 << slot) != 0 {
                self.remove_instance(slot, issuer.as_deref());
            }
        }
        if removed != 0 {
            self.reindex_after_removal(removed);
        }
        let file = self.packages.remove(index);
        if file.has_static_image() {
            self.removed_package_fields.push(aid.into());
        }
        for record in file.extraditions {
            self.remove_gp_record(record);
        }
        if let Some(record) = self.dynamic_loads.remove(aid) {
            self.remove_gp_record(record.prefix);
        } else {
            self.pending_gp
                .push(deletion_record(DELETE_PROFILE_LOAD, aid));
        }
        self.release_retired_loads(true);
        Ok(())
    }

    /// Any provisioned instances were removed by their preceding journal entries.
    pub(crate) fn replay_profile_load_deletion(&mut self, aid: &[u8]) -> Result<()> {
        if self.dynamic_loads.contains_key(aid) {
            return Err(Error::Conflict);
        }
        let index = self.check_load_removal(aid, 0)?;
        // The deletion transaction compacts all prior ownership changes.
        if !self.packages[index].extraditions.is_empty() {
            return Err(Error::Conflict);
        }
        self.packages.remove(index);
        self.release_retired_loads(false);
        Ok(())
    }

    fn check_instance_removal(
        &self,
        removed: u64,
        removed_package: Option<&[u8]>,
        issuer: Option<&[u8]>,
    ) -> Result<()> {
        for (slot, app) in self.applets.iter().enumerate() {
            if app.suspended.borrow().is_some() || Shared::strong_count(&app.heap_pin) != 1 {
                return Err(Error::Conflict);
            }
            if removed & (1 << slot) != 0 {
                if self
                    .packages
                    .iter()
                    .filter(|p| Some(p.aid.as_slice()) != removed_package)
                    .filter_map(|p| p.exports().scalar_fields.as_ref())
                    .any(|fields| fields.references_owner(app.aid()))
                {
                    return Err(Error::Conflict);
                }
                if issuer.is_none() && self.implicit_apps.channels.values().any(|a| a == app.aid())
                {
                    return Err(Error::Conflict);
                }
            } else {
                let map = app.heap_map(true);
                if (map.registered_aids | map.shared_owners) & removed != 0 {
                    return Err(Error::Conflict);
                }
            }
        }
        for (p, fields) in self
            .package_static_images()
            .filter(|(p, _)| Some(p.aid.as_slice()) != removed_package)
        {
            let statics = fields.access();
            if statics
                .arrays
                .borrow()
                .native_owners(&p.interfaces)
                .any(|owner| {
                    self.applets
                        .iter()
                        .enumerate()
                        .any(|(slot, app)| removed & (1 << slot) != 0 && app.aid() == owner)
                })
            {
                return Err(Error::Conflict);
            }
            for ((_, ty), value) in p.static_fields.iter().zip(&statics.values) {
                if *ty == FieldType::Aid
                    && (1..=MAX_APPLETS as i16).contains(&value.get())
                    && removed & (1 << (value.get() - 1)) != 0
                {
                    return Err(Error::Conflict);
                }
            }
        }
        Ok(())
    }

    /// Commit one preflighted instance removal without invoking application code.
    fn remove_instance(&mut self, index: usize, issuer: Option<&[u8]>) {
        let aid = self.applets[index].aid().to_vec();
        for fields in self
            .packages
            .iter()
            .filter_map(|p| p.exports().scalar_fields.as_ref())
        {
            fields.clear_owner(&aid);
        }
        let target = &self.applets[index];
        if !target.installed_online() {
            self.pending_gp
                .push(deletion_record(DELETE_PROFILE_INSTANCE, &aid));
        }
        let entry = core::mem::take(&mut self.applets[index].gp_records);
        for record in entry.records {
            self.remove_gp_record(record);
        }
        self.release_implicit_channels(&aid, issuer)
            .expect("preflighted implicit channels");
        for channel in entry.new_implicit_channels {
            self.pending_gp.push(alloc::vec![
                crate::security_domain::IMPLICIT_CHANNEL_RECORD,
                1,
                channel
            ]);
        }
        if self.applets[index].card_reset {
            self.return_card_reset(&aid);
        }
        self.removed_applet_fields.push(aid);

        self.applets.remove(index);
    }

    // GP §6.4.1 assigns affected interface/channel pairs to the ISD.
    fn release_implicit_channels(&mut self, aid: &[u8], issuer: Option<&[u8]>) -> Result<()> {
        for registered in self
            .implicit_apps
            .channels
            .values_mut()
            .filter(|a| a.as_slice() == aid)
        {
            *registered = issuer.ok_or(Error::Conflict)?.into();
        }
        Ok(())
    }

    fn reindex_after_removal(&mut self, removed: u64) {
        let aids = self.applets.iter().map(|app| app.aid().to_vec()).collect();
        let service_directory = self
            .applets
            .iter()
            .map(|app| app.service_directory[app.current].clone())
            .collect();
        let mut servers = ShareableServers::default();
        for (i, app) in self.applets.iter_mut().enumerate() {
            app.reindex_fields(removed);
            app.current = i;
            servers.register(
                i,
                app.package.shareable_getter.is_some(),
                app.package.multi_callbacks.is_some(),
            );
        }
        let classes = self
            .applets
            .iter()
            .map(|app| ShareableAppletClass::of(&app.package))
            .collect();
        if let Some(last) = self.applets.last_mut() {
            last.aids = aids;
            last.service_directory = service_directory;
            last.shareable_servers = servers;
            last.peer_classes = classes;
        }
        Applet::finish_registry(&mut self.applets);
        for (p, fields) in self.package_static_images() {
            let statics = fields.access();
            for ((_, ty), value) in p.static_fields.iter().zip(&statics.values) {
                if *ty == FieldType::Aid {
                    let new_id = reindexed_id(value.get(), removed);
                    if value.replace(new_id) != new_id {
                        statics.dirty.set(true);
                    }
                }
            }
        }
    }
}

/// Registered AIDs and Shareable owners are numbered from one in the VM.
fn reindexed_id(id: i16, removed: u64) -> i16 {
    if !(1..=MAX_APPLETS as i16).contains(&id) {
        return id;
    }
    let bit = 1u64 << (id - 1);
    if removed & bit != 0 {
        return 0;
    }
    let preceding = bit - 1;
    id - (removed & preceding).count_ones() as i16
}

impl Applet {
    fn reindex_fields(&self, removed: u64) {
        let remap = |declared, value| {
            let Some((
                kind @ (FieldType::Aid
                | FieldType::SharedApplet
                | FieldType::GpRegistryEntry
                | FieldType::GpSecureChannel),
                index,
            )) = effective_field(declared, value)
            else {
                return value;
            };
            let new_index = reindexed_id(index, removed);
            if index == new_index {
                return value;
            }
            self.dirty.set(true);
            if new_index == 0 {
                return 0;
            }
            if matches!(declared, FieldType::Object | FieldType::Interface(_)) {
                pack_object(kind, new_index).expect("decreasing a valid reference")
            } else {
                new_index
            }
        };
        for (&ty, field) in self.package.field_types.iter().flatten().zip(&self.fields) {
            field.set(remap(ty, field.get()));
        }
        for object in self.objects.borrow().iter() {
            if let Some(class) = object.class {
                for (&ty, field) in self.package.helper_fields[&class]
                    .iter()
                    .zip(&object.fields)
                {
                    field.set(remap(ty, field.get()));
                }
            }
        }
        for array in self
            .arrays
            .borrow_mut()
            .iter_mut()
            .filter(|a| a.kind == ArrayKind::Reference)
        {
            for word in array.bytes.as_chunks_mut::<2>().0 {
                *word = remap(FieldType::Object, i16::from_be_bytes(*word)).to_be_bytes();
            }
        }
    }
}
