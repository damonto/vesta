//! Apply registry changes and reconcile memory charges and open channels.
use super::*;

impl Card {
    pub(super) fn delete_registry_entry(
        &mut self,
        index: usize,
        deletion: content::Deletion,
        channel: u8,
        rsp: &mut dyn CardBackend,
    ) -> Result<()> {
        if deletion.target == content::DeleteTarget::Hierarchy {
            return self.delete_hierarchy(index, None, &deletion.aid, rsp);
        }
        let profile = &mut self.profiles[index];
        // Keep an endpoint in use until its last protected response and
        // session end. This also covers deleting a package with its instances.
        if self
            .port
            .busy_ecat_aid(self.ecat_endpoint.as_ref(), profile)
            .is_some_and(|aid| {
                aid == deletion.aid
                    || deletion
                        .slots
                        .iter()
                        .any(|&i| profile.image.applets[i].aid() == aid)
            })
        {
            return Err(Sw::CONDITIONS);
        }
        let extra = profile
            .image
            .deletion_reservation_growth(&deletion.aid)
            .map_err(|_| Sw::DATA)?;
        if self
            .free_nvm_bytes
            .checked_sub_signed(deletion.size_change)
            .is_none_or(|n| n < extra)
        {
            return Err(Sw(0x6a84));
        }
        let quota = crate::FileQuota::new(profile, deletion.size_change, self.free_nvm_bytes)?;
        // A Profile is enabled on a single eSIM port. Applet indices on other
        // ports refer to their respective Profiles and must not be adjusted.
        let selected = self.port.channels.selected_applets();
        for &slot in &deletion.slots {
            let app = &profile.image.applets[slot];
            if selected.contains(&Some(slot))
                || !app.bip_channels().is_empty()
                || (0..8).any(|id| app.service_declared(id))
            {
                return Err(Sw::CONDITIONS);
            }
        }
        match deletion.target {
            content::DeleteTarget::Instance | content::DeleteTarget::LoadFileWithInstances => {
                self.with_profile_session(index, &selected, Some(quota), |image, session| {
                    if deletion.target == content::DeleteTarget::Instance {
                        image.delete_gp_instance_with_session(&deletion.aid, channel, session)
                    } else {
                        image.delete_gp_load_and_instances_with_session(
                            &deletion.aid,
                            channel,
                            session,
                        )
                    }
                    .map_err(|_| Sw::CONDITIONS)
                })?;
                self.reindex_applet_channels(&deletion.slots);
                return Ok(());
            }
            content::DeleteTarget::AraMaster => {
                if self.port.channels.iter().flatten().any(|ch| {
                    ch.aid == crate::ARA_M_AID && ch.ara.as_ref().is_some_and(|ara| !ara.card_wide)
                }) {
                    return Err(Sw::CONDITIONS);
                }
                let previous = profile.image.profile_memory_charge().volatile;
                let rules = profile.details.ara.as_mut().ok_or(Sw::UNKNOWN)?;
                profile
                    .image
                    .delete_ara_master()
                    .map_err(|_| Sw::CONDITIONS)?;
                self.free_ram_bytes += previous - profile.image.profile_memory_charge().volatile;
                rules.remove_master();
                self.port.ara_device_configs.clear();
                for ch in self.port.channels.iter_mut().flatten() {
                    if let Some(client) = ch.ara.as_mut().filter(|ara| !ara.card_wide) {
                        client.invalidate_rules();
                    }
                    if let Some(domain) = ch.domain.as_mut() {
                        domain.interrupt_ara();
                    }
                }
                self.port
                    .channels
                    .update_ram_domain(DomainChannel::interrupt_ara);
                Ok(())
            }
            content::DeleteTarget::AraClient => {
                let aid = &deletion.aid;
                if self.port.channels.iter().flatten().any(|ch| ch.aid == *aid) {
                    return Err(Sw::CONDITIONS);
                }
                let id = profile.wire_iccid();
                let rules = profile.details.ara.as_mut().ok_or(Sw::UNKNOWN)?;
                *rules = rsp.delete_ara_client(&id, aid, rules)?;
                profile.details.ara_client_registry.forget(aid);
                self.port.channels.invalidate_ara_readers();
                for sd in self
                    .port
                    .channels
                    .iter_mut()
                    .flatten()
                    .filter_map(|ch| ch.domain.as_mut())
                {
                    sd.interrupt_ara_for(aid);
                }
                self.port
                    .channels
                    .update_ram_domain(|sd| sd.interrupt_ara_for(aid));
                Ok(())
            }
            content::DeleteTarget::Hierarchy => unreachable!(),
            content::DeleteTarget::Domain => {
                let aid = &deletion.aid;
                let iccid = profile.wire_iccid();
                if self.port.channels.iter().flatten().any(|ch| ch.aid == *aid)
                    || self.port.rfm_in_use(aid)
                    || keys::has_stored_keys(&iccid, aid, rsp)?
                {
                    return Err(Sw::CONDITIONS);
                }
                let previous = profile.image.domain_memory_reservation().volatile;
                profile.image.delete_gp_domain(aid).map(|()| {
                    self.free_ram_bytes = self.free_ram_bytes.saturating_add(
                        previous - profile.image.domain_memory_reservation().volatile,
                    );
                })
            }
            content::DeleteTarget::Rfm => {
                let aid = &deletion.aid;
                if self.port.rfm_in_use(aid) {
                    return Err(Sw::CONDITIONS);
                }
                profile.image.delete_gp_rfm(aid)
            }
            content::DeleteTarget::LoadFile => profile.image.delete_gp_load(&deletion.aid),
        }
        .map_err(|_| Sw::CONDITIONS)?;
        if deletion.target == content::DeleteTarget::Domain {
            rsp.invalidate_scp11_peer(&profile.wire_iccid(), &deletion.aid)?;
        }
        quota.settle(profile, &mut self.free_nvm_bytes);
        Ok(())
    }

    pub(super) fn reindex_applet_channels(&mut self, removed_slots: &[usize]) {
        let reindex = |slot: &mut usize| {
            *slot -= removed_slots.partition_point(|removed| removed < slot);
        };
        for selected in self
            .port
            .channels
            .iter_mut()
            .flatten()
            .filter_map(|ch| ch.applet.as_mut())
        {
            reindex(selected);
        }
        // If the cursor itself was removed, keep its old wrap boundary.
        if let Some((_, cursor)) = &mut self.port.last_available_subscriber {
            reindex(cursor);
        }
    }

    pub(super) fn apply_registry_change(
        &mut self,
        index: usize,
        change: content::RegistryChange,
        remote: Option<&mut DomainChannel>,
    ) -> Result<()> {
        match change {
            content::RegistryChange::LoadAndInstall { load, instance } => {
                let charge = load
                    .len()
                    .checked_add(instance.len())
                    .and_then(|n| i32::try_from(n).ok())
                    .ok_or(Sw(0x6a84))?;
                let quota =
                    crate::FileQuota::new(&self.profiles[index], charge, self.free_nvm_bytes)?;
                let channels = self.port.channels.selected_applets();
                self.with_profile_session(index, &channels, Some(quota), |image, session| {
                    image
                        .apply_gp_load_install(&load, &instance, session)
                        .map_err(registry_error)
                })
            }
            content::RegistryChange::ProfileRecord(record) => {
                self.apply_registry_record(index, &record)
            }
            content::RegistryChange::AraClientTransfer { aid, destination } => {
                if self.port.channels.iter().flatten().any(|ch| ch.aid == aid) {
                    return Err(Sw::CONDITIONS);
                }
                let profile = &mut self.profiles[index];
                let registry = &profile.details.ara_client_registry;
                // Both AIDs have at most 16 bytes. The default MNO association is implicit.
                let charge =
                    destination.len() as i32 - registry.owner(&aid).map_or(0, |a| a.len() as i32);
                let size = profile
                    .details
                    .size
                    .checked_add_signed(charge)
                    .ok_or(Sw(0x6a84))?;
                let available = self
                    .free_nvm_bytes
                    .checked_sub_signed(charge)
                    .ok_or(Sw(0x6a84))?;
                for channel in self.port.channels.iter_mut().flatten() {
                    if let Some(domain) = &mut channel.domain {
                        domain.interrupt_ara_for(&aid);
                    }
                }
                self.port
                    .channels
                    .update_ram_domain(|domain| domain.interrupt_ara_for(&aid));
                if let Some(domain) = remote {
                    domain.interrupt_ara_for(&aid);
                }
                profile
                    .details
                    .ara_client_registry
                    .transfer(aid, destination);
                profile.details.size = size;
                self.free_nvm_bytes = available;
                Ok(())
            }
        }
    }

    pub(super) fn apply_registry_record(&mut self, index: usize, record: &[u8]) -> Result<()> {
        if record.first() == Some(&vesta_profile::security_domain::EXTRADITE_RFM_RECORD) {
            let (_, mut body) = wire::single(record)?;
            if self.port.rfm_in_use(wire::field(&mut body, 0x4f)?) {
                return Err(Sw::CONDITIONS);
            }
        }
        let other_channels = self.port.channels.selected_applets();
        let profile = &mut self.profiles[index];
        // The host charges the same encoded record when restoring the Profile.
        let charge = profile
            .image
            .gp_record_size_change(record)
            .map_err(|_| Sw(0x6a84))?;
        if let Some(aid) = profile
            .image
            .private_domain_object_owner(record)
            .map_err(|_| Sw::DATA)?
        {
            let free = self.free_nvm_bytes.min(u32::MAX - profile.details.size);
            let capacity = profile
                .image
                .domain_private_nvm_capacity(aid, free)
                .map_err(|_| Sw::DATA)?;
            if charge > 0 && charge as u32 > capacity {
                return Err(Sw(0x6a84));
            }
            let previous = profile.image.domain_memory_reservation().nonvolatile;
            profile
                .image
                .apply_gp_record(record, self.transport)
                .map_err(|err| match err {
                    vesta_profile::Error::InsufficientMemory => Sw(0x6a84),
                    _ => Sw::DATA,
                })?;
            let next = profile.image.domain_memory_reservation().nonvolatile;
            // The reservation change compensates at most the object size change.
            let delta = i64::from(charge) + i64::from(next) - i64::from(previous);
            profile.details.size = (i64::from(profile.details.size) + delta) as u32;
            self.free_nvm_bytes = (i64::from(self.free_nvm_bytes) - delta) as u32;
            return Ok(());
        }
        let extra = profile
            .image
            .record_reservation_growth(record)
            .map_err(|_| Sw::DATA)?;
        if self
            .free_nvm_bytes
            .checked_sub_signed(charge)
            .is_none_or(|n| n < extra)
        {
            return Err(Sw(0x6a84));
        }
        let quota = crate::FileQuota::new(profile, charge, self.free_nvm_bytes)?;
        self.with_profile_session(index, &other_channels, Some(quota), |image, session| {
            image
                .apply_gp_record_with_session(record, session)
                .map_err(registry_error)
        })
    }
}
