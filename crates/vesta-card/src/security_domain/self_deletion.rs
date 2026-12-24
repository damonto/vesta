//! Remove the SD hierarchy for cumulative DELETE or SD self-deletion.
use super::*;

impl Card {
    pub(super) fn delete_hierarchy(
        &mut self,
        index: usize,
        self_deleting_channel: Option<usize>,
        aid: &[u8],
        backend: &mut dyn CardBackend,
    ) -> Result<()> {
        let profile = &self.profiles[index];
        let image = &profile.image;
        let mno = image.security_domains().next().ok_or(Sw::CONDITIONS)?;
        if self.port.terminated
            || mno.aid == aid
            || self_deleting_channel.is_some() && image.management_restrictions(aid) & 1 != 0
        {
            return Err(Sw::CONDITIONS);
        }
        let entries = visible_entries(profile, Some(aid), 0x70);
        let mut targets: BTreeSet<_> = entries.iter().map(|e| e.aid).collect();
        let loads: Vec<_> = entries
            .iter()
            .filter(|e| matches!(e.object, RegistryObject::LoadFile { .. }))
            .map(|e| e.aid.to_vec())
            .collect();
        // An extradited instance still depends on its original ELF.
        let slots: Vec<_> = image
            .applets
            .iter()
            .enumerate()
            .filter_map(|(slot, app)| {
                if targets.contains(app.aid()) || loads.iter().any(|f| f == app.package_aid()) {
                    targets.insert(app.aid());
                    Some(slot)
                } else {
                    None
                }
            })
            .collect();
        if self
            .port
            .channels
            .file_contexts()
            .iter()
            .enumerate()
            .any(|(i, ch)| {
                Some(i) != self_deleting_channel
                    && ch.as_ref().is_some_and(|ch| {
                        targets.contains(ch.aid.as_slice())
                            || ch.applet.is_some_and(|s| slots.contains(&s))
                    })
            })
            || self
                .port
                .busy_ecat_aid(self.ecat_endpoint.as_ref(), profile)
                .is_some_and(|a| targets.contains(a))
            || targets.iter().any(|a| self.port.rfm_in_use(a))
            || !slots.is_empty() && !image.can_remove_hierarchy_instances()
        {
            return Err(Sw::CONDITIONS);
        }

        // The Profile registry orders parents before children. Release each grant
        // while its parent still exists, including independent hierarchy roots.
        let domains: Vec<_> = image
            .security_domains()
            .rev()
            .filter(|d| targets.contains(d.aid))
            .map(|d| d.aid.to_vec())
            .collect();
        let rfms: Vec<_> = image
            .rfm_instances()
            .filter(|r| targets.contains(r.aid))
            .collect();
        let clients: Vec<_> = profile
            .details
            .ara
            .iter()
            .flat_map(|r| r.provider_aids())
            .filter(|a| targets.contains(a))
            .map(Vec::from)
            .collect();
        let master = targets.contains(crate::ARA_M_AID);
        let mut size = if master { 2i32 } else { 0 };
        let mut add = |n: i32| -> Result<()> {
            size = size.checked_add(n).ok_or(Sw(0x6a84))?;
            Ok(())
        };
        for id in domains.iter().chain(&loads) {
            add((2 + id.len()) as i32)?;
        }
        for &i in &slots {
            add(image.applets[i]
                .deletion_size_change()
                .ok_or(Sw::CONDITIONS)?)?;
        }
        for &rfm in &rfms {
            add(image.rfm_deletion_size_change(rfm))?;
        }
        for id in &clients {
            let records = profile
                .details
                .ara
                .as_ref()
                .and_then(|r| r.provider_rules(id))
                .ok_or(Sw::CONDITIONS)?;
            let owner = profile.details.ara_client_registry.owner(id);
            add(
                -i32::try_from(records.len() + id.len() + 1 + owner.map_or(0, <[u8]>::len))
                    .map_err(|_| Sw::DATA)?,
            )?;
        }
        let rfms: Vec<_> = rfms.iter().map(|r| r.aid.to_vec()).collect();
        let quota = crate::FileQuota::new(profile, size, self.free_nvm_bytes)?;
        let mut extra = 0u32;
        for id in domains.iter().chain(&rfms) {
            extra = extra
                .checked_add(
                    image
                        .deletion_reservation_growth(id)
                        .map_err(|_| Sw::DATA)?,
                )
                .ok_or(Sw(0x6a84))?;
        }
        if self
            .free_nvm_bytes
            .checked_sub_signed(size)
            .is_none_or(|n| n < extra)
        {
            return Err(Sw(0x6a84));
        }

        let previous = image.profile_memory_charge().volatile;
        let iccid = profile.wire_iccid();
        let profile = &mut self.profiles[index];
        if let Some(rules) = profile.details.ara.as_mut() {
            let mut updated = None;
            for id in &clients {
                updated = Some(backend.delete_ara_client(
                    &iccid,
                    id,
                    updated.as_ref().unwrap_or(rules),
                )?);
            }
            if let Some(updated) = updated {
                *rules = updated;
                for id in &clients {
                    profile.details.ara_client_registry.forget(id);
                }
            }
            if master {
                rules.remove_master();
            }
        }
        let image = &mut profile.image;
        image
            .delete_hierarchy_instances(&slots)
            .map_err(|_| Sw::CONDITIONS)?;
        for id in rfms {
            image.delete_gp_rfm(&id).map_err(|_| Sw::CONDITIONS)?;
        }
        if master {
            image.delete_ara_master().map_err(|_| Sw::CONDITIONS)?;
        }
        for id in domains {
            image
                .delete_hierarchy_domain(&id)
                .map_err(|_| Sw::CONDITIONS)?;
        }
        for id in loads {
            image
                .delete_hierarchy_load(&id)
                .map_err(|_| Sw::CONDITIONS)?;
        }
        self.free_ram_bytes += previous.saturating_sub(image.profile_memory_charge().volatile);
        quota.settle(profile, &mut self.free_nvm_bytes);
        self.reindex_applet_channels(&slots);
        self.reconcile_ecat_endpoint();
        if master || !clients.is_empty() {
            self.port.channels.invalidate_ara_readers();
            if master {
                self.port.ara_device_configs.clear();
            }
            for sd in self
                .port
                .channels
                .iter_mut()
                .flatten()
                .filter_map(|ch| ch.domain.as_mut())
            {
                sd.interrupt_ara();
            }
            self.port
                .channels
                .update_ram_domain(DomainChannel::interrupt_ara);
        }
        Ok(())
    }
}
