//! Immediate Profile switching and switches deferred until REFRESH.
use super::*;

impl Card {
    /// The target and action acknowledged via 91xx but not yet completed by REFRESH.
    pub fn pending_refresh(&self) -> Option<([u8; 10], bool)> {
        self.port.refresh
    }

    /// Restore committed markers before presenting the card to a terminal.
    pub fn restore_switch_state(
        &mut self,
        prior: Option<[u8; 10]>,
        pending: Option<([u8; 10], bool)>,
    ) -> Result<()> {
        if self.powered {
            return Err(Sw::CONDITIONS);
        }
        if (self.port.pending_rpm.is_some()
            || self.mep_mode.dedicated_isdr() && self.port.number == 0)
            && (prior.is_some() || pending.is_some())
        {
            return Err(Sw::DATA);
        }
        if self.other_ports.iter().any(|port| {
            [prior, pending.map(|(id, _)| id)]
                .into_iter()
                .flatten()
                .any(|id| {
                    port.pending_rpm.is_some_and(|plan| plan.contains(&id))
                        || port.prior_operational_iccid == Some(id)
                        || port.refresh.is_some_and(|(target, _)| id == target)
                })
        }) {
            return Err(Sw::DATA);
        }
        let test_enabled = self.active_profile().is_some_and(|p| p.class == 0);
        if let Some(id) = prior {
            if !test_enabled
                || !self
                    .profile_by_iccid(&id)
                    .is_some_and(|p| p.class == 2 && !p.enabled)
            {
                return Err(Sw::DATA);
            }
        }
        if let Some((id, enable)) = pending {
            let target = self.profile_by_iccid(&id).ok_or(Sw::DATA)?;
            if (enable
                && (target.enabled || (test_enabled && target.class != 0 && prior != Some(id))))
                || (!enable && !target.enabled_on(self.port.number))
            {
                return Err(Sw::DATA);
            }
        }
        self.port.prior_operational_iccid = prior;
        self.port.refresh = pending;
        Ok(())
    }

    pub(super) fn switch_profile(&mut self, target: usize, enable: bool) {
        log::debug!(
            "switch profile port={} ICCID={:02X?} enable={enable}",
            self.port.number,
            self.profiles[target].wire_iccid()
        );
        self.end_profile_sessions();
        let port = self.port.number;
        if let Some(i) = self.profiles.active_index(port) {
            self.profiles.pins_mut(i).reset();
            let previous = &mut self.profiles[i];
            for app in &previous.image.applets {
                app.reset_transient_memory();
            }
            // Disabled Profiles have no channel reservations. Reclaim them once
            // here instead of visiting every disabled file tree after every APDU.
            previous.image.take_erased_ber_files().for_each(drop);
            let released = previous.image.release_ber_reservations(|_| 0);
            previous.details.size -= released;
            self.free_nvm_bytes = self.free_nvm_bytes.saturating_add(released);
        }
        let next = if enable {
            self.profiles.pins_mut(target).reset();
            if self.profiles[target].class == 0 {
                if let Some(previous) = self.profiles.active(port).filter(|p| p.class == 2) {
                    self.port.prior_operational_iccid = Some(previous.wire_iccid());
                }
            } else {
                self.port.prior_operational_iccid = None;
            }
            Some(target)
        } else if self.profiles[target].class == 0 {
            self.port
                .prior_operational_iccid
                .take()
                .and_then(|id| self.profiles.by_iccid(&id))
                .filter(|&i| self.profiles[i].class == 2)
        } else {
            None
        };
        self.profiles.set_active(port, next);
        self.port.profile_switched();
    }
}
