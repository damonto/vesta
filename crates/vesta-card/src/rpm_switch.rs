//! Profile changes accepted in an authenticated RPM package (SGP.22 §3.7.3).
use super::{
    cat::SystemCommand, rpm::RpmOperation, Card, CardProfile, ProfilePolicyRules, Result, Sw,
};

type Iccid = [u8; 10];

/// Durable work for one target port. Deletion always refers to the disabled Profile.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct RpmSwitch {
    pub disable: Option<Iccid>,
    pub delete: bool,
    pub enable: Option<Iccid>,
}

impl RpmSwitch {
    pub(super) fn contains(&self, id: &Iccid) -> bool {
        self.disable.as_ref() == Some(id) || self.enable.as_ref() == Some(id)
    }
}

/// Only commands in this package may extend its pending switch.
#[derive(Default)]
pub struct RpmPackageState {
    target: Option<u8>,
}

impl Card {
    fn rpm_profile_index(
        &self,
        id: &Iccid,
        operation: RpmOperation,
        manager: &[u8],
        ci: &[u8; 20],
    ) -> Option<usize> {
        self.profiles.iter().position(|p| {
            p.wire_iccid() == *id
                && p.details
                    .rpm_configuration
                    .as_ref()
                    .is_some_and(|c| c.allows(operation, manager, ci, None))
        })
    }

    pub fn rpm_set_enabled(
        &mut self,
        state: &mut RpmPackageState,
        id: &Iccid,
        manager: &[u8],
        ci: &[u8; 20],
        enable: bool,
        target_port: Option<u8>,
    ) -> Result<u8> {
        let op = if enable {
            RpmOperation::Enable
        } else {
            RpmOperation::Disable
        };
        let Some(index) = self.rpm_profile_index(id, op, manager, ci) else {
            return Ok(7);
        };
        let p = &self.profiles[index];
        if p.class == 0 {
            return Ok(9);
        }
        if p.enabled == enable {
            return Ok(2);
        }
        if !enable && p.details.policy.mask() & ProfilePolicyRules::PPR1 != 0 {
            return Ok(3);
        }
        if self.port_states().any(|port| {
            port.pending_refresh
                .is_some_and(|(pending, _)| pending == *id)
                || port.pending_rpm.is_some_and(|plan| plan.contains(id))
        }) {
            return Ok(5);
        }
        let target = if enable {
            state
                .target
                .or_else(|| self.available_profile_port(target_port))
        } else {
            p.assigned_port()
        };
        let Some(target) = target.filter(|&n| n <= self.highest_negotiated_port) else {
            return Ok(if enable { 10 } else { 7 });
        };
        if self
            .port_states()
            .any(|port| port.prior_operational == Some(*id))
        {
            return Ok(9);
        }
        let occupying = self
            .profiles
            .iter()
            .find(|active| enable && state.target.is_none() && active.enabled_on(target));
        if let Some(active) = occupying {
            if active.class == 0 {
                return Ok(9);
            }
            if active.prevents_replacement_by(p) {
                return Ok(3);
            }
        }
        if !self.enterprise_permits_switch(p, target, enable) {
            return Ok(6);
        }
        let command = self.port.number;
        // An earlier LSI request must receive its own TERMINAL RESPONSE before another
        // operation can use its target, including after a targeted reset.
        if self.lsi_request_pending_for(target) {
            return Ok(5);
        }
        let command_busy = self.proactive_pending();
        let supports_lsi = self.port.supports_session_request();
        let port = core::iter::once(&mut self.port)
            .chain(&mut self.other_ports)
            .find(|p| p.number == target)
            .ok_or(Sw::PARAM)?;
        let cross_port_request = command != target && !port.terminal_profile.is_empty();
        if port.system_command_pending()
            || port.refresh.is_some()
            || port.reset_requested
            || port.pending_rpm.is_some_and(|plan| {
                state.target != Some(target) || !enable || plan.enable.is_some()
            })
            || (cross_port_request && command_busy)
        {
            return Ok(5);
        }
        if occupying.is_some() {
            return Ok(10);
        }
        if port.terminated
            || (port.terminal_refresh().is_none() && (enable || !port.terminal_profile.is_empty()))
            || (cross_port_request && !supports_lsi)
        {
            return Ok(7);
        }
        let plan = port.pending_rpm.get_or_insert_with(Default::default);
        if enable {
            plan.enable = Some(*id);
        } else {
            plan.disable = Some(*id);
        }
        state.target = Some(target);
        Ok(0)
    }

    /// The second return value indicates an immediate deletion requiring notification.
    pub fn rpm_delete_in_package(
        &mut self,
        state: &mut RpmPackageState,
        id: &Iccid,
        manager: &[u8],
        ci: &[u8; 20],
    ) -> Result<(u8, bool)> {
        let Some(index) = self.rpm_profile_index(id, RpmOperation::Delete, manager, ci) else {
            return Ok((7, false));
        };
        if self.profiles[index].details.policy.mask() & ProfilePolicyRules::PPR2 != 0 {
            return Ok((3, false));
        }
        if let Some(plan) = core::iter::once(&mut self.port)
            .chain(&mut self.other_ports)
            .find(|port| Some(port.number) == state.target)
            .and_then(|port| port.pending_rpm.as_mut())
            .filter(|plan| plan.disable == Some(*id) && !plan.delete)
        {
            plan.delete = true;
            return Ok((0, false));
        }
        if self.port_states().any(|p| {
            p.pending_refresh.is_some_and(|(pending, _)| pending == *id)
                || p.pending_rpm.is_some_and(|plan| plan.contains(id))
        }) {
            return Ok((2, false));
        }
        let code = self.manage_profile_at_port(0xbf33, index, false)?;
        Ok((code, code == 0))
    }

    /// Called after execution even if a subsequent command in the package failed.
    pub fn finish_rpm_switch(&mut self, state: RpmPackageState) -> Result<()> {
        let Some(target) = state.target else {
            return Ok(());
        };
        let command = self.port.number;
        self.select_port(target)?;
        let refresh = self.port.terminal_refresh();
        if let Some(qualifier) = refresh {
            self.port.refresh_qualifier = qualifier;
        } else if let Some(plan) = self.port.pending_rpm.take() {
            self.apply_rpm_switch(plan);
        }
        self.select_port(command)?;
        if command != target && refresh.is_some() {
            self.port.system_command = Some(SystemCommand::LsiRequest(target));
        }
        Ok(())
    }

    pub(super) fn cancel_switch_request(&mut self, target: u8) {
        if let Some(port) = self.other_ports.iter_mut().find(|p| p.number == target) {
            if (port.pending_rpm.take().is_some() || port.refresh.take().is_some())
                && !port.pairing_fetched
            {
                port.fetched = false;
            }
        }
    }

    pub(super) fn apply_rpm_switch(&mut self, plan: RpmSwitch) {
        if let Some(id) = plan.disable {
            let index = self
                .profiles
                .iter()
                .position(|p| p.wire_iccid() == id)
                .expect("validated RPM disable target");
            self.switch_profile(index, false);
            self.rpm_events.push((id, 4));
            if plan.delete {
                self.remove_profile(index);
                self.rpm_events.push((id, 2));
            }
        }
        if let Some(id) = plan.enable {
            let index = self
                .profiles
                .iter()
                .position(|p| p.wire_iccid() == id)
                .expect("validated RPM enable target");
            self.switch_profile(index, true);
            self.rpm_events.push((id, 8));
        }
    }

    /// Committed with the profile directory, then released by clear_modified_files.
    pub fn rpm_events(&self) -> &[(Iccid, u8)] {
        &self.rpm_events
    }

    pub fn restore_rpm_switch(&mut self, plan: Option<RpmSwitch>) -> Result<()> {
        if self.powered {
            return Err(Sw::CONDITIONS);
        }
        if let Some(plan) = plan {
            let on_port = self.active_profile();
            if self.mep_mode.dedicated_isdr() && self.port.number == 0
                || plan == RpmSwitch::default()
                || self.port.prior_operational_iccid.is_some()
                || self.port.terminated
                || self.port.refresh.is_some()
                || plan.delete && plan.disable.is_none()
                || on_port.map(CardProfile::wire_iccid) != plan.disable
                || on_port.is_some_and(|p| p.class == 0)
                || plan.enable.is_some_and(|id| {
                    !self
                        .profiles
                        .iter()
                        .any(|p| p.wire_iccid() == id && !p.enabled && p.class != 0)
                })
                || self.other_ports.iter().any(|p| {
                    p.refresh.is_some_and(|(id, _)| plan.contains(&id))
                        || p.prior_operational_iccid
                            .is_some_and(|id| plan.contains(&id))
                        || p.pending_rpm.is_some_and(|other| {
                            [other.enable, other.disable]
                                .into_iter()
                                .flatten()
                                .any(|id| plan.contains(&id))
                        })
                })
            {
                return Err(Sw::DATA);
            }
        }
        self.port.pending_rpm = plan;
        Ok(())
    }
}
