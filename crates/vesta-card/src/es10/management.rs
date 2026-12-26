//! Profile management, memory reset and port selection for ES10 commands.
use super::*;

impl Card {
    /// Delete after authenticating the SM-DP+ DeviceChangeData (§5.7.27).
    pub fn delete_for_device_change(&mut self, iccid: &[u8; 10]) -> Result<u8> {
        let Some(index) = self.profiles.by_iccid(iccid) else {
            return Ok(127);
        };
        Ok(match self.manage_profile_at_port(0xbf33, index, false)? {
            0 => 0,
            2 => 8,
            3 => 3,
            _ => 127,
        })
    }

    pub(crate) fn remove_profile(&mut self, index: usize) {
        let iccid = self.profiles.remove(index).wire_iccid();
        self.reconcile_ecat_endpoint();
        self.barred_csim.retain(|(owner, _)| *owner != iccid);
        for port in core::iter::once(&mut self.port).chain(&mut self.other_ports) {
            port.remove_file_updates(|id| id == iccid);
            if port.prior_operational_iccid == Some(iccid) {
                port.prior_operational_iccid = None;
            }
        }
    }

    pub(super) fn nickname(&mut self, mut input: &[u8]) -> Result<Vec<u8>> {
        let (t, id) = wire::take(&mut input)?;
        let (s, value) = only(input)?;
        if t != 0x5a || id.len() != 10 || s != 0x90 {
            return Err(DATA);
        }
        let nick = profile_metadata_text(value, 64)?;
        if let Some(i) = self.profiles.by_iccid(id) {
            self.profiles[i].nickname = nick.into();
            return Ok(tlv(0x80, &[0]));
        }
        Ok(tlv(0x80, &[1]))
    }

    pub(super) fn memory_reset(&mut self, input: &[u8], rsp: &mut impl RspBackend) -> Result<u8> {
        let (tag, bits) = only(input)?;
        if tag != 0x82 {
            return Err(DATA);
        }
        let supported = if RSP_V3 { 0xf8 } else { 0xe0 };
        let mask = match bits {
            [0] => 0,
            [unused, mask]
                if mask & !supported == 0
                    && *unused == mask.trailing_zeros() as u8
                    && *unused < 8 =>
            {
                *mask
            }
            _ => return Err(DATA),
        };
        if self.port.proactive_pending() {
            return Ok(CAT_BUSY);
        }
        // Deleting an enabled profile resets the whole platform. A disabled
        // profile can be removed during another port's CAT session unless
        // that port has already scheduled a switch involving the profile.
        for port in self.other_ports.iter().filter(|p| p.proactive_pending()) {
            for profile in self.profiles.iter().filter(|p| p.selected_for_reset(mask)) {
                let id = profile.wire_iccid();
                if profile.enabled
                    || port.refresh.is_some_and(|(target, _)| target == id)
                    || port.pending_rpm.is_some_and(|plan| plan.contains(&id))
                {
                    return Ok(CAT_BUSY);
                }
            }
        }
        rsp.begin_memory_reset(mask)?;
        Ok(self.apply_memory_reset(mask))
    }

    /// Finish an accepted ES10c reset, including one restored after power loss.
    /// The caller restores the command port and the validated reset-options mask.
    pub fn apply_memory_reset(&mut self, mask: u8) -> u8 {
        let restored_dp = mask & 0x20 != 0 && self.addresses.reset_default_dp();
        let before = self.profiles.len();
        let mut affected = 0u32;
        self.profiles.retain(|p| {
            let selected = p.selected_for_reset(mask);
            if selected {
                if let Some(number) = p.assigned_port() {
                    affected |= 1u32 << number;
                }
            }
            !selected
        });
        if self.profiles.len() == before {
            // SGP.22 §5.7.19 permits both codes for an address reset.
            // SGP.23-1 §§4.2.24.2.3/05 and 4.2.24.2.5/05 expect ok on change.
            return u8::from(!restored_dp);
        }
        self.reconcile_ecat_endpoint();
        self.barred_csim
            .retain(|(id, _)| self.profiles.by_iccid(id).is_some());
        for port in core::iter::once(&mut self.port).chain(&mut self.other_ports) {
            let deleted = |id: [u8; 10]| self.profiles.by_iccid(&id).is_none();
            port.remove_file_updates(deleted);
            if port.prior_operational_iccid.is_some_and(deleted) {
                port.prior_operational_iccid = None;
            }
            if port.refresh.is_some_and(|(id, _)| deleted(id)) {
                port.refresh = None;
                if !port.pairing_fetched {
                    port.fetched = false;
                }
            }
            if affected & (1u32 << port.number) == 0 {
                continue;
            }
            if let Some(prior) = port.prior_operational_iccid.take() {
                if let Some(i) = self
                    .profiles
                    .by_iccid(&prior)
                    .filter(|&i| !self.profiles[i].enabled)
                {
                    self.profiles.set_active(port.number, Some(i));
                    self.profiles.pins_mut(i).reset();
                }
            }
            port.refresh = None;
            port.fetched = false;
            port.clear_profile_session();
            for ch in port
                .channels
                .iter_mut()
                .flatten()
                .filter(|ch| ch.platform.is_none())
            {
                **ch = Channel::default();
            }
        }
        if affected != 0 {
            self.port.reset_requested = true;
            self.port.refresh_qualifier = 4;
        }
        0
    }

    pub(crate) fn manage_profile(&mut self, tag: u16, mut input: &[u8]) -> Result<Vec<u8>> {
        let mut requested_port = None;
        let (selector, refresh) = if tag == 0xbf33 {
            (only(input)?, false)
        } else {
            let (p, sub) = wire::take(&mut input)?;
            let (r, flag) = wire::take(&mut input)?;
            if !input.is_empty() {
                let (0x82, [port]) = only(input)? else {
                    return Err(DATA);
                };
                if !RSP_V3 || tag != 0xbf31 || self.mep_mode != lsi::MepMode::A1 {
                    return Err(DATA);
                }
                requested_port = Some(*port);
            }
            if p != 0xa0 || r != 0x81 || !matches!(flag, [0] | [0xff]) {
                return Err(DATA);
            }
            (only(sub)?, flag == [0xff])
        };
        let (t, id) = selector;
        if !matches!((t, id.len()), (0x5a, 10) | (0x4f, 1..=16)) {
            return Err(DATA);
        }
        let index = self.profile_index(t, id);
        let command_port = self.current_port();
        let peer = index
            .and_then(|i| self.profiles[i].assigned_port())
            .filter(|&p| p != command_port && tag == 0xbf32 && !self.mep_mode.dedicated_isdr());
        // SGP.22 §§5.7.16–17 check CAT on the Target Port. A separate
        // Command Port is needed only when it must issue an LSI COMMAND.
        if tag != 0xbf33
            && (self.profile_change_pending()
                || (peer.is_none()
                    && !self.mep_mode.dedicated_isdr()
                    && self.port.system_command_pending()))
        {
            return Ok(tlv(0x80, &[CAT_BUSY]));
        }
        let Some(i) = index else {
            return Ok(tlv(0x80, &[1]));
        };
        if !RSP_V3 {
            // SGP.22 v2.5 §§5.7.16–18 operate on a single enabled profile.
            // A persisted MEP layout may require a v3 command to change it.
            if tag != 0xbf33
                && (self.mep_mode.dedicated_isdr()
                    || self
                        .other_ports
                        .iter()
                        .any(|p| self.profiles.active_index(p.number).is_some()))
            {
                return Ok(tlv(0x80, &[127]));
            }
            let code = self.manage_profile_at_port(tag, i, refresh)?;
            return Ok(tlv(0x80, &[if code <= 5 { code } else { 127 }]));
        }
        if let Some(target) = peer {
            self.select_port(target)?;
            let result = if self.port.terminal_profile.is_empty() {
                self.manage_profile_at_port(tag, i, refresh)
                    .map(|code| tlv(0x80, &[code]))
            } else {
                Ok(tlv(0x80, &[7]))
            };
            self.select_port(command_port)?;
            return result;
        }
        if self.mep_mode.dedicated_isdr() && tag != 0xbf33 {
            return self.manage_profile_from_isdr(tag, i, refresh, requested_port);
        }
        self.manage_profile_at_port(tag, i, refresh)
            .map(|code| tlv(0x80, &[code]))
    }

    fn manage_profile_from_isdr(
        &mut self,
        tag: u16,
        index: usize,
        refresh: bool,
        requested: Option<u8>,
    ) -> Result<Vec<u8>> {
        let enable = tag == 0xbf31;
        let automatic = self.mep_mode == lsi::MepMode::A2;
        if self.profiles[index].enabled == enable {
            return Ok(tlv(0x80, &[2]));
        }
        if self.mep_limit.is_none() || refresh && automatic {
            return Ok(tlv(0x80, &[7]));
        }
        let target = match (enable, automatic) {
            (false, _) => self.profiles[index].assigned_port(),
            (true, true) => self.available_profile_port(None),
            (true, false) => requested,
        };
        let Some(target) = target.filter(|n| (1..=self.highest_negotiated_port).contains(n)) else {
            return Ok(tlv(0x80, &[if enable && automatic { 10 } else { 7 }]));
        };
        let command_port_busy = self.port.system_command_pending();
        self.select_port(target)?;
        let result = if self.port.terminated {
            Ok(7)
        } else if command_port_busy && refresh && !self.port.terminal_profile.is_empty() {
            // Preserve the outstanding command until its TERMINAL RESPONSE.
            Ok(CAT_BUSY)
        } else {
            self.manage_profile_at_port(tag, index, refresh)
        };
        let pending = self.port.refresh.is_some();
        self.select_port(0)?;
        let code = result?;
        let mut reply = tlv(0x80, &[code]);
        if code == 0 {
            if pending {
                self.port.system_command = Some(cat::SystemCommand::LsiRequest(target));
            }
            if enable && automatic {
                write_tlv(&mut reply, 0x81, &[target]);
            }
        }
        Ok(reply)
    }

    pub(crate) fn manage_profile_at_port(
        &mut self,
        tag: u16,
        i: usize,
        refresh: bool,
    ) -> Result<u8> {
        let iccid = self.profiles[i].wire_iccid();
        let reserved = self
            .port_states()
            .any(|p| p.pending_rpm.is_some_and(|plan| plan.contains(&iccid)))
            || self
                .other_ports
                .iter()
                .any(|port| port.refresh.is_some_and(|(id, _)| id == iccid));
        if tag != 0xbf33
            && (self.proactive_pending()
                || reserved
                || self.lsi_request_pending_for(self.port.number))
        {
            return Ok(CAT_BUSY);
        }
        if tag == 0xbf31
            && self
                .other_ports
                .iter()
                .any(|p| p.prior_operational_iccid == Some(iccid))
        {
            return Ok(4);
        }
        let enable = tag == 0xbf31;
        if (tag == 0xbf33 && self.profiles[i].enabled)
            || (tag != 0xbf33 && self.profiles[i].enabled == enable)
        {
            return Ok(2);
        }
        let target = &self.profiles[i];
        let active = self.profiles.active(self.port.number);
        if enable && active.is_none() && self.profile_limit_reached() {
            return Ok(10);
        }
        let forbidden = match tag {
            0xbf31 => active.is_some_and(|current| current.prevents_replacement_by(target)),
            0xbf32 => {
                target.class != 0 && target.details.policy.mask() & ProfilePolicyRules::PPR1 != 0
            }
            0xbf33 => target.details.policy.mask() & ProfilePolicyRules::PPR2 != 0,
            _ => return Err(DATA),
        };
        if forbidden {
            return Ok(3);
        }
        if tag != 0xbf33 && !self.enterprise_permits_switch(target, self.port.number, enable) {
            return Ok(6);
        }
        if (enable || RSP_V3 && tag == 0xbf33)
            && target.class != 0
            && active.is_some_and(|p| p.class == 0)
            && (tag == 0xbf33 || self.port.prior_operational_iccid != Some(target.wire_iccid()))
        {
            return Ok(4);
        }
        if tag == 0xbf33 {
            if reserved {
                return Ok(7);
            }
            self.remove_profile(i);
        } else {
            // MEP-A1 signals the target port's REFRESH via LSI COMMAND on port 0.
            let qualifier = self
                .port
                .terminal_refresh()
                .or((!RSP_V3).then_some(4))
                .filter(|_| {
                    !self.mep_mode.dedicated_isdr()
                        || self
                            .other_ports
                            .iter()
                            .any(|p| p.number == 0 && p.supports_session_request())
                });
            match (refresh, qualifier) {
                (true, Some(qualifier)) => {
                    self.port.refresh_qualifier = qualifier;
                    self.port.refresh = Some((target.wire_iccid(), enable));
                }
                // SGP.22 §5.7.17 permits immediate disable with refreshFlag set
                // only when CAT has not been initialised on the target port.
                (true, None) if enable || !self.port.terminal_profile.is_empty() => return Ok(7),
                _ => self.switch_profile(i, enable),
            }
        }
        Ok(0)
    }
}

impl CardProfile {
    fn selected_for_reset(&self, mask: u8) -> bool {
        let subset = match self.class {
            0 if self.details.preloaded_test => 0x10,
            0 => 0x40,
            1 => 0x08,
            _ => 0x80,
        };
        mask & subset != 0
    }
}
