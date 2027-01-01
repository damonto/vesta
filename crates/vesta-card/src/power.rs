//! Power, reset, ATR and transport state for a single card.
use super::*;

impl Card {
    pub fn power_off(&mut self) {
        log::debug!("power off");
        self.barred_csim.clear();
        for port in core::iter::once(&mut self.port).chain(self.other_ports.iter_mut()) {
            port.clear_session();
        }
        for number in 0..=self.other_ports.len() as u8 {
            self.select_port(number).expect("configured port");
            self.reconcile_ber_transfers();
            self.reclaim_port_files();
        }
        self.select_port(0).expect("basic port");
        self.profiles.reset_transient_memory();
        self.powered = false;
        self.transport = ApduTransport::T0;
    }

    /// Install the platform monotonic source. Each power-on starts a new epoch.
    pub fn set_clock(&mut self, ticks: fn() -> u64) {
        for port in core::iter::once(&mut self.port).chain(self.other_ports.iter_mut()) {
            port.clock = Some(vesta_profile::CardClock::new(ticks));
        }
    }

    pub fn clock(&self) -> Option<vesta_profile::CardClock> {
        self.port.clock
    }

    /// Empty when the factory historical bytes are in effect.
    pub fn cold_atr_history(&self) -> core::cell::Ref<'_, [u8]> {
        core::cell::Ref::map(self.cold_atr_history.borrow(), Vec::as_slice)
    }

    pub fn restore_cold_atr_history(&mut self, history: Vec<u8>) -> Result<()> {
        if self.powered || history.len() > 15 {
            return Err(Sw::DATA);
        }
        self.cold_atr_history.replace(history);
        Ok(())
    }

    pub fn power_on(&mut self) -> Vec<u8> {
        self.power_on_interface(false)
    }

    fn power_on_interface(&mut self, with_lsi: bool) -> Vec<u8> {
        let cold = !self.powered;
        log::debug!("power on cold={cold}");
        self.powered = true;
        for number in 0..=self.other_ports.len() as u8 {
            self.select_port(number).expect("configured port");
            self.reset_port_session();
        }
        self.select_port(0).expect("basic port");
        self.transport = ApduTransport::T0;
        self.atr_for_reset(cold, with_lsi)
    }

    /// Power up the physical interface of a reader implementing MANAGE LSI.
    /// Logical resets return the ATR without the interface's LSI capability.
    pub fn power_on_with_lsi(&mut self) -> Vec<u8> {
        self.power_on_interface(true)
    }

    /// A warm reset addressed to the currently selected logical SE.
    pub fn reset_port(&mut self) -> Vec<u8> {
        self.reset_port_session();
        self.atr_for_reset(false, false)
    }

    fn reset_port_session(&mut self) {
        log::debug!("reset session port={}", self.port.number);
        self.suspension.after_reset();
        self.port.clock = self.port.clock.map(vesta_profile::CardClock::restart);
        self.port.reset_requested = false;
        if let Some(plan) = self.port.pending_rpm.take() {
            self.apply_rpm_switch(plan);
        } else if let Some((iccid, enable)) = self.port.refresh.take() {
            if let Some(i) = self.profiles.by_iccid(&iccid) {
                self.switch_profile(i, enable);
            }
        } else if self.suspension != suspension::State::AwaitingResume {
            self.end_profile_sessions();
        }
        self.port.clear_session();
        self.port.scp81_restore_pending = true;
        self.reconcile_ber_transfers();
        self.reclaim_port_files();
        if let Some(i) = self.profiles.active_index(self.port.number) {
            self.profiles.pins_mut(i).reset();
            for app in &self.profiles[i].image.applets {
                app.reset_transient_memory();
            }
        }
        self.port.channels.set(0, Channel::default());
        self.port.awaiting_first_apdu = !self.port.terminated;
        self.port.awaiting_gsm_session = !self.port.terminated;
    }

    /// Preview the selected port's ATR without resetting or applying pending changes.
    ///
    /// Cold resets can use installed historical bytes. `with_lsi` advertises
    /// MANAGE LSI on a physical interface; logical resets leave it clear.
    pub fn atr_for_reset(&self, cold: bool, with_lsi: bool) -> Vec<u8> {
        let history_start = ATR.len() - 1 - usize::from(ATR[1] & 15);
        let history = self.cold_atr_history.borrow();
        let mut atr = ATR[..history_start].to_vec();
        if cold && !self.port.terminated && !history.is_empty() {
            atr.extend_from_slice(&history);
        } else {
            atr.extend_from_slice(&ATR[history_start..ATR.len() - 1]);
            if self.port.terminated {
                atr.extend_from_slice(&[0x81, 0x0c]);
            }
        }
        atr[1] = (atr[1] & 0xf0) | (atr.len() - history_start) as u8;
        atr[8] |= u8::from(with_lsi);
        atr.push(atr[1..].iter().fold(0, |checksum, byte| checksum ^ byte));
        atr
    }

    pub fn is_terminated(&self) -> bool {
        self.port.terminated
    }

    /// Restore the selected logical SE's termination latch from durable storage.
    pub fn restore_termination(&mut self) {
        self.port.channels.discard_remote();
        self.port.terminated = true;
        self.port.pending_rpm = None;
        self.port.refresh = None;
        self.port.reset_requested = false;
    }

    pub(super) fn finish_card_termination(&mut self) {
        self.restore_termination();
        self.reset_port_session();
    }

    /// Contact protocol selected by the reader for subsequent APDUs.
    pub fn set_transport(&mut self, transport: ApduTransport) {
        for port in core::iter::once(&mut self.port).chain(&mut self.other_ports) {
            port.envelope = None;
            if transport != self.transport {
                for ch in port.channels.iter_mut().flatten() {
                    ch.response.clear_status();
                }
            }
        }
        self.transport = transport;
    }

    pub fn transport(&self) -> ApduTransport {
        self.transport
    }
}
