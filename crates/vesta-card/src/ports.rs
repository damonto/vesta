//! Logical interfaces on one card share the same Profile directory.
use super::*;

/// Volatile APDU and CAT state belonging to one logical SE interface.
#[derive(Default)]
pub(super) struct PortSession {
    pub(super) prior_operational_iccid: Option<[u8; 10]>,
    pub(super) terminated: bool,
    pub(super) refresh: Option<([u8; 10], bool)>,
    pub(super) refresh_qualifier: u8,
    pub(super) pending_rpm: Option<RpmSwitch>,
    pub(super) reset_requested: bool,
    pub(super) number: u8,
    pub(super) clock: Option<vesta_profile::CardClock>,
    pub(super) channels: rfm::ChannelSlots,
    pub(super) ara_device_configs: Vec<Vec<u8>>,
    pub(super) awaiting_first_apdu: bool,
    pub(super) awaiting_gsm_session: bool,
    pub(super) gsm_files_invalidated: bool,
    pub(super) file_updates: Vec<PendingFileUpdate>,
    pub(super) file_updates_modified: bool,
    pub(super) envelope: Option<envelope::Envelope>,
    pub(super) terminal_apps: cat::TerminalRegistry,
    pub(super) eap: dispatch::eap::Sessions,
    pub(super) location: Option<cat::LocationSession>,
    pub(super) usim_pairing_queue: alloc::collections::VecDeque<(Vec<u8>, cat::IdentityKind)>,
    pub(super) prose_blocked: Vec<Vec<u8>>,
    pub(super) prose_bootstrap: Vec<Vec<u8>>,
    pub(super) csim_programming: Vec<naa::ProgrammingSession>,
    pub(super) event_list: cat::EventList,
    pub(super) ecat_clients: Vec<EcatClient>,
    pub(super) push: Option<cat::PendingPush>,
    pub(super) suspended_ota: Option<rfm::SuspendedScript>,
    pub(super) cat_tp: Option<alloc::boxed::Box<cat::CatTpBearer>>,
    pub(super) scp81_restore_pending: bool,
    pub(super) pending_scp81: alloc::collections::VecDeque<alloc::boxed::Box<cat::CatTpBearer>>,
    pub(super) polling: cat::Polling,
    pub(super) menu: cat::MenuState,
    pub(super) last_available_subscriber: Option<(u8, usize)>,
    pub(super) system_command: Option<cat::SystemCommand>,
    pub(super) metadata_alerts: alloc::collections::VecDeque<metadata::MetadataAlert>,
    pub(super) pairing_identities: Vec<(Vec<u8>, [u8; 9])>,
    pub(super) terminal_profile: Vec<u8>,
    pub(super) terminal_capability: Vec<u8>,
    pub(super) queued_capabilities: Vec<Vec<u8>>,
    pub(super) extended_channels: bool,
    pub(super) lpa_capabilities: u8,
    pub(super) fetched: bool,
    pub(super) response_started: Option<i64>,
    pub(super) response_apdus: u16,
    pub(super) pairing_fetched: bool,
}

impl PortSession {
    pub(super) fn capability_value(&self) -> Option<&[u8]> {
        // Preserve the distinction between no command and a valid empty A9.
        wire::single(&self.terminal_capability)
            .ok()
            .map(|(_, value)| value)
    }

    // The encapsulated session holds its endpoint even while a security
    // association is being established or replaced.
    pub(super) fn busy_ecat_aid<'a>(
        &self,
        endpoint: Option<&'a cat::Endpoint>,
        profile: &CardProfile,
    ) -> Option<&'a [u8]> {
        if self.ecat_clients.is_empty() || !profile.enabled_on(self.number) {
            return None;
        }
        endpoint?.owner(profile)
    }

    pub(super) fn profile_change_pending(&self) -> bool {
        self.reset_requested || self.refresh.is_some() || self.pending_rpm.is_some()
    }

    pub(super) fn system_command_pending(&self) -> bool {
        self.system_command.is_some() || !self.usim_pairing_queue.is_empty()
    }

    pub(super) fn proactive_pending(&self) -> bool {
        self.profile_change_pending() || self.system_command_pending()
    }

    pub(super) fn clear_session(&mut self) {
        self.channels.reset();
        *self = Self {
            channels: core::mem::take(&mut self.channels),
            number: self.number,
            prior_operational_iccid: self.prior_operational_iccid,
            clock: self.clock,
            file_updates: core::mem::take(&mut self.file_updates),
            file_updates_modified: self.file_updates_modified,
            terminated: self.terminated,
            refresh: self.refresh,
            pending_rpm: self.pending_rpm,
            refresh_qualifier: self.refresh_qualifier,
            ..Default::default()
        };
    }

    pub(super) fn clear_profile_session(&mut self) {
        self.gsm_files_invalidated = false;
        self.channels.discard_remote();
        self.envelope = None;
        self.ara_device_configs.clear();
        self.terminal_apps = Default::default();
        self.location = None;
        self.eap = Default::default();
        self.usim_pairing_queue.clear();
        self.pairing_fetched = false;
        self.prose_blocked.clear();
        self.prose_bootstrap.clear();
        self.csim_programming.clear();
        self.event_list = Default::default();
        self.ecat_clients.clear();
        self.cat_tp = None;
        self.pending_scp81.clear();
        self.push = None;
        self.suspended_ota = None;
        self.polling = Default::default();
        self.menu = Default::default();
        self.last_available_subscriber = None;
        self.system_command = None;
        self.metadata_alerts.clear();
        self.pairing_identities.clear();
        self.terminal_profile.clear();
    }

    pub(super) fn profile_switched(&mut self) {
        self.clear_profile_session();
        self.channels.set(0, Channel::default());
        for slot in &mut self.channels[1..] {
            let Some(ch) = slot else { continue };
            if !ch.aid.is_empty() || !ch.directory.is_empty() || ch.fid.is_some() {
                *slot = None;
            } else if ch.platform.is_some() {
                ch.file_security = Default::default();
            } else {
                // An MF channel stays open, but any queued FCP belongs to the old profile.
                **ch = Channel::default();
            }
        }
    }
}

/// Committed management state associated with one logical interface.
#[derive(Debug, Clone, Copy)]
pub struct PortState {
    pub number: u8,
    pub terminated: bool,
    pub prior_operational: Option<[u8; 10]>,
    pub pending_rpm: Option<RpmSwitch>,
    pub pending_refresh: Option<([u8; 10], bool)>,
}

impl Card {
    pub(super) fn proactive_pending(&self) -> bool {
        self.port.proactive_pending()
    }

    pub(super) fn profile_change_pending(&self) -> bool {
        self.port.profile_change_pending()
    }

    /// Configure logical interfaces before loading the shared profile directory.
    pub fn set_highest_port(&mut self, highest: u8) -> Result<()> {
        self.set_port_layout(highest, lsi::MepMode::B)
    }

    /// Select the physical port layout before loading profiles or powering the card.
    pub fn set_port_layout(&mut self, highest: u8, mode: lsi::MepMode) -> Result<()> {
        if highest > 31 || highest == 0 && mode != lsi::MepMode::B {
            return Err(Sw::PARAM);
        }
        if highest != 0
            && (!self.rat.permits_mep() || self.factory_umpc.is_some_and(|v| v[2] & 2 != 0))
        {
            return Err(Sw::DATA);
        }
        if self.powered || !self.profiles.is_empty() || self.port.number != 0 {
            return Err(Sw::CONDITIONS);
        }
        self.other_ports = (1..=highest)
            .map(|number| PortSession {
                number,
                clock: self.port.clock,
                refresh_qualifier: 4,
                ..Default::default()
            })
            .collect();
        self.mep_mode = mode;
        self.highest_negotiated_port = highest;
        self.mep_limit =
            (highest != 0).then_some(highest + u8::from(!self.mep_mode.dedicated_isdr()));
        Ok(())
    }

    /// Apply the result of MANAGE LSI on the physical interface.
    pub fn apply_lsi_configuration(&mut self, config: Option<lsi::Configuration>) {
        let config = config.filter(|c| c.mode == Some(self.mep_mode));
        self.highest_negotiated_port = config.map_or(0, |c| c.highest_lsi);
        self.mep_limit = config.map(|c| c.max_enabled_profiles);
    }

    /// Choose the execution context without resetting its channels or applets.
    pub fn select_port(&mut self, number: u8) -> Result<()> {
        if number != self.port.number {
            let next = self
                .other_ports
                .iter_mut()
                .find(|p| p.number == number)
                .ok_or(Sw::PARAM)?;
            core::mem::swap(&mut self.port, next);
            log::trace!("select port {} -> {number}", next.number);
        }
        Ok(())
    }

    pub fn port_states(&self) -> impl Iterator<Item = PortState> + '_ {
        core::iter::once(&self.port)
            .chain(&self.other_ports)
            .map(|p| PortState {
                number: p.number,
                terminated: p.terminated,
                prior_operational: p.prior_operational_iccid,
                pending_refresh: p.refresh,
                pending_rpm: p.pending_rpm,
            })
    }

    pub fn current_port(&self) -> u8 {
        self.port.number
    }

    /// Operational Profile displaced by a Test Profile on the selected port.
    pub fn prior_operational_iccid(&self) -> Option<[u8; 10]> {
        self.port.prior_operational_iccid
    }
}
