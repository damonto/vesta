//! SET UP EVENT LIST and Event Download (TS 102 223 §§6.4.16, 7.5).
use super::{envelope_fields as event_fields, take, Card, Result, Sw, ToolkitEvent};
use alloc::{vec, vec::Vec};

use ToolkitEvent::*;

mod network;

const POLL_NEGOTIATION: u8 = 28;

// TS 102 223 §7.9.1: data/channel status and local connection are physical
// terminal events. Profile Container and polling negotiation are system events.
fn client_event(id: u8) -> bool {
    matches!(id, 0..=8 | 11 | 12 | 14..=24 | 29 | 30)
}

const EVENTS: [(u8, ToolkitEvent); 27] = [
    (0, MtCall),
    (1, CallConnected),
    (2, CallDisconnected),
    (3, LocationStatus),
    (4, UserActivity),
    (5, IdleScreenAvailable),
    (6, CardReaderStatus),
    (7, LanguageSelection),
    (8, BrowserTermination),
    (9, DataAvailable),
    (10, ChannelStatus),
    (11, AccessTechnologyChange),
    (12, DisplayParametersChanged),
    (13, LocalConnection),
    (14, NetworkSearchModeChange),
    (15, BrowsingStatus),
    (16, FramesInformationChanged),
    (17, WlanAccessStatus),
    (18, NetworkRejection),
    (19, HciConnectivity),
    (20, MultipleAccessTechnologyChange),
    (21, CsgCellSelection),
    (22, ContactlessStateRequest),
    (23, ImsRegistration),
    (24, IncomingImsData),
    (29, DataConnectionStatus),
    (30, CagCellSelection),
];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Events(u32);

impl Events {
    fn subscriptions(applets: &[vesta_profile::Applet], include: impl Fn(u8) -> bool) -> Self {
        let mut requested = Self::default();
        for (id, event) in EVENTS {
            if include(id) && applets.iter().any(|app| app.subscribes_to(event)) {
                requested.0 |= 1 << id;
            }
        }
        requested
    }

    fn supported_by(mut self, profile: &[u8]) -> Self {
        if profile.get(4).is_none_or(|caps| caps & 1 == 0) {
            return Self::default();
        }
        for (id, _) in EVENTS {
            if !terminal_supports(profile, id) {
                self.0 &= !(1 << id);
            }
        }
        self
    }

    pub(super) fn has_secured_profile(self) -> bool {
        self.0 & (1 << super::ecat::secure::SECURED_PROFILE) != 0
    }

    pub(super) fn has_profile_container(self) -> bool {
        self.0 & (1 << super::ecat::PROFILE_CONTAINER) != 0
    }

    pub(super) fn has_cat_tp_events(self) -> bool {
        self.0 & (3 << 9) == 3 << 9
    }

    pub(super) fn len(self) -> usize {
        13 + self.0.count_ones() as usize
    }

    pub(super) fn command(self) -> Vec<u8> {
        let mut command = vec![
            0xd0,
            (self.len() - 2) as u8,
            0x81,
            3,
            1,
            5,
            0,
            0x82,
            2,
            0x81,
            0x82,
            0x99,
            self.0.count_ones() as u8,
        ];
        command.extend((0..32).filter(|id| self.0 & (1 << id) != 0));
        command
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct EventList {
    // Kept separately so a terminal rejection does not immediately trigger another FETCH.
    requested: Events,
    pub(super) active: Events,
    pub(crate) current_access: Option<u8>,
}

impl EventList {
    pub(crate) fn secure_event_pending(&self) -> bool {
        self.active.has_secured_profile() || self.requested.has_secured_profile()
    }

    pub(crate) fn checkpoint(&self) -> Vec<u8> {
        let mut bytes = self.requested.0.to_be_bytes().to_vec();
        bytes.extend(self.active.0.to_be_bytes());
        bytes.extend(self.current_access);
        bytes
    }

    pub(crate) fn from_checkpoint(bytes: &[u8]) -> Result<Self> {
        let (requested, active) = bytes.split_first_chunk::<4>().ok_or(Sw::DATA)?;
        let requested = u32::from_be_bytes(*requested);
        let (active, remaining) = active.split_first_chunk::<4>().ok_or(Sw::DATA)?;
        let active = u32::from_be_bytes(*active);
        let current_access = match remaining {
            [] => None,
            [technology] if active & (1 << 11) != 0 => Some(*technology),
            _ => return Err(Sw::DATA),
        };
        let system = (1 << POLL_NEGOTIATION) | (1 << super::ecat::PROFILE_CONTAINER);
        let known = EVENTS.iter().fold(system, |mask, (id, _)| mask | 1 << id);
        if (requested | active) & !known != 0 {
            return Err(Sw::DATA);
        }
        Ok(Self {
            requested: Events(requested),
            active: Events(active),
            current_access,
        })
    }

    pub(super) fn from_client_checkpoint(bytes: &[u8], profile: &[u8]) -> Result<Self> {
        let flags = Self::from_checkpoint(bytes)?;
        let allowed = EVENTS
            .iter()
            .filter(|(id, _)| client_event(*id))
            .fold(0u32, |mask, (id, _)| mask | 1 << id);
        if flags.current_access.is_some()
            || (flags.requested.0 | flags.active.0) & !allowed != 0
            || flags.active.supported_by(profile) != flags.active
        {
            return Err(Sw::DATA);
        }
        Ok(flags)
    }

    pub(super) fn activate(&mut self, events: Events) {
        self.active = events;
        if events.0 & (1 << 11) == 0 {
            self.current_access = None;
        }
    }

    pub(super) fn update_client_profile(&mut self, profile: &[u8]) {
        self.active = self.active.supported_by(profile);
        if profile.get(4).is_none_or(|caps| caps & 1 == 0) {
            self.requested = Events::default();
        }
    }

    // The device disarms user activity and idle screen after delivery. Preserve
    // the requested mask when another list for the same device is in flight.
    fn disarm(&mut self, id: u8, updating: bool) {
        self.active.0 &= !(1 << id);
        if !updating {
            self.requested.0 &= !(1 << id);
        }
    }

    pub(super) fn request_cat_tp(&mut self) {
        // An earlier SET UP EVENT LIST might have been rejected. A fresh open
        // must be able to request these events even when applets also use them.
        if !self.active.has_cat_tp_events() {
            self.requested.0 &= !(3 << 9);
        }
    }
}

fn terminal_supports(profile: &[u8], id: u8) -> bool {
    let has = |byte: usize, mask: u8| profile.get(byte - 1).is_some_and(|b| b & mask != 0);
    match id {
        // In bytes 5–6 the event bits follow SET UP EVENT LIST.
        0..=14 => has(5 + usize::from((id + 1) / 8), 1 << ((id + 1) % 8)),
        15 => has(25, 0x01),
        16 => has(25, 0x04),
        17 => has(25, 0x08) || has(33, 0x20),
        18 => has(25, 0x50) || has(36, 0x22),
        19 => has(25, 0x20),
        20 => has(6, 0x10) && has(25, 0x80),
        21 => has(26, 0x01),
        22 => has(26, 0x02),
        23 => has(31, 0x40),
        24 => has(31, 0x20),
        29 => has(35, 0x03) || has(36, 0x01),
        30 => has(36, 0x40),
        _ => false,
    }
}

impl Card {
    pub(super) fn next_event_list(&mut self) -> Option<Events> {
        let capabilities = self.port.terminal_profile.get(4).copied().unwrap_or(0);
        let mut desired = Events::default();
        // §7.5.20: all sessions must end before removal of the event.
        if self.secured_ecat_configured() {
            if !self.port.ecat_clients.is_empty()
                || capabilities & 1 != 0
                    && self
                        .port
                        .terminal_profile
                        .get(31)
                        .is_some_and(|b| b & 0x20 != 0)
            {
                desired.0 |= 1 << super::ecat::secure::SECURED_PROFILE;
            }
        } else if !self.port.ecat_clients.is_empty()
            || (super::ecat::supports_profile_container(&self.port.terminal_profile)
                && self.active_profile().is_some())
        {
            desired.0 |= 1 << super::ecat::PROFILE_CONTAINER;
        }
        if capabilities & 1 != 0 {
            if let Some(active) = self.active_profile() {
                // TS 102 223 §4.12. SEND USSD capability and the location
                // required by CCAT MO SMS control depend on the current RAT.
                let terminal = &self.port.terminal_profile;
                let rat_dependent_ussd = super::csim::supports_ussd_submit(terminal)
                    && !super::csim::supports_cdma_ussd(terminal)
                    && self.ussd_application().is_some();
                let cdma_sms_control = terminal.get(19).is_some_and(|byte| byte & 0x10 != 0)
                    && active.image.application_aids().any(|aid| {
                        aid.starts_with(crate::naa::CSIM)
                            && crate::naa::has_service(
                                active.image.application_content(aid, 0x6f32),
                                43,
                            )
                    });
                if terminal_supports(terminal, 11) && (rat_dependent_ussd || cdma_sms_control) {
                    desired.0 |= 1 << 11;
                }
                if (self.port.polling.active_seconds.is_some()
                    || active
                        .image
                        .applets
                        .iter()
                        .any(|app| app.subscribes_to(PollIntervalNegotiation)))
                    && self
                        .port
                        .terminal_profile
                        .get(32)
                        .is_some_and(|v| v & 4 != 0)
                {
                    desired.0 |= 1 << POLL_NEGOTIATION;
                }
                if self.port.cat_tp.is_some()
                    && terminal_supports(&self.port.terminal_profile, 9)
                    && terminal_supports(&self.port.terminal_profile, 10)
                {
                    desired.0 |= 3 << 9;
                }
                desired.0 |= Events::subscriptions(&active.image.applets, |_| true)
                    .supported_by(&self.port.terminal_profile)
                    .0;
            }
        }
        (core::mem::replace(&mut self.port.event_list.requested, desired) != desired)
            .then_some(desired)
    }

    pub(super) fn next_ecat_event_list(&mut self) -> Option<(u8, Events)> {
        if self.port.ecat_clients.is_empty() {
            return None;
        }
        let profile = self.active_profile()?;
        // These events use the client's terminal profile and event data.
        // Physical-channel ownership and NAA services do not apply (§7.9.1).
        let apps = match self.ecat_endpoint.as_ref().and_then(|e| e.owner(profile)) {
            Some(owner) => profile
                .image
                .applets
                .iter()
                .find(|app| app.aid() == owner)
                .map(core::slice::from_ref)
                .unwrap_or_default(),
            None => &profile.image.applets,
        };
        let requested = Events::subscriptions(apps, client_event);
        self.port.ecat_clients.iter_mut().find_map(|client| {
            let desired = requested.supported_by(&client.profile);
            (core::mem::replace(&mut client.events.requested, desired) != desired)
                .then_some((client.identity, desired))
        })
    }

    pub(super) fn download_ecat_event(&mut self, client: usize, payload: &[u8]) -> Result<Vec<u8>> {
        let id = event_id(payload)?;
        let event = toolkit_event(id)?;
        let source = &self.port.ecat_clients[client];
        if source.events.active.0 & (1 << id) == 0 {
            return Err(Sw::CONDITIONS);
        }
        validate_download(event, payload, None, &source.profile)?;
        let updating = matches!(&self.port.system_command, Some(super::SystemCommand::EcatEvents(identity, _)) if *identity == source.identity);
        self.dispatch_ecat_event(event, (0xd6, payload))?;
        if matches!(event, UserActivity | IdleScreenAvailable) {
            self.port.ecat_clients[client].events.disarm(id, updating);
        }
        Ok(Vec::new())
    }

    pub(super) fn download_event(&mut self, original: &[u8]) -> Result<Vec<u8>> {
        let id = event_id(original)?;
        if matches!(
            id,
            super::ecat::secure::SECURED_PROFILE | super::ecat::PROFILE_CONTAINER
        ) {
            return self.ecat_profile(id, original);
        }
        if id == POLL_NEGOTIATION {
            if self.port.event_list.active.0 & (1 << id) == 0 {
                return Err(Sw::CONDITIONS);
            }
            let [_, devices, duration] = event_fields(original, [0x19, 2, 4])?;
            if !matches!(devices, Some([0x82, 0x81, ..])) {
                return Err(Sw::DATA);
            }
            let seconds = super::poll::duration_seconds(duration.ok_or(Sw::DATA)?)?;
            self.dispatch_toolkit_event(PollIntervalNegotiation, Some((0xd6, original)))?;
            let maximum = self.requested_poll_seconds();
            return self.port.polling.negotiate(seconds, maximum);
        }
        let event = toolkit_event(id)?;
        let services = if matches!(event, MtCall | CallConnected | CallDisconnected) {
            let active = self.active_profile().ok_or(Sw::CONDITIONS)?;
            let selected = self.port.channels[0].as_ref().map(|ch| ch.aid.as_slice());
            super::ims::Services::read(&active.image, selected)
        } else {
            Default::default()
        };
        let owner = validate_download(
            event,
            original,
            Some(&services),
            &self.port.terminal_profile,
        )?;
        let bit = 1 << id;
        if self.port.event_list.active.0 & bit == 0 {
            return Err(Sw::CONDITIONS);
        }
        if let Some(owner) = owner {
            if let EventOwner::Channel {
                id,
                bearer,
                local_address,
            } = owner
            {
                if self.cat_tp_channel() == Some(id) {
                    if bearer || local_address {
                        return Err(Sw::DATA);
                    }
                    return self.cat_tp_event(event, original).map(|()| Vec::new());
                }
            }
            self.dispatch_owned_event(event, (0xd6, original), |app| owner.matches(app))?;
            return Ok(Vec::new());
        }
        let technology = if event == AccessTechnologyChange {
            let [_, _, Some([technology, ..])] = event_fields(original, [0x19, 2, 0x3f])? else {
                return Err(Sw::DATA);
            };
            Some(*technology)
        } else {
            None
        };
        self.dispatch_toolkit_event(event, Some((0xd6, original)))?;
        if let Some(technology) = technology {
            self.port.event_list.current_access = Some(technology);
        }
        if !matches!(event, UserActivity | IdleScreenAvailable) {
            return Ok(Vec::new());
        }
        self.port.event_list.disarm(
            id,
            matches!(
                self.port.system_command,
                Some(super::SystemCommand::EventList(_))
            ),
        );
        Ok(Vec::new())
    }
}

fn toolkit_event(id: u8) -> Result<ToolkitEvent> {
    EVENTS
        .into_iter()
        .find(|&(n, _)| id == n)
        .map(|(_, event)| event)
        .ok_or(Sw(0x6a81))
}

fn event_id(mut payload: &[u8]) -> Result<u8> {
    while let Some((tag, _, value)) = take(&mut payload)? {
        if tag == 0x19 {
            return match value {
                [id] => Ok(*id),
                _ => Err(Sw::DATA),
            };
        }
    }
    Err(Sw::DATA)
}

enum EventOwner {
    LocalService(u8),
    Channel {
        id: u8,
        bearer: bool,
        local_address: bool,
    },
}

impl EventOwner {
    fn matches(&self, app: &vesta_profile::Applet) -> Result<bool> {
        use vesta_profile::BipMode;
        match *self {
            Self::LocalService(id) => Ok(app.service_declared(id)),
            Self::Channel {
                id,
                bearer,
                local_address,
            } => {
                let Some(mode) = app.bip_channels().mode(id) else {
                    return Ok(false);
                };
                // TS 102 223 §7.5.11.2 restricts these objects to background OPENs.
                match mode {
                    BipMode::Background {
                        dynamic_local_address,
                    } if !local_address || dynamic_local_address => Ok(true),
                    _ if !bearer && !local_address => Ok(true),
                    _ => Err(Sw::DATA),
                }
            }
        }
    }
}

fn is_ip_address(address: &[u8]) -> bool {
    matches!(
        (address.first(), address.len()),
        (Some(0x21), 5..) | (Some(0x57), 17..)
    )
}

// Validate the routing objects here. The callback receives the full original list.
fn validate_download(
    event: ToolkitEvent,
    mut payload: &[u8],
    // TS 102 223 §7.9.1 excludes NAA service tables for encapsulated envelopes.
    ims: Option<&super::ims::Services>,
    profile: &[u8],
) -> Result<Option<EventOwner>> {
    if event == DataConnectionStatus {
        return network::validate_data_connection(payload, profile).map(|()| None);
    }
    if matches!(event, CsgCellSelection | CagCellSelection) {
        return network::validate_cell_selection(event, payload).map(|()| None);
    }
    if event == NetworkRejection {
        return network::validate_network_rejection(payload, profile).map(|()| None);
    }
    let detail = match event {
        MtCall | CallConnected => Some((0x1c, 1..=1)),
        CallDisconnected => Some((0x1c, 1..=255)),
        ContactlessStateRequest => Some((0x53, 1..=1)),
        IncomingImsData => Some((0x76, 1..=usize::MAX)),
        FramesInformationChanged => Some((0x67, 1..=31)),
        WlanAccessStatus => Some((0x4b, 1..=1)),
        LocalConnection => Some((0x41, 3..=255)),
        DataAvailable | ChannelStatus => Some((0x38, 2..=2)),
        LocationStatus => Some((0x1b, 1..=1)),
        CardReaderStatus => Some((0x20, 1..=1)),
        DisplayParametersChanged => Some((0x40, 3..=3)),
        NetworkSearchModeChange => Some((0x65, 1..=1)),
        LanguageSelection => Some((0x2d, 2..=2)),
        BrowserTermination => Some((0x34, 1..=1)),
        BrowsingStatus => Some((0x64, 1..=255)),
        AccessTechnologyChange => Some((0x3f, 1..=1)),
        MultipleAccessTechnologyChange => Some((0x3f, 1..=255)),
        _ => None,
    };
    let sources: &[u8] = match event {
        IdleScreenAvailable => &[0x02],
        MtCall | LocalConnection | ImsRegistration | IncomingImsData => &[0x83],
        CallConnected | CallDisconnected => &[0x82, 0x83],
        _ => &[0x82],
    };
    let mut devices = false;
    let mut detail_value = None;
    let mut location_info = None;
    let mut channel_length = false;
    let mut transport = false;
    let mut address = None;
    let mut bearer = false;
    let mut ims_uri = false;
    let mut truncated = false;
    let mut registration_result = None;
    let mut seen = 0u128;
    while let Some((tag, required, value)) = take(&mut payload)? {
        // Each object in these event structures occurs at most once (§6.10.5).
        // Keep the original envelope available to the application.
        if let Some(bit) = 1u128.checked_shl(u32::from(tag)) {
            if seen & bit != 0 {
                continue;
            }
            seen |= bit;
        }
        if let Some((_, size)) = detail.as_ref().filter(|(t, _)| *t == tag) {
            if detail_value.is_none() {
                // TS 102 223 §6.10.8: a fixed-format object's defined prefix
                // remains meaningful when the terminal appends extension bytes.
                let known = if size.start() == size.end() {
                    value.get(..*size.end())
                } else {
                    size.contains(&value.len()).then_some(value)
                };
                detail_value = Some(known.ok_or(Sw::DATA)?);
            }
            continue;
        }
        match tag {
            0x19 => (),
            2 if !devices => {
                if !matches!(value, [source, 0x81, ..] if sources.contains(source)) {
                    return Err(Sw::DATA);
                }
                devices = true;
            }
            2 => (),
            0x49 if event == LocalConnection => {
                // The coding type fixes the address width (§8.68). Ignore
                // extensions after the address as required by §6.10.8.
                if !matches!(
                    (value.first(), value.len()),
                    (Some(0), 7..) | (Some(1), 5..)
                ) {
                    return Err(Sw::DATA);
                }
            }
            0x3c if event == LocalConnection => {
                if !matches!(value, [1..=6, _, _, ..]) {
                    return Err(Sw::DATA);
                }
                transport = true;
            }
            0x3e if matches!(event, LocalConnection | ChannelStatus) => {
                address.get_or_insert(value);
            }
            0x13 if event == LocationStatus => {
                location_info.get_or_insert(value);
            }
            0x37 if event == DataAvailable => {
                if value.is_empty() {
                    return Err(Sw::DATA);
                }
                channel_length = true;
            }
            0x35 if event == ChannelStatus => {
                // §8.52: one bearer type byte, followed by bearer-specific parameters.
                // The default bearer has no parameters.
                if !bearer && !matches!(value, [3] | [1 | 2 | 4..=0x0e | 0x10, ..]) {
                    return Err(Sw::DATA);
                }
                bearer = true;
            }
            0x31 if event == MtCall => {
                if ims.is_some_and(|ims| !ims.supports(99, 11)) {
                    return Err(Sw::CONDITIONS);
                }
                super::ims::validate_uri(value)?;
                ims_uri = true;
            }
            0x77 | 0x78 if event == ImsRegistration => {
                // Success carries an IMPU list, failure carries a SIP status.
                if let Some(previous) = registration_result {
                    if previous != tag {
                        return Err(Sw::DATA);
                    }
                } else {
                    super::ims::check_registration_result(tag, value)?;
                    registration_result = Some(tag);
                }
            }
            0x73 if event == MtCall => {
                if !value.is_empty() {
                    return Err(Sw::DATA);
                }
                truncated = true;
            }
            0x7e if matches!(event, MtCall | CallConnected | CallDisconnected) => {
                if ims.is_some_and(|ims| !ims.supports(103, 12)) {
                    return Err(Sw::CONDITIONS);
                }
                super::ims::check_media_type(value)?;
            }
            0x55 if event == CallDisconnected => {
                if ims.is_some_and(|ims| !ims.supports(104, 13)) {
                    return Err(Sw::CONDITIONS);
                }
                if !matches!(value, [1 | 2, _, _, ..]) {
                    return Err(Sw::DATA);
                }
            }
            0x06 | 0x08 if event == MtCall => (), // Address and subaddress
            0x1a if event == CallDisconnected => (), // Cause may be empty on radio timeout
            _ if !required => (),
            _ => return Err(Sw::DATA),
        }
    }
    if !devices
        || detail.is_some() && detail_value.is_none()
        || event == ImsRegistration && registration_result.is_none()
        || truncated && !ims_uri
    {
        return Err(Sw::DATA);
    }
    if matches!(event, ContactlessStateRequest | WlanAccessStatus)
        && !matches!(detail_value, Some([0..=2]))
    {
        return Err(Sw::DATA);
    }
    if event == NetworkSearchModeChange && !matches!(detail_value, Some([0 | 1])) {
        return Err(Sw::DATA);
    }
    if event == FramesInformationChanged {
        let Some((&default, frames)) = detail_value.and_then(|v| v.split_first()) else {
            return Err(Sw::DATA);
        };
        // Each frame has a height and a width, in frame identifier order.
        if frames.len() % 2 != 0
            || (default == 0) != frames.is_empty()
            || usize::from(default) > frames.len() / 2
        {
            return Err(Sw::DATA);
        }
    }
    if event == LocalConnection {
        let Some([0..=4, id @ 0..=7, ..]) = detail_value else {
            return Err(Sw::DATA);
        };
        if transport && !address.is_some_and(is_ip_address) {
            return Err(Sw::DATA);
        }
        return Ok(Some(EventOwner::LocalService(*id)));
    }
    if event == LocationStatus {
        // The location format is access-technology specific (TS 102 223 §8.19).
        match (detail_value, location_info) {
            (Some([0]), Some(info)) if !info.is_empty() => (),
            (Some([1 | 2]), None) => (),
            _ => return Err(Sw::DATA),
        }
    }
    if matches!(event, DataAvailable | ChannelStatus) {
        let Some([first, _]) = detail_value else {
            return Err(Sw::DATA);
        };
        let channel = first & 7;
        if channel == 0 || (event == DataAvailable && !channel_length) {
            return Err(Sw::DATA);
        }
        if address.is_some_and(|a| !is_ip_address(a)) {
            return Err(Sw::DATA);
        }
        return Ok(Some(EventOwner::Channel {
            id: channel,
            bearer,
            local_address: address.is_some(),
        }));
    }
    Ok(None)
}
