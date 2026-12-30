//! ETSI TS 102 223 terminal profile, proactive REFRESH and CAT ENVELOPE handling.
use super::{wire, Card, CardBackend, Channel, Command, Result, Sw};
use alloc::vec::Vec;
use vesta_profile::{PostedEnvelope, ToolkitEvent};

mod cat_tp;
pub(crate) use cat_tp::{CatTpBearer, PendingPush};
pub use cat_tp::{
    CatTpEndpoint, DeferredCatTpCommand, DeferredCatTpOta, PushReceipt, Scp81Checkpoint,
    Scp81Client, Scp81Connection, Scp81Delivery, Scp81Script,
};

mod geolocation;
pub use geolocation::GeographicalLocationResult;
pub(crate) use geolocation::LocationSession;

mod pairing;
pub(crate) use pairing::IdentityKind;

mod launch;
pub use launch::TerminalLaunchResult;

mod registry_checkpoint;
pub(crate) use registry_checkpoint::RegistryOwner;

mod proactive;

mod call_control;

mod csim;

mod ims;

mod cell_broadcast;

mod prose;

mod mms;
pub use mms::{MmsTransfer, MmsTransferUpdate};

mod sms_download;
pub use sms_download::{SmsAddress, SmsPpDownload, SmsSubmitRoute, IMS_DUMMY_ADDRESS};

mod sms_control;

mod menu;
pub(super) use menu::MenuState;

mod poll;
pub(super) use poll::Polling;

mod ecat;
pub(crate) use ecat::secure::Endpoint;
pub use ecat::EcatClient;

mod event_list;
pub(super) use event_list::EventList;

use crate::naa::ISIM_PREFIX;
use vesta_profile::is_usim_aid;

// TS 31.111 §8.19.3–4. The satellite serving cell may also carry up to
// twelve complete tracking area identities, with either value of the CR bit.
fn satellite_location(value: &[u8], nr: bool) -> bool {
    let (cell_size, tag, tai_size) = if nr { (11, 0x57, 6) } else { (9, 0x56, 5) };
    match value.get(cell_size..) {
        Some([]) => true,
        Some([id, length, list @ ..]) => {
            id & 0x7f == tag
                && usize::from(*length) == list.len()
                && (tai_size..=12 * tai_size).contains(&list.len())
                && list.len().is_multiple_of(tai_size)
        }
        _ => false,
    }
}

pub(super) const REFRESH: &[u8] = &[0xd0, 9, 0x81, 3, 1, 1, 4, 0x82, 2, 0x81, 0x82];

// A selected application disambiguates profiles containing multiple USIMs/ISIMs.
fn application<'a>(
    image: &'a vesta_profile::InstalledProfile,
    selected: Option<&[u8]>,
    matches_aid: impl Fn(&[u8]) -> bool,
) -> Option<&'a [u8]> {
    let mut candidates = image
        .directories()
        .filter(|dir| dir.is_application() && !dir.is_terminated())
        .map(|dir| dir.application.as_slice())
        .filter(|aid| matches_aid(aid));
    if let Some(aid) = selected.filter(|aid| matches_aid(aid)) {
        return candidates.find(|candidate| *candidate == aid);
    }
    let first = candidates.next()?;
    candidates.next().is_none().then_some(first)
}

// TS 102 223 §6.10.5: only the first occurrence of a recognized object counts.
fn envelope_fields<const N: usize>(
    mut payload: &[u8],
    tags: [u16; N],
) -> Result<[Option<&[u8]>; N]> {
    let mut fields = [None; N];
    while let Some((tag, required, value)) = take(&mut payload)? {
        if let Some(index) = tags.iter().position(|expected| *expected == tag) {
            fields[index].get_or_insert(value);
        } else if required {
            return Err(Sw::DATA);
        }
    }
    Ok(fields)
}

// A comprehension-TLV uses an optional 7F escape and a separate CR bit.
// The encoding of its length/value is shared with BER-TLV.
pub(super) fn take<'a>(input: &mut &'a [u8]) -> Result<Option<(u16, bool, &'a [u8])>> {
    let (tag, tail) = match *input {
        [0x7f, hi, lo, tail @ ..] => {
            let tag = u16::from_be_bytes([*hi, *lo]);
            if tag & 0x7fff < 0x7f {
                return Err(Sw::DATA);
            }
            (tag, tail)
        }
        [0x7f, ..] | [] => return Ok(None),
        [0 | 0x80 | 0xff, ..] => return Err(Sw::DATA),
        [byte, tail @ ..] => (u16::from(byte & 0x7f) | (u16::from(byte & 0x80) << 8), tail),
    };
    // §6.10.2 discards a trailing incomplete tag/length header.
    if tail.is_empty()
        || (matches!(tail[0], 0x81..=0x83) && tail.len() <= usize::from(tail[0] & 0x7f))
    {
        return Ok(None);
    }
    *input = tail;
    Ok(Some((
        tag & 0x7fff,
        tag & 0x8000 != 0,
        wire::take_value(input)?,
    )))
}

// TS 102 223 §§7.4, 8.37 and 8.38: elapsed hours, minutes and seconds
// use swapped BCD. A delayed ENVELOPE can exceed the originally requested time.
fn expired_timer(mut payload: &[u8]) -> Result<u8> {
    let mut devices = false;
    let mut id = None;
    let mut elapsed = false;
    while let Some((tag, required, value)) = take(&mut payload)? {
        match tag {
            2 if devices => (),
            2 if value.starts_with(&[0x82, 0x81]) => devices = true,
            0x24 if id.is_some() => (),
            0x24 => {
                id = Some(
                    *value
                        .first()
                        .filter(|id| (1..=8).contains(*id))
                        .ok_or(Sw::DATA)?,
                )
            }
            0x25 if elapsed => (),
            0x25 => {
                let &[hours, minutes, seconds] = value.first_chunk().ok_or(Sw::DATA)?;
                if [hours, minutes, seconds].iter().any(|v| v >> 4 > 9)
                    || hours & 15 > 9
                    || minutes & 15 > 5
                    || seconds & 15 > 5
                {
                    return Err(Sw::DATA);
                }
                elapsed = true;
            }
            2 => return Err(Sw::DATA),
            _ if !required => (),
            _ => return Err(Sw::DATA),
        }
    }
    id.filter(|_| devices && elapsed).ok_or(Sw::DATA)
}

fn lsi_session_request(port: u8) -> Vec<u8> {
    alloc::vec![0xd0, 12, 0x81, 3, 1, 0x79, 0, 0x82, 2, 0x81, 0x82, 0x92, 1, port]
}

// TS 102 223 §6.8.0: ignore conditional objects which do not apply to
// this response, even when the terminal sets the CR bit.
fn conditional_response_object(tag: u16) -> bool {
    matches!(tag,
        4 | 0x0d | 0x10 | 0x13 | 0x14 | 0x16 | 0x1d | 0x20..=0x21
        | 0x23..=0x27 | 0x29 | 0x2d | 0x2e | 0x34..=0x3a | 0x3e..=0x41
        | 0x45 | 0x62 | 0x63 | 0x65 | 0x67 | 0x7a
        // TS 31.111 §§6.8.0, 9.3: access-specific local information.
        | 0x09 | 0x0a | 0x31 | 0x4a | 0x52 | 0x55..=0x57 | 0x69 | 0x79 | 0x7e
        // C.S0035-B v2.0: cdma2000 ESN and MEID.
        | 0x46 | 0x6d)
}

fn command_performed(mut data: &[u8], kind: u8, qualifier: u8) -> Result<bool> {
    let mut command = None;
    let mut result = None;
    let mut devices = false;
    while let Some((tag, required, value)) = take(&mut data)? {
        match tag {
            1 if command.is_some() => (),
            1 if required => command = Some(value),
            2 if devices => (),
            2 if value.starts_with(&[0x82, 0x81]) || !required => devices = true,
            3 => {
                result.get_or_insert(value);
            }
            1 | 2 => return Err(Sw::DATA),
            tag if conditional_response_object(tag) => (),
            _ if !required => (),
            _ => return Err(Sw::DATA),
        }
    }
    let result = result.ok_or(Sw::DATA)?;
    let (&code, extra) = result.split_first().ok_or(Sw::DATA)?;
    let command = command.ok_or(Sw::DATA)?;
    if !(command.starts_with(&[1, kind, qualifier])
        || command.starts_with(&[0, 0, 0]) && matches!(code, 0x20 | 0x31 | 0x32 | 0x36))
    {
        return Err(Sw::DATA);
    }
    match code {
        0..=2 => Ok(true),
        4 if matches!(kind, 0x13 | 0x25) => Ok(true), // command performed, icon could not be displayed
        0x07 if kind == 3 => Ok(true),                // performed with modification
        0x20 | 0x3c if !extra.is_empty() => Ok(false),
        0x21 | 0x35 | 0x39 if kind == 0x13 && !extra.is_empty() => Ok(false),
        0x30..=0x33 | 0x36 => Ok(false),
        _ => Err(Sw::DATA),
    }
}

/// One application advertised by the terminal (TS 102 223 §§8.88, 8.93).
#[derive(Debug, PartialEq, Eq)]
pub struct TerminalApplication {
    /// Local UDP (04), TCP (05), or direct channel (06).
    pub transport: u8,
    pub port: u16,
    pub data_coding_scheme: u8,
    pub application_type: u8,
    pub name: Vec<u8>,
}

impl TerminalApplication {
    fn parse(data: &[u8], extended: bool) -> Option<Self> {
        let (transport, value) = if extended {
            let (&protocol, rest) = data.split_first()?;
            if !(4..=6).contains(&protocol) {
                return None;
            }
            (protocol, rest)
        } else {
            (5, data)
        };
        let (&[hi, lo, data_coding_scheme, application_type], name) =
            value.split_first_chunk::<4>()?;
        if application_type > 9 && application_type != 0xff {
            return None;
        }
        Some(Self {
            transport,
            port: u16::from_be_bytes([hi, lo]),
            data_coding_scheme,
            application_type,
            name: name.to_vec(),
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
struct RegistryFragments {
    aid: Vec<u8>,
    extended: bool,
    entries: Vec<TerminalApplication>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct TerminalRegistry {
    applications: ApplicationDirectory,
    launch: launch::LaunchState,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct ApplicationDirectory {
    published: Vec<TerminalApplication>,
    published_aid: Vec<u8>,
    pending: Option<RegistryFragments>,
}

impl TerminalRegistry {
    pub(super) fn cancel_pending(&mut self) {
        self.applications.pending = None;
    }
}

impl ApplicationDirectory {
    // With short ENVELOPEs this also bounds the storage for all names.
    const MAX_APPLICATIONS: usize = 256;

    fn append(&mut self, mut payload: &[u8], aid: &[u8], extended: bool) -> Result<()> {
        let mut entries = match self.pending.take() {
            None => Vec::new(),
            Some(part) if part.aid == aid && part.extended == extended => part.entries,
            Some(_) => return Err(Sw::CONDITIONS),
        };
        let mut devices = false;
        let mut last = false;
        while let Some((tag, required, value)) = take(&mut payload)? {
            match tag {
                2 if devices => (),
                2 if value.starts_with(&[0x82, 0x81]) => devices = true,
                0x70 => last = true,
                0x71 | 0x7a if (tag == 0x7a) == extended => {
                    if let Some(entry) = TerminalApplication::parse(value, extended) {
                        if entries.len() >= Self::MAX_APPLICATIONS {
                            return Err(Sw(0x6a84));
                        }
                        entries.push(entry);
                    } else if required {
                        return Err(Sw::DATA);
                    }
                }
                _ if !required => (),
                _ => return Err(Sw::DATA),
            }
        }
        if !devices {
            return Err(Sw::DATA);
        }
        if last {
            self.published = entries;
            self.published_aid = aid.into();
        } else {
            self.pending = Some(RegistryFragments {
                aid: aid.into(),
                extended,
                entries,
            });
        }
        Ok(())
    }
}

pub(crate) enum SystemCommand {
    Applet(proactive::Pending),
    EcatEnd(u8),
    EcatClose(u8),
    EcatSetup(alloc::boxed::Box<ecat::secure::Handshake>),
    EcatEvents(u8, event_list::Events),
    CatTp(Vec<u8>),
    GbaRefresh(Vec<u8>),
    GeographicalLocation {
        iccid: [u8; 10],
        command: Vec<u8>,
    },
    TerminalLaunch(launch::Launch),
    RemoteManagementActions {
        command: Vec<u8>,
        following: alloc::collections::VecDeque<Vec<u8>>,
    },
    UssdSubmit {
        iccid: [u8; 10],
        aid: Vec<u8>,
        command: Vec<u8>,
    },
    SmsSubmit {
        iccid: [u8; 10],
        command: Vec<u8>,
    },
    Menu(menu::SetupMenu),
    EventList(event_list::Events),
    Poll(poll::PollCommand),
    MetadataUpdate(Vec<u8>),
    LsiRequest(u8),
    MetadataLsi(super::metadata::MetadataAlert),
}

impl super::PortSession {
    pub(super) fn supports_session_request(&self) -> bool {
        self.terminal_profile.get(34).is_some_and(|b| b & 0x10 != 0)
    }

    pub(super) fn terminal_refresh(&self) -> Option<u8> {
        if self.terminal_profile.get(2).is_none_or(|b| b & 0x80 == 0) {
            None
        } else if self.terminal_profile.get(33).is_some_and(|b| b & 0x20 != 0) {
            Some(9)
        } else {
            Some(4)
        }
    }
}

impl Card {
    pub(super) fn lsi_request_pending_for(&self, target: u8) -> bool {
        core::iter::once(&self.port).chain(&self.other_ports).any(
            |port| matches!(port.system_command, Some(SystemCommand::LsiRequest(n)) if n == target),
        )
    }

    pub(crate) fn proactive_length(&self) -> usize {
        if let Some(kind) = self.pending_pairing_kind() {
            return kind.command().len();
        }
        let length = match &self.port.system_command {
            Some(SystemCommand::EcatSetup(request)) => request.command.len(),
            Some(SystemCommand::Applet(pending)) => pending.command.len(),
            Some(SystemCommand::EcatEnd(id)) => ecat::end_command(*id).len(),
            Some(SystemCommand::EcatClose(id)) => ecat::close_command(*id).len(),
            Some(SystemCommand::EcatEvents(_, events)) => 9 + events.len(),
            Some(SystemCommand::TerminalLaunch(launch)) => launch.command.len(),
            Some(SystemCommand::Menu(menu)) => menu.command.len(),
            Some(SystemCommand::EventList(events)) => events.len(),
            Some(SystemCommand::Poll(command)) => command.length(),
            Some(
                SystemCommand::MetadataUpdate(command)
                | SystemCommand::GeographicalLocation { command, .. }
                | SystemCommand::CatTp(command)
                | SystemCommand::GbaRefresh(command)
                | SystemCommand::RemoteManagementActions { command, .. }
                | SystemCommand::UssdSubmit { command, .. }
                | SystemCommand::SmsSubmit { command, .. },
            ) => command.len(),
            Some(SystemCommand::LsiRequest(_) | SystemCommand::MetadataLsi(_)) => REFRESH.len() + 3,
            None => REFRESH.len(),
        };
        self.port
            .system_command
            .as_ref()
            .map_or(length, |c| self.secured_command_length(c, length))
    }

    pub(crate) fn ussd_application(&self) -> Option<&[u8]> {
        let image = &self.active_profile()?.image;
        let selected = self.port.channels[0].as_ref().map(|ch| ch.aid.as_slice());
        if let Some(aid) = csim::application(image, selected).ok()? {
            return crate::naa::has_service(image.application_content(aid, 0x6f32), 44)
                .then_some(aid);
        }
        let services = ims::Services::read(image, selected);
        services.usim.filter(|_| services.usim_supports(70))
    }

    pub(crate) fn ussd_submit_recipient(&self) -> Option<&[u8]> {
        let capabilities = &self.port.terminal_profile;
        if !csim::supports_ussd_submit(capabilities) {
            return None;
        }
        self.ussd_application().filter(|aid| {
            !csim::cdma_mode(self.port.event_list.current_access, aid)
                || csim::supports_cdma_ussd(capabilities)
        })
    }

    /// Whether the terminal can deliver a delayed SMS response on this route.
    pub fn sms_submit_available(&self, route: super::SmsSubmitRoute<'_>) -> bool {
        let capabilities = &self.port.terminal_profile;
        capabilities.get(3).is_some_and(|b| b & 2 != 0)
            && (!matches!(route.destination, super::SmsAddress::Uri(_))
                && !matches!(route.service_center, Some(super::SmsAddress::Uri(_)))
                || capabilities.get(33).is_some_and(|b| b & 1 != 0))
    }

    pub(crate) fn schedule_outgoing_receipt(
        &mut self,
        backend: &mut impl CardBackend,
    ) -> Result<()> {
        self.finish_push(backend)?;
        self.resume_suspended_ota(backend)?;
        if self.proactive_pending() || self.port.push.is_some() || self.port.terminated {
            return Ok(());
        }
        let Some(profile) = self.active_profile() else {
            return Ok(());
        };
        let iccid = profile.wire_iccid();
        let capabilities = &self.port.terminal_profile;
        if let Some(aid) = self.ussd_submit_recipient() {
            if let Some(command) = backend.pending_ussd_submit(&iccid, aid)? {
                self.port.system_command = Some(SystemCommand::UssdSubmit {
                    iccid,
                    aid: aid.to_vec(),
                    command,
                });
                return Ok(());
            }
        }
        if capabilities.get(3).is_some_and(|bits| bits & 2 != 0) {
            if let Some(command) = backend.pending_sms_submit(&iccid)? {
                if self
                    .port
                    .terminal_profile
                    .get(33)
                    .is_none_or(|b| b & 1 == 0)
                {
                    let (_, mut fields) = wire::single(&command)?;
                    while let Some((tag, _, _)) = take(&mut fields)? {
                        if tag == 0x31 {
                            return Ok(());
                        }
                    }
                }
                self.port.system_command = Some(SystemCommand::SmsSubmit { iccid, command });
            }
        }
        Ok(())
    }

    pub(crate) fn schedule_toolkit_commands(&mut self) {
        if self.proactive_pending() || self.port.terminated {
            return;
        }
        if let Some(alert) = self.port.metadata_alerts.pop_front() {
            self.port.system_command =
                Some(if self.mep_mode.dedicated_isdr() && self.port.number != 0 {
                    SystemCommand::MetadataLsi(alert)
                } else {
                    SystemCommand::MetadataUpdate(alert.refresh())
                });
            return;
        }
        self.notify_available_subscribers();
        if self.proactive_pending() {
            return;
        }
        if let Some(menu) = self.next_menu() {
            self.port.system_command = Some(SystemCommand::Menu(menu));
            return;
        }
        if let Some(events) = self.next_event_list() {
            self.port.system_command = Some(SystemCommand::EventList(events));
            return;
        }
        if let Some((id, events)) = self.next_ecat_event_list() {
            self.port.system_command = Some(SystemCommand::EcatEvents(id, events));
            return;
        }
        if let Some(command) = self.next_cat_tp_command() {
            self.port.system_command = Some(SystemCommand::CatTp(command));
            return;
        }
        let requested = self.requested_poll_seconds();
        self.port.system_command = self
            .port
            .polling
            .next_command(requested, &self.port.terminal_profile)
            .map(SystemCommand::Poll);
    }

    fn requested_poll_seconds(&self) -> Option<u16> {
        self.active_profile().and_then(|p| {
            p.image
                .applets
                .iter()
                .filter_map(|app| app.requested_poll_seconds())
                .min()
        })
    }

    /// Complete registry from the last ENVELOPE (TERMINAL APPLICATIONS) set.
    pub fn terminal_applications(&self) -> &[TerminalApplication] {
        &self.port.terminal_apps.applications.published
    }

    fn receive_envelope(
        &mut self,
        c: &Command<'_>,
        rsp: &mut impl CardBackend,
        status: &mut u16,
    ) -> Result<Vec<u8>> {
        // TS 102 223 Annex C uses exactly one tag octet, even for DF.
        let (&tag, mut bytes) = c.data.split_first().ok_or(Sw::LENGTH)?;
        let payload = wire::take_value(&mut bytes)?;
        if !bytes.is_empty() {
            return Err(Sw::DATA);
        }
        let native_sim = c.cla == 0xa0
            && self
                .active_profile()
                .is_some_and(|p| p.image.file_tree().has_gsm_directory());
        // These UICC envelopes have no native DF.GSM recipient in TS 51.014.
        if native_sim && matches!(tag, 0xd9..=0xdf) {
            return Err(Sw(0x6a81));
        }
        if tag == 0xdf {
            return self.receive_prose(payload, rsp);
        }
        if tag == 0xdd {
            return self.receive_location_report(payload);
        }
        if tag == 0xde {
            return self.ecat_envelope(payload);
        }
        if !matches!(tag, 0xd1..=0xd7 | 0xd9..=0xdc) {
            // TS 101 220 table 7.17. Assigned standard commands retain their
            // own routing, including commands the card does not yet implement.
            if matches!(tag, 0x00 | 0xd0..=0xe0 | 0xff) {
                return Err(Sw(0x6a81));
            }
            let reply = self
                .dispatch_toolkit_event(ToolkitEvent::UnrecognizedEnvelope, Some((tag, payload)))?;
            if let Some(reply) = reply {
                *status = if reply.success { 0x9000 } else { 0x6200 };
                return Ok(reply.data);
            }
            return Ok(Vec::new());
        }
        let active = self
            .profiles
            .active(self.port.number)
            .ok_or(Sw::CONDITIONS)?;
        let profile = &active.image;
        let selected = self.port.channels[0].as_ref().map(|ch| ch.aid.as_slice());
        if native_sim {
            // TS 51.011 §§11.6.11–13 and 11.6.16.
            let service = match tag {
                0xd1 => Some(26),
                0xd2 => Some(25),
                0xd3 => Some(27),
                0xd5 => Some(37),
                _ => None,
            };
            if service.is_some_and(|n| !profile.file_tree().gsm_service(n)) {
                return Err(Sw::CONDITIONS);
            }
        }
        if matches!(tag, 0xd1 | 0xd2) {
            let csim = if native_sim {
                None
            } else {
                csim::sms_application(profile, selected, payload)?
            };
            if let Some(aid) = csim {
                let kind = if tag == 0xd1 {
                    crate::CdmaSmsDownload::PointToPoint
                } else {
                    crate::CdmaSmsDownload::Broadcast
                };
                return csim::download_sms(active, aid, kind, payload, rsp, status);
            }
            if tag == 0xd1 {
                return self.receive_sms_pp(payload, native_sim, rsp, status);
            }
            self.receive_cell_broadcast(payload, native_sim, rsp)?;
            return Ok(Vec::new());
        }
        if tag != 0xdc {
            return match tag {
                0xda | 0xdb => self.receive_mms(tag, payload, rsp),
                0xd9 => self.receive_ussd(payload, rsp, status),
                0xd3 => self.select_menu_item(payload, None),
                0xd4 => self.control_call(payload, native_sim, rsp),
                0xd6 => self.download_event(payload),
                0xd7 => {
                    let timer = expired_timer(payload)?;
                    self.dispatch_owned_event(
                        ToolkitEvent::TimerExpiration,
                        (tag, payload),
                        |app| Ok(app.owns_timer(timer)),
                    )?;
                    Ok(Vec::new())
                }
                0xd5 => {
                    let addresses = sms_control::request(
                        profile,
                        selected,
                        payload,
                        self.port.event_list.current_access,
                        native_sim,
                    )?;
                    let reply = self
                        .dispatch_toolkit_event(ToolkitEvent::MoSmsControl, Some((tag, payload)))?;
                    let data = reply.map_or_else(Vec::new, |reply| reply.data);
                    sms_control::check_response(&data, addresses)?;
                    Ok(data)
                }
                _ => Err(Sw(0x6a81)),
            };
        }
        // TS 31.102: basic registry requires UST service 77. Service 94
        // selects the extended format. Use the USIM on the command port.
        let selected = self.port.channels[0].as_ref().map(|ch| ch.aid.as_slice());
        let aid = application(profile, selected, is_usim_aid).ok_or(Sw::CONDITIONS)?;
        let ust = profile
            .application_content(aid, 0x6f38)
            .filter(|ust| ust.get(9).is_some_and(|b| b & 0x10 != 0))
            .ok_or(Sw::CONDITIONS)?;
        self.port.terminal_apps.applications.append(
            payload,
            aid,
            ust.get(11).is_some_and(|b| b & 0x20 != 0),
        )?;
        self.dispatch_toolkit_event(ToolkitEvent::TerminalApplications, Some((tag, payload)))?;
        Ok(Vec::new())
    }

    /// Dispatch an authenticated and reassembled TS 31.115 string to its TAR.
    pub fn deliver_verified_ussd(
        &mut self,
        tar: [u8; 3],
        string: &[u8],
    ) -> Result<Option<vesta_profile::PostedEnvelope>> {
        let event = ToolkitEvent::FormattedUssd;
        let (app, _) = self
            .active_profile()
            .ok_or(Sw::CONDITIONS)?
            .toolkit_tar_target(tar, event)?
            .ok_or(Sw::NOT_FOUND)?;
        let recipients = alloc::vec![app.aid().to_vec()];
        let mut fields = alloc::vec![0x82, 2, 0x83, 0x81];
        wire::put(&mut fields, 0x8a, string);
        if fields.len() > vesta_profile::MAX_TOOLKIT_USSD_LIST {
            return Err(Sw::LENGTH);
        }
        self.run_toolkit_subscribers(event, Some((0xd9, &fields)), recipients, true)
    }

    // TS 31.111 §7.6: the ME passes the network string without transcoding.
    fn receive_ussd(
        &mut self,
        mut fields: &[u8],
        rsp: &mut impl CardBackend,
        status: &mut u16,
    ) -> Result<Vec<u8>> {
        let original = fields;
        let aid = self.ussd_application().ok_or(Sw::CONDITIONS)?;
        let mut devices = None;
        let mut string = None;
        while let Some((tag, required, value)) = take(&mut fields)? {
            match tag {
                2 => {
                    devices.get_or_insert(value);
                }
                0x0a => {
                    string.get_or_insert(value);
                }
                _ if !required => (),
                _ => return Err(Sw::DATA),
            }
        }
        let Some([dcs, data @ ..]) = string else {
            return Err(Sw::DATA);
        };
        if devices != Some(&[0x83, 0x81][..]) || dcs & 3 != 2 || !(1..=160).contains(&data.len()) {
            return Err(Sw::DATA);
        }
        // TS 31.115 Annex A. Only proprietary payloads can enter the
        // unformatted callback; standardized packets require a TAR recipient.
        if *dcs == 0x96 {
            match data[0] & 3 {
                0 => (),
                1 => {
                    let iccid = self.active_profile().ok_or(Sw::CONDITIONS)?.wire_iccid();
                    let aid = aid.to_vec();
                    return rsp.process_secured_ussd(self, iccid, &aid, data, status);
                }
                _ => return Err(Sw(0x6a81)),
            }
        }
        let reply =
            self.dispatch_toolkit_event(ToolkitEvent::UnformattedUssd, Some((0xd9, original)))?;
        Ok(match reply {
            Some(response) => {
                *status = if response.success { 0x9000 } else { 0x6200 };
                response.data
            }
            None => Vec::new(),
        })
    }

    pub(super) fn notify_toolkit_event(&mut self, event: ToolkitEvent) -> Result<()> {
        self.dispatch_toolkit_event(event, None).map(|_| ())
    }

    /// TS 102 221 §8.5.3: the last channel using a profile application ends its session.
    pub(super) fn release_application(&mut self, aid: &[u8]) {
        if !aid.is_empty() && !self.port.channels.iter().flatten().any(|ch| ch.aid == aid) {
            self.application_deselected(aid);
        } else if let Some(session) = self.port.csim_programming.iter_mut().find(|s| s.aid == aid) {
            session.retain_query_channels(self.port.channels.file_contexts());
        }
    }

    pub(super) fn end_profile_sessions(&mut self) {
        let mut aids = Vec::new();
        for ch in self.port.channels.iter().flatten() {
            if !ch.aid.is_empty() && !aids.contains(&ch.aid) {
                aids.push(ch.aid.clone());
            }
        }
        for aid in aids {
            self.application_deselected(&aid);
        }
    }

    fn application_deselected(&mut self, aid: &[u8]) {
        self.port.csim_programming.retain(|s| s.aid != aid);
        // An internal event cannot change the outcome of SELECT, CLOSE or reset.
        let _ = self.dispatch_toolkit_event(
            ToolkitEvent::ApplicationDeselect,
            Some((0xd8, &super::tlv(0x2f, aid))),
        );
    }

    fn dispatch_owned_event(
        &mut self,
        event: ToolkitEvent,
        envelope: (u8, &[u8]),
        owns: impl Fn(&vesta_profile::Applet) -> Result<bool>,
    ) -> Result<()> {
        if let Some(profile) = self.active_profile() {
            for app in &profile.image.applets {
                if owns(app)? && app.subscribes_to(event) {
                    self.run_toolkit_subscribers(
                        event,
                        Some(envelope),
                        alloc::vec![app.aid().to_vec()],
                        true,
                    )?;
                    break;
                }
            }
        }
        Ok(())
    }

    fn dispatch_toolkit_event(
        &mut self,
        event: ToolkitEvent,
        envelope: Option<(u8, &[u8])>,
    ) -> Result<Option<PostedEnvelope>> {
        let mut apps: Vec<_> = self
            .active_profile()
            .into_iter()
            .flat_map(|p| p.image.applets.iter().rev())
            .filter(|app| app.subscribes_to(event))
            .collect();
        if apps.is_empty() && event == ToolkitEvent::UnrecognizedEnvelope {
            return Err(Sw(0x6a81));
        }
        // TS 102 241 §6.1: equal priorities run in reverse installation order.
        apps.sort_by_key(|app| app.toolkit_priority());
        let recipients = apps.into_iter().map(|app| app.aid().to_vec()).collect();
        self.run_toolkit_subscribers(event, envelope, recipients, true)
    }

    pub(super) fn cat_command(
        &mut self,
        c: &Command<'_>,
        rsp: &mut impl CardBackend,
        status: &mut u16,
    ) -> Result<Vec<u8>> {
        if c.p1 != 0 || c.p2 != 0 {
            return Err(Sw::PARAM);
        }
        if c.extended {
            return Err(Sw::LENGTH);
        }
        match c.ins {
            0x10 => {
                if c.data.is_empty() || c.le.is_some() {
                    return Err(Sw::LENGTH);
                }
                // Updated capabilities apply to future commands. A command
                // already offered to the terminal retains its original mode.
                let first = self.port.terminal_profile.is_empty();
                self.port.terminal_profile = c.data.into();
                let notified = self.notify_toolkit_event(ToolkitEvent::ProfileDownload);
                if first && c.cla != 0xa0 {
                    self.start_usim_pairing();
                }
                notified?;
                Ok(Vec::new())
            }
            0x12 => {
                let le = c.le.filter(|_| c.data.is_empty()).ok_or(Sw::LENGTH)?;
                if !self.proactive_pending()
                    || self.port.fetched
                    || !self.can_offer_proactive(c.cla)
                {
                    return Err(Sw::CONDITIONS);
                }
                let length = self.proactive_length();
                if le != length && le != 256 {
                    return Err(if c.cla == 0xa0 {
                        Sw::LENGTH
                    } else {
                        Sw::correct_length(length)
                    });
                }
                let pairing = self.pending_pairing_kind();
                self.port.fetched = true;
                self.port.response_started = self.port.clock.map(|clock| clock.elapsed());
                self.port.response_apdus = 0;
                self.port.pairing_fetched = pairing.is_some();
                if let Some(kind) = pairing {
                    return Ok(kind.command().to_vec());
                }
                let bytes = match &self.port.system_command {
                    Some(SystemCommand::EcatSetup(request)) => request.command.clone(),
                    Some(SystemCommand::Applet(pending)) => pending.command.clone(),
                    Some(SystemCommand::EcatEnd(id)) => ecat::end_command(*id).to_vec(),
                    Some(SystemCommand::EcatClose(id)) => ecat::close_command(*id).to_vec(),
                    Some(SystemCommand::EcatEvents(id, events)) => {
                        ecat::event_list_command(*id, *events)
                    }
                    Some(SystemCommand::TerminalLaunch(launch)) => launch.command.clone(),
                    Some(SystemCommand::Menu(menu)) => menu.command.clone(),
                    Some(SystemCommand::EventList(events)) => events.command(),
                    Some(SystemCommand::Poll(command)) => command.encode(),
                    Some(
                        SystemCommand::MetadataUpdate(command)
                        | SystemCommand::GeographicalLocation { command, .. }
                        | SystemCommand::CatTp(command)
                        | SystemCommand::GbaRefresh(command)
                        | SystemCommand::RemoteManagementActions { command, .. }
                        | SystemCommand::UssdSubmit { command, .. }
                        | SystemCommand::SmsSubmit { command, .. },
                    ) => command.clone(),
                    Some(SystemCommand::LsiRequest(port)) => lsi_session_request(*port),
                    Some(SystemCommand::MetadataLsi(_)) => lsi_session_request(0),
                    None => {
                        let mut command = REFRESH.to_vec();
                        if self.port.reset_requested && !self.other_ports.is_empty() {
                            command[5] = 0x79; // TS 102 223 §6.6.45: LSI COMMAND, UICC Platform Reset.
                            command[6] = 1;
                        } else {
                            command[6] = self.port.refresh_qualifier;
                        }
                        command
                    }
                };
                self.protect_command(bytes).inspect_err(|_| {
                    // Reject a command that cannot fit or cannot be protected.
                    // Unwind applet continuations as for a missing reply.
                    let _ = self.finish_terminal_response(&[], rsp);
                })
            }
            0x14 => self.terminal_response(c, rsp),
            0xc2 => {
                // TS 102 223 §7.8: a registry update consists of consecutive
                // TERMINAL APPLICATIONS envelopes. Only completed sets are public.
                if c.data.first() != Some(&0xdc) {
                    self.port.terminal_apps.cancel_pending();
                }
                let result = self.receive_envelope(c, rsp, status);
                self.retire_expired_ecat_channel();
                result
            }
            _ => Err(Sw(0x6d00)),
        }
    }

    fn terminal_response(
        &mut self,
        c: &Command<'_>,
        rsp: &mut impl CardBackend,
    ) -> Result<Vec<u8>> {
        if c.le.is_some() || c.data.is_empty() {
            return Err(Sw::LENGTH);
        }
        if !self.port.fetched || !self.proactive_pending() || !self.can_offer_proactive(c.cla) {
            return Err(Sw::CONDITIONS);
        }
        self.finish_terminal_response(c.data, rsp)
            .map(|()| Vec::new())
    }

    // §6.8.0 forbids an unbounded wait but leaves the duration to the card.
    // With no monotonic source, bound the wait in subsequent APDUs instead.
    pub(super) fn expire_terminal_response(&mut self, rsp: &mut impl CardBackend) -> Result<()> {
        if !self.port.fetched {
            return Ok(());
        }
        let expired = match (self.port.response_started, self.port.clock) {
            (Some(start), Some(clock)) => clock.elapsed().saturating_sub(start) >= 600_000_000,
            _ => {
                self.port.response_apdus = self.port.response_apdus.saturating_add(1);
                self.port.response_apdus == 4096
            }
        };
        if expired {
            // Missing response objects follow the same failure path as a
            // received but unintelligible reply, including applet unwinding.
            match self.finish_terminal_response(&[], rsp) {
                Ok(()) | Err(Sw::DATA) => (),
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn finish_terminal_response(&mut self, data: &[u8], rsp: &mut impl CardBackend) -> Result<()> {
        let result = self.apply_terminal_response(data, rsp);
        self.retire_expired_ecat_channel();
        result
    }

    fn apply_terminal_response(&mut self, data: &[u8], rsp: &mut impl CardBackend) -> Result<()> {
        // A received but unintelligible TERMINAL RESPONSE ends the proactive
        // transaction (§6.10.1). Keep the old profile active on that path.
        self.port.fetched = false;
        if core::mem::take(&mut self.port.pairing_fetched) {
            let (aid, kind) = self
                .port
                .usim_pairing_queue
                .pop_front()
                .ok_or(Sw::CONDITIONS)?;
            let response = kind.response(data);
            self.finish_usim_pairing(&aid, kind, response.as_ref().ok().copied().flatten())?;
            response?;
            return Ok(());
        }
        if let Some(command) = self.port.system_command.take() {
            let unwrapped = self.unprotect_response(&command, data);
            let data = match &unwrapped {
                Some(Ok(bytes)) => bytes.as_slice(),
                Some(Err(sw)) => {
                    // Unwind suspended operations as for a missing response.
                    // Preserve the authentication error on the wire.
                    let result = match command {
                        SystemCommand::Applet(pending) => self.resume_proactive(pending, &[], rsp),
                        SystemCommand::TerminalLaunch(launch) => {
                            self.terminal_launch_response(launch, &[])
                        }
                        _ => Ok(()),
                    };
                    return match result {
                        Ok(()) | Err(Sw::DATA) => Err(*sw),
                        other => other,
                    };
                }
                None => data,
            };
            match command {
                SystemCommand::EcatSetup(request) => self.finish_setup(*request, data, rsp)?,
                SystemCommand::EcatClose(id) => self.finish_ecat_close(id, data)?,
                SystemCommand::Applet(pending) => self.resume_proactive(pending, data, rsp)?,
                SystemCommand::EcatEnd(id) => {
                    if command_performed(data, 0x73, 0)? {
                        self.port.ecat_clients.retain(|c| c.identity != id);
                    }
                }
                SystemCommand::EcatEvents(id, events) => {
                    let command = ecat::event_list_command(id, events);
                    let (_, inner) =
                        proactive::terminal_results(&command, data).map_err(|_| Sw::DATA)?;
                    if matches!(inner, Some(0..=2)) {
                        if let Some(client) =
                            self.port.ecat_clients.iter_mut().find(|c| c.identity == id)
                        {
                            client.events.active = events;
                            client.events.update_client_profile(&client.profile);
                        }
                    }
                }
                SystemCommand::GeographicalLocation { iccid, command } => {
                    self.location_response(iccid, &command, data)?
                }
                SystemCommand::TerminalLaunch(launch) => {
                    self.terminal_launch_response(launch, data)?
                }
                SystemCommand::GbaRefresh(command) => {
                    proactive::terminal_result(&command, data).map_err(|_| Sw::DATA)?;
                }
                SystemCommand::CatTp(command) => self.cat_tp_response(&command, data)?,
                SystemCommand::RemoteManagementActions {
                    command,
                    mut following,
                } => {
                    let result =
                        proactive::terminal_result(&command, data).map_err(|_| Sw::DATA)?;
                    // A user-terminated proactive session must not issue its remaining actions.
                    if let Some(command) = following.pop_front().filter(|_| result != 0x10) {
                        self.port.system_command =
                            Some(SystemCommand::RemoteManagementActions { command, following });
                    }
                }
                SystemCommand::UssdSubmit {
                    iccid,
                    aid,
                    command,
                } => {
                    let result =
                        proactive::terminal_result(&command, data).map_err(|_| Sw::DATA)?;
                    // A call-control modification can change the outgoing USSD payload.
                    // Only the original operation can deliver a concatenated response.
                    let delivered = matches!(result, 0..=2 | 4);
                    rsp.complete_ussd_submit(&iccid, &aid, delivered)?;
                    self.complete_early_receipt(
                        crate::rfm::ReceiptSource::Ussd(aid),
                        &iccid,
                        delivered,
                        rsp,
                    )?;
                }
                SystemCommand::SmsSubmit { iccid, .. } => {
                    // A terminal response ends the attempt, even on network refusal.
                    let result = command_performed(data, 0x13, 0);
                    rsp.complete_sms_submit(&iccid, result == Ok(true))?;
                    self.complete_early_receipt(
                        crate::rfm::ReceiptSource::Sms,
                        &iccid,
                        result == Ok(true),
                        rsp,
                    )?;
                    result?;
                }
                SystemCommand::Menu(menu) => self.menu_response(menu, data)?,
                SystemCommand::EventList(events) => {
                    let performed = command_performed(data, 5, 0);
                    if performed == Ok(true) {
                        self.port.event_list.activate(events);
                        if !events.has_cat_tp_events() {
                            self.cat_tp_events_unavailable(false);
                        }
                    } else if events.has_cat_tp_events() {
                        self.cat_tp_events_unavailable(true);
                    }
                    performed?;
                }
                SystemCommand::Poll(command) => self.port.polling.respond(command, data)?,
                SystemCommand::LsiRequest(target) => {
                    let result = command_performed(data, 0x79, 0);
                    if result != Ok(true) {
                        self.cancel_switch_request(target);
                    }
                    result?;
                }
                SystemCommand::MetadataLsi(alert) => {
                    if command_performed(data, 0x79, 0)? {
                        if let Some(target) = self
                            .other_ports
                            .iter_mut()
                            .find(|p| p.number == 0 && !p.terminated)
                        {
                            target.enqueue_metadata(alert);
                        }
                    }
                }
                SystemCommand::MetadataUpdate(_) => {
                    command_performed(data, 1, 0x0a)?;
                }
            }
            return Ok(());
        }
        let performed = if self.port.reset_requested && !self.other_ports.is_empty() {
            command_performed(data, 0x79, 1)
        } else {
            command_performed(data, 1, self.port.refresh_qualifier)
        };
        if self.port.reset_requested {
            // Deletion was committed before the REFRESH was issued (§5.7.19).
            self.port.reset_requested = false;
        } else {
            let remote = self.port.pending_rpm.take();
            let local = self.port.refresh.take();
            if performed == Ok(true) {
                if let Some(plan) = remote {
                    self.apply_rpm_switch(plan);
                } else if let Some((target, enable)) = local {
                    let index = self.profiles.by_iccid(&target).ok_or(Sw::CONDITIONS)?;
                    self.switch_profile(index, enable);
                }
                // A successful REFRESH ends all application sessions on the target port.
                self.port.channels.discard_remote();
                self.port.channels.reset();
                self.port.channels.set(0, Channel::default());
                self.port.extended_channels = false;
            }
        }
        if self.port.refresh_qualifier == 9 {
            // §6.4.7 requires a new TERMINAL PROFILE after the response.
            self.port.pairing_identities.clear();
            self.port.usim_pairing_queue.clear();
            self.port.terminal_profile.clear();
            self.port.ecat_clients.clear();
            self.port.event_list = Default::default();
        }
        performed.map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn platform_poll_waits_for_profile_download() {
        let mut card = Card::new(crate::Eid::EXAMPLE);
        card.power_on();
        card.port.system_command = Some(SystemCommand::Poll(poll::PollCommand::Off));
        assert_eq!(card.transmit(&[0x80, 0x12, 0, 0, 0]), [0x69, 0x85]);
        assert_eq!(card.transmit(&[0x80, 0x10, 0, 0, 1, 1]), [0x91, 11]);
        assert_eq!(card.transmit(&[0x80, 0x12, 0, 0, 11])[5], 4);
    }

    #[test]
    fn expired_refresh_rejects_late_response() {
        use core::sync::atomic::{AtomicU32, Ordering};
        static NOW: AtomicU32 = AtomicU32::new(0);
        let mut card = Card::new(crate::Eid::EXAMPLE);
        card.set_clock(|| u64::from(NOW.load(Ordering::Relaxed)));
        card.power_on();
        card.port.reset_requested = true;
        card.port.refresh_qualifier = 4;
        assert_eq!(
            card.transmit(&[0x80, 0x10, 0, 0, 3, 0, 0, 0x80]),
            [0x91, 11]
        );
        assert_eq!(
            card.transmit(&[0x80, 0x12, 0, 0, 0]),
            [REFRESH, &[0x90, 0]].concat()
        );
        NOW.store(600_000_000, Ordering::Relaxed);
        assert_eq!(
            card.transmit(&[0x80, 0x14, 0, 0, 8, 0x81, 3, 1, 1, 4, 0x83, 1, 0]),
            [0x69, 0x85]
        );
        assert!(!card.proactive_pending());
    }

    #[test]
    fn refresh_ignores_inapplicable_text_string() {
        assert_eq!(
            command_performed(&[0x81, 3, 1, 1, 4, 0x83, 1, 0, 0x8d, 2, 4, 65], 1, 4),
            Ok(true)
        );
    }

    #[test]
    fn invalid_cat_headers_leave_terminal_capabilities_intact() {
        let mut card = Card::new(crate::Eid::EXAMPLE);
        card.power_on();
        assert_eq!(card.transmit(&[0x80, 0x10, 0, 0, 3, 0, 0, 0x80]), [0x90, 0]);
        for ins in [0x10, 0x12, 0x14] {
            assert_eq!(card.transmit(&[0x80, ins, 1, 0]), [0x6a, 0x86]);
            assert_eq!(card.transmit(&[0x80, ins, 0, 1]), [0x6a, 0x86]);
            assert_eq!(card.transmit(&[0x80, ins, 0, 0]), [0x67, 0]);
        }
        assert_eq!(card.transmit(&[0x80, 0x10, 0, 0, 1, 0, 0]), [0x67, 0]);
        assert_eq!(card.transmit(&[0x80, 0x12, 0, 0, 1, 0]), [0x67, 0]);
        assert_eq!(card.transmit(&[0x80, 0x12, 0, 0, 0]), [0x69, 0x85]);
        assert_eq!(card.transmit(&[0x80, 0x14, 0, 0, 1, 0]), [0x69, 0x85]);
        assert_eq!(card.port.terminal_refresh(), Some(4));
    }

    #[test]
    fn capability_update_leaves_the_offered_command_fetchable_once() {
        let mut card = Card::new(crate::Eid::EXAMPLE);
        card.power_on();
        card.port.refresh_qualifier = 4;
        card.port.reset_requested = true;
        let mut profile = vec![0x80, 0x10, 0, 0, 34];
        profile.resize(39, 0);
        profile[7] = 0x80;
        profile[38] = 0x20;
        assert_eq!(card.transmit(&profile), [0x91, 11]);
        assert_eq!(card.port.terminal_refresh(), Some(9));
        assert_eq!(
            card.transmit(&[0x80, 0x12, 0, 0, 0]),
            [REFRESH, &[0x90, 0]].concat()
        );
        assert_eq!(card.transmit(&[0x80, 0x12, 0, 0, 11]), [0x69, 0x85]);
        assert!(card.port.fetched);
    }

    #[test]
    fn t0_empty_response_requires_an_immediate_get_response_on_the_originating_channel() {
        let mut card = Card::new(crate::Eid::EXAMPLE);
        card.power_on();
        card.set_transport(crate::ApduTransport::T0);
        assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
        card.port.reset_requested = true;
        card.port.refresh_qualifier = 4;

        let profile = [0x80, 0x10, 0, 0, 3, 0, 0, 0x80];
        let get_response = [0, 0xc0, 0, 0, 0];
        assert_eq!(card.transmit(&profile), [0x91, 11]);
        // The other channel has no response and polling it loses the
        // original response. Neither channel can collect the notice now.
        assert_eq!(card.transmit(&[1, 0xc0, 0, 0, 0]), [0x6f, 0]);
        assert_eq!(card.transmit(&get_response), [0x6f, 0]);
        assert_eq!(card.transmit(&get_response), [0x6f, 0]);

        assert_eq!(card.transmit(&profile), [0x91, 11]);
        card.interrupt_t0();
        assert_eq!(card.transmit(&get_response), [0x6f, 0]);
        assert_eq!(
            card.transmit(&[0x80, 0x12, 0, 0, 11]),
            [REFRESH, &[0x90, 0]].concat()
        );
    }

    #[test]
    fn terminal_profile_requires_short_lc_and_keeps_last_valid_profile() {
        let mut card = Card::new(crate::Eid::EXAMPLE);
        card.power_on();
        let mut maximum = vec![0x80, 0x10, 0, 0, 255];
        maximum.resize(260, 0xa5);
        assert_eq!(card.transmit(&maximum), [0x90, 0]);
        for size in [1u16, 255, 256] {
            let [hi, lo] = size.to_be_bytes();
            let mut extended = vec![0x80, 0x10, 0, 0, 0, hi, lo];
            extended.resize(7 + usize::from(size), 0);
            assert_eq!(card.transmit(&extended), [0x67, 0]);
            assert_eq!(card.port.terminal_profile, maximum[5..]);
        }
    }

    #[test]
    fn extended_cat_commands_leave_pending_refresh_available() {
        let mut card = Card::new(crate::Eid::EXAMPLE);
        card.power_on();
        card.port.refresh_qualifier = 4;
        card.port.reset_requested = true;
        assert_eq!(
            card.transmit(&[0x80, 0xc2, 0, 0, 0, 0, 2, 0xdc, 0]),
            [0x67, 0]
        );
        assert_eq!(card.transmit(&[0x80, 0x12, 0, 0, 0, 0, 11]), [0x67, 0]);
        assert_eq!(
            card.transmit(&[0x80, 0x12, 0, 0, 11]),
            [REFRESH, &[0x90, 0]].concat()
        );
        let data = [0x81, 3, 1, 1, 4, 0x82, 2, 0x82, 0x81, 0x83, 1, 0];
        let extended = [&[0x80, 0x14, 0, 0, 0, 0, 12][..], &data].concat();
        assert_eq!(card.transmit(&extended), [0x67, 0]);
        let short = [&[0x80, 0x14, 0, 0, 12][..], &data].concat();
        assert_eq!(card.transmit(&short), [0x90, 0]);
    }

    #[test]
    fn malformed_response_ends_the_transaction_without_applying_the_switch() {
        let mut card = Card::new(crate::Eid::EXAMPLE);
        card.power_on();
        card.port.refresh_qualifier = 9;
        let mut response = vec![
            0x80, 0x14, 0, 0, 13, 0x81, 3, 1, 1, 9, 2, 2, 0x82, 0x81, 0x83, 2, 0x20, 2,
        ];
        for (offset, invalid) in [(5, 1), (7, 2), (9, 4), (16, 0xff)] {
            card.port.refresh = Some(([0; 10], true));
            card.port.terminal_profile = vec![0; 34];
            card.port.terminal_profile[2] = 0x80;
            card.port.terminal_profile[33] = 0x20;
            assert_eq!(card.transmit(&[0x80, 0x12, 0, 0, 11])[6], 9);
            let mut bad = response.clone();
            bad[offset] = invalid;
            assert_eq!(card.transmit(&bad), [0x6a, 0x80]);
            assert!(
                card.port.terminal_profile.is_empty()
                    && !card.port.fetched
                    && card.port.refresh.is_none()
            );
            assert_eq!(card.transmit(&response), [0x69, 0x85]);
        }
        assert_eq!(card.transmit(&[0x80, 0x10, 0, 0, 3, 0, 0, 0x80]), [0x90, 0]);
        card.port.refresh = Some(([0; 10], true));
        assert_eq!(card.transmit(&[0x80, 0x12, 0, 0, 11])[6], 9);
        response.push(0);
        assert_eq!(card.transmit(&response), [0x67, 0]);
        response.pop();
        assert_eq!(card.transmit(&response), [0x90, 0]);
    }

    #[test]
    fn minimum_response_uses_first_objects_and_ignores_incomplete_tail() {
        // Device identities are M but not in the minimum set (§6.8).
        let mut fields = vec![0x81, 3, 1, 1, 9, 0x83, 1, 1, 0x83, 1, 0x30, 0x7f];
        assert_eq!(command_performed(&fields, 1, 9), Ok(true));
        fields[7] = 2;
        assert_eq!(command_performed(&fields, 1, 9), Ok(true));
        fields[7] = 0x20;
        assert_eq!(command_performed(&fields, 1, 9), Err(Sw::DATA));
    }

    #[test]
    fn unrecognized_command_number_reports_a_failure_for_the_outstanding_command() {
        let mut fields = vec![0x81, 3, 0, 0, 0, 2, 2, 0x82, 0x81, 0x83, 1, 0x31];
        fields.extend([0x7f, 0, 0xf0, 1, 5]); // optional extended tag
        assert_eq!(command_performed(&fields, 1, 9), Ok(false));
        fields[11] = 0;
        assert_eq!(command_performed(&fields, 1, 9), Err(Sw::DATA));
        fields[2..5].copy_from_slice(&[1, 1, 9]);
        assert_eq!(command_performed(&fields, 1, 9), Ok(true));
        fields[13] |= 0x80; // unrecognized comprehension-required tag
        assert_eq!(command_performed(&fields, 1, 9), Err(Sw::DATA));
    }
}
