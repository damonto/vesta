//! eCAT encapsulated command sessions (TS 102 223 §§7.5.20 and 7.9).
use super::{take, wire, Card, Result, Sw, SystemCommand};
use alloc::{collections::BTreeMap, vec::Vec};

mod name;
pub(super) mod secure;
use secure::Security;

pub(super) const PROFILE_CONTAINER: u8 = 0x19;

pub(super) fn end_command(identity: u8) -> [u8; 11] {
    [0xd0, 9, 0x81, 3, 1, 0x73, 0, 0x82, 2, 0x81, identity]
}

// TS 102 223 §§6.4.43 and 8.6. Qualifier 04 goes inside a protected
// COMMAND CONTAINER. Qualifier 00 ends the remaining session separately.
pub(super) fn close_command(identity: u8) -> [u8; 20] {
    let mut command = [0; 20];
    command[..2].copy_from_slice(&[0xd0, 18]);
    command[2..11].copy_from_slice(&container_header(identity));
    command[11..].copy_from_slice(&[0x81, 3, 1, 0x73, 4, 0x82, 2, 0x81, identity]);
    command
}

// The outer command owns the client's device identity until its response arrives.
fn applet_container(command: &[u8]) -> Option<(u8, u8, u8, &[u8])> {
    let (0xd0, mut body) = wire::single(command).ok()? else {
        return None;
    };
    let Some((1, _, [_, kind @ (0x72 | 0x73), qualifier])) = take(&mut body).ok()? else {
        return None;
    };
    let Some((2, _, [0x81, id @ 0x31..=0x3f])) = take(&mut body).ok()? else {
        return None;
    };
    Some((*id, *kind, *qualifier, body))
}

pub(super) fn end_recipient(command: &[u8]) -> Option<u8> {
    match applet_container(command)? {
        (id, 0x73, 0, []) => Some(id),
        _ => None,
    }
}

fn timer_command(command: &[u8]) -> Option<(u8, u8, u8)> {
    let (client, 0x72, 0, mut inner) = applet_container(command)? else {
        return None;
    };
    let Some((1, _, [_, 0x27, action @ (0 | 1)])) = take(&mut inner).ok()? else {
        return None;
    };
    let [Some([0x81, 0x82]), Some([id @ 1..=8]), _] =
        super::envelope_fields(inner, [2, 0x24, 0x25]).ok()?
    else {
        return None;
    };
    Some((client, *action, *id))
}

impl SystemCommand {
    fn ecat_recipient(&self) -> Option<u8> {
        match self {
            Self::EcatEnd(id) | Self::EcatClose(id) | Self::EcatEvents(id, _) => Some(*id),
            Self::Menu(menu) => menu.client,
            Self::TerminalLaunch(launch) => launch.client,
            Self::Applet(pending) => applet_container(&pending.command).map(|(id, ..)| id),
            _ => None,
        }
    }
}

pub(super) fn container_header(identity: u8) -> [u8; 9] {
    [0x81, 3, 1, 0x72, 0, 0x82, 2, 0x81, identity]
}

/// Only the body of the inner SET UP EVENT LIST is carried in the container (§6.6.42).
pub(super) fn event_list_command(identity: u8, events: super::event_list::Events) -> Vec<u8> {
    let inner = events.command();
    let mut body = container_header(identity).to_vec();
    body.extend_from_slice(&inner[2..]);
    wire::tlv(0xd0, &body)
}

/// An eCAT client registered on one logical SE interface.
#[derive(Debug, PartialEq, Eq)]
pub struct EcatClient {
    /// Device identity assigned by the card, in the range 0x31..=0x3f.
    pub identity: u8,
    /// CAT Text String, including its data coding scheme.
    pub name: Vec<u8>,
    /// Client facilities in TERMINAL PROFILE format.
    pub profile: Vec<u8>,
    pub(super) events: super::event_list::EventList,
    pub(super) menu: super::menu::MenuState,
    pub(super) registry: super::TerminalRegistry,
    security: Security,
    timers: BTreeMap<u8, Vec<u8>>,
}

impl EcatClient {
    fn new(identity: u8, name: &[u8], profile: &[u8], security: Security) -> Self {
        Self {
            identity,
            name: name.into(),
            profile: profile.into(),
            security,
            timers: Default::default(),
            events: Default::default(),
            menu: Default::default(),
            registry: Default::default(),
        }
    }

    fn update_profile(&mut self, profile: &[u8]) {
        self.events.update_client_profile(profile);
        if !super::menu::supports_menu(profile) {
            self.menu = Default::default();
        }
        self.registry.cancel_pending();
        if !supports_terminal_applications(profile) {
            self.registry.applications = Default::default();
        }
        self.profile = profile.into();
    }

    /// Whether this client has submitted its profile over an authenticated channel.
    pub fn integrity_protected(&self) -> bool {
        matches!(self.security, Security::Active(_)) && !self.profile.is_empty()
    }

    fn close_security(&mut self) {
        // Nothing learned under the old security association may be reused.
        *self = Self::new(self.identity, &self.name, &[], Security::Closed);
    }

    /// Complete TERMINAL APPLICATIONS set from this client's most recent Last Envelope.
    pub fn terminal_applications(&self) -> &[super::TerminalApplication] {
        &self.registry.applications.published
    }

    pub(crate) fn checkpoint(&self) -> Result<Vec<u8>> {
        if self.security != Security::Plain {
            return Err(Sw::CONDITIONS);
        }
        let mut record = wire::tlv(0x80, &[self.identity]);
        wire::put(&mut record, 0x81, &self.name);
        wire::put(&mut record, 0x82, &self.profile);
        if self.events != Default::default() {
            wire::put(&mut record, 0x83, &self.events.checkpoint());
        }
        if self.menu != Default::default() {
            wire::put(&mut record, 0x84, &self.menu.checkpoint());
        }
        let registry = self.registry.checkpoint(super::RegistryOwner::Ecat)?;
        if !registry.is_empty() {
            wire::put(&mut record, 0x85, &registry);
        }
        for (&id, aid) in &self.timers {
            let mut timer = alloc::vec![id];
            timer.extend_from_slice(aid);
            wire::put(&mut record, 0x86, &timer);
        }
        Ok(record)
    }

    pub(crate) fn read_checkpoints(
        saved: &mut &[u8],
        terminal_events: &super::EventList,
    ) -> Result<Vec<Self>> {
        if !terminal_events.active.has_profile_container() || saved.first() != Some(&0x8e) {
            return Err(Sw::DATA);
        }
        let mut clients: Vec<Self> = Vec::new();
        while saved.first() == Some(&0x8e) {
            let mut fields = wire::field(saved, 0x8e)?;
            let &[identity @ 0x31..=0x3f] = wire::field(&mut fields, 0x80)? else {
                return Err(Sw::DATA);
            };
            let name = wire::field(&mut fields, 0x81)?;
            let profile = wire::field(&mut fields, 0x82)?;
            if !(2..=255).contains(&name.len())
                || !(1..=255).contains(&profile.len())
                || clients
                    .iter()
                    .any(|c| c.identity == identity || c.name == name)
            {
                return Err(Sw::DATA);
            }
            let events = wire::optional(&mut fields, 0x83, |value| {
                super::EventList::from_client_checkpoint(value, profile)
            })?;
            let menu = wire::optional(&mut fields, 0x84, |value| {
                if !super::menu::supports_menu(profile) {
                    return Err(Sw::DATA);
                }
                super::menu::MenuState::from_checkpoint(value, Some(identity))
            })?;
            let registry = wire::optional(&mut fields, 0x85, |value| {
                super::TerminalRegistry::from_checkpoint(value, super::RegistryOwner::Ecat)
            })?;
            let mut timers = BTreeMap::new();
            while fields.first() == Some(&0x86) {
                let [id @ 1..=8, aid @ ..] = wire::field(&mut fields, 0x86)? else {
                    return Err(Sw::DATA);
                };
                if !(5..=16).contains(&aid.len()) || timers.insert(*id, aid.to_vec()).is_some() {
                    return Err(Sw::DATA);
                }
            }
            if !fields.is_empty()
                || registry.applications != Default::default()
                    && !supports_terminal_applications(profile)
            {
                return Err(Sw::DATA);
            }
            clients.push(Self {
                identity,
                name: name.into(),
                profile: profile.into(),
                timers,
                security: Security::Plain,
                events,
                menu,
                registry,
            });
        }
        Ok(clients)
    }
}

fn supports_terminal_applications(profile: &[u8]) -> bool {
    profile.get(29).is_some_and(|caps| caps & 4 != 0)
}

fn accepted_profile(identity: u8, profile: &[u8]) -> Vec<u8> {
    let mut response = wire::tlv(0x8f, &[identity]);
    // §§7.5.20.2, 8.102: the service list is only returned when requested.
    // The eCAT list has its own coding, independent of the selected NAA.
    if profile.get(31).is_some_and(|caps| caps & 0x40 != 0) {
        wire::put(&mut response, 0x12, &[1]);
    }
    response
}

impl Card {
    /// Clients registered on the currently selected logical SE interface.
    pub fn ecat_clients(&self) -> &[EcatClient] {
        &self.port.ecat_clients
    }

    /// Ask the client to close its secure channel while retaining its identity.
    /// The final TERMINAL RESPONSE must be authenticated under the current key.
    pub fn close_ecat_secure_channel(&mut self, identity: u8) -> Result<()> {
        if !self.powered || self.port.terminated || self.proactive_pending() {
            return Err(Sw::CONDITIONS);
        }
        let client = self
            .ecat_clients()
            .iter()
            .find(|c| c.identity == identity)
            .ok_or(Sw::NOT_FOUND)?;
        if !client.integrity_protected() {
            return Err(Sw::CONDITIONS);
        }
        self.port.system_command = Some(SystemCommand::EcatClose(identity));
        Ok(())
    }

    pub(super) fn finish_ecat_close(&mut self, id: u8, data: &[u8]) -> Result<()> {
        let (_, inner) =
            super::proactive::terminal_results(&close_command(id), data).map_err(|_| Sw::DATA)?;
        if matches!(inner, Some(0..=2)) {
            let client = self
                .port
                .ecat_clients
                .iter_mut()
                .find(|c| c.identity == id && c.integrity_protected())
                .ok_or(Sw::CONDITIONS)?;
            client.close_security();
        }
        Ok(())
    }

    /// Ask the terminal to end the specified client's encapsulated command session.
    /// The client remains registered until a successful response or a client-initiated close.
    pub fn end_ecat_session(&mut self, identity: u8) -> Result<()> {
        if !self.powered || self.port.terminated || self.proactive_pending() {
            return Err(Sw::CONDITIONS);
        }
        let client = self
            .ecat_clients()
            .iter()
            .find(|c| c.identity == identity)
            .ok_or(Sw::NOT_FOUND)?;
        if matches!(client.security, Security::Active(_)) {
            return Err(Sw::CONDITIONS);
        }
        self.port.system_command = Some(SystemCommand::EcatEnd(identity));
        Ok(())
    }

    pub(super) fn ecat_profile(&mut self, event: u8, payload: &[u8]) -> Result<Vec<u8>> {
        if self.secured_ecat_configured() {
            return self.secure_profile(payload);
        }
        if event != PROFILE_CONTAINER {
            return Err(Sw(0x6a81));
        }
        self.register_ecat_client(payload)
    }

    fn register_ecat_client(&mut self, mut payload: &[u8]) -> Result<Vec<u8>> {
        if !self.port.event_list.active.has_profile_container()
            || !supports_profile_container(&self.port.terminal_profile)
        {
            return Err(Sw::CONDITIONS);
        }
        let mut devices = None;
        let mut name = None;
        let mut profile = None;
        while let Some((tag, required, value)) = take(&mut payload)? {
            match tag {
                0x19 => continue, // download_event has already checked the event identifier.
                2 => devices.get_or_insert(value),
                0x0d => name.get_or_insert(value),
                0x0e => profile.get_or_insert(value),
                // Secure eCAT objects belong to the secured Profile Container event.
                0x21 | 0x22 | 0x60 => return Err(Sw::DATA),
                _ if !required => continue,
                _ => return Err(Sw::DATA),
            };
        }
        let Some([source @ (0x82 | 0x31..=0x3f), 0x81, ..]) = devices else {
            return Err(Sw::DATA);
        };
        let name = name.filter(|s| s.len() > 1).ok_or(Sw::DATA)?;
        let profile = profile.filter(|p| !p.is_empty()).ok_or(Sw::DATA)?;
        // A client can close while a command addressed to it is outstanding.
        // Reserve its identity until that command has received a response.
        let closing = self
            .port
            .system_command
            .as_ref()
            .and_then(SystemCommand::ecat_recipient);
        let clients = &mut self.port.ecat_clients;
        if let Some(client) = clients.iter_mut().find(|client| client.name == name) {
            if *source == 0x82 {
                // An unassigned client cannot update an existing client's profile by name.
                return Ok(wire::tlv(0x8f, &[]));
            }
            if *source != client.identity {
                return Err(Sw::CONDITIONS);
            }
            client.update_profile(profile);
            return Ok(accepted_profile(client.identity, profile));
        }
        if *source != 0x82 {
            return Err(Sw::CONDITIONS);
        }
        let Some(identity) = (0x31..=0x3f)
            .find(|id| Some(*id) != closing && clients.iter().all(|c| c.identity != *id))
        else {
            // §7.5.20: decline to start a further session with an empty identity.
            return Ok(wire::tlv(0x8f, &[]));
        };
        clients.push(EcatClient::new(identity, name, profile, Security::Plain));
        Ok(accepted_profile(identity, profile))
    }

    // A successful inner response completes a timer action on this client alone.
    pub(super) fn complete_ecat_timer(&mut self, command: &[u8], owner: &[u8], fields: &[u8]) {
        let Some((identity, action, timer)) = timer_command(command) else {
            return;
        };
        // TS 102 223 §§6.8.13–14: the client identifies the affected timer
        // and reports its remaining value when deactivating it.
        let Ok([_, _, _, Some([returned, ..]), value]) =
            super::envelope_fields(fields, [1, 2, 3, 0x24, 0x25])
        else {
            return;
        };
        if *returned != timer || action == 1 && !matches!(value, Some([_, _, _, ..])) {
            return;
        }
        if let Some(client) = self
            .port
            .ecat_clients
            .iter_mut()
            .find(|c| c.identity == identity)
        {
            if action == 0 {
                client.timers.insert(timer, owner.to_vec());
            } else {
                client.timers.remove(&timer);
            }
        }
    }

    pub(super) fn ecat_envelope(&mut self, mut payload: &[u8]) -> Result<Vec<u8>> {
        let Some((2, _, [source @ 0x31..=0x3f, 0x81, ..])) = take(&mut payload)? else {
            return Err(Sw::DATA);
        };
        let index = self
            .port
            .ecat_clients
            .iter()
            .position(|c| c.identity == *source)
            .ok_or(Sw::CONDITIONS)?;
        match self.port.ecat_clients[index].security {
            Security::Active(_) => return self.secured_envelope(index, payload),
            Security::Closed
                if !matches!(payload, [0x10 | 0x90, 0])
                    || matches!(self.port.system_command, Some(SystemCommand::EcatSetup(_))) =>
            {
                return Err(Sw::CONDITIONS)
            }
            _ => (),
        }
        self.dispatch_ecat_envelope(index, payload)
    }

    fn dispatch_ecat_envelope(&mut self, index: usize, mut payload: &[u8]) -> Result<Vec<u8>> {
        let source = self.port.ecat_clients[index].identity;
        let kind = take(&mut payload);
        if !matches!(kind, Ok(Some((0x10, _, [0xdc, ..])))) {
            self.port.ecat_clients[index].registry.cancel_pending();
        }
        match kind? {
            Some((0x10, _, [])) if payload.is_empty() => {
                // A native command still waiting for FETCH has no terminal response to await.
                // Applet commands must run their suspended send() continuation.
                if (!self.port.fetched || self.port.pairing_fetched)
                    && self.port.system_command.as_ref().is_some_and(|cmd| {
                        !matches!(cmd, SystemCommand::Applet(_))
                            && cmd.ecat_recipient() == Some(source)
                    })
                {
                    self.port.system_command = None;
                }
                self.port.ecat_clients.remove(index);
                Ok(Vec::new())
            }
            Some((0x10, _, [kind, ..])) => {
                let inner = payload;
                if let Err(sw) = validate_plain_envelope(payload) {
                    self.port.ecat_clients[index].registry.cancel_pending();
                    return Err(sw);
                }
                match kind {
                    0xd3 => self.select_menu_item(inner, Some(index)),
                    0xd4 => self.control_encapsulated_call(inner),
                    0xd6 => self.download_ecat_event(index, inner),
                    0xd7 => {
                        let timer = super::expired_timer(inner)?;
                        let owner = self.port.ecat_clients[index]
                            .timers
                            .get(&timer)
                            .ok_or(Sw::CONDITIONS)?
                            .clone();
                        self.dispatch_owned_event(
                            super::ToolkitEvent::TimerExpiration,
                            (0xd7, inner),
                            |app| Ok(app.aid() == owner && app.owns_timer(timer)),
                        )?;
                        self.port.ecat_clients[index].timers.remove(&timer);
                        Ok(Vec::new())
                    }
                    0xdc => {
                        let client = &mut self.port.ecat_clients[index];
                        if !supports_terminal_applications(&client.profile) {
                            return Err(Sw::CONDITIONS);
                        }
                        // §8.102 has no Extended Terminal Applications bit for eCAT clients.
                        client.registry.applications.append(inner, &[], false)?;
                        Ok(Vec::new())
                    }
                    _ => Err(Sw(0x6a81)),
                }
            }
            Some((0x21 | 0x22, _, _)) => Err(Sw(0x6a81)),
            _ => Err(Sw::DATA),
        }
    }
}

fn validate_plain_envelope(mut payload: &[u8]) -> Result<()> {
    if !matches!(take(&mut payload)?, Some((2, _, [_, 0x81, ..]))) {
        return Err(Sw::DATA);
    }
    while let Some((tag, _, _)) = take(&mut payload)? {
        if matches!(tag, 0x21 | 0x22 | 0x60) {
            return Err(Sw::DATA);
        }
    }
    Ok(())
}

pub(super) fn supports_profile_container(profile: &[u8]) -> bool {
    profile.get(4).is_some_and(|byte| byte & 1 != 0)
        && profile.get(30).is_some_and(|byte| byte & 0x80 != 0)
}
