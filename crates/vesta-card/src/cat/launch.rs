//! Launch a registered application in Terminal Server Mode (TS 102 223 §6.4.27.6).
use super::{application, proactive, take, wire, Card, Result, Sw, SystemCommand};
use alloc::{boxed::Box, vec::Vec};
use vesta_profile::is_usim_aid;

/// Each successful Rust result contains the terminal's Result TLV value,
/// including its additional information when it refused a command.
#[derive(Debug, PartialEq, Eq)]
pub struct TerminalLaunchResult {
    pub launch: Result<Vec<u8>>,
    /// Present when the terminal assigned a channel that needed closing.
    pub close: Option<Result<Vec<u8>>>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct LaunchState {
    result: Option<TerminalLaunchResult>,
    failed_close: Option<Box<Launch>>,
}

impl LaunchState {
    pub(super) fn write_checkpoint(&self, out: &mut Vec<u8>) -> Result<()> {
        if self.failed_close.is_some() {
            return Err(Sw::CONDITIONS); // The terminal still owns an open BIP channel.
        }
        if let Some(result) = &self.result {
            let mut fields = match &result.launch {
                Ok(data) => wire::tlv(0x80, data),
                Err(sw) => wire::tlv(0x81, &sw.0.to_be_bytes()),
            };
            if let Some(close) = &result.close {
                wire::put(
                    &mut fields,
                    0x82,
                    close.as_ref().map_err(|_| Sw::CONDITIONS)?,
                );
            }
            wire::put(out, 0xa3, &fields);
        }
        Ok(())
    }

    pub(super) fn from_checkpoint(mut fields: &[u8]) -> Result<Self> {
        let (tag, value) = wire::take(&mut fields)?;
        let launch = match (tag, value) {
            (0x80, [_, ..]) if value.len() <= usize::from(u8::MAX) => Ok(value.into()),
            (0x81, [hi, lo]) => match Sw(u16::from_be_bytes([*hi, *lo])) {
                sw @ (Sw::DATA | Sw::LENGTH) => Err(sw),
                _ => return Err(Sw::DATA),
            },
            _ => return Err(Sw::DATA),
        };
        let close = if fields.is_empty() {
            None
        } else {
            let value = wire::field(&mut fields, 0x82)?;
            if !matches!(value, [0..=0x0f, ..])
                || value.len() > usize::from(u8::MAX)
                || !fields.is_empty()
            {
                return Err(Sw::DATA);
            }
            Some(Ok(value.into()))
        };
        Ok(Self {
            result: Some(TerminalLaunchResult { launch, close }),
            failed_close: None,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Launch {
    pub(super) client: Option<u8>,
    pub(super) command: Vec<u8>,
    number: u8,
    transport: u8,
    channel: Option<u8>,
    parameters: Vec<u8>,
    sent: usize,
    send_limit: usize,
    // Set once the launch attempt has ended, while its CLOSE is pending.
    outcome: Option<Result<Vec<u8>>>,
}

impl Launch {
    fn command(&mut self, kind: u8, qualifier: u8, destination: u8, fields: &[u8]) {
        self.number = vesta_profile::next_proactive_command_number(self.number);
        let mut body = self
            .client
            .map(super::ecat::container_header)
            .map(Vec::from)
            .unwrap_or_default();
        body.extend([
            0x81,
            3,
            self.number,
            kind,
            qualifier,
            0x82,
            2,
            0x81,
            destination,
        ]);
        body.extend_from_slice(fields);
        self.command = wire::tlv(0xd0, &body);
    }

    fn send(&mut self, id: u8, available: usize) -> Result<()> {
        let remaining = &self.parameters[self.sent..];
        let size = remaining.len().min(self.send_limit).min(available);
        if size == 0 {
            return Err(Sw::LENGTH);
        }
        let data = wire::tlv(0xb6, &remaining[..size]);
        self.sent += size;
        self.command(
            0x43,
            u8::from(self.sent == self.parameters.len()),
            0x20 | id,
            &data,
        );
        Ok(())
    }
}

fn field(mut fields: &[u8], wanted: u16) -> Result<&[u8]> {
    while let Some((tag, _, value)) = take(&mut fields)? {
        if tag == wanted {
            return Ok(value);
        }
    }
    Err(Sw::DATA)
}

impl Card {
    /// Launch a published terminal application by its transport and port.
    /// Parameters are opaque to the card. An empty slice requests immediate launch.
    /// Drive FETCH and TERMINAL RESPONSE until the launch and channel close finish, then consume the result before another request.
    pub fn launch_terminal_application(
        &mut self,
        transport: u8,
        port: u16,
        parameters: &[u8],
    ) -> Result<()> {
        self.start_application(None, transport, port, parameters)
    }

    /// Launch a TCP application advertised in this eCAT client's directory.
    pub fn launch_ecat_application(
        &mut self,
        client: u8,
        port: u16,
        parameters: &[u8],
    ) -> Result<()> {
        self.start_application(Some(client), 5, port, parameters)
    }

    fn start_application(
        &mut self,
        client: Option<u8>,
        transport: u8,
        port: u16,
        parameters: &[u8],
    ) -> Result<()> {
        if !self.powered || self.port.terminated || self.proactive_pending() {
            return Err(Sw::CONDITIONS);
        }
        let (registry, profile, state, send_limit) = if let Some(id) = client {
            let peer = self
                .port
                .ecat_clients
                .iter()
                .find(|c| c.identity == id)
                .ok_or(Sw::NOT_FOUND)?;
            (
                &peer.registry.applications,
                &peer.profile,
                &peer.registry.launch,
                // BER header, two sets of command/device TLVs, data header.
                peer.command_limit(255) - 24,
            )
        } else {
            let registry = &self.port.terminal_apps;
            let profile = self.active_profile().ok_or(Sw::CONDITIONS)?;
            let selected = self.port.channels[0].as_ref().map(|ch| ch.aid.as_slice());
            let aid = application(&profile.image, selected, is_usim_aid).ok_or(Sw::CONDITIONS)?;
            if aid != registry.applications.published_aid
                || profile
                    .image
                    .application_content(aid, 0x6f38)
                    .and_then(|ust| ust.get(9))
                    .is_none_or(|v| v & 0x10 == 0)
            {
                return Err(Sw::CONDITIONS);
            }
            (
                &registry.applications,
                &self.port.terminal_profile,
                &registry.launch,
                240,
            )
        };
        if state.failed_close.is_some() || state.result.is_some() {
            return Err(Sw::CONDITIONS);
        }
        if !registry
            .published
            .iter()
            .any(|app| app.transport == transport && app.port == port)
        {
            return Err(Sw::NOT_FOUND);
        }
        let supports = |byte, mask| profile.get(byte).is_some_and(|v: &u8| v & mask == mask);
        let transport_bit = match transport {
            4 => 0x10,
            5 => 0x08,
            6 => 0x20,
            _ => return Err(Sw::DATA),
        };
        if profile.get(12).is_none_or(|bits| bits >> 5 == 0)
            || !supports(11, 3)
            || !supports(16, transport_bit)
            || transport == 6 && !supports(31, 0x10)
            || !parameters.is_empty() && !(supports(11, 8) && supports(31, 8))
        {
            return Err(Sw::CONDITIONS);
        }
        let buffer = u16::try_from(parameters.len().max(1)).map_err(|_| Sw::LENGTH)?;
        let mut fields = wire::tlv(0xb9, &buffer.to_be_bytes());
        let [hi, lo] = port.to_be_bytes();
        wire::put(&mut fields, 0xbc, &[transport, hi, lo]);
        let mut launch = Launch {
            client,
            command: Vec::new(),
            number: 0,
            transport,
            channel: None,
            parameters: Vec::from(parameters),
            sent: 0,
            send_limit,
            outcome: None,
        };
        launch.command(0x40, u8::from(!parameters.is_empty()), 0x82, &fields);
        self.port.system_command = Some(SystemCommand::TerminalLaunch(launch));
        Ok(())
    }

    /// Consume the result of the last launch on the current logical port.
    pub fn take_terminal_launch_result(&mut self) -> Option<TerminalLaunchResult> {
        self.port.terminal_apps.launch.result.take()
    }

    fn launch_state_mut(&mut self, client: Option<u8>) -> Option<&mut LaunchState> {
        match client {
            None => Some(&mut self.port.terminal_apps.launch),
            Some(id) => self
                .port
                .ecat_clients
                .iter_mut()
                .find(|c| c.identity == id)
                .map(|c| &mut c.registry.launch),
        }
    }

    /// Consume the last launch result for this eCAT client on the current port.
    pub fn take_ecat_launch_result(&mut self, client: u8) -> Option<TerminalLaunchResult> {
        self.launch_state_mut(Some(client))?.result.take()
    }

    /// Retry releasing the BIP channel after a failed CLOSE CHANNEL.
    /// The next result keeps the original launch outcome and reports the new close result.
    pub fn retry_terminal_application_close(&mut self) -> Result<()> {
        self.retry_close(None)
    }

    /// Retry a failed encapsulated CLOSE on its original client.
    pub fn retry_ecat_application_close(&mut self, client: u8) -> Result<()> {
        self.retry_close(Some(client))
    }

    fn retry_close(&mut self, client: Option<u8>) -> Result<()> {
        if !self.powered || self.port.terminated || self.proactive_pending() {
            return Err(Sw::CONDITIONS);
        }
        let registry = self.launch_state_mut(client).ok_or(Sw::NOT_FOUND)?;
        let mut launch = registry.failed_close.take().ok_or(Sw::CONDITIONS)?;
        let id = launch.channel.ok_or(Sw::CONDITIONS)?;
        launch.command(0x41, 0, 0x20 | id, &[]);
        registry.result = None;
        self.port.system_command = Some(SystemCommand::TerminalLaunch(*launch));
        Ok(())
    }

    pub(super) fn terminal_launch_channel(&self) -> Option<u8> {
        if let Some(SystemCommand::TerminalLaunch(launch)) = &self.port.system_command {
            if launch.client.is_none() {
                return launch.channel;
            }
        }
        self.port
            .terminal_apps
            .launch
            .failed_close
            .as_ref()?
            .channel
    }

    pub(super) fn terminal_launch_response(
        &mut self,
        mut launch: Launch,
        data: &[u8],
    ) -> Result<()> {
        // A client may close the session between FETCH and TERMINAL RESPONSE.
        let client = launch.client;
        let report = proactive::terminal_reports(&launch.command, data)
            .map(|reports| reports.inner.map_or(data, |(_, fields)| fields))
            .map_err(|_| Sw::DATA);
        let Some(state) = self.launch_state_mut(client) else {
            return report.map(|_| ());
        };
        let result = report.and_then(|fields| field(fields, 3));
        if let Some(outcome) = launch.outcome.take() {
            if !result.is_ok_and(|value| value[0] < 0x10) {
                // TS 102 223 §7.5.11.1 keeps the channel ID allocated until
                // CLOSE succeeds. Keep just the state needed to retry it.
                launch.outcome = Some(outcome.clone());
                state.failed_close = Some(Box::new(launch));
            }
            state.result = Some(TerminalLaunchResult {
                launch: outcome,
                close: Some(result.map(Vec::from)),
            });
            return result.map(|_| ());
        }
        let next = result.and_then(|value| {
            if value[0] >= 0x10 {
                return Ok(false);
            }
            let (id, available) = self.terminal_launch_buffer(&mut launch, report?)?;
            if launch.parameters.len() == launch.sent {
                return Ok(false);
            }
            launch.send(id, available)?;
            Ok(true)
        });
        let outcome = match next {
            Ok(true) => {
                self.port.system_command = Some(SystemCommand::TerminalLaunch(launch));
                return Ok(());
            }
            Ok(false) => result.map(Vec::from),
            Err(sw) => Err(sw),
        };
        let response = if outcome == Err(Sw::DATA) {
            Err(Sw::DATA)
        } else {
            Ok(())
        };
        if let Some(id) = launch.channel {
            launch.parameters = Vec::new();
            launch.sent = 0;
            launch.outcome = Some(outcome);
            launch.command(0x41, 0, 0x20 | id, &[]);
            self.port.system_command = Some(SystemCommand::TerminalLaunch(launch));
        } else {
            self.launch_state_mut(client).ok_or(Sw::CONDITIONS)?.result =
                Some(TerminalLaunchResult {
                    launch: outcome,
                    close: None,
                });
        }
        response
    }

    fn terminal_launch_buffer(&self, launch: &mut Launch, data: &[u8]) -> Result<(u8, usize)> {
        if let Some(id) = launch.channel {
            let [space, ..] = field(data, 0x37)? else {
                return Err(Sw::DATA);
            };
            // FF saturates the one-octet report. A smaller report is exact.
            // Stored segments cannot be flushed before all parameters arrive.
            if *space < u8::MAX && usize::from(*space) < launch.parameters.len() - launch.sent {
                return Err(Sw::LENGTH);
            }
            return Ok((id, usize::from(*space)));
        }
        let [status, _, ..] = field(data, 0x38)? else {
            return Err(Sw::DATA);
        };
        let id = status & 7;
        if id == 0
            || launch.client.is_none()
                && (self.cat_tp_channel() == Some(id)
                    || self
                        .profiles
                        .iter()
                        .filter(|p| p.enabled_on(self.port.number))
                        .flat_map(|p| &p.image.applets)
                        .any(|a| a.bip_channels().contains(id)))
        {
            return Err(Sw::DATA);
        }
        // Once assigned, even a negotiation failure must release this channel.
        launch.channel = Some(id);
        let [hi, lo, ..] = field(data, 0x39)? else {
            return Err(Sw::DATA);
        };
        let size = usize::from(u16::from_be_bytes([*hi, *lo]));
        if size == 0 || launch.transport != 4 && status & 0xc0 != 0x80 {
            return Err(Sw::DATA);
        }
        // All buffered segments must fit before the final immediate SEND.
        if size < launch.parameters.len() {
            return Err(Sw::LENGTH);
        }
        Ok((id, size))
    }
}
