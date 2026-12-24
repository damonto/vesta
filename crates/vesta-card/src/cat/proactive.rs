//! Applet proactive sessions (TS 102 241 §§6.1, 6.4 and 6.6).
use super::{take, wire, Card, PostedEnvelope, Result, Sw, SystemCommand, ToolkitEvent};
use alloc::vec::Vec;

const MAX_AVAILABLE_CALLBACKS_PER_APDU: usize = 64;

struct Recipient {
    aid: Vec<u8>,
    // File update events have a file list specific to each recipient's registrations.
    envelope: Option<Vec<u8>>,
}

pub(crate) struct Pending {
    pub(super) command: Vec<u8>,
    pub(super) owner: Vec<u8>,
    event: Option<ToolkitEvent>,
    envelope: Option<(u8, Vec<u8>)>,
    remaining: Vec<Recipient>,
    mms: Result<Option<alloc::boxed::Box<super::mms::RequestedTransfer>>>,
}

impl Card {
    /// TS 102 241 §6.2 permits immediate re-registration. Bound work per APDU
    /// so an applet re-registering forever cannot block the terminal.
    pub(super) fn notify_available_subscribers(&mut self) {
        if self.port.terminal_profile.is_empty() {
            return;
        }
        let event = ToolkitEvent::ProactiveHandlerAvailable;
        for _ in 0..MAX_AVAILABLE_CALLBACKS_PER_APDU {
            let next = self.active_profile().and_then(|profile| {
                profile
                    .image
                    .applets
                    .iter()
                    .enumerate()
                    .filter(|(_, app)| app.subscribes_to(event))
                    .min_by_key(|(index, app)| {
                        let priority = app.toolkit_priority();
                        // At the previous priority, try older peers before wrapping.
                        let wrapped = self
                            .port
                            .last_available_subscriber
                            .is_some_and(|(p, i)| p == priority && *index >= i);
                        (priority, wrapped, core::cmp::Reverse(*index))
                    })
            });
            let Some((index, app)) = next else {
                self.port.last_available_subscriber = None;
                break;
            };
            let recipients = alloc::vec![app.aid().to_vec()];
            self.port.last_available_subscriber = Some((app.toolkit_priority(), index));
            if self
                .run_toolkit_subscribers(event, None, recipients, false)
                .is_err()
                || self.proactive_pending()
            {
                break;
            }
        }
    }

    pub(crate) fn run_toolkit_subscribers(
        &mut self,
        event: ToolkitEvent,
        envelope: Option<(u8, &[u8])>,
        recipients: Vec<Vec<u8>>,
        first_delivery: bool,
    ) -> Result<Option<PostedEnvelope>> {
        self.run_toolkit_recipients(
            event,
            envelope,
            recipients
                .into_iter()
                .map(|aid| Recipient {
                    aid,
                    envelope: None,
                })
                .collect(),
            first_delivery,
        )
    }

    pub(crate) fn notify_remote_file_updates(&mut self, deliveries: Vec<(Vec<u8>, Vec<u8>)>) {
        let recipients = deliveries
            .into_iter()
            .map(|(aid, list)| Recipient {
                aid,
                envelope: Some(list),
            })
            .collect();
        let _ = self.run_toolkit_recipients(
            ToolkitEvent::RemoteFileUpdate,
            Some((0xd8, &[])),
            recipients,
            true,
        );
    }

    fn run_toolkit_recipients(
        &mut self,
        event: ToolkitEvent,
        envelope: Option<(u8, &[u8])>,
        recipients: Vec<Recipient>,
        first_delivery: bool,
    ) -> Result<Option<PostedEnvelope>> {
        if recipients.is_empty() {
            return Ok(None);
        }
        let single = recipients.len() == 1;
        let available = !self.proactive_pending();
        let channels = self.other_applet_channels(0);
        let (pending, posted) =
            self.with_applet_security(0, &channels, &mut crate::Unsupported, |apps, session| {
                let mut posted = None;
                let mut subscribers = recipients.into_iter();
                while let Some(recipient) = subscribers.next() {
                    let aid = recipient.aid;
                    let envelope = envelope
                        .map(|(tag, list)| (tag, recipient.envelope.as_deref().unwrap_or(list)));
                    let Some(app) = apps.iter().find(|a| a.aid() == aid) else {
                        continue;
                    };
                    let response = (first_delivery
                        && matches!(
                            event,
                            ToolkitEvent::UnrecognizedEnvelope
                                | ToolkitEvent::FormattedUssd
                                | ToolkitEvent::UnformattedUssd
                                | ToolkitEvent::FormattedSmsPpEnv
                                | ToolkitEvent::UnformattedSmsPpEnv
                                | ToolkitEvent::CallControl
                                | ToolkitEvent::MoSmsControl
                        ))
                    .then_some(&mut posted);
                    match app.start_toolkit_event(event, envelope, response, available, session) {
                        Some(Ok(Some(command))) => {
                            return Ok((
                                Some(Pending {
                                    command,
                                    owner: aid,
                                    event: Some(event),
                                    envelope: envelope.map(|(tag, data)| (tag, data.to_vec())),
                                    remaining: subscribers.collect(),
                                    mms: Ok(None),
                                }),
                                posted,
                            ))
                        }
                        Some(Err(0x9300))
                            if first_delivery
                                && single
                                && !matches!(
                                    event,
                                    ToolkitEvent::FormattedSmsPpUpdate
                                        | ToolkitEvent::UnformattedSmsPpUpdate
                                        | ToolkitEvent::StatusCommand
                                        | ToolkitEvent::CallControl
                                        | ToolkitEvent::MoSmsControl
                                ) =>
                        {
                            return Err(Sw(0x9300))
                        }
                        Some(Err(sw @ 0x6f00..=0x6fff))
                            if event == ToolkitEvent::FormattedSmsPpEnv =>
                        {
                            return Err(Sw(sw))
                        }
                        _ => (),
                    }
                }
                Ok((None, posted))
            })?;
        if let Some(pending) = pending {
            self.offer_applet_command(pending);
        }
        Ok(posted)
    }

    fn offer_applet_command(&mut self, mut pending: Pending) {
        pending.mms = self.mms_command(&pending.command);
        self.port.system_command = Some(SystemCommand::Applet(pending));
    }

    pub(super) fn offer_location_callback_command(&mut self, owner: Vec<u8>, command: Vec<u8>) {
        self.offer_applet_command(Pending {
            command,
            owner,
            event: None,
            envelope: None,
            remaining: Vec::new(),
            mms: Ok(None),
        });
    }

    pub(super) fn resume_proactive(
        &mut self,
        mut pending: Pending,
        data: &[u8],
        rsp: &mut impl super::CardBackend,
    ) -> Result<()> {
        let channels = self.other_applet_channels(0);
        let reports = terminal_reports(&pending.command, data);
        if let Some((0..=0x0f, fields)) = reports.as_ref().ok().and_then(|report| report.inner) {
            self.complete_ecat_timer(&pending.command, &pending.owner, fields);
        }
        let mut response = reports.map(|report| report.outer);
        let mut mms_error = None;
        if response.is_ok_and(|code| code < 0x10) {
            if let Err(sw) =
                pending
                    .mms
                    .as_ref()
                    .map_err(|sw| *sw)
                    .and_then(|request| match request {
                        Some(mms) => mms.register(rsp),
                        None => Ok(()),
                    })
            {
                // Even on registration failure, resume the suspended applet.
                mms_error = Some(sw);
                response = Err(3); // UNAVAILABLE_ELEMENT
            }
        }
        let native_channels = [self.cat_tp_channel(), self.terminal_launch_channel()];
        let (command, response, listener) =
            self.with_applet_security(0, &channels, rsp, |apps, session| {
                let app = apps
                    .iter()
                    .find(|a| a.aid() == pending.owner)
                    .ok_or(Sw::CONDITIONS)?;
                let response = response.and_then(|code| {
                    if code < 0x10 {
                        complete_bip(&pending.command, data, app.bip_channels(), |id| {
                            native_channels.contains(&Some(id))
                                || apps.iter().any(|peer| peer.bip_channels().contains(id))
                        })?;
                    }
                    Ok(code)
                });
                // A ToolkitException raised at send() may itself lead to another command.
                let listener = response
                    .ok()
                    .filter(|&code| code < 0x10)
                    .and_then(|_| app.pending_location_listener());
                let session = super::super::AppletSession {
                    location_pending: session.location_pending || listener.is_some(),
                    ..session
                };
                let next = app
                    .resume_toolkit_event(data, response, session)
                    .ok()
                    .flatten();
                Ok((next, response, listener))
            })?;
        if let Some(listener) = listener {
            self.register_location_listener(listener)?;
        }
        if response.is_ok_and(|code| code < 0x10) {
            if let Some(id) = super::ecat::end_recipient(&pending.command) {
                self.port.ecat_clients.retain(|c| c.identity != id);
            }
        }
        if let Some(command) = command {
            pending.command = command;
            self.offer_applet_command(pending);
        } else if let Some(event) = pending.event {
            self.run_toolkit_recipients(
                event,
                pending
                    .envelope
                    .as_ref()
                    .map(|(tag, value)| (*tag, value.as_slice())),
                pending.remaining,
                false,
            )?;
        }
        response
            .map(|_| ())
            .map_err(|_| mms_error.unwrap_or(Sw::DATA))
    }
}

/// Update routing before the applet resumes and can issue its next command.
fn complete_bip(
    command: &[u8],
    mut response: &[u8],
    owned: &vesta_profile::BipChannels,
    in_use: impl Fn(u8) -> bool,
) -> core::result::Result<(), u16> {
    const INVALID: u16 = 3;
    let (_, mut body) = wire::single(command).map_err(|_| INVALID)?;
    let Some((1, _, [_, kind @ (0x40 | 0x41), qualifier])) =
        take(&mut body).map_err(|_| INVALID)?
    else {
        return Ok(());
    };
    let mut local_address = None;
    let mut transport = None;
    let mut destination = None;
    while let Some((tag, _, value)) = take(&mut body).map_err(|_| INVALID)? {
        match (tag, value) {
            // A second Other Address after the transport object is the destination.
            (0x3e, _) if transport.is_none() => {
                local_address.get_or_insert(value);
            }
            (0x3c, _) if transport.is_none() => transport = Some(value),
            (2, [0x81, id @ 0x21..=0x27]) => destination = Some(id & 7),
            _ => (),
        }
    }
    if *kind == 0x41 {
        return owned
            .close(destination.ok_or(INVALID)?, qualifier & 1 != 0)
            .then_some(())
            .ok_or(INVALID);
    }
    let mut channel = None;
    while let Some((tag, _, value)) = take(&mut response).map_err(|_| INVALID)? {
        if tag == 0x38 && channel.is_none() {
            let [status, _, ..] = value else {
                return Err(INVALID);
            };
            channel = Some(status & 7);
        }
    }
    let id = channel.ok_or(INVALID)?;
    // TS 102 223 §8.59: protocol 03 denotes TCP with the UICC as server.
    use vesta_profile::BipMode;
    let mode = match transport {
        Some([3, _, _]) => BipMode::UiccServer,
        Some([4..=6, _, _]) => BipMode::Foreground, // Terminal Server Mode
        _ if qualifier & 4 != 0 => BipMode::Background {
            dynamic_local_address: local_address == Some(&[][..]),
        },
        _ => BipMode::Foreground,
    };
    (!in_use(id) && owned.open_with_mode(id, mode))
        .then_some(())
        .ok_or(INVALID)
}

const UNAVAILABLE_ELEMENT: u16 = 3;
const OUT_OF_TLV_BOUNDARIES: u16 = 8;

#[derive(Default)]
struct Report<'a> {
    details: Option<(bool, &'a [u8])>,
    devices: bool,
    result: Option<&'a [u8]>,
}

impl Report<'_> {
    fn code(&self, expected: (bool, &[u8])) -> core::result::Result<u8, u16> {
        let code = *self
            .result
            .ok_or(UNAVAILABLE_ELEMENT)?
            .first()
            .ok_or(OUT_OF_TLV_BOUNDARIES)?;
        let (required, echo) = self.details.ok_or(UNAVAILABLE_ELEMENT)?;
        // TS 102 223 §6.8.1 permits a zero echo when the command number was lost.
        let unknown = echo.starts_with(&[0, 0, 0]) && matches!(code, 0x20 | 0x31 | 0x32 | 0x36);
        if required != expected.0 || (!echo.starts_with(expected.1) && !unknown) {
            return Err(UNAVAILABLE_ELEMENT);
        }
        Ok(code)
    }
}

pub(super) fn terminal_result(command: &[u8], response: &[u8]) -> core::result::Result<u8, u16> {
    terminal_results(command, response).map(|(outer, _)| outer)
}

pub(super) fn terminal_results(
    command: &[u8],
    response: &[u8],
) -> core::result::Result<(u8, Option<u8>), u16> {
    let reports = terminal_reports(command, response)?;
    Ok((reports.outer, reports.inner.map(|(code, _)| code)))
}

pub(super) struct TerminalReports<'a> {
    outer: u8,
    pub(super) inner: Option<(u8, &'a [u8])>,
}

pub(super) fn terminal_reports<'a>(
    command: &[u8],
    mut response: &'a [u8],
) -> core::result::Result<TerminalReports<'a>, u16> {
    let (_, mut body) = wire::single(command).map_err(|_| UNAVAILABLE_ELEMENT)?;
    let Some((1, cr, expected)) = take(&mut body).map_err(|_| UNAVAILABLE_ELEMENT)? else {
        return Err(UNAVAILABLE_ELEMENT);
    };
    let mut embedded = None;
    if matches!(expected, [_, 0x72, _]) {
        while let Some((tag, required, value)) = take(&mut body).map_err(|_| UNAVAILABLE_ELEMENT)? {
            if tag == 1 {
                embedded = Some((required, value));
                break;
            }
        }
    }
    let mut terminal = Report::default();
    let mut client = Report::default();
    let mut inner_fields = None;
    loop {
        let start = response;
        let Some((tag, required, value)) =
            take(&mut response).map_err(|_| OUT_OF_TLV_BOUNDARIES)?
        else {
            break;
        };
        if tag == 1 && embedded.is_some() && terminal.details.is_some() {
            inner_fields.get_or_insert(start);
        }
        let report = if inner_fields.is_some() {
            &mut client
        } else {
            &mut terminal
        };
        match tag {
            1 => {
                report.details.get_or_insert((required, value));
            }
            2 if !report.devices => {
                if required && !value.starts_with(&[0x82, 0x81]) {
                    return Err(UNAVAILABLE_ELEMENT);
                }
                report.devices = true;
            }
            3 => {
                report.result.get_or_insert(value);
            }
            _ => (),
        }
    }
    let code = terminal.code((cr, expected))?;
    // §6.8: successful forwarding returns a distinct response from the eCAT client.
    if code < 0x10 {
        if let Some(expected) = embedded {
            let code_inner = client.code(expected)?;
            return Ok(TerminalReports {
                outer: code,
                inner: Some((code_inner, inner_fields.ok_or(UNAVAILABLE_ELEMENT)?)),
            });
        }
    }
    Ok(TerminalReports {
        outer: code,
        inner: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    const DISPLAY: &[u8] = &[0xd0, 9, 0x81, 3, 1, 0x21, 0, 0x82, 2, 0x81, 2];

    #[test]
    fn command_details_extension_keeps_the_original_echo() {
        let mut reply = [0x81, 4, 1, 0x21, 0, 0xff, 0x83, 1, 0];
        assert_eq!(terminal_result(DISPLAY, &reply), Ok(0));
        reply[2] = 2;
        assert_eq!(terminal_result(DISPLAY, &reply), Err(UNAVAILABLE_ELEMENT));
    }

    #[test]
    fn successful_container_delivery_requires_the_addressed_commands_response() {
        let command = [
            0xd0, 18, 0x81, 3, 1, 0x72, 0, 0x82, 2, 0x81, 0x35, 0x81, 3, 7, 2, 0, 0x82, 2, 0x81,
            0x82,
        ];
        let mut reply = [
            0x81, 3, 1, 0x72, 0, 0x83, 1, 0, 0x81, 3, 7, 2, 0, 0x83, 1, 0x10,
        ];
        assert_eq!(terminal_result(&command, &reply), Ok(0));
        assert_eq!(terminal_result(&command, &reply[..8]), Err(3));
        reply[7] = 0x30;
        assert_eq!(terminal_result(&command, &reply[..8]), Ok(0x30));
        reply[7] = 0;
        reply[10] = 6;
        assert_eq!(terminal_result(&command, &reply), Err(3));
        reply[10] = 7;
        reply[14] = 0;
        assert_eq!(terminal_result(&command, &reply[..15]), Err(8));
    }

    #[test]
    fn response_identifies_the_command_and_supplies_the_first_result() {
        let mut reply = [0x81, 3, 1, 0x21, 0, 0x83, 1, 0x10, 0x83, 0];
        assert_eq!(terminal_result(DISPLAY, &reply), Ok(0x10));
        assert_eq!(terminal_result(DISPLAY, &reply[..5]), Err(3));
        reply[6] = 0;
        assert_eq!(terminal_result(DISPLAY, &reply[..7]), Err(8));
        reply[6] = 1;
        reply[2..5].fill(0);
        assert_eq!(terminal_result(DISPLAY, &reply), Err(3));
        reply[7] = 0x31;
        assert_eq!(terminal_result(DISPLAY, &reply), Ok(0x31));
    }
}
