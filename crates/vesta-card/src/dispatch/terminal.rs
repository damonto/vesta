//! Session startup, implicit GSM selection and TERMINAL CAPABILITY.
use crate::{suspension, wire, ApduTransport, Card, Channel, Command, Result, Sw};
use alloc::vec::Vec;
use vesta_profile::AppletSession;

impl Card {
    pub(super) fn start_session_for(&mut self, c: &Command) -> Result<()> {
        // TS 102 241 §6.2: this event precedes any event triggered by the APDU.
        // Linux negotiates TERMINAL CAPABILITY before the first client APDU.
        // That negotiation delivers the UICC reset event but does not select
        // the GSM or UICC application on behalf of the terminal.
        let gsm_session = (c.cla, c.ins) != (0x80, 0xaa)
            && core::mem::take(&mut self.port.awaiting_gsm_session)
            && c.cla == 0xa0
            && self.suspension != suspension::State::AwaitingResume
            && !self.port.terminated;
        if c.cla == 0xa0 && self.gsm_selected() {
            self.apply_gsm_dialling_restrictions()?;
        }
        self.start_terminal_session()?;
        if gsm_session {
            self.select_default_gsm_application()?;
            // TS 51.011 §9.2.18: activation implicitly selects the MF.
            if self.transport == ApduTransport::T0 && c.is_get_response() && self.has_native_sim() {
                let response = self.sim_file_status(&[], None)?;
                let ch = self.port.channels[0].as_mut().ok_or(Sw::CONDITIONS)?;
                ch.response.buffer(c.cla, response);
            }
        }
        Ok(())
    }

    /// TS 43.019 §5.1 identifies the GSM application as the default applet
    /// for a GSM session. UICC sessions start at the MF. A profile containing
    /// multiple selectable GSM applications needs an explicit selection.
    fn select_default_gsm_application(&mut self) -> Result<()> {
        let Some(profile) = self.active_profile() else {
            return Ok(());
        };
        let channels = self.other_applet_channels(0);
        let session = AppletSession {
            other_channels: &channels,
            ..self.transport.into()
        };
        let mut candidates = profile.image.applets.iter().enumerate().filter(|(_, app)| {
            vesta_profile::is_gsm_application(app.aid()) && app.selectable_on(session)
        });
        let Some((index, app)) = candidates.next() else {
            return Ok(());
        };
        if candidates.next().is_some() {
            return Ok(());
        }
        let aid = app.aid().to_vec();
        self.with_applets(&channels, |apps, session| {
            apps[index].select_on_channel(0, 0, session).map_err(Sw)
        })?;
        self.port.channels.set(
            0,
            Channel {
                aid,
                applet: Some(index),
                first_gsm_command: true,
                ..Default::default()
            },
        );
        Ok(())
    }

    pub(super) fn start_terminal_session(&mut self) -> Result<()> {
        // EF inspection and repeating TERMINAL CAPABILITY precede a possible
        // resume. Deliver the reset event once the terminal starts a new session.
        if self.suspension != suspension::State::AwaitingResume
            && core::mem::take(&mut self.port.awaiting_first_apdu)
        {
            let first =
                self.notify_toolkit_event(vesta_profile::ToolkitEvent::FirstCommandAfterAtr);
            self.report_aborted_file_updates();
            // TS 102 241 §§6.1, 6.2. Each queued event must expose its own A9.
            for mut capability in core::mem::take(&mut self.port.queued_capabilities) {
                core::mem::swap(&mut capability, &mut self.port.terminal_capability);
                // The original APDU has already completed. A queued REPLY_BUSY
                // cannot change RESUME's status or suppress later notifications.
                let _ = self.notify_toolkit_event(vesta_profile::ToolkitEvent::TerminalCapability);
                self.port.terminal_capability = capability;
            }
            first?;
        }
        Ok(())
    }

    // ETSI TS 102 221 §§11.1.17, 11.1.19. Until the terminal negotiates extended
    // channels the card must allocate only channels one through three.
    pub(super) fn terminal_capability(&mut self, c: &Command) -> Result<Vec<u8>> {
        if c.p1 != 0 || c.p2 != 0 {
            return Err(Sw::PARAM);
        }
        if c.data.is_empty() || c.extended || c.le.is_some() {
            return Err(Sw::LENGTH);
        }
        let (tag, mut fields) = wire::single(c.data)?;
        if tag != 0xa9 {
            return Err(Sw::DATA);
        }
        let mut extended = false;
        let mut lpa_capabilities = None;
        let mut private_fields = false;
        while let Some(&first) = fields.first() {
            // TS 102 221 §11.1.19.2.0 permits private tags of any width
            // after the standard fields. Validate their framing as usual.
            let tag = wire::read_tag(&mut fields)?;
            let value = wire::take_value(&mut fields)?;
            if first & 0xc0 == 0xc0 {
                private_fields = true;
                continue;
            }
            if private_fields {
                return Err(Sw::DATA);
            }
            match tag.ok_or(Sw::DATA)? {
                0x80 if matches!(value, [1 | 2 | 4 | 8, 10..=60, 10..=255]) => {}
                0x81 => extended = true,
                0x82 if !value.is_empty() => {}
                0x83 if !value.is_empty() && lpa_capabilities.is_none() => {
                    lpa_capabilities = Some(value[0]);
                }
                // TS 102 221 §11.1.19.2.4: SGP.32 capabilities are independent
                // of the SGP.22 LPA interface bits in tag 83.
                0x84 if !value.is_empty() => {}
                _ => return Err(Sw::DATA),
            }
        }
        let defer = self.suspension == suspension::State::AwaitingResume;
        if defer
            && self.active_profile().is_some_and(|p| {
                p.image
                    .applets
                    .iter()
                    .any(|app| app.subscribes_to(vesta_profile::ToolkitEvent::TerminalCapability))
            })
        {
            // Bound the queue while the terminal can indefinitely postpone RESUME.
            if self.port.queued_capabilities.len() == usize::from(u8::MAX) {
                return Err(Sw(0x6a84));
            }
            self.port.queued_capabilities.push(c.data.to_vec());
        }
        self.port.terminal_capability = c.data.to_vec();
        self.port.extended_channels |= extended;
        if let Some(caps) = lpa_capabilities {
            self.port.lpa_capabilities = caps;
        }
        if !defer {
            self.notify_toolkit_event(vesta_profile::ToolkitEvent::TerminalCapability)?;
        }
        Ok(Vec::new())
    }
}
