//! APDU dispatch, logical channel selection and response delivery.
pub(super) mod eap;

use crate::wire::{put, tlv};
use crate::{
    envelope, naa, native_sim, pin, platform_aid, security_domain, suspension, wire, ApduTransport,
    Card, CardBackend, Channel, Command, PlatformDomain, Result, Sw, Unsupported, ARA_M_AID,
};
use alloc::{vec, vec::Vec};
use vesta_profile::{Applet, AppletSession};

impl Card {
    pub fn transmit(&mut self, raw: &[u8]) -> Vec<u8> {
        self.transmit_with(raw, &mut Unsupported)
    }
    pub fn transmit_with(&mut self, raw: &[u8], rsp: &mut impl CardBackend) -> Vec<u8> {
        log::trace!(
            "APDU command port={} transport={:?} bytes={raw:02X?}",
            self.port.number,
            self.transport,
        );
        self.uicc_command_array.set([0; 256]);
        let mut response = self
            .reconcile_content_transactions()
            .and_then(|()| self.dispatch(raw, rsp));
        if let Err(err) = self.reconcile_content_transactions() {
            response = Err(err);
        }
        self.reconcile_ber_transfers();
        if self.powered && !self.port.awaiting_first_apdu && !self.port.file_updates.is_empty() {
            let already_pending = self.proactive_pending();
            self.report_aborted_file_updates();
            if !already_pending
                && self.proactive_pending()
                && raw
                    .first()
                    .is_some_and(|cla| self.can_offer_proactive(*cla))
            {
                // An applet notified of an aborted transfer can issue a command
                // after dispatch has already calculated this APDU's status.
                if let Ok((_, status)) = &mut response {
                    *status = match *status {
                        0x9000 => 0x9100 | u16::from(self.proactive_length() as u8),
                        0x62f1 | 0x63f1 => *status + 1,
                        other => other,
                    };
                }
            }
        }
        if let Some(profile) = self.profiles.active_mut(self.port.number) {
            self.port
                .channels
                .reconcile_record_limits(&mut profile.image, None);
            self.port
                .eap
                .reconcile(&profile.image, &mut self.port.channels);
        }
        let (mut data, sw) = match response {
            Ok((data, mut sw)) => {
                // GP §11.1.5.1: FETCH would interrupt a multi-component command.
                if sw >> 8 == 0x91
                    && matches!(raw, [_, 0xd8 | 0xe4 | 0xe6, p1, ..] if p1 & 0x80 != 0)
                    && self.port.channels[wire::encoded_channel(raw[0])]
                        .as_ref()
                        .and_then(|ch| ch.domain.as_ref())
                        .is_some_and(security_domain::DomainChannel::awaiting_management_block)
                {
                    sw = 0x9000;
                }
                // TS 51.011 §9.2.17: SLEEP always ends normally for a Phase 1 ME.
                if sw >> 8 == 0x91
                    && self.proactive_pending()
                    && (!self.can_offer_proactive(raw[0])
                        || raw.starts_with(&[0xa0, 0xfa]) && self.has_native_sim())
                {
                    sw = 0x9000;
                }
                (data, sw)
            }
            Err(sw) => {
                if raw.starts_with(&[0x80, 0xc2])
                    || raw.starts_with(&[0xa0, 0xc2]) && self.gsm_selected()
                {
                    self.port.terminal_apps.cancel_pending();
                }
                (Vec::new(), sw.0)
            }
        };
        if self.transport == ApduTransport::T0 && data.is_empty() {
            self.remember_empty_t0_response(raw, sw);
        }
        data.extend_from_slice(&sw.to_be_bytes());
        log::trace!(
            "APDU response port={} SW={sw:04X} bytes={data:02X?}",
            self.port.number
        );
        data
    }

    // TS 102 221 §7.3.1.1.4: a case 4 terminal collects optional data after
    // warnings and application errors. Its input TPDU is identical to case 3.
    fn remember_empty_t0_response(&mut self, raw: &[u8], sw: u16) {
        let [cla, ins, _, _, lc, body @ ..] = raw else {
            return;
        };
        if *lc == 0
            || usize::from(*lc) != body.len()
            || !matches!(sw, 0x6200..=0x63ff | 0x9001..=0x9fff)
            || (*ins, sw) == (0xa2, 0x6282)
            // TS 51.011 §9.1 offers GET RESPONSE only when data is pending.
            || *cla == 0xa0 && self.gsm_selected()
        {
            return;
        }
        if let Some(ch) = self.port.channels[wire::encoded_channel(*cla)]
            .as_mut()
            .filter(|ch| ch.pending.is_empty())
        {
            ch.t0_empty_status = Some(sw);
            ch.pending_cla = *cla;
            ch.response_lost = false;
        }
    }

    /// Whether the current LSE is expecting a GET RESPONSE on channel zero.
    pub fn basic_t0_response_pending(&self) -> bool {
        self.transport == ApduTransport::T0
            && self.port.channels[0].as_ref().is_some_and(|ch| {
                !ch.pending.is_empty() || ch.t0_waiting.is_some() || ch.t0_empty_status.is_some()
            })
    }

    /// Interrupt an outstanding T=0 exchange when the LSE base handles a command.
    pub fn interrupt_t0(&mut self) {
        self.interrupt_t0_with(&mut Unsupported);
    }

    /// Resume the interrupted Java call with its normal platform services.
    pub fn interrupt_t0_with(&mut self, backend: &mut impl CardBackend) {
        self.port.envelope = None;
        self.interrupt_direct_receipt();
        let _ = self.resume_applet_send(None, backend);
        self.discard_interleaved_responses(None);
    }

    fn resume_applet_send(
        &mut self,
        next: Option<&Command<'_>>,
        rsp: &mut impl CardBackend,
    ) -> Result<Option<vesta_profile::AppletResponse>> {
        let Some((channel, slot, remaining)) =
            self.port.channels.iter().enumerate().find_map(|(i, ch)| {
                let ch = ch.as_ref()?;
                Some((i, ch.applet?, ch.t0_waiting?))
            })
        else {
            return Ok(None);
        };
        let ch = self.port.channels[channel].as_mut().ok_or(Sw::CONDITIONS)?;
        let retrieving = next.filter(|c| {
            wire::encoded_channel(c.cla) == channel && !c.extended && ch.pending_response_for(c)
        });
        let reissue = ch.t0_reissue.take();
        let le = retrieving
            .filter(|c| reissue.is_none_or(|cla| c.cla == cla && c.le == Some(remaining.min(256))))
            .and_then(|c| c.le);
        if le.is_some_and(|n| n > remaining.min(256)) {
            ch.t0_reissue = retrieving.map(|c| c.cla);
            return Err(Sw::correct_length(remaining.min(256)));
        }
        self.port.channels[channel]
            .as_mut()
            .ok_or(Sw::CONDITIONS)?
            .t0_waiting = None;
        let channels = self.other_applet_channels(channel);
        let reply = self.with_applet_security(channel, &channels, rsp, |apps, session| {
            let event = match le {
                Some(le) => vesta_profile::T0ContinuationEvent::GetResponse(le),
                None if reissue.is_some() => vesta_profile::T0ContinuationEvent::MissingReissue,
                None => vesta_profile::T0ContinuationEvent::MissingGetResponse,
            };
            apps[slot].resume_t0(event, session).map_err(Sw)
        });
        if le.is_none() {
            if let Some(ch) = self.port.channels[channel].as_mut() {
                ch.response_lost = true;
            }
            return Ok(None);
        }
        let reply = reply?;
        let ch = self.port.channels[channel].as_mut().ok_or(Sw::CONDITIONS)?;
        ch.t0_waiting = reply.t0_remaining;
        Ok(Some(reply))
    }

    fn discard_interleaved_responses(&mut self, continuation: Option<usize>) {
        for (i, slot) in self.port.channels.iter_mut().enumerate() {
            if let Some(ch) = slot {
                if continuation != Some(i)
                    && (!ch.pending.is_empty()
                        || ch.t0_waiting.is_some()
                        || ch.t0_empty_status.is_some())
                {
                    ch.t0_empty_status = None;
                    ch.pending.clear();
                    ch.finish_eap_response();
                    ch.response_lost = true;
                }
            }
        }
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

    fn start_terminal_session(&mut self) -> Result<()> {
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

    fn dispatch(&mut self, raw: &[u8], rsp: &mut impl CardBackend) -> Result<(Vec<u8>, u16)> {
        if !self.powered {
            return Err(Sw::CONDITIONS);
        }
        self.expire_terminal_response(rsp)?;
        // T=0 carries one command in consecutive ENVELOPE TPDUs. An unrelated
        // or malformed command interrupts that transfer even on another channel.
        let command = Command::parse(raw).inspect_err(|sw| {
            log::debug!("APDU parse failed SW={:04X}", sw.0);
        });
        if let Some(reply) = self.resume_applet_send(command.as_ref().ok(), rsp)? {
            if let Some(n) = reply.t0_remaining {
                return Ok((reply.data, 0x6100 | u16::from(n.min(256) as u8)));
            }
            return self.complete_command(
                reply.data,
                reply.completion.err().unwrap_or(0x9000),
                false,
                rsp,
            );
        }
        let awaiting_resume = self.suspension == suspension::State::AwaitingResume;
        self.observe_resume_window(command.as_ref().ok(), rsp)?;
        if awaiting_resume && self.suspension == suspension::State::Idle {
            // Cancellation includes a malformed APDU or an invalid P1. Replay
            // now, even if this command fails before normal dispatch.
            let _ = self.start_terminal_session();
        }
        if let Ok(c) = &command {
            if (c.cla, c.ins) == (0x80, 0x76) && self.supports_suspension() && !self.port.terminated
            {
                if self.transport == ApduTransport::T0 {
                    self.discard_interleaved_responses(None);
                }
                // SUSPEND UICC starts a UICC session even when the terminal
                // continues without deactivating the card or resuming.
                self.port.awaiting_gsm_session = false;
                if c.p1 == 0 {
                    self.start_terminal_session()?;
                }
                let reply = self.suspend_uicc(c, rsp);
                if c.p1 == 1 && reply.is_err() {
                    let _ = self.start_terminal_session();
                }
                return reply;
            }
        }
        let previous = self.port.envelope.take();
        // The network download is on the basic channel. Only a matching GET
        // RESPONSE may continue a partially delivered direct SMS receipt.
        if !matches!(command.as_ref(), Ok(c) if c.is_get_response()
            && (matches!(c.cla, 0 | 0x80)
                || c.cla == 0xa0 && self.port.channels[0].as_ref().is_some_and(|ch|
                    ch.pending_cla == c.cla && self.gsm_selected() && !ch.pending.is_empty())))
        {
            self.interrupt_direct_receipt();
        }
        if self.transport == ApduTransport::T0 {
            // TS 102 221 §12.1.1: GET RESPONSE must immediately follow on the same channel.
            let continuation = command
                .as_ref()
                .ok()
                .filter(|c| c.is_get_response())
                .and_then(|c| {
                    let index = wire::encoded_channel(c.cla);
                    self.port.channels[index]
                        .as_ref()
                        .filter(|ch| ch.pending_response_for(c))
                        .map(|_| index)
                        .or_else(|| c.channel().ok())
                });
            self.discard_interleaved_responses(continuation);
        }
        // Check GP continuity before routing, including commands rejected by the
        // parser. Other channels have independent content management sessions.
        if let Some(ch) = raw
            .first()
            .and_then(|cla| self.port.channels[wire::encoded_channel(*cla)].as_mut())
        {
            let c = command.as_ref().ok();
            if c.is_none()
                && ch.platform == Some(PlatformDomain::Isdr)
                && matches!(raw, [0x80..=0x83 | 0xc0..=0xcf, 0xe2, ..])
            {
                ch.reset_store_blocks();
            }
            let retrieving = c.is_some_and(|c| ch.pending_response_for(c));
            if !retrieving {
                if let Some(state) = ch.applet_scp.get_mut(&ch.aid) {
                    state.check_continuation(c)?;
                }
            }
            if let Some(domain) = &mut ch.domain {
                if !retrieving {
                    domain.scp11.check_continuation(c)?;
                }
                domain.check_management_continuation(c)?;
                let continues_load = retrieving
                    || c.is_some_and(|c| {
                        security_domain::DomainChannel::continues_load(c)
                            && matches!(c.cla, 0x84..=0x87 | 0xe0..=0xef)
                    });
                if !continues_load {
                    domain.interrupt_load();
                }
            }
        }
        let c = command?;
        if self.port.terminated {
            let status = (c.cla, c.ins) == (0x80, 0xf2);
            let status_response = matches!((c.cla, c.ins), (0 | 0x80, 0xc0))
                && self.port.channels[0]
                    .as_ref()
                    .is_some_and(|ch| !ch.pending.is_empty());
            if !status && !status_response {
                return Err(Sw(0x6900));
            }
        }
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
                ch.pending = response.into();
                ch.pending_status = 0x9000;
                ch.pending_cla = c.cla;
            }
        }
        if self.transport == ApduTransport::T0 {
            if let Some(channel) = envelope::channel(&c) {
                if let Some(ch) = self.extended_applet_channel(channel) {
                    ch.pending.clear();
                    let mut envelope = previous
                        .filter(|e| e.channel == channel)
                        .unwrap_or_else(|| envelope::Envelope::new(channel));
                    if !envelope.append(&c)? {
                        self.port.envelope = Some(envelope);
                        return Ok((Vec::new(), 0x9000));
                    }
                    let inner = Command::parse(&envelope.bytes)?;
                    return self.dispatch_command(inner, &envelope.bytes, rsp, true);
                }
            }
        }
        self.dispatch_command(c, raw, rsp, false)
    }

    fn extended_applet_channel(&mut self, channel: usize) -> Option<&mut Channel> {
        let ch = self.port.channels[channel].as_mut()?;
        let selected = ch.applet?;
        self.profiles
            .active(self.port.number)?
            .image
            .applets
            .get(selected)?
            .supports_extended_length()
            .then_some(ch)
    }

    fn dispatch_command(
        &mut self,
        c: Command<'_>,
        raw: &[u8],
        rsp: &mut impl CardBackend,
        enveloped: bool,
    ) -> Result<(Vec<u8>, u16)> {
        // GP selection resolves the registry name before routing. Java Card
        // applets still receive the terminal's original SELECT, including P2.
        let candidates = match c.channel() {
            Ok(channel)
                if c.cla & 0x80 == 0 && c.ins == 0xa4 && c.p1 == 4 && matches!(c.p2, 0 | 2) =>
            {
                self.registry_candidates(channel, &c)
            }
            _ => Ok(None),
        };
        let candidates = match candidates {
            Ok(Some(candidates)) => candidates,
            result => return self.route_command(c, raw, rsp, enveloped, result.err(), false),
        };
        let mut error = Sw::NOT_FOUND;
        for candidate in candidates {
            log::trace!(
                "SELECT registry candidate AID={:02X?} selectable={}",
                candidate.aid,
                candidate.selectable
            );
            let select = Command {
                data: &candidate.aid,
                p2: 0,
                ..c
            };
            match self.route_command(select, raw, rsp, enveloped, None, false) {
                Err(sw) if (!candidate.selectable && sw == Sw::CONDITIONS) || sw == Sw(0x6999) => {
                    error = sw
                }
                result => return result,
            }
        }
        Err(error)
    }

    pub(super) fn route_command(
        &mut self,
        c: Command<'_>,
        raw: &[u8],
        rsp: &mut impl CardBackend,
        enveloped: bool,
        selection_error: Option<Sw>,
        inside_gba: bool,
    ) -> Result<(Vec<u8>, u16)> {
        log::trace!(
            "route APDU port={} channel={} CLA={:02X} INS={:02X} P1={:02X} P2={:02X} Lc={} Le={:?} extended={} enveloped={enveloped} inside_gba={inside_gba}",
            self.port.number, wire::encoded_channel(c.cla), c.cla, c.ins, c.p1, c.p2, c.data.len(), c.le, c.extended,
        );
        if c.ins == 0x70 && c.cla & 0x80 == 0 {
            let sm = if c.cla & 0x40 == 0 { 0x0c } else { 0x20 };
            if c.cla & sm != 0 {
                return Err(Sw(0x6882));
            }
        }
        let protected = matches!(c.cla, 0x84..=0x87 | 0xe0..=0xef);
        let encoded_channel = wire::encoded_channel(c.cla);
        // An active applet receives the original CLA, including its secure
        // messaging and command chaining indicators. Native services retain
        // their own supported CLA and secure channel checks.
        let applet_cla = c.channel().is_err()
            && c.cla != 0xff
            && c.cla & 0xe0 != 0x20
            && self.port.channels[encoded_channel]
                .as_ref()
                .is_some_and(|channel| channel.applet.is_some());
        let native_sim = c.cla == 0xa0 && self.has_native_sim();
        let i = if protected || applet_cla || native_sim {
            encoded_channel
        } else {
            c.channel()?
        };
        let proprietary = c.cla & 0x80 != 0;
        if applet_cla && !proprietary && c.ins == 0x70 {
            return Err(Sw(0x6884));
        }
        // TS 102 221: the terminal completes an outstanding proactive
        // exchange on the basic channel, regardless of the selected application.
        let gsm_application = c.cla == 0xa0
            && self.port.channels[0]
                .as_deref()
                .is_some_and(Channel::gsm_application_selected);
        let cat_exchange = native_sim && matches!(c.ins, 0x10 | 0x12 | 0x14 | 0xc2)
            || (c.cla == 0x80 || gsm_application)
                && (c.ins == 0xc2
                    || self.proactive_pending() && matches!(c.ins, 0x12 | 0x14)
                    || c.ins == 0x10
                        && c.p1 == 0
                        && c.p2 == 0
                        && !c.data.is_empty()
                        && c.le.is_none());
        let enabled = self.profiles.active(self.port.number);
        // A no-data proactive poll on the basic channel is addressed to the
        // CAT runtime even when ISD-R or an applet was selected most recently.
        let cat_poll = (c.cla, c.ins, c.p1, c.p2) == (0x80, 0xf2, 0, 0x0c)
            && c.data.is_empty()
            && !self.port.terminated
            && enabled.is_some_and(|p| {
                self.port.cat_tp.is_some()
                    || p.image
                        .applets
                        .iter()
                        .any(|app| app.requested_poll_seconds().is_some())
            });
        let app_selection = !proprietary && !applet_cla && c.ins == 0xa4 && c.p1 == 4;
        // JCRE 4.6.2 accepts both exact-name P2 variants and all FCI options.
        let target = if selection_error.is_none()
            && app_selection
            && c.p2 & !0x1c == 0
            && self.card_ara_for(c.data).is_none()
        {
            enabled.and_then(|p| p.image.applets.iter().position(|a| a.aid() == c.data))
        } else {
            None
        };
        if target.is_some() && (i < 4 || self.port.extended_channels) {
            self.port.channels[i].get_or_insert_default();
        }
        let selects_management_application = app_selection
            && (platform_aid(c.data) || self.domain(c.data).is_some() || self.ara_aid(c.data));
        let selects_registered_application = app_selection
            && (target.is_some()
                || selects_management_application
                || (!c.data.is_empty()
                    && enabled.is_some_and(|p| {
                        p.image
                            .application_aids()
                            .any(|aid| aid.starts_with(c.data))
                    })));
        // TS 102 484 §5.3: an established application endpoint only accepts
        // application data inside its secure channel. Channel management and
        // selection of a different application remain available to the terminal.
        if !inside_gba
            && self
                .port
                .channels
                .iter()
                .flatten()
                .any(|ch| ch.gba_connections.occupied())
            && !cat_exchange
            && !(c.channel().is_ok() && !proprietary && matches!(c.ins, 0x70 | 0x73 | 0x75 | 0xc0))
        {
            if let (Some(profile), Some(current)) = (enabled, self.port.channels[i].as_ref()) {
                let aid = current.aid.clone();
                let switching_application = app_selection
                    && !aid.starts_with(c.data)
                    && (current.applet.is_none() || selects_registered_application);
                if !aid.is_empty() && !switching_application {
                    for ch in self
                        .port
                        .channels
                        .iter_mut()
                        .flatten()
                        .filter(|ch| ch.aid == aid)
                    {
                        if ch.gba_connections.active(rsp, profile, &aid)? {
                            return Err(Sw(0x6989));
                        }
                    }
                }
            }
        }
        let other_channels = self.other_applet_channels(i);
        let ch = self.port.channels[i].as_mut().ok_or(Sw(0x6881))?;
        log::trace!(
            "selected channel={i} AID={:02X?} FID={:04X?} directory={:02X?} applet={:?} platform={:?} security_domain={} ARA={} pending_response_bytes={}",
            ch.aid, ch.fid, ch.directory, ch.applet, ch.platform, ch.domain.is_some(), ch.ara.is_some(), ch.pending.len(),
        );
        // CCID can echo the preceding applet CLA when it fetches T=0 data.
        let fetching_t0_reply = self.transport == ApduTransport::T0 && ch.pending_response_for(&c);
        let fetching_native_reply = fetching_t0_reply && (ch.domain.is_some() || ch.ara.is_some());
        if protected
            && !fetching_native_reply
            && !applet_cla
            && !(ch.ara.is_some() && matches!(c.ins, 0x82 | 0xe2)
                || ch.domain.is_some()
                    && matches!(
                        c.ins,
                        0x12 | 0x2a
                            | 0x78
                            | 0x7a
                            | 0x82
                            | 0xca
                            | 0xd8
                            | 0xe2
                            | 0xe4
                            | 0xe6
                            | 0xe8
                            | 0xf0
                            | 0xf2
                    ))
        {
            if let Some(domain) = &mut ch.domain {
                domain.interrupt_command();
            }
            return Err(Sw::CLASS);
        }
        let mut success_status = 0x9000;
        let mut authenticated_status = false;
        let mut no_chaining = false;
        let mut applet_reply = false;
        let mut t0_remaining = None;
        let t0_tpdu = self.transport == ApduTransport::T0
            && !gsm_application
            && !native_sim
            && (enveloped || !c.extended)
            && !inside_gba;
        let mut file_reply = false;
        // Some ES10 clients retain the STORE DATA CLA for GET RESPONSE.
        let gsm_t0 = (gsm_application || native_sim) && self.transport == ApduTransport::T0;
        let applet_get_response = ch.applet.is_some()
            && ch
                .applet_scp
                .get(&ch.aid)
                .is_some_and(security_domain::applet::State::has_pending_response);
        let mut data = if ((!applet_cla && !applet_get_response) || fetching_t0_reply || gsm_t0)
            && c.ins == 0xc0
            && (!proprietary
                || gsm_t0
                || ch.platform.is_some()
                || !ch.pending.is_empty()
                || ch.t0_empty_status.is_some()
                || ch.response_lost)
        {
            if c.p1 != 0 || c.p2 != 0 {
                return Err(if gsm_t0 { Sw(0x6b00) } else { Sw::PARAM });
            }
            let length_error = if gsm_t0 { Sw::LENGTH } else { Sw::PARAM };
            if !c.data.is_empty() || gsm_t0 && c.extended {
                return Err(length_error);
            }
            let le = c.le.ok_or(length_error)?;
            if native_sim && ch.pending_cla != c.cla {
                return Err(Sw(0x6f00));
            }
            if let Some(mut status) = ch.t0_empty_status.take() {
                if status >> 8 == 0x91 {
                    // TS 102 223 §6.3: repeat the current notice until FETCH.
                    status = if self.proactive_pending() && !self.port.fetched {
                        0x9100 | u16::from(self.proactive_length() as u8)
                    } else {
                        0x9000
                    };
                }
                return Ok((Vec::new(), status));
            }
            if ch.pending.is_empty() {
                // TS 102 221 §12.1.1 applies even if the preceding command
                // offered no data, e.g. STATUS with P2=0C.
                let lost = core::mem::take(&mut ch.response_lost);
                if lost || gsm_t0 || (t0_tpdu && ch.is_file_channel()) {
                    return Err(Sw(0x6f00));
                }
                return Err(Sw::CONDITIONS);
            }
            // A corrected T=0 GET RESPONSE retrieves the same pending bytes.
            if self.transport == ApduTransport::T0
                && ch.pending_cla == 0xa0
                && (native_sim || vesta_profile::is_gsm_application(&ch.aid))
            {
                // TS 51.011 §9.1: one GET RESPONSE may request less than advertised.
                if le > ch.pending.len() {
                    return Err(Sw::LENGTH);
                }
                ch.pending.truncate(le);
            }
            if self.transport == ApduTransport::T0 && le > ch.pending.len() {
                return Err(Sw::correct_length(ch.pending.len()));
            }
            let length = if enveloped { 0 } else { le.min(256) };
            if length < ch.pending.len() {
                return Ok(ch.partial_response(length));
            }
            success_status = ch.pending_status;
            authenticated_status = core::mem::take(&mut ch.pending_authenticated);
            ch.finish_eap_response();
            Vec::from(core::mem::take(&mut ch.pending))
        } else {
            ch.pending.clear();
            ch.finish_eap_response();
            ch.pending_authenticated = false;
            if c.ins != 0xe2 {
                ch.reset_store_blocks();
            }
            if let Some(ara) = &mut ch.ara {
                if !protected && c.ins != 0x50 {
                    if proprietary && matches!(c.ins, 0xca | 0xe2 | 0x82) {
                        ara.check_clear_command()?;
                    }
                    ch.segment.clear();
                    ch.next_block = 0;
                }
                if (proprietary, c.ins) != (true, 0xca) {
                    ara.interrupted();
                    match (proprietary, c.ins) {
                        (true, 0x50 | 0x82 | 0xe2) if ara.card_wide => return Err(Sw(0x6d00)),
                        _ if cat_poll => (),
                        (false, 0x70 | 0xa4) => (),
                        (true, 0xaa | 0x10 | 0x12 | 0x14 | 0xc2) if i == 0 => (),
                        (true, 0x50) | (true, 0x82 | 0xe2) if protected || c.ins == 0x50 => (),
                        (true, 0xe2) => return Err(Sw(0x6982)),
                        _ => return Err(Sw(0x6d00)),
                    }
                }
            }
            // Even a failed registry lookup interrupts the preceding APDU exchange.
            if let Some(error) = selection_error {
                return Err(error);
            }
            let selected = ch.applet;
            let applet_sa_command = selected.is_some()
                && !applet_cla
                && !proprietary
                && matches!(c.ins, 0x73 | 0x75)
                && (ch.secure_transfer.in_progress()
                    || ch.gba_connections.occupied()
                    || rsp
                        .gba_endpoints(enabled.ok_or(Sw::CONDITIONS)?)?
                        .contains(&ch.aid));
            let select_mf = !applet_cla
                && !proprietary
                && c.ins == 0xa4
                && c.p1 == 0
                && (c.data == [0x3f, 0] || c.data.is_empty());
            let eap = if !proprietary && matches!(c.ins, 0x88 | 0x89) && selected.is_none() {
                enabled
                    .map(|p| eap::selected(&p.image, ch))
                    .transpose()?
                    .flatten()
            } else {
                None
            };
            match (proprietary, c.ins) {
                _ if native_sim && !cat_exchange => self
                    .native_sim_command(&c, rsp)
                    .map_err(native_sim::status)?,
                _ if cat_poll => {
                    self.notify_toolkit_event(vesta_profile::ToolkitEvent::StatusCommand)?;
                    Vec::new()
                }
                _ if target.is_some() => {
                    let previous = ch.aid.clone();
                    let index = target.ok_or(Sw::NOT_FOUND)?;
                    let (selectable, locked) =
                        self.with_applets(&other_channels, |apps, session| {
                            let app = &apps[index];
                            Ok((app.selectable_on(session), app.is_locked()))
                        })?;
                    if !selectable {
                        if selected == target && locked {
                            self.deselect_applet(selected, i, i);
                            self.port.channels.set(i, Channel::default());
                            self.release_application(&previous);
                        }
                        return Err(Sw::CONDITIONS);
                    }
                    self.port.channels.set(i, Channel::default());
                    let reply =
                        self.with_applet_security(i, &other_channels, rsp, |apps, session| {
                            Applet::select_from(
                                apps,
                                selected,
                                index,
                                i as u8,
                                raw,
                                AppletSession { t0_tpdu, ..session },
                            )
                            .map_err(Sw)
                        });
                    let reply = reply.inspect_err(|_| self.release_application(&previous))?;
                    t0_remaining = reply.t0_remaining;
                    applet_reply = true;
                    no_chaining = reply.no_chaining;
                    success_status = reply.completion.err().unwrap_or(0x9000);
                    let applet_scp = core::mem::take(
                        &mut self.port.channels[i]
                            .as_mut()
                            .ok_or(Sw::CONDITIONS)?
                            .applet_scp,
                    );
                    self.port.channels.set(
                        i,
                        Channel {
                            applet_scp,
                            applet: target,
                            first_gsm_command: vesta_profile::is_gsm_application(c.data),
                            aid: c.data.into(),
                            ..Default::default()
                        },
                    );
                    self.release_application(&previous);
                    reply.data
                }
                _ if selected.is_some()
                    && !applet_sa_command
                    && !cat_exchange
                    && !selects_registered_application
                    && !select_mf
                    && (proprietary || c.ins != 0x70) =>
                {
                    let index = selected.ok_or(Sw::CONDITIONS)?;
                    if core::mem::take(&mut ch.first_gsm_command) {
                        self.notify_toolkit_event(
                            vesta_profile::ToolkitEvent::FirstCommandAfterGsmSelect,
                        )?;
                    }
                    let reply =
                        self.with_applet_security(i, &other_channels, rsp, |apps, session| {
                            apps[index]
                                .process_with_transport(
                                    raw,
                                    false,
                                    AppletSession { t0_tpdu, ..session },
                                )
                                .map_err(Sw)
                        })?;
                    t0_remaining = reply.t0_remaining;
                    applet_reply = true;
                    no_chaining = reply.no_chaining;
                    success_status = reply.completion.err().unwrap_or(0x9000);
                    reply.data
                }
                (true, 0x50 | 0x82 | 0xe2) if ch.ara.is_some() => {
                    let (data, sw) = self.ara_manage(i, &c, rsp)?;
                    success_status = sw;
                    data
                }
                // ETSI TS 102 221 §7.4.2.1 requires a pending FETCH on
                // the basic channel even when a domain also handles INS 12.
                (_, 0xca)
                | (false, 0xcb)
                | (
                    true,
                    0x12 | 0x2a | 0x50 | 0x78 | 0x7a | 0x82 | 0xd8 | 0xe2 | 0xe4 | 0xe6 | 0xe8
                    | 0xf0 | 0xf2,
                ) if ch.domain.is_some() && !cat_exchange => {
                    let (data, sw, authenticated) = self.manage_domain(i, &c, protected, rsp)?;
                    authenticated_status = authenticated;
                    success_status = sw;
                    data
                }
                (true, 0xca) if ch.platform == Some(PlatformDomain::Ecasd) => {
                    if !c.data.is_empty() || c.le.is_none() {
                        return Err(Sw::LENGTH);
                    }
                    if (c.p1, c.p2) != (0, 0x5a) {
                        return Err(Sw::UNKNOWN);
                    }
                    let eid = tlv(0x5a, &self.eid);
                    if self.transport == ApduTransport::T0 && c.le.is_some_and(|le| le != eid.len())
                    {
                        return Err(Sw::correct_length(eid.len()));
                    }
                    eid
                }
                _ if ch.platform == Some(PlatformDomain::Ecasd)
                    && !cat_exchange
                    && !(matches!(c.ins, 0xa4 | 0x70) && !proprietary)
                    && !(i == 0 && proprietary && c.ins == 0xaa) =>
                {
                    return Err(Sw(0x6d00));
                }
                _ if ch.domain.is_some()
                    && !cat_exchange
                    && !(matches!(c.ins, 0xa4 | 0x70) && !proprietary) =>
                {
                    if let Some(domain) = &mut ch.domain {
                        domain.interrupt_command();
                    }
                    return Err(Sw(0x6d00));
                }
                _ if ch.platform.is_none()
                    && ch.ara.is_none()
                    && !cat_exchange
                    && !matches!((proprietary, c.ins), (false, 0xa4 | 0xe4 | 0x70 | 0xfe))
                    && enabled.is_some_and(|p| {
                        p.image.file_tree().is_directory_terminated(&ch.directory)
                    }) =>
                {
                    return Err(Sw(0x6900));
                }
                (true, 0xca) if ch.ara.is_some() => {
                    if ch.aid != ARA_M_AID {
                        return Err(Sw(0x6d00));
                    }
                    self.ara_get(i, &c)?
                }
                (false, ins) if pin::is_instruction(ins) => self.pin_command(i, &c)?,
                (false, 0x84) if ch.platform.is_none() => {
                    if c.p1 != 0 || c.p2 != 0 {
                        return Err(Sw::PARAM);
                    }
                    let le = c.le.filter(|_| c.data.is_empty()).ok_or(Sw::LENGTH)?;
                    let mut challenge = vec![0; le.min(Channel::MAX_CHALLENGE)];
                    rsp.random_bytes(&mut challenge)?;
                    ch.challenge.clone_from(&challenge);
                    challenge
                }
                (false, 0x88 | 0x89) if eap.is_some() => {
                    let profile = enabled.ok_or(Sw::CONDITIONS)?;
                    if !crate::pairing::permits(
                        &profile.image,
                        &ch.aid,
                        &self.port.pairing_identities,
                    ) {
                        return Err(Sw::CONDITIONS);
                    }
                    naa::verified_adf(profile, ch, self.profiles.active_pins(self.port.number))?;
                    ch.auth_blocks = Default::default();
                    let (data, sw) = eap.ok_or(Sw::CONDITIONS)?.authenticate(
                        &c,
                        self.transport,
                        profile,
                        ch,
                        &mut self.port.eap,
                        rsp,
                    )?;
                    success_status = sw;
                    data
                }
                (false, 0x88) if ch.aid.starts_with(naa::CSIM) && c.p2 == 0x80 => {
                    self.csim_cave(i, &c, rsp)?
                }
                (true, 0x82 | 0x8a | 0x8e) if ch.aid.starts_with(naa::CSIM) => {
                    self.csim_cave(i, &c, rsp)?
                }
                (true, 0x58) if ch.aid.starts_with(naa::CSIM) => self.csim_bcmcs(i, &c, rsp)?,
                (false, 0x88) | (true, 0x5c | 0x5e) if ch.aid.starts_with(naa::CSIM) => {
                    self.csim_aka_command(i, &c, rsp)?
                }
                (true, 0x78) | (false, 0x88 | 0x89) => {
                    let (data, sw) = self.naa_authentication(i, &c, rsp)?;
                    success_status = sw;
                    data
                }
                (true, 0x80) if ch.aid.starts_with(naa::CSIM) => {
                    let service = match (c.p1, c.p2) {
                        (0, 0) => 14,
                        (1 | 2, 0..=3) | (3, 0) => 15,
                        (4, 0) => 8,
                        _ => return Err(Sw::PARAM),
                    };
                    let returns_data = !matches!((c.p1, c.p2), (1, 0 | 1) | (2, _));
                    if c.data.is_empty()
                        || c.data.len() > 255
                        || (self.transport != ApduTransport::T0 && c.le.is_some() != returns_data)
                    {
                        return Err(Sw::LENGTH);
                    }
                    let profile = enabled.ok_or(Sw::CONDITIONS)?;
                    naa::verified_adf(profile, ch, self.profiles.active_pins(self.port.number))?;
                    naa::require_csim_service(profile, &ch.aid, service)?;
                    if service == 15 {
                        // A new RRQ uses committed credentials. Its continuation
                        // blocks share the same MN-HA and MN-AAA key generation.
                        let mut session = match ch.mobile_ip.take() {
                            Some(session) if !(c.p1 == 1 && matches!(c.p2, 0 | 2)) => session,
                            _ => rsp.mobile_ip_session(profile, &ch.aid)?,
                        };
                        let result = session.command(profile, &ch.aid, c.p1, c.p2, c.data)?;
                        if c.p1 != 3 {
                            ch.mobile_ip = Some(session);
                        }
                        result
                    } else {
                        rsp.csim_ip_authentication(profile, &ch.aid, c.p1, c.data)?
                    }
                }
                (true, 0x4a | 0x4c | 0x50 | 0x54 | 0x56 | 0xcc | 0xce)
                    if ch.aid.starts_with(naa::CSIM) =>
                {
                    self.csim_programming_command(i, &c, rsp)?
                }
                (true, 0xee) if ch.aid.starts_with(naa::CSIM) => self.csim_otapa(i, &c, rsp)?,
                (true, 0xde) => self.store_equipment_id(i, &c)?,
                (false, 0x73)
                    if ch.platform.is_none() && ch.ara.is_none() && matches!(c.p1 & 15, 1..=4) =>
                {
                    let profile = enabled.ok_or(Sw::CONDITIONS)?;
                    if i == 0 || ch.aid.is_empty() {
                        return Err(Sw::CONDITIONS);
                    }
                    let (data, sw) =
                        ch.secure_transfer.exchange(&c, self.transport, |request| {
                            ch.gba_connections
                                .manage(rsp, profile, &ch.aid, c.p1 & 15, request)
                        })?;
                    success_status = sw;
                    data
                }
                (false, 0x73) if ch.platform.is_none() && ch.ara.is_none() => {
                    if c.p1 & 15 != 0 {
                        return Err(Sw(0x6a81));
                    }
                    let profile = enabled.ok_or(Sw::CONDITIONS)?;
                    let (data, sw) = ch.secure_transfer.discover(&c, self.transport, || {
                        let mut fields = tlv(0x81, &profile.wire_iccid());
                        for aid in rsp.gba_endpoints(profile)? {
                            // Application endpoint; APDU transport, four concurrent CSAs,
                            // strong GBA, 252-octet container, no TCP port.
                            let mut endpoint = vec![2, 1, 0x34, 1, 252, 0xff, 0xff];
                            endpoint.extend(aid);
                            put(&mut fields, 0x82, &endpoint);
                        }
                        Ok(tlv(0x73, &fields))
                    })?;
                    success_status = sw;
                    data
                }
                (false, 0x75) if ch.platform.is_none() && ch.ara.is_none() => {
                    let (data, sw) = self.transact_gba(i, &c, rsp)?;
                    success_status = sw;
                    data
                }
                (false, 0x70) => self.manage(i, &c)?,
                (true, 0x32) | (false, 0xa2) => self.record_operation(i, &c)?,
                (false, 0x04 | 0x44) => self.activate_file(i, &c)?,
                (false, 0xe0 | 0xe4) | (true, 0xd4) => self.administer_file(i, &c)?,
                (false, 0xe6 | 0xe8 | 0xfe) => self.terminate_file_or_card(i, &c)?,
                (false, 0xa4) => {
                    let previous = ch.aid.clone();
                    let (reply, sw) = self.select(i, &c)?;
                    file_reply = !selects_management_application;
                    self.deselect_applet(selected, i, i);
                    self.release_application(&previous);
                    success_status = sw;
                    reply
                }
                (true, 0xcb | 0xdb) => {
                    let (data, mut sw) = self.object_command(i, &c)?;
                    if matches!(sw, 0x62f1 | 0x63f1)
                        && self.can_offer_proactive(c.cla)
                        && self.proactive_pending()
                        && !self.port.fetched
                    {
                        sw += 1;
                    }
                    success_status = sw;
                    data
                }
                (true, 0xf2) => {
                    let result = self.status(i, &c)?;
                    file_reply = true;
                    if !self.port.terminated {
                        self.notify_toolkit_event(vesta_profile::ToolkitEvent::StatusCommand)?;
                    }
                    result
                }
                (false, 0xb0 | 0xb2 | 0xd6 | 0xdc) => {
                    let data = self.file_command(i, &c, rsp)?;
                    if c.ins == 0xb0 && c.le.is_some_and(|le| le > data.len()) {
                        success_status = 0x6282;
                    }
                    data
                }
                (true, 0xe2) => self.store(i, &c, rsp)?,
                (true, 0xaa) => self.terminal_capability(&c)?,
                (true, 0x10 | 0x12 | 0x14 | 0xc2)
                    if c.cla == 0x80 || gsm_application || native_sim =>
                {
                    if gsm_application && core::mem::take(&mut ch.first_gsm_command) {
                        self.notify_toolkit_event(
                            vesta_profile::ToolkitEvent::FirstCommandAfterGsmSelect,
                        )?;
                    }
                    self.cat_command(&c, rsp, &mut success_status)
                        .map_err(|sw| {
                            if native_sim {
                                native_sim::toolkit_status(sw)
                            } else {
                                sw
                            }
                        })?
                }
                _ => return Err(Sw(0x6d00)),
            }
        };
        if inside_gba {
            return Ok((data, success_status));
        }
        // TS 43.019 §6.2: a classic STATUS also triggers registered applets.
        // GET RESPONSE only retrieves the saved FCI and must not trigger it again.
        if (native_sim || gsm_application)
            && (c.ins, c.p1, c.p2) == (0xf2, 0, 0)
            && c.data.is_empty()
            && c.le.is_some()
            && success_status == 0x9000
        {
            self.notify_toolkit_event(vesta_profile::ToolkitEvent::StatusCommand)?;
        }
        // TS 51.014 §§5.2, 7.1.1: only an ME advertising byte 1 bit 5
        // can take the SMS download error payload into its RP-ERROR.
        let sms_download_error =
            gsm_t0 && c.ins == 0xc2 && c.data.first() == Some(&0xd1) && success_status == 0x6200;
        if sms_download_error
            && (data.is_empty()
                || !self
                    .port
                    .terminal_profile
                    .first()
                    .is_some_and(|b| b & 0x10 != 0))
        {
            return Err(Sw(0x6f00));
        }
        if gsm_t0
            && c.ins != 0xc0
            && (success_status == 0x9000 || sms_download_error)
            && !data.is_empty()
        {
            // TS 51.011 §9.1 cases 2b and 4 use one subsequent GET RESPONSE.
            if !c.data.is_empty() || c.le == Some(256) && data.len() < 256 {
                if data.len() > 256 {
                    return Err(Sw::LENGTH);
                }
                let sw1 = if sms_download_error { 0x9e00 } else { 0x9f00 };
                let status = sw1 | u16::from(data.len() as u8);
                let ch = self.port.channels[i].as_mut().ok_or(Sw::CONDITIONS)?;
                ch.pending = data.into();
                ch.pending_cla = c.cla;
                ch.pending_status = 0x9000;
                ch.pending_authenticated = false;
                ch.response_lost = false;
                return Ok((Vec::new(), status));
            }
            // Case 2a transfers exactly P3 bytes in this TPDU.
            let le = c.le.ok_or(Sw::LENGTH)?;
            if le > data.len() {
                return Err(Sw::LENGTH);
            }
            data.truncate(le);
        }
        if let Some(n) = t0_remaining {
            let ch = self.port.channels[i].as_mut().ok_or(Sw::CONDITIONS)?;
            ch.t0_waiting = Some(n);
            ch.response_lost = false;
            ch.pending_cla = c.cla;
            return Ok((data, 0x6100 | u16::from(n.min(256) as u8)));
        }
        let n = if enveloped {
            // The last ENVELOPE is a case 3 TPDU. Use GET RESPONSE for output.
            0
        } else if file_reply && matches!(self.transport, ApduTransport::T1 { .. }) {
            // TS 102 221 §7.3.2: return the requested FCP or DF name in this R-APDU.
            data.truncate(c.le.unwrap_or(0));
            data.len()
        } else if no_chaining {
            match self.transport {
                ApduTransport::T1 { .. } => data.len(), // one I-block including SW
                ApduTransport::T0 if !c.data.is_empty() => 0, // case 4 starts with 61xx
                ApduTransport::T0 => {
                    let ne = c.le.unwrap_or(256);
                    if data.len() < ne {
                        0
                    } else {
                        ne
                    }
                }
            }
        } else if applet_reply && matches!(self.transport, ApduTransport::T1 { .. }) {
            c.le.unwrap_or(0)
        } else if matches!(c.ins, 0xb0 | 0xb2) && !proprietary {
            c.le.unwrap_or(256)
        } else {
            c.le.unwrap_or(0).min(256)
        };
        if data.len() > n {
            let ch = self.port.channels[i].as_mut().ok_or(Sw::CONDITIONS)?;
            ch.response_lost = false;
            ch.pending_authenticated = authenticated_status;
            ch.pending = data.into();
            if c.ins != 0xc0 {
                ch.pending_cla = c.cla;
            }
            if self.transport == ApduTransport::T0
                && n == 0
                && !c.data.is_empty()
                && matches!(success_status, 0x6200..=0x63ff | 0x9001..=0x9fff)
            {
                // TS 102 221 Annex C.1.7: signal the original command's
                // warning now; the following GET RESPONSE has its own status.
                ch.pending_status = 0x9000;
                return Ok((Vec::new(), success_status));
            }
            ch.pending_status = success_status;
            return Ok(ch.partial_response(n));
        }
        self.complete_command(data, success_status, authenticated_status, rsp)
    }

    fn complete_command(
        &mut self,
        data: Vec<u8>,
        success_status: u16,
        authenticated_status: bool,
        rsp: &mut impl CardBackend,
    ) -> Result<(Vec<u8>, u16)> {
        self.dispatch_scp81(rsp)?;
        self.dispatch_cat_tp_sdu(rsp)?;
        self.schedule_outgoing_receipt(rsp)?;
        self.schedule_toolkit_commands();
        let sw = if !authenticated_status
            && success_status == 0x9000
            && self.proactive_pending()
            && !self.port.fetched
        {
            0x9100 | u16::from(self.proactive_length() as u8)
        } else {
            success_status
        };
        Ok((data, sw))
    }

    // ETSI TS 102 221 §§11.1.17, 11.1.19. Until the terminal negotiates extended
    // channels the card must allocate only channels one through three.
    fn terminal_capability(&mut self, c: &Command) -> Result<Vec<u8>> {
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
