//! Resolve channel and selection before checking secure messaging and routing.
use super::{Cat, Gsm, Origin, Route, Selection};
use crate::{
    platform_aid, security_domain, wire, ApduTransport, Card, CardBackend, Channel, Command,
    Result, Sw,
};

impl Card {
    pub(super) fn resolve_route<'a>(
        &mut self,
        c: Command<'a>,
        origin: Origin,
        selection_error: Option<Sw>,
    ) -> Result<Route<'a>> {
        log::trace!(
            "route APDU port={} channel={} CLA={:02X} INS={:02X} P1={:02X} P2={:02X} Lc={} Le={:?} extended={} origin={origin:?}",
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

        let cat = if cat_exchange {
            Cat::Exchange
        } else if cat_poll {
            Cat::Poll
        } else {
            Cat::None
        };
        let selection = if !proprietary && !applet_cla && c.ins == 0xa4 && c.p1 == 4 {
            self.resolve_selection(i, &c, selection_error)
        } else {
            Selection::None
        };
        Ok(Route {
            command: c,
            channel: i,
            origin,
            applet_cla,
            protected,
            gsm: if native_sim {
                Gsm::Native
            } else if gsm_application {
                Gsm::Applet
            } else {
                Gsm::None
            },
            selection,
            cat,
        })
    }

    fn resolve_selection(
        &mut self,
        i: usize,
        c: &Command,
        selection_error: Option<Sw>,
    ) -> Selection {
        let enabled = self.profiles.active(self.port.number);
        // JCRE 4.6.2 accepts both exact-name P2 variants and all FCI options.
        let target = if selection_error.is_none()
            && c.p2 & !0x1c == 0
            && self.card_ara_for(c.data).is_none()
        {
            enabled.and_then(|p| p.image.applets.iter().position(|a| a.aid() == c.data))
        } else {
            None
        };
        if let Some(index) = target {
            if i < 4 || self.port.extended_channels {
                self.port.channels[i].get_or_insert_default();
            }
            Selection::Applet(index)
        } else if platform_aid(c.data) || self.domain(c.data).is_some() || self.ara_aid(c.data) {
            Selection::Management
        } else if !c.data.is_empty()
            && enabled.is_some_and(|p| {
                p.image
                    .application_aids()
                    .any(|aid| aid.starts_with(c.data))
            })
        {
            Selection::Registered
        } else {
            Selection::Unregistered
        }
    }

    pub(super) fn check_endpoint(
        &mut self,
        route: &Route,
        rsp: &mut impl CardBackend,
    ) -> Result<()> {
        let c = &route.command;
        // TS 102 484 §5.3: an established application endpoint only accepts
        // application data inside its secure channel. Channel management and
        // selection of a different application remain available to the terminal.
        if route.origin == Origin::Gba
            || route.cat == Cat::Exchange
            || c.channel().is_ok()
                && !route.proprietary()
                && matches!(c.ins, 0x70 | 0x73 | 0x75 | 0xc0)
            || !self
                .port
                .channels
                .iter()
                .flatten()
                .any(|ch| ch.gba_connections.occupied())
        {
            return Ok(());
        }
        let (Some(profile), Some(current)) = (
            self.profiles.active(self.port.number),
            self.port.channels[route.channel].as_ref(),
        ) else {
            return Ok(());
        };
        let switching_application = route.selection != Selection::None
            && !current.aid.starts_with(c.data)
            && (current.applet.is_none() || route.selection.registered());
        if !current.aid.is_empty() && !switching_application {
            let aid = current.aid.clone();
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
        Ok(())
    }
}

impl Channel {
    pub(super) fn check_class(&mut self, route: &Route, transport: ApduTransport) -> Result<()> {
        let c = &route.command;
        let i = route.channel;
        log::trace!(
            "selected channel={i} AID={:02X?} FID={:04X?} directory={:02X?} applet={:?} platform={:?} security_domain={} ARA={} pending_response_bytes={}",
            self.aid, self.fid, self.directory, self.applet, self.platform, self.domain.is_some(), self.ara.is_some(), self.response.buffered_len(),
        );
        // CCID can echo the preceding applet CLA when it fetches T=0 data.
        let fetching_t0_reply = transport == ApduTransport::T0 && self.response.matches(c);
        let fetching_native_reply =
            fetching_t0_reply && (self.domain.is_some() || self.ara.is_some());
        if route.protected
            && !fetching_native_reply
            && !route.applet_cla
            && !(self.ara.is_some() && matches!(c.ins, 0x82 | 0xe2)
                || self.domain.is_some()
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
            if let Some(domain) = &mut self.domain {
                domain.interrupt_command();
            }
            return Err(Sw::CLASS);
        }

        Ok(())
    }

    /// Applets can implement GET RESPONSE or have their own secure channel continuation.
    pub(super) fn handles_get_response(&self, route: &Route, transport: ApduTransport) -> bool {
        let c = &route.command;
        if c.ins != 0xc0 {
            return false;
        }
        let fetching_t0_reply = transport == ApduTransport::T0 && self.response.matches(c);
        let gsm_t0 = route.gsm_t0(transport);
        let applet_get_response = self.applet.is_some()
            && self
                .applet_scp
                .get(&self.aid)
                .is_some_and(security_domain::applet::State::has_pending_response);

        ((!route.applet_cla && !applet_get_response) || fetching_t0_reply || gsm_t0)
            && (!route.proprietary()
                || gsm_t0
                || self.platform.is_some()
                || self.response.accepts_proprietary_get())
    }

    pub(super) fn prepare_command(&mut self, route: &Route) -> Result<()> {
        let c = &route.command;
        let proprietary = route.proprietary();
        self.response.clear_buffer();
        self.finish_eap_response();
        if c.ins != 0xe2 {
            self.reset_store_blocks();
        }
        if let Some(ara) = &mut self.ara {
            if !route.protected && c.ins != 0x50 {
                if proprietary && matches!(c.ins, 0xca | 0xe2 | 0x82) {
                    ara.check_clear_command()?;
                }
                self.segment.clear();
                self.next_block = 0;
            }
            if (proprietary, c.ins) != (true, 0xca) {
                ara.interrupted();
                match (proprietary, c.ins) {
                    (true, 0x50 | 0x82 | 0xe2) if ara.card_wide => return Err(Sw(0x6d00)),
                    _ if route.cat == Cat::Poll => (),
                    (false, 0x70 | 0xa4) => (),
                    (true, 0xaa | 0x10 | 0x12 | 0x14 | 0xc2) if route.channel == 0 => (),
                    (true, 0x50) | (true, 0x82 | 0xe2) if route.protected || c.ins == 0x50 => (),
                    (true, 0xe2) => return Err(Sw(0x6982)),
                    _ => return Err(Sw(0x6d00)),
                }
            }
        }

        Ok(())
    }
}
