//! APDU dispatch, logical channel selection and response delivery.
mod continuation;
pub(super) mod eap;
mod execute;
mod response;
mod routing;
mod terminal;

pub(super) use continuation::Continuation;

use crate::{
    envelope, security_domain, suspension, wire, ApduTransport, Card, CardBackend, Channel,
    Command, PlatformDomain, Result, Sw, Unsupported,
};
use alloc::vec::Vec;

/// Inner commands have different response framing and endpoint checks.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Origin {
    Contact,
    Envelope,
    Gba,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Selection {
    None,
    Unregistered,
    Registered,
    Management,
    Applet(usize),
}

impl Selection {
    fn registered(self) -> bool {
        matches!(self, Self::Registered | Self::Management | Self::Applet(_))
    }
}

#[derive(PartialEq, Eq)]
enum Cat {
    None,
    Exchange,
    Poll,
}

#[derive(PartialEq, Eq)]
enum Gsm {
    None,
    Native,
    Applet,
}

struct Route<'a> {
    command: Command<'a>,
    channel: usize,
    origin: Origin,
    selection: Selection,
    cat: Cat,
    applet_cla: bool,
    protected: bool,
    gsm: Gsm,
}

impl Route<'_> {
    fn proprietary(&self) -> bool {
        self.command.cla & 0x80 != 0
    }

    fn gsm_t0(&self, transport: ApduTransport) -> bool {
        self.gsm != Gsm::None && transport == ApduTransport::T0
    }

    fn t0_tpdu(&self, transport: ApduTransport) -> bool {
        transport == ApduTransport::T0
            && self.gsm == Gsm::None
            && (self.origin == Origin::Envelope || !self.command.extended)
            && self.origin != Origin::Gba
    }
}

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
        self.encode_response(raw, response)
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
                return Ok((reply.data, continuation::available(n)));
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
                    ch.response.buffered_for(c.cla) && self.gsm_selected())))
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
                        .filter(|ch| ch.response.matches(c))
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
            let retrieving = c.is_some_and(|c| ch.response.matches(c));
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
                    .is_some_and(|ch| ch.response.buffered_len() != 0);
            if !status && !status_response {
                return Err(Sw(0x6900));
            }
        }
        self.start_session_for(&c)?;
        if self.transport == ApduTransport::T0 {
            if let Some(channel) = envelope::channel(&c) {
                if let Some(ch) = self.extended_applet_channel(channel) {
                    ch.response.clear_buffer();
                    let mut envelope = previous
                        .filter(|e| e.channel == channel)
                        .unwrap_or_else(|| envelope::Envelope::new(channel));
                    if !envelope.append(&c)? {
                        self.port.envelope = Some(envelope);
                        return Ok((Vec::new(), 0x9000));
                    }
                    let inner = Command::parse(&envelope.bytes)?;
                    return self.dispatch_command(inner, &envelope.bytes, rsp, Origin::Envelope);
                }
            }
        }
        self.dispatch_command(c, raw, rsp, Origin::Contact)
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
        origin: Origin,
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
            result => return self.route_command(c, raw, rsp, origin, result.err()),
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
            match self.route_command(select, raw, rsp, origin, None) {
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
        origin: Origin,
        selection_error: Option<Sw>,
    ) -> Result<(Vec<u8>, u16)> {
        let route = self.resolve_route(c, origin, selection_error)?;
        self.check_endpoint(&route, rsp)?;
        let channel = self.port.channels[route.channel]
            .as_mut()
            .ok_or(Sw(0x6881))?;
        channel.check_class(&route, self.transport)?;
        if channel.handles_get_response(&route, self.transport) {
            return self.get_response(&route, rsp);
        }
        channel.prepare_command(&route)?;
        // Even a failed registry lookup interrupts the preceding APDU exchange.
        if let Some(error) = selection_error {
            return Err(error);
        }
        let reply = self.execute_command(&route, raw, rsp)?;
        self.deliver_reply(&route, reply, rsp)
    }
}
