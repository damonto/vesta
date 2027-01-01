//! Per-channel GET RESPONSE state and Java Card T=0 continuations.
use super::response::Reply;
use super::{Gsm, Origin, Route};
use crate::{wire, ApduTransport, Card, CardBackend, Command, Result, Sw, Unsupported};
use alloc::{collections::VecDeque, vec::Vec};

/// The most recent response CLA stays available for a CCID echo and for the
/// native SIM check, including after a response has been lost.
#[derive(Default)]
pub(crate) struct Continuation {
    cla: u8,
    state: ResponseState,
}

#[derive(Default)]
enum ResponseState {
    #[default]
    Idle,
    Buffered(Buffer),
    AwaitingApplet {
        remaining: usize,
        // After 6Cxx only the same GET RESPONSE with corrected Le can resume.
        reissue: Option<u8>,
    },
    StatusOnly(u16),
    Lost,
}

struct Buffer {
    bytes: VecDeque<u8>,
    status: u16,
    authenticated: bool,
}

pub(super) fn available(remaining: usize) -> u16 {
    0x6100 | u16::from(remaining.min(256) as u8)
}

impl Buffer {
    // Leave the unread suffix in its original allocation.
    fn prefix(&mut self, length: usize) -> (Vec<u8>, u16) {
        let data = self.bytes.drain(..length).collect();
        (data, available(self.bytes.len()))
    }
}

impl Continuation {
    pub(crate) fn pending(&self) -> bool {
        !matches!(self.state, ResponseState::Idle | ResponseState::Lost)
    }

    pub(crate) fn awaiting_applet(&self) -> bool {
        matches!(self.state, ResponseState::AwaitingApplet { .. })
    }

    pub(crate) fn lost(&self) -> bool {
        matches!(self.state, ResponseState::Lost)
    }

    pub(crate) fn mark_lost(&mut self) {
        self.state = ResponseState::Lost;
    }

    pub(crate) fn clear_status(&mut self) {
        if matches!(self.state, ResponseState::StatusOnly(_)) {
            self.state = ResponseState::Idle;
        }
    }

    pub(crate) fn clear_buffer(&mut self) {
        if matches!(self.state, ResponseState::Buffered(_)) {
            self.state = ResponseState::Idle;
        }
    }

    pub(crate) fn buffered_len(&self) -> usize {
        match &self.state {
            ResponseState::Buffered(buffer) => buffer.bytes.len(),
            _ => 0,
        }
    }

    pub(super) fn buffered_for(&self, cla: u8) -> bool {
        self.cla == cla && self.buffered_len() != 0
    }

    // Some ES10 clients retain the STORE DATA CLA for GET RESPONSE.
    pub(super) fn accepts_proprietary_get(&self) -> bool {
        matches!(
            self.state,
            ResponseState::Buffered(_) | ResponseState::StatusOnly(_) | ResponseState::Lost
        )
    }

    /// CCID may echo the original CLA when fetching the result of a T=0 TPDU.
    pub(crate) fn matches(&self, c: &Command) -> bool {
        self.pending() && c.is_get_response() && (c.channel().is_ok() || self.cla == c.cla)
    }

    pub(super) fn wait_for_applet(&mut self, cla: u8, remaining: usize) {
        self.cla = cla;
        self.state = ResponseState::AwaitingApplet {
            remaining,
            reissue: None,
        };
    }

    pub(crate) fn buffer(&mut self, cla: u8, data: Vec<u8>) {
        self.cla = cla;
        self.state = ResponseState::Buffered(Buffer {
            bytes: data.into(),
            status: 0x9000,
            authenticated: false,
        });
    }

    /// Start a chained response. A case-4 warning can precede the first byte.
    pub(super) fn start(
        &mut self,
        c: &Command,
        data: Vec<u8>,
        status: u16,
        authenticated: bool,
        length: usize,
        warn_now: bool,
    ) -> (Vec<u8>, u16) {
        if c.ins != 0xc0 {
            self.cla = c.cla;
        }
        let mut buffer = Buffer {
            bytes: data.into(),
            status: if warn_now { 0x9000 } else { status },
            authenticated,
        };
        let first = if warn_now {
            (Vec::new(), status)
        } else {
            buffer.prefix(length)
        };
        self.state = ResponseState::Buffered(buffer);
        first
    }
}

impl Card {
    // TS 102 221 §7.3.1.1.4: a case 4 terminal collects optional data after
    // warnings and application errors. Its input TPDU is identical to case 3.
    pub(super) fn remember_empty_t0_response(&mut self, raw: &[u8], sw: u16) {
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

        if let Some(ch) = self.port.channels[wire::encoded_channel(*cla)].as_mut() {
            if !ch.response.pending() {
                ch.response = Continuation {
                    cla: *cla,
                    state: ResponseState::StatusOnly(sw),
                };
            }
        }
    }

    /// Whether the current LSE is expecting a GET RESPONSE on channel zero.
    pub fn basic_t0_response_pending(&self) -> bool {
        self.transport == ApduTransport::T0
            && self.port.channels[0]
                .as_ref()
                .is_some_and(|ch| ch.response.pending())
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

    pub(super) fn resume_applet_send(
        &mut self,
        next: Option<&Command<'_>>,
        rsp: &mut impl CardBackend,
    ) -> Result<Option<vesta_profile::AppletResponse>> {
        let Some((channel, slot, ch)) =
            self.port
                .channels
                .iter_mut()
                .enumerate()
                .find_map(|(i, ch)| {
                    let ch = ch.as_mut()?;
                    let slot = ch.applet?;
                    ch.response.awaiting_applet().then_some((i, slot, ch))
                })
        else {
            return Ok(None);
        };
        let retrieving = next.filter(|c| {
            wire::encoded_channel(c.cla) == channel && !c.extended && ch.response.matches(c)
        });
        let ResponseState::AwaitingApplet { remaining, reissue } = &mut ch.response.state else {
            return Err(Sw::CONDITIONS);
        };
        let limit = (*remaining).min(256);
        let le = retrieving
            .filter(|c| reissue.is_none_or(|cla| c.cla == cla && c.le == Some(limit)))
            .and_then(|c| c.le);
        if le.is_some_and(|n| n > limit) {
            *reissue = retrieving.map(|c| c.cla);
            return Err(Sw::correct_length(limit));
        }
        let reissue = reissue.is_some();
        ch.response.state = ResponseState::Idle;
        let channels = self.other_applet_channels(channel);
        let reply = self.with_applet_security(channel, &channels, rsp, |apps, session| {
            let event = match le {
                Some(le) => vesta_profile::T0ContinuationEvent::GetResponse(le),
                None if reissue => vesta_profile::T0ContinuationEvent::MissingReissue,
                None => vesta_profile::T0ContinuationEvent::MissingGetResponse,
            };
            apps[slot].resume_t0(event, session).map_err(Sw)
        });
        if le.is_none() {
            if let Some(ch) = self.port.channels[channel].as_mut() {
                ch.response.mark_lost();
            }
            return Ok(None);
        }
        let reply = reply?;
        let ch = self.port.channels[channel].as_mut().ok_or(Sw::CONDITIONS)?;

        if let Some(n) = reply.t0_remaining {
            ch.response.wait_for_applet(ch.response.cla, n);
        }
        Ok(Some(reply))
    }

    pub(super) fn discard_interleaved_responses(&mut self, continuation: Option<usize>) {
        for (i, slot) in self.port.channels.iter_mut().enumerate() {
            if let Some(ch) = slot {
                if continuation != Some(i) && ch.response.pending() {
                    ch.response.mark_lost();
                    ch.finish_eap_response();
                }
            }
        }
    }

    pub(super) fn get_response(
        &mut self,
        route: &Route,
        rsp: &mut impl CardBackend,
    ) -> Result<(Vec<u8>, u16)> {
        let c = &route.command;
        let gsm_t0 = route.gsm_t0(self.transport);
        let ch = self.port.channels[route.channel]
            .as_mut()
            .ok_or(Sw::CONDITIONS)?;
        if c.p1 != 0 || c.p2 != 0 {
            return Err(if gsm_t0 { Sw(0x6b00) } else { Sw::PARAM });
        }
        let length_error = if gsm_t0 { Sw::LENGTH } else { Sw::PARAM };
        if !c.data.is_empty() || gsm_t0 && c.extended {
            return Err(length_error);
        }
        let le = c.le.ok_or(length_error)?;
        if route.gsm == Gsm::Native && ch.response.cla != c.cla {
            return Err(Sw(0x6f00));
        }

        let buffer = match &mut ch.response.state {
            ResponseState::StatusOnly(status) => {
                let mut status = *status;
                ch.response.state = ResponseState::Idle;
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
            ResponseState::Buffered(buffer) => buffer,
            ResponseState::Lost => {
                ch.response.state = ResponseState::Idle;
                return Err(Sw(0x6f00));
            }
            _ => {
                // TS 102 221 §12.1.1 applies even if the preceding command
                // offered no data, e.g. STATUS with P2=0C.
                if gsm_t0 || route.t0_tpdu(self.transport) && ch.is_file_channel() {
                    return Err(Sw(0x6f00));
                }
                return Err(Sw::CONDITIONS);
            }
        };
        // A corrected T=0 GET RESPONSE retrieves the same pending bytes.
        if self.transport == ApduTransport::T0
            && ch.response.cla == 0xa0
            && (route.gsm == Gsm::Native || vesta_profile::is_gsm_application(&ch.aid))
        {
            // TS 51.011 §9.1: one GET RESPONSE may request less than advertised.
            if le > buffer.bytes.len() {
                return Err(Sw::LENGTH);
            }
            buffer.bytes.truncate(le);
        }
        if self.transport == ApduTransport::T0 && le > buffer.bytes.len() {
            return Err(Sw::correct_length(buffer.bytes.len()));
        }
        let length = if route.origin == Origin::Envelope {
            0
        } else {
            le.min(256)
        };
        if length < buffer.bytes.len() {
            return Ok(buffer.prefix(length));
        }

        let reply = Reply::with_authentication(
            Vec::from(core::mem::take(&mut buffer.bytes)),
            buffer.status,
            buffer.authenticated,
        );
        ch.response.state = ResponseState::Idle;
        ch.finish_eap_response();
        self.deliver_reply(route, reply, rsp)
    }
}
