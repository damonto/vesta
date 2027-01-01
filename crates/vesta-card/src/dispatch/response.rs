//! Encode the first segment for the contact protocol. Only completion runs
//! deferred card services and offers the terminal a pending FETCH.
use super::{continuation, Gsm, Origin, Route};
use crate::{security_domain, wire, ApduTransport, Card, CardBackend, Result, Sw};
use alloc::vec::Vec;
use vesta_profile::AppletResponse;

pub(super) struct Reply {
    data: Vec<u8>,
    status: u16,
    kind: Kind,
}

enum Kind {
    Native,
    Authenticated,
    File,
    Applet {
        no_chaining: bool,
        remaining: Option<usize>,
    },
}

impl Reply {
    pub(super) fn native(data: Vec<u8>, status: u16) -> Self {
        Self {
            data,
            status,
            kind: Kind::Native,
        }
    }

    pub(super) fn with_authentication(data: Vec<u8>, status: u16, authenticated: bool) -> Self {
        Self {
            data,
            status,
            kind: if authenticated {
                Kind::Authenticated
            } else {
                Kind::Native
            },
        }
    }

    pub(super) fn file(data: Vec<u8>, status: u16) -> Self {
        Self {
            data,
            status,
            kind: Kind::File,
        }
    }

    pub(super) fn applet(reply: AppletResponse) -> Self {
        Self {
            data: reply.data,
            status: reply.completion.err().unwrap_or(0x9000),
            kind: Kind::Applet {
                no_chaining: reply.no_chaining,
                remaining: reply.t0_remaining,
            },
        }
    }

    fn prepare_first_segment(&mut self, route: &Route, transport: ApduTransport) -> usize {
        let c = &route.command;
        if route.origin == Origin::Envelope {
            // The last ENVELOPE is a case 3 TPDU. Use GET RESPONSE for output.
            return 0;
        }
        match (&self.kind, transport) {
            (Kind::File, ApduTransport::T1 { .. }) => {
                // TS 102 221 §7.3.2: return the requested FCP or DF name in this R-APDU.
                self.data.truncate(c.le.unwrap_or(0));
                self.data.len()
            }
            (
                Kind::Applet {
                    no_chaining: true, ..
                },
                ApduTransport::T1 { .. },
            ) => self.data.len(),
            (
                Kind::Applet {
                    no_chaining: true, ..
                },
                ApduTransport::T0,
            ) => {
                let ne = c.le.unwrap_or(256);
                if !c.data.is_empty() || self.data.len() < ne {
                    0
                } else {
                    ne
                }
            }
            (Kind::Applet { .. }, ApduTransport::T1 { .. }) => c.le.unwrap_or(0),
            _ if matches!(c.ins, 0xb0 | 0xb2) && !route.proprietary() => c.le.unwrap_or(256),
            _ => c.le.unwrap_or(0).min(256),
        }
    }
}

impl Card {
    pub(super) fn encode_response(
        &mut self,
        raw: &[u8],
        response: Result<(Vec<u8>, u16)>,
    ) -> Vec<u8> {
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

    pub(super) fn deliver_reply(
        &mut self,
        route: &Route,
        mut reply: Reply,
        rsp: &mut impl CardBackend,
    ) -> Result<(Vec<u8>, u16)> {
        let i = route.channel;
        let c = &route.command;
        let success_status = reply.status;
        if route.origin == Origin::Gba {
            return Ok((reply.data, success_status));
        }
        // TS 43.019 §6.2: a classic STATUS also triggers registered applets.
        // GET RESPONSE only retrieves the saved FCI and must not trigger it again.
        if route.gsm != Gsm::None
            && (c.ins, c.p1, c.p2) == (0xf2, 0, 0)
            && c.data.is_empty()
            && c.le.is_some()
            && success_status == 0x9000
        {
            self.notify_toolkit_event(vesta_profile::ToolkitEvent::StatusCommand)?;
        }

        let gsm_t0 = route.gsm_t0(self.transport);
        let data = &mut reply.data;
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
                ch.response.buffer(c.cla, reply.data);
                return Ok((Vec::new(), status));
            }
            // Case 2a transfers exactly P3 bytes in this TPDU.
            let le = c.le.ok_or(Sw::LENGTH)?;
            if le > data.len() {
                return Err(Sw::LENGTH);
            }
            data.truncate(le);
        }

        if let Kind::Applet {
            remaining: Some(n), ..
        } = reply.kind
        {
            let ch = self.port.channels[i].as_mut().ok_or(Sw::CONDITIONS)?;
            ch.response.wait_for_applet(c.cla, n);
            return Ok((reply.data, continuation::available(n)));
        }
        let n = reply.prepare_first_segment(route, self.transport);
        let authenticated = matches!(reply.kind, Kind::Authenticated);
        if reply.data.len() > n {
            let ch = self.port.channels[i].as_mut().ok_or(Sw::CONDITIONS)?;
            // TS 102 221 Annex C.1.7: signal the original command's
            // warning now. The following GET RESPONSE has its own status.
            let warn_now = self.transport == ApduTransport::T0
                && n == 0
                && !c.data.is_empty()
                && matches!(success_status, 0x6200..=0x63ff | 0x9001..=0x9fff);
            return Ok(ch.response.start(
                c,
                reply.data,
                success_status,
                authenticated,
                n,
                warn_now,
            ));
        }
        self.complete_command(reply.data, success_status, authenticated, rsp)
    }

    pub(super) fn complete_command(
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
}
