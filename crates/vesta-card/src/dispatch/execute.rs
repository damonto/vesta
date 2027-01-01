//! Execute a routed command. Handlers return a complete logical reply. The
//! transport layer decides which bytes to deliver in the current exchange.
use super::{eap, response::Reply, Cat, Gsm, Route, Selection};
use crate::wire::{put, tlv};
use crate::{
    naa, native_sim, pin, ApduTransport, Card, CardBackend, Channel, Command, PlatformDomain,
    Result, Sw, ARA_M_AID,
};
use alloc::{vec, vec::Vec};
use vesta_profile::{Applet, AppletSession};

impl Card {
    pub(super) fn execute_command(
        &mut self,
        route: &Route,
        raw: &[u8],
        rsp: &mut impl CardBackend,
    ) -> Result<Reply> {
        let c = &route.command;
        let i = route.channel;
        let ch = self.port.channels[i].as_mut().ok_or(Sw(0x6881))?;
        let proprietary = route.proprietary();
        let enabled = self.profiles.active(self.port.number);
        let selected = ch.applet;
        let applet_sa_command = selected.is_some()
            && !route.applet_cla
            && !proprietary
            && matches!(c.ins, 0x73 | 0x75)
            && (ch.secure_transfer.in_progress()
                || ch.gba_connections.occupied()
                || rsp
                    .gba_endpoints(enabled.ok_or(Sw::CONDITIONS)?)?
                    .contains(&ch.aid));
        let select_mf = !route.applet_cla
            && !proprietary
            && c.ins == 0xa4
            && c.p1 == 0
            && (c.data == [0x3f, 0] || c.data.is_empty());

        if route.gsm == Gsm::Native && route.cat != Cat::Exchange {
            let data = self
                .native_sim_command(c, rsp)
                .map_err(native_sim::status)?;
            return Ok(Reply::native(data, 0x9000));
        }
        if route.cat == Cat::Poll {
            self.notify_toolkit_event(vesta_profile::ToolkitEvent::StatusCommand)?;
            return Ok(Reply::native(Vec::new(), 0x9000));
        }
        if let Selection::Applet(index) = route.selection {
            return self.select_routed_applet(route, index, raw, rsp);
        }
        if let Some(index) = selected.filter(|_| {
            !applet_sa_command
                && route.cat != Cat::Exchange
                && !route.selection.registered()
                && !select_mf
                && (proprietary || c.ins != 0x70)
        }) {
            if core::mem::take(&mut ch.first_gsm_command) {
                self.notify_toolkit_event(vesta_profile::ToolkitEvent::FirstCommandAfterGsmSelect)?;
            }

            let other_channels = self.other_applet_channels(i);
            let t0_tpdu = route.t0_tpdu(self.transport);
            let reply = self.with_applet_security(i, &other_channels, rsp, |apps, session| {
                apps[index]
                    .process_with_transport(raw, false, AppletSession { t0_tpdu, ..session })
                    .map_err(Sw)
            })?;

            return Ok(Reply::applet(reply));
        }
        self.execute_native(route, rsp)
    }

    fn select_routed_applet(
        &mut self,
        route: &Route,
        index: usize,
        raw: &[u8],
        rsp: &mut impl CardBackend,
    ) -> Result<Reply> {
        let c = &route.command;
        let i = route.channel;
        let ch = self.port.channels[i].as_ref().ok_or(Sw(0x6881))?;
        let selected = ch.applet;
        let previous = ch.aid.clone();
        let other_channels = self.other_applet_channels(i);
        let t0_tpdu = route.t0_tpdu(self.transport);
        let (selectable, locked) = self.with_applets(&other_channels, |apps, session| {
            let app = &apps[index];
            Ok((app.selectable_on(session), app.is_locked()))
        })?;
        if !selectable {
            if selected == Some(index) && locked {
                self.deselect_applet(selected, i, i);
                self.port.channels.set(i, Channel::default());
                self.release_application(&previous);
            }
            return Err(Sw::CONDITIONS);
        }
        self.port.channels.set(i, Channel::default());
        let reply = self.with_applet_security(i, &other_channels, rsp, |apps, session| {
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
                applet: Some(index),
                first_gsm_command: vesta_profile::is_gsm_application(c.data),
                aid: c.data.into(),
                ..Default::default()
            },
        );
        self.release_application(&previous);
        Ok(Reply::applet(reply))
    }

    fn execute_native(&mut self, route: &Route, rsp: &mut impl CardBackend) -> Result<Reply> {
        let c = &route.command;
        let i = route.channel;
        let ch = self.port.channels[i].as_mut().ok_or(Sw(0x6881))?;
        let selected = ch.applet;
        let proprietary = route.proprietary();
        let cat_exchange = route.cat == Cat::Exchange;
        let enabled = self.profiles.active(self.port.number);
        let mut success_status = 0x9000;
        let eap = if !proprietary && matches!(c.ins, 0x88 | 0x89) && selected.is_none() {
            enabled
                .map(|p| eap::selected(&p.image, ch))
                .transpose()?
                .flatten()
        } else {
            None
        };

        let data = match (proprietary, c.ins) {
            (true, 0x50 | 0x82 | 0xe2) if ch.ara.is_some() => {
                let (data, sw) = self.ara_manage(i, c, rsp)?;
                success_status = sw;
                data
            }
            // ETSI TS 102 221 §7.4.2.1 requires a pending FETCH on
            // the basic channel even when a domain also handles INS 12.
            (_, 0xca)
            | (false, 0xcb)
            | (
                true,
                0x12 | 0x2a | 0x50 | 0x78 | 0x7a | 0x82 | 0xd8 | 0xe2 | 0xe4 | 0xe6 | 0xe8 | 0xf0
                | 0xf2,
            ) if ch.domain.is_some() && !cat_exchange => {
                let (data, sw, authenticated) = self.manage_domain(i, c, route.protected, rsp)?;
                return Ok(Reply::with_authentication(data, sw, authenticated));
            }
            (true, 0xca) if ch.platform == Some(PlatformDomain::Ecasd) => {
                if !c.data.is_empty() || c.le.is_none() {
                    return Err(Sw::LENGTH);
                }
                if (c.p1, c.p2) != (0, 0x5a) {
                    return Err(Sw::UNKNOWN);
                }
                let eid = tlv(0x5a, &self.eid);
                if self.transport == ApduTransport::T0 && c.le.is_some_and(|le| le != eid.len()) {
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
                self.ara_get(i, c)?
            }
            (false, ins) if pin::is_instruction(ins) => self.pin_command(i, c)?,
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
                if !crate::pairing::permits(&profile.image, &ch.aid, &self.port.pairing_identities)
                {
                    return Err(Sw::CONDITIONS);
                }
                naa::verified_adf(profile, ch, self.profiles.active_pins(self.port.number))?;
                ch.auth_blocks = Default::default();
                let (data, sw) = eap.ok_or(Sw::CONDITIONS)?.authenticate(
                    c,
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
                self.csim_cave(i, c, rsp)?
            }
            (true, 0x82 | 0x8a | 0x8e) if ch.aid.starts_with(naa::CSIM) => {
                self.csim_cave(i, c, rsp)?
            }
            (true, 0x58) if ch.aid.starts_with(naa::CSIM) => self.csim_bcmcs(i, c, rsp)?,
            (false, 0x88) | (true, 0x5c | 0x5e) if ch.aid.starts_with(naa::CSIM) => {
                self.csim_aka_command(i, c, rsp)?
            }
            (true, 0x78) | (false, 0x88 | 0x89) => {
                let (data, sw) = self.naa_authentication(i, c, rsp)?;
                success_status = sw;
                data
            }
            (true, 0x80) if ch.aid.starts_with(naa::CSIM) => self.csim_ip_command(i, c, rsp)?,
            (true, 0x4a | 0x4c | 0x50 | 0x54 | 0x56 | 0xcc | 0xce)
                if ch.aid.starts_with(naa::CSIM) =>
            {
                self.csim_programming_command(i, c, rsp)?
            }
            (true, 0xee) if ch.aid.starts_with(naa::CSIM) => self.csim_otapa(i, c, rsp)?,
            (true, 0xde) => self.store_equipment_id(i, c)?,
            (false, 0x73)
                if ch.platform.is_none() && ch.ara.is_none() && matches!(c.p1 & 15, 1..=4) =>
            {
                let profile = enabled.ok_or(Sw::CONDITIONS)?;
                if i == 0 || ch.aid.is_empty() {
                    return Err(Sw::CONDITIONS);
                }
                let (data, sw) = ch.secure_transfer.exchange(c, self.transport, |request| {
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
                let (data, sw) = ch.secure_transfer.discover(c, self.transport, || {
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
                let (data, sw) = self.transact_gba(i, c, rsp)?;
                success_status = sw;
                data
            }
            (false, 0x70) => self.manage(i, c)?,
            (true, 0x32) | (false, 0xa2) => self.record_operation(i, c)?,
            (false, 0x04 | 0x44) => self.activate_file(i, c)?,
            (false, 0xe0 | 0xe4) | (true, 0xd4) => self.administer_file(i, c)?,
            (false, 0xe6 | 0xe8 | 0xfe) => self.terminate_file_or_card(i, c)?,
            (false, 0xa4) => {
                let previous = ch.aid.clone();
                let (reply, sw) = self.select(i, c)?;
                self.deselect_applet(selected, i, i);
                self.release_application(&previous);

                return Ok(if route.selection == Selection::Management {
                    Reply::native(reply, sw)
                } else {
                    Reply::file(reply, sw)
                });
            }
            (true, 0xcb | 0xdb) => {
                let (data, mut sw) = self.object_command(i, c)?;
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
                let result = self.status(i, c)?;
                if !self.port.terminated {
                    self.notify_toolkit_event(vesta_profile::ToolkitEvent::StatusCommand)?;
                }

                return Ok(Reply::file(result, 0x9000));
            }
            (false, 0xb0 | 0xb2 | 0xd6 | 0xdc) => {
                let data = self.file_command(i, c, rsp)?;
                if c.ins == 0xb0 && c.le.is_some_and(|le| le > data.len()) {
                    success_status = 0x6282;
                }
                data
            }
            (true, 0xe2) => self.store(i, c, rsp)?,
            (true, 0xaa) => self.terminal_capability(c)?,
            (true, 0x10 | 0x12 | 0x14 | 0xc2) if c.cla == 0x80 || route.gsm != Gsm::None => {
                if route.gsm == Gsm::Applet && core::mem::take(&mut ch.first_gsm_command) {
                    self.notify_toolkit_event(
                        vesta_profile::ToolkitEvent::FirstCommandAfterGsmSelect,
                    )?;
                }
                self.cat_command(c, rsp, &mut success_status)
                    .map_err(|sw| {
                        if route.gsm == Gsm::Native {
                            native_sim::toolkit_status(sw)
                        } else {
                            sw
                        }
                    })?
            }
            _ => return Err(Sw(0x6d00)),
        };
        Ok(Reply::native(data, success_status))
    }

    fn csim_ip_command(
        &mut self,
        i: usize,
        c: &Command,
        rsp: &mut impl CardBackend,
    ) -> Result<Vec<u8>> {
        let ch = self.port.channels[i].as_mut().ok_or(Sw(0x6881))?;
        let enabled = self.profiles.active(self.port.number);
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
        Ok(if service == 15 {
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
        })
    }
}
