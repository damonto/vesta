//! TS 102 226 §8 RAM commands. The GP cursor and T=0 response
//! are local to the authenticated script and never alias a terminal channel.
use super::{
    chain::{AfterReceipt, RamContext},
    expanded, Card, Command, Result, Sw, Vec,
};
use super::{OtaOrigin, ReceiptBearer, ReceiptSource};
use crate::security_domain::http::InnerChannel;
use crate::security_domain::{domain_data, registry_status, DomainChannel, RegistryScope};

pub(super) struct Script<'a> {
    pub(super) card: &'a mut Card,
    backend: &'a mut dyn crate::CardBackend,
    index: usize,
    origin: OtaOrigin,
    http_target: Option<&'a [u8]>,
    inner: Option<&'a mut InnerChannel>,
    security_error: bool,
    state: DomainChannel,
    compact: bool,
    previous: Option<RamContext>,
    keep_chain: bool,
    after_receipt: Option<alloc::boxed::Box<AfterReceipt>>,
}

fn ram_domain(profile: &super::CardProfile, tar: [u8; 3]) -> Result<super::SecurityDomain<'_>> {
    // A preceding command may have locked this domain or an ancestor.
    let target = profile.ota_target(tar)?;
    if !matches!(
        target.application,
        super::OtaApplication::ApplicationManagement
    ) {
        return Err(Sw::CONDITIONS);
    }
    Ok(target.domain)
}

fn script_domain<'a>(
    profile: &'a super::CardProfile,
    origin: OtaOrigin,
    target: Option<&[u8]>,
) -> Result<super::SecurityDomain<'a>> {
    let bearer = ram_domain(profile, origin.tar)?;
    match target {
        None => Ok(bearer),
        Some(aid) => profile.remote_owner(Some(aid)),
    }
}

fn authorized_domain<'a>(
    profile: &'a super::CardProfile,
    origin: OtaOrigin,
    target: Option<&[u8]>,
    expected_owner: Option<&[u8]>,
    backend: &mut dyn crate::CardBackend,
) -> Result<super::SecurityDomain<'a>> {
    let domain = script_domain(profile, origin, target)?;
    if target.is_some() {
        let tls = ram_domain(profile, origin.tar)?;
        if profile.http_key_owner(&domain, tls.aid, backend)? != expected_owner {
            return Err(Sw(0x6982));
        }
    }
    Ok(domain)
}

impl Script<'_> {
    pub(super) fn wait_for_receipt(
        &mut self,
        bearer: ReceiptSource,
        remaining: &[u8],
        actions: super::actions::Actions,
    ) {
        self.after_receipt = Some(alloc::boxed::Box::new(AfterReceipt {
            iccid: self.card.profiles[self.index].wire_iccid(),
            bearer,
            direct: None,
            origin: self.origin,
            commands: remaining.into(),
            keep_chain: self.keep_chain,
            actions,
        }));
    }

    pub(super) fn active(&mut self) -> bool {
        self.inner.is_none()
            && authorized_domain(
                &self.card.profiles[self.index],
                self.origin,
                self.http_target,
                None,
                self.backend,
            )
            .is_ok()
    }

    pub(super) fn action_record(&self, record: u8) -> Result<&[u8]> {
        let domain = script_domain(
            &self.card.profiles[self.index],
            self.origin,
            self.http_target,
        )?;
        let scope = super::FileScope {
            root: &[],
            domain: domain.ram_mf_access().map_err(|_| Sw::DATA)?,
        };
        super::actions::record_fields(self.card, self.index, scope, record)
    }

    /// TS 102 226 §5.2.1.4 reserves nonvolatile chaining (11) for RFM.
    pub(super) fn chain(&mut self, kind: u8) -> core::result::Result<(), u8> {
        if self.origin.protection == super::Protection::Scp81 {
            return Err(3);
        }
        if matches!(kind, 2 | 3) {
            let Some(RamContext::Chained(state, previous_inner)) = self.previous.take() else {
                return Err(1);
            };
            match (self.inner.as_deref_mut(), previous_inner) {
                (Some(inner), Some(previous)) if previous.owner() == inner.owner() => {
                    *inner = *previous
                }
                (None, None) => (),
                _ => return Err(1),
            }
            self.state = state;
        }
        if !self.card.port.channels.can_retain() {
            return Err(3);
        }
        self.keep_chain = kind != 3;
        Ok(())
    }

    pub(super) fn parse_apdu<'a>(&mut self, value: &'a [u8]) -> Result<Command<'a>> {
        Command::parse(value).inspect_err(|_| self.state.abort_content())
    }

    pub(super) fn command(&mut self, cmd: &Command) -> Result<(Vec<u8>, u16)> {
        if let Some(inner) = self.inner.take() {
            let result = self.secured_command(inner, cmd);
            self.inner = Some(inner);
            return result;
        }
        self.plain_command(cmd, None)
    }

    fn secured_command(
        &mut self,
        inner: &mut InnerChannel,
        cmd: &Command,
    ) -> Result<(Vec<u8>, u16)> {
        self.security_error = true;
        let profile = &self.card.profiles[self.index];
        let owner = profile.remote_owner(Some(inner.owner()))?;
        let expected = Some(owner.aid);
        authorized_domain(
            profile,
            self.origin,
            self.http_target,
            expected,
            self.backend,
        )?;
        // Script TLVs contain complete APDUs even on a T=0 reader.
        if cmd.ins == 0x50 && cmd.le != Some(256) || cmd.ins == 0x82 && cmd.le.is_some() {
            return Err(Sw::LENGTH);
        }
        if cmd.cla == 0x80 && cmd.ins == 0x50 {
            let reply = inner.initialize(&owner, profile, cmd, self.backend)?;
            self.security_error = false;
            return Ok((reply, 0x9000));
        }
        let mut session = inner.take_session().ok_or(Sw(0x6982))?;
        if cmd.cla != 0x84 {
            return Err(Sw(0x6982));
        }
        let data = session.open([cmd.cla, cmd.ins, cmd.p1, cmd.p2], cmd.data)?;
        let level = session.current_security_level();
        let plain = Command {
            cla: 0x80,
            data: &data,
            ..*cmd
        };
        if cmd.ins == 0x82 {
            inner.retain(session);
            self.security_error = false;
            return Ok((Vec::new(), 0x9000));
        }
        if level & 0x81 != 0x81 {
            return Err(Sw(0x6982));
        }
        self.security_error = false;
        let result = if matches!(cmd.ins, 0x78 | 0x7a) {
            if cmd.ins == 0x78 && cmd.le != Some(256) || cmd.ins == 0x7a && cmd.le.is_some() {
                return Err(Sw::LENGTH);
            }
            session
                .response_security_control(cmd.ins, cmd.p1, cmd.p2, &data)
                .map(|v| (v, 0x9000))
        } else {
            let result = self.plain_command(&plain, Some((inner.owner(), session.as_ref())));
            match result {
                Ok((data, status @ (0x9000 | 0x6200..=0x63ff))) => {
                    session.protect_response(data, status).map(|v| (v, status))
                }
                Err(Sw(status @ 0x6200..=0x63ff)) => session
                    .protect_response(Vec::new(), status)
                    .map(|v| (v, status)),
                other => other,
            }
        };
        inner.retain(session);
        result
    }

    fn plain_command(
        &mut self,
        cmd: &Command,
        security: Option<(&[u8], &dyn crate::AraManagement)>,
    ) -> Result<(Vec<u8>, u16)> {
        let (mut data, mut status) = self.dispatch(cmd, security)?;
        let all = if cmd.extended { 65536 } else { 256 };
        let le = cmd.le.unwrap_or(0);
        if le == 0 {
            data.clear();
        } else if le != all && data.len() > le {
            data.truncate(le);
            status = 0x62f1;
        }
        Ok((data, status))
    }

    fn dispatch(
        &mut self,
        cmd: &Command,
        security: Option<(&[u8], &dyn crate::AraManagement)>,
    ) -> Result<(Vec<u8>, u16)> {
        self.state.check_management_continuation(Some(cmd))?;
        if cmd.cla != 0x80 || !crate::security_domain::DomainChannel::continues_load(cmd) {
            self.state.interrupt_load();
        }
        if !matches!(cmd.cla, 0 | 0x80) {
            return Err(Sw::CLASS);
        }
        let profile = &self.card.profiles[self.index];
        let domain = authorized_domain(
            profile,
            self.origin,
            self.http_target,
            security.map(|(owner, _)| owner),
            self.backend,
        )?;
        if cmd.ins != 0xf2 {
            self.state.finish_registry_query();
        }
        if cmd.cla == 0x80 && matches!(cmd.ins, 0xe2 | 0xe4 | 0xe6 | 0xe8) {
            let more_management_blocks = matches!(cmd.ins, 0xe4 | 0xe6) && cmd.p1 & 0x80 != 0;
            if self.compact
                && (more_management_blocks
                    || matches!(
                        (cmd.ins, cmd.p1, cmd.p2),
                        (0xe6, 2 | 0x20, _) | (0xe6, 0x0e, 1)
                    )
                    || cmd.ins == 0xe2
                        && cmd.p1 & 0x80 == 0
                        && self.state.personalization.is_none())
                && !self.card.port.channels.can_retain()
            {
                return Err(Sw(0x6a84));
            }
            if cmd.ins == 0xe2 {
                let aid = domain.aid.to_vec();
                let target = crate::ara::StoreTarget::Remote(&mut self.state);
                let authenticated = self.origin.protection != super::Protection::None;
                return self.card.domain_store(
                    self.index,
                    target,
                    &aid,
                    cmd,
                    crate::security_domain::StoreAuthority {
                        authenticated,
                        owner: authenticated,
                        scp11c: false,
                    },
                    self.backend,
                );
            }
            let aid = domain.aid.to_vec();
            let response = self.card.remote_content(
                self.index,
                &aid,
                cmd,
                &mut self.state,
                self.origin.protection != super::Protection::None,
                self.backend,
            )?;
            return Ok((
                if cmd.le.is_some() && !more_management_blocks {
                    response
                } else {
                    Vec::new()
                },
                0x9000,
            ));
        }
        if cmd.ins == 0xf0 && cmd.cla == 0x80 {
            self.state = DomainChannel::default();
            let aid = domain.aid.to_vec();
            self.card
                .set_registry_status(self.index, &aid, cmd, self.backend)?;
            return Ok((Vec::new(), 0x9000));
        }
        // GP validates its own command parameters. The OTA interpreter controls
        // how much of the result is placed into the transport response.
        let inner = Command {
            le: Some(256),
            ..*cmd
        };
        Ok(match cmd.ins {
            0xd8 if cmd.cla == 0x80 => {
                if let Some((owner, session)) = security {
                    if !matches!(cmd.p2, 1..=3 | 0x81 | 0x82) {
                        return Err(Sw::PARAM);
                    }
                    if cmd.le != Some(256) {
                        return Err(Sw::LENGTH);
                    }
                    let aid = domain.aid.to_vec();
                    let initial = owner != aid && domain.life_cycle == 7;
                    let response = self.card.put_scp03_keys(
                        self.index,
                        &aid,
                        cmd,
                        session,
                        initial,
                        self.backend,
                    )?;
                    return Ok((response, 0x9000));
                }
                let super::Protection::Scp80(version) = self.origin.protection else {
                    return Err(Sw(0x6982));
                };
                let available = self
                    .card
                    .free_nvm_bytes
                    .min(u32::MAX - profile.details.size);
                let aid = domain.aid.to_vec();
                let available = profile
                    .image
                    .domain_private_nvm_capacity(&aid, available)
                    .map_err(|_| Sw::DATA)?;
                let (reply, bytes) = self.backend.ram_put_key(
                    &profile.wire_iccid(),
                    &domain,
                    version,
                    [cmd.p1, cmd.p2],
                    cmd.data,
                    available,
                )?;
                if bytes > available {
                    return Err(Sw(0x6581));
                }
                let profile = &mut self.card.profiles[self.index];
                let charge = profile
                    .image
                    .charge_domain_keys(&aid, bytes)
                    .map_err(|_| Sw(0x6581))?;
                profile.details.size += charge;
                self.card.free_nvm_bytes -= charge;
                (reply, 0x9000)
            }
            0xca | 0xcb => domain_data(
                profile,
                &domain,
                &inner,
                cmd.data,
                security.map(|(_, s)| s.current_security_level()).or(
                    match (self.origin.protection, self.http_target) {
                        // B §3.3.3.1. All supported PSK TLS suites encrypt and
                        // authenticate in both directions for the receiving SD.
                        (super::Protection::Scp81, None) => Some(0xb3),
                        (super::Protection::None, _) => None,
                        _ => Some(0),
                    },
                ),
                (self.card.free_nvm_bytes, self.card.free_ram_bytes),
                self.backend,
            )?,
            0xf2 if cmd.cla == 0x80 => {
                let scope = if self.origin.protection == super::Protection::InitialRegistry {
                    RegistryScope::RecipientOnly
                } else {
                    RegistryScope::Visible
                };
                let page =
                    registry_status(&mut self.state, &domain, profile, &inner, cmd.data, scope)?;
                if page.1 == 0x6310 && self.compact && !self.card.port.channels.can_retain() {
                    self.state.finish_registry_query();
                    return Err(Sw(0x6a84));
                }
                page
            }
            _ => return Err(Sw(0x6d00)),
        })
    }

    fn compact(&mut self, mut script: &[u8], budget: usize) -> Result<Vec<u8>> {
        let room = budget.checked_sub(3).ok_or(Sw::LENGTH)?;
        let mut pending = None;
        let mut count = 0u8;
        let (mut data, mut status) =
            loop {
                let Some(next) = count.checked_add(1) else {
                    break (Vec::new(), Sw::LENGTH.0);
                };
                count = next;
                let Some(([cla, ins, p1, p2, p3], rest)) = script.split_first_chunk::<5>() else {
                    break (Vec::new(), Sw::LENGTH.0);
                };
                let get_data_with_list = matches!([*p1, *p2], [0x2f, 0] | [0, 0xa5 | 0xf5]);
                let case_two = (*ins == 0xca && !get_data_with_list) || *ins == 0xc0;
                let length = if case_two { 0 } else { usize::from(*p3) };
                let Some((field, remaining)) = rest.split_at_checked(length) else {
                    break (Vec::new(), Sw::LENGTH.0);
                };
                if case_two && !remaining.is_empty() {
                    break (Vec::new(), Sw::LENGTH.0);
                }
                let le = if *p3 == 0 { 256 } else { usize::from(*p3) };
                if *ins == 0xc0 {
                    if *cla != 0 || [*p1, *p2] != [0, 0] {
                        break (Vec::new(), Sw::PARAM.0);
                    }
                    let Some((mut data, status)): Option<(Vec<u8>, u16)> = pending.take() else {
                        break (Vec::new(), Sw::CONDITIONS.0);
                    };
                    if le != 256 && data.len() > le {
                        data.truncate(le);
                        break (data, 0x62f1);
                    }
                    break (data, status);
                }
                let cmd =
                    Command {
                        cla: *cla,
                        ins: *ins,
                        p1: *p1,
                        p2: *p2,
                        data: field,
                        le: (*ins != 0xf0 && (*ins != 0xe2 || p1 & 1 != 0))
                            .then_some(if case_two { le } else { 256 }),
                        extended: false,
                    };
                let (data, status) = match self.command(&cmd) {
                    Ok(result) => result,
                    Err(sw) => break (Vec::new(), sw.0),
                };
                if case_two {
                    break (data, status);
                }
                let available = data.len();
                pending = (!data.is_empty()).then_some((data, status));
                if remaining.is_empty() {
                    let procedure = if available == 0 {
                        status
                    } else {
                        0x6100 | u16::from(u8::try_from(available).unwrap_or(0))
                    };
                    break (Vec::new(), procedure);
                }
                script = remaining;
            };
        // A malformed compact TPDU can fail before command() sees its header.
        if matches!(status >> 8, 0x64..=0x6f) {
            self.state.abort_content();
        }
        if data.len() > room {
            data.truncate(room);
            status = 0x62f1;
        }
        Ok([&[count][..], &status.to_be_bytes(), &data].concat())
    }
}

impl Card {
    /// Execute after the host has verified the addressed SD's SCP80 packet,
    /// minimum security level and counter for this enabled Profile.
    pub fn execute_ota_script(
        &mut self,
        tar: [u8; 3],
        script: &[u8],
        budget: usize,
    ) -> Result<Vec<u8>> {
        self.execute_ota_script_with(tar, script, budget, &mut crate::Unsupported)
    }

    pub(crate) fn interrupt_ram_chain(&mut self, owner: &[u8]) {
        self.port.channels.take_ram(owner);
    }

    /// Each TLS script has a private RAM cursor and cannot inherit a different bearer's chain.
    pub(crate) fn execute_scp81_script(
        &mut self,
        tar: [u8; 3],
        message: &crate::Scp81Script,
        inner: &mut InnerChannel,
        backend: &mut dyn crate::CardBackend,
    ) -> Result<crate::Scp81Delivery> {
        use crate::Scp81Delivery;
        let mut channel = core::mem::take(inner);
        let script = &message.commands;
        if !expanded::is_expanded(tar, script) || self.remote_script_busy() {
            return Err(Sw::CONDITIONS);
        }
        let index = self
            .profiles
            .iter()
            .position(|p| p.enabled_on(self.port.number))
            .ok_or(Sw::CONDITIONS)?;
        let profile = &self.profiles[index];
        let tls = ram_domain(profile, tar)?;
        let target = message.target.as_deref().filter(|aid| *aid != tls.aid);
        let mut secured = false;
        if let Some(aid) = target {
            if !profile
                .image
                .security_domains()
                .any(|domain| domain.aid == aid)
            {
                return Ok(
                    if profile
                        .registry_entries(self.transport.into())
                        .any(|(app, _)| app == aid)
                    {
                        Scp81Delivery::NotSecurityDomain
                    } else {
                        Scp81Delivery::UnknownApplication
                    },
                );
            }
            let Ok(domain) = profile.remote_owner(Some(aid)) else {
                return Ok(Scp81Delivery::SecurityError);
            };
            if let Some(owner) = profile.http_key_owner(&domain, tls.aid, backend)? {
                let Ok(owner) = profile.remote_owner(Some(owner)) else {
                    return Ok(Scp81Delivery::SecurityError);
                };
                if !owner.supports_scp03_challenge(8) && !owner.supports_scp03_challenge(16) {
                    return Ok(Scp81Delivery::SecurityError);
                }
                channel.bind(aid, owner.aid);
                secured = true;
            }
        }
        let mut session = Script {
            card: self,
            backend,
            index,
            http_target: target,
            inner: secured.then_some(&mut channel),
            security_error: false,
            origin: OtaOrigin {
                tar,
                protection: super::Protection::Scp81,
            },
            state: DomainChannel::default(),
            compact: false,
            previous: None,
            keep_chain: false,
            after_receipt: None,
        };
        let response = expanded::ram_script(script, 65535, &mut session, None)?;
        Ok(if session.security_error {
            Scp81Delivery::SecurityError
        } else {
            if secured {
                *inner = channel;
            }
            Scp81Delivery::Delivered(response)
        })
    }

    /// Dispatch authenticated RAM content management using the platform's APDU transaction.
    pub fn execute_ota_script_with(
        &mut self,
        origin: impl Into<OtaOrigin>,
        script: &[u8],
        budget: usize,
        backend: &mut dyn crate::CardBackend,
    ) -> Result<Vec<u8>> {
        self.execute_ota(origin.into(), script, budget, backend, None)
    }

    /// Execute a script whose SMS transport will confirm delivery of the successful PoR.
    pub fn execute_ota_for_sms_receipt(
        &mut self,
        origin: impl Into<OtaOrigin>,
        script: &[u8],
        budget: usize,
        backend: &mut dyn crate::CardBackend,
    ) -> Result<Vec<u8>> {
        self.execute_ota_with_receipt(origin, script, budget, backend, ReceiptBearer::Sms)
    }

    /// Accept an early response only when the transport will acknowledge its delivery.
    pub fn execute_ota_with_receipt(
        &mut self,
        origin: impl Into<OtaOrigin>,
        script: &[u8],
        budget: usize,
        backend: &mut dyn crate::CardBackend,
        bearer: ReceiptBearer,
    ) -> Result<Vec<u8>> {
        let source = match bearer {
            ReceiptBearer::Sms => ReceiptSource::Sms,
            ReceiptBearer::Ussd => {
                ReceiptSource::Ussd(self.ussd_application().ok_or(Sw::CONDITIONS)?.into())
            }
            ReceiptBearer::CatTp => ReceiptSource::CatTp,
        };
        self.execute_ota(origin.into(), script, budget, backend, Some(source))
    }

    pub(super) fn execute_ota(
        &mut self,
        origin: OtaOrigin,
        script: &[u8],
        budget: usize,
        backend: &mut dyn crate::CardBackend,
        receipt: Option<ReceiptSource>,
    ) -> Result<Vec<u8>> {
        if !self.powered || self.port.terminated {
            return Err(Sw::CONDITIONS);
        }
        let index = self
            .profiles
            .iter()
            .position(|p| p.enabled_on(self.port.number))
            .ok_or(Sw::NOT_FOUND)?;
        let tar = origin.tar;
        let target = self.profiles[index].ota_target(tar)?;
        let confidential = origin.protection == super::Protection::ConfidentialRam;
        if confidential && target.confidential_ram_origin(tar, script).is_none() {
            return Err(Sw(0x6982));
        }
        if origin.protection == super::Protection::InitialRegistry
            && target.initial_registry_origin(tar, script).is_none()
        {
            return Err(Sw(0x6982));
        }
        if matches!(target.application, super::OtaApplication::FileManagement(_)) {
            return self.execute_rfm_with_receipt(tar, script, budget, receipt);
        }
        if self.remote_script_busy() {
            return Err(Sw(0x9300));
        }
        let aid = target.domain.aid.to_vec();
        let mut inner = confidential.then(|| {
            let mut channel = alloc::boxed::Box::new(InnerChannel::default());
            channel.bind(&aid, &aid);
            channel
        });
        let compact = !expanded::is_expanded(tar, script);
        let mut previous = self.port.channels.take_ram(&aid);
        let state = if compact {
            match previous.take() {
                Some(RamContext::Compact(state)) => state,
                _ => DomainChannel::default(),
            }
        } else {
            DomainChannel::default()
        };
        let mut session = Script {
            card: self,
            backend,
            index,
            origin,
            http_target: None,
            inner: inner.as_deref_mut(),
            security_error: false,
            state,
            compact,
            previous,
            keep_chain: false,
            after_receipt: None,
        };
        let result = if compact {
            session.compact(script, budget)
        } else {
            expanded::ram_script(script, budget, &mut session, receipt)
        };
        let retained = if let Some(tail) = session.after_receipt {
            Some(RamContext::AwaitingReceipt(session.state, tail))
        } else if session.keep_chain && !session.security_error {
            Some(RamContext::Chained(
                session.state.into_script_chain(),
                inner,
            ))
        } else if compact && session.state.retained_by_ram() {
            Some(RamContext::Compact(session.state))
        } else {
            None
        };
        if let Some(context) = retained {
            self.port.channels.retain_ram(aid, context);
            // A SET STATUS in this same script may have locked the owner.
            self.port.channels.discard_locked(&self.profiles[index]);
        }
        result
    }

    pub(super) fn finish_ram_receipt(
        &mut self,
        performed: bool,
        backend: &mut dyn crate::CardBackend,
    ) {
        let Some((aid, state, mut tail)) = self.port.channels.take_receipt_continuation() else {
            return;
        };
        let Some(index) = self
            .profiles
            .iter()
            .position(|p| p.enabled_on(self.port.number))
        else {
            return;
        };
        if !performed
            || !ram_domain(&self.profiles[index], tail.origin.tar).is_ok_and(|sd| sd.aid == aid)
        {
            return;
        }
        let mut session = Script {
            card: self,
            backend,
            index,
            http_target: None,
            inner: None,
            security_error: false,
            origin: tail.origin,
            state,
            compact: false,
            previous: None,
            keep_chain: tail.keep_chain,
            after_receipt: None,
        };
        expanded::ram_after_receipt(&tail.commands, &mut session, &mut tail.actions);
        if session.keep_chain && session.active() {
            let state = core::mem::take(&mut session.state);
            session
                .card
                .port
                .channels
                .retain_ram(aid, RamContext::Chained(state.into_script_chain(), None));
        }
    }
}
