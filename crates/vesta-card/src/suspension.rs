//! Single-interface UICC suspension (ETSI TS 102 221 §§11.1.22, 14.5.6).
use crate::{
    factory_files, naa::AuthenticationBlocks, pin, wire, ApduTransport, Card, CardBackend,
    CardProfile, Channel, Command, FileQuota, PlatformDomain, Result, Sw,
};
use alloc::{collections::BTreeMap, vec::Vec};
use vesta_profile::{apdu::suspension_seconds, Applet};

const CHECKPOINT_MAGIC: &[u8; 4] = b"UCSN";

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum State {
    #[default]
    Idle,
    Issued,
    AwaitingResume,
}

impl State {
    pub(super) fn after_reset(&mut self) {
        if *self == Self::Issued {
            *self = Self::AwaitingResume;
        }
    }
}

struct AppletContext<'a> {
    instances: Vec<(&'a [u8], &'a [u8])>,
    clock: Option<vesta_profile::CardClock>,
    event_list: crate::cat::EventList,
    polling: crate::cat::Polling,
    menu: crate::cat::MenuState,
    last_available_subscriber: Option<(u8, usize)>,
}

impl<'a> AppletContext<'a> {
    fn decode(
        saved: &mut &'a [u8],
        apps: &[vesta_profile::Applet],
        platform_clock: Option<vesta_profile::CardClock>,
    ) -> Result<Self> {
        let clock = if saved.first() == Some(&0x86) {
            let bytes = wire::field(saved, 0x86)?;
            let elapsed = u64::from_be_bytes(bytes.try_into().map_err(|_| Sw::DATA)?);
            if elapsed > i64::MAX as u64 {
                return Err(Sw::DATA);
            }
            Some(platform_clock.ok_or(Sw::CONDITIONS)?.resume(elapsed))
        } else {
            if !apps.is_empty() && platform_clock.is_some() {
                return Err(Sw::CONDITIONS);
            }
            platform_clock
        };
        let mut instances = Vec::with_capacity(apps.len());
        for app in apps {
            let mut record = wire::field(saved, 0x87)?;
            let aid = wire::field(&mut record, 0x4f)?;
            if wire::field(&mut record, 0x84)? != app.package_aid() {
                return Err(Sw::DATA);
            }
            let heap = wire::field(&mut record, 0x80)?;
            if !record.is_empty() {
                return Err(Sw::DATA);
            }
            instances.push((aid, heap));
        }
        let event_list = wire::optional(saved, 0x88, crate::cat::EventList::from_checkpoint)?;
        let polling = wire::optional(saved, 0x89, crate::cat::Polling::from_checkpoint)?;
        let menu = wire::optional(saved, 0x8a, |fields| {
            crate::cat::MenuState::from_checkpoint(fields, None)
        })?;
        let last_available_subscriber = if saved.first() == Some(&0x8b) {
            let aid = wire::field(saved, 0x8b)?;
            let (index, app) = apps
                .iter()
                .enumerate()
                .find(|(_, app)| app.aid() == aid)
                .ok_or(Sw::DATA)?;
            Some((app.toolkit_priority(), index))
        } else {
            None
        };
        Ok(Self {
            instances,
            clock,
            event_list,
            polling,
            menu,
            last_available_subscriber,
        })
    }
}

fn valid_equipment_identity(identity: &[u8; 9]) -> bool {
    identity[1..8].iter().all(|b| b & 15 <= 9 && b >> 4 <= 9)
        && identity[8] & 15 <= 9
        && match identity[0] {
            0x80 => identity[8] >> 4 == 15,
            0x81 => identity[8] >> 4 <= 9,
            _ => false,
        }
}

impl Card {
    pub(super) fn supports_suspension(&self) -> bool {
        self.other_ports.is_empty()
            && self
                .factory_umpc
                .as_ref()
                .map(|v| &v[..])
                .or_else(|| {
                    self.active_profile()?
                        .image
                        .content(&[], factory_files::EF_UMPC)
                })
                .is_some_and(|v| v.len() == 5 && v[2] & 2 != 0)
    }

    /// Restore the presence of a durable session before powering the card on.
    pub fn restore_suspension_marker(&mut self) -> Result<()> {
        if self.powered || !self.supports_suspension() || self.port.terminated {
            return Err(Sw::CONDITIONS);
        }
        self.suspension = State::AwaitingResume;
        Ok(())
    }

    pub(super) fn observe_resume_window(
        &mut self,
        command: Option<&Command<'_>>,
        rsp: &mut impl CardBackend,
    ) -> Result<()> {
        if self.suspension == State::Idle {
            return Ok(());
        }
        if let Some(c) = command {
            // Fetching data is part of the preceding T=0 command, including
            // collecting the token itself before the terminal deactivates the card.
            if self.transport == ApduTransport::T0
                && c.is_get_response()
                && self.port.channels[wire::encoded_channel(c.cla)]
                    .as_ref()
                    .is_some_and(|ch| ch.pending_response_for(c))
            {
                return Ok(());
            }
            if self.suspension == State::AwaitingResume {
                let allowed_file_command = c.cla & 0x80 == 0
                    && c.channel().is_ok()
                    && (c.ins == 0xa4 && c.p1 != 4 || matches!(c.ins, 0xb0 | 0xb2));
                if allowed_file_command
                    || (c.cla, c.ins) == (0x80, 0xaa)
                    || (c.cla, c.ins, c.p1) == (0x80, 0x76, 1)
                {
                    return Ok(());
                }
            }
        }
        rsp.discard_suspension()?;
        self.suspension = State::Idle;
        Ok(())
    }

    pub(super) fn suspend_uicc(
        &mut self,
        c: &Command<'_>,
        rsp: &mut impl CardBackend,
    ) -> Result<(Vec<u8>, u16)> {
        if c.p1 == 1 {
            // A malformed resume is also a consumed attempt.
            let token = if c.p2 != 0 {
                Err(Sw::PARAM)
            } else if c.extended || c.le.is_some() {
                Err(Sw::LENGTH)
            } else {
                c.data.try_into().map_err(|_| Sw::LENGTH)
            };
            let available = core::mem::take(&mut self.suspension) == State::AwaitingResume;
            let token = match token {
                Ok(token) => token,
                Err(sw) => {
                    if available {
                        rsp.discard_suspension()?;
                    }
                    return Err(sw);
                }
            };
            if !available {
                return Err(Sw::CONDITIONS);
            }
            let saved = rsp.take_suspension(token)?;
            self.restore_session(&saved)?;
            // TS 102 241 §10.2.3. Notify only after restoring the entire session.
            if self.has_suspension_callbacks() {
                let channels = self.applet_channels();
                self.with_applets(&channels, |apps, session| {
                    for app in apps {
                        app.resume_indication(session);
                    }
                    Ok(())
                })?;
            }
            return Ok((Vec::new(), 0x9000));
        }
        if c.p1 != 0 || c.p2 != 0 {
            return Err(Sw::PARAM);
        }
        let &[min_unit, min_count, max_unit, max_count] = c.data else {
            return Err(Sw::LENGTH);
        };
        if c.extended || c.le.is_none() && self.transport != ApduTransport::T0 {
            return Err(Sw::LENGTH);
        }
        if c.le.is_some_and(|le| le < 10) {
            return Err(Sw::correct_length(10));
        }
        let minimum = suspension_seconds([min_unit, min_count]).ok_or(Sw::DATA)?;
        let mut duration = [max_unit, max_count];
        let mut maximum = suspension_seconds(duration).ok_or(Sw::DATA)?;
        if minimum > maximum {
            return Err(Sw::DATA);
        }
        rsp.check_suspension()?;
        self.check_suspension_state()?;
        if self.has_suspension_callbacks() {
            let channels = self.applet_channels();
            let original = [min_unit, min_count, max_unit, max_count];
            self.with_applets(&channels, |apps, session| {
                // §10.2.2.2. Every request carries the original terminal bounds.
                // Stop at the first rejection before notifying any participant.
                for app in apps.iter().filter(|app| app.participates_in_suspension()) {
                    let limit = app.suspend_request(original, session).ok_or(Sw(0x9864))?;
                    let seconds = suspension_seconds(limit)
                        .filter(|&n| n >= minimum)
                        .ok_or(Sw(0x9864))?;
                    if seconds < maximum {
                        duration = limit;
                        maximum = seconds;
                    }
                }
                for app in apps {
                    app.suspend_operation(duration, session);
                }
                Ok(())
            })?;
        }
        let context = self.session_checkpoint()?;
        let token = rsp.store_suspension(&context, maximum)?;
        let mut response = Vec::from(duration);
        response.extend(token);
        self.suspension = State::Issued;
        if self.transport == ApduTransport::T0 && c.le.is_none() {
            let basic = self.port.channels[0].as_mut().ok_or(Sw::CONDITIONS)?;
            basic.pending = response.into();
            basic.pending_cla = c.cla;
            basic.pending_status = 0x9000;
            basic.pending_authenticated = false;
            basic.t0_empty_status = None;
            basic.response_lost = false;
            return Ok((Vec::new(), 0x610a));
        }
        Ok((response, 0x9000))
    }

    fn has_suspension_callbacks(&self) -> bool {
        self.active_profile().is_some_and(|p| {
            p.image
                .applets
                .iter()
                .any(Applet::participates_in_suspension)
        })
    }

    fn applet_channels(&self) -> [Option<usize>; 20] {
        core::array::from_fn(|i| self.port.channels[i].as_ref().and_then(|ch| ch.applet))
    }

    fn check_suspension_state(&self) -> Result<()> {
        let p = &self.port;
        // Secure messaging, an active proactive exchange or an open BIP channel
        // cannot be suspended. Decline any other context we cannot restore.
        if self.proactive_pending()
            || p.location.is_some()
            || !p.eap.is_empty()
            || p.event_list.secure_event_pending()
            || p.fetched
            || p.cat_tp.is_some()
            || !p.csim_programming.is_empty()
            || !self.barred_csim.is_empty()
            || p.channels.has_remote_exchange()
            || p.channels
                .iter()
                .flatten()
                .any(|ch| ch.secure_transfer.in_progress() || ch.gba_connections.occupied())
            || p.suspended_ota.is_some()
            || p.envelope.is_some()
            || p.push.is_some()
            || !p.metadata_alerts.is_empty()
        {
            return Err(Sw::CONDITIONS);
        }
        if let Some(profile) = self.active_profile() {
            let apps = &profile.image.applets;
            self.validate_applet_channels(apps, self.applet_channels())?;
            if !apps.iter().all(Applet::can_suspend) {
                return Err(Sw::CONDITIONS);
            }
        }
        for channel in p.channels.iter().flatten() {
            channel.check_suspendable()?;
        }
        Ok(())
    }

    fn session_checkpoint(&self) -> Result<Vec<u8>> {
        let p = &self.port;
        let profile = self.active_profile();
        let mut out = CHECKPOINT_MAGIC.to_vec();
        let registry = p
            .terminal_apps
            .checkpoint(crate::cat::RegistryOwner::Terminal(
                profile.map(|p| &p.image),
            ))?;
        wire::put(&mut out, 0x80, &self.eid);
        let owner = profile.map(CardProfile::wire_iccid);
        wire::put(
            &mut out,
            0x81,
            owner.as_ref().map_or(&[][..], |id| id.as_slice()),
        );
        wire::put(&mut out, 0x82, &p.terminal_capability);
        wire::put(
            &mut out,
            0x83,
            &[u8::from(p.extended_channels), p.lpa_capabilities],
        );
        wire::put(&mut out, 0x84, &p.terminal_profile);
        let pins = self.profiles.active_pins(self.port.number);
        wire::put(
            &mut out,
            0x85,
            &pins.map_or_else(Vec::new, pin::PinSet::verified_checkpoint),
        );
        if let Some(profile) = self
            .active_profile()
            .filter(|p| !p.image.applets.is_empty())
        {
            if let Some(clock) = p.clock {
                wire::put(&mut out, 0x86, &clock.elapsed().to_be_bytes());
            }
            for app in &profile.image.applets {
                let mut instance = wire::tlv(0x4f, app.aid());
                wire::put(&mut instance, 0x84, app.package_aid());
                wire::put(
                    &mut instance,
                    0x80,
                    &app.suspension_checkpoint().map_err(|_| Sw::CONDITIONS)?,
                );
                wire::put(&mut out, 0x87, &instance);
            }
        }
        if p.event_list != Default::default() {
            wire::put(&mut out, 0x88, &p.event_list.checkpoint());
        }
        if p.polling != Default::default() {
            wire::put(&mut out, 0x89, &p.polling.checkpoint());
        }
        if p.menu != Default::default() {
            wire::put(&mut out, 0x8a, &p.menu.checkpoint());
        }
        if let Some((priority, index)) = p.last_available_subscriber {
            let app = profile
                .and_then(|p| p.image.applets.get(index))
                .filter(|app| app.toolkit_priority() == priority)
                .ok_or(Sw::CONDITIONS)?;
            wire::put(&mut out, 0x8b, app.aid());
        }
        if !p.ara_device_configs.is_empty() {
            wire::put(&mut out, 0x8c, &p.ara_device_configs.concat());
        }
        if !registry.is_empty() {
            wire::put(&mut out, 0x8d, &registry);
        }
        for client in &p.ecat_clients {
            wire::put(&mut out, 0x8e, &client.checkpoint()?);
        }
        wire::put(&mut out, 0x8f, &[u8::from(p.gsm_files_invalidated)]);
        for (aid, identity) in &p.pairing_identities {
            let mut entry = wire::tlv(0x4f, aid);
            wire::put(&mut entry, 0x80, identity);
            wire::put(&mut out, 0x90, &entry);
        }
        for (index, ch) in p.channels.iter().enumerate() {
            if let Some(ch) = ch {
                if ch.ara.as_ref().is_some_and(|ara| !ara.card_wide) {
                    profile
                        .ok_or(Sw::CONDITIONS)?
                        .require_selectable_ara(&ch.aid)?;
                }
                if ch.domain.is_some() {
                    self.check_suspended_domain(&ch.aid)?;
                }
                wire::put(
                    &mut out,
                    0xa0 + index as u16,
                    &ch.suspended_selection(profile)?,
                );
            }
        }
        Ok(out)
    }

    fn restore_session(&mut self, saved: &[u8]) -> Result<()> {
        let mut saved = saved.strip_prefix(CHECKPOINT_MAGIC).ok_or(Sw::DATA)?;
        let profile = self.active_profile();
        let owner = profile.map(CardProfile::wire_iccid);
        if wire::field(&mut saved, 0x80)? != self.eid
            || wire::field(&mut saved, 0x81)? != owner.as_ref().map_or(&[][..], |id| id.as_slice())
        {
            return Err(Sw::CONDITIONS);
        }
        let capability = wire::field(&mut saved, 0x82)?;
        if !capability.is_empty() && self.port.terminal_capability != capability {
            return Err(Sw::CONDITIONS);
        }
        let &[extended @ 0..=1, lpa] = wire::field(&mut saved, 0x83)? else {
            return Err(Sw::DATA);
        };
        let terminal_profile = wire::field(&mut saved, 0x84)?;
        if terminal_profile.len() > 255 {
            return Err(Sw::DATA);
        }
        let flags = wire::field(&mut saved, 0x85)?;
        let pins = self.profiles.active_index(self.port.number);
        if !pins.map_or(flags.is_empty(), |i| {
            self.profiles.pins(i).accepts_checkpoint(flags)
        }) {
            return Err(Sw::DATA);
        }
        let apps = profile.map_or(&[][..], |p| p.image.applets.as_slice());
        let context = AppletContext::decode(&mut saved, apps, self.port.clock)?;
        let configs = if saved.first() == Some(&0x8c) {
            crate::ara::resume_device_configs(wire::field(&mut saved, 0x8c)?)?
        } else {
            Vec::new()
        };
        let mut channels = Vec::new();
        let registry = if saved.first() == Some(&0x8d) {
            crate::cat::TerminalRegistry::from_checkpoint(
                wire::field(&mut saved, 0x8d)?,
                crate::cat::RegistryOwner::Terminal(Some(&profile.ok_or(Sw::DATA)?.image)),
            )?
        } else {
            Default::default()
        };
        let clients = if saved.first() == Some(&0x8e) {
            if profile.is_none() {
                return Err(Sw::DATA);
            }
            crate::cat::EcatClient::read_checkpoints(&mut saved, &context.event_list)?
        } else {
            Vec::new()
        };
        let &[invalidated @ 0..=1] = wire::field(&mut saved, 0x8f)? else {
            return Err(Sw::DATA);
        };
        let gsm_files_invalidated = invalidated != 0;
        if gsm_files_invalidated && profile.is_none() {
            return Err(Sw::DATA);
        }
        let mut pairing_identities: Vec<(Vec<u8>, [u8; 9])> = Vec::new();
        while saved.first() == Some(&0x90) {
            let profile = profile.ok_or(Sw::DATA)?;
            let mut entry = wire::field(&mut saved, 0x90)?;
            let aid = wire::field(&mut entry, 0x4f)?;
            let identity: [u8; 9] = wire::field(&mut entry, 0x80)?
                .try_into()
                .map_err(|_| Sw::DATA)?;
            if !entry.is_empty()
                || !vesta_profile::is_usim_aid(aid)
                || profile.image.adf(aid).is_none()
                || pairing_identities.iter().any(|(app, _)| app == aid)
                || !valid_equipment_identity(&identity)
            {
                return Err(Sw::DATA);
            }
            pairing_identities.push((aid.to_vec(), identity));
        }
        if !pairing_identities.is_empty() && terminal_profile.is_empty() {
            return Err(Sw::DATA);
        }
        let mut reservations = BTreeMap::<usize, usize>::new();
        while !saved.is_empty() {
            let (tag, fields) = wire::take(&mut saved)?;
            let index = tag
                .checked_sub(0xa0)
                .map(usize::from)
                .filter(|&n| n < self.port.channels.len())
                .ok_or(Sw::DATA)?;
            if channels
                .last()
                .map_or(index != 0, |(last, _)| index <= *last)
            {
                return Err(Sw::DATA);
            }
            let ch = self.decode_suspended_channel(fields)?;
            if let Some(transfer) = &ch.object {
                if transfer.reservation() != 0 {
                    *reservations.entry(transfer.file()).or_default() += transfer.reservation();
                }
            }
            channels.push((index, ch));
        }
        // SELECT and MANAGE CHANNEL allow one ISD-R selection on the card.
        let mut isdr = channels
            .iter()
            .map(|(_, ch)| ch)
            .filter(|ch| ch.platform == Some(PlatformDomain::Isdr));

        if channels.is_empty() || isdr.nth(1).is_some() {
            return Err(Sw::DATA);
        }
        if !context.instances.is_empty() || !reservations.is_empty() {
            let mut selections = [None; 20];
            for (index, channel) in &channels {
                selections[*index] = channel.applet;
            }
            self.validate_applet_channels(apps, selections)?;
            let mut other_ids = Vec::new();
            for app in self
                .profiles
                .iter()
                .filter(|p| !p.enabled_on(0))
                .flat_map(|p| &p.image.applets)
            {
                app.append_remote_ids(&mut other_ids);
            }
            let profile = self.profiles.active_mut(0).ok_or(Sw::DATA)?;
            let quota = FileQuota::new(profile, 0, self.free_nvm_bytes)?;
            let ram_pool = self
                .free_ram_bytes
                .saturating_add(profile.image.instance_memory_charge().volatile);
            profile
                .image
                .resume_uicc_session_with_memory(
                    &context.instances,
                    &reservations.into_iter().collect::<Vec<_>>(),
                    quota.limit(),
                    &other_ids,
                    Some(vesta_profile::security_domain::LoadMemory {
                        nonvolatile: quota
                            .combined_limit()
                            .checked_sub(profile.image.domain_memory_reservation().nonvolatile)
                            .ok_or(Sw::DATA)?,
                        volatile: ram_pool,
                    }),
                )
                .map_err(|_| Sw::DATA)?;
            self.free_ram_bytes =
                ram_pool.saturating_sub(profile.image.instance_memory_charge().volatile);
            quota.settle(profile, &mut self.free_nvm_bytes);
        }
        if let Some(i) = pins {
            self.profiles.pins_mut(i).restore_verifications(flags);
        }
        self.port.channels.fill_with(|| None);
        for (index, ch) in channels {
            self.port.channels.set(index, ch);
        }
        self.port.last_available_subscriber = context.last_available_subscriber;
        self.port.event_list = context.event_list;
        self.port.polling = context.polling;
        self.port.menu = context.menu;
        self.port.ara_device_configs = configs;
        self.port.terminal_apps = registry;
        self.port.ecat_clients = clients;
        self.port.clock = context.clock;
        self.port.extended_channels = extended != 0;
        self.port.lpa_capabilities = lpa;
        self.port.queued_capabilities.clear();
        self.port.terminal_capability = capability.into();
        self.port.terminal_profile = terminal_profile.into();
        self.port.gsm_files_invalidated = gsm_files_invalidated;
        self.port.pairing_identities = pairing_identities;
        self.port.awaiting_first_apdu = false;
        self.port.awaiting_gsm_session = false;
        Ok(())
    }

    fn validate_applet_channels(
        &self,
        apps: &[vesta_profile::Applet],
        selections: [Option<usize>; 20],
    ) -> Result<()> {
        let mut peers = selections;
        for (index, selected) in selections.iter().enumerate() {
            if let Some(id) = *selected {
                peers[index] = None;
                let app = apps.get(id).ok_or(Sw::CONDITIONS)?;
                if !app.selectable_on(vesta_profile::AppletSession {
                    other_channels: &peers,
                    ..self.transport.into()
                }) {
                    return Err(Sw::CONDITIONS);
                }
                peers[index] = Some(id);
            }
        }
        Ok(())
    }

    fn check_suspended_domain(&self, aid: &[u8]) -> Result<()> {
        if self
            .domain(aid)
            .is_some_and(|sd| matches!(sd.life_cycle, 7 | 15))
        {
            Ok(())
        } else {
            Err(Sw::CONDITIONS)
        }
    }

    fn decode_suspended_channel(&self, mut bytes: &[u8]) -> Result<Channel> {
        let selection = wire::field(&mut bytes, 0x80)?;
        let directory = wire::field(&mut bytes, 0x81)?;
        let aid = wire::field(&mut bytes, 0x82)?;
        let profile = self.active_profile();
        let tree = profile.map(|p| p.image.file_tree());
        let mut ch = Channel {
            directory: directory.into(),
            aid: aid.into(),
            ..Default::default()
        };
        match selection {
            [] if (directory.is_empty()
                || tree.is_some_and(|t| t.directory(directory).is_some()))
                && (aid.is_empty() || tree.is_some_and(|t| t.adf(aid).is_some())) => {}
            [1] if directory.is_empty() && aid.is_empty() => {
                ch.platform = Some(PlatformDomain::Isdr)
            }
            [2] if directory.is_empty() && aid.is_empty() => {
                ch.platform = Some(PlatformDomain::Ecasd)
            }
            [3] | [3, 1] if directory.is_empty() => {
                if self.card_ara_for(aid).is_some() {
                    return Err(Sw::CONDITIONS);
                }
                if selection.len() == 2 {
                    if !vesta_profile::is_gsm_application(aid) {
                        return Err(Sw::DATA);
                    }
                    ch.first_gsm_command = true;
                }
                let index = profile
                    .and_then(|p| p.image.applets.iter().position(|a| a.aid() == aid))
                    .ok_or(Sw::DATA)?;
                ch.applet = Some(index);
            }
            [4] if directory.is_empty() => {
                self.check_suspended_domain(aid)?;
                ch.domain = Some(Default::default());
            }
            [5, fields @ ..] if directory.is_empty() => {
                ch.ara = Some(crate::ara::AraChannel::from_checkpoint(
                    fields,
                    self.card_ara_for(aid),
                    profile,
                    aid,
                )?);
            }
            _ => return Err(Sw::DATA),
        }
        ch.decode_file_cursor(&mut bytes, tree, None, |fid| {
            selection.is_empty()
                && (tree.is_some_and(|t| t.entry(directory, fid).is_some())
                    || directory.is_empty() && self.factory_file(fid).is_some())
        })?;
        ch.file_security = pin::FileSecurity::from_checkpoint(wire::field(&mut bytes, 0x87)?)?;
        let &[lost @ 0..=1] = wire::field(&mut bytes, 0x88)? else {
            return Err(Sw::DATA);
        };
        ch.response_lost = lost == 1;
        if bytes.first() == Some(&0x89) {
            let field = wire::field(&mut bytes, 0x89)?;
            let offset = u16::from_be_bytes(field.try_into().map_err(|_| Sw::DATA)?);
            let fid = ch.fid.ok_or(Sw::DATA)?;
            let transparent = directory.is_empty() && self.factory_file(fid).is_some()
                || tree
                    .and_then(|tree| tree.entry(directory, fid))
                    .and_then(|file| file.descriptor.first())
                    .is_some_and(|byte| byte & 0x3f != 0x39 && byte & 7 == 1);
            if !transparent || offset > 0x7fff {
                return Err(Sw::DATA);
            }
            ch.binary_offset = offset;
        }
        if selection.is_empty() && bytes.first() == Some(&0x8a) {
            let header = wire::field(&mut bytes, 0x8a)?;
            let context = *header.first().ok_or(Sw::DATA)?;
            if !AuthenticationBlocks::allowed_on(context, profile.ok_or(Sw::DATA)?, aid) {
                return Err(Sw::DATA);
            }
            ch.auth_blocks =
                AuthenticationBlocks::from_checkpoint(header, wire::field(&mut bytes, 0x8b)?)?;
        }
        if selection.is_empty() && bytes.first() == Some(&0x8c) {
            let challenge = wire::field(&mut bytes, 0x8c)?;
            if !(1..=Channel::MAX_CHALLENGE).contains(&challenge.len()) {
                return Err(Sw::DATA);
            }
            ch.challenge = challenge.into();
        }
        if selection == [1] && bytes.first() == Some(&0x8d) {
            let &[next] = wire::field(&mut bytes, 0x8d)? else {
                return Err(Sw::DATA);
            };
            let segment = wire::field(&mut bytes, 0x8e)?;
            // Each block has at least one byte. P2 wraps after 256 blocks.
            let min_bytes = if next == 0 { 256 } else { usize::from(next) };
            if !(min_bytes..=crate::MAX_SEGMENT).contains(&segment.len()) {
                return Err(Sw::DATA);
            }
            ch.segment = segment.into();
            ch.next_block = next;
        }
        if !bytes.is_empty() {
            return Err(Sw::DATA);
        }
        Ok(ch)
    }
}

impl Channel {
    fn check_suspendable(&self) -> Result<()> {
        if !self.applet_scp.is_empty()
            || !self.csim.is_idle()
            || self.mobile_ip.is_some()
            || self.eap_transfer.is_some()
            || self
                .domain
                .as_ref()
                .is_some_and(|domain| !domain.can_suspend())
            || self.segment.is_empty() && self.next_block != 0
            || !self.segment.is_empty() && self.platform != Some(PlatformDomain::Isdr)
            || !self.remote_verified_pins.is_empty()
            || !self.pending.is_empty()
            || self.t0_empty_status.is_some()
        {
            return Err(Sw::CONDITIONS);
        }
        Ok(())
    }

    fn suspended_selection(&self, profile: Option<&CardProfile>) -> Result<Vec<u8>> {
        if self.auth_blocks.context().is_some_and(|context| {
            profile.is_none_or(|p| !AuthenticationBlocks::allowed_on(context, p, &self.aid))
        }) {
            return Err(Sw::CONDITIONS);
        }
        let mut out = if let Some(ara) = &self.ara {
            let mut selection = alloc::vec![5];
            selection.extend(ara.checkpoint()?);
            wire::tlv(0x80, &selection)
        } else if self.domain.is_some() {
            wire::tlv(0x80, &[4])
        } else {
            let selection: &[u8] = match self.platform {
                Some(PlatformDomain::Isdr) => &[1],
                Some(PlatformDomain::Ecasd) => &[2],
                None if self.first_gsm_command => &[3, 1],
                None if self.applet.is_some() => &[3],
                None => &[],
            };
            wire::tlv(0x80, selection)
        };
        wire::put(&mut out, 0x81, &self.directory);
        wire::put(&mut out, 0x82, &self.aid);
        self.encode_file_cursor(&mut out);
        wire::put(&mut out, 0x87, &self.file_security.checkpoint());
        wire::put(&mut out, 0x88, &[u8::from(self.response_lost)]);
        if self.binary_offset != 0 {
            wire::put(&mut out, 0x89, &self.binary_offset.to_be_bytes());
        }
        self.auth_blocks.checkpoint(&mut out)?;
        if !self.challenge.is_empty() {
            wire::put(&mut out, 0x8c, &self.challenge);
        }
        if !self.segment.is_empty() {
            wire::put(&mut out, 0x8d, &[self.next_block]);
            wire::put(&mut out, 0x8e, &self.segment);
        }
        Ok(out)
    }
}
