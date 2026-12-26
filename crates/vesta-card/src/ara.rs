//! GlobalPlatform Secure Element Access Control v1.1, device interface (chapter 4).
use super::*;
use alloc::collections::{BTreeMap, BTreeSet};
pub use vesta_profile::ARA_M_AID;

/// Offline ARA-C instances without an explicit association belong to the MNO-SD.
/// Registration with ARA-M changes rule aggregation independently of GP state.
#[derive(Default)]
pub struct AraClientRegistry {
    entries: BTreeMap<Vec<u8>, ClientEntry>,
    changed: BTreeSet<Vec<u8>>,
}

#[derive(Default)]
struct ClientEntry {
    owner: Option<Vec<u8>>,
    locked: bool,
}

impl AraClientRegistry {
    pub fn restore(&mut self, aid: Vec<u8>, owner: Option<Vec<u8>>, locked: bool) {
        self.entries.insert(aid, ClientEntry { owner, locked });
    }

    pub fn owner(&self, aid: &[u8]) -> Option<&[u8]> {
        self.entries.get(aid)?.owner.as_deref()
    }

    pub fn association_bytes(&self) -> usize {
        self.entries
            .values()
            .filter_map(|entry| entry.owner.as_ref())
            .map(Vec::len)
            .sum()
    }

    pub fn changed_entries(&self) -> impl Iterator<Item = (&[u8], bool)> {
        self.changed
            .iter()
            .map(|aid| (aid.as_slice(), self.is_locked(aid)))
    }

    pub(super) fn transfer(&mut self, aid: Vec<u8>, destination: Vec<u8>) {
        self.changed.insert(aid.clone());
        self.entries.entry(aid).or_default().owner = Some(destination);
    }

    pub(crate) fn is_locked(&self, aid: &[u8]) -> bool {
        self.entries.get(aid).is_some_and(|entry| entry.locked)
    }

    pub(crate) fn set_locked(&mut self, aid: &[u8], lock: bool) {
        if lock || self.owner(aid).is_some() {
            self.entries.entry(aid.into()).or_default().locked = lock;
        } else {
            self.entries.remove(aid);
        }
        self.changed.insert(aid.into());
    }

    pub(super) fn forget(&mut self, aid: &[u8]) {
        self.entries.remove(aid);
        self.changed.remove(aid);
    }

    pub(crate) fn clear_changes(&mut self) {
        self.changed.clear();
    }
}

#[derive(Default)]
pub(super) struct AraChannel {
    pub(super) card_wide: bool,
    pub(super) secure: Option<AraSession>,
    aborted: bool,
    device: Pages<DeviceQuery>,
    reports_stale_rules: bool,
    management: Store,
    blocks: Blocks,
    fresh: bool,
}

#[derive(Default)]
pub(super) struct Store {
    pages: Pages,
    segment: Vec<u8>,
    next_block: u8,
}

mod blocks;
mod checkpoint;
pub(super) use blocks::Blocks;
use blocks::{Block, Write};
pub(super) use checkpoint::resume_device_configs;

#[derive(Default)]
struct Pages<Q = ()> {
    stale: bool,
    response: Vec<u8>,
    offset: usize,
    query: Q,
}

impl<Q: Default> Pages<Q> {
    fn start(&mut self, response: Vec<u8>) {
        *self = Self {
            response,
            ..Default::default()
        };
    }
    fn invalidate(&mut self) {
        if !self.response.is_empty() {
            *self = Self {
                stale: true,
                ..Default::default()
            };
        }
    }
    fn page(&mut self, limit: usize, stale_status: Sw) -> Result<Vec<u8>> {
        if core::mem::take(&mut self.stale) {
            return Err(stale_status);
        }
        if self.response.is_empty() {
            return Err(Sw::CONDITIONS);
        }
        let end = (self.offset + limit).min(self.response.len());
        let page = self.response[self.offset..end].to_vec();
        self.offset = end;
        if end == self.response.len() {
            *self = Self::default();
        }
        Ok(page)
    }
}

#[derive(Default)]
struct DeviceQuery {
    reference: Option<Vec<u8>>,
    refresh: [u8; 8],
}

enum DevicePolicy<'a> {
    Card(&'a CardAraPolicy),
    Profile(&'a AraRules, &'a AraClientRegistry),
}

impl<'a> DevicePolicy<'a> {
    fn selected(card: Option<&'a CardAraPolicy>, profile: Option<&'a CardProfile>) -> Result<Self> {
        if let Some(policy) = card {
            return Ok(Self::Card(policy));
        }
        let details = &profile.ok_or(Sw::CONDITIONS)?.details;
        Ok(Self::Profile(
            details.ara.as_ref().ok_or(Sw::CONDITIONS)?,
            &details.ara_client_registry,
        ))
    }

    fn refresh(&self) -> [u8; 8] {
        match self {
            Self::Card(policy) => policy.refresh,
            Self::Profile(rules, _) => rules.refresh,
        }
    }

    fn pages(&self, reference: Option<&[u8]>) -> Result<Pages<DeviceQuery>> {
        let visible = match self {
            Self::Card(policy) => policy.records().into(),
            Self::Profile(rules, registry) => rules.visible(|aid| registry.is_locked(aid)),
        };
        let response = match reference {
            Some(reference) => tlv(
                0xff50,
                &AraRules::specific_in(&visible, reference).map_err(|_| Sw::DATA)?,
            ),
            None => tlv(0xff40, &visible),
        };
        Ok(Pages {
            response,
            query: DeviceQuery {
                reference: reference.map(<[u8]>::to_vec),
                refresh: self.refresh(),
            },
            ..Default::default()
        })
    }
}

fn device_version(config: &[u8]) -> Result<&[u8]> {
    let (tag, mut fields) = wire::single(config)?;
    if tag != 0xe4 || config.len() > 255 {
        return Err(Sw::DATA);
    }
    let mut version = None;
    while !fields.is_empty() {
        let (tag, value) = wire::take(&mut fields)?;
        if tag == 0xe6 && (value.len() != 3 || version.replace(value).is_some()) {
            return Err(Sw::DATA);
        }
    }
    version.ok_or(Sw::DATA)
}
impl AraChannel {
    pub(super) fn check_clear_command(&mut self) -> Result<()> {
        if self
            .secure
            .as_ref()
            .is_some_and(|s| s.current_security_level() & 1 != 0)
        {
            self.secure = None;
            self.aborted = true;
            self.blocks = Blocks::Idle;
            self.management = Default::default();
        }
        if self.aborted {
            return Err(Sw(0x6982));
        }
        if self
            .secure
            .as_ref()
            .is_some_and(|s| s.current_security_level() == 0)
        {
            self.secure = None;
        }
        Ok(())
    }

    pub(super) fn invalidate_rules(&mut self) {
        self.blocks.invalidate();
        self.device.invalidate();
        self.management.pages.invalidate();
    }

    pub(super) fn interrupted(&mut self) {
        self.fresh = false;
        self.device = Default::default();
    }
}
impl CardProfile {
    pub fn has_ara_master(&self) -> bool {
        self.details.ara.as_ref().is_some_and(AraRules::has_master)
    }

    fn has_ara_provider(&self, aid: &[u8]) -> bool {
        if aid == ARA_M_AID {
            self.has_ara_master()
        } else {
            self.details
                .ara
                .as_ref()
                .is_some_and(|rules| rules.has_client(aid))
        }
    }

    pub(super) fn require_selectable_ara(&self, aid: &[u8]) -> Result<()> {
        if self.has_ara_provider(aid) && !self.ara_target_locked(aid) {
            Ok(())
        } else {
            Err(Sw::CONDITIONS)
        }
    }
}

impl Card {
    /// The read-only ARA-M policy shared by all ports.
    pub fn card_ara(&self) -> Option<&CardAraPolicy> {
        self.card_ara.as_ref()
    }

    /// Replace the card-wide policy. Readers of a changed policy must restart pagination.
    /// Adding or removing the override ends existing ARA-M selections on all ports.
    pub fn set_card_ara(&mut self, policy: Option<CardAraPolicy>) {
        if self.card_ara == policy {
            return;
        }
        let current = self.current_port();
        for number in 0..=self.other_ports.len() as u8 {
            self.select_port(number).expect("configured port");
            for i in 0..self.port.channels.len() {
                let Some(channel) = self.port.channels[i].as_mut() else {
                    continue;
                };
                if channel.aid != ARA_M_AID {
                    continue;
                }
                // A CAP may implement the Profile master. End its Java Card
                // selection on the owning port before the override takes effect.
                if channel.applet.is_some() {
                    let selected = channel.applet;
                    if channel.t0_waiting.is_some() {
                        self.interrupt_t0();
                    }
                    self.port.channels.set(i, Channel::default());
                    self.deselect_applet(selected, i, i);
                    self.release_application(ARA_M_AID);
                    continue;
                }
                let Some(ara) = &mut channel.ara else {
                    continue;
                };
                if ara.card_wide && policy.is_some() {
                    ara.device.invalidate();
                    if !channel.pending.is_empty() {
                        channel.pending.clear();
                        channel.response_lost = true;
                    }
                } else {
                    **channel = Channel::default();
                }
            }
        }
        self.select_port(current).expect("configured port");
        self.card_ara = policy;
    }

    pub(super) fn card_ara_for(&self, aid: &[u8]) -> Option<&CardAraPolicy> {
        self.card_ara.as_ref().filter(|_| aid == ARA_M_AID)
    }

    pub(super) fn ara_aid(&self, aid: &[u8]) -> bool {
        aid == ARA_M_AID
            || self
                .active_profile()
                .and_then(|p| p.details.ara.as_ref())
                .is_some_and(|rules| rules.has_client(aid))
    }

    pub(super) fn activate_ara(&mut self, i: usize, aid: &[u8]) -> Result<()> {
        let card_wide = self.card_ara_for(aid).is_some();
        if !card_wide {
            let profile = self
                .active_profile()
                .filter(|p| p.has_ara_provider(aid))
                .ok_or(Sw::NOT_FOUND)?;
            if profile.ara_target_locked(aid) {
                if self.port.channels[i]
                    .as_ref()
                    .is_some_and(|ch| ch.aid == aid)
                {
                    self.port.channels.set(i, Channel::default());
                }
                return Err(Sw::CONDITIONS);
            }
        }
        self.port.channels.set(
            i,
            Channel {
                aid: aid.into(),
                ara: Some(AraChannel {
                    card_wide,
                    fresh: true,
                    ..Default::default()
                }),
                ..Default::default()
            },
        );
        Ok(())
    }

    pub(super) fn select_ara(&mut self, i: usize, c: &Command) -> Result<Vec<u8>> {
        self.activate_ara(i, c.data)?;
        Ok(if c.p2 == 0x0c {
            vec![]
        } else {
            tlv(0x6f, &tlv(0x84, c.data))
        })
    }

    pub(super) fn ara_get(&mut self, i: usize, c: &Command) -> Result<Vec<u8>> {
        let ch = self.port.channels[i]
            .as_mut()
            .and_then(|c| c.ara.as_mut())
            .ok_or(Sw::CONDITIONS)?;
        let profile = self.profiles.active(self.port.number);
        let policy = DevicePolicy::selected(self.card_ara.as_ref(), profile)?;
        let first_command = core::mem::take(&mut ch.fresh);
        let cmd = u16::from_be_bytes([c.p1, c.p2]);
        if cmd != 0xff60 {
            ch.device = Default::default();
        }
        let mut record_config = |config: &[u8]| {
            let configs = &mut self.port.ara_device_configs;
            if !ch.card_wide && configs.len() < 5 && !configs.iter().any(|entry| entry == config) {
                configs.push(config.into());
            }
        };
        if first_command && cmd != 0xdf21 {
            record_config(&[0xe4, 5, 0xe6, 3, 1, 0, 0]);
        }
        let limit = c.le.unwrap_or(256).min(256);
        match cmd {
            0xff40 | 0xff60 | 0xdf20 if !c.data.is_empty() => return Err(Sw::LENGTH),
            0xdf20 => return Ok(tlv(0xdf20, &policy.refresh())),
            0xdf21 if !first_command => return Err(Sw::CONDITIONS),
            0xdf21 => {
                let version = device_version(c.data)?;
                record_config(c.data);
                ch.reports_stale_rules = version >= [1, 1, 0].as_slice();
                return Ok(tlv(0xdf21, &tlv(0xe5, &tlv(0xe6, &[1, 1, 0]))));
            }
            0xff40 => ch.device = policy.pages(None)?,
            0xff50 => {
                let (tag, data) = wire::single(c.data)?;
                if tag != 0xe1 {
                    return Err(Sw::DATA);
                }
                ch.device = policy.pages(Some(data))?;
            }
            0xff60 => (),
            _ => return Err(Sw::PARAM),
        }
        // SEAC §4.4.1: legacy enforcers recognize 6985 for a concurrent edit.
        let stale = if ch.reports_stale_rules {
            Sw(0x6984)
        } else {
            Sw::CONDITIONS
        };
        ch.device.page(limit, stale)
    }
}

fn management_rules(
    rules: &AraRules,
    registry: &AraClientRegistry,
    client: Option<&[u8]>,
    tag: u16,
    data: &[u8],
) -> Result<Vec<u8>> {
    if let Some(aid) = client {
        return match (tag, data) {
            (0xf3, []) => Ok(tlv(0xff40, rules.provider_rules(aid).ok_or(Sw::UNKNOWN)?)),
            _ => Err(Sw::DATA),
        };
    }
    let records = match (tag, data) {
        (0xf3, []) => rules.master(),
        (0xf4, []) => return Ok(tlv(0xff40, &rules.visible(|aid| registry.is_locked(aid)))),
        (0xf3, data) => {
            let (tag, aid) = wire::single(data)?;
            if tag != 0x4f || !(5..=16).contains(&aid.len()) {
                return Err(Sw::DATA);
            }
            if registry.is_locked(aid) {
                return Err(Sw::CONDITIONS);
            }
            rules.client(aid).ok_or(Sw::UNKNOWN)?
        }
        _ => return Err(Sw::DATA),
    };
    Ok(tlv(0xff40, records))
}

/// Both SD and ARA interfaces retain E7 offsets across STORE sessions.
pub(super) enum StoreTarget<'a> {
    Terminal(usize),
    Remote(&'a mut super::security_domain::DomainChannel),
}

impl StoreTarget<'_> {
    pub(super) fn domain_mut<'a>(
        &'a mut self,
        channels: &'a mut [crate::ChannelSlot],
    ) -> Result<&'a mut super::security_domain::DomainChannel> {
        match self {
            Self::Remote(sd) => Ok(sd),
            Self::Terminal(i) => channels[*i]
                .as_mut()
                .and_then(|ch| ch.domain.as_mut())
                .ok_or(Sw::CONDITIONS),
        }
    }

    fn parts<'a>(
        &'a mut self,
        channels: &'a mut [crate::ChannelSlot],
    ) -> Result<(&'a mut Store, &'a mut Blocks, Option<&'a [u8]>)> {
        let sd = match self {
            Self::Remote(sd) => &mut **sd,
            Self::Terminal(i) => {
                let ch = channels[*i].as_mut().ok_or(Sw::CONDITIONS)?;
                if let Some(ara) = &mut ch.ara {
                    let client = (ch.aid != ARA_M_AID).then_some(ch.aid.as_slice());
                    return Ok((&mut ara.management, &mut ara.blocks, client));
                }
                ch.domain.as_mut().ok_or(Sw::CONDITIONS)?
            }
        };
        let store = sd
            .personalization
            .as_mut()
            .and_then(|p| p.ara())
            .ok_or(Sw::CONDITIONS)?;
        let client = (sd.ara_recipient != ARA_M_AID).then_some(sd.ara_recipient.as_slice());
        Ok((store, &mut sd.ara_blocks, client))
    }
}

impl Card {
    pub(super) fn ara_manage(
        &mut self,
        i: usize,
        c: &Command,
        rsp: &mut impl SecurityDomainBackend,
    ) -> Result<(Vec<u8>, u16)> {
        let profile = self
            .profiles
            .active_mut(self.port.number)
            .ok_or(Sw::CONDITIONS)?;
        let id = profile.wire_iccid();
        let ch = self.port.channels[i].as_mut().ok_or(Sw::CONDITIONS)?;
        let ara = ch.ara.as_mut().ok_or(Sw::CONDITIONS)?;
        if c.ins == 0x50 {
            ara.blocks = Blocks::Idle;
            ara.secure = None;
            ara.aborted = false;
            ara.management = Default::default();
            c.check_scp_initiation_length(self.transport)?;
            if !matches!(c.p1, 0 | 0x30) || c.p2 != 0 {
                return Err(Sw::PARAM);
            }
            if c.data.len() != 8 {
                return Err(Sw::LENGTH);
            }
            let (session, response) = if ch.aid == ARA_M_AID {
                rsp.start_ara(&id, c.data)?
            } else {
                rsp.start_ara_client(&id, &ch.aid, c.data)?
            };
            ara.secure = Some(session);
            return Ok((response, 0x9000));
        }
        let mut session = ara.secure.take().ok_or(Sw(0x6982))?;
        c.check_scp_initiation_length(self.transport)?;
        let plain = session
            .open([c.cla, c.ins, c.p1, c.p2], c.data)
            .inspect_err(|_| {
                ara.aborted = true;
                ara.management = Default::default();
                ara.blocks = Blocks::Idle;
            })?;
        if c.ins == 0x82 {
            ara.secure = Some(session);
            return Ok((vec![], 0x9000));
        }
        let can_manage = session.current_security_level() & 0x81 == 0x81;
        ara.secure = Some(session);
        if !can_manage {
            return Err(Sw(0x6982));
        }
        self.ara_store(&mut StoreTarget::Terminal(i), c, &plain, rsp)
    }

    /// Process the plaintext after the selected application or its owner SD authenticated it.
    pub(super) fn ara_store(
        &mut self,
        target: &mut StoreTarget,
        c: &Command,
        plain: &[u8],
        rsp: &mut dyn SecurityDomainBackend,
    ) -> Result<(Vec<u8>, u16)> {
        let profile = self
            .profiles
            .active_mut(self.port.number)
            .ok_or(Sw::CONDITIONS)?;
        let id = profile.wire_iccid();
        let rules = profile.details.ara.as_mut().ok_or(Sw::CONDITIONS)?;
        // SEAC 5.1.1: a STORE DATA on the other management interface ends
        // an existing STORE session. Device GET DATA has no such effect.
        let via_domain = match target {
            StoreTarget::Remote(_) => true,
            StoreTarget::Terminal(i) => self.port.channels[*i]
                .as_ref()
                .is_some_and(|ch| ch.domain.is_some()),
        };
        let (_, _, client) = target.parts(&mut self.port.channels)?;
        if client.is_none() && !rules.has_master() {
            return Err(Sw::CONDITIONS);
        }
        let recipient = client.unwrap_or(ARA_M_AID).to_vec();
        for channel in self.port.channels.iter_mut().flatten() {
            if via_domain {
                if let Some(ara) = channel.ara.as_mut().filter(|_| channel.aid == recipient) {
                    ara.management = Store::default();
                    ara.blocks = Blocks::Idle;
                }
            } else if let Some(sd) = &mut channel.domain {
                sd.interrupt_ara_for(&recipient);
            }
        }
        if !via_domain {
            self.port
                .channels
                .update_ram_domain(|sd| sd.interrupt_ara_for(&recipient));
        }
        let (store, blocks, client) = target.parts(&mut self.port.channels)?;
        let read = c.p1 & 1 != 0;
        if !matches!(c.p1 & !1, 0x10 | 0x90)
            || c.p2 != store.next_block
            || (read && c.le != Some(256))
            || (!read && c.le.is_some())
        {
            return Err(Sw::PARAM);
        }
        if plain.is_empty() || store.segment.len() + plain.len() > MAX_SEGMENT {
            return Err(Sw::LENGTH);
        }
        let last = c.p1 & 0x80 != 0;
        store.next_block = if last {
            0
        } else {
            c.p2.checked_add(1).ok_or(Sw::PARAM)?
        };
        store.segment.extend_from_slice(plain);
        if !last && !Block::complete(&store.segment, read) {
            return Ok((vec![], 0x9000));
        }
        let command = core::mem::take(&mut store.segment);
        let mut body = command.as_slice();
        let block = Block::strip(&mut body)?;
        if block.is_none() && matches!(*blocks, Blocks::Writing { .. }) {
            return Err(Sw::CONDITIONS);
        }
        if let (true, Some(block)) = (read, block) {
            let response = match wire::single(body)? {
                (tag @ (0xf3 | 0xf4), data) => Some(management_rules(
                    rules,
                    &profile.details.ara_client_registry,
                    client,
                    tag,
                    data,
                )?),
                (0xf5, []) => None,
                (0xf5, _) => return Err(Sw::DATA),
                _ => return Err(Sw::CONDITIONS),
            };
            store.pages = Pages::default();
            return Ok((blocks.read(block, response)?, 0x9000));
        }
        if read {
            let (tag, data) = wire::single(body)?;
            if tag == 0xf5 && matches!(*blocks, Blocks::Reading { .. } | Blocks::Stale) {
                return Err(Sw::CONDITIONS);
            }
            *blocks = Blocks::Idle;
            if tag != 0xf5 {
                store.pages = Default::default();
            }
            match (tag, data) {
                (tag @ (0xf3 | 0xf4), data) => store.pages.start(management_rules(
                    rules,
                    &profile.details.ara_client_registry,
                    client,
                    tag,
                    data,
                )?),
                (0xf5, []) => (),
                (0xf6, []) if client.is_none() => {
                    let ids: Vec<_> = rules.client_aids().flat_map(|aid| tlv(0x4f, aid)).collect();
                    store.pages.start(tlv(0xff70, &ids));
                }
                (0xf8, []) if client.is_none() => store
                    .pages
                    .start(tlv(0xff7f, &self.port.ara_device_configs.concat())),
                _ => return Err(Sw::DATA),
            }
            return Ok((store.pages.page(256, Sw(0x6984))?, 0x9000));
        }
        let assembled;
        let edit = if let Some(block) = block {
            match blocks.write(block, body)? {
                Write::Pending(status) => return Ok((vec![], status)),
                Write::Commit(bytes) => {
                    assembled = bytes;
                    assembled.as_slice()
                }
            }
        } else {
            body
        };
        let (updated, status) = if let Some(aid) = client {
            if edit.first() == Some(&0xf0)
                && profile.image.native_application_state(ARA_M_AID) == Some(0x87)
            {
                return Err(Sw::CONDITIONS);
            }
            let (updated, status) = rsp.edit_ara_client(&id, aid, rules, edit)?;
            let delta = updated.client_storage() as i32 - rules.client_storage() as i32;
            // The backend verifies available NVM before committing the edit.
            let size = profile
                .details
                .size
                .checked_add_signed(delta)
                .ok_or(Sw(0x6581))?;
            let free = self
                .free_nvm_bytes
                .checked_add_signed(-delta)
                .ok_or(Sw(0x6581))?;
            profile.details.size = size;
            self.free_nvm_bytes = free;
            (updated, status)
        } else {
            let available = self.free_nvm_bytes.min(u32::MAX - profile.details.size);
            let limit = profile.image.ara_master_limit(available);
            let result = rsp.edit_ara(&id, rules, edit, limit)?;
            if limit.is_some() {
                let previous = profile.image.profile_memory_charge().nonvolatile;
                profile
                    .image
                    .set_ara_master_size(result.0.master().len())
                    .map_err(|_| Sw(0x6a84))?;
                let next = profile.image.profile_memory_charge().nonvolatile;
                // The old charge is part of the installed size and the backend
                // limited growth to the free bytes plus that charge.
                profile.details.size = profile.details.size - previous + next;
                self.free_nvm_bytes = self.free_nvm_bytes - next.saturating_sub(previous)
                    + previous.saturating_sub(next);
            }
            result
        };
        // Re-registering an existing client or naming a missing one must leave
        // concurrent device and management readers on their current page.
        if edit.first() == Some(&0xf7) && updated.refresh == rules.refresh {
            return Ok((vec![], status));
        }
        *rules = updated;
        self.port.channels.invalidate_ara_readers();
        if let StoreTarget::Remote(sd) = target {
            sd.invalidate_ara();
        }
        if let Some(block) = block {
            let (_, blocks, _) = target.parts(&mut self.port.channels)?;
            *blocks = Blocks::committed(block, body, status);
        }
        Ok((vec![], status))
    }
}

impl super::security_domain::DomainChannel {
    pub(super) fn interrupt_ara_for(&mut self, recipient: &[u8]) {
        if self.ara_recipient == recipient {
            self.interrupt_ara();
        }
    }

    pub(super) fn interrupt_ara(&mut self) {
        if matches!(
            self.personalization,
            Some(super::security_domain::Personalization::Ara(_))
        ) {
            self.personalization = None;
        }
        self.ara_blocks = Blocks::Idle;
    }

    fn invalidate_ara(&mut self) {
        self.ara_blocks.invalidate();
        if let Some(store) = self.personalization.as_mut().and_then(|p| p.ara()) {
            store.pages.invalidate();
        }
    }
}

impl super::rfm::ChannelSlots {
    pub(super) fn invalidate_ara_readers(&mut self) {
        for channel in self.iter_mut().flatten() {
            if let Some(reader) = channel.ara.as_mut().filter(|ara| !ara.card_wide) {
                reader.invalidate_rules();
            }
            if let Some(sd) = &mut channel.domain {
                sd.invalidate_ara();
            }
        }
        self.update_ram_domain(super::security_domain::DomainChannel::invalidate_ara);
    }
}
