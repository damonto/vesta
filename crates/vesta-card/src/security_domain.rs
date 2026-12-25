//! Direct management of an enabled Profile's SAIP Security Domain.
use super::{tlv, wire, AraSession, Card, CardBackend, CardProfile, Channel, Command, Result, Sw};
use alloc::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    vec,
    vec::Vec,
};
use vesta_profile::security_domain::SecurityDomain;

pub(super) mod applet;
mod changes;
mod content;
mod data;
mod delegation;
pub(crate) mod http;
mod keys;
mod lifecycle;
mod personalization;
mod registry;
mod scp11;
mod self_deletion;
pub(super) mod transaction;

pub(super) use data::domain_data;
use data::recognition_data;
use lifecycle::DomainChange;
use personalization::start_personalization;
pub(super) use personalization::{Personalization, StoreAuthority};
pub(super) use registry::{get_status, registry_status, RegistryScope};
use registry::{has_global_registry, visible_entries, RegistryObject};
pub(crate) use scp11::data as scp11_data;

impl CardProfile {
    pub(super) fn registry_entries<'a>(
        &'a self,
        session: vesta_profile::AppletSession<'a>,
    ) -> impl Iterator<Item = (&'a [u8], bool)> + 'a {
        let domains = self
            .image
            .security_domains()
            .map(|sd| (sd.aid, matches!(sd.life_cycle, 7 | 15)));
        let applets = self
            .image
            .applets
            .iter()
            .map(move |app| (app.aid(), app.selectable_on(session)));
        let ara = self.has_ara_master().then(|| {
            (
                super::ARA_M_AID,
                self.image.native_application_state(super::ARA_M_AID) != Some(0x87),
            )
        });
        let clients = self
            .details
            .ara
            .iter()
            .flat_map(|rules| rules.provider_aids())
            .map(move |aid| (aid, !self.details.ara_client_registry.is_locked(aid)));
        let rfm = self
            .image
            .rfm_instances()
            .map(|instance| (instance.aid, false));
        let directories = self.image.application_aids().map(|aid| (aid, true));
        domains
            .chain(applets)
            .chain(ara)
            .chain(clients)
            .chain(rfm)
            .chain(directories)
    }

    /// TS 102 226 §10.2 binds the outer packet to the nearest OTA ancestor.
    /// The packet's requested key version is checked only after selecting that owner.
    pub fn confidential_ram_owner(
        &self,
        domain: &SecurityDomain<'_>,
        backend: &mut dyn CardBackend,
    ) -> Result<Option<SecurityDomain<'_>>> {
        if !domain.supports_scp03_challenge(8) && !domain.supports_scp03_challenge(16) {
            return Ok(None);
        }
        let ancestry = self
            .image
            .domain_ancestry(domain.aid)
            .map_err(|_| Sw::CONDITIONS)?;
        let iccid = self.wire_iccid();
        for aid in ancestry {
            let sd = self
                .image
                .security_domains()
                .find(|sd| sd.aid == aid)
                .ok_or(Sw::CONDITIONS)?;
            if !matches!(sd.life_cycle, 7 | 15) {
                return Err(Sw::CONDITIONS);
            }
            if sd.supports_scp80()
                && ((1..=15).any(|v| sd.scp80_keyset(v).is_some())
                    || backend
                        .transport_key_slots(&iccid, aid)?
                        .iter()
                        .any(|(_, _, mask)| mask & 2 != 0))
            {
                return Ok((aid != domain.aid).then_some(sd));
            }
        }
        Ok(None)
    }

    /// TS 102 226 §6.1 uses the closest suitable ancestor as the receiving entity.
    /// The addressed domain retains its own minimum security level and registry visibility.
    pub fn initial_ram_owner(
        &self,
        domain: &SecurityDomain<'_>,
        version: u8,
        backend: &mut dyn CardBackend,
    ) -> Result<Option<SecurityDomain<'_>>> {
        let iccid = self.wire_iccid();
        if domain.life_cycle != 7
            || domain.has_provisioned_keys()
            || !domain.supports_scp80()
            || keys::has_stored_keys(&iccid, domain.aid, backend)?
        {
            return Ok(None);
        }
        let chain = self
            .image
            .domain_ancestry(domain.aid)
            .map_err(|_| Sw::CONDITIONS)?;
        let mut ancestors = chain.into_iter().skip(1).peekable();
        for parent in self.image.security_domains().rev() {
            if ancestors.peek() != Some(&parent.aid) {
                continue;
            }
            ancestors.next();
            if !matches!(parent.life_cycle, 7 | 15) {
                return Err(Sw::CONDITIONS);
            }
            if parent.supports_scp80()
                && (parent.scp80_keyset(version).is_some()
                    || backend
                        .transport_key_slots(&iccid, parent.aid)?
                        .iter()
                        .any(|(v, _, mask)| *v == version && mask & 2 != 0))
            {
                return Ok(Some(parent));
            }
        }
        Ok(None)
    }
}

// SGP.23-1 INSTALL_PERSO_RES_ISDP (SGP.22 §5.4.1).
const PROFILE_ISDP: [u8; 16] = [
    0xa0, 0, 0, 5, 0x59, 0x10, 0x10, 0xff, 0xff, 0xff, 0xff, 0x89, 0, 0, 0x0f, 0,
];

pub(super) struct SelectionCandidate {
    pub(super) aid: Vec<u8>,
    pub(super) selectable: bool,
}

pub(super) enum ImplicitSelection {
    Ara,
    Applet(usize),
    Domain(Vec<u8>),
}

impl crate::PortSession {
    fn rfm_in_use(&self, aid: &[u8]) -> bool {
        self.channels.uses_rfm(aid)
            || self.push.as_ref().is_some_and(|push| push.uses_rfm(aid))
            || self.suspended_ota.as_ref().is_some_and(|s| s.uses_rfm(aid))
            || self.cat_tp.as_ref().is_some_and(|tp| tp.uses_rfm(aid))
            || self
                .pending_scp81
                .iter()
                .any(|session| session.uses_rfm(aid))
    }
}

impl CardProfile {
    pub(super) fn ara_target_locked(&self, aid: &[u8]) -> bool {
        self.image.native_application_state(aid) == Some(0x87)
            || self.details.ara_client_registry.is_locked(aid)
    }

    fn ara_client_state(&self, aid: &[u8]) -> Option<u8> {
        self.details
            .ara
            .as_ref()
            .filter(|rules| rules.has_client(aid))
            .map(|_| {
                if self.details.ara_client_registry.is_locked(aid) {
                    0x87
                } else {
                    7
                }
            })
    }

    pub(super) fn implicit_selection(&self, channel: u8) -> Result<Option<ImplicitSelection>> {
        // GP §§6.4.1 and 6.4.2.2: consult the basic-channel registration
        // when the new channel has none. The issuer holds the default.
        let Some(aid) = self
            .image
            .implicit_application(channel)
            .or_else(|| self.image.implicit_application(0))
            .or_else(|| self.image.security_domains().next().map(|sd| sd.aid))
        else {
            return Ok(None);
        };
        if let Some((index, app)) = self
            .image
            .applets
            .iter()
            .enumerate()
            .find(|(_, app)| app.aid() == aid)
        {
            if !app.is_locked() {
                return Ok(Some(ImplicitSelection::Applet(index)));
            }
        } else if let Some(state) = self.image.native_application_state(aid) {
            if state & 0x80 == 0 {
                if aid == super::ARA_M_AID && state == 7 && self.has_ara_master() {
                    return Ok(Some(ImplicitSelection::Ara));
                }
                // An RFM in INSTALLED state cannot be selected on a terminal channel.
                return Err(Sw::CONDITIONS);
            }
        } else {
            let sd = self
                .image
                .security_domains()
                .find(|sd| sd.aid == aid)
                .ok_or(Sw::CONDITIONS)?;
            if sd.life_cycle & 0x80 == 0 {
                return Ok(Some(ImplicitSelection::Domain(aid.into())));
            }
        }
        // GP §§6.4.2.2 and 6.6: a locked registration falls back to the
        // Final Application. Its default holder is the Issuer Security Domain.
        let final_domain = self
            .image
            .security_domains()
            .find(|sd| sd.privileges.get(1).is_some_and(|b| b & 2 != 0))
            .or_else(|| self.image.security_domains().next())
            .ok_or(Sw::CONDITIONS)?;
        Ok(Some(ImplicitSelection::Domain(final_domain.aid.into())))
    }
}

#[derive(Default)]
pub(super) struct DomainChannel {
    secure: Option<AraSession>,
    content_transaction: bool,
    pub(super) scp11: scp11::Certificates,
    aborted: bool,
    // A channel borrowed from this parent can only install the first complete key set.
    initial_owner: Option<Vec<u8>>,
    load: Option<content::Load>,
    management_chain: Option<ManagementChain>,
    pub(super) personalization: Option<Personalization>,
    next: Option<RegistryCursor>,
    pub(super) ara_blocks: super::ara::Blocks,
    // E7 transfers may outlive INSTALL [for personalization], but stay bound to one ARA.
    pub(super) ara_recipient: Vec<u8>,
}

/// GP §11.1.5.1 chains the command *after* applying secure messaging.
struct ManagementChain {
    header: [u8; 4],
    data: Vec<u8>,
}

impl ManagementChain {
    fn matches(&self, c: &Command) -> bool {
        self.header == [c.cla, c.ins, c.p1 & 0x7f, c.p2]
    }
}

struct RegistryCursor {
    subset: u8,
    tagged: bool,
    query: Vec<u8>,
    position: usize,
}

impl DomainChannel {
    pub(super) fn interrupt_command(&mut self) {
        let aborted = self.aborted || self.secure.is_some();
        *self = Self {
            aborted,
            ..Default::default()
        };
    }

    pub(super) fn can_suspend(&self) -> bool {
        !self.aborted && self.secure.is_none() && self.scp11.is_idle() && !self.retained_by_ram()
    }

    pub(super) fn awaiting_management_block(&self) -> bool {
        self.management_chain.is_some()
    }

    // TS 102 226 §8.2.1.0 limits expanded RAM script chaining to confidential
    // management and STORE DATA. Compact sessions have their own rules.
    pub(super) fn into_script_chain(mut self) -> Self {
        self.next = None;
        self.management_chain = None;
        self.load = self.load.filter(|load| load.ciphered);
        self
    }

    pub(super) fn retained_by_ram(&self) -> bool {
        self.awaiting_management_block()
            || self.load.is_some()
            || self.next.is_some()
            || self.personalization.is_some()
            || !matches!(self.ara_blocks, super::ara::Blocks::Idle)
    }

    pub(super) fn finish_registry_query(&mut self) {
        self.next = None;
    }

    pub(super) fn check_management_continuation(
        &mut self,
        command: Option<&Command>,
    ) -> Result<()> {
        if self
            .management_chain
            .as_ref()
            .is_some_and(|chain| !command.is_some_and(|c| chain.matches(c)))
        {
            self.management_chain = None;
            // Let the parser report a malformed APDU's own status.
            if command.is_some() {
                return Err(Sw::CONDITIONS);
            }
        }
        Ok(())
    }

    pub(super) fn interrupt_load(&mut self) {
        self.load = None;
    }

    pub(super) fn continues_load(cmd: &Command<'_>) -> bool {
        cmd.ins == 0xe8 || matches!((cmd.ins, cmd.p1 & 0x7f, cmd.p2), (0xe6, 0x0e, 3))
    }

    pub(super) fn abort_content(&mut self) {
        self.load = None;
        self.management_chain = None;
    }

    fn management_data<'a>(
        &mut self,
        c: &Command<'a>,
        limit: usize,
    ) -> Result<Option<Cow<'a, [u8]>>> {
        let previous = self.management_chain.take();
        if c.data.len() > 255 && (previous.is_some() || c.p1 & 0x80 != 0) {
            return Err(Sw::LENGTH);
        }
        if previous.is_none() && c.p1 & 0x80 == 0 {
            return Ok(Some(Cow::Borrowed(c.data)));
        }
        let operation = c.p1 & 0x7f;
        let valid_delete = c.ins == 0xe4 && (c.p2 & 0x40 == 0 || c.p2 == 0x40);
        if !valid_delete
            && !matches!(
                (c.ins, operation, c.p2),
                (0xd8, 0 | 0x30..=0x3f, 1..=3 | 0x81 | 0x82)
                    | (0xe6, 2 | 4 | 8 | 12 | 0x10 | 0x20 | 0x40, 0)
                    | (0xe6, 0x0e, 1 | 3)
            )
        {
            return Err(Sw::PARAM);
        }
        let mut chain = previous.unwrap_or_else(|| ManagementChain {
            header: [c.cla, c.ins, operation, c.p2],
            data: Vec::new(),
        });
        if c.data.is_empty() {
            return Err(Sw::DATA);
        }
        if c.data.len() > limit - chain.data.len() {
            return Err(Sw::PARAM);
        }
        chain.data.extend_from_slice(c.data);
        if c.p1 & 0x80 == 0 {
            Ok(Some(Cow::Owned(chain.data)))
        } else {
            self.management_chain = Some(chain);
            Ok(None)
        }
    }
}

fn registry_error(error: vesta_profile::Error) -> Sw {
    match error {
        vesta_profile::Error::Limit | vesta_profile::Error::InsufficientMemory => Sw(0x6a84),
        vesta_profile::Error::Conflict => Sw::CONDITIONS,
        _ => Sw::DATA,
    }
}

impl Card {
    pub(super) fn domain(&self, aid: &[u8]) -> Option<SecurityDomain<'_>> {
        self.active_profile()?
            .image
            .security_domains()
            .find(|sd| sd.aid == aid)
    }

    /// None leaves selection to the current application or UICC file system.
    /// A locked current application is routed once to end its session.
    pub(super) fn registry_candidates(
        &self,
        channel: usize,
        c: &Command,
    ) -> Result<Option<Vec<SelectionCandidate>>> {
        let ch = self.port.channels[channel].as_ref();
        let profile = self.profiles.active(self.port.number);
        if c.data.is_empty() {
            ch.ok_or(Sw(0x6881))?;
            if c.le != Some(256) || c.extended {
                return Err(Sw::LENGTH);
            }
            let issuer = profile
                .and_then(|p| p.image.security_domains().next())
                .ok_or(Sw::NOT_FOUND)?;
            return Ok(Some(vec![SelectionCandidate {
                aid: issuer.aid.into(),
                selectable: true,
            }]));
        }
        let other_channels = self.other_applet_channels(channel);
        let session = vesta_profile::AppletSession {
            other_channels: &other_channels,
            ..self.transport.into()
        };
        let isdr = (!self.mep_mode.dedicated_isdr() || self.port.number == 0).then(|| {
            (
                super::ISDR.as_slice(),
                !self.isdr_selected_elsewhere(channel),
            )
        });
        let card_master = self.card_ara.as_ref().map(|_| (super::ARA_M_AID, true));
        let platform = isdr
            .into_iter()
            .chain([(super::ECASD.as_slice(), true)])
            .chain(card_master);
        let current = ch.and_then(|ch| match ch.platform {
            Some(super::PlatformDomain::Isdr) => Some(super::ISDR.as_slice()),
            Some(super::PlatformDomain::Ecasd) => Some(super::ECASD.as_slice()),
            None if !ch.aid.is_empty() => Some(ch.aid.as_slice()),
            None => None,
        });
        let mut searching = c.p2 == 0 || current.is_none();
        let mut blocked = false;
        let mut candidates = Vec::new();
        let entries = profile
            .into_iter()
            .flat_map(|profile| profile.registry_entries(session))
            .filter(|(aid, _)| card_master.is_none() || *aid != super::ARA_M_AID);
        for (aid, selectable) in platform.chain(entries) {
            if searching && aid.starts_with(c.data) {
                if selectable || current == Some(aid) {
                    candidates.push(SelectionCandidate {
                        aid: aid.into(),
                        selectable,
                    });
                } else {
                    blocked = true;
                }
            }
            searching |= current == Some(aid);
        }
        if !candidates.is_empty() {
            return Ok(Some(candidates));
        }
        if blocked || c.p2 == 2 {
            ch.ok_or(Sw(0x6881))?;
            return Err(if blocked {
                Sw::CONDITIONS
            } else {
                Sw::NOT_FOUND
            });
        }
        Ok(None)
    }

    pub(super) fn activate_domain(&mut self, i: usize, aid: &[u8]) -> Result<()> {
        let domain = self.domain(aid).ok_or(Sw::NOT_FOUND)?;
        if !matches!(domain.life_cycle, 7 | 15) {
            if domain.life_cycle & 0x80 != 0
                && self.port.channels[i]
                    .as_ref()
                    .is_some_and(|ch| ch.aid == aid)
            {
                self.port.channels.set(i, Default::default());
                self.release_application(aid);
            }
            return Err(Sw::CONDITIONS);
        }
        // Selecting the SD on any channel ends its application personalization session.
        self.port.channels.end_ram_personalization(aid);
        for ch in self
            .port
            .channels
            .iter_mut()
            .flatten()
            .filter(|ch| ch.aid == aid)
        {
            if let Some(sd) = &mut ch.domain {
                sd.personalization = None;
            }
        }
        self.port.channels.set(
            i,
            Channel {
                domain: Some(DomainChannel::default()),
                aid: aid.into(),
                ..Channel::default()
            },
        );
        Ok(())
    }

    pub(super) fn select_domain(&mut self, i: usize, c: &Command) -> Result<Vec<u8>> {
        if c.p2 == 0x0c {
            self.activate_domain(i, c.data)?;
            return Ok(Vec::new());
        }
        let profile = self.active_profile().ok_or(Sw::NOT_FOUND)?;
        let domain = self.domain(c.data).ok_or(Sw::NOT_FOUND)?;
        let objects = profile
            .image
            .management_data(&domain)
            .map_err(|_| Sw::DATA)?;
        // GP §11.9.3.1: only template 73 from Card Data belongs in the FCI.
        let mut proprietary = Vec::new();
        if let Some(mut data) = objects.recognition {
            while !data.is_empty() {
                let tag = wire::read_tag(&mut data)?;
                let value = wire::take_value(&mut data)?;
                if tag == Some(0x73) {
                    wire::put(&mut proprietary, 0x73, value);
                    break;
                }
            }
        } else {
            proprietary = recognition_data(&domain)?;
        }
        wire::put(&mut proprietary, 0x9f65, &[0xff]);
        let mut fields = tlv(0x84, c.data);
        wire::put(&mut fields, 0xa5, &proprietary);
        self.activate_domain(i, c.data)?;
        Ok(tlv(0x6f, &fields))
    }

    pub(super) fn put_scp03_keys(
        &mut self,
        index: usize,
        aid: &[u8],
        c: &Command<'_>,
        session: &dyn crate::AraManagement,
        initial: bool,
        rsp: &mut dyn CardBackend,
    ) -> Result<Vec<u8>> {
        let profile = &mut self.profiles[index];
        let domain = profile
            .image
            .security_domains()
            .find(|d| d.aid == aid)
            .ok_or(Sw::CONDITIONS)?;
        let automatic = initial
            && domain
                .personalized_by_first_scp03_set()
                .map_err(|_| Sw::DATA)?;
        // Reserve space for the GP lifecycle marker before committing keys.
        let lifecycle_bytes = if automatic { 2 + aid.len() as u32 } else { 0 };
        let available = self
            .free_nvm_bytes
            .min(u32::MAX - profile.details.size)
            .checked_sub(lifecycle_bytes)
            .ok_or(Sw(0x6a84))?;
        let available = profile
            .image
            .domain_private_nvm_capacity(aid, available)
            .map_err(|_| Sw::DATA)?;
        let (data, bytes) = keys::put(
            &domain,
            &profile.wire_iccid(),
            c,
            c.data,
            session,
            rsp,
            keys::UpdateLimits { available, initial },
        )?;
        let charge = profile
            .image
            .charge_domain_keys(aid, bytes)
            .map_err(|_| Sw(0x6581))?;
        profile.details.size += charge;
        self.free_nvm_bytes -= charge;
        if automatic {
            DomainChange::Personalize.apply(
                profile,
                aid,
                self.transport,
                &mut self.free_nvm_bytes,
            )?;
        }
        Ok(data)
    }

    pub(super) fn manage_domain(
        &mut self,
        i: usize,
        c: &Command,
        protected: bool,
        rsp: &mut impl CardBackend,
    ) -> Result<(Vec<u8>, u16, bool)> {
        let mut accepted = None;
        let result = self.domain_command(i, c, protected, rsp, &mut accepted);
        let Some(session) = accepted else {
            return result.map(|(data, sw)| (data, sw, false));
        };
        // BEGIN and END protect their own replies at the previous security level.
        // EXTERNAL AUTHENTICATE and intermediate command blocks have no R-MAC.
        let authenticated = session.current_security_level() & 0x10 != 0;
        let result = match result {
            Ok((data, sw)) if matches!(c.ins, 0x78 | 0x7a) => {
                let has_mac = !data.is_empty();
                Ok((data, sw, has_mac))
            }
            Ok((data, sw)) if c.ins != 0x82 && matches!(sw, 0x9000 | 0x6200..=0x63ff) => session
                .protect_response(data, sw)
                .map(|data| (data, sw, authenticated)),
            Err(Sw(sw @ 0x6200..=0x63ff)) => session
                .protect_response(Vec::new(), sw)
                .map(|data| (data, sw, authenticated)),
            other => other.map(|(data, sw)| (data, sw, false)),
        };
        // A self-lock consumes its last authenticated command and reply.
        let unlocked = self.port.channels[i]
            .as_ref()
            .and_then(|ch| self.domain(&ch.aid))
            .is_some_and(|domain| domain.life_cycle & 0x80 == 0);
        if let Some(sd) = self.port.channels[i]
            .as_mut()
            .and_then(|ch| ch.domain.as_mut())
        {
            if c.ins == 0xd8 && result.is_ok() && sd.initial_owner.is_some() {
                sd.initial_owner = None;
            } else if unlocked {
                sd.secure = Some(session);
            }
        }
        result
    }

    fn domain_command(
        &mut self,
        i: usize,
        c: &Command,
        protected: bool,
        rsp: &mut impl CardBackend,
        accepted: &mut Option<AraSession>,
    ) -> Result<(Vec<u8>, u16)> {
        let memory = (self.free_nvm_bytes, self.free_ram_bytes);
        // With an inferred KVN the CRT selects the SD key and P2 is ignored.
        let mutual = c.is_scp11_mutual();
        let other_scp11c = mutual
            && self.port.channels[i].as_ref().is_some_and(|selected| {
                self.scp11c_domains_except(i)
                    .any(|domain| domain == selected.aid)
            });
        let channel = self.port.channels[i].as_mut().ok_or(Sw::CONDITIONS)?;
        let state = channel.domain.as_mut().ok_or(Sw::CONDITIONS)?;
        if !protected || c.ins == 0x82 {
            state.ara_blocks = Default::default();
        }
        let session = state.secure.take();
        if mutual || c.ins == 0x50 {
            state.content_transaction = false;
        }
        if !protected && (c.ins == 0x50 || mutual) {
            state.aborted = false;
        } else if state.aborted {
            return Err(Sw(0x6982));
        }
        if mutual || c.ins == 0x2a {
            if let Err(sw) = c.check_scp11_length(self.transport) {
                state.scp11 = Default::default();
                return Err(sw);
            }
        } else {
            c.check_scp_initiation_length(self.transport)?;
        }
        let mut pending = state.load.take();
        if !protected || c.ins == 0x82 || (c.ins, c.p1) == (0xe6, 0x20) {
            state.personalization = None;
        }
        if !protected || c.ins != 0xf2 {
            state.next = None;
        }
        let index = self
            .profiles
            .active_index(self.port.number)
            .ok_or(Sw::CONDITIONS)?;
        let profile = &mut self.profiles[index];
        let domain = profile
            .image
            .security_domains()
            .find(|d| d.aid == channel.aid)
            .ok_or(Sw::CONDITIONS)?;
        if domain.life_cycle & 0x80 != 0 {
            return Err(Sw::CONDITIONS);
        }
        if mutual {
            let verified = state.scp11.consume()?;
            if c.p1 & 0x80 != 0 || c.p2 & 0x80 != 0 {
                return Err(Sw::PARAM);
            }
            let (new_session, response) = rsp.start_domain_scp11(
                &profile.image.scp11_domain(domain.aid).ok_or(Sw::UNKNOWN)?,
                [c.p1, c.p2],
                verified.as_deref(),
                c.data,
            )?;
            if other_scp11c && new_session.is_scp11c() {
                return Err(Sw::CONDITIONS);
            }
            state.initial_owner = None;
            state.secure = Some(new_session);
            return Ok((response, 0x9000));
        }
        if c.ins == 0x50 && !protected {
            if c.p2 != 0 {
                return Err(Sw::PARAM);
            }
            state.initial_owner = None;
            let parent = if domain.supports_scp03_challenge(c.data.len()) {
                keys::initial_owner(profile, &domain, rsp)?
            } else {
                None
            };
            let source = parent.as_ref().unwrap_or(&domain);
            let (session, response) = keys::start(source, &profile.wire_iccid(), c, rsp)?;
            state.initial_owner = parent.map(|sd| sd.aid.to_vec());
            state.secure = Some(session);
            return Ok((response, 0x9000));
        }
        let get_data = |data: &[u8], level, backend: &mut dyn CardBackend| {
            // ISO 7816-3 case 4S carries only Lc and data in the first T=0
            // TPDU. Use the original wire body, which can consist only of a MAC.
            let implicit_le = self.transport == vesta_profile::ApduTransport::T0
                && !c.extended
                && !c.data.is_empty();
            let query = Command {
                le: c.le.or(implicit_le.then_some(256)),
                ..*c
            };
            domain_data(profile, &domain, &query, data, level, memory, backend)
        };
        if !protected {
            let level = session.as_ref().map(|s| s.current_security_level());
            if level.is_some_and(|level| level & 1 != 0) {
                state.aborted = true;
                return Err(Sw(0x6982));
            }
            if c.ins == 0x2a {
                state.initial_owner = None;
                return state.scp11.submit(
                    c,
                    c.data,
                    &profile.image.scp11_domain(domain.aid).ok_or(Sw::UNKNOWN)?,
                    rsp,
                );
            }
            // An authenticated-only session may read public data without a MAC.
            // Keep the authorization for confidential data tied to a protected command.
            state.secure = session.filter(|s| s.current_security_level() == 0x80);
            if matches!(c.ins, 0xca | 0xcb) {
                let reported = (c.p1 == 0 && c.p2 == 0xd3).then_some(level).flatten();
                return get_data(c.data, reported, rsp);
            }
            return Err(Sw(0x6982));
        }
        let mut session = session.ok_or(Sw(0x6982))?;
        if let Some(owner) = &state.initial_owner {
            let parent = keys::initial_owner(profile, &domain, rsp)?;
            if !matches!(c.ins, 0x82 | 0xd8) || !parent.is_some_and(|sd| sd.aid == owner) {
                return Err(Sw(0x6982));
            }
        }
        let protected_data = if matches!(c.ins, 0xd8 | 0xe4 | 0xe6) {
            let level = session.current_security_level();
            if level & 1 == 0 || level & 0xc0 == 0 {
                return Err(Sw(0x6982));
            }
            // Individual SCP03 messages use short Lc. INSTALL supports up to
            // 65535 protected bytes when transmitted as a GP command chain.
            if c.data.len() > 255 {
                state.management_chain = None;
                return Err(Sw::LENGTH);
            }
            let limit = match c.ins {
                0xe4 if !delegation::delegated(&domain) && level & 0x40 == 0 => {
                    32 + session.command_mac_len()
                }
                0xd8 => 128 + session.command_mac_len(),
                _ => u16::MAX.into(),
            };
            let block = state.management_data(c, limit);
            match block {
                Ok(Some(data)) => data,
                incomplete => {
                    // No secure command has been consumed yet.
                    state.secure = Some(session);
                    if matches!(incomplete, Ok(None)) && DomainChannel::continues_load(c) {
                        state.load = pending;
                    }
                    return incomplete.map(|_| (Vec::new(), 0x9000));
                }
            }
        } else {
            Cow::Borrowed(c.data)
        };
        let plain = session
            .open([c.cla, c.ins, c.p1, c.p2], &protected_data)
            .inspect_err(|_| {
                state.aborted = true;
                state.personalization = None;
                state.management_chain = None;
            })?;
        let security_level = session.current_security_level();
        let token = if security_level & 0x40 == 0 {
            false
        } else if session.is_scp11c() {
            domain
                .privileges
                .get(1)
                .is_some_and(|flags| flags & 0x40 != 0)
                && content::presents_token(c, &plain, pending.as_ref())?
        } else {
            // GPCS §9.1.3.2: a non-owner needs Token Verification for content
            // management. The combined load/install token arrives on the final INSTALL.
            matches!(c.ins, 0xe6 | 0xe8) && (c.ins, c.p1) != (0xe6, 0x20)
                || c.ins == 0xe4 && plain.first() == Some(&0x4f) && c.p2 != 0x20
        };
        let cumulative_delete = (c.ins, c.p2) == (0xe4, 0x40);
        if !token || cumulative_delete {
            state
                .authorize(session.as_ref(), profile, domain.aid, c, &plain)
                .inspect_err(|_| {
                    state.interrupt_command();
                    state.aborted = true;
                })?;
        }
        let session = accepted.insert(session);
        if security_level == 0x80 && !matches!(c.ins, 0x82 | 0xca | 0x78 | 0x7a) {
            return Err(Sw(0x6982));
        }
        if matches!(c.ins, 0x78 | 0x7a) {
            let valid_le = if c.ins == 0x7a {
                c.le.is_none()
            } else {
                c.le == Some(256)
                    || (c.le.is_none() && self.transport == vesta_profile::ApduTransport::T0)
            };
            if !valid_le {
                return Err(Sw::LENGTH);
            }
            return Ok((
                session.response_security_control(c.ins, c.p1, c.p2, &plain)?,
                0x9000,
            ));
        }
        if c.ins == 0xd8 {
            if !matches!(c.p2, 1..=3 | 0x81 | 0x82) {
                return Err(Sw::PARAM);
            }
            if c.le.is_some_and(|le| le != 256)
                || (c.le.is_none() && self.transport != vesta_profile::ApduTransport::T0)
            {
                return Err(Sw::LENGTH);
            }
            let initial = state.initial_owner.is_some();
            let aid = channel.aid.clone();
            let plain = Command { data: &plain, ..*c };
            let data = self.put_scp03_keys(index, &aid, &plain, session.as_ref(), initial, rsp)?;
            return Ok((data, 0x9000));
        }
        if c.ins == 0x12 {
            if !session.is_scp11c() {
                return Err(Sw(0x6d00));
            }
            if !plain.is_empty() || c.le.is_some() {
                return Err(Sw::LENGTH);
            }
            let key = (self.port.number, i as u8);
            match (c.p1, c.p2, state.content_transaction) {
                (0, 0x80, false) => {
                    self.content_transactions.begin(key, profile.wire_iccid());
                    state.content_transaction = true;
                }
                (0, 0x80, true) => {
                    accepted.take();
                    state.interrupt_command();
                    state.aborted = true;
                    return Err(Sw::CONDITIONS);
                }
                (0, 0x81, true) => {
                    self.free_nvm_bytes += self.content_transactions.commit(key);
                    state.content_transaction = false;
                }
                (0, 0x81, false) => return Err(Sw::CONDITIONS),
                _ => return Err(Sw::PARAM),
            }
            return Ok((Vec::new(), 0x9000));
        }
        if c.ins == 0x2a {
            return state.scp11.submit(
                c,
                &plain,
                &profile.image.scp11_domain(domain.aid).ok_or(Sw::UNKNOWN)?,
                rsp,
            );
        }
        if c.ins == 0xca {
            return get_data(&plain, Some(security_level), rsp);
        }
        if c.ins == 0x82 {
            return Ok((Vec::new(), 0x9000));
        }
        if (c.ins, c.p1) == (0xe6, 0x20) {
            start_personalization(state, profile, &domain, c, &plain)?;
            return Ok((alloc::vec![0], 0x9000));
        }
        if c.ins == 0xe2 {
            let aid = domain.aid.to_vec();
            let target = super::ara::StoreTarget::Terminal(i);
            // T=0 omits Le in the case-4 input TPDU. GP P1.b1 supplies the case.
            let le = c.le.or_else(|| {
                (self.transport == vesta_profile::ApduTransport::T0 && c.p1 & 1 != 0).then_some(256)
            });
            return self.domain_store(
                index,
                target,
                &aid,
                &Command {
                    data: &plain,
                    le,
                    ..*c
                },
                StoreAuthority {
                    authenticated: true,
                    owner: security_level & 0x80 != 0,
                    scp11c: session.is_scp11c(),
                },
                rsp,
            );
        }
        if c.ins == 0xf0 {
            let actor = domain.aid.to_vec();
            self.set_registry_status(index, &actor, &Command { data: &plain, ..*c }, rsp)?;
            return Ok((Vec::new(), 0x9000));
        }
        if c.ins == 0xe4 && c.p2 == 0x20 {
            if c.p1 != 0 {
                return Err(Sw::PARAM);
            }
            if security_level & 0x80 == 0 {
                return Err(Sw(0x6982));
            }
            let (tag, aid) = wire::single(&plain)?;
            if tag != 0x4f || aid != domain.aid {
                return Err(Sw::DATA);
            }
            if !profile.image.domain_created_in_scp11c(aid) {
                return Err(Sw::CONDITIONS);
            }
            self.delete_hierarchy(index, Some(i), aid, rsp)?;
            accepted.take();
            self.port.channels.set(i, Channel::default());
            return Ok((Vec::new(), 0x9000));
        }
        if c.ins == 0xe4 {
            if cumulative_delete && !session.is_scp11c() {
                return Err(Sw(0x6982));
            }
            let (deletion, receipt) =
                content::managed_deletion(rsp, &domain, profile, c, &plain, token)?;
            self.delete_registry_entry(index, deletion, i as u8, rsp)?;
            return Ok((delegation::finish(rsp, receipt)?, 0x9000));
        }
        if matches!(c.ins, 0xe6 | 0xe8) {
            let prepared =
                content::Prepared::new(rsp, profile, &domain, c, &plain, pending.as_ref(), token)?;
            let record = content::command_prepared(
                rsp,
                &domain,
                profile,
                c,
                &prepared,
                memory,
                &mut pending,
            )?;
            state.load = pending;
            if let Some(mut record) = record {
                if session.is_scp11c() {
                    record.mark_scp11c_creation();
                }
                let installed = self.content_transactions.prepare(
                    profile.wire_iccid(),
                    state
                        .content_transaction
                        .then_some((self.port.number, i as u8)),
                    &record,
                )?;
                let reserved = transaction::reserve(&installed);
                self.free_nvm_bytes = self
                    .free_nvm_bytes
                    .checked_sub(reserved)
                    .ok_or(Sw(0x6a84))?;
                if let Err(error) = self.apply_registry_change(index, record, None) {
                    self.free_nvm_bytes += reserved;
                    return Err(error);
                }
                self.content_transactions
                    .mark((self.port.number, i as u8), installed);
            }
            return Ok((delegation::finish(rsp, prepared.receipt)?, 0x9000));
        }
        get_status(state, &domain, profile, c, &plain)
    }

    pub(super) fn remote_content(
        &mut self,
        index: usize,
        actor: &[u8],
        cmd: &Command,
        state: &mut DomainChannel,
        authenticated: bool,
        rsp: &mut dyn CardBackend,
    ) -> Result<Vec<u8>> {
        let profile = &self.profiles[index];
        let domain = profile
            .image
            .security_domains()
            .find(|sd| sd.aid == actor)
            .ok_or(Sw::CONDITIONS)?;
        let data = if matches!(cmd.ins, 0xe4 | 0xe6) {
            let limit = if cmd.ins == 0xe4 && !delegation::delegated(&domain) {
                18
            } else {
                u16::MAX.into()
            };
            let Some(data) = state.management_data(cmd, limit)? else {
                return Ok(Vec::new());
            };
            data
        } else {
            Cow::Borrowed(cmd.data)
        };
        if (cmd.ins, cmd.p1) == (0xe6, 0x20) {
            state.personalization = None;
            state.load = None;
            start_personalization(state, profile, &domain, cmd, &data)?;
            if !authenticated
                && matches!(state.personalization, Some(Personalization::Applet { .. }))
            {
                state.personalization = None;
                return Err(Sw(0x6982));
            }
            return Ok(alloc::vec![0]);
        }
        if cmd.ins == 0xe4 {
            if cmd.p2 == 0x40 {
                return Err(Sw::PARAM);
            }
            let (deletion, receipt) =
                content::managed_deletion(rsp, &domain, profile, cmd, &data, false)?;
            let interrupts_ara = deletion.target == content::DeleteTarget::AraMaster
                || deletion.target == content::DeleteTarget::AraClient
                    && state.ara_recipient == deletion.aid;
            self.delete_registry_entry(index, deletion, 0, rsp)?;
            if interrupts_ara {
                state.interrupt_ara();
            }
            return delegation::finish(rsp, receipt);
        }
        let mut load = state.load.take();
        let prepared =
            content::Prepared::new(rsp, profile, &domain, cmd, &data, load.as_ref(), false)?;
        let record = content::command_prepared(
            rsp,
            &domain,
            profile,
            cmd,
            &prepared,
            (self.free_nvm_bytes, self.free_ram_bytes),
            &mut load,
        )?;
        if let Some(record) = record {
            self.content_transactions
                .prepare(profile.wire_iccid(), None, &record)?;
            self.apply_registry_change(index, record, Some(state))?;
        }
        state.load = load;
        delegation::finish(rsp, prepared.receipt)
    }
}

#[cfg(test)]
mod registry_tests;
#[cfg(test)]
mod test_support;
