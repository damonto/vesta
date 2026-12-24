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
mod content;
mod delegation;
pub(crate) mod http;
mod keys;
mod scp11;
mod self_deletion;
pub(super) mod transaction;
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

pub(super) struct StoreAuthority {
    pub(super) authenticated: bool,
    pub(super) owner: bool,
    pub(super) scp11c: bool,
}

pub(super) enum Personalization {
    Ara(super::ara::Store),
    Applet {
        recipient: vesta_profile::PersonalizationTarget,
        next_block: u8,
    },
    Profile {
        data: Vec<u8>,
        next_block: u8,
    },
    Domain {
        data: Vec<u8>,
        next_block: u8,
        format: u8,
        remaining: usize,
        authenticated: bool,
        owner: bool,
    },
}
impl Personalization {
    pub(super) fn ara(&mut self) -> Option<&mut super::ara::Store> {
        match self {
            Self::Ara(store) => Some(store),
            Self::Profile { .. } | Self::Domain { .. } | Self::Applet { .. } => None,
        }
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

fn store_block(
    c: &Command,
    format: u8,
    data: &mut Vec<u8>,
    next_block: &mut u8,
) -> Result<Option<Vec<u8>>> {
    if c.p1 & 0x7f != format || c.p2 != *next_block || c.le.is_some() != (format & 1 != 0) {
        return Err(Sw::PARAM);
    }
    if c.data.is_empty() || data.len() + c.data.len() > super::MAX_SEGMENT {
        return Err(Sw::LENGTH);
    }
    data.extend_from_slice(c.data);
    if c.p1 & 0x80 == 0 {
        *next_block = next_block.checked_add(1).ok_or(Sw::PARAM)?;
        return Ok(None);
    }
    Ok(Some(core::mem::take(data)))
}

/// GP §11.11.2.3 permits splitting values, but each header belongs to one block.
fn domain_block_remainder(mut block: &[u8], mut remaining: usize, dgi: bool) -> Result<usize> {
    loop {
        if block.len() < remaining {
            return Ok(remaining - block.len());
        }
        block = &block[remaining..];
        if block.is_empty() {
            return Ok(0);
        }
        remaining = if dgi {
            let (id, length) =
                vesta_profile::security_domain::dgi_header(&mut block).map_err(|_| Sw::DATA)?;
            if id != 0x0070 {
                return Err(Sw::UNKNOWN);
            }
            length
        } else {
            wire::read_tag(&mut block)?;
            wire::take_length(&mut block)?
        };
    }
}

fn start_personalization(
    channel: &mut DomainChannel,
    profile: &CardProfile,
    domain: &SecurityDomain<'_>,
    c: &Command,
    plain: &[u8],
) -> Result<()> {
    if c.p2 != 0 {
        return Err(Sw::PARAM);
    }
    let [0, 0, length, rest @ ..] = plain else {
        return Err(Sw::DATA);
    };
    let (target, trailer) = rest
        .split_at_checked(usize::from(*length))
        .ok_or(Sw::DATA)?;
    if !(5..=16).contains(length) || trailer != [0; 3] {
        return Err(Sw::DATA);
    }
    let mno = profile
        .image
        .security_domains()
        .next()
        .ok_or(Sw::CONDITIONS)?;
    let mut recipient = None;
    let owner = if target == PROFILE_ISDP {
        mno.aid
    } else if target == super::ARA_M_AID && profile.has_ara_master() {
        if profile.image.native_application_state(target) == Some(0x87) {
            return Err(Sw::CONDITIONS);
        }
        profile.image.ara_security_domain().unwrap_or(mno.aid)
    } else if let Some(state) = profile.ara_client_state(target) {
        if state & 0x80 != 0 {
            return Err(Sw::CONDITIONS);
        }
        profile
            .details
            .ara_client_registry
            .owner(target)
            .unwrap_or(mno.aid)
    } else if let Some(app) = profile.image.applets.iter().find(|app| app.aid() == target) {
        if domain.privileges.get(1).copied().unwrap_or(0) & 0x80 == 0 {
            return Err(Sw(0x6982));
        }
        if app.is_locked() {
            return Err(Sw::CONDITIONS);
        }
        recipient = Some(app.personalization_target().ok_or(Sw::CONDITIONS)?);
        app.security_domain().unwrap_or(mno.aid)
    } else {
        return Err(Sw::UNKNOWN);
    };
    if owner != domain.aid {
        return Err(Sw(0x6982));
    }
    if domain.life_cycle != 15 || profile.image.management_restrictions(domain.aid) & 0x20 != 0 {
        return Err(Sw::CONDITIONS);
    }
    if channel.ara_recipient != target {
        channel.ara_blocks = Default::default();
        channel.ara_recipient.clear();
        if target != PROFILE_ISDP && recipient.is_none() {
            channel.ara_recipient.extend_from_slice(target);
        }
    }
    channel.personalization = Some(if let Some(recipient) = recipient {
        Personalization::Applet {
            recipient,
            next_block: 0,
        }
    } else if target == PROFILE_ISDP {
        Personalization::Profile {
            data: Vec::new(),
            next_block: 0,
        }
    } else {
        Personalization::Ara(Default::default())
    });
    Ok(())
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
        let profile = crate::CardProfile::active_on(&self.profiles, self.port.number);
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
                self.port.channels[i] = Some(Default::default());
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
        self.port.channels[i] = Some(Channel {
            domain: Some(DomainChannel::default()),
            aid: aid.into(),
            ..Channel::default()
        });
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
            .iter()
            .position(|p| p.enabled_on(self.port.number))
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
            self.port.channels[i] = Some(Channel::default());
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

    fn delete_registry_entry(
        &mut self,
        index: usize,
        deletion: content::Deletion,
        channel: u8,
        rsp: &mut dyn CardBackend,
    ) -> Result<()> {
        if deletion.target == content::DeleteTarget::Hierarchy {
            return self.delete_hierarchy(index, None, &deletion.aid, rsp);
        }
        let profile = &mut self.profiles[index];
        // Keep an endpoint in use until its last protected response and
        // session end. This also covers deleting a package with its instances.
        if self
            .port
            .busy_ecat_aid(self.ecat_endpoint.as_ref(), profile)
            .is_some_and(|aid| {
                aid == deletion.aid
                    || deletion
                        .slots
                        .iter()
                        .any(|&i| profile.image.applets[i].aid() == aid)
            })
        {
            return Err(Sw::CONDITIONS);
        }
        let extra = profile
            .image
            .deletion_reservation_growth(&deletion.aid)
            .map_err(|_| Sw::DATA)?;
        if self
            .free_nvm_bytes
            .checked_sub_signed(deletion.size_change)
            .is_none_or(|n| n < extra)
        {
            return Err(Sw(0x6a84));
        }
        let quota = super::FileQuota::new(profile, deletion.size_change, self.free_nvm_bytes)?;
        // A Profile is enabled on a single eSIM port. Applet indices on other
        // ports refer to their respective Profiles and must not be adjusted.
        let selected = self.port.channels.selected_applets();
        for &slot in &deletion.slots {
            let app = &profile.image.applets[slot];
            if selected.contains(&Some(slot))
                || !app.bip_channels().is_empty()
                || (0..8).any(|id| app.service_declared(id))
            {
                return Err(Sw::CONDITIONS);
            }
        }
        match deletion.target {
            content::DeleteTarget::Instance | content::DeleteTarget::LoadFileWithInstances => {
                self.with_profile_session(index, &selected, Some(quota), |image, session| {
                    if deletion.target == content::DeleteTarget::Instance {
                        image.delete_gp_instance_with_session(&deletion.aid, channel, session)
                    } else {
                        image.delete_gp_load_and_instances_with_session(
                            &deletion.aid,
                            channel,
                            session,
                        )
                    }
                    .map_err(|_| Sw::CONDITIONS)
                })?;
                self.reindex_applet_channels(&deletion.slots);
                return Ok(());
            }
            content::DeleteTarget::AraMaster => {
                if self.port.channels.iter().flatten().any(|ch| {
                    ch.aid == crate::ARA_M_AID && ch.ara.as_ref().is_some_and(|ara| !ara.card_wide)
                }) {
                    return Err(Sw::CONDITIONS);
                }
                let previous = profile.image.profile_memory_charge().volatile;
                let rules = profile.details.ara.as_mut().ok_or(Sw::UNKNOWN)?;
                profile
                    .image
                    .delete_ara_master()
                    .map_err(|_| Sw::CONDITIONS)?;
                self.free_ram_bytes += previous - profile.image.profile_memory_charge().volatile;
                rules.remove_master();
                self.port.ara_device_configs.clear();
                for ch in self.port.channels.iter_mut().flatten() {
                    if let Some(client) = ch.ara.as_mut().filter(|ara| !ara.card_wide) {
                        client.invalidate_rules();
                    }
                    if let Some(domain) = ch.domain.as_mut() {
                        domain.interrupt_ara();
                    }
                }
                self.port
                    .channels
                    .update_ram_domain(DomainChannel::interrupt_ara);
                Ok(())
            }
            content::DeleteTarget::AraClient => {
                let aid = &deletion.aid;
                if self.port.channels.iter().flatten().any(|ch| ch.aid == *aid) {
                    return Err(Sw::CONDITIONS);
                }
                let id = profile.wire_iccid();
                let rules = profile.details.ara.as_mut().ok_or(Sw::UNKNOWN)?;
                *rules = rsp.delete_ara_client(&id, aid, rules)?;
                profile.details.ara_client_registry.forget(aid);
                self.port.channels.invalidate_ara_readers();
                for sd in self
                    .port
                    .channels
                    .iter_mut()
                    .flatten()
                    .filter_map(|ch| ch.domain.as_mut())
                {
                    sd.interrupt_ara_for(aid);
                }
                self.port
                    .channels
                    .update_ram_domain(|sd| sd.interrupt_ara_for(aid));
                Ok(())
            }
            content::DeleteTarget::Hierarchy => unreachable!(),
            content::DeleteTarget::Domain => {
                let aid = &deletion.aid;
                let iccid = profile.wire_iccid();
                if self.port.channels.iter().flatten().any(|ch| ch.aid == *aid)
                    || self.port.rfm_in_use(aid)
                    || keys::has_stored_keys(&iccid, aid, rsp)?
                {
                    return Err(Sw::CONDITIONS);
                }
                let previous = profile.image.domain_memory_reservation().volatile;
                profile.image.delete_gp_domain(aid).map(|()| {
                    self.free_ram_bytes = self.free_ram_bytes.saturating_add(
                        previous - profile.image.domain_memory_reservation().volatile,
                    );
                })
            }
            content::DeleteTarget::Rfm => {
                let aid = &deletion.aid;
                if self.port.rfm_in_use(aid) {
                    return Err(Sw::CONDITIONS);
                }
                profile.image.delete_gp_rfm(aid)
            }
            content::DeleteTarget::LoadFile => profile.image.delete_gp_load(&deletion.aid),
        }
        .map_err(|_| Sw::CONDITIONS)?;
        if deletion.target == content::DeleteTarget::Domain {
            rsp.invalidate_scp11_peer(&profile.wire_iccid(), &deletion.aid)?;
        }
        quota.settle(profile, &mut self.free_nvm_bytes);
        Ok(())
    }

    fn reindex_applet_channels(&mut self, removed_slots: &[usize]) {
        let reindex = |slot: &mut usize| {
            *slot -= removed_slots.partition_point(|removed| removed < slot);
        };
        for selected in self
            .port
            .channels
            .iter_mut()
            .flatten()
            .filter_map(|ch| ch.applet.as_mut())
        {
            reindex(selected);
        }
        // If the cursor itself was removed, keep its old wrap boundary.
        if let Some((_, cursor)) = &mut self.port.last_available_subscriber {
            reindex(cursor);
        }
    }

    fn apply_registry_change(
        &mut self,
        index: usize,
        change: content::RegistryChange,
        remote: Option<&mut DomainChannel>,
    ) -> Result<()> {
        match change {
            content::RegistryChange::LoadAndInstall { load, instance } => {
                let charge = load
                    .len()
                    .checked_add(instance.len())
                    .and_then(|n| i32::try_from(n).ok())
                    .ok_or(Sw(0x6a84))?;
                let quota =
                    super::FileQuota::new(&self.profiles[index], charge, self.free_nvm_bytes)?;
                let channels = self.port.channels.selected_applets();
                self.with_profile_session(index, &channels, Some(quota), |image, session| {
                    image
                        .apply_gp_load_install(&load, &instance, session)
                        .map_err(registry_error)
                })
            }
            content::RegistryChange::ProfileRecord(record) => {
                self.apply_registry_record(index, &record)
            }
            content::RegistryChange::AraClientTransfer { aid, destination } => {
                if self.port.channels.iter().flatten().any(|ch| ch.aid == aid) {
                    return Err(Sw::CONDITIONS);
                }
                let profile = &mut self.profiles[index];
                let registry = &profile.details.ara_client_registry;
                // Both AIDs have at most 16 bytes. The default MNO association is implicit.
                let charge =
                    destination.len() as i32 - registry.owner(&aid).map_or(0, |a| a.len() as i32);
                let size = profile
                    .details
                    .size
                    .checked_add_signed(charge)
                    .ok_or(Sw(0x6a84))?;
                let available = self
                    .free_nvm_bytes
                    .checked_sub_signed(charge)
                    .ok_or(Sw(0x6a84))?;
                for channel in self.port.channels.iter_mut().flatten() {
                    if let Some(domain) = &mut channel.domain {
                        domain.interrupt_ara_for(&aid);
                    }
                }
                self.port
                    .channels
                    .update_ram_domain(|domain| domain.interrupt_ara_for(&aid));
                if let Some(domain) = remote {
                    domain.interrupt_ara_for(&aid);
                }
                profile
                    .details
                    .ara_client_registry
                    .transfer(aid, destination);
                profile.details.size = size;
                self.free_nvm_bytes = available;
                Ok(())
            }
        }
    }

    fn apply_registry_record(&mut self, index: usize, record: &[u8]) -> Result<()> {
        if record.first() == Some(&vesta_profile::security_domain::EXTRADITE_RFM_RECORD) {
            let (_, mut body) = wire::single(record)?;
            if self.port.rfm_in_use(wire::field(&mut body, 0x4f)?) {
                return Err(Sw::CONDITIONS);
            }
        }
        let other_channels = self.port.channels.selected_applets();
        let profile = &mut self.profiles[index];
        // The host charges the same encoded record when restoring the Profile.
        let charge = profile
            .image
            .gp_record_size_change(record)
            .map_err(|_| Sw(0x6a84))?;
        if let Some(aid) = profile
            .image
            .private_domain_object_owner(record)
            .map_err(|_| Sw::DATA)?
        {
            let free = self.free_nvm_bytes.min(u32::MAX - profile.details.size);
            let capacity = profile
                .image
                .domain_private_nvm_capacity(aid, free)
                .map_err(|_| Sw::DATA)?;
            if charge > 0 && charge as u32 > capacity {
                return Err(Sw(0x6a84));
            }
            let previous = profile.image.domain_memory_reservation().nonvolatile;
            profile
                .image
                .apply_gp_record(record, self.transport)
                .map_err(|err| match err {
                    vesta_profile::Error::InsufficientMemory => Sw(0x6a84),
                    _ => Sw::DATA,
                })?;
            let next = profile.image.domain_memory_reservation().nonvolatile;
            // The reservation change compensates at most the object size change.
            let delta = i64::from(charge) + i64::from(next) - i64::from(previous);
            profile.details.size = (i64::from(profile.details.size) + delta) as u32;
            self.free_nvm_bytes = (i64::from(self.free_nvm_bytes) - delta) as u32;
            return Ok(());
        }
        let extra = profile
            .image
            .record_reservation_growth(record)
            .map_err(|_| Sw::DATA)?;
        if self
            .free_nvm_bytes
            .checked_sub_signed(charge)
            .is_none_or(|n| n < extra)
        {
            return Err(Sw(0x6a84));
        }
        let quota = super::FileQuota::new(profile, charge, self.free_nvm_bytes)?;
        self.with_profile_session(index, &other_channels, Some(quota), |image, session| {
            image
                .apply_gp_record_with_session(record, session)
                .map_err(registry_error)
        })
    }

    fn applet_store(
        &mut self,
        index: usize,
        aid: &[u8],
        recipient: &vesta_profile::PersonalizationTarget,
        expected: u8,
        cmd: &Command,
    ) -> Result<Vec<u8>> {
        if cmd.p2 != expected
            || cmd.p1 & 0x80 == 0 && expected == 255
            || cmd.p1 & 0x60 == 0x40
            || cmd.p1 & 0x18 == 0x18
            || cmd.le.is_some() != (cmd.p1 & 1 != 0)
        {
            return Err(Sw::PARAM);
        }
        let length = u8::try_from(cmd.data.len()).map_err(|_| Sw::LENGTH)?;
        if length == 0 || cmd.extended {
            return Err(Sw::LENGTH);
        }
        let channel = wire::encoded_channel(cmd.cla) as u8;
        let cla = cmd.cla & if channel < 4 { !4 } else { !0x20 };
        let mut raw = vec![cla, cmd.ins, cmd.p1, cmd.p2, length];
        raw.extend_from_slice(cmd.data);
        if let Some(le) = cmd.le {
            raw.push(le as u8);
        }
        let selected = self.port.channels.selected_applets();
        let data = self.with_profile_session(index, &selected, None, |image, session| {
            let is_mno = image
                .security_domains()
                .next()
                .is_some_and(|domain| domain.aid == aid);
            let (apps, storage) = image.applet_files();
            let app = apps
                .iter()
                .find(|app| recipient.matches(app))
                .ok_or(Sw::CONDITIONS)?;
            if !app.security_domain().map_or(is_mno, |owner| owner == aid) {
                return Err(Sw(0x6982));
            }
            app.personalize(
                &raw,
                channel,
                vesta_profile::AppletSession {
                    writable_files: Some(&storage),
                    ..session
                },
            )
            .map_err(Sw)
        })?;
        if cmd.le.is_none() && !data.is_empty() {
            return Err(Sw::PARAM);
        }
        Ok(data)
    }

    /// The selected SD and authenticated RAM scripts share the personalization
    /// state machine. Their command and block cursors remain independent.
    pub(super) fn domain_store(
        &mut self,
        index: usize,
        mut target: super::ara::StoreTarget,
        aid: &[u8],
        cmd: &Command,
        authority: StoreAuthority,
        backend: &mut dyn CardBackend,
    ) -> Result<(Vec<u8>, u16)> {
        let StoreAuthority {
            authenticated,
            owner,
            scp11c,
        } = authority;
        let image = &self.profiles[index].image;
        let domain = image
            .security_domains()
            .find(|sd| sd.aid == aid)
            .ok_or(Sw::CONDITIONS)?;
        let state = target.domain_mut(&mut self.port.channels)?;
        state.load = None;
        let own_data = matches!(
            state.personalization,
            None | Some(Personalization::Domain { .. })
        );
        if !(domain.life_cycle == 15 || own_data && domain.life_cycle == 7)
            || image.management_restrictions(aid) & 0x20 != 0
        {
            state.personalization = None;
            state.ara_blocks = Default::default();
            return Err(Sw::CONDITIONS);
        }
        // GP Table 11-89 reserves b3 and b2. Preserve the original header
        // for personalization protocols implemented by the target application.
        let domain_command = Command {
            p1: cmd.p1 & !0x06,
            ..*cmd
        };
        let cmd = if own_data { &domain_command } else { cmd };
        let format = cmd.p1 & 0x7f;
        if state.personalization.is_none()
            && cmd.p2 == 0
            && matches!(format, 8 | 9 | 16 | 17)
            // These application commands require their own INSTALL session.
            && (format & 8 != 0
                || !matches!(cmd.data, [0xf0..=0xf3 | 0xf6..=0xf8 | 0xe7, ..] | [0xbf, 0x2a, ..]))
        {
            state.personalization = Some(Personalization::Domain {
                data: Vec::new(),
                next_block: 0,
                remaining: 0,
                format,
                authenticated,
                owner,
            });
        }
        match state.personalization.as_mut().ok_or(Sw::CONDITIONS)? {
            Personalization::Applet {
                recipient,
                next_block,
            } => {
                let recipient = recipient.clone();
                let expected = *next_block;
                // A rejected non-final block resets P2 but retains the recipient
                // (GP §11.11.2.2). A final block always closes the session.
                *next_block = 0;
                let last = cmd.p1 & 0x80 != 0;
                if last || !authenticated {
                    state.personalization = None;
                }
                if !authenticated {
                    return Err(Sw(0x6982));
                }
                let data = self.applet_store(index, aid, &recipient, expected, cmd)?;
                if let Some(Personalization::Applet { next_block, .. }) =
                    &mut target.domain_mut(&mut self.port.channels)?.personalization
                {
                    *next_block = expected + 1;
                }
                Ok((data, 0x9000))
            }
            Personalization::Ara(_) => {
                if self.profiles[index].ara_target_locked(&state.ara_recipient) {
                    state.interrupt_ara();
                    return Err(Sw::CONDITIONS);
                }
                let result = self.ara_store(&mut target, cmd, cmd.data, backend);
                if result.is_err() || cmd.p1 & 0x80 != 0 {
                    target.domain_mut(&mut self.port.channels)?.personalization = None;
                }
                result
            }
            Personalization::Domain {
                data,
                next_block,
                format,
                remaining,
                authenticated: all_authenticated,
                owner: all_owner,
            } => {
                *all_owner &= owner;
                let may_set_allowlist = *all_owner;
                *all_authenticated &= authenticated;
                let may_set_parameters = *all_authenticated;
                let dgi = *format & 8 != 0;
                let result = store_block(cmd, *format, data, next_block).and_then(|fields| {
                    *remaining = domain_block_remainder(cmd.data, *remaining, dgi)?;
                    if fields.is_some() && *remaining != 0 {
                        return Err(Sw::DATA);
                    }
                    Ok(fields)
                });
                if result.is_err() || cmd.p1 & 0x80 != 0 {
                    state.personalization = None;
                }
                if let Some(fields) = result? {
                    let mut allowlist = false;
                    if !dgi {
                        let mut body = fields.as_slice();
                        while !body.is_empty() {
                            let (tag, value) = wire::take(&mut body)?;
                            if tag == 0xa6
                                && value.first() == Some(&0x83)
                                && matches!(body.first(), Some(0x70 | 0x92))
                            {
                                if !may_set_allowlist {
                                    return Err(Sw(0x6982));
                                }
                                allowlist = true;
                            }
                            if !may_set_parameters
                                && (tag == 0xa6
                                    || vesta_profile::security_domain::ParameterSet::from_tag(tag)
                                        .is_some())
                            {
                                return Err(Sw(0x6982));
                            }
                        }
                    }
                    let record = image.management_record(aid, &fields, dgi, scp11c).map_err(
                        |e| match e {
                            vesta_profile::Error::Unsupported => Sw::UNKNOWN,
                            _ => Sw::DATA,
                        },
                    )?;
                    self.apply_registry_record(index, &record)?;
                    if allowlist {
                        backend.invalidate_scp11_peer(&self.profiles[index].wire_iccid(), aid)?;
                    }
                }
                Ok((Vec::new(), 0x9000))
            }
            Personalization::Profile { data, next_block } => {
                let result = store_block(cmd, 0x10, data, next_block);
                if result.is_err() || cmd.p1 == 0x90 {
                    state.personalization = None;
                }
                if let Some(command) = result? {
                    let (tag, fields) = wire::single(&command)?;
                    if tag != 0xbf2a {
                        return Err(Sw::UNKNOWN);
                    }
                    let updated = match target {
                        super::ara::StoreTarget::Remote(_) => {
                            let updated =
                                self.update_operator_metadata(index, fields, |_| Ok(()))?;
                            self.profiles[index].details.operator_metadata_modified = true;
                            updated
                        }
                        super::ara::StoreTarget::Terminal(_) => {
                            self.update_operator_metadata(index, fields, |profile| {
                                backend.persist_metadata(profile)
                            })?
                        }
                    };
                    self.queue_metadata_alert(self.profiles[index].wire_iccid(), updated);
                }
                Ok((Vec::new(), 0x9000))
            }
        }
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

    /// Apply SET STATUS after either direct GP authentication or addressed
    /// packet authentication. Both transports share the same authorization,
    /// resource accounting and channel invalidation.
    pub(super) fn set_registry_status(
        &mut self,
        index: usize,
        actor: &[u8],
        c: &Command,
        rsp: &mut dyn CardBackend,
    ) -> Result<()> {
        // Table 11-86 selects the target with b8 through b6.
        let c = &Command {
            p1: c.p1 & 0xe0,
            ..*c
        };
        let profile = &mut self.profiles[index];
        let domain = profile
            .image
            .security_domains()
            .find(|sd| sd.aid == actor)
            .ok_or(Sw::CONDITIONS)?;
        let group = if c.p1 == 0x60 {
            Some(GroupLock::plan(&domain, profile, c, c.data)?)
        } else if let Some(state) = profile
            .ara_client_state(c.data)
            .or_else(|| profile.image.native_application_state(c.data))
        {
            if c.p1 != 0x40 {
                return Err(Sw::PARAM);
            }
            if c.le.is_some() {
                return Err(Sw::LENGTH);
            }
            if domain.life_cycle != 15 || !may_lock(&domain, profile, c.data) {
                return Err(Sw(0x6982));
            }
            let lock = c.p2 & 0x80 != 0;
            if lock == (state & 0x80 != 0) {
                return Err(Sw::CONDITIONS);
            }
            let mut group = GroupLock::new(lock);
            if profile.ara_client_state(c.data).is_some() {
                group.clients.push(c.data.to_vec());
            } else {
                group.journaled.insert(c.data.to_vec());
            }
            Some(group)
        } else {
            None
        };
        if let Some(group) = group {
            let refresh = if let Some(rules) = profile.details.ara.as_ref().filter(|rules| {
                group
                    .clients
                    .iter()
                    .any(|aid| rules.client(aid).is_some_and(|records| !records.is_empty()))
            }) {
                let mut next = [0; 8];
                rsp.random_bytes(&mut next)?;
                if next == rules.refresh {
                    return Err(Sw(0x6581));
                }
                Some(next)
            } else {
                None
            };
            group.apply(profile, &mut self.free_nvm_bytes)?;
            if let (Some(rules), Some(refresh)) = (&mut profile.details.ara, refresh) {
                rules.refresh = refresh;
                self.port.channels.invalidate_ara_readers();
            }
            if group.lock {
                clear_locked_sessions(&mut self.port.channels, &group.journaled, profile);
                self.port.channels.discard_locked(profile);
                self.reconcile_ecat_endpoint();
            }
            return Ok(());
        }
        let change = domain_change(&domain, profile, c, c.data)?;
        match change {
            Some(change) => {
                change.apply(profile, c.data, self.transport, &mut self.free_nvm_bytes)?;
                if matches!(change, DomainChange::Lock) {
                    self.port.channels.discard_locked(profile);
                    // Terminate all sessions and queued responses of the locked SSD.
                    for ch in self.port.channels.iter_mut().flatten().filter(|ch| {
                        ch.aid == c.data
                            || ch
                                .domain
                                .as_ref()
                                .and_then(|sd| sd.initial_owner.as_deref())
                                == Some(c.data)
                    }) {
                        clear_locked_domain(ch);
                    }
                }
            }
            None => {
                set_applet_status(&domain, profile, c, c.data)?;
                self.reconcile_ecat_endpoint();
            }
        }
        Ok(())
    }
}

// GP Annex H, format 1. Each supported SCP option has its own tag 64.
fn recognition_data(domain: &SecurityDomain<'_>) -> Result<Vec<u8>> {
    const GP: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xfc, 0x6b]; // 1.2.840.114283
    let mut fields = tlv(6, &[GP, &[1]].concat());
    let mut protocols = BTreeSet::new();
    domain
        .for_each_supported_protocol(|scp, option| {
            protocols.insert((scp, option));
        })
        .map_err(|_| Sw::DATA)?;
    for (scp, option) in protocols {
        let mut oid = GP.to_vec();
        oid.push(4);
        if scp >= 0x80 {
            oid.push(0x81);
        }
        oid.extend([scp & 0x7f, option]);
        wire::put(&mut fields, 0x64, &tlv(6, &oid));
    }
    Ok(tlv(0x73, &fields))
}

// GP Amendment B §3.8 and §3.11. Each selector requests a single
// top-level sub-TLV, including its tag and length in the response.
fn administration_parameter(selector: u16, list: &[u8], object: Option<&[u8]>) -> Result<Vec<u8>> {
    let (0x5c, [requested]) = wire::single(list)? else {
        return Err(Sw::DATA);
    };
    let set = vesta_profile::security_domain::ParameterSet::from_tag(selector).ok_or(Sw::DATA)?;
    if !set.allows(u16::from(*requested)) {
        return Err(Sw::DATA);
    }
    let mut fields = object.ok_or(Sw::UNKNOWN)?;
    while !fields.is_empty() {
        let (tag, value) = wire::take(&mut fields)?;
        if tag == u16::from(*requested) {
            return Ok(tlv(tag, value));
        }
    }
    Err(Sw::UNKNOWN)
}

pub(super) fn domain_data(
    profile: &CardProfile,
    domain: &SecurityDomain<'_>,
    c: &Command<'_>,
    data: &[u8],
    authenticated_level: Option<u8>,
    memory: (u32, u32),
    backend: &mut dyn CardBackend,
) -> Result<(Vec<u8>, u16)> {
    if c.le != Some(256) {
        return Err(Sw::LENGTH);
    }
    let tag = u16::from_be_bytes([c.p1, c.p2]);
    if tag == 0x2f00 {
        if c.ins != if c.cla & 0x80 != 0 { 0xca } else { 0xcb } {
            return Err(Sw::PARAM);
        }
        if data != [0x5c, 0] {
            return Err(Sw::DATA);
        }
        let global = has_global_registry(domain);
        let mut result = Vec::new();
        for entry in visible_entries(profile, (!global).then_some(domain.aid), 0x40) {
            if global || entry.parent == domain.aid {
                wire::put(&mut result, 0x61, &tlv(0x4f, entry.aid));
            }
        }
        if global {
            for aid in profile.image.application_aids() {
                wire::put(&mut result, 0x61, &tlv(0x4f, aid));
            }
        }
        return Ok((result, 0x9000));
    }
    if c.ins != 0xca {
        return Err(Sw::PARAM);
    }
    if matches!(tag, 0xbf21 | 0xff33 | 0xff34) || tag == 0x83 && c.cla & 0x80 != 0 {
        return Ok((
            backend.get_scp11_data(
                &profile.image.scp11_domain(domain.aid).ok_or(Sw::UNKNOWN)?,
                tag,
                data,
            )?,
            0x9000,
        ));
    }
    if !data.is_empty() && !matches!(tag, 0xa5 | 0xf5) {
        return Err(Sw::LENGTH);
    }
    let objects = profile
        .image
        .management_data(domain)
        .map_err(|_| Sw::DATA)?;
    let value = match tag {
        0x42 => objects.provider_id.ok_or(Sw::UNKNOWN)?.to_vec(),
        0xc2 if domain
            .privileges
            .get(2)
            .is_some_and(|bits| bits & 0x80 != 0) =>
        {
            backend
                .receipt_counter(&profile.wire_iccid(), domain.aid)?
                .to_be_bytes()
                .to_vec()
        }
        0x45 => objects.image_number.ok_or(Sw::UNKNOWN)?.to_vec(),
        0x5f50 => objects.manager_url.ok_or(Sw::UNKNOWN)?.to_vec(),
        0x66 => match objects.recognition {
            Some(data) => data.to_vec(),
            None => recognition_data(domain)?,
        },
        0x67 if profile
            .image
            .security_domains()
            .next()
            .is_some_and(|issuer| issuer.aid == domain.aid) =>
        {
            objects.capabilities.ok_or(Sw::UNKNOWN)?.to_vec()
        }
        // The parameters can include network access credentials. Read them only
        // through this domain's secure channel or its authenticated RAM TAR.
        0x85 | 0xa5 | 0xf4 | 0xf5 if authenticated_level.is_none() => return Err(Sw(0x6982)),
        0x85 => objects.administration_session.ok_or(Sw::UNKNOWN)?.to_vec(),
        0xf4 => objects.dns_resolution.ok_or(Sw::UNKNOWN)?.to_vec(),
        0xa5 => administration_parameter(tag, data, objects.administration_session)?,
        0xf5 => administration_parameter(tag, data, objects.dns_resolution)?,
        0xd3 => alloc::vec![authenticated_level.unwrap_or(0)],
        0xff21 => {
            // Each enabled Profile presents its own UICC application registry.
            let count = profile.image.security_domains().count()
                + profile.image.rfm_instances().count()
                + profile.image.application_aids().count()
                + profile
                    .details
                    .ara
                    .iter()
                    .flat_map(|rules| rules.provider_aids())
                    .count()
                + profile.image.applets.len()
                + usize::from(profile.has_ara_master());
            let count = u32::try_from(count).map_err(|_| Sw::DATA)?.to_be_bytes();
            let first = count
                .iter()
                .position(|&b| b != 0)
                .unwrap_or(count.len() - 1);
            super::es10::extended_resources(&count[first..], memory.0, memory.1)
        }
        0xe0 => {
            let mut info = Vec::new();
            let mut records = domain.key_information().map_err(|_| Sw::DATA)?;
            let iccid = profile.wire_iccid();
            let complete = backend.stored_domain_keysets(&iccid, domain.aid)?;
            let partial = backend.incomplete_domain_keysets(&iccid, domain.aid)?;
            let managed = backend.managed_key_versions(&iccid, domain.aid)?;
            records.retain(|record| !managed.contains(&record[1]));
            let transport = backend.transport_key_slots(&iccid, domain.aid)?;
            for (version, width, mask) in complete
                .into_iter()
                .map(|(v, w)| (v, w, 7))
                .chain(partial)
                .chain(transport)
            {
                for slot in 0..3 {
                    let id = slot + 1;
                    if mask & (1 << slot) != 0
                        && !records.iter().any(|entry| entry[..2] == [id, version])
                    {
                        records.push(alloc::vec![id, version, 0x88, width]);
                    }
                }
            }
            for record in records {
                wire::put(&mut info, 0xc0, &record);
            }
            info
        }
        _ => return Err(Sw::UNKNOWN),
    };
    Ok((
        if c.cla & 0x80 == 0 {
            value
        } else {
            tlv(tag, &value)
        },
        0x9000,
    ))
}

fn clear_locked_sessions(
    channels: &mut [Option<Channel>],
    locked: &BTreeSet<Vec<u8>>,
    profile: &CardProfile,
) {
    for ch in channels.iter_mut().flatten() {
        if ch.domain.as_ref().is_some_and(|sd| {
            locked.contains(&ch.aid)
                || sd
                    .initial_owner
                    .as_ref()
                    .is_some_and(|owner| locked.contains(owner))
        }) {
            clear_locked_domain(ch);
        } else if let Some(sd) = ch
            .domain
            .as_mut()
            .filter(|sd| profile.ara_target_locked(&sd.ara_recipient))
        {
            sd.interrupt_ara();
        }
    }
}

fn clear_locked_domain(ch: &mut Channel) {
    *ch = Channel {
        aid: core::mem::take(&mut ch.aid),
        domain: Some(Default::default()),
        ..Default::default()
    };
}

#[derive(Default)]
struct GroupLock {
    lock: bool,
    journaled: BTreeSet<Vec<u8>>,
    clients: Vec<Vec<u8>>,
    applets: Vec<usize>,
}

impl GroupLock {
    fn new(lock: bool) -> Self {
        Self {
            lock,
            ..Default::default()
        }
    }

    fn plan(
        actor: &SecurityDomain<'_>,
        profile: &CardProfile,
        c: &Command<'_>,
        aid: &[u8],
    ) -> Result<Self> {
        if c.le.is_some() {
            return Err(Sw::LENGTH);
        }
        if !(5..=16).contains(&aid.len()) {
            return Err(Sw::DATA);
        }
        let mut domains = profile.image.security_domains();
        if domains.next().is_some_and(|issuer| issuer.aid == aid) {
            return Err(Sw::CONDITIONS);
        }
        if !domains.any(|sd| sd.aid == aid) {
            return Err(Sw::UNKNOWN);
        }
        let lock = c.p2 & 0x80 != 0;
        if actor.aid == aid {
            if !matches!(actor.life_cycle, 7 | 15) || c.p2 & 0xf3 != 0x83 {
                return Err(Sw::CONDITIONS);
            }
        } else if actor.life_cycle != 15 || !may_lock(actor, profile, aid) {
            return Err(Sw(0x6982));
        }
        let mut group = Self::new(lock);
        for entry in visible_entries(profile, Some(aid), 0x40) {
            if (entry.state & 0x80 != 0) == lock {
                continue;
            }
            if matches!(entry.object, RegistryObject::Application { privileges, .. }
                if privileges.first().is_some_and(|p| p & 0x80 != 0))
                || profile.image.native_application_state(entry.aid).is_some()
            {
                group.journaled.insert(entry.aid.into());
            } else if profile.ara_client_state(entry.aid).is_some() {
                group.clients.push(entry.aid.into());
            } else {
                let index = profile
                    .image
                    .applets
                    .iter()
                    .position(|app| app.aid() == entry.aid)
                    .ok_or(Sw::CONDITIONS)?;
                group.applets.push(index);
            }
        }
        Ok(group)
    }

    fn apply(&self, profile: &mut CardProfile, free: &mut u32) -> Result<()> {
        let charge = self.journaled.iter().try_fold(0u32, |total, aid| {
            total.checked_add(2 + aid.len() as u32).ok_or(Sw(0x6a84))
        })?;
        let size = profile.details.size;
        let (size, available) = if self.lock {
            (
                size.checked_add(charge).ok_or(Sw(0x6a84))?,
                free.checked_sub(charge).ok_or(Sw(0x6a84))?,
            )
        } else {
            (
                size.checked_sub(charge).ok_or(Sw::CONDITIONS)?,
                free.checked_add(charge).ok_or(Sw::CONDITIONS)?,
            )
        };
        profile
            .image
            .set_registry_locks(self.journaled.iter().map(Vec::as_slice), self.lock)
            .map_err(|_| Sw::CONDITIONS)?;
        for aid in &self.clients {
            profile
                .details
                .ara_client_registry
                .set_locked(aid, self.lock);
        }
        for &index in &self.applets {
            profile.image.applets[index].set_locked(self.lock);
        }
        profile.details.size = size;
        *free = available;
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum DomainChange {
    Personalize,
    Lock,
    Unlock,
}

impl DomainChange {
    fn apply(
        self,
        profile: &mut CardProfile,
        aid: &[u8],
        transport: vesta_profile::ApduTransport,
        free: &mut u32,
    ) -> Result<()> {
        use vesta_profile::security_domain::{LOCK_RECORD, PERSONALIZE_RECORD};
        let tag = match self {
            Self::Personalize => PERSONALIZE_RECORD,
            Self::Lock | Self::Unlock => LOCK_RECORD,
        };
        let record = tlv(u16::from(tag), aid);
        let charge = record.len() as u32;
        if matches!(self, Self::Unlock) {
            let size = profile
                .details
                .size
                .checked_sub(charge)
                .ok_or(Sw::CONDITIONS)?;
            let available = free.checked_add(charge).ok_or(Sw::CONDITIONS)?;
            profile
                .image
                .set_registry_locks([aid], false)
                .map_err(|_| Sw::CONDITIONS)?;
            profile.details.size = size;
            *free = available;
        } else {
            let quota = super::FileQuota::new(
                profile,
                i32::try_from(charge).map_err(|_| Sw(0x6a84))?,
                *free,
            )?;
            profile
                .image
                .apply_gp_record(&record, transport)
                .map_err(|_| Sw::CONDITIONS)?;
            quota.settle(profile, free);
        }
        Ok(())
    }
}

fn domain_change(
    actor: &SecurityDomain<'_>,
    profile: &CardProfile,
    c: &Command<'_>,
    aid: &[u8],
) -> Result<Option<DomainChange>> {
    let mut domains = profile.image.security_domains();
    let issuer = domains.next().ok_or(Sw::CONDITIONS)?;
    if aid == issuer.aid {
        return Err(Sw::CONDITIONS);
    }
    let Some(target) = domains.find(|sd| sd.aid == aid) else {
        return Ok(None);
    };
    if c.p1 != 0x40 {
        return Err(Sw::PARAM);
    }
    if c.le.is_some() {
        return Err(Sw::LENGTH);
    }
    let state = target.life_cycle;
    if c.p2 & 0x80 != 0 && target.privileges.get(1).is_some_and(|p| p & 2 != 0) {
        return Err(Sw::CONDITIONS);
    }
    if actor.aid == aid {
        return match (state, c.p2) {
            (7, 15) => Ok(Some(DomainChange::Personalize)),
            (7 | 15, next) if next & 0xf3 == 0x83 => Ok(Some(DomainChange::Lock)),
            _ => Err(Sw::CONDITIONS),
        };
    }
    // GP §§5.3.2.4, 9.6.2. An authorized ancestor or Global Lock holder
    // may change the lock bit. The other bits in P2 are ignored.
    if actor.life_cycle != 15 || !may_lock(actor, profile, aid) {
        return Err(Sw(0x6982));
    }
    match (state & 0x80 != 0, c.p2 & 0x80 != 0) {
        (false, true) => Ok(Some(DomainChange::Lock)),
        (true, false) => Ok(Some(DomainChange::Unlock)),
        _ => Err(Sw::CONDITIONS),
    }
}

fn may_lock(domain: &SecurityDomain<'_>, profile: &CardProfile, aid: &[u8]) -> bool {
    domain
        .privileges
        .get(1)
        .is_some_and(|byte| byte & 0x08 != 0)
        || visible_entries(profile, Some(domain.aid), 0x40)
            .iter()
            .any(|entry| entry.aid == aid)
}

fn set_applet_status(
    domain: &SecurityDomain<'_>,
    profile: &CardProfile,
    c: &Command<'_>,
    aid: &[u8],
) -> Result<()> {
    if c.p1 != 0x40 {
        return Err(Sw::PARAM);
    }
    if c.le.is_some() {
        return Err(Sw::LENGTH);
    }
    if !(5..=16).contains(&aid.len()) {
        return Err(Sw::DATA);
    }
    let app = profile
        .image
        .applets
        .iter()
        .find(|app| app.aid() == aid)
        .ok_or(Sw::UNKNOWN)?;
    // GP §9.6.2: an ancestor SD or a holder of Global Lock may lock/unlock.
    // The installer currently accepts only ordinary, unprivileged Java Card instances.
    if !may_lock(domain, profile, aid) {
        return Err(Sw(0x6982));
    }
    app.set_locked(c.p2 & 0x80 != 0)
        .then_some(())
        .ok_or(Sw::CONDITIONS)
}

struct RegistryEntry<'a> {
    aid: &'a [u8],
    state: u8,
    provider: Option<&'a [u8]>,
    object: RegistryObject<'a>,
    parent: &'a [u8],
}

enum RegistryObject<'a> {
    Application {
        privileges: &'a [u8],
        package: Option<&'a [u8]>,
    },
    LoadFile {
        version: &'a [u8; 2],
        modules: &'a [Vec<u8>],
    },
}

impl RegistryEntry<'_> {
    fn legacy(&self, include_modules: bool) -> Result<Vec<u8>> {
        let mut entry = Vec::new();
        let append_aid = |bytes: &mut Vec<u8>, aid: &[u8]| -> Result<()> {
            bytes.push(u8::try_from(aid.len()).map_err(|_| Sw::DATA)?);
            bytes.extend_from_slice(aid);
            Ok(())
        };
        append_aid(&mut entry, self.aid)?;
        entry.push(self.state);
        match self.object {
            RegistryObject::Application { privileges, .. } => {
                entry.push(privileges.first().copied().unwrap_or(0));
            }
            RegistryObject::LoadFile { modules, .. } => {
                entry.push(0);
                if include_modules {
                    entry.push(u8::try_from(modules.len()).map_err(|_| Sw::DATA)?);
                    for aid in modules {
                        append_aid(&mut entry, aid)?;
                    }
                }
            }
        }
        Ok(entry)
    }

    fn encode(&self, tags: &[u16], menu: &[u8], profile: &CardProfile) -> Result<Vec<u8>> {
        let mut entry = Vec::new();
        for &tag in tags {
            let memory;
            let menu_template;
            let privilege_bytes;
            let value = match (tag, &self.object) {
                (0x8f..=0x92, _) => {
                    let grant = match tag {
                        0x8f | 0x90 => profile.image.domain_grant(self.aid),
                        _ => profile.image.remaining_domain_grant(self.aid),
                    };
                    let Some(grant) = grant else {
                        continue;
                    };
                    let Some(amount) = (if matches!(tag, 0x8f | 0x91) {
                        grant.nonvolatile
                    } else {
                        grant.volatile
                    }) else {
                        continue;
                    };
                    memory = amount.to_be_bytes();
                    if amount <= u16::MAX.into() {
                        &memory[2..]
                    } else {
                        &memory
                    }
                }
                (0x4f, _) => self.aid,
                (0x9f70, _) => core::slice::from_ref(&self.state),
                (0xc5, RegistryObject::Application { privileges, .. }) => {
                    // GP Table 11-36 includes all three bytes of assigned privileges.
                    privilege_bytes = match *privileges {
                        [first] => [*first, 0, 0],
                        [first, second, third] => [*first, *second, *third],
                        _ => return Err(Sw::DATA),
                    };
                    &privilege_bytes
                }
                (
                    0xc4,
                    RegistryObject::Application {
                        package: Some(aid), ..
                    },
                ) => *aid,
                (0x5f20, _) => match self.provider {
                    Some(id) => id,
                    None => continue,
                },
                (0xcf, RegistryObject::Application { .. }) => {
                    for value in profile.image.implicit_selection_parameters(self.aid) {
                        wire::put(&mut entry, tag, &[value]);
                    }
                    continue;
                }
                (0xce, RegistryObject::LoadFile { version, .. }) => version.as_slice(),
                (0x84, RegistryObject::LoadFile { modules, .. }) => {
                    for module in *modules {
                        wire::put(&mut entry, tag, module);
                    }
                    continue;
                }
                (0xea, RegistryObject::Application { .. }) => {
                    menu_template = tlv(0x80, menu);
                    &menu_template
                }
                (0xcc, _) => self.parent,
                (0xcf | 0xc4 | 0xc5 | 0xce | 0x84 | 0xea, _) => continue,
                _ => return Err(Sw::UNKNOWN),
            };
            wire::put(&mut entry, tag, value);
        }
        Ok(tlv(0xe3, &entry))
    }
}

fn visible_entries<'a>(
    profile: &'a CardProfile,
    selected: Option<&'a [u8]>,
    subset: u8,
) -> Vec<RegistryEntry<'a>> {
    if subset == 8 {
        return profile
            .image
            .logically_deleted_load_files()
            .map(|f| RegistryEntry {
                aid: f.aid,
                state: 0,
                parent: &[],
                provider: None,
                object: RegistryObject::LoadFile {
                    version: f.version,
                    modules: &[],
                },
            })
            .collect();
    }
    // TCA §8.6.2 defines the first installed SD as the MNO-SD.
    let mut domains = profile.image.security_domains().peekable();
    let Some(mno) = domains.peek().map(|d| d.aid) else {
        return Vec::new();
    };
    let domains: Vec<_> = domains
        .map(|domain| {
            // The MNO-SD is associated with itself (TCA §8.7.3).
            let parent = domain.parent.unwrap_or(mno);
            RegistryEntry {
                aid: domain.aid,
                provider: domain.provider,
                state: domain.life_cycle,
                object: RegistryObject::Application {
                    privileges: domain.privileges,
                    package: Some(domain.package),
                },
                parent,
            }
        })
        .collect();
    if subset == 0x80 {
        // TCA §8.6.2 maps the UICC Issuer Security Domain to the MNO-SD.
        return domains.into_iter().take(1).collect();
    }
    let subtree = selected.map(|aid| descendants(&domains, aid));
    let visible = |aid: &[u8]| subtree.as_ref().is_none_or(|entries| entries.contains(aid));
    // TS 102 226 §8.2.1.6 permits combining b5 through b8. Requesting
    // load files with and without modules still returns each file only once.
    let files = profile
        .image
        .load_files()
        .filter(|file| visible(file.security_domain.unwrap_or(mno)))
        .map(|file| RegistryEntry {
            aid: file.aid,
            provider: file.provider,
            state: 1,
            parent: file.security_domain.unwrap_or(mno),
            object: RegistryObject::LoadFile {
                version: file.version,
                modules: if subset & 0x10 != 0 {
                    file.modules
                } else {
                    &[]
                },
            },
        });
    if subset & 0x40 == 0 {
        let issuer_count = usize::from(subset & 0x80 != 0);
        return domains
            .into_iter()
            .take(issuer_count)
            .chain(files)
            .collect();
    }
    let domains = domains.into_iter().filter(|d| visible(d.aid));
    let apps = profile
        .image
        .applets
        .iter()
        .filter(|app| visible(app.security_domain().unwrap_or(mno)))
        .map(move |app| RegistryEntry {
            aid: app.aid(),
            provider: app.provider(),
            state: app.life_cycle(),
            object: RegistryObject::Application {
                privileges: app.privileges(),
                package: Some(app.package_aid()),
            },
            parent: app.security_domain().unwrap_or(mno),
        });
    let ara_parent = profile.image.ara_security_domain().unwrap_or(mno);
    let ara = (profile.has_ara_master() && visible(ara_parent)).then_some(RegistryEntry {
        aid: super::ARA_M_AID,
        provider: profile.image.ara_provider(),
        state: profile
            .image
            .native_application_state(super::ARA_M_AID)
            .unwrap_or(7),
        object: RegistryObject::Application {
            privileges: &[0],
            package: Some(&super::ARA_M_AID[..8]),
        },
        parent: ara_parent,
    });
    let rfm = profile.image.rfm_instances().filter_map(|instance| {
        let parent = instance.security_domain.unwrap_or(mno);
        visible(parent).then_some(RegistryEntry {
            aid: instance.aid,
            provider: None,
            state: instance.life_cycle,
            object: RegistryObject::Application {
                privileges: &[0],
                package: None,
            },
            parent,
        })
    });
    let registry = &profile.details.ara_client_registry;
    let clients = profile
        .details
        .ara
        .iter()
        .flat_map(|rules| rules.provider_aids())
        .filter_map(|aid| {
            let parent = registry.owner(aid).unwrap_or(mno);
            visible(parent).then_some(RegistryEntry {
                aid,
                provider: None,
                parent,
                state: if registry.is_locked(aid) { 0x87 } else { 7 },
                object: RegistryObject::Application {
                    privileges: &[0],
                    package: None,
                },
            })
        });
    let mut entries: Vec<_> = domains
        .chain(apps)
        .chain(ara)
        .chain(rfm)
        .chain(clients)
        .collect();
    if subset & 0x30 != 0 {
        entries.extend(files);
    }
    entries
}

// GP §11.4.2.3 includes indirect associations. Build the adjacency list
// once, so enumeration also terminates for cyclic personalization data.
fn descendants<'a>(entries: &[RegistryEntry<'a>], selected: &'a [u8]) -> BTreeSet<&'a [u8]> {
    let mut children = BTreeMap::<&[u8], Vec<&[u8]>>::new();
    for entry in entries {
        children.entry(entry.parent).or_default().push(entry.aid);
    }
    let mut visible = BTreeSet::new();
    let mut stack = alloc::vec![selected];
    while let Some(aid) = stack.pop() {
        if visible.insert(aid) {
            if let Some(nested) = children.get(aid) {
                stack.extend(nested);
            }
        }
    }
    visible
}

fn has_global_registry(domain: &SecurityDomain<'_>) -> bool {
    domain
        .privileges
        .get(1)
        .is_some_and(|bits| bits & 0x04 != 0)
}

pub(super) fn get_status(
    state: &mut DomainChannel,
    domain: &SecurityDomain<'_>,
    profile: &CardProfile,
    c: &Command,
    query: &[u8],
) -> Result<(Vec<u8>, u16)> {
    registry_status(state, domain, profile, c, query, RegistryScope::Visible)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum RegistryScope {
    Visible,
    RecipientOnly,
}

pub(super) fn registry_status(
    state: &mut DomainChannel,
    domain: &SecurityDomain<'_>,
    profile: &CardProfile,
    c: &Command,
    query: &[u8],
    scope: RegistryScope,
) -> Result<(Vec<u8>, u16)> {
    let previous = state.next.take();
    // Amendment C Table 11-9 assigns b4 and b3. The two low bits remain RFU.
    let subset = c.p1 & 0xfc;
    if subset == 0 || subset != 8 && subset & 0x0c != 0 {
        return Err(Sw::PARAM);
    }
    let mut data = query;
    let (tag, prefix) = wire::take(&mut data)?;
    if tag != 0x4f || prefix.len() > 16 {
        return Err(Sw::DATA);
    }
    let tagged = c.p2 & 2 != 0;
    let continuation = c.p2 & 1 != 0;
    // Inapplicable default tags are omitted by each object's encoder.
    let mut tags: &[u8] = &[0x4f, 0x9f, 0x70, 0xc5, 0xea, 0x84];
    let mut life_cycle = None;
    let mut provider = None;
    let mut owner = None;
    let mut load_file = None;
    let mut version = None;
    while !data.is_empty() {
        let tag = wire::read_tag(&mut data)?;
        let value = wire::take_value(&mut data)?;
        match (tag, value) {
            (Some(0x5c), list) if tagged && !list.is_empty() && data.is_empty() => tags = list,
            (Some(0x9f70), [state]) if life_cycle.is_none() => life_cycle = Some(*state),
            (Some(0x5f20), id) if subset != 0x80 => {
                if id.is_empty() || provider.replace(id).is_some() {
                    return Err(Sw::DATA);
                }
            }
            (Some(0xcc), aid) if subset != 0x80 => {
                if !(5..=16).contains(&aid.len()) || owner.replace(aid).is_some() {
                    return Err(Sw::DATA);
                }
            }
            (Some(0xc4), aid) if subset != 0x80 => {
                if !(5..=16).contains(&aid.len()) || load_file.replace(aid).is_some() {
                    return Err(Sw::DATA);
                }
            }
            (Some(0xce), bytes) if subset != 0x80 => {
                let value: &[u8; 2] = bytes.try_into().map_err(|_| Sw::DATA)?;
                if version.replace(value).is_some() {
                    return Err(Sw::DATA);
                }
            }
            (Some(0x4f | 0x5c | 0x9f70), _) => return Err(Sw::DATA),
            _ => (), // GP §11.4.2.3 ignores unsupported additional search criteria.
        }
    }
    let start = if continuation {
        previous
            .filter(|cursor| {
                cursor.subset == subset && cursor.tagged == tagged && cursor.query == query
            })
            .ok_or(Sw::UNKNOWN)?
            .position
    } else {
        0
    };
    let limit = c.le.unwrap_or(256).min(256);
    // Global Registry grants read access within this Profile only (GP §11.4.2.3).
    let global = has_global_registry(domain);
    if subset == 8 && !global && !domain.privileges.get(1).is_some_and(|b| b & 0x10 != 0) {
        return Err(Sw(0x6982));
    }
    let issuer = profile
        .image
        .security_domains()
        .next()
        .ok_or(Sw::UNKNOWN)?
        .aid;
    let include_issuer = subset & 0x80 != 0;
    if include_issuer && !global && issuer != domain.aid {
        return Err(Sw(0x6982));
    }
    let entries = visible_entries(profile, (!global).then_some(domain.aid), subset)
        .into_iter()
        .filter(|e| {
            // GP §11.4.2.1 reserves the issuer for b8. Bit 7 selects
            // applications and supplementary security domains only.
            if scope == RegistryScope::RecipientOnly && e.aid != domain.aid {
                return false;
            }
            if e.aid == issuer {
                return include_issuer;
            }
            e.aid.starts_with(prefix)
                && life_cycle.is_none_or(|state| e.state == state)
                && provider.is_none_or(|wanted| e.provider == Some(wanted))
                && owner.is_none_or(|aid| e.parent == aid)
                && load_file.is_none_or(|aid| {
                    matches!(e.object, RegistryObject::Application { package: Some(p), .. } if p == aid)
                })
                && version.is_none_or(|v| {
                    matches!(e.object, RegistryObject::LoadFile { version, .. } if version == v)
                })
        });
    let mut requested = Vec::new();
    if !tagged {
        tags = &[];
    }
    while !tags.is_empty() {
        let tag = wire::read_tag(&mut tags)?.ok_or(Sw::UNKNOWN)?;
        if !requested.contains(&tag) {
            requested.push(tag);
        }
    }
    // TS 102 226 §8.2.1.6.1 uses positions in the card's entire menu,
    // including items outside the selected domain and disabled or locked items.
    let mut menus = BTreeMap::<&[u8], Vec<u8>>::new();
    if subset & 0x40 != 0 && requested.contains(&0xea) {
        for (index, (owner, item)) in profile.image.ordered_menu_entries().into_iter().enumerate() {
            let position = u8::try_from(index + 1).map_err(|_| Sw::DATA)?;
            menus.entry(owner.aid()).or_default().extend([
                position,
                item.id,
                u8::from(item.enabled),
            ]);
        }
    }
    let cursor = |position| RegistryCursor {
        subset,
        tagged,
        query: query.into(),
        position,
    };
    let mut page = Vec::new();
    for (index, entry) in entries.enumerate().skip(start) {
        let menu = menus.get(entry.aid).map_or(&[][..], Vec::as_slice);
        let record = if tagged {
            entry.encode(&requested, menu, profile)?
        } else {
            entry.legacy(subset & 0x10 != 0)?
        };
        if record.len() > limit && page.is_empty() && limit < 256 {
            if continuation {
                state.next = Some(cursor(start));
            }
            return Err(Sw::correct_length(record.len()));
        }
        // Keep each occurrence intact. The card's GET RESPONSE handling
        // transports a single oversized E3 across short APDU responses.
        if !page.is_empty() && page.len() + record.len() > limit {
            state.next = Some(cursor(index));
            return Ok((page, 0x6310));
        }
        page.extend(record);
    }
    if page.is_empty() {
        return Err(Sw::UNKNOWN);
    }
    Ok((page, 0x9000))
}

#[cfg(test)]
mod registry_tests;
