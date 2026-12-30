//! Logical channel state and MANAGE CHANNEL.
use super::*;

// An unopened channel costs one pointer, including on multi-port cards.
pub(super) type ChannelSlot = Option<alloc::boxed::Box<Channel>>;

/// Address of the current elementary file, relative to the MF or a selected application.
#[derive(Default)]
pub(super) struct Channel {
    pub(super) file_security: pin::FileSecurity,
    pub(super) remote_verified_pins: alloc::collections::BTreeSet<usize>,
    pub(super) challenge: Vec<u8>,
    pub(super) applet: Option<usize>,
    pub(super) first_gsm_command: bool,
    pub(super) ara: Option<ara::AraChannel>,
    pub(super) mobile_ip: Option<alloc::boxed::Box<dyn MobileIpSession>>,
    pub(super) auth_blocks: naa::AuthenticationBlocks,
    // EAP key references can overlap native contexts. Never persist or
    // carry a transfer through application or directory selection.
    pub(super) eap_transfer: Option<alloc::boxed::Box<dispatch::eap::Transfer>>,
    pub(super) applet_scp: security_domain::applet::Sessions,
    pub(super) secure_transfer: secure_channel::Transfer,
    pub(super) gba_connections: secure_channel::Connections,
    pub(super) csim: naa::CsimSession,
    pub(super) domain: Option<security_domain::DomainChannel>,
    pub(super) platform: Option<PlatformDomain>,
    pub(super) aid: Vec<u8>,
    pub(super) directory: Vec<u8>,
    pub(super) fid: Option<u16>,
    /// Most recent offset addressed in the selected transparent EF (TS 102 221 §11.1.22).
    pub(super) binary_offset: u16,
    pub(super) record: Option<usize>,
    pub(super) object: Option<objects::Transfer>,
    pub(super) pending: VecDeque<u8>,
    pub(super) pending_status: u16,
    pub(super) pending_authenticated: bool,
    pub(super) pending_cla: u8,
    pub(super) t0_waiting: Option<usize>,
    pub(super) t0_reissue: Option<u8>,
    pub(super) t0_empty_status: Option<u16>,
    pub(super) response_lost: bool,
    pub(super) segment: Vec<u8>,
    pub(super) next_block: u8,
}

impl Channel {
    pub(super) const MAX_CHALLENGE: usize = 256;

    pub(super) fn reset_store_blocks(&mut self) {
        self.segment.clear();
        self.next_block = 0;
    }

    /// Return one chunk while keeping the unread suffix in the original allocation.
    pub(super) fn partial_response(&mut self, length: usize) -> (Vec<u8>, u16) {
        let data = self.pending.drain(..length).collect();
        let remaining = self.pending.len().min(256);
        (data, 0x6100 | u16::from(remaining as u8))
    }

    pub(super) fn is_file_channel(&self) -> bool {
        self.platform.is_none()
            && self.ara.is_none()
            && self.domain.is_none()
            && self.applet.is_none()
    }

    pub(super) fn gsm_application_selected(&self) -> bool {
        self.applet.is_some() && vesta_profile::is_gsm_application(&self.aid)
    }

    /// CCID may echo the original CLA when fetching the result of a T=0 TPDU.
    pub(super) fn pending_response_for(&self, c: &Command) -> bool {
        (!self.pending.is_empty() || self.t0_waiting.is_some() || self.t0_empty_status.is_some())
            && c.is_get_response()
            && (c.channel().is_ok() || self.pending_cla == c.cla)
    }
}

impl Card {
    /// Whether the terminal channel on the current port still selects ISD-R.
    /// A reset or termination can close it without a MANAGE CHANNEL command.
    pub fn isdr_selected(&self, channel: u8) -> bool {
        self.powered
            && !self.port.terminated
            && self
                .port
                .channels
                .get(usize::from(channel))
                .and_then(Option::as_deref)
                .is_some_and(|ch| ch.platform == Some(PlatformDomain::Isdr))
    }

    pub(super) fn manage(&mut self, origin: usize, c: &Command) -> Result<Vec<u8>> {
        if !c.data.is_empty() {
            return Err(Sw::LENGTH);
        }
        match (c.p1, c.p2) {
            (0, _) => self.open_channel(origin, c),
            (0x80, n) => {
                if c.le.is_some() && !c.t0_case_one(self.transport) {
                    return Err(Sw::LENGTH);
                }
                let target = usize::from(n);
                if target == 0 || target >= self.port.channels.len() {
                    return Err(Sw(0x6a81));
                }
                let closed = self.port.channels[target].take().ok_or(Sw(0x6200))?;
                self.deselect_applet(closed.applet, origin, target);
                self.release_application(&closed.aid);
                Ok(Vec::new())
            }
            _ if self.port.channels[origin]
                .as_ref()
                .is_some_and(|source| source.applet.is_some()) =>
            {
                Err(Sw(0x6a81))
            }
            _ => Err(Sw::PARAM),
        }
    }

    fn open_channel(&mut self, origin: usize, c: &Command) -> Result<Vec<u8>> {
        let number = c.p2;
        let source = self.port.channels[origin].as_ref().ok_or(Sw(0x6881))?;
        // TS 102 221 table 11.20 allows only UICC-assigned OPEN. An applet
        // on the origin channel also supports directed OPEN under JCRE 4.6.1.
        if source.applet.is_none() && (number != 0 || c.le != Some(1)) {
            return Err(Sw::PARAM);
        }
        let limit = if self.port.extended_channels { 20 } else { 4 };
        let target = match usize::from(number) {
            0 if c.le != Some(1) => return Err(Sw(0x6c01)),
            0 => (1..limit)
                .find(|&index| self.port.channels[index].is_none())
                .ok_or(Sw(0x6a81))?,
            index if index >= self.port.channels.len() => return Err(Sw(0x6a81)),
            index if index >= limit || self.port.channels[index].is_some() => {
                return Err(Sw::PARAM)
            }
            // A case 1 command carried as a T=0 TPDU has an extra zero P3.
            _ if c.le.is_some() && !c.t0_case_one(self.transport) => {
                return Err(Sw::LENGTH);
            }
            index => index,
        };
        let response = if number == 0 {
            vec![target as u8]
        } else {
            Vec::new()
        };
        let mut channel = Channel::default();
        if origin != 0 {
            // GP §6.4.3.2 selects the same SD with independent channel state.
            if source.domain.is_some() {
                let aid = source.aid.clone();
                self.activate_domain(target, &aid)?;
                return Ok(response);
            }
            if source.ara.is_some() {
                // GP §6.4.3.2 selects the same ARA with a fresh device and
                // management session, including for a registered ARA-C.
                let aid = source.aid.clone();
                self.activate_ara(target, &aid)?;
                return Ok(response);
            }
            if source.platform == Some(PlatformDomain::Ecasd) {
                channel.platform = source.platform;
                self.port.channels.set(target, channel);
                return Ok(response);
            }
            if source.platform == Some(PlatformDomain::Isdr) {
                return Err(Sw::CONDITIONS);
            }
            channel.applet = source.applet;
            channel.directory.clone_from(&source.directory);
            channel.aid.clone_from(&source.aid);
        }
        if let Some(profile) = self.profiles.active(self.port.number) {
            // TS 102 221 §8.7 opens the MF from a UICC application on
            // channel zero. A GP application instead uses its GP registry.
            if origin == 0
                && (source.domain.is_some() || source.applet.is_some() || source.ara.is_some())
            {
                match profile.implicit_selection(target as u8)? {
                    Some(security_domain::ImplicitSelection::Ara) => {
                        self.activate_ara(target, ARA_M_AID)?;
                        return Ok(response);
                    }
                    Some(security_domain::ImplicitSelection::Domain(aid)) => {
                        self.activate_domain(target, &aid)?;
                        return Ok(response);
                    }
                    Some(security_domain::ImplicitSelection::Applet(index)) => {
                        channel.applet = Some(index);
                        channel.aid = profile.image.applets[index].aid().into();
                    }
                    None => {}
                }
            }
            if source.platform.is_none()
                && source.ara.is_none()
                && source.domain.is_none()
                && source.applet.is_none()
                && profile
                    .image
                    .directory(&source.directory)
                    .is_some_and(|d| d.descriptor[0] & 0x40 == 0)
            {
                return Err(Sw::CONDITIONS);
            }
            if channel.applet.is_none() {
                files::check_sharing(
                    self.port.channels.file_contexts(),
                    target,
                    &profile.image,
                    &channel.directory,
                    None,
                )?;
            }
        }
        if let Some(index) = channel.applet {
            // Apply the same card-wide override as an explicit SELECT.
            if self.card_ara_for(&channel.aid).is_some() {
                self.activate_ara(target, &channel.aid)?;
                return Ok(response);
            }
            channel.first_gsm_command = vesta_profile::is_gsm_application(&channel.aid);
            let channels = self.other_applet_channels(target);
            self.with_applets(&channels, |apps, session| {
                let app = apps.get(index).ok_or(Sw::CONDITIONS)?;
                if !app.selectable_on(session) {
                    return Err(Sw::CONDITIONS);
                }
                app.select_on_channel(origin as u8, target as u8, session)
                    .map_err(Sw)
            })?;
        }
        if origin != 0 {
            channel.file_security = pin::FileSecurity::inherit(&mut self.port.channels, origin)?;
        }
        self.port.channels.set(target, channel);
        Ok(response)
    }
}
