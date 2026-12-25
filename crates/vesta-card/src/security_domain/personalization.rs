//! GP INSTALL [for personalization] and STORE DATA block handling.
use super::*;

pub(crate) struct StoreAuthority {
    pub(crate) authenticated: bool,
    pub(crate) owner: bool,
    pub(crate) scp11c: bool,
}

pub(crate) enum Personalization {
    Ara(crate::ara::Store),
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
    pub(crate) fn ara(&mut self) -> Option<&mut crate::ara::Store> {
        match self {
            Self::Ara(store) => Some(store),
            Self::Profile { .. } | Self::Domain { .. } | Self::Applet { .. } => None,
        }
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
    if c.data.is_empty() || data.len() + c.data.len() > crate::MAX_SEGMENT {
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

pub(super) fn start_personalization(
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
    } else if target == crate::ARA_M_AID && profile.has_ara_master() {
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
    pub(crate) fn domain_store(
        &mut self,
        index: usize,
        mut target: crate::ara::StoreTarget,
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
                        crate::ara::StoreTarget::Remote(_) => {
                            let updated =
                                self.update_operator_metadata(index, fields, |_| Ok(()))?;
                            self.profiles[index].details.operator_metadata_modified = true;
                            updated
                        }
                        crate::ara::StoreTarget::Terminal(_) => {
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
}
