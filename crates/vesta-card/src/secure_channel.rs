//! ETSI TS 102 221 §11.1.20 command block transport for application SAs.
use crate::{ApduTransport, Command, Result, Sw};
use alloc::vec::Vec;
use vesta_profile::ber_file::{object_size, ObjectError};

mod transaction;
use transaction::Transaction;

#[derive(Default)]
pub(crate) struct Transfer {
    procedure: u8,
    request: Vec<u8>,
    last_start: usize,
    response: Option<Vec<u8>>,
    delivered: bool,
    discovery_offset: Option<usize>,
}

impl Transfer {
    pub(crate) fn in_progress(&self) -> bool {
        (self.response.is_some() || !self.request.is_empty()) && !self.delivered
    }

    /// The terminal receives one complete 255-octet block, or the shorter final block.
    pub(crate) fn discover(
        &mut self,
        c: &Command<'_>,
        transport: ApduTransport,
        generate: impl FnOnce() -> Result<Vec<u8>>,
    ) -> Result<(Vec<u8>, u16)> {
        if c.extended {
            return Err(Sw::LENGTH);
        }
        let block = c.p2 & 0xe0;
        if !matches!(block, 0xa0 | 0x20 | 0x60) {
            return Err(Sw::PARAM);
        }
        let le = c.le.filter(|_| c.data.is_empty()).ok_or(Sw::LENGTH)?;
        if block == 0xa0 {
            *self = Self {
                response: Some(generate()?),
                ..Default::default()
            };
        }
        let data = self
            .response
            .as_ref()
            .filter(|_| self.procedure == 0)
            .ok_or(Sw::CONDITIONS)?;
        let start = match block {
            0xa0 => 0,
            0x20 => self
                .discovery_offset
                .and_then(|n| n.checked_add(255))
                .filter(|n| *n < data.len())
                .ok_or(Sw::CONDITIONS)?,
            _ => self.discovery_offset.ok_or(Sw::CONDITIONS)?,
        };
        let end = (start + 255).min(data.len());
        let size = end - start;
        if le < size || transport == ApduTransport::T0 && le != size {
            return Err(Sw::correct_length(size));
        }
        self.discovery_offset = Some(start);
        self.delivered = end == data.len();
        Ok((
            data[start..end].to_vec(),
            if self.delivered { 0x9000 } else { 0x62f1 },
        ))
    }

    pub(crate) fn exchange(
        &mut self,
        c: &Command<'_>,
        transport: ApduTransport,
        execute: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
    ) -> Result<(Vec<u8>, u16)> {
        let procedure = c.p1 & 15;
        let block = c.p2 & 0xe0;
        if c.extended {
            return Err(Sw::LENGTH);
        }
        match block {
            0xa0 | 0x60 => {
                let le = c.le.filter(|_| c.data.is_empty()).ok_or(Sw::LENGTH)?;
                let response = self
                    .response
                    .as_ref()
                    .filter(|v| !v.is_empty())
                    .filter(|_| self.procedure == procedure && (block == 0x60) == self.delivered)
                    .ok_or(Sw::CONDITIONS)?;
                if le < response.len() || transport == ApduTransport::T0 && le != response.len() {
                    return Err(Sw::correct_length(response.len()));
                }
                self.delivered = true;
                return Ok((response.clone(), 0x9000));
            }
            0x80 | 0 | 0x40 => (),
            0x20 => return Err(Sw::CONDITIONS),
            _ => return Err(Sw::PARAM),
        }
        if c.le.is_some() || c.data.is_empty() || c.data.len() > 255 {
            return Err(Sw::LENGTH);
        }
        if block == 0x80 {
            *self = Self {
                procedure,
                ..Default::default()
            };
        } else if self.procedure != procedure || self.request.is_empty() {
            return Err(Sw::CONDITIONS);
        } else if block == 0x40 {
            if self.request[self.last_start..] != *c.data {
                return Err(Sw::CONDITIONS);
            }
            let sw = match &self.response {
                None => 0x63f1,
                Some(v) if v.is_empty() => 0x9000,
                Some(_) => 0x62f3,
            };
            return Ok((Vec::new(), sw));
        } else if self.response.is_some() {
            return Err(Sw::CONDITIONS);
        }
        self.last_start = self.request.len();
        self.request.extend_from_slice(c.data);
        if self.request.first() != Some(&0x73) {
            *self = Self::default();
            return Err(Sw::DATA);
        }
        match object_size(&self.request, 1) {
            Ok(end) if self.request.len() <= end && end <= crate::MAX_SEGMENT => {
                if self.request.len() != end {
                    return Ok((Vec::new(), 0x63f1));
                }
            }
            Err(ObjectError::Length) => return Ok((Vec::new(), 0x63f1)),
            _ => {
                *self = Self::default();
                return Err(Sw::DATA);
            }
        }
        let result = execute(&self.request);
        let response = result.inspect_err(|_| *self = Self::default())?;
        self.delivered = response.is_empty();
        let sw = if self.delivered { 0x9000 } else { 0x62f3 };
        self.response = Some(response);
        Ok((Vec::new(), sw))
    }
}

/// Cryptographic state of one volatile TS 102 484 application connection.
/// Implementations release and erase session keys when the logical channel closes.
pub trait GbaConnection: Send {
    fn master_id(&self) -> &[u8; 16];
    fn id(&self) -> &[u8; 16];
    fn start(&mut self, algorithms: &[u8], proof: &[u8]) -> Result<()>;
    fn terminate(&self, proof: &[u8]) -> Result<()>;
    fn decrypt(&mut self, blob: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>>;
    fn abort_request(&mut self) -> Result<()>;
    fn encrypt(&mut self, apdu: &[u8]) -> Result<Vec<u8>>;
}

pub type EstablishedConnection = (alloc::boxed::Box<dyn GbaConnection>, Vec<u8>);

struct Slot {
    session: alloc::boxed::Box<dyn GbaConnection>,
    container: u8,
    data: Transaction,
}

#[derive(Default)]
pub(super) struct Connections {
    slots: [Option<Slot>; 4],
}

impl Connections {
    pub(super) fn occupied(&self) -> bool {
        self.slots.iter().any(Option::is_some)
    }

    pub(super) fn active(
        &mut self,
        rsp: &mut impl crate::NetworkBackend,
        profile: &crate::CardProfile,
        aid: &[u8],
    ) -> Result<bool> {
        for slot in &mut self.slots {
            if let Some(active) = slot.as_ref().filter(|s| s.container != 0) {
                if rsp.gba_master_live(profile, aid, active.session.master_id())? {
                    return Ok(true);
                }
                *slot = None;
            }
        }
        Ok(false)
    }

    pub(super) fn manage(
        &mut self,
        rsp: &mut impl crate::NetworkBackend,
        profile: &crate::CardProfile,
        aid: &[u8],
        procedure: u8,
        request: &[u8],
    ) -> Result<Vec<u8>> {
        use crate::wire::{single, take, tlv};
        let (0x73, mut fields) = single(request)? else {
            return Err(Sw::DATA);
        };
        match procedure {
            1 => rsp.manage_gba_sa(profile, aid, procedure, request),
            2 => {
                // Reclaim revoked associations before applying the four-session capacity.
                for slot in &mut self.slots {
                    if let Some(active) = slot {
                        if !rsp.gba_master_live(profile, aid, active.session.master_id())? {
                            *slot = None;
                        }
                    }
                }
                let slot = self
                    .slots
                    .iter_mut()
                    .find(|s| s.is_none())
                    .ok_or(Sw(0x6a84))?;
                let (session, response) = rsp.gba_begin_connection(profile, aid, request)?;
                *slot = Some(Slot {
                    session,
                    container: 0,
                    data: Default::default(),
                });
                Ok(response)
            }
            3 => {
                let (0x89, algorithms) = take(&mut fields)? else {
                    return Err(Sw::DATA);
                };
                let (0x8b, id) = take(&mut fields)? else {
                    return Err(Sw::DATA);
                };
                let (0x8d, proof) = take(&mut fields)? else {
                    return Err(Sw::DATA);
                };
                let (0x8e, [container @ 1..=252]) = take(&mut fields)? else {
                    return Err(Sw::DATA);
                };
                if !fields.is_empty()
                    || id.len() != 16
                    || proof.len() != 16
                    || algorithms.len() != 2
                {
                    return Err(Sw::DATA);
                }
                let (index, slot) = self
                    .slots
                    .iter_mut()
                    .enumerate()
                    .find(|(_, slot)| slot.as_ref().is_some_and(|s| s.session.id() == id))
                    .ok_or(Sw(0x9863))?;
                let active = slot.as_mut().ok_or(Sw(0x9863))?;
                if active.container != 0 {
                    return Err(Sw::CONDITIONS);
                }
                if !rsp.gba_master_live(profile, aid, active.session.master_id())? {
                    *slot = None;
                    return Err(Sw(0x9863));
                }
                if let Err(sw) = active.session.start(algorithms, proof) {
                    *slot = None;
                    return Err(sw);
                }
                active.container = *container;
                Ok(tlv(0x53, &[(index as u8) << 6]))
            }
            4 if fields.first() == Some(&0x8b) => {
                let mut remove = [false; 4];
                while !fields.is_empty() {
                    let (0x8b, value) = take(&mut fields)? else {
                        return Err(Sw::DATA);
                    };
                    if value.len() != 32 {
                        return Err(Sw::DATA);
                    }
                    let (id, proof) = value.split_at(16);
                    if let Some((index, slot)) = self.slots.iter().enumerate().find_map(|(i, s)| {
                        s.as_ref().filter(|s| s.session.id() == id).map(|s| (i, s))
                    }) {
                        if rsp.gba_master_live(profile, aid, slot.session.master_id())? {
                            slot.session.terminate(proof)?;
                        }
                        remove[index] = true;
                    }
                }
                for (slot, remove) in self.slots.iter_mut().zip(remove) {
                    if remove {
                        *slot = None;
                    }
                }
                Ok(Vec::new())
            }
            4 => rsp.manage_gba_sa(profile, aid, procedure, request),
            _ => Err(Sw::PARAM),
        }
    }
}

impl crate::Card {
    pub(super) fn transact_gba(
        &mut self,
        index: usize,
        c: &Command<'_>,
        rsp: &mut impl crate::CardBackend,
    ) -> Result<(Vec<u8>, u16)> {
        crate::validate_transact_data(c, self.transport)?;
        let session = usize::from(c.p1 >> 6);
        let sw = 0x9200
            | ((session as u16) << 1)
            | if self.proactive_pending() && !self.port.fetched {
                8
            } else {
                0
            };
        let profile =
            crate::CardProfile::active_on(&self.profiles, self.port.number).ok_or(Sw(0x9863))?;
        let ch = self.port.channels[index].as_mut().ok_or(Sw::CONDITIONS)?;
        let slot = &mut ch.gba_connections.slots[session];
        let active = slot
            .as_mut()
            .filter(|s| s.container != 0)
            .ok_or(Sw(0x9863))?;
        if !rsp.gba_master_live(profile, &ch.aid, active.session.master_id())? {
            *slot = None;
            return Err(Sw(0x9863));
        }
        if c.p1 & 2 != 0 {
            if matches!(active.data, Transaction::Receiving { .. }) {
                if let Err(sw) = active.session.abort_request() {
                    *slot = None;
                    return Err(sw);
                }
            }
            active.data = Default::default();
            return Ok((Vec::new(), sw));
        }
        let size = usize::from(active.container);
        if c.p1 & 4 == 0 {
            return active.data.read(c, self.transport, size, sw);
        }
        let Some(blob) = active.data.receive(c, size)? else {
            return Ok((Vec::new(), sw));
        };
        let decoded = match active.session.decrypt(&blob) {
            Ok(bytes) => bytes,
            Err(sw) => {
                *slot = None;
                return Err(sw);
            }
        };
        let applet = ch.applet;
        let command = Command::parse(&decoded).and_then(|cmd| {
            if crate::wire::encoded_channel(cmd.cla) != index {
                return Err(Sw(0x6989));
            }
            if cmd.extended {
                return Err(Sw::LENGTH);
            }
            if let Some(slot) = applet {
                if !profile
                    .image
                    .applets
                    .get(slot)
                    .is_some_and(|app| app.aid() == ch.aid && app.menu_selectable())
                {
                    return Err(Sw::CONDITIONS);
                }
                if cmd.cla == 0xff || cmd.cla & 0xe0 == 0x20 {
                    return Err(Sw::CLASS);
                }
            } else {
                cmd.channel()?;
                let adf = profile
                    .image
                    .adf(&ch.aid)
                    .filter(|adf| adf.is_provisioned() && ch.directory.starts_with(&adf.path))
                    .ok_or(Sw::CONDITIONS)?;
                let select_file = cmd.cla & 0x80 == 0
                    && cmd.ins == 0xa4
                    && matches!(cmd.p1, 0 | 1 | 3 | 8 | 9)
                    && !crate::files::selects_mf(&cmd)
                    && !(cmd.p1 == 8 && cmd.data.len() == 2)
                    && crate::files::resolve(&profile.image, ch, cmd.p1, cmd.data)
                        .is_ok_and(|(path, _)| path.starts_with(&adf.path));
                if !(select_file
                    || matches!(
                        (cmd.cla & 0x80, cmd.ins),
                        (
                            0,
                            0x84 | 0x88
                                | 0x89
                                | 0xb0
                                | 0xb2
                                | 0xd6
                                | 0xdc
                                | 0x20
                                | 0x24
                                | 0x26
                                | 0x28
                                | 0x2c
                        ) | (0x80, 0x32 | 0x78 | 0xcb | 0xdb | 0xf2)
                    ))
                {
                    return Err(Sw(0x6d00));
                }
            }
            Ok(cmd)
        });
        let result = command.and_then(|cmd| {
            if let Some(slot) = applet {
                // The authenticated peer addresses this instance directly. Even
                // SELECT and MANAGE CHANNEL cannot dispatch to another endpoint.
                let reply = self.process_applet(
                    slot,
                    index,
                    &decoded,
                    &self.other_applet_channels(index),
                    rsp,
                )?;
                Ok((reply.data, reply.completion.err().unwrap_or(0x9000)))
            } else {
                self.route_command(cmd, &decoded, rsp, false, None, true)
            }
        });
        let (data, status) = result.unwrap_or_else(|sw| (Vec::new(), sw.0));
        let mut data = zeroize::Zeroizing::new(data);
        data.extend(status.to_be_bytes());
        let slot = &mut self.port.channels[index]
            .as_mut()
            .ok_or(Sw::CONDITIONS)?
            .gba_connections
            .slots[session];
        let active = slot.as_mut().ok_or(Sw::CONDITIONS)?;
        let blob = match active.session.encrypt(&data) {
            Ok(blob) => blob,
            Err(sw) => {
                *slot = None;
                return Err(sw);
            }
        };
        active.data = Transaction::Reply {
            blob,
            next: 0,
            last: None,
        };
        Ok((Vec::new(), sw | 1))
    }
}
