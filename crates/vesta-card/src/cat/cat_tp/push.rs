//! TS 102 226 §9.2.1–2, asynchronous remote UDP bearer and CAT-TP establishment.
use super::{
    command, take, terminal_supports_cat_tp, wire, Card, CatTpBearer, Link, Opening, Result,
    Session, Sw,
};
use crate::CardBackend;
use alloc::{boxed::Box, vec, vec::Vec};

/// Called with the compact RFM additional response data when a PUSH completes.
pub type PushReceipt = Box<dyn Fn(&mut dyn CardBackend, &[u8]) -> Result<()> + Send>;

pub(crate) struct PendingPush {
    // The completion receipt may outlive a failed bearer.
    owner: Vec<u8>,
    receipt: PushReceipt,
    stage: Stage,
}

enum Stage {
    Opening,
    Syn,
    WaitPeer,
    Ack,
    Finished(Vec<u8>),
}

impl PendingPush {
    pub(crate) fn uses_rfm(&self, aid: &[u8]) -> bool {
        self.owner == aid
    }

    pub(super) fn fail(&mut self, response: &[u8]) {
        let mut result = vec![1, 0x6f, 0];
        match self.stage {
            Stage::Opening => {
                let mut fields = response;
                while let Ok(Some((tag, cr, value))) = take(&mut fields) {
                    if tag == 3 && value.first().is_some_and(|&v| v >= 0x10) {
                        wire::put(&mut result, if cr { 0x83 } else { 3 }, value);
                        break;
                    }
                }
            }
            Stage::Syn => result.push(1),
            Stage::WaitPeer => result.push(2),
            Stage::Ack => result.push(3),
            Stage::Finished(_) => return,
        }
        self.stage = Stage::Finished(result);
    }

    pub(super) fn send_failed(&mut self) {
        // If the terminal rejected a SYN retransmission, the failure happened
        // while sending, rather than while waiting for the peer.
        if matches!(self.stage, Stage::WaitPeer) {
            self.stage = Stage::Syn;
        }
    }

    pub(super) fn responded(&mut self, kind: u8, open: bool) {
        self.stage = match (&self.stage, kind) {
            (Stage::Opening, 0x40) | (Stage::Ack, 0x43) => Stage::Finished(vec![1, 0x90, 0]),
            (Stage::Syn, 0x43) => Stage::WaitPeer,
            (Stage::WaitPeer, 0x42) if open => Stage::Ack,
            _ => return,
        };
    }
}

fn open_command(fields: &[u8], limit: u16) -> Result<Opening> {
    let (command, max_pdu) = bip_open_command(fields, limit, 1)?;
    Ok(Opening::Push { command, max_pdu })
}

pub(super) fn bip_open_command(
    mut fields: &[u8],
    limit: u16,
    protocol: u8,
) -> Result<(Vec<u8>, u16)> {
    let mut logins = Vec::new();
    let mut bearer = None;
    let mut buffer = None;
    let mut transport = None;
    let mut address = None;
    let mut presentation = [None; 4];
    let mut network_name = None;
    while !fields.is_empty() {
        let raw = fields;
        let (tag, required, value) = take(&mut fields)?.ok_or(Sw::DATA)?;
        let encoded = &raw[..raw.len() - fields.len()];
        match (tag, value) {
            (tag @ (5 | 0x1e | 0x50 | 0x68), _) => {
                let index = match tag {
                    5 => 0,
                    0x1e => 1,
                    0x50 => 2,
                    _ => 3,
                };
                if presentation[index].replace(encoded).is_some() {
                    return Err(Sw::DATA);
                }
            }
            (0x35, [3] | [2 | 8..=12, ..]) if bearer.is_none() => bearer = Some(encoded),
            (0x39, [hi, lo]) if buffer.is_none() => {
                let size = u16::from_be_bytes([*hi, *lo]);
                if size == 0 {
                    return Err(Sw::DATA);
                }
                buffer = Some(size);
            }
            (0x3c, [mode, hi, lo])
                if *mode == protocol && transport.is_none() && (*hi, *lo) != (0, 0) =>
            {
                transport = Some(encoded)
            }
            (0x3e, [0x21, _, _, _, _] | [0x57, ..])
                if transport.is_some()
                    && address.is_none()
                    && (value[0] != 0x57 || value.len() == 17) =>
            {
                address = Some(encoded)
            }
            (0x0d, _) if transport.is_none() => {
                logins.push(encoded);
            }
            (0x47, _) if transport.is_none() && network_name.is_none() => {
                network_name = Some(encoded)
            }
            (0x35 | 0x39 | 0x3c | 0x3e | 0x0d | 0x47 | 1..=3, _) => return Err(Sw::DATA),
            _ if !required => (),
            _ => return Err(Sw::DATA),
        }
    }
    if !matches!(logins.len(), 0 | 2) {
        return Err(Sw::DATA);
    }
    let [alpha, icon, attributes, frame] = presentation;
    if attributes.is_some() && alpha.is_none() {
        return Err(Sw::DATA);
    }
    let mut body = Vec::new();
    body.extend_from_slice(alpha.unwrap_or_default());
    body.extend_from_slice(icon.unwrap_or_default());
    body.extend_from_slice(bearer.unwrap_or(&[0xb5, 1, 3]));
    // TS 102 223 §8.55 sizes the terminal's channel buffers, not a CAT-TP PDU.
    let requested_buffer = buffer.unwrap_or(limit);
    wire::put(&mut body, 0xb9, &requested_buffer.to_be_bytes());
    body.extend_from_slice(network_name.unwrap_or_default());
    for login in logins {
        body.extend_from_slice(login);
    }
    if protocol != 0 {
        body.extend(transport.ok_or(Sw::DATA)?);
        body.extend(address.ok_or(Sw::DATA)?);
    } else if transport.is_some() || address.is_some() {
        return Err(Sw::DATA);
    }
    body.extend_from_slice(attributes.unwrap_or_default());
    body.extend_from_slice(frame.unwrap_or_default());
    let cmd = command(0x40, if protocol == 0 { 9 } else { 1 }, 0x82, &body);
    (cmd.len() <= 255)
        .then_some((cmd, limit.min(requested_buffer)))
        .ok_or(Sw::LENGTH)
}

impl Card {
    /// Start an authenticated file-management PUSH. The caller
    /// authenticates the TAR and commits replay protection before invoking this method.
    pub fn start_rfm_push(
        &mut self,
        tar: [u8; 3],
        operation: u8,
        fields: &[u8],
        nonce: [u8; 4],
        receipt: PushReceipt,
    ) -> Result<()> {
        self.active_profile()
            .ok_or(Sw::CONDITIONS)?
            .rfm_target(tar)?;
        self.start_ota_push(tar, operation, fields, nonce, receipt)
    }

    /// Start a PUSH for the authenticated RAM domain or RFM instance on this port.
    pub fn start_ota_push(
        &mut self,
        tar: [u8; 3],
        operation: u8,
        mut fields: &[u8],
        nonce: [u8; 4],
        receipt: PushReceipt,
    ) -> Result<()> {
        if self.remote_script_busy() {
            return Err(Sw(0x9300));
        }
        let profile = self.active_profile().ok_or(Sw::CONDITIONS)?;
        let target = profile.ota_target(tar)?;
        let ram = target.rfm_aid().is_none();
        let owner = target.recipient_aid().to_vec();
        let iccid = profile.wire_iccid();
        if ram {
            self.interrupt_ram_chain(&owner);
        } else {
            self.interrupt_rfm_chain(&owner);
        }
        if !self.powered
            || self.port.push.is_some()
            || self.port.terminated
            || self.profile_change_pending()
            || self.port.clock.is_none()
            || !terminal_supports_cat_tp(&self.port.terminal_profile)
        {
            return Err(Sw::CONDITIONS);
        }
        let mut limits = self.cat_tp_limits();
        let stage = match operation {
            1 => {
                if self.port.cat_tp.is_some() {
                    return Err(Sw::CONDITIONS);
                }
                let cmd = open_command(fields, limits.max_pdu_size)?;
                self.port.cat_tp = Some(Box::new(CatTpBearer {
                    link: Link::Opening(cmd),
                    owner: Some(owner.clone()),
                    available: 0,
                    incoming: Vec::new(),
                    discard: false,
                }));
                self.port.event_list.request_cat_tp();
                Stage::Opening
            }
            2 => {
                let tp = self
                    .port
                    .cat_tp
                    .as_mut()
                    .filter(|tp| tp.owner.as_ref() == Some(&owner))
                    .ok_or(Sw::CONDITIONS)?;
                let Link::Ready { id, max_pdu } = tp.link else {
                    return Err(Sw::CONDITIONS);
                };
                let mut port = None;
                let mut id_data = None;
                let mut size = None;
                while !fields.is_empty() {
                    let (tag, required, value) = take(&mut fields)?.ok_or(Sw::DATA)?;
                    match (tag, value) {
                        (0x3c, [0, hi, lo]) if port.is_none() && *hi >= 4 => {
                            port = Some(u16::from_be_bytes([*hi, *lo]))
                        }
                        (0x36, id) if id_data.is_none() => id_data = Some(id),
                        (0x39, []) if size.is_none() => size = Some(0),
                        (0x39, [hi, lo]) if size.is_none() => {
                            size = Some(u16::from_be_bytes([*hi, *lo]))
                        }
                        (0x3c | 0x36 | 0x39, _) => return Err(Sw::DATA),
                        _ if !required => (),
                        _ => return Err(Sw::DATA),
                    }
                }
                limits.max_pdu_size = limits.max_pdu_size.min(max_pdu);
                if let Some(requested) = size.filter(|n| *n != 0 && *n <= limits.max_sdu_size) {
                    limits.max_sdu_size = requested;
                }
                let local = 1024 + u16::from_be_bytes([nonce[0], nonce[1]]) % 64512;
                let mut session = Session::new(
                    super::OpenMode::Active,
                    local,
                    port.ok_or(Sw::DATA)?,
                    u16::from_be_bytes([nonce[2], nonce[3]]),
                    limits,
                    id_data.unwrap_or(&iccid),
                    3,
                )?;
                session.require_empty_peer_id();
                tp.link = Link::Active {
                    id,
                    max_pdu: limits.max_pdu_size,
                    session,
                    deferred: None,
                };
                Stage::Syn
            }
            _ => return Err(Sw::PARAM),
        };
        self.port.push = Some(PendingPush {
            owner,
            stage,
            receipt,
        });
        self.schedule_toolkit_commands();
        Ok(())
    }

    pub(crate) fn finish_push(&mut self, backend: &mut impl CardBackend) -> Result<()> {
        let Some(push) = self.port.push.as_mut() else {
            return Ok(());
        };
        if matches!(
            self.port.cat_tp.as_deref().map(|tp| &tp.link),
            None | Some(Link::Closing(_) | Link::CloseFailed(_))
        ) {
            push.fail(&[]);
        }
        if let Stage::Finished(data) = &push.stage {
            (push.receipt)(backend, data)?;
            self.port.push = None;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_validates_packet_bearer_fields_and_honors_the_requested_buffer() {
        let endpoint = [0xbc, 3, 1, 0x12, 0x34, 0xbe, 5, 0x21, 192, 0, 2, 1];
        for invalid in [
            &[0xbe, 0][..], // local address
            &[0x8d, 1, 4],  // login without password
            &[0xb9, 2, 0, 0],
            &[0xd0, 4, 0, 1, 0, 0], // text attributes without an alpha identifier
        ] {
            assert!(matches!(
                open_command(&[invalid, &endpoint].concat(), 224),
                Err(Sw::DATA)
            ));
        }
        let ordered = [
            &[0x85, 1, b'A', 0xb9, 2, 0, 48, 0x8d, 0, 0x8d, 0][..],
            &endpoint,
        ]
        .concat();
        let open = open_command(&ordered, 224).unwrap();
        let Opening::Push { command, .. } = &open else {
            unreachable!()
        };
        assert_eq!(
            &command[11..],
            [&ordered[..3], &[0xb5, 1, 3], &ordered[3..]].concat()
        );
        assert!(matches!(
            open.connected(1, Some(&[3]), Some(&[0, 128])),
            Ok(Link::Ready { max_pdu: 48, .. })
        ));
    }

    #[test]
    fn push_keeps_the_requested_terminal_buffer_separate_from_the_pdu_limit() {
        let fields = [
            0xb9, 2, 4, 0, 0xbc, 3, 1, 0x12, 0x34, 0xbe, 5, 0x21, 192, 0, 2, 1,
        ];
        let open = open_command(&fields, 224).unwrap();
        let Opening::Push { command, .. } = &open else {
            unreachable!()
        };
        assert_eq!(&command[11..], [&[0xb5, 1, 3], fields.as_slice()].concat());
        for (granted, expected) in [(512u16, 224), (64, 64)] {
            let link = open
                .connected(1, Some(&[3]), Some(&granted.to_be_bytes()))
                .unwrap();
            assert!(matches!(link, Link::Ready { id: 1, max_pdu } if max_pdu == expected));
        }
    }
}
