//! GP Amendment F §7.5. PSO reassembles one certificate at a time on its logical channel.
use super::{CardBackend, Command, Result, Sw};
use alloc::vec::Vec;

#[derive(Default)]
pub(crate) struct Certificates {
    block: Option<Block>,
    verified: Option<Verified>,
}

struct Block {
    header: [u8; 3],
    data: Vec<u8>,
}

struct Verified {
    context: Vec<u8>,
    leaf: bool,
}

impl Certificates {
    pub(super) fn is_idle(&self) -> bool {
        self.block.is_none() && self.verified.is_none()
    }

    pub(crate) fn check_continuation(&mut self, c: Option<&Command>) -> Result<()> {
        if self.is_idle() {
            return Ok(());
        }
        if let Some(block) = &self.block {
            if c.is_some_and(|c| c.ins == 0x2a && [c.cla, c.p1 & 0x7f, c.p2] == block.header) {
                return Ok(());
            }
            *self = Self::default();
            if c.is_some_and(|c| matches!(c.ins, 0x2a | 0x82)) {
                return Err(Sw::CONDITIONS);
            }
        } else if !c.is_some_and(|c| c.ins == 0x2a || c.is_scp11_mutual()) {
            *self = Self::default();
        }
        Ok(())
    }

    pub(super) fn consume(&mut self) -> Result<Option<Vec<u8>>> {
        match core::mem::take(self).verified {
            Some(Verified {
                context,
                leaf: true,
            }) => Ok((!context.is_empty()).then_some(context)),
            Some(_) => Err(Sw::CONDITIONS),
            None => Ok(None),
        }
    }

    pub(super) fn submit(
        &mut self,
        c: &Command,
        data: &[u8],
        domain: &vesta_profile::security_domain::Scp11Domain<'_>,
        backend: &mut (impl CardBackend + ?Sized),
    ) -> Result<(Vec<u8>, u16)> {
        let mut pending = core::mem::take(self);
        let mut block = pending.block.take().unwrap_or_else(|| Block {
            header: [c.cla, c.p1 & 0x7f, c.p2],
            data: Vec::new(),
        });
        if data.is_empty() || data.len() > 255 || block.data.len() + data.len() > u16::MAX.into() {
            return Err(Sw::LENGTH);
        }
        block.data.extend_from_slice(data);
        if c.p1 & 0x80 != 0 {
            pending.block = Some(block);
            *self = pending;
        } else {
            let leaf = c.p2 & 0x80 == 0;
            let parent = pending.verified.filter(|v| !v.leaf);
            let context = backend.verify_scp11_certificate(
                domain,
                [c.p1, c.p2 & 0x7f],
                parent.as_ref().map(|v| v.context.as_slice()),
                &block.data,
                leaf,
            )?;
            self.verified = Some(Verified { context, leaf });
        }
        Ok((Vec::new(), 0x9000))
    }
}

/// GP Amendment F §§7.2–7.4. Query the installed and journaled SD objects.
pub(crate) fn data(
    domain: &vesta_profile::security_domain::Scp11Domain<'_>,
    tag: u16,
    query: &[u8],
) -> Result<Vec<u8>> {
    use super::{tlv, wire};
    let ids = |card_ca| domain.scp11_ca_identifiers(card_ca).map_err(|_| Sw::DATA);
    match tag {
        0x83 => {
            let (0xa6, crt) = wire::single(query)? else {
                return Err(Sw::DATA);
            };
            let (0x42, issuer) = wire::single(crt)? else {
                return Err(Sw::DATA);
            };
            if !(1..=16).contains(&issuer.len()) {
                return Err(Sw::DATA);
            }
            let key = domain
                .ca_kloc_key(issuer)
                .map_err(|_| Sw::DATA)?
                .ok_or(Sw::UNKNOWN)?;
            Ok(tlv(tag, &key))
        }
        0xbf21 => {
            let (0xa6, crt) = wire::single(query)? else {
                return Err(Sw::DATA);
            };
            let key = match wire::single(crt)? {
                (0x83, [kid, kvn]) => [*kid, *kvn],
                (0x42, ca) if (1..=16).contains(&ca.len()) => ids(true)?
                    .into_iter()
                    .find_map(|(key, name)| (name == ca).then_some(key))
                    .ok_or(Sw::UNKNOWN)?,
                _ => return Err(Sw::DATA),
            };
            domain
                .scp11_certificate_store(&key)
                .map_err(|_| Sw::DATA)?
                .ok_or(Sw::UNKNOWN)
        }
        0xff33 | 0xff34 => {
            if !query.is_empty() {
                return Err(Sw::LENGTH);
            }
            let mut result = Vec::new();
            for (key, ca) in ids(tag == 0xff34)? {
                wire::put(&mut result, 0x42, ca);
                wire::put(&mut result, 0x83, &key);
            }
            Ok(tlv(tag, &result))
        }
        _ => Err(Sw::UNKNOWN),
    }
}

impl super::DomainChannel {
    pub(super) fn authorize(
        &self,
        session: &dyn crate::AraManagement,
        profile: &crate::CardProfile,
        aid: &[u8],
        c: &Command,
        plain: &[u8],
    ) -> Result<()> {
        use super::Personalization;
        let security_level = session.current_security_level();
        if session.is_scp11c()
            && (matches!(c.ins, 0xd8 | 0xf0)
                || c.ins == 0xe4 && matches!(plain.first(), Some(0xd0 | 0xd2))
                || c.ins == 0xf2 && security_level & 0x40 != 0)
        {
            return Err(Sw::CONDITIONS);
        }
        let recipient = match &self.personalization {
            Some(Personalization::Applet { recipient, .. }) => profile
                .image
                .applets
                .iter()
                .find(|app| recipient.matches(app))
                .map(|app| app.aid()),
            Some(Personalization::Ara(_)) => Some(self.ara_recipient.as_slice()),
            // STORE DATA forwarded to the ISD-P still targets a Security Domain.
            _ => None,
        };
        // BF20 authorizes every object in the completed STORE DATA command.
        // A final APDU can begin in the middle of an earlier object's value.
        let mut reassembled;
        let authorization_data = if c.ins == 0xe2 && c.p1 & 0x80 != 0 && security_level & 0x40 != 0
        {
            if let Some(
                Personalization::Domain { data, .. } | Personalization::Profile { data, .. },
            ) = &self.personalization
            {
                if data.len() + plain.len() > crate::MAX_SEGMENT {
                    return Err(Sw::LENGTH);
                }
                reassembled = Vec::with_capacity(data.len() + plain.len());
                reassembled.extend_from_slice(data);
                reassembled.extend_from_slice(plain);
                reassembled.as_slice()
            } else {
                plain
            }
        } else {
            plain
        };
        session.authorize_domain_command(
            profile,
            aid,
            [c.cla, c.ins, c.p1, c.p2],
            authorization_data,
            recipient,
        )
    }
}
