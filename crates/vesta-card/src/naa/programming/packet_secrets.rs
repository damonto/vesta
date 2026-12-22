//! OTASP non-file 3GPD shared secrets (C.S0016-D §§3.5.8, 4.5.7).
use super::{secure_mode::KeySource, ProgrammingFiles};
use crate::naa::fields::Fields;
use crate::{CardProfile, CsimBackend, CsimPacketData, CsimPacketKey, Result, Sw};
use alloc::{vec, vec::Vec};
use zeroize::Zeroizing;

pub(in crate::naa) struct PacketUpdate {
    pub(super) kind: CsimPacketData,
    pub(super) source: KeySource,
    pub(super) data: Zeroizing<Vec<u8>>,
}

struct Limits {
    entries: u8,
    first: Option<u8>,
    home: Option<u8>,
}

impl Limits {
    fn check(&self, kind: CsimPacketData, data: &[u8]) -> core::result::Result<(), u8> {
        let index_error = match kind {
            CsimPacketData::SimpleChap => 0x20,
            CsimPacketData::MobileIp => 0x21,
            CsimPacketData::HrpdChap => 4, // HRPD has no NAI index.
        };
        kind.visit(data, self.entries, index_error, |key, length, _| {
            let (limit, mismatch) = match key {
                CsimPacketKey::Simple(_) => (self.first, 0x18),
                CsimPacketKey::MobileAaa(_) => (self.first, 0x19),
                CsimPacketKey::MobileHa(_) => (self.home, 0x1a),
                CsimPacketKey::Hrpd => (self.first, 0x25),
            };
            match limit {
                Some(limit) if length > limit => Err(mismatch),
                None if length != 0 => Err(7),
                _ => Ok(()),
            }
        })
    }
}

impl ProgrammingFiles<'_> {
    fn secret_limits(&self, kind: CsimPacketData) -> Result<Option<Limits>> {
        let (service, fid, size) = match kind {
            CsimPacketData::SimpleChap => (14, 0x6f4a, 4),
            CsimPacketData::MobileIp => (15, 0x6f4b, 5),
            CsimPacketData::HrpdChap => (8, 0x6f56, 3),
        };
        if !self.service(service)? {
            return Ok(None);
        }
        let caps = self.binary(fid, false)?;
        if caps.len() != size {
            return Err(Sw::DATA);
        }
        let mut fields = Fields::new(caps);
        let entries = if kind == CsimPacketData::HrpdChap {
            0
        } else {
            fields.read(4).map_err(|_| Sw::DATA)?
        };
        fields.skip(8).map_err(|_| Sw::DATA)?; // MAX_NAI_LENGTH
        let limit = fields.read(5).map_err(|_| Sw::DATA)?;
        if kind == CsimPacketData::HrpdChap {
            fields.skip(3).map_err(|_| Sw::DATA)?;
        }
        let first = (fields.read(8).map_err(|_| Sw::DATA)? & 0x80 != 0).then_some(limit);
        let home = if kind == CsimPacketData::MobileIp {
            let limit = fields.read(5).map_err(|_| Sw::DATA)?;
            (fields.read(8).map_err(|_| Sw::DATA)? & 0x80 != 0).then_some(limit)
        } else {
            None
        };
        Ok((first.is_some() || home.is_some()).then_some(Limits {
            entries,
            first,
            home,
        }))
    }

    pub(super) fn validate_packet_secret(&self, kind: CsimPacketData, data: &[u8]) -> Result<u8> {
        match self.secret_limits(kind)? {
            Some(limits) => Ok(limits.check(kind, data).err().unwrap_or(0)),
            None => Ok(7),
        }
    }

    pub(super) fn stage_packet_secret(
        &self,
        updates: &mut Vec<PacketUpdate>,
        kind: CsimPacketData,
        source: KeySource,
        data: &[u8],
    ) -> Result<u8> {
        let result = self.validate_packet_secret(kind, data)?;
        if result == 0 {
            let update = PacketUpdate {
                kind,
                source,
                data: Zeroizing::new(data.to_vec()),
            };
            if let Some(old) = updates.iter_mut().find(|old| old.kind == kind) {
                *old = update;
            } else {
                updates.push(update);
            }
        }
        Ok(result)
    }

    pub(super) fn packet_secret_configuration(
        &self,
        kind: CsimPacketData,
        profile: &CardProfile,
        rsp: &mut impl CsimBackend,
    ) -> Result<Vec<u8>> {
        let block = kind.configuration_block();
        let Some(limits) = self.secret_limits(kind)? else {
            return Ok(vec![block, 0, 7]);
        };
        let aid = &self.channel.aid;
        let saved = rsp.csim_packet_update(&profile.wire_iccid(), aid, kind)?;
        let data = match saved.as_ref() {
            Some(value) => value.as_slice(),
            // A zero count (Simple/Mobile IP) or zero length (HRPD) is one octet.
            None => kind.personalized(self.image, aid)?.unwrap_or(&[0]),
        };
        if data.len() > 253 {
            return Err(Sw::LENGTH);
        }
        limits.check(kind, data).map_err(|_| Sw::DATA)?;
        let mut reply = Vec::with_capacity(data.len() + 3);
        reply.extend([block, data.len() as u8, 0]);
        reply.extend_from_slice(data);
        Ok(reply)
    }
}
