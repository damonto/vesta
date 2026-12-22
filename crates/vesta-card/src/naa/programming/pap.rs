//! C.S0065-C §5.2.47 and C.S0016-D §§3.5.8.9, 4.5.7.6.
use super::{ProgrammingFiles, Result, Sw};
use crate::naa::fields::Fields;
use alloc::{vec, vec::Vec};

pub(super) const EF_SIPPAPSS: u16 = 0x6f50;

struct Limits {
    entries: u8,
    password: u8,
}

impl Limits {
    fn check(&self, data: &[u8]) -> core::result::Result<(), u8> {
        // The PAP and CHAP SS blocks have the same wire layout.
        crate::CsimPacketData::SimpleChap.visit(data, self.entries, 0x1f, |_, length, _| {
            (length <= self.password).then_some(()).ok_or(0x17)
        })
    }
}

impl ProgrammingFiles<'_> {
    fn pap_limits(&self) -> Result<Option<Limits>> {
        if !self.service(14)? || self.image.entry(self.path, EF_SIPPAPSS).is_none() {
            return Ok(None);
        }
        let caps: &[u8; 4] = self
            .binary(0x6f4a, false)?
            .try_into()
            .map_err(|_| Sw::DATA)?;
        let mut fields = Fields::new(caps);
        let entries = fields.read(4).map_err(|_| Sw::DATA)?;
        fields.skip(8).map_err(|_| Sw::DATA)?;
        let password = fields.read(5).map_err(|_| Sw::DATA)?;
        let algorithms = fields.read(8).map_err(|_| Sw::DATA)?;
        Ok((algorithms & 0x40 != 0).then_some(Limits { entries, password }))
    }

    pub(super) fn validate_pap(&self, data: &[u8]) -> Result<u8> {
        let Some(limits) = self.pap_limits()? else {
            return Ok(7);
        };
        if data.len() >= self.binary(EF_SIPPAPSS, true)?.len() {
            return Ok(2);
        }
        Ok(limits.check(data).err().unwrap_or(0))
    }

    pub(super) fn pap_configuration(&self) -> Result<Vec<u8>> {
        let Some(limits) = self.pap_limits()? else {
            return Ok(vec![8, 0, 7]);
        };
        let (length, bytes) = self
            .binary(EF_SIPPAPSS, false)?
            .split_first()
            .ok_or(Sw::DATA)?;
        // An unprogrammed length field represents an empty NAI table.
        let data = if *length == 0 {
            &[0][..]
        } else {
            bytes.get(..usize::from(*length)).ok_or(Sw::DATA)?
        };
        if data.len() > 253 {
            return Err(Sw::LENGTH);
        }
        limits.check(data).map_err(|_| Sw::DATA)?;
        let mut reply = Vec::with_capacity(3 + data.len());
        reply.extend([8, data.len() as u8, 0]);
        reply.extend_from_slice(data);
        Ok(reply)
    }
}
