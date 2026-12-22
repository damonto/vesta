//! Packed CSIM packet-data credentials (C.S0016-D §§3.5.8 and 4.5.7).
use super::fields::Fields;
use crate::{Result, Sw};
use alloc::vec::Vec;
use vesta_profile::{CdmaParameters, InstalledProfile};
use zeroize::Zeroizing;

/// Non-file credentials in PE-CDMAParameter. Discriminants are OTASP download block IDs.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CsimPacketData {
    SimpleChap = 9,
    MobileIp = 10,
    HrpdChap = 12,
}

/// Selects a shared secret from a packed parameter block for COMPUTE IP AUTHENTICATION.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CsimPacketKey {
    Simple(u8),
    MobileAaa(u8),
    MobileHa(u8),
    Hrpd,
}

impl CsimPacketKey {
    pub fn parameters(self) -> CsimPacketData {
        match self {
            Self::Simple(_) => CsimPacketData::SimpleChap,
            Self::MobileAaa(_) | Self::MobileHa(_) => CsimPacketData::MobileIp,
            Self::Hrpd => CsimPacketData::HrpdChap,
        }
    }

    /// Validate the entire block, including trailing entries, before returning a key.
    pub fn select(self, data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let mut selected = None;
        self.parameters()
            .visit(data, 16, 4, |key, length, mut field| {
                if self == key && length != 0 {
                    let mut value = Zeroizing::new(Vec::with_capacity(usize::from(length)));
                    for _ in 0..length {
                        value.push(field.read(8)?);
                    }
                    selected = Some(value);
                }
                Ok(())
            })
            .map_err(|_| Sw::DATA)?;
        selected.ok_or(Sw::CONDITIONS)
    }
}

impl CsimPacketData {
    pub(crate) fn from_configuration_block(id: u8) -> Option<Self> {
        match id {
            9 => Some(Self::SimpleChap),
            10 => Some(Self::MobileIp),
            13 => Some(Self::HrpdChap),
            _ => None,
        }
    }

    pub(crate) fn from_download_block(id: u8) -> Option<Self> {
        match id {
            9 => Some(Self::SimpleChap),
            10 => Some(Self::MobileIp),
            12 => Some(Self::HrpdChap),
            _ => None,
        }
    }

    pub(crate) fn configuration_block(self) -> u8 {
        match self {
            Self::HrpdChap => 13,
            _ => self as u8,
        }
    }

    /// Read the original SAIP parameters in the scope of this CSIM.
    pub fn personalized<'a>(
        self,
        image: &'a InstalledProfile,
        aid: &[u8],
    ) -> Result<Option<&'a [u8]>> {
        let Some(record) = image.cdma_parameter_record(aid) else {
            return Ok(None);
        };
        let params = CdmaParameters::parse(&record.encoded_fields).map_err(|_| Sw::DATA)?;
        Ok(match self {
            Self::SimpleChap => params.simple_ip,
            Self::MobileIp => params.mobile_ip,
            Self::HrpdChap => params.hrpd,
        })
    }

    /// Each secret is preceded by its five-bit octet count. Mobile IP has two
    /// consecutive secrets per NAI. HRPD has one secret and no NAI index.
    pub(super) fn visit<'a>(
        self,
        data: &'a [u8],
        entries: u8,
        index_error: u8,
        mut visit: impl FnMut(CsimPacketKey, u8, Fields<'a>) -> core::result::Result<(), u8>,
    ) -> core::result::Result<(), u8> {
        fn field<'a>(data: &mut Fields<'a>) -> core::result::Result<(u8, Fields<'a>), u8> {
            let length = data.read(5)?;
            Ok((length, data.take(usize::from(length) * 8)?))
        }

        let mut data = Fields::new(data);
        if self == Self::HrpdChap {
            let (length, value) = field(&mut data)?;
            visit(CsimPacketKey::Hrpd, length, value)?;
        } else {
            let count = data.read(4)?;
            if count > entries {
                return Err(index_error);
            }
            let mut seen = 0u16;
            for _ in 0..count {
                let index = data.read(4)?;
                if index >= entries {
                    return Err(index_error);
                }
                if seen & (1 << index) != 0 {
                    return Err(4);
                }
                seen |= 1 << index;
                let (length, value) = field(&mut data)?;
                if self == Self::MobileIp {
                    visit(CsimPacketKey::MobileAaa(index), length, value)?;
                    let (length, value) = field(&mut data)?;
                    visit(CsimPacketKey::MobileHa(index), length, value)?;
                } else {
                    visit(CsimPacketKey::Simple(index), length, value)?;
                }
            }
        }
        data.finish()
    }
}
