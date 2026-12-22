//! NAM parameter blocks (C.S0016-D §§3.5.2 and 4.5.2).
mod identity;
pub(in crate::naa) use identity::authentication_imsi;
mod radio;
pub(in crate::naa) use radio::RadioNam;

use super::{FilePart, ProgrammingFiles, Result, Sw};
use crate::naa::fields::{FieldWriter, Fields};
use alloc::{vec, vec::Vec};
use identity::CdmaImsi;

pub(super) const EF_MDN: u16 = 0x6f44;
pub(super) const EF_IMSI_T: u16 = 0x6f23;

impl ProgrammingFiles<'_> {
    pub(super) fn nam_configuration(&self, block: u8, locked: bool) -> Result<Vec<u8>> {
        if locked {
            return Ok(vec![block, 0, 10]);
        }
        let data = match block {
            0 if self.has_analog_nam() => self.radio_configuration(true)?,
            2 => self.radio_configuration(false)?,
            1 if self.image.entry(self.path, EF_MDN).is_some() => self.directory_number()?,
            3 => {
                let mut fields = FieldWriter::default();
                self.cdma_imsi(EF_IMSI_T)?.encode(&mut fields);
                fields.finish()
            }
            _ => return Ok(vec![block, 0, 7]),
        };
        if data.len() > 253 {
            return Err(Sw::LENGTH);
        }
        let mut reply = vec![block, data.len() as u8, 0];
        reply.extend(data);
        Ok(reply)
    }

    fn directory_number(&self) -> Result<Vec<u8>> {
        let record = self.file_part(self.path, EF_MDN, FilePart::FirstRecord(11), false)?;
        let count = record[0] & 15;
        let mut reply = vec![count << 4];
        // EF.MDN stores the first digit in the low nibble of octet two.
        for (index, digit) in record[1..9]
            .iter()
            .flat_map(|byte| [byte & 15, byte >> 4])
            .take(usize::from(count))
            .enumerate()
        {
            if !(1..=12).contains(&digit) {
                return Err(Sw::DATA);
            }
            if index % 2 == 0 {
                reply[index / 2] |= digit;
            } else {
                reply.push(digit << 4);
            }
        }
        Ok(reply)
    }
}

pub(super) fn decode_imsi_t(data: &[u8]) -> core::result::Result<CdmaImsi, u8> {
    if data.len() != 7 {
        return Err(2);
    }
    let mut fields = Fields::new(data);
    let imsi = CdmaImsi::read(&mut fields)?;
    fields.finish()?;
    Ok(imsi)
}

// Number of digits and the eight DTMF octets of record one; the remaining
// record fields (numbering plan, presentation, screening) are independent.
pub(super) fn decode_mdn(data: &[u8]) -> core::result::Result<[u8; 9], u8> {
    let count = data.first().ok_or(2)? >> 4;
    if data.len() != usize::from(1 + count / 2) {
        return Err(2);
    }
    if count % 2 == 0 && data[data.len() - 1] & 15 != 0 {
        return Err(4);
    }
    let mut encoded = [0xff; 9];
    encoded[0] = count;
    let digits = data.iter().flat_map(|byte| [byte >> 4, byte & 15]).skip(1);
    for (index, digit) in digits.take(usize::from(count)).enumerate() {
        // C.S0005-E table 2.7.1.3.2.4-4: 1–9, 0, star, hash.
        if !(1..=12).contains(&digit) {
            return Err(4);
        }
        let cell = &mut encoded[1 + index / 2];
        if index % 2 == 0 {
            *cell = 0xf0 | digit;
        } else {
            *cell = (*cell & 15) | (digit << 4);
        }
    }
    Ok(encoded)
}
