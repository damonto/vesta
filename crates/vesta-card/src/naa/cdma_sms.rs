//! CATPT transport and bearer data from C.S0015-B §§3.4, 4.3.9 and 4.5.
use super::fields::Fields;
use crate::{Result, Sw};

/// C.S0035-B §7.1 download envelopes carrying a CDMA SMS TPDU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CdmaSmsDownload {
    PointToPoint = 0xd1,
    Broadcast = 0xd2,
}

/// CDMA parameters and bearer subparameters have one-octet identifiers
/// and lengths, may arrive in any order, and may include newer assignments.
fn parameters<const N: usize>(mut bytes: &[u8]) -> Result<[Option<&[u8]>; N]> {
    let mut known = [None; N];
    while !bytes.is_empty() {
        let (&[id, len], rest) = bytes.split_first_chunk().ok_or(Sw::DATA)?;
        let (value, tail) = rest.split_at_checked(usize::from(len)).ok_or(Sw::DATA)?;
        if let Some(field) = known.get_mut(usize::from(id)) {
            if field.replace(value).is_some() {
                return Err(Sw::DATA);
            }
        }
        bytes = tail;
    }
    Ok(known)
}

impl CdmaSmsDownload {
    pub(crate) fn service(self) -> usize {
        match self {
            Self::PointToPoint => 12,
            Self::Broadcast => 11,
        }
    }

    pub(crate) fn check(self, tpdu: &[u8]) -> Result<()> {
        let (&message_type, bytes) = tpdu.split_first().ok_or(Sw::DATA)?;
        let [teleservice, category, origin, subaddress, dest, dest_sub, reply, cause, bearer] =
            parameters(bytes)?;
        if dest.is_some() || dest_sub.is_some() || cause.is_some() {
            return Err(Sw::DATA); // These are never parameters of an incoming CATPT message.
        }
        match self {
            Self::PointToPoint => {
                if message_type != 0
                    || teleservice != Some(&[0x10, 0x07][..])
                    || category.is_some_and(|c| c.len() != 2)
                    || reply.is_some_and(|r| !matches!(r, [seq] if seq & 3 == 0))
                {
                    return Err(Sw::DATA);
                }
                address(origin.ok_or(Sw::DATA)?).map_err(|_| Sw::DATA)?;
                if let Some(subaddress) = subaddress {
                    let mut bits = Fields::new(subaddress);
                    bits.skip(4).map_err(|_| Sw::DATA)?; // Subaddress type and odd indicator.
                    characters(bits, 8).map_err(|_| Sw::DATA)?;
                }
            }
            Self::Broadcast => {
                if message_type != 1
                    || category != Some(&[0x00, 0x20][..])
                    || teleservice.is_some()
                    || origin.is_some()
                    || subaddress.is_some()
                    || reply.is_some()
                {
                    return Err(Sw::DATA);
                }
            }
        }
        let [identifier, user_data, response_code] = parameters(bearer.ok_or(Sw::DATA)?)?;
        let Some([first, _, last]) = identifier else {
            return Err(Sw::DATA);
        };
        if last & 7 != 0 {
            return Err(Sw::DATA);
        }
        match first >> 4 {
            1 if user_data.is_some() => (), // CATPT Deliver
            5 if self == Self::PointToPoint && response_code.is_none_or(|c| c.len() == 1) => (),
            _ => return Err(Sw::DATA),
        }
        if let Some(data) = user_data {
            check_user_data(data).map_err(|_| Sw::DATA)?;
        }
        Ok(())
    }
}

fn address(data: &[u8]) -> core::result::Result<(), u8> {
    let mut bits = Fields::new(data);
    let eight_bit = bits.read(1)? != 0;
    let data_network = bits.read(1)? != 0;
    if eight_bit {
        bits.skip(if data_network { 3 } else { 7 })?; // NUMBER_TYPE and optional NUMBER_PLAN.
    }
    characters(bits, if eight_bit { 8 } else { 4 })
}

fn characters(mut bits: Fields<'_>, width: usize) -> core::result::Result<(), u8> {
    let count = usize::from(bits.read(8)?);
    bits.skip(count * width)?;
    bits.finish()
}

fn check_user_data(data: &[u8]) -> core::result::Result<(), u8> {
    let mut bits = Fields::new(data);
    let encoding = bits.read(5)?;
    let width = match encoding {
        0 | 5..=8 => 8,
        2 | 3 | 9 => 7,
        4 => 16,
        // C.R1001-G Table 9.1-1 and IS-91 Table 9. CLI carries DTMF
        // digits; voice mail status and the two short messages use six-bit text.
        1 => match bits.read(8)? {
            0x84 => 4,
            0x82 | 0x83 | 0x85 => 6,
            _ => return Err(4),
        },
        10 => vesta_profile::sms_coding_unit_bits(bits.read(8)?),
        _ => return Err(4), // No CHARi width is assigned to reserved encodings.
    };
    characters(bits, width)
}
