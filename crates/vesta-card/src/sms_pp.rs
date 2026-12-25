//! SMS-PP concatenation independent of storage and expiry policy.
mod header;
use crate::{Result, SmsPpDownload, Sw};
use alloc::{borrow::Cow, vec::Vec};

pub struct Segment<'a> {
    pub sender: Vec<u8>,
    pub reference: i64,
    pub total: u8,
    pub seq: u8,
    pub secured_first: bool,
    pub part: Cow<'a, [u8]>,
    pub retained: Vec<u8>,
}
impl<'a> Segment<'a> {
    pub fn parse(message: &SmsPpDownload<'a>) -> Result<Option<Self>> {
        if *message.tpdu.first().ok_or(Sw::DATA)? & 0x40 == 0 {
            return Ok(None);
        }
        let [length, body @ ..] = message.user_data else {
            return Err(Sw::DATA);
        };
        let (header, part) = body
            .split_at_checked(usize::from(*length))
            .ok_or(Sw::DATA)?;
        let parsed = header::Header::parse(header)?;
        let Some((reference, total, seq)) = parsed.concat else {
            return Ok(None);
        };
        let secured_first = parsed.secured;
        if secured_first {
            // CPL, CHL and the entire command header belong to the first SMS.
            if seq != 1
                || total == 0
                || !matches!(message.coding_scheme, 0xf6 | 0x16)
                || part
                    .get(2)
                    .is_none_or(|&chl| part.len() < 3 + usize::from(chl))
            {
                return Err(Sw::DATA);
            }
        }
        // Record updates and ENVELOPE downloads have independent concatenation references.
        let reference = parsed.group_reference(reference, message.from_record);
        if !(1..=total).contains(&seq) {
            // TS 23.040 §9.2.3.24.1 requires the whole concat IE to be ignored.
            return Ok(None);
        }
        let dcs = message.coding_scheme;
        let part = if let Some(count) = message.septet_count {
            let header_units = ((header.len() + 1) * 8).div_ceil(7);
            Cow::Owned(unpack_septets(
                message.user_data,
                header_units,
                usize::from(count),
            )?)
        } else if dcs < 0x80 && dcs & 0x20 == 0 && matches!(dcs & 12, 4 | 8)
            || dcs >> 4 == 0xe
            || dcs & 0xfc == 0xf4
        {
            Cow::Borrowed(part)
        } else {
            return Err(Sw(0x6a81));
        };
        // An IMS sender identity supplements the TP address. TP-OA includes its
        // own length, so its concatenation with the optional URI is unambiguous.
        let sender = [
            message.originating_address,
            message.sender_uri.unwrap_or_default(),
        ]
        .concat();
        Ok(Some(Self {
            sender,
            reference,
            total,
            seq,
            secured_first,
            part,
            retained: parsed.retained,
        }))
    }
    /// Fetch the preceding stored parts in sequence order, skipping the arriving part.
    pub fn assemble(
        &self,
        mut read: impl FnMut(u8) -> Result<(Vec<u8>, bool)>,
    ) -> Result<(Vec<u8>, bool)> {
        let mut data = Vec::new();
        let mut secured = self.secured_first;
        for number in 1..=self.total {
            if number == self.seq {
                data.extend_from_slice(&self.part);
            } else {
                let (bytes, marked) = read(number)?;
                data.extend(bytes);
                secured |= marked;
            }
        }
        Ok((data, secured))
    }
}
pub fn assembled_tpdu(message: &SmsPpDownload<'_>, header: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let udl = message
        .tpdu
        .len()
        .checked_sub(message.user_data.len() + 1)
        .ok_or(Sw::DATA)?;
    let mut tpdu = message.tpdu[..udl].to_vec();
    let flags = tpdu.first_mut().ok_or(Sw::DATA)?;
    let octets = if header.is_empty() {
        *flags &= !0x40;
        0
    } else {
        header.len() + 1
    };
    let septets = message.septet_count.is_some();
    let header_units = if septets {
        (octets * 8).div_ceil(7)
    } else {
        octets
    };
    // TS 31.130 §6.2 retains the single-octet TP-UDL even for long messages.
    tpdu.push((header_units + data.len()) as u8);
    if octets != 0 {
        tpdu.push(header.len() as u8);
        tpdu.extend_from_slice(header);
    }
    if septets {
        pack_septets(data, header_units * 7 - octets * 8, &mut tpdu);
    } else {
        tpdu.extend_from_slice(data);
    }
    Ok(tpdu)
}

fn pack_septets(septets: &[u8], fill: usize, output: &mut Vec<u8>) {
    let start = output.len();
    output.resize(start + (fill + septets.len() * 7).div_ceil(8), 0);
    for (index, &value) in septets.iter().enumerate() {
        let bit = fill + index * 7;
        let offset = start + bit / 8;
        let shift = bit % 8;
        output[offset] |= value << shift;
        if shift > 1 {
            output[offset + 1] |= value >> (8 - shift);
        }
    }
}

// Strip the UDH and its fill bits. Keep GSM alphabet codes as individual
// septets so an extension escape at a segment boundary survives reassembly.
fn unpack_septets(data: &[u8], start: usize, end: usize) -> Result<Vec<u8>> {
    if start > end || end * 7 > data.len() * 8 {
        return Err(Sw::DATA);
    }
    Ok((start..end)
        .map(|index| {
            let bit = index * 7;
            let offset = bit / 8;
            let pair =
                u16::from_le_bytes([data[offset], data.get(offset + 1).copied().unwrap_or(0)]);
            ((pair >> (bit % 8)) & 0x7f) as u8
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    #[test]
    fn toolkit_repacking_preserves_septets_across_byte_boundaries() {
        for n in 0..=257 {
            let text: Vec<_> = (0..n).map(|i| (i % 128) as u8).collect();
            let mut packed = vec![0x7f]; // TPDU prefix
            pack_septets(&text, 0, &mut packed);
            assert_eq!(packed[0], 0x7f);
            assert_eq!(unpack_septets(&packed[1..], 0, n), Ok(text));
        }
    }
}
