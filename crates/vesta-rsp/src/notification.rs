//! ES10b notification encoding and version-specific visibility.
use crate::{
    der::*,
    provisioning::{named_bits, notification_filter},
};
use alloc::vec::Vec;
use vesta_card::Sw;

pub fn management(
    seq: u64,
    event: u8,
    address: &str,
    iccid: &[u8; 10],
    euicc_certificate: &[u8],
    issuers: &[u8],
    sign: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let meta = wrap(
        0xbf2f,
        &[
            uint64(0x80, seq),
            wrap(0x81, &[event.trailing_zeros() as u8, event]),
            wrap(12, address.as_bytes()),
            wrap(0x5a, iccid),
        ]
        .concat(),
    );
    let sig = sign(&meta)?;
    let result = wrap(
        0x30,
        &[meta.as_slice(), &sig, euicc_certificate, issuers].concat(),
    );
    Ok((meta, result))
}

/// Read matching records in sequence order. A filter outside the counter range
/// must never be treated as a wildcard by the store.
pub fn exchange(
    tag: u16,
    mut v: &[u8],
    remove: impl FnOnce(i64, u8) -> Result<bool>,
    read: impl FnOnce(bool, Option<i64>, u8) -> Result<Vec<u8>>,
) -> Result<Vec<u8>> {
    if !matches!(tag, 0xbf28 | 0xbf2b | 0xbf30) {
        return Err(Sw::UNKNOWN);
    }
    let mut mask: u8 = if vesta_card::RSP_V3 { 0xff } else { 0xf0 };
    if tag == 0xbf30 {
        let seq = notification_filter(next(&mut v, 0x80)?.value)?;
        end(v)?;
        let removed = match seq {
            Some(n) => remove(n, mask)?,
            None => false,
        };
        return Ok(wrap(tag, &uint(0x80, u32::from(!removed))));
    }
    let mut seq = None;
    if !v.is_empty() {
        if tag == 0xbf2b {
            let inner = next(&mut v, 0xa0)?;
            end(v)?;
            v = inner.value;
        }
        let f = take(&mut v)?;
        end(v)?;
        match (tag, f.tag) {
            (0xbf2b, 0x80) => {
                seq = notification_filter(f.value)?;
                if seq.is_none() {
                    return Ok(wrap(tag, &wrap(0xa0, &[])));
                }
            }
            (_, 0x81) => {
                // All SGP.22 v3.1 events occupy the first octet. Additional
                // bits in a well-formed filter match no locally stored event.
                mask &= named_bits(f.value)?.first().copied().unwrap_or(0);
            }
            _ => return Err(Sw::DATA),
        }
    }
    let data = read(tag == 0xbf28, seq, mask)?;
    Ok(wrap(tag, &wrap(0xa0, &data)))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unrepresentable_sequence_never_matches_all_records() {
        let seq = wrap(0x80, &[0xff]);
        let query =
            |tag, body: &[u8]| exchange(tag, body, |_, _| unreachable!(), |_, _, _| unreachable!());
        assert_eq!(
            query(0xbf2b, &wrap(0xa0, &seq)),
            Ok(wrap(0xbf2b, &[0xa0, 0]))
        );
        assert_eq!(query(0xbf30, &seq), Ok(wrap(0xbf30, &[0x80, 1, 1])));
    }
}
