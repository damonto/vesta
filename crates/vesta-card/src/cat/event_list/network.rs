//! 3GPP access network event downloads (TS 31.111 §7.5).
use super::{event_fields, Result, Sw, ToolkitEvent};
use ToolkitEvent::*;

// Fixed-format comprehension TLVs may carry trailing extensions (TS 102 223 §6.10.8).
// TS 31.111 §7.5.2.2. The rejecting procedure determines which area
// identifier is present and whether an extended EMM cause can be supplied.
pub(super) fn validate_network_rejection(payload: &[u8], profile: &[u8]) -> Result<()> {
    let [event, devices, technology, procedure, cause, extended, lai, rai, tai] =
        event_fields(payload, [0x19, 2, 0x3f, 0x74, 0x75, 0x57, 0x13, 0x73, 0x7d])?;
    if event != Some(&[18])
        || !matches!(devices, Some([0x83, 0x81, ..]))
        || !matches!(cause, Some([_, ..]))
    {
        return Err(Sw::DATA);
    }
    let (lengths, byte, mask) = match (technology, procedure) {
        (Some([0 | 3, ..]), Some([0..=2, ..])) => ([5, 0, 0], 24, 0x10),
        (Some([0 | 3, ..]), Some([3..=8, ..])) => ([0, 6, 0], 24, 0x10),
        (Some([8 | 12, ..]), Some([9..=14, ..])) => ([0, 0, 5], 24, 0x40),
        (Some([10, ..]), Some([15..=17, ..])) => ([0, 0, 6], 35, 0x02),
        (Some([11, ..]), Some([15..=17, ..])) => ([0, 0, 6], 35, 0x20),
        _ => return Err(Sw::DATA),
    };
    if extended.is_some() && !matches!((extended, technology), (Some([_, ..]), Some([8 | 12, ..])))
    {
        return Err(Sw::DATA);
    }
    for (area, length) in [lai, rai, tai].into_iter().zip(lengths) {
        if area.is_some_and(|v| length == 0 || v.len() < length) {
            return Err(Sw::DATA);
        }
    }
    if profile.get(byte).is_none_or(|value| value & mask == 0) {
        return Err(Sw::CONDITIONS);
    }
    Ok(())
}

// TS 31.111 §§7.5.3.2 and 7.5.26.2. Both events report membership,
// using the same tags for different identifiers and names.
pub(super) fn validate_cell_selection(event: ToolkitEvent, payload: &[u8]) -> Result<()> {
    let [id, devices, status, technology, identifiers, names, plmn] =
        event_fields(payload, [0x19, 2, 0x55, 0x3f, 0x56, 0x57, 9])?;
    let cag = event == CagCellSelection;
    if id != Some(&[if cag { 30 } else { 21 }]) || !matches!(devices, Some([0x83, 0x81, ..])) {
        return Err(Sw::DATA);
    }
    if !matches!(technology, None | Some([_, ..])) {
        return Err(Sw::DATA);
    }
    match status {
        Some([0, _, ..]) if identifiers.is_none() && names.is_none() && plmn.is_none() => Ok(()),
        Some([1, _, ..]) if technology.is_some() => {
            if cag {
                if plmn.is_some() {
                    return Err(Sw::DATA);
                }
                validate_cag_list(identifiers, names)?;
            } else if identifiers
                .is_some_and(|v| !matches!(v, [_, _, _, last, ..] if last & 31 == 31))
                || names.is_some_and(|v| v.is_empty())
                || plmn.is_some_and(|v| v.len() < 3)
            {
                return Err(Sw::DATA);
            }
            Ok(())
        }
        _ => Err(Sw::DATA),
    }
}

// TS 31.111 §§8.148–149. Each PLMN's EF.CAG-format entry has its own
// length and range flag. Names follow the order of the broadcast IDs.
fn validate_cag_list(identifiers: Option<&[u8]>, names: Option<&[u8]>) -> Result<()> {
    let mut has_range = false;
    if let Some(mut list) = identifiers {
        if list.is_empty() {
            return Err(Sw::DATA);
        }
        while let Some((&length, rest)) = list.split_first() {
            let (entry, remaining) = rest.split_at_checked(usize::from(length)).ok_or(Sw::DATA)?;
            let [_, _, _, flags, ids @ ..] = entry else {
                return Err(Sw::DATA);
            };
            if flags & 2 != 0 {
                if ids.len() != 8 || ids[..4] > ids[4..] {
                    return Err(Sw::DATA);
                }
                has_range = true;
            } else if !ids.len().is_multiple_of(4) {
                return Err(Sw::DATA);
            }
            list = remaining;
        }
    }
    if let Some(mut list) = names {
        if list.is_empty() && !has_range {
            return Err(Sw::DATA);
        }
        while !list.is_empty() {
            let (tag, name) = crate::wire::take(&mut list)?;
            // An absent broadcast name is represented by an empty 80 TLV.
            // Otherwise its entire value is UTF-8 (TS 23.003 §4.11).
            if tag != 0x80 || name.len() > 48 || core::str::from_utf8(name).is_err() {
                return Err(Sw::DATA);
            }
        }
    }
    Ok(())
}

// TS 31.111 §7.5.25. The network or terminal can originate the procedure.
pub(super) fn validate_data_connection(payload: &[u8], profile: &[u8]) -> Result<()> {
    let [event, devices, status, kind, cause, transaction, time, location, rat, service, apn, family] =
        event_fields(
            payload,
            [
                0x19, 2, 0x1d, 0x2a, 0x2e, 0x1c, 0x26, 0x13, 0x3f, 0x1b, 0x47, 0x0b,
            ],
        )?;
    if event != Some(&[29])
        || !matches!(devices, Some([0x82 | 0x83, 0x81, ..]))
        || !matches!(status, Some([0..=2, ..]))
        || !matches!(transaction, Some([id, ..]) if id & 0x80 == 0)
        || !matches!(service, Some([0..=2, ..]))
        || !matches!(cause, None | Some([_, ..]))
        || time.is_some_and(|v| v.len() < 7)
        || !matches!(rat, None | Some([_, ..]))
        || (rat.is_none() && !matches!(status, Some([2, ..])))
    {
        return Err(Sw::DATA);
    }
    let (byte, mask) = match kind {
        Some([0, ..]) => (34, 1),
        Some([1, ..]) => (34, 2),
        Some([2, ..]) => (35, 1),
        _ => return Err(Sw::DATA),
    };
    if profile.get(byte).is_none_or(|value| value & mask == 0) {
        return Err(Sw::CONDITIONS);
    }
    match rat {
        Some([0, ..]) if location.is_none_or(|v| v.len() < 7) => return Err(Sw::DATA),
        Some([3 | 8, ..]) if location.is_none_or(|v| v.len() < 9) => return Err(Sw::DATA),
        Some([10, ..]) if location.is_none_or(|v| v.len() < 11) => return Err(Sw::DATA),
        Some([tech @ (11 | 12), ..])
            if !location
                .is_some_and(|value| super::super::satellite_location(value, *tech == 11)) =>
        {
            return Err(Sw::DATA);
        }
        _ => (),
    }
    if matches!(status, Some([2, ..])) {
        return if apn.is_none() && family.is_none() {
            Ok(())
        } else {
            Err(Sw::DATA)
        };
    }
    if !matches!(family, Some([0 | 1 | 3..=5, ..])) {
        return Err(Sw::DATA);
    }
    // TS 23.003 encodes each APN/DNN label with a leading length octet.
    // A NAS request can use the subscription's default APN/DNN.
    let Some(mut labels) = apn else { return Ok(()) };
    if labels.is_empty() || labels.len() > 100 {
        return Err(Sw::DATA);
    }
    while let Some((&n, rest)) = labels.split_first() {
        if !(1..=63).contains(&n) {
            return Err(Sw::DATA);
        }
        labels = rest.get(usize::from(n)..).ok_or(Sw::DATA)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_rejection_requires_the_reporting_radio_technology() {
        let mut download = [
            0x99, 1, 18, 0x82, 2, 0x83, 0x81, 0xbf, 1, 0, 0xf4, 1, 0, 0xf5, 1, 11,
        ];
        for (rat, procedure, byte, bit) in [
            (0, 0, 24, 0x10),
            (3, 3, 24, 0x10),
            (8, 9, 24, 0x40),
            (12, 14, 24, 0x40),
            (10, 15, 35, 0x02),
            (11, 17, 35, 0x20),
        ] {
            download[9] = rat;
            download[12] = procedure;
            let mut profile = [0xff; 36];
            profile[byte] &= !bit;
            assert_eq!(
                validate_network_rejection(&download, &profile),
                Err(Sw::CONDITIONS)
            );
            profile[byte] |= bit;
            assert_eq!(validate_network_rejection(&download, &profile), Ok(()));
        }
    }
}
