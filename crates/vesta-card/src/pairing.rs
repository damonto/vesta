//! TS 31.102 §§4.2.100–102, 5.4.13 and TS 33.187 §8.1.
use crate::{cat::IdentityKind, naa::has_service, Card, InstalledProfile, Result, Sw};
use alloc::vec::Vec;
use vesta_profile::is_usim_aid;

const IAL: u16 = 0x6ff0;
const IPS: u16 = 0x6ff1;
const IPD: u16 = 0x6ff2;

fn required(image: &InstalledProfile, aid: &[u8]) -> bool {
    is_usim_aid(aid) && has_service(image.application_content(aid, 0x6f38), 102)
}

fn records<'a>(
    image: &'a InstalledProfile,
    path: &[u8],
    fid: u16,
    kind: u8,
) -> Option<(usize, &'a [u8])> {
    let file = image.entry(path, fid)?;
    let [descriptor, _, hi, lo] = file.descriptor.as_slice() else {
        return None;
    };
    let width = usize::from(u16::from_be_bytes([*hi, *lo]));
    let data = image.content(path, fid)?;
    (descriptor & 7 == kind && width != 0 && !data.is_empty() && data.len().is_multiple_of(width))
        .then_some((width, data))
}

// EF.IAL and EF.IPD hold digit pairs, first digit in the low nibble.
// CAT returns a TS 24.008 Mobile Identity with a leading odd/even and type nibble.
fn from_terminal(kind: IdentityKind, value: &[u8]) -> Option<[u8; 9]> {
    let (tag, length, header, digits) = match kind {
        IdentityKind::Imei => (0x80, 8, 0x0a, 15),
        IdentityKind::Imeisv => (0x81, 9, 0x03, 16),
    };
    if value.len() != length || value[0] & 15 != header || (digits == 16 && value[8] >> 4 != 15) {
        return None;
    }
    let mut packed = [0xff; 9];
    packed[0] = tag;
    for i in 0..digits {
        let n = i + 1;
        let digit = (value[n / 2] >> ((n % 2) * 4)) & 15;
        if digit > 9 {
            return None;
        }
        if i % 2 == 0 {
            packed[1 + i / 2] = 0xf0 | digit;
        } else {
            packed[1 + i / 2] = (packed[1 + i / 2] & 15) | digit << 4;
        }
    }
    Some(packed)
}

fn decimal(bytes: &[u8], count: usize) -> Option<u64> {
    let mut number = 0;
    for i in 0..count {
        let digit = bytes.get(i / 2)? >> ((i % 2) * 4) & 15;
        if digit > 9 {
            return None;
        }
        number = number * 10 + u64::from(digit);
    }
    Some(number)
}

fn range(record: &[u8]) -> Option<(u8, core::ops::RangeInclusive<u64>)> {
    let [tag @ (0x80 | 0x81), 16, value @ ..] = record else {
        return None;
    };
    let (bounds, fill) = value.split_at_checked(16)?;
    let (low, high) = bounds.split_at(8);
    if !fill.iter().all(|b| *b == 0xff)
        || (*tag == 0x80
            && [low[7], high[7]]
                .into_iter()
                .any(|b| b >> 4 != 15 || b & 15 > 9))
    {
        return None;
    }
    let count = if *tag == 0x80 { 14 } else { 16 };
    let interval = decimal(low, count)?..=decimal(high, count)?;
    (!interval.is_empty()).then_some((*tag, interval))
}

fn matches_list(image: &InstalledProfile, path: &[u8], identity: &[u8; 9]) -> bool {
    let Some((width, list)) = records(image, path, IAL, 2) else {
        return false;
    };
    list.chunks_exact(width)
        .filter_map(range)
        .any(|(tag, interval)| {
            (tag == 0x80 || tag == identity[0])
                && decimal(&identity[1..], if tag == 0x80 { 14 } else { 16 })
                    .is_some_and(|n| interval.contains(&n))
        })
}

pub(crate) fn permits(
    image: &InstalledProfile,
    aid: &[u8],
    identities: &[(Vec<u8>, [u8; 9])],
) -> bool {
    if !required(image, aid) {
        return true;
    }
    let Some((_, id)) = identities.iter().find(|(app, _)| app == aid) else {
        return false;
    };
    image
        .adf(aid)
        .is_some_and(|adf| matches_list(image, &adf.path, id))
}

pub(crate) fn pairing_kind(
    image: &InstalledProfile,
    aid: &[u8],
    supports_sv: bool,
) -> Option<IdentityKind> {
    if !required(image, aid) {
        return None;
    }
    let path = &image.adf(aid)?.path;
    let mut imei = false;
    let mut sv = false;
    if let Some((width, list)) = records(image, path, IAL, 2) {
        for (tag, _) in list.chunks_exact(width).filter_map(range) {
            imei |= tag == 0x80;
            sv |= tag == 0x81;
        }
    }
    Some(if sv && (supports_sv || !imei) {
        IdentityKind::Imeisv
    } else {
        IdentityKind::Imei
    })
}

fn store_device(
    image: &mut InstalledProfile,
    path: &[u8],
    identity: &[u8; 9],
) -> Result<(u8, bool)> {
    let (_, history) = records(image, path, IPS, 6).ok_or(Sw::CONDITIONS)?;
    let (width, devices) = records(image, path, IPD, 2).ok_or(Sw::CONDITIONS)?;
    if width < 10 {
        return Err(Sw::CONDITIONS);
    }
    let count = (devices.len() / width).min(254);
    let mut value = [0; 10];
    value[..2].copy_from_slice(&[identity[0], 8]);
    value[2..].copy_from_slice(&identity[1..]);
    let slots = devices.chunks_exact(width).take(count);
    if let Some(i) = slots.clone().position(|r| r.starts_with(&value)) {
        return Ok(((i + 1) as u8, false));
    }
    // Prefer an unused slot, then the one least recently referenced by EF.IPS.
    let slot = slots
        .clone()
        .position(|r| r.iter().all(|b| *b == 0xff))
        .unwrap_or_else(|| {
            (0..count)
                .max_by_key(|i| {
                    history
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .position(|r| usize::from(r[2]) == i + 1)
                        .unwrap_or(usize::MAX)
                })
                .unwrap_or(0)
        });
    let data = image.contents_mut(path, IPD).ok_or(Sw::CONDITIONS)?;
    let record = &mut data[slot * width..(slot + 1) * width];
    record.fill(0xff);
    record[..10].copy_from_slice(&value);
    Ok(((slot + 1) as u8, true))
}

impl Card {
    pub(crate) fn finish_usim_pairing(
        &mut self,
        aid: &[u8],
        kind: IdentityKind,
        value: Option<&[u8]>,
    ) -> Result<()> {
        self.port.pairing_identities.retain(|(app, _)| app != aid);
        let identity = value.and_then(|bytes| from_terminal(kind, bytes));
        let image = &mut self
            .profiles
            .iter_mut()
            .find(|p| p.enabled_on(self.port.number))
            .ok_or(Sw::CONDITIONS)?
            .image;
        let path = image
            .adf(aid)
            .filter(|_| required(image, aid))
            .ok_or(Sw::CONDITIONS)?
            .path
            .clone();
        let (width, _) = records(image, &path, IPS, 6).ok_or(Sw::CONDITIONS)?;
        if width != 4 {
            return Err(Sw::CONDITIONS);
        }
        let (link, replaced) = if let Some(id) = identity.as_ref() {
            store_device(image, &path, id)?
        } else {
            (0xff, false)
        };
        let allowed = identity
            .as_ref()
            .is_some_and(|id| matches_list(image, &path, id));
        let history = image.contents_mut(&path, IPS).ok_or(Sw::CONDITIONS)?;
        if replaced {
            for record in history
                .as_chunks_mut::<4>()
                .0
                .iter_mut()
                .filter(|r| r[2] == link)
            {
                record[2] = 0xff;
            }
        }
        history.rotate_right(4);
        history[..2].copy_from_slice(if allowed { b"OK" } else { b"KO" });
        history[2..4].copy_from_slice(&[link, 0xff]);
        if let Some(id) = identity {
            self.port.pairing_identities.push((aid.to_vec(), id));
        } else if value.is_some() {
            return Err(Sw::DATA);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_mobile_identity_and_file_digit_orders() {
        let imei = [0x1a, 0x32, 0x54, 0x76, 0x98, 0x10, 0x32, 0x54];
        assert_eq!(
            from_terminal(IdentityKind::Imei, &imei),
            Some([0x80, 0x21, 0x43, 0x65, 0x87, 0x09, 0x21, 0x43, 0xf5])
        );
        let mut sv = [0x13, 0x32, 0x54, 0x76, 0x98, 0x10, 0x32, 0x54, 0xf6];
        assert_eq!(
            from_terminal(IdentityKind::Imeisv, &sv),
            Some([0x81, 0x21, 0x43, 0x65, 0x87, 0x09, 0x21, 0x43, 0x65])
        );
        sv[8] = 6;
        assert!(from_terminal(IdentityKind::Imeisv, &sv).is_none());
        sv[8] = 0xf6;
        sv[1] = 0xb0;
        assert!(from_terminal(IdentityKind::Imeisv, &sv).is_none());
    }

    #[test]
    fn mixed_authorized_lists_follow_the_terminal_profile() {
        let mut image = vesta_profile::install(include_bytes!(
            "../../vesta-testkit/fixtures/tca/8.2.3.33-v3.der"
        ))
        .unwrap();
        let aid = image
            .application_aids()
            .find(|aid| is_usim_aid(aid))
            .unwrap()
            .to_vec();
        let path = image.adf(&aid).unwrap().path.clone();
        let list = image.contents_mut(&path, IAL).unwrap();
        list.fill(0xff);
        // Equal endpoints in each of two 18-byte EF.IAL records.
        for (record, tag, last) in [(0, 0x80, 0xf5), (1, 0x81, 0x65)] {
            let record = &mut list[record * 18..(record + 1) * 18];
            record[..2].copy_from_slice(&[tag, 16]);
            let digits = [0x21, 0x43, 0x65, 0x87, 0x09, 0x21, 0x43, last];
            record[2..10].copy_from_slice(&digits);
            record[10..].copy_from_slice(&digits);
        }
        assert_eq!(pairing_kind(&image, &aid, false), Some(IdentityKind::Imei));
        assert_eq!(pairing_kind(&image, &aid, true), Some(IdentityKind::Imeisv));
        image.contents_mut(&path, IAL).unwrap()[..18].fill(0xff);
        assert_eq!(
            pairing_kind(&image, &aid, false),
            Some(IdentityKind::Imeisv)
        );
        let mut id = [0x81, 0x21, 0x43, 0x65, 0x87, 0x09, 0x21, 0x43, 0x65];
        assert!(matches_list(&image, &path, &id));
        id[8] = 0x75;
        assert!(!matches_list(&image, &path, &id));
    }

    #[test]
    fn authorized_ranges_compare_digits_and_ignore_only_the_imei_check_digit() {
        let mut rec = [
            0x80, 16, 0x21, 0x43, 0x65, 0x87, 0x09, 0x21, 0x43, 0xf9, 0x21, 0x43, 0x65, 0x87, 0x09,
            0x21, 0x63, 0xf0, 0xff,
        ];
        let (_, interval) = range(&rec).unwrap();
        assert_eq!(interval, 12345678901234..=12345678901236);
        rec[0] = 0x81;
        rec[9] = 0x09;
        rec[17] = 0x10;
        assert_eq!(range(&rec).unwrap().1, 1234567890123490..=1234567890123601);
        rec[18] = 0;
        assert!(range(&rec).is_none());
    }
}
