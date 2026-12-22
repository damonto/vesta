//! OperatorId as defined by SGP.22 §2.4a.1.2.
use super::field;
use crate::{wire, Channel, Command, Result, Sw};
use alloc::vec::Vec;
use vesta_profile::{InstalledProfile, IMSI_USIM_PREFIX};

fn valid_plmn(plmn: &[u8; 3], allow_wildcards: bool) -> bool {
    plmn.iter().enumerate().all(|(i, byte)| {
        let decimal = |digit| digit <= 9 || allow_wildcards && digit == 14;
        decimal(byte & 15) && (decimal(byte >> 4) || i == 1 && byte >> 4 == 15)
    })
}

/// TS 31.102 §4.2.2 counts significant octets including the identity header.
fn imsi_plmn(ef: &[u8], mnc_digits: u8) -> Option<[u8; 3]> {
    let (&length, body) = ef.split_first()?;
    if body.len() != 8 || !(2..=3).contains(&mnc_digits) {
        return None;
    }
    let (identity, padding) = body.split_at_checked(usize::from(length))?;
    let (&first, rest) = identity.split_first()?;
    let odd = match first & 0x0f {
        1 => false,
        9 => true,
        _ => return None,
    };
    let count = 2 * rest.len() + usize::from(odd);
    if count <= 3 + usize::from(mnc_digits) || padding.iter().any(|&b| b != 0xff) {
        return None;
    }
    let mut digits = core::iter::once(first >> 4).chain(rest.iter().flat_map(|b| [b & 15, b >> 4]));
    if digits.by_ref().take(count).any(|d| d > 9) || (!odd && digits.next() != Some(15)) {
        return None;
    }
    let mnc3 = if mnc_digits == 2 { 15 } else { rest[2] & 15 };
    Some([first >> 4 | rest[0] << 4, rest[0] >> 4 | mnc3 << 4, rest[1]])
}

pub struct OperatorId<'a> {
    plmn: &'a [u8; 3],
    groups: [Option<&'a [u8]>; 2],
}

impl<'a> OperatorId<'a> {
    /// Decode the three-octet MCC/MNC and optional GIDs from the sequence contents.
    /// PLMN digit validation depends on whether this identity is used in a RAT pattern.
    pub fn parse(mut data: &'a [u8]) -> Result<Self> {
        let plmn: &[u8; 3] = field(&mut data, 0x80)?.try_into().map_err(|_| Sw::DATA)?;
        let mut groups = [None; 2];
        for (group, tag) in groups.iter_mut().zip([0x81, 0x82]) {
            if data.first() == Some(&tag) {
                *group = Some(field(&mut data, u16::from(tag))?);
            }
        }
        if !data.is_empty() {
            return Err(Sw::DATA);
        }
        Ok(Self { plmn, groups })
    }

    pub(crate) fn valid_plmn(&self, allow_wildcards: bool) -> bool {
        valid_plmn(self.plmn, allow_wildcards)
    }

    pub(super) fn matches_operator(&self, owner: &Self) -> bool {
        self.plmn.iter().zip(owner.plmn).all(|(pattern, actual)| {
            [0x0f, 0xf0]
                .iter()
                .all(|mask| pattern & mask == 0xee & mask || pattern & mask == actual & mask)
        }) && self
            .groups
            .iter()
            .zip(owner.groups)
            .all(|(pattern, actual)| *pattern == Some(&[]) || *pattern == actual)
    }

    /// Check the PLMN and both optional GIDs against one USIM application.
    pub fn matches_profile(&self, profile: &InstalledProfile) -> bool {
        if !self.valid_plmn(false) {
            return false;
        }
        profile
            .application_aids()
            .filter(|aid| aid.starts_with(IMSI_USIM_PREFIX))
            .any(|aid| {
                let file = |fid| profile.application_content(aid, fid);
                let Some(imsi) = file(0x6f07) else {
                    return false;
                };
                let metadata_digits = if self.plmn[1] >> 4 == 15 { 2 } else { 3 };
                let digits = file(0x6fad)
                    .and_then(|ad| ad.get(3))
                    .map(|b| b & 15)
                    .filter(|n| matches!(n, 2 | 3))
                    .unwrap_or(metadata_digits);
                if imsi_plmn(imsi, digits).as_ref() != Some(self.plmn) {
                    return false;
                }
                let services = file(0x6f38)
                    .and_then(|ust| ust.get(2))
                    .copied()
                    .unwrap_or(0);
                self.groups.iter().enumerate().all(|(i, group)| {
                    let available = services & (1 << i) != 0;
                    available == group.is_some()
                        && group.is_none_or(|v| file(0x6f3e + i as u16) == Some(v))
                })
            })
    }
}

/// SGP.22 §5.7.15 permits returning an owner derived from publicly readable USIM files.
pub(crate) fn public_profile_owner(profile: &InstalledProfile) -> Option<Vec<u8>> {
    let read_binary = Command::parse(&[0, 0xb0, 0, 0, 0]).ok()?;
    let channel = Channel::default();
    profile
        .directories()
        .filter(|dir| dir.is_application() && dir.application.starts_with(IMSI_USIM_PREFIX))
        .find_map(|dir| {
            let public_file = |fid| {
                let file = profile.entry(&dir.path, fid)?;
                if file.descriptor.first()? & 0x3f != 1 {
                    return None;
                }
                // Evaluate READ without the PIN or security environment of any live channel.
                channel
                    .check_file_access(profile, &dir.path, file, None, &read_binary, 1)
                    .ok()?;
                profile.content(&dir.path, fid)
            };
            let digits = public_file(0x6fad)?.get(3)? & 15;
            let plmn = imsi_plmn(public_file(0x6f07)?, digits)?;
            let services = public_file(0x6f38)?.get(2).copied().unwrap_or(0);
            let mut encoded = wire::tlv(0x80, &plmn);
            for (i, fid) in [0x6f3e, 0x6f3f].into_iter().enumerate() {
                let available = services & (1 << i) != 0;
                if available || profile.entry(&dir.path, fid).is_some() {
                    let gid = public_file(fid)?;
                    if available {
                        wire::put(&mut encoded, 0x81 + i as u16, gid);
                    }
                }
            }
            Some(encoded)
        })
}

#[cfg(test)]
mod tests {
    use super::imsi_plmn;

    #[test]
    fn owner_uses_only_a_complete_decimal_imsi() {
        // MCC 246, MNC 81 or 813. The first identity has a one-digit MSIN with the two-digit MNC.
        let short = [4, 0x21, 0x64, 0x18, 0xf3, 0xff, 0xff, 0xff, 0xff];
        assert_eq!(imsi_plmn(&short, 2), Some([0x42, 0xf6, 0x18]));
        assert_eq!(imsi_plmn(&short, 3), None); // no MSIN
        let full = [8, 0x29, 0x64, 0x18, 0x73, 0x45, 0x67, 0x89, 0x01];
        assert_eq!(imsi_plmn(&full, 3), Some([0x42, 0x36, 0x18]));
        for (offset, bad) in [(0, 9), (1, 0x23), (1, 0x21), (5, 0x4e), (8, 0xf1)] {
            let mut invalid = full;
            invalid[offset] = bad;
            assert_eq!(imsi_plmn(&invalid, 3), None);
        }
        let mut unpadded = short;
        unpadded[8] = 0;
        assert_eq!(imsi_plmn(&unpadded, 2), None);
    }
}
