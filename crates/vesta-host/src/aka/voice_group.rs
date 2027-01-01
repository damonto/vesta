//! TS 31.102 §7.1.2.2. A8_V is operator specific (TS 43.020 Annex F.4.4.1).
use super::{applications, count_authentication};
use crate::der::Result;
use crate::storage::access::credentials as credential_records;
use crate::storage::{fields, OptionalRecord, Store};
#[cfg(any(test, feature = "cli-support"))]
use crate::{
    input::{parse_hex_octets, parse_iccid},
    runtime::Host,
    Error,
};
#[cfg(any(test, feature = "cli-support"))]
use std::{fs::File, io::Read, path::Path};
use vesta_card::{CardProfile, Sw};
use zeroize::Zeroizing;

const MISSING: Sw = Sw(0x6a88);

#[derive(Clone, Copy)]
enum Service {
    Vgcs,
    Vbs,
}

impl Service {
    fn file(self) -> u16 {
        match self {
            Self::Vgcs => 0x6fb1,
            Self::Vbs => 0x6fb3,
        }
    }

    fn groups<'a>(self, profile: &'a CardProfile, aid: &[u8]) -> Result<&'a [[u8; 4]]> {
        let tree = profile.image.file_tree();
        let adf = tree
            .adf(aid)
            .filter(|d| d.is_provisioned() && vesta_profile::is_usim_aid(aid))
            .ok_or(Sw(0x9864))?;
        let transparent = |fid| {
            let file = tree.entry(&adf.path, fid).ok_or(MISSING)?;
            if tree.file_in_terminated_subtree(&adf.path, file) || file.is_terminated() {
                return Err(Sw(0x6900));
            }
            if !matches!(file.life_cycle, 5 | 7)
                || !matches!(file.descriptor.as_slice(), [kind, _] if kind & 0x3f == 1)
            {
                return Err(Sw(0x6984));
            }
            tree.content(&adf.path, fid).ok_or(MISSING)
        };
        let ust = transparent(0x6f38)?;
        let has = |n: usize| {
            ust.get((n - 1) / 8)
                .is_some_and(|v| v & (1 << ((n - 1) % 8)) != 0)
        };
        let (list, security) = match self {
            Self::Vgcs => (57, 64),
            Self::Vbs => (58, 65),
        };
        if !has(list) || !has(security) {
            return Err(Sw(0x9864));
        }
        let (groups, tail) = transparent(self.file())?.as_chunks::<4>();
        if !(1..=50).contains(&groups.len()) || !tail.is_empty() {
            return Err(Sw(0x6984));
        }
        Ok(groups)
    }
}

/// TS 43.068 §9.1. The call area occupies the digits before the longest subscribed suffix.
fn select_group(groups: &[[u8; 4]], reference: u32) -> Result<[u8; 4]> {
    let mut best = None;
    let mut longest = 1;
    for group in groups {
        let mut number = 0;
        let mut modulus = 1;
        let mut padded = false;
        for digit in group.iter().flat_map(|byte| [byte & 15, byte >> 4]) {
            match digit {
                15 => padded = true,
                0..=9 if !padded => {
                    number = number * 10 + u32::from(digit);
                    modulus *= 10;
                }
                _ => return Err(Sw(0x6984)),
            }
        }
        if modulus > longest && reference % modulus == number {
            best = Some(*group);
            longest = modulus;
        }
    }
    best.ok_or(MISSING)
}

pub(super) fn authenticate(
    db: &Store,
    profile: &CardProfile,
    aid: &[u8],
    command: &[u8],
) -> Result<Vec<u8>> {
    let &[4, a, b, c, d, 1, slot, 5, ref random @ ..] = command else {
        return Err(Sw::LENGTH);
    };
    let random: &[u8; 5] = random.try_into().map_err(|_| Sw::LENGTH)?;
    let reference = u32::from_be_bytes([a, b, c, d]) >> 5;
    if reference > 99_999_999 || !(1..=2).contains(&slot) || random[4] & 15 != 0 {
        return Err(Sw::DATA);
    }
    let service = if d & 0x10 != 0 {
        Service::Vgcs
    } else {
        Service::Vbs
    };
    let group = select_group(service.groups(profile, aid)?, reference)?;
    let iccid = profile.wire_iccid();
    let key = db
        .query_row(
            credential_records::USIM_GROUP_CMAC_KEY,
            fields![iccid, aid, service.file(), group, slot],
            |r| Ok(Zeroizing::new(r.get::<_, [u8; 16]>(0)?)),
        )
        .optional()
        .map_err(|e| db.card_error(e))?
        .ok_or(MISSING)?;
    let (_, limit) = applications(&profile.image).map_err(|_| Sw::DATA)?;
    count_authentication(db, &iccid, limit)?;
    let vstk = Zeroizing::new(crate::scp::scp03::cmac(key.as_slice(), random)?);
    let mut response = Vec::with_capacity(18);
    response.extend([0xdb, 16]);
    response.extend_from_slice(vstk.as_slice());
    Ok(response)
}

#[cfg(any(test, feature = "cli-support"))]
pub fn provision(
    db: &Path,
    digits: &str,
    aid: &str,
    service: &str,
    group: &str,
    slot: &str,
    key_file: Option<&Path>,
) -> std::result::Result<(), Error> {
    let iccid = parse_iccid(digits)?;
    let aid = parse_hex_octets(aid)?;
    let service = match service {
        "vgcs" => Service::Vgcs,
        "vbs" => Service::Vbs,
        _ => return Err("expected vgcs or vbs".into()),
    };
    let slot = match slot {
        "1" => 1,
        "2" => 2,
        _ => return Err("expected group key slot 1 or 2".into()),
    };
    if !(1..=8).contains(&group.len()) || !group.bytes().all(|b| b.is_ascii_digit()) {
        return Err("expected a group ID of 1 to 8 decimal digits".into());
    }
    let mut encoded = [0xff; 4];
    for (byte, pair) in encoded.iter_mut().zip(group.as_bytes().chunks(2)) {
        let hi = pair.get(1).map_or(15, |b| b - b'0');
        *byte = (hi << 4) | (pair[0] - b'0');
    }
    let host = Host::open(db, None)?;
    let profile = host
        .card
        .profiles()
        .iter()
        .find(|p| p.wire_iccid() == iccid)
        .ok_or("unknown ICCID")?;
    let tx = host.db.transaction()?;
    if let Some(file) = key_file {
        if !service
            .groups(profile, &aid)
            .map_err(|_| "USIM group service or EF unavailable")?
            .contains(&encoded)
        {
            return Err("group ID is absent from the USIM subscription list".into());
        }
        let mut key = Zeroizing::new([0; 16]);
        let mut file = File::open(file)?;
        file.read_exact(key.as_mut_slice())?;
        if file.read(&mut [0])? != 0 {
            return Err("expected one 16-byte master group key".into());
        }
        tx.execute(
            credential_records::SAVE_USIM_GROUP_CMAC,
            fields![iccid, aid, service.file(), encoded, slot, key.as_slice()],
        )?;
    } else {
        if tx.execute(
            credential_records::REMOVE_USIM_GROUP_CMAC,
            fields![iccid, aid, service.file(), encoded, slot],
        )? == 0
        {
            return Err("group key slot is empty".into());
        }
    }
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn longest_suffix_preserves_leading_zeroes_and_rejects_malformed_lists() {
        let groups = [
            [0x76, 0xf8, 0xff, 0xff], // 678
            [0x62, 0x87, 0xff, 0xff], // 2678
            [0x06, 0xf1, 0xff, 0xff], // 601
            [0x00, 0x10, 0xff, 0xff], // 0001
            [0xf1, 0xff, 0xff, 0xff], // 1
            [0xff; 4],
        ];
        assert_eq!(select_group(&groups, 32_112_678), Ok(groups[1]));
        assert_eq!(select_group(&groups, 32_111_678), Ok(groups[0]));
        assert_eq!(select_group(&groups, 1), Ok(groups[3]));
        assert_eq!(select_group(&groups, 32_112_601), Ok(groups[2]));
        assert_eq!(select_group(&groups, 32_112_602), Err(MISSING));
        assert_eq!(select_group(&[[0xff; 4]], 0), Err(MISSING));
        for invalid in [[0x2a, 0xff, 0xff, 0xff], [0xf1, 0x32, 0xff, 0xff]] {
            assert_eq!(select_group(&[groups[0], invalid], 678), Err(Sw(0x6984)));
        }
    }
}
