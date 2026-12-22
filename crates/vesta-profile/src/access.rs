//! EF.ARR access rules (ETSI TS 102 221 §9.2 and Annex E).
use crate::take;

pub(crate) fn valid_reference(reference: &[u8]) -> bool {
    match reference {
        [_] | [_, _, _] => true,
        [_, _, entries @ ..] if !entries.is_empty() => {
            let (pairs, trailing) = entries.as_chunks::<2>();
            let mut seen = [false; 256];
            trailing.is_empty()
                && pairs.iter().all(|&[se, record]| {
                    (1..=254).contains(&record)
                        && !core::mem::replace(&mut seen[usize::from(se)], true)
                })
        }
        _ => false,
    }
}

pub(crate) fn rule_record<'a>(descriptor: &[u8], data: &'a [u8], index: u8) -> Option<&'a [u8]> {
    if descriptor.len() < 4 || descriptor[0] & 7 != 2 || index == 0 {
        return None;
    }
    let size = usize::from(u16::from_be_bytes([descriptor[2], descriptor[3]]));
    if size == 0 {
        return None;
    }
    let start = (usize::from(index) - 1) * size;
    data.get(start..start + size)
}

/// Installation-time rights to one MF or named ADF file system (TS 102 226 §8.2.1.3.2.5).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum FileAccessDomain {
    #[default]
    Absent,
    NoAccess,
    Full,
    Uicc([u8; 3]),
    Sim(u16),
}

impl FileAccessDomain {
    pub(crate) fn parse(raw: &[u8]) -> crate::Result<Self> {
        match raw {
            [0] => Ok(Self::Full),
            [0xff] => Ok(Self::NoAccess),
            [2, pins, adm, other] => Ok(Self::Uicc([*pins, *adm, *other])),
            _ => Err(crate::Error::Unsupported),
        }
    }

    pub fn permits(self, operation: u8, record: &[u8], header: [u8; 4], adf: bool) -> bool {
        let (full, rights) = match self {
            Self::Full => (true, [0; 3]),
            Self::Sim(mask) => {
                // TS 31.116 §6.1.1: CHV1, CHV2 and ADM1..10 have
                // explicit SE 01 key references. RFU bits grant no access.
                return evaluate(record, operation, header, mask & 1 != 0, |key| {
                    classic_key_condition(key).map(|bit| mask & (1 << bit) != 0)
                });
            }
            Self::Uicc(rights) => (false, rights),
            Self::Absent | Self::NoAccess => return false,
        };
        evaluate(
            record,
            operation,
            header,
            full || rights[2] & 4 != 0,
            |key| {
                let (byte, bit) = match key {
                    1..=8 => (0, key - 1),
                    0x0a..=0x0e => (1, key - 0x0a),
                    0x8a..=0x8c => (1, key - 0x8a + 5),
                    0x8d..=0x8e => (2, key - 0x8d),
                    0x11 => return Some(full),
                    0x81..=0x88 => return Some(full || (adf && rights[2] & 8 != 0)),
                    _ => return None,
                };
                Some(full || rights[byte] & (1 << bit) != 0)
            },
        )
    }
}

/// Evaluate a security condition. Unknown conditions propagate through NOT as unknown.
fn condition(
    tag: u16,
    value: &[u8],
    always: bool,
    permits: &impl Fn(u8) -> Option<bool>,
    depth: u8,
) -> Option<bool> {
    match (tag, value) {
        (0x90, []) => Some(always),
        (0x97, []) => Some(false),
        (0xa4, [0x83, 1, key, 0x95, 1, 8] | [0x95, 1, 8, 0x83, 1, key]) => permits(*key),
        (0xa0 | 0xa7 | 0xaf, mut nested) if depth < 8 => {
            let mut answer = tag == 0xa7;
            let mut count = 0usize;
            while !nested.is_empty() {
                let (t, v) = take(&mut nested).ok()?;
                let ok = condition(t, v, always, permits, depth + 1)?;
                answer = match tag {
                    0xa0 => answer || ok,
                    0xa7 => answer && ok,
                    _ => !ok,
                };
                count += 1;
            }
            ((tag == 0xaf && count == 1) || (tag != 0xaf && count >= 2)).then_some(answer)
        }
        _ => None,
    }
}

/// Match the access mode byte or the command-header pattern to this APDU.
fn matches_mode(tag: u16, mode: &[u8], operation: u8, header: [u8; 4]) -> Option<bool> {
    // INCREASE and RESIZE FILE both require an INS-only access rule.
    let instruction_only = matches!(header[1], 0x32 | 0xd4);
    if tag == 0x80 {
        return match mode {
            [mask] => Some(!instruction_only && mask & 0x80 == 0 && mask & operation != 0),
            _ => None,
        };
    }
    if !(0x81..=0x8f).contains(&tag) || u32::try_from(mode.len()).ok()? != (tag & 15).count_ones() {
        return None;
    }
    if instruction_only {
        return Some(tag == 0x84 && mode == [header[1]]);
    }
    let actual = header
        .into_iter()
        .enumerate()
        .filter(|(i, _)| tag & (8 >> i) != 0)
        .map(|(_, b)| b);
    Some(actual.eq(mode.iter().copied()))
}

// Classic ADM0..ADM10 occupy TS 51.011 nibbles 4..E. The standardized
// UICC keys start at ADM1, i.e. nibble 5 and ADP 01 bitmap bit 5.
fn classic_key_condition(key: u8) -> Option<u8> {
    match key {
        1 => Some(1),
        0x81 => Some(2),
        0x0a..=0x0e => Some(key - 5),
        0x8a..=0x8e => Some(key - 0x80),
        _ => None,
    }
}

/// Represent an EF.ARR condition as the four-bit TS 51.011 §9.3 access condition.
/// Complex or parameter-dependent conditions have no legacy encoding.
pub fn classic_condition(mut record: &[u8], operation: u8, ins: u8) -> u8 {
    let mut levels = 0u16;
    while record.first().is_some_and(|t| *t != 0xff) {
        let Ok((tag, mode)) = take(&mut record) else {
            return 15;
        };
        let Some(applies) = matches_mode(tag, mode, operation, [0xa0, ins, 0, 0]) else {
            return 15;
        };
        let mut single = None;
        while record
            .first()
            .is_some_and(|t| *t != 0xff && !(0x80..=0x8f).contains(t))
        {
            let Ok(condition) = take(&mut record) else {
                return 15;
            };
            let code = match condition {
                (0x90, []) => 0,
                (0xa4, [0x83, 1, key, 0x95, 1, 8] | [0x95, 1, 8, 0x83, 1, key]) => {
                    classic_key_condition(*key).unwrap_or(15)
                }
                _ => 15,
            };
            single = Some(if single.is_some() { 15 } else { code });
        }
        let Some(code) = single else { return 15 };
        // Only a rule applying to every parameter value describes this operation.
        if applies && (tag == 0x80 || tag & 3 == 0) && code != 15 {
            levels |= 1 << code;
        }
    }
    if !record.iter().all(|&b| b == 0xff) {
        return 15;
    }
    if levels & 1 != 0 {
        0
    } else if levels.is_power_of_two() {
        levels.trailing_zeros() as u8
    } else {
        15
    }
}

/// Convert portable SC bytes to their expanded forms, in AM bit order
/// (TS 102 221 Annex E.2). Other SC bytes need a configured security environment.
pub(crate) fn expand_compact(mut fields: &[u8]) -> crate::Result<alloc::vec::Vec<u8>> {
    let mut expanded = alloc::vec::Vec::new();
    let mut seen = [false; 128];
    while let Some((&mode, rest)) = fields.split_first() {
        if !(1..=127).contains(&mode) || core::mem::replace(&mut seen[usize::from(mode)], true) {
            return Err(crate::Error::Encoding);
        }
        fields = rest;
        for bit in (0..7).rev() {
            let mask = 1 << bit;
            if mode & mask == 0 {
                continue;
            }
            let (&condition, rest) = fields.split_first().ok_or(crate::Error::Encoding)?;
            fields = rest;
            let tag = match condition {
                0 => 0x90,
                0xff => 0x97,
                _ => return Err(crate::Error::Unsupported),
            };
            expanded.extend([0x80, 1, mask, tag, 0]);
        }
    }
    if expanded.is_empty() {
        return Err(crate::Error::Encoding);
    }
    Ok(expanded)
}

/// Administrative CREATE carries the expanded rule itself, without EF.ARR record padding.
pub(crate) fn valid_expanded(mut fields: &[u8]) -> bool {
    let mut modes = alloc::collections::BTreeSet::new();
    while !fields.is_empty() {
        let Ok((tag, mode)) = take(&mut fields) else {
            return false;
        };
        // With b8 set the access mode has proprietary semantics, which
        // matches_mode deliberately ignores when reading an existing EF.ARR.
        if matches!((tag, mode), (0x80, [mask]) if mask & 0x80 != 0)
            || matches_mode(tag, mode, 0, [0; 4]).is_none()
            || !modes.insert((tag, mode))
        {
            return false;
        }
        let before = fields.len();
        while fields
            .first()
            .is_some_and(|tag| !(0x80..=0x8f).contains(tag))
        {
            let Ok((tag, value)) = take(&mut fields) else {
                return false;
            };
            if condition(tag, value, true, &|_| Some(false), 0).is_none() {
                return false;
            }
        }
        if fields.len() == before {
            return false;
        }
    }
    !modes.is_empty()
}

/// Use `None` when a key is unavailable, so a negation cannot grant access to it.
pub fn permits_command<P: Into<Option<bool>>>(
    record: &[u8],
    operation: u8,
    header: [u8; 4],
    permits: impl Fn(u8) -> P,
) -> bool {
    evaluate(record, operation, header, true, |key| permits(key).into())
}

fn evaluate(
    mut record: &[u8],
    operation: u8,
    header: [u8; 4],
    always: bool,
    permits: impl Fn(u8) -> Option<bool>,
) -> bool {
    let mut granted = false;
    while !record.is_empty() && record[0] != 0xff {
        let Ok((tag, mode)) = take(&mut record) else {
            return false;
        };
        let Some(applies) = matches_mode(tag, mode, operation, header) else {
            return false;
        };
        let mut count = 0;
        let mut satisfied = true;
        while record
            .first()
            .is_some_and(|t| *t != 0xff && !(0x80..=0x8f).contains(t))
        {
            let Ok((tag, value)) = take(&mut record) else {
                return false;
            };
            satisfied &= condition(tag, value, always, &permits, 0) == Some(true);
            count += 1;
        }
        if count == 0 {
            return false;
        }
        granted |= applies && satisfied;
    }
    granted && record.iter().all(|b| *b == 0xff)
}

#[cfg(test)]
fn permits_read(record: &[u8]) -> bool {
    permits_command(record, 1, [0, 0xb0, 0, 0], |_| false)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inline_rules_validate_modes_and_preserve_their_order() {
        let compact = expand_compact(&[3, 0xff, 0]).unwrap();
        assert!(permits_read(&compact));
        assert!(!permits_command(&compact, 2, [0, 0xd6, 0, 0], |_| true));
        for malformed in [&[][..], &[1], &[3, 0], &[1, 0, 1, 0], &[0x81, 0]] {
            assert!(expand_compact(malformed).is_err());
        }
        assert_eq!(expand_compact(&[1, 0x10]), Err(crate::Error::Unsupported));
        let rule = [0x84, 1, 0xd4, 0x90, 0];
        assert!(valid_expanded(&rule));
        assert!(permits_command(&rule, 0, [0x80, 0xd4, 0, 0], |_| false));
        assert!(!valid_expanded(&[rule, rule].concat()));
        assert!(!valid_expanded(&[0x80, 1, 0x81, 0x90, 0]));
        assert!(!valid_expanded(&[0x80, 1, 1, 0xa7, 2, 0x90, 0]));
    }

    #[test]
    fn classic_file_header_only_advertises_well_formed_access_rules() {
        let always = [0x80, 1, 1, 0x90, 0];
        let pin = [0x84, 1, 0xb0, 0xa4, 6, 0x83, 1, 1, 0x95, 1, 8];
        let local = [0x8c, 2, 0xa0, 0xb0, 0xa4, 6, 0x83, 1, 0x81, 0x95, 1, 8];
        let access = |record: &[u8]| classic_condition(record, 1, 0xb0);
        assert_eq!(access(&pin), 1);
        assert_eq!(access(&local), 2);
        assert_eq!(access(&[&pin[..], &local].concat()), 15);
        assert_eq!(access(&[&pin[..], &local, &always].concat()), 0);
        assert_eq!(access(&[&always[..], &[0xff, 0]].concat()), 15);
        assert_eq!(access(&[&always[..], &[0x84, 1, 0xb0]].concat()), 15);
    }

    #[test]
    fn sim_domain_requires_the_corresponding_classic_access_condition() {
        let read = [0xa0, 0xb0, 0, 0];
        for (key, bit) in [
            (1, 1),
            (0x81, 2),
            (0x0a, 5),
            (0x0e, 9),
            (0x8a, 10),
            (0x8e, 14),
        ] {
            let rule = [0x8c, 2, 0xa0, 0xb0, 0xa4, 6, 0x83, 1, key, 0x95, 1, 8];
            assert_eq!(classic_condition(&rule, 1, 0xb0), bit);
            for n in 0..16 {
                assert_eq!(
                    FileAccessDomain::Sim(1 << n).permits(1, &rule, read, false),
                    n == bit
                );
            }
            let granted = FileAccessDomain::Sim(u16::MAX);
            assert!(!granted.permits(1, &rule, [0, 0xb0, 0, 0], false));
            assert!(!granted.permits(2, &rule, [0xa0, 0xd6, 0, 0], false));
        }
        for (condition, expected) in [(0x90, true), (0x97, false)] {
            let rule = [0x80, 1, 1, condition, 0];
            assert_eq!(
                FileAccessDomain::Sim(1).permits(1, &rule, read, false),
                expected
            );
            assert!(!FileAccessDomain::Sim(0xfffe).permits(1, &rule, read, false));
        }
    }

    #[test]
    fn mf_domain_maps_each_pin_and_adm_bit_independently() {
        let keys: &[(u8, u8, u8)] = &[
            (1, 0, 1),
            (2, 0, 2),
            (3, 0, 4),
            (4, 0, 8),
            (5, 0, 16),
            (6, 0, 32),
            (7, 0, 64),
            (8, 0, 128),
            (0x0a, 1, 1),
            (0x0b, 1, 2),
            (0x0c, 1, 4),
            (0x0d, 1, 8),
            (0x0e, 1, 16),
            (0x8a, 1, 32),
            (0x8b, 1, 64),
            (0x8c, 1, 128),
            (0x8d, 2, 1),
            (0x8e, 2, 2),
        ];
        let header = [0, 0xb0, 0, 0];
        for &(key, byte, mask) in keys {
            let rule = [0x80, 1, 1, 0xa4, 6, 0x83, 1, key, 0x95, 1, 8];
            assert!(FileAccessDomain::Full.permits(1, &rule, header, false));
            for &(candidate, byte2, mask2) in keys {
                let mut rights = [0; 3];
                rights[usize::from(byte2)] = mask2;
                assert_eq!(
                    FileAccessDomain::Uicc(rights).permits(1, &rule, header, false),
                    (byte, mask) == (byte2, mask2),
                    "key {key:#x}, grant {candidate:#x}"
                );
            }
        }
        let always = [0x80, 1, 1, 0x90, 0];
        let never = [0x80, 1, 1, 0x97, 0];
        for (domain, allow) in [
            (FileAccessDomain::Absent, false),
            (FileAccessDomain::NoAccess, false),
            (FileAccessDomain::Uicc([255, 255, 0xfb]), false),
            (FileAccessDomain::Uicc([0, 0, 4]), true),
            (FileAccessDomain::Full, true),
        ] {
            assert_eq!(domain.permits(1, &always, header, false), allow);
            assert!(!domain.permits(1, &never, header, false));
        }
        for key in [0x11, 0x81, 0x88] {
            let rule = [0x80, 1, 1, 0xa4, 6, 0x83, 1, key, 0x95, 1, 8];
            assert!(!FileAccessDomain::Uicc([255; 3]).permits(1, &rule, header, false));
            assert!(FileAccessDomain::Full.permits(1, &rule, header, false));
        }
        for key in 0x81..=0x88 {
            let rule = [0x80, 1, 1, 0xa4, 6, 0x83, 1, key, 0x95, 1, 8];
            let local_pin = FileAccessDomain::Uicc([0, 0, 8]);
            assert!(local_pin.permits(1, &rule, header, true));
            assert!(!local_pin.permits(1, &rule, header, false));
        }
        let unknown_negated = [0x80, 1, 1, 0xaf, 8, 0xa4, 6, 0x83, 1, 9, 0x95, 1, 8];
        assert!(!FileAccessDomain::Full.permits(1, &unknown_negated, header, false));
    }

    #[test]
    fn unauthenticated_read_requires_unconditional_access() {
        assert!(permits_read(&[
            0x80, 1, 1, 0x90, 0, 0x80, 1, 2, 0x97, 0, 0xff
        ]));
        assert!(!permits_read(&[
            0x80, 1, 1, 0xa4, 6, 0x83, 1, 1, 0x95, 1, 8
        ]));
        assert!(!permits_read(&[0x80, 1, 2, 0x90, 0]));
        assert!(!permits_read(&[0x80, 1, 1, 0x90, 0, 0xff, 0]));
        assert!(!permits_read(&[0x80, 1, 1]));
    }
}

#[cfg(test)]
mod compound {
    fn permits_read_with(record: &[u8], permits: impl Fn(u8) -> bool) -> bool {
        super::permits_command(record, 1, [0, 0xb0, 0, 0], permits)
    }

    #[test]
    fn alternative_and_conjunctive_pin_conditions() {
        let mut rule = [
            0x80, 1, 1, 0xa0, 16, 0xa4, 6, 0x83, 1, 1, 0x95, 1, 8, 0xa4, 6, 0x83, 1, 2, 0x95, 1, 8,
        ];
        assert!(permits_read_with(&rule, |r| r == 2));
        assert!(!permits_read_with(&rule, |_| false));
        rule[3] = 0xa7;
        assert!(!permits_read_with(&rule, |r| r == 2));
        assert!(permits_read_with(&rule, |r| matches!(r, 1 | 2)));
        assert!(!permits_read_with(&[0x80, 1, 1, 0x90, 0, 0x97, 0], |_| {
            true
        }));
        assert!(permits_read_with(&[0x80, 1, 1, 0x90, 0, 0x90, 0], |_| {
            false
        }));
        assert!(!permits_read_with(&[0x80, 1, 1, 0xa0, 2, 0x90, 0], |_| {
            true
        }));
        assert!(!permits_read_with(
            &[0x80, 1, 1, 0xa0, 4, 0x90, 0, 0x91, 0],
            |_| true
        ));
    }

    #[test]
    fn negated_pin_conditions_distinguish_unverified_from_unavailable_keys() {
        let rule = [0x80, 1, 1, 0xaf, 8, 0xa4, 6, 0x83, 1, 1, 0x95, 1, 8];
        let header = [0, 0xb0, 0, 0];
        assert!(super::permits_command(&rule, 1, header, |_| Some(false)));
        assert!(!super::permits_command(&rule, 1, header, |_| Some(true)));
        assert!(!super::permits_command(&rule, 1, header, |_| None));
    }
}
