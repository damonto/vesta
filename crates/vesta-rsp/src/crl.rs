//! SGP.22 §§4.6 and 5.7.13, CRL stapling and the shared lower time reference.
use crate::der::{extension, next, single, take, Extension};
use alloc::{collections::BTreeSet, vec::Vec};
use vesta_card::Sw;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    Missing = 9,
    Signature = 10,
    Revoked = 11,
    Time = 12,
    Configuration = 13,
}
pub type Check<T> = Result<T, Failure>;

impl From<Sw> for Failure {
    fn from(_: Sw) -> Self {
        Self::Configuration
    }
}

pub fn inner(data: &[u8], tag: u16) -> Check<&[u8]> {
    Ok(single(data, tag)?)
}

pub struct Scope<'a> {
    pub names: Vec<&'a [u8]>,
    pub ca: Option<bool>,
}

fn distribution_point(data: &[u8]) -> Check<Scope<'_>> {
    let mut fields = inner(data, 0x30)?;
    let names = full_names(next(&mut fields, 0xa0)?.value)?;
    let ca = match fields {
        [] => None,
        [0x81, 1, 0xff] => Some(false),
        [0x82, 1, 0xff] => Some(true),
        _ => return Err(Failure::Configuration),
    };
    Ok(Scope { names, ca })
}

fn full_names(data: &[u8]) -> Check<Vec<&[u8]>> {
    let mut fields = inner(data, 0xa0)?;
    let mut names = Vec::new();
    let mut http = false;
    while !fields.is_empty() {
        let name = take(&mut fields)?;
        match name.tag {
            0x86 if !name.value.is_empty() && name.value.is_ascii() => {
                http |= name
                    .value
                    .get(..7)
                    .is_some_and(|s| s.eq_ignore_ascii_case(b"http://"));
            }
            0xa0 | 0x81 | 0x82 | 0xa3 | 0xa4 | 0xa5 | 0x87 | 0x88 => (),
            _ => return Err(Failure::Configuration),
        }
        names.push(name.raw);
    }
    if !http {
        return Err(Failure::Configuration);
    }
    Ok(names)
}

pub fn cert_points(der: &[u8]) -> Check<Vec<&[u8]>> {
    let mut points = inner(der, 0x30)?;
    let mut names = Vec::new();
    while !points.is_empty() {
        let point = next(&mut points, 0x30)?;
        names.extend(full_names(inner(point.value, 0xa0)?)?);
    }
    if names.is_empty() {
        return Err(Failure::Configuration);
    }
    Ok(names)
}

/// Borrow the signed entry and extension lists after verifying the algorithm.
pub fn lists(der: &[u8]) -> Check<(&[u8], &[u8])> {
    let mut outer = inner(der, 0x30)?;
    let mut tbs = next(&mut outer, 0x30)?.value;
    if next(&mut tbs, 2)?.value != [1] {
        return Err(Failure::Configuration);
    }
    let algorithm = next(&mut tbs, 0x30)?;
    if next(&mut outer, 0x30)?.raw != algorithm.raw
        || algorithm.value != [6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2]
    {
        return Err(Failure::Signature);
    }
    next(&mut tbs, 0x30)?; // issuer
    for _ in 0..2 {
        if !matches!(take(&mut tbs)?.tag, 0x17 | 0x18) {
            return Err(Failure::Time);
        }
    }
    let entries = if tbs.first() == Some(&0x30) {
        next(&mut tbs, 0x30)?.value
    } else {
        &[]
    };
    Ok((entries, inner(inner(tbs, 0xa0)?, 0x30)?))
}

pub fn signing_key(mut list: &[u8], key_id: &[u8]) -> Check<()> {
    let mut seen = false;
    while !list.is_empty() {
        let ext = extension(&mut list)?;
        if ext.oid == [0x55, 0x1d, 35] {
            if seen || inner(inner(ext.contents, 0x30)?, 0x80)? != key_id {
                return Err(Failure::Signature);
            }
            seen = true;
        }
    }
    seen.then_some(()).ok_or(Failure::Signature)
}

pub fn check_entries(mut entries: &[u8]) -> Check<()> {
    while !entries.is_empty() {
        let mut entry = next(&mut entries, 0x30)?.value;
        next(&mut entry, 2)?;
        take(&mut entry)?; // The host decodes the revocation date with the signed CRL.
        let mut found = BTreeSet::new();
        let mut extensions = inner(entry, 0x30)?;
        while !extensions.is_empty() {
            let ext = extension(&mut extensions)?;
            // certificateIssuer belongs to indirect CRLs.
            if !found.insert(ext.oid) || ext.critical || ext.oid == [0x55, 0x1d, 29] {
                return Err(Failure::Configuration);
            }
            if ext.oid == [0x55, 0x1d, 21]
                && !matches!(inner(ext.contents, 0x0a)?, [0..=6 | 9 | 10])
            {
                return Err(Failure::Configuration);
            }
        }
        if !found.contains([0x55, 0x1d, 21].as_slice()) {
            return Err(Failure::Configuration);
        }
    }
    Ok(())
}

pub fn check_scope(mut list: &[u8]) -> Check<Scope<'_>> {
    let mut found = BTreeSet::new();
    let mut scope = None;
    while !list.is_empty() {
        let Extension {
            oid,
            critical,
            contents,
        } = extension(&mut list)?;
        if !found.insert(oid) {
            return Err(Failure::Configuration);
        }
        match oid {
            [0x55, 0x1d, 35] if critical => (),
            [0x55, 0x1d, 20] if !critical => {
                let number = inner(contents, 2)?;
                if number.is_empty()
                    || number.len() > 20
                    || number[0] & 128 != 0
                    || (number.len() > 1 && number[0] == 0 && number[1] < 128)
                {
                    return Err(Failure::Configuration);
                }
            }
            [0x55, 0x1d, 28] if critical => scope = Some(distribution_point(contents)?),
            [0x55, 0x1d, 20 | 27 | 28 | 35 | 46] => return Err(Failure::Configuration),
            _ if critical => return Err(Failure::Configuration),
            _ => (),
        }
    }
    if !found.contains([0x55, 0x1d, 20].as_slice()) {
        return Err(Failure::Configuration);
    }
    scope.ok_or(Failure::Configuration)
}

pub struct Checked {
    pub latest: i64,
    pub earliest_end: i64,
    pub cert_start: i64,
    pub status: Check<()>,
}

impl Checked {
    pub fn refusal(&self, lower: i64) -> Option<u32> {
        if lower.max(self.cert_start) > self.earliest_end {
            Some(Failure::Time as u32)
        } else {
            self.status.err().map(|e| e as u32)
        }
    }
    pub fn include(&mut self, checked: Self, can_advance: bool) {
        if can_advance {
            self.latest = self.latest.max(checked.latest);
        }
        self.cert_start = self.cert_start.max(checked.cert_start).max(checked.latest);
        self.earliest_end = self.earliest_end.min(checked.earliest_end);
        self.status = self.status.and(checked.status);
    }
}
