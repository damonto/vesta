//! SGP.22 §§4.6 and 5.7.13, CRL stapling and the shared lower time reference.
use crate::der::{extension, next, single, take, Extension};
use openssl::{
    asn1::{Asn1Time, Asn1TimeRef},
    x509::{CrlStatus, X509Crl, X509},
};
use rusqlite::Connection;
use std::{cmp::Ordering, collections::BTreeSet};
use vesta_card::Sw;

pub const CLOCK_SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS rsp_clock(slot INTEGER PRIMARY KEY CHECK(slot=1), lower_time INTEGER NOT NULL);
    INSERT OR IGNORE INTO rsp_clock VALUES(1,unixepoch());";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    Missing = 9,
    Signature = 10,
    Revoked = 11,
    Time = 12,
    Configuration = 13,
}
type Check<T> = Result<T, Failure>;

impl From<Sw> for Failure {
    fn from(_: Sw) -> Self {
        Self::Configuration
    }
}

fn inner(data: &[u8], tag: u16) -> Check<&[u8]> {
    Ok(single(data, tag)?)
}

fn seconds(time: &Asn1TimeRef) -> Check<i64> {
    let epoch = Asn1Time::from_unix(0).map_err(|_| Failure::Time)?;
    let delta = epoch.diff(time).map_err(|_| Failure::Time)?;
    Ok(i64::from(delta.days) * 86400 + i64::from(delta.secs))
}

struct Scope<'a> {
    names: Vec<&'a [u8]>,
    ca: Option<bool>,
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

pub(crate) fn cert_points(der: &[u8]) -> Check<Vec<&[u8]>> {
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
fn lists(der: &[u8]) -> Check<(&[u8], &[u8])> {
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

fn signing_key(mut list: &[u8], key_id: &[u8]) -> Check<()> {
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

fn check_entries(mut entries: &[u8]) -> Check<()> {
    while !entries.is_empty() {
        let mut entry = next(&mut entries, 0x30)?.value;
        next(&mut entry, 2)?;
        take(&mut entry)?; // revocation date decoded by OpenSSL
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

fn check_scope(mut list: &[u8]) -> Check<Scope<'_>> {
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

struct Checked {
    latest: i64,
    earliest_end: i64,
    cert_start: i64,
    status: Check<()>,
}

fn verify(issuer: &X509, cert: &X509, mut list: &[u8]) -> Check<Checked> {
    let key = issuer.public_key().map_err(|_| Failure::Signature)?;
    let key_id = issuer
        .subject_key_id()
        .ok_or(Failure::Signature)?
        .as_slice();
    if cert
        .authority_key_id()
        .is_none_or(|id| id.as_slice() != key_id)
    {
        return Err(Failure::Signature);
    }
    let points_der = crate::identity::optional_extension(cert, &[0x55, 0x1d, 31])?;
    let points = points_der.as_deref().map(cert_points).transpose()?;
    let constraints = crate::identity::optional_extension(cert, &[0x55, 0x1d, 19])?;
    let is_ca = if let Some(constraints) = constraints.as_deref() {
        inner(constraints, 0x30)?.starts_with(&[1, 1, 0xff])
    } else {
        false
    };
    let mut covered = points.is_none();
    let mut revoked = false;
    let mut invalid_configuration = false;
    let mut latest = i64::MIN;
    let mut earliest_end = seconds(cert.not_after())?.min(seconds(issuer.not_after())?);
    while !list.is_empty() {
        let raw = next(&mut list, 0x30)?.raw;
        let crl = X509Crl::from_der(raw).map_err(|_| Failure::Configuration)?;
        if crl.issuer_name().try_cmp(issuer.subject_name()).ok() != Some(Ordering::Equal)
            || !crl.verify(&key).unwrap_or(false)
        {
            return Err(Failure::Signature);
        }
        let (entries, extensions) = lists(raw)?;
        signing_key(extensions, key_id)?;
        latest = latest.max(seconds(crl.last_update())?);
        earliest_end = earliest_end.min(seconds(crl.next_update().ok_or(Failure::Time)?)?);
        let Ok(scope) = check_entries(entries).and_then(|()| check_scope(extensions)) else {
            invalid_configuration = true;
            continue;
        };
        if points
            .as_ref()
            .is_some_and(|names| names.iter().any(|n| scope.names.contains(n)))
        {
            covered = true;
            invalid_configuration |= scope.ca.is_some_and(|ca| ca != is_ca);
            revoked |= !matches!(
                crl.get_by_serial(cert.serial_number()),
                CrlStatus::NotRevoked
            );
        }
    }
    let ku = crate::identity::optional_extension(issuer, &[0x55, 0x1d, 15])?
        .ok_or(Failure::Configuration)?;
    let usage = inner(&ku, 3)?;
    let status = if invalid_configuration
        || (latest != i64::MIN && !usage.get(1).is_some_and(|bits| bits & 2 != 0))
    {
        Err(Failure::Configuration)
    } else if !covered {
        Err(Failure::Missing)
    } else if revoked {
        Err(Failure::Revoked)
    } else {
        Ok(())
    };
    Ok(Checked {
        latest,
        earliest_end,
        cert_start: seconds(cert.not_before())?.max(seconds(issuer.not_before())?),
        status,
    })
}

// Pair each CRL with its issuer by AKI. A subordinate server CA can
// contribute to the transaction's time window but cannot advance the LTR.
fn verify_path(issuers: &[&X509], leaf: &X509, mut list: &[u8]) -> Check<Checked> {
    let mut groups = vec![Vec::new(); issuers.len()];
    while !list.is_empty() {
        let raw = next(&mut list, 0x30)?.raw;
        let (_, extensions) = lists(raw)?;
        let index = issuers
            .iter()
            .position(|cert| {
                cert.subject_key_id()
                    .is_some_and(|id| signing_key(extensions, id.as_slice()).is_ok())
            })
            .ok_or(Failure::Signature)?;
        groups[index].extend_from_slice(raw);
    }
    let mut window = Checked {
        latest: i64::MIN,
        earliest_end: i64::MAX,
        cert_start: i64::MIN,
        status: Ok(()),
    };
    let mut cert = leaf;
    for (index, (&issuer, crls)) in issuers.iter().zip(groups).enumerate() {
        let checked = verify(issuer, cert, &crls)?;
        let is_root = index + 1 == issuers.len();
        if is_root || crate::identity::is_ci_subca(issuer) {
            window.latest = window.latest.max(checked.latest);
        }
        window.cert_start = window
            .cert_start
            .max(checked.cert_start)
            .max(checked.latest);
        window.earliest_end = window.earliest_end.min(checked.earliest_end);
        window.status = window.status.and(checked.status);
        cert = issuer;
    }
    Ok(window)
}

/// Keep the monotonic lower time reference even on a protocol-level time or
/// revocation refusal. Storage errors instead abort the host transaction.
pub fn check(
    db: &Connection,
    issuers: &[&X509],
    cert: &X509,
    list: &[u8],
) -> rusqlite::Result<Option<u32>> {
    let verified = match verify_path(issuers, cert, list) {
        Ok(v) => v,
        Err(e) => return Ok(Some(e as u32)),
    };
    let lower: i64 = db.query_row(
        "UPDATE rsp_clock SET lower_time=max(lower_time,?1) WHERE slot=1 RETURNING lower_time",
        [verified.latest],
        |r| r.get(0),
    )?;
    Ok(if lower.max(verified.cert_start) > verified.earliest_end {
        Some(Failure::Time as u32)
    } else {
        verified.status.err().map(|e| e as u32)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! fixture {
        ($file:literal) => {
            include_bytes!(concat!("../../vesta-testkit/fixtures/crl/", $file)).as_slice()
        };
    }

    #[test]
    fn signed_distribution_points_and_persistent_lower_bound() {
        let issuer = X509::from_der(fixture!("ci.der")).unwrap();
        let dp = X509::from_der(fixture!("dp.der")).unwrap();
        let path = std::env::temp_dir().join(format!("vesta-crl-{}.db", std::process::id()));
        let db = Connection::open(&path).unwrap();
        db.execute_batch(CLOCK_SCHEMA).unwrap();
        db.execute("UPDATE rsp_clock SET lower_time=1735689600", [])
            .unwrap();
        let verify_list = |db: &Connection, list: &[u8]| check(db, &[&issuer], &dp, list).unwrap();
        let clock = |db: &Connection| {
            db.query_row("SELECT lower_time FROM rsp_clock WHERE slot=1", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap()
        };

        let good = fixture!("good.crl");
        let mut tampered = good.to_vec();
        *tampered.last_mut().unwrap() ^= 1;
        for (case, error) in [
            ([good, &tampered].concat(), 10),
            (fixture!("wrong-key-id.crl").to_vec(), 10),
            (Vec::new(), 9),
        ] {
            assert_eq!(verify_list(&db, &case), Some(error));
            assert_eq!(clock(&db), 1735689600);
        }
        assert_eq!(verify_list(&db, good), None);
        assert_eq!(clock(&db), 1767225600);
        for (case, error) in [
            (fixture!("expired.crl"), 12),
            (fixture!("ca-only.crl"), 13),
            (fixture!("other-scope.crl"), 9),
            (fixture!("revoked.crl"), 11),
        ] {
            assert_eq!(verify_list(&db, case), Some(error));
        }
        assert_eq!(clock(&db), 1798761600);
        drop(db);
        let db = Connection::open(&path).unwrap();
        db.execute_batch(CLOCK_SCHEMA).unwrap();
        assert_eq!(clock(&db), 1798761600);
        assert_eq!(verify_list(&db, good), None);
        assert_eq!(clock(&db), 1798761600);
        assert_eq!(
            verify_list(&db, fixture!("after-cert-expiry.crl")),
            Some(12)
        );
        assert_eq!(clock(&db), 2051222400);
        assert_eq!(verify_list(&db, good), Some(12));
        drop(db);
        std::fs::remove_file(path).unwrap();
    }
}
