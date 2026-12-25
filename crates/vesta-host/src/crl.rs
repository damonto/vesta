//! SGP.22 §§4.6 and 5.7.13, CRL stapling and the shared lower time reference.
use crate::der::next;
use openssl::{
    asn1::{Asn1Time, Asn1TimeRef},
    x509::{CrlStatus, X509Crl, X509},
};
use rusqlite::Connection;
use std::cmp::Ordering;
pub(crate) use vesta_rsp::crl::cert_points;
use vesta_rsp::crl::*;

pub const CLOCK_SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS rsp_clock(slot INTEGER PRIMARY KEY CHECK(slot=1), lower_time INTEGER NOT NULL);
    INSERT OR IGNORE INTO rsp_clock VALUES(1,unixepoch());";

fn seconds(time: &Asn1TimeRef) -> Check<i64> {
    let epoch = Asn1Time::from_unix(0).map_err(|_| Failure::Time)?;
    let delta = epoch.diff(time).map_err(|_| Failure::Time)?;
    Ok(i64::from(delta.days) * 86400 + i64::from(delta.secs))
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
        window.include(checked, is_root || crate::identity::is_ci_subca(issuer));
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
    Ok(verified.refusal(lower))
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
