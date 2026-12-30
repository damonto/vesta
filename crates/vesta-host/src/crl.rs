//! SGP.22 §§4.6 and 5.7.13, CRL stapling and the shared lower time reference.
use crate::crypto::certificate::X509;
use crate::der::next;
use pkcs8::{
    der::{Decode, Encode},
    AssociatedOid,
};
use rusqlite::Connection;
pub(crate) use vesta_rsp::crl::cert_points;
use vesta_rsp::crl::*;
use x509_cert::{
    crl::CertificateList,
    ext::pkix::{BasicConstraints, CrlDistributionPoints, KeyUsage},
    time::Time,
};

pub const CLOCK_SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS rsp_clock(slot INTEGER PRIMARY KEY CHECK(slot=1), lower_time INTEGER NOT NULL);
    INSERT OR IGNORE INTO rsp_clock VALUES(1,unixepoch());";

fn seconds(time: Time) -> Check<i64> {
    time.to_unix_duration()
        .as_secs()
        .try_into()
        .map_err(|_| Failure::Time)
}

fn verify(issuer: &X509, cert: &X509, mut list: &[u8]) -> Check<Checked> {
    let key_id = issuer.subject_key_id().ok_or(Failure::Signature)?;
    if cert.authority_key_id() != Some(key_id) {
        return Err(Failure::Signature);
    }
    let points = cert
        .extension(CrlDistributionPoints::OID)
        .map(|ext| cert_points(ext.extn_value.as_bytes()))
        .transpose()?;
    let is_ca = cert
        .tbs()
        .get_extension::<BasicConstraints>()
        .map_err(|_| Failure::Configuration)?
        .is_some_and(|(_, constraints)| constraints.ca);
    let mut covered = points.is_none();
    let mut revoked = false;
    let mut invalid_configuration = false;
    let mut latest = i64::MIN;
    let validity = cert.tbs().validity();
    let issuer_validity = issuer.tbs().validity();
    let mut earliest_end = seconds(validity.not_after)?.min(seconds(issuer_validity.not_after)?);
    while !list.is_empty() {
        let raw = next(&mut list, 0x30)?.raw;
        let crl = CertificateList::<x509_cert::certificate::Rfc5280>::from_der(raw)
            .map_err(|_| Failure::Configuration)?;
        let tbs = &crl.tbs_cert_list;
        if &tbs.issuer != issuer.tbs().subject() || tbs.signature != crl.signature_algorithm {
            return Err(Failure::Signature);
        }
        issuer
            .verify_signed(
                &crl.signature_algorithm,
                &tbs.to_der().map_err(|_| Failure::Configuration)?,
                crl.signature.as_bytes().ok_or(Failure::Signature)?,
            )
            .map_err(|_| Failure::Signature)?;
        let (entries, extensions) = lists(raw)?;
        signing_key(extensions, key_id)?;
        latest = latest.max(seconds(tbs.this_update)?);
        earliest_end = earliest_end.min(seconds(tbs.next_update.ok_or(Failure::Time)?)?);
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
            revoked |= tbs
                .revoked_certificates
                .iter()
                .flatten()
                .any(|entry| &entry.serial_number == cert.tbs().serial_number());
        }
    }
    let (_, usage) = issuer
        .tbs()
        .get_extension::<KeyUsage>()
        .map_err(|_| Failure::Configuration)?
        .ok_or(Failure::Configuration)?;
    let status = if invalid_configuration || (latest != i64::MIN && !usage.crl_sign()) {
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
        cert_start: seconds(validity.not_before)?.max(seconds(issuer_validity.not_before)?),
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
                    .is_some_and(|id| signing_key(extensions, id).is_ok())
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
