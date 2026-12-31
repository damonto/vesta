//! SM-DP+ and SM-DS issuer paths, in SGP.22 wire order.
use super::roles::{check_role, registered_id, role_oid, Role};
use super::servers::ServerRole;
use super::{issued_by, optional_cert, Identity};
use crate::crypto::certificate::X509;
use crate::Error;
use pkcs8::{der::Decode, AssociatedOid};
use std::path::Path;
use x509_cert::ext::pkix::{CrlDistributionPoints, KeyUsage};

pub(super) struct ServerChain {
    pub issuers: Vec<X509>,
    pub root: X509,
}

impl ServerChain {
    pub fn load(dir: &Path, role: ServerRole, root: X509) -> Result<Self, Error> {
        check_role(&root, Role::Ci).map_err(|_| "invalid server root certificate")?;
        let entity = role.prefix();
        let sub = optional_cert(&dir.join(format!("{entity}-subca.der")))?;
        let ci = optional_cert(&dir.join(format!("{entity}-ci-subca.der")))?;
        Self::from_parts(role, root, sub, ci)
    }

    pub fn presented(role: ServerRole, root: X509, mut issuers: Vec<X509>) -> Result<Self, Error> {
        // §4.5.2.0b: the optional CI SubCA is last, after any provider SubCA.
        // Preserve the order in the authenticated request.
        let ci = if issuers.last().is_some_and(super::is_ci_subca) {
            issuers.pop()
        } else {
            None
        };
        let sub = issuers.pop();
        if !issuers.is_empty() {
            return Err("unexpected server certificate chain shape".into());
        }
        Self::from_parts(role, root, sub, ci)
    }

    fn from_parts(
        role: ServerRole,
        root: X509,
        sub: Option<X509>,
        ci: Option<X509>,
    ) -> Result<Self, Error> {
        if let Some(cert) = &ci {
            check_role(cert, Role::CiSubCa).map_err(|_| "invalid server CI SubCA")?;
            if registered_id(cert) != registered_id(&root) {
                return Err("server CI SubCA registered ID mismatch".into());
            }
        }
        if let Some(cert) = &sub {
            let role = match role {
                ServerRole::Profile => Role::DpSubCa,
                ServerRole::Discovery => Role::DsSubCa,
            };
            role_oid(cert, role).map_err(|_| "invalid server SubCA")?;
        }
        Ok(Self {
            issuers: sub.into_iter().chain(ci).collect(),
            root,
        })
    }

    pub fn path(&self) -> Vec<&X509> {
        self.issuers.iter().collect()
    }

    pub fn check(&self, leaf: &X509, original: Role, v3: Role) -> Result<Vec<u8>, Error> {
        let role = if self.issuers.is_empty() {
            original
        } else {
            v3
        };
        let oid = role_oid(leaf, role).map_err(|_| "invalid server role or registered ID")?;
        let mut child = leaf;
        for issuer in self.issuers.iter().chain([&self.root]) {
            if !issued_by(child, issuer) {
                return Err("server issuer key identifier mismatch".into());
            }
            // Tables 10a, 12b, 13, 13a and 15: only a CA that manages
            // revocation can distribute a CRL covering its child.
            let usage = issuer
                .required_extension(KeyUsage::OID, true)
                .map_err(|_| "invalid issuer key usage")?;
            let signs_crls = KeyUsage::from_der(usage)?.crl_sign();
            let points = child.extension(CrlDistributionPoints::OID);
            if signs_crls != points.is_some() {
                return Err("issuer CRL usage and certificate distribution points disagree".into());
            }
            if let Some(ext) = points {
                crate::crl::cert_points(ext.extn_value.as_bytes())
                    .map_err(|_| "invalid CRL distribution point names")?;
            }
            child = issuer;
        }
        Identity::verify_chain(leaf, &self.root, &self.path())
            .map_err(|_| "invalid server certificate chain")?;
        Ok(oid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::parse_eid;
    use crate::storage::access::card as card_records;
    use crate::{crl, identity::AuthenticationCertificateError};
    use std::fs;

    #[test]
    #[ignore = "requires the SGP.26 Variant C laboratory"]
    fn chain_order_binding_certificate_and_stapled_time_window() {
        let lab = std::path::PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap())
            .join("variant-c-card");
        let dir = lab.join("identity");
        let id = Identity::load(
            &dir,
            crate::PeerPolicy::SmdpAddress("localhost".into()),
            &parse_eid("89049032123451234512345678901235").unwrap(),
            None,
        )
        .unwrap();
        let peer = id.servers.primary();
        let leaf = peer.auth.to_der().unwrap();
        let provider = fs::read(dir.join("dp-subca.der")).unwrap();
        let ci = fs::read(dir.join("dp-ci-subca.der")).unwrap();
        let auth = |issuers| {
            id.servers
                .authenticate(b"localhost", &leaf, issuers)
                .map(|server| server.is_discovery())
        };
        let chain = [provider.as_slice(), &ci].concat();
        assert_eq!(auth(Some(&chain)), Ok(false));
        assert_eq!(auth(None), Err(AuthenticationCertificateError::UnknownCi));
        assert_eq!(
            auth(Some(&ci)),
            Err(AuthenticationCertificateError::InvalidCertificate)
        );
        assert!(peer
            .binding_certificate(&peer.binding().unwrap().to_der().unwrap())
            .is_ok());
        let db = crate::storage::Store::in_memory().unwrap();
        db.execute(card_records::INSERT_RSP_CLOCK, []).unwrap();
        db.execute(card_records::CLEAR_CLOCK_FLOOR, []).unwrap();
        let crls = |names: &[&str]| {
            names
                .iter()
                .flat_map(|name| fs::read(lab.join(format!("{name}.crl"))).unwrap())
                .collect::<Vec<_>>()
        };
        let check =
            |names: &[&str]| crl::check(&db, &peer.issuers(), &peer.auth, &crls(names)).unwrap();
        assert_eq!(check(&["root", "ci-subca", "dp"]), None);
        let time: i64 = db
            .query_row(card_records::RSP_CLOCK_LOWER_TIME_BY_ALL, [], |r| r.get(0))
            .unwrap();
        assert_eq!(time, 1769904000); // CI SubCA, 2026-02-01; DP SubCA issued its CRL a month later.
        assert_eq!(check(&["root", "dp"]), Some(9));
        assert_eq!(check(&["ci-subca", "root", "ds"]), Some(10));
    }
}
