//! Card signing paths from SGP.22 §4.5.2.0a, ordered from leaf to trust anchor.
use super::roles::{check_role, check_v3_eum, registered_id, role_policy, Role, SigningChain};
use super::{issued_by, optional_cert, Identity};
use crate::crypto::certificate::X509;
use crate::{der::wrap, Error};
use std::path::Path;

pub struct CardIssuers {
    immediate: X509,
    remaining: Vec<X509>,
}

impl CardIssuers {
    pub(super) fn load(
        dir: &Path,
        leaf: &X509,
        eum: X509,
        root: &X509,
        eid: &[u8; 16],
    ) -> Result<(SigningChain, Self), Error> {
        let eum_sub = optional_cert(&dir.join("eum-subca.der"))?;
        let ci_sub = optional_cert(&dir.join("ci-subca.der"))?;
        let policy = role_policy(leaf, true).map_err(|_| "invalid eUICC certificate policy")?;
        let variant = match (policy, eum_sub.is_some(), ci_sub.is_some()) {
            ([1], false, false) => SigningChain::O,
            ([0, 0, 0, 0, 0], false, false) => SigningChain::Ov3,
            ([0, 0, 0, 0, 0], true, false) => SigningChain::A,
            ([0, 0, 0, 0, 0], false, true) => SigningChain::B,
            ([0, 0, 0, 0, 0], true, true) => SigningChain::C,
            _ => return Err("unsupported eUICC certificate chain".into()),
        };
        for (cert, role) in [
            (root, Role::Ci),
            (leaf, Role::Euicc(variant)),
            (&eum, Role::Eum(variant)),
        ] {
            check_role(cert, role).map_err(|_| "invalid card certificate role")?;
        }
        for (subca, parent, role) in [
            (ci_sub.as_ref(), root, Role::CiSubCa),
            (eum_sub.as_ref(), &eum, Role::EumSubCa),
        ] {
            if let Some(cert) = subca {
                check_role(cert, role).map_err(|_| "invalid subordinate CA role")?;
                if registered_id(cert) != registered_id(parent) {
                    return Err("subordinate CA registered ID differs from parent".into());
                }
            }
        }
        let serial = super::roles::subject_attribute(leaf, super::roles::SERIAL_NUMBER)
            .map_err(|_| "invalid certificate EID")?
            .ok_or("missing certificate EID")?;
        if serial != eid.iter().map(|b| format!("{b:02x}")).collect::<String>() {
            return Err("certificate EID differs from card identity".into());
        }
        if variant != SigningChain::O {
            check_v3_eum(&eum, serial.as_bytes())
                .map_err(|_| "invalid EUM name or EIN constraints")?;
        }
        let (immediate, mut remaining) = match eum_sub {
            Some(sub) => (sub, vec![eum]),
            None => (eum, Vec::new()),
        };
        remaining.extend(ci_sub);
        let issuers = Self {
            immediate,
            remaining,
        };
        let path: Vec<_> = core::iter::once(&issuers.immediate)
            .chain(&issuers.remaining)
            .collect();
        let mut child = leaf;
        for issuer in path.iter().copied().chain([root]) {
            if !issued_by(child, issuer) {
                return Err("card certificate issuer key identifier mismatch".into());
            }
            child = issuer;
        }
        Identity::verify_chain(leaf, root, &path).map_err(|_| "invalid card certificate chain")?;
        Ok((variant, issuers))
    }

    #[cfg(test)]
    pub(crate) fn immediate(&self) -> &X509 {
        &self.immediate
    }

    /// The immediate issuer is mandatory. Additional issuers use a context-specific
    /// CertificateChain tag that differs between AuthenticateServer and notifications.
    pub(crate) fn encoded(&self, extra_tag: u16) -> pkcs8::der::Result<Vec<u8>> {
        let mut result = self.immediate.to_der()?;
        if !self.remaining.is_empty() {
            let mut extra = Vec::new();
            for issuer in &self.remaining {
                extra.extend(issuer.to_der()?);
            }
            result.extend(wrap(extra_tag, &extra));
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::der::{end, next};
    use crate::input::parse_eid;
    use std::fs;

    #[test]
    #[ignore = "requires the SGP.26 subordinate CA laboratories in VESTA_TEST_LAB"]
    fn intermediate_certificates_follow_the_leaf_for_authentication_and_notifications() {
        let labs = std::path::PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
        let eid = parse_eid("89049032123451234512345678901235").unwrap();
        for (dir, variant, names) in [
            (
                "variant-a-card",
                SigningChain::A,
                &["eum-subca.der", "eum.der"][..],
            ),
            (
                "variant-b-card",
                SigningChain::B,
                &["eum.der", "ci-subca.der"],
            ),
            (
                "variant-c-card",
                SigningChain::C,
                &["eum-subca.der", "eum.der", "ci-subca.der"],
            ),
        ] {
            let dir = labs.join(dir).join("identity");
            let id = Identity::load(
                &dir,
                crate::PeerPolicy::SmdpAddress("localhost".into()),
                &eid,
                None,
            )
            .unwrap();
            assert_eq!(id.signers.primary().variant, variant);
            for tag in [0xa0, 0xa1] {
                let encoded = id.signers.primary().issuers.encoded(tag).unwrap();
                let mut fields = encoded.as_slice();
                assert_eq!(
                    next(&mut fields, 0x30).unwrap().raw,
                    fs::read(dir.join(names[0])).unwrap()
                );
                let mut extra = next(&mut fields, tag).unwrap().value;
                end(fields).unwrap();
                for name in &names[1..] {
                    assert_eq!(
                        next(&mut extra, 0x30).unwrap().raw,
                        fs::read(dir.join(name)).unwrap()
                    );
                }
                end(extra).unwrap();
            }
        }
    }
}
