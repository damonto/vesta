//! Laboratory RSP identity. Server certificates are provisioned per role and address.
mod bdn;
mod card_chain;
mod card_signers;
mod eap;
mod isim_digest;
mod path;
mod roles;
mod server_chain;
mod servers;
mod token;
use crate::crypto::{
    certificate::X509,
    ec::{Curve, PrivateKey, SignatureEncoding, ECDSA_SHA256},
    sha256,
};
use crate::der::Result;
pub(crate) use card_signers::{CardSigner, CardSigners, SignerId};
pub use roles::SigningChain;
pub(crate) use servers::{Server, Servers};
use std::{
    fs,
    io::{self, ErrorKind},
    path::{Path, PathBuf},
};
pub(crate) use token::TokenConfig;
use vesta_card::Sw;
pub struct Identity {
    pub signers: CardSigners,
    pub servers: Servers,
    pub(crate) bdn: bdn::Rules,
    pub(crate) eap: eap::Credentials,
    pub(crate) isim_digest: isim_digest::Credentials,
}

fn credential_directories(path: &Path) -> io::Result<Vec<PathBuf>> {
    let entries = match fs::read_dir(path) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            paths.push(entry.path());
        }
    }
    paths.sort_unstable();
    Ok(paths)
}

fn optional_cert(path: &Path) -> std::result::Result<Option<X509>, crate::Error> {
    match fs::read(path) {
        Ok(der) => Ok(Some(X509::from_der(&der)?)),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.into()),
    }
}

pub(crate) fn crypto<T, E>(result: std::result::Result<T, E>) -> Result<T> {
    result.map_err(|_| Sw(0x6982))
}
// SGP.22 §2.6.5: each chain uses a single negotiated algorithm set.
fn rsp_curve(cert: &X509) -> Result<Curve> {
    let algorithm = cert.signature_algorithm()?;
    if algorithm.oid != ECDSA_SHA256 || algorithm.parameters.is_some() {
        return Err(Sw::DATA);
    }
    certificate_curve(cert).map_err(|_| Sw::DATA)
}

fn certificate_curve(cert: &X509) -> std::result::Result<Curve, AuthenticationCertificateError> {
    use AuthenticationCertificateError::{InvalidCertificate, UnsupportedCurve};
    let oid = cert.curve_oid().map_err(|_| InvalidCertificate)?;
    let Some(curve @ (Curve::P256 | Curve::BrainpoolP256r1)) = Curve::from_oid(oid) else {
        return Err(UnsupportedCurve);
    };
    curve
        .validate(cert.point().map_err(|_| InvalidCertificate)?)
        .map_err(|_| InvalidCertificate)?;
    Ok(curve)
}

pub(crate) fn is_ci_subca(cert: &X509) -> bool {
    roles::role_policy(cert, true).is_ok_and(|policy| policy == roles::Role::CiSubCa.policy())
}

fn key_id(cert: &X509) -> Option<&[u8]> {
    cert.subject_key_id()
}

fn issued_by(cert: &X509, issuer: &X509) -> bool {
    issuer
        .subject_key_id()
        .is_some_and(|subject| cert.authority_key_id() == Some(subject))
}

/// Certificate-related AuthenticateErrorCode values from SGP.22 §5.7.13.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum AuthenticationCertificateError {
    InvalidCertificate = 1,
    UnsupportedCurve = 3,
    InvalidOid = 5,
    UnknownCi = 7,
}

impl Identity {
    pub fn load(
        dir: &Path,
        address: String,
        eid: &[u8; 16],
        token: Option<TokenConfig<'_>>,
    ) -> std::result::Result<Self, Box<dyn std::error::Error>> {
        let signers = CardSigners::load(dir, eid, token)?;
        let servers = Servers::load(dir, address, &signers.primary().root)?;
        Ok(Self {
            signers,
            servers,
            bdn: bdn::Rules::load(dir)?,
            eap: eap::Credentials::load(dir)?,
            isim_digest: isim_digest::Credentials::load(dir)?,
        })
    }
    fn verify_chain(leaf: &X509, root: &X509, issuers: &[&X509]) -> Result<()> {
        let curve = rsp_curve(root)?;
        for cert in core::iter::once(leaf).chain(issuers.iter().copied()) {
            if rsp_curve(cert)? != curve {
                return Err(Sw::DATA);
            }
        }
        path::verify(leaf, root, issuers)
    }
}
pub fn verify(cert: &X509, msg: &[u8], sig: &[u8]) -> Result<()> {
    if sig.len() != 64 {
        return Err(Sw::DATA);
    }
    cert.curve()?
        .verify_prehash(cert.point()?, &sha256(msg), sig, SignatureEncoding::Fixed)
}
pub fn ephemeral(cert: &X509) -> Result<(PrivateKey, Vec<u8>)> {
    let key = PrivateKey::generate(rsp_curve(cert)?)?;
    let public = key.public_point();
    Ok((key, public))
}

#[cfg(test)]
mod tests {
    use super::roles::{check_role, role_oid, Role};
    use super::*;

    #[test]
    fn unsupported_curve_fixtures_are_rejected() {
        let archive = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../vesta-testkit/fixtures/standards/SGP.26_v3.0.2-2026_files_v2.zip");
        for suffix in ["BRP192", "NIST192", "NIST_P384"] {
            let pattern = format!(
                "*/Invalid Test Cases/FilesForInvalidCurves/Variant O/CI/CERT_CI_SIG_{suffix}.der"
            );
            let output = std::process::Command::new("unzip")
                .arg("-p")
                .arg(&archive)
                .arg(pattern)
                .output()
                .unwrap();
            assert!(output.status.success());
            let cert = X509::from_der(&output.stdout).unwrap();
            assert_eq!(
                certificate_curve(&cert),
                Err(AuthenticationCertificateError::UnsupportedCurve)
            );
            assert_eq!(rsp_curve(&cert), Err(Sw::DATA));
        }
    }

    #[test]
    #[ignore = "requires the SGP.26 certificate fixtures in VESTA_TEST_LAB"]
    fn variant_o_roles_and_issuer_ids_are_distinct() {
        let lab = std::path::PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
        let cert = |name: &str| {
            X509::from_der(&fs::read(lab.join("identity").join(name)).unwrap()).unwrap()
        };
        let ca = cert("ci.der");
        let eum = cert("eum.der");
        let euicc = cert("euicc.der");
        assert!(issued_by(&euicc, &eum));
        assert!(!issued_by(&euicc, &ca));
        assert!(issued_by(&eum, &ca));
        for (actual, wrong_role) in [
            (&ca, Role::Eum(SigningChain::O)),
            (&eum, Role::Euicc(SigningChain::O)),
            (&euicc, Role::Ci),
        ] {
            assert_eq!(check_role(actual, wrong_role), Err(Sw::DATA));
        }
        let auth = cert("dpauth.der");
        let pb = cert("dppb.der");
        assert_eq!(role_oid(&auth, Role::DpPb), Err(Sw::DATA));
        assert_eq!(
            role_oid(&auth, Role::DpAuth).unwrap(),
            role_oid(&pb, Role::DpPb).unwrap()
        );
    }
}
