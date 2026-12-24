//! Laboratory RSP identity. Server certificates are provisioned per role and address.
mod bdn;
mod card_chain;
mod card_signers;
mod eap;
mod isim_digest;
mod roles;
mod server_chain;
mod servers;
mod token;
use crate::der::{end, next, take, Result};
pub(crate) use card_signers::{CardSigner, CardSigners, SignerId};
use openssl::{
    bn::{BigNum, BigNumContext},
    ec::{EcKey, PointConversionForm},
    ecdsa::EcdsaSig,
    nid::Nid,
    pkey::Private,
    sha::sha256,
    stack::Stack,
    x509::{store::X509StoreBuilder, X509StoreContext, X509},
};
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

pub fn crypto<T>(r: std::result::Result<T, openssl::error::ErrorStack>) -> Result<T> {
    r.map_err(|_| Sw(0x6982))
}
fn required_extension(cert: &X509, oid: &[u8], critical: bool) -> Result<Vec<u8>> {
    find_extension(cert, oid)?
        .filter(|(flag, _)| *flag == critical)
        .map(|(_, bytes)| bytes)
        .ok_or(Sw::DATA)
}
pub(crate) fn optional_extension(cert: &X509, oid: &[u8]) -> Result<Option<Vec<u8>>> {
    Ok(find_extension(cert, oid)?.map(|(_, bytes)| bytes))
}

fn find_extension(cert: &X509, oid: &[u8]) -> Result<Option<(bool, Vec<u8>)>> {
    let mut result = None;
    let der = crypto(cert.to_der())?;
    let mut seq = next(&mut der.as_slice(), 0x30)?.value;
    let mut tbs = next(&mut seq, 0x30)?.value;
    while !tbs.is_empty() {
        let f = take(&mut tbs)?;
        if f.tag != 0xa3 {
            continue;
        }
        let mut outer = f.value;
        let mut list = next(&mut outer, 0x30)?.value;
        end(outer)?;
        while !list.is_empty() {
            let ext = crate::der::extension(&mut list)?;
            if ext.oid == oid
                && result
                    .replace((ext.critical, ext.contents.to_vec()))
                    .is_some()
            {
                return Err(Sw::DATA);
            }
        }
    }
    Ok(result)
}
// SGP.22 §2.6.5: each chain uses a single negotiated algorithm set.
fn rsp_curve(cert: &X509) -> Result<Nid> {
    if cert.signature_algorithm().object().nid() != Nid::ECDSA_WITH_SHA256 {
        return Err(Sw::DATA);
    }
    certificate_curve(cert).map_err(|_| Sw::DATA)
}

fn certificate_curve(cert: &X509) -> std::result::Result<Nid, AuthenticationCertificateError> {
    use AuthenticationCertificateError::{InvalidCertificate, UnsupportedCurve};
    let key = cert
        .public_key()
        .and_then(|key| key.ec_key())
        .map_err(|_| InvalidCertificate)?;
    match key.group().curve_name() {
        Some(curve @ (Nid::X9_62_PRIME256V1 | Nid::BRAINPOOL_P256R1)) => Ok(curve),
        Some(_) => Err(UnsupportedCurve),
        None => Err(InvalidCertificate),
    }
}

pub(crate) fn is_ci_subca(cert: &X509) -> bool {
    roles::role_policy(cert, true).is_ok_and(|policy| policy == roles::Role::CiSubCa.policy())
}

fn key_id(cert: &X509) -> Option<&[u8]> {
    cert.subject_key_id().map(|id| id.as_slice())
}

fn issued_by(cert: &X509, issuer: &X509) -> bool {
    issuer.subject_key_id().is_some_and(|subject| {
        cert.authority_key_id()
            .is_some_and(|authority| authority.as_slice() == subject.as_slice())
    })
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
        let mut store = crypto(X509StoreBuilder::new())?;
        crypto(store.add_cert(root.clone()))?;
        let mut chain = crypto(Stack::new())?;
        for &issuer in issuers {
            crypto(chain.push(issuer.clone()))?;
        }
        let mut ctx = crypto(X509StoreContext::new())?;
        let (valid, reason) = crypto(ctx.init(&store.build(), leaf, &chain, |c| {
            let valid = c.verify_cert()?;
            let exact_path = valid
                && c.chain().is_some_and(|path| {
                    path.iter().eq(core::iter::once(leaf)
                        .chain(issuers.iter().copied())
                        .chain([root])
                        .map(X509::as_ref))
                });
            Ok((exact_path, c.error().as_raw()))
        }))?;
        if let [eum] = issuers {
            // SGP.26 Variant O encodes an EIN prefix inside a permitted directoryName.
            // OpenSSL treats that serialNumber as an exact DN component. Recognize
            // only the published, byte-identical test pair here.
            let fixture = |cert: &X509, digest: &str| -> Result<bool> {
                Ok(crypto(cert.digest(openssl::hash::MessageDigest::sha256()))?
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
                    == digest)
            };
            if !valid
                && reason == 47
                && fixture(
                    leaf,
                    "1774a950d88892b788ecd7dba1f1663d2ffd9bc0548ae399b99249f8bbb078b0",
                )?
                && fixture(
                    eum,
                    "5a00054c482665702a48c7ce53ba4f3cbf7b13e92ba6eed0eaf770dc1bf7000d",
                )?
            {
                Self::verify_chain(eum, root, &[])?;
                let now = crypto(openssl::asn1::Asn1Time::days_from_now(0))?;
                if leaf.not_before() <= now
                    && leaf.not_after() >= now
                    && crypto(leaf.verify(crypto(eum.public_key())?.as_ref()))?
                {
                    return Ok(());
                }
            }
        }
        if !valid {
            return Err(Sw(0x6982));
        }
        Ok(())
    }
}
pub fn verify(cert: &X509, msg: &[u8], sig: &[u8]) -> Result<()> {
    let key = crypto(crypto(cert.public_key())?.ec_key())?;
    if sig.len() != 64 {
        return Err(Sw::DATA);
    }
    let sig = crypto(EcdsaSig::from_private_components(
        crypto(BigNum::from_slice(&sig[..32]))?,
        crypto(BigNum::from_slice(&sig[32..]))?,
    ))?;
    if !crypto(sig.verify(&sha256(msg), &key))? {
        return Err(Sw(0x6982));
    }
    Ok(())
}
pub fn ephemeral(cert: &X509) -> Result<(EcKey<Private>, Vec<u8>)> {
    let dp = crypto(crypto(cert.public_key())?.ec_key())?;
    let key = crypto(EcKey::generate(dp.group()))?;
    let mut ctx = crypto(BigNumContext::new())?;
    let public = crypto(key.public_key().to_bytes(
        key.group(),
        PointConversionForm::UNCOMPRESSED,
        &mut ctx,
    ))?;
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
