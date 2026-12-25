//! GlobalPlatform Appendix B signature verification for Load File DAPs (C.3)
//! and Delegated Management Tokens (C.4).
use openssl::{
    bn::{BigNum, BigNumContext},
    ec::{EcGroup, EcKey, EcPoint},
    ecdsa::EcdsaSig,
    hash::{hash, MessageDigest},
    nid::Nid,
    pkey::PKey,
    rsa::{Padding, Rsa},
    sign::{RsaPssSaltlen, Verifier},
};
use vesta_card::{Result, Sw};
use vesta_profile::security_domain::DapPublicKey;

pub(super) fn verify(key: DapPublicKey<'_>, hash: &[u8], signature: &[u8]) -> Result<()> {
    let minimum = verify_signature(key, hash, signature)?;
    (hash.len() >= minimum).then_some(()).ok_or(Sw(0x6982))
}

/// Verify an Appendix B signature and report its digest size for GP Table C-3.
pub(super) fn verify_signature(
    key: DapPublicKey<'_>,
    message: &[u8],
    signature: &[u8],
) -> Result<usize> {
    const SECURITY: Sw = Sw(0x6982);
    let failure = |_| SECURITY;
    let (valid, minimum) = match key {
        DapPublicKey::Rsa { modulus, exponent } => {
            let n = BigNum::from_slice(modulus).map_err(failure)?;
            let e = BigNum::from_slice(exponent).map_err(failure)?;
            let bits = n.num_bits();
            let digest = match bits {
                1024 => MessageDigest::sha1(),
                1025.. => MessageDigest::sha256(),
                _ => return Err(SECURITY),
            };
            if !n.is_odd() || !e.is_odd() || e.num_bits() < 2 || e >= n {
                return Err(SECURITY);
            }
            let rsa = Rsa::from_public_components(n, e).map_err(failure)?;
            let key = PKey::from_rsa(rsa).map_err(failure)?;
            let mut verifier = Verifier::new(digest, &key).map_err(failure)?;
            if bits == 1024 {
                verifier.set_rsa_padding(Padding::PKCS1).map_err(failure)?;
            } else {
                verifier
                    .set_rsa_padding(Padding::PKCS1_PSS)
                    .map_err(failure)?;
                verifier.set_rsa_mgf1_md(digest).map_err(failure)?;
                verifier
                    .set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)
                    .map_err(failure)?;
            }
            (
                verifier
                    .verify_oneshot(signature, message)
                    .map_err(failure)?,
                digest.size(),
            )
        }
        DapPublicKey::Ec { point, parameter } => {
            let nid = curve(parameter).ok_or(SECURITY)?;
            let group = EcGroup::from_curve_name(nid).map_err(failure)?;
            let width = group.degree().div_ceil(8) as usize;
            if signature.len() != 2 * width
                || point.first() != Some(&4)
                || point.len() != 1 + 2 * width
            {
                return Err(SECURITY);
            }
            let digest = match width {
                32 => MessageDigest::sha256(),
                48 => MessageDigest::sha384(),
                _ => MessageDigest::sha512(),
            };
            let mut ctx = BigNumContext::new().map_err(failure)?;
            let point = EcPoint::from_bytes(&group, point, &mut ctx).map_err(failure)?;
            let key = EcKey::from_public_key(&group, &point).map_err(failure)?;
            key.check_key().map_err(failure)?;
            let (r, s) = signature.split_at(width);
            let sig = EcdsaSig::from_private_components(
                BigNum::from_slice(r).map_err(failure)?,
                BigNum::from_slice(s).map_err(failure)?,
            )
            .map_err(failure)?;
            (
                sig.verify(&hash(digest, message).map_err(failure)?, &key)
                    .map_err(failure)?,
                digest.size(),
            )
        }
    };
    valid.then_some(minimum).ok_or(SECURITY)
}

/// Named curves in GlobalPlatform Card Specification Table B-2.
pub(crate) fn curve(parameter: u8) -> Option<Nid> {
    Some(match parameter {
        0 => Nid::X9_62_PRIME256V1,
        1 => Nid::SECP384R1,
        2 => Nid::SECP521R1,
        3 => Nid::BRAINPOOL_P256R1,
        4 => Nid::BRAINPOOL_P256T1,
        5 => Nid::BRAINPOOL_P384R1,
        6 => Nid::BRAINPOOL_P384T1,
        7 => Nid::BRAINPOOL_P512R1,
        8 => Nid::BRAINPOOL_P512T1,
        _ => return None,
    })
}
