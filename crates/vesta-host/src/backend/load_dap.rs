//! GlobalPlatform Appendix B signature verification for Load File DAPs (C.3)
//! and Delegated Management Tokens (C.4).
use crate::crypto::ec::{Curve, SignatureEncoding};
use rsa::{BoxedUint, Pkcs1v15Sign, Pss, PublicKey};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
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
    match key {
        DapPublicKey::Rsa { modulus, exponent } => {
            let integer = |value: &[u8]| {
                let bits = u32::try_from(value.len() * 8).map_err(|_| SECURITY)?;
                BoxedUint::from_be_slice(value, bits).map_err(|_| SECURITY)
            };
            let modulus = integer(modulus)?;
            let bits = modulus.bit_width_vartime();
            let key = PublicKey::new(modulus, integer(exponent)?).map_err(|_| SECURITY)?;
            if bits == 1024 {
                key.verify(
                    Pkcs1v15Sign::new::<Sha1>(),
                    &Sha1::digest(message),
                    signature,
                )
                .map_err(|_| SECURITY)?;
                Ok(20)
            } else {
                key.verify(Pss::<Sha256>::new(), &Sha256::digest(message), signature)
                    .map_err(|_| SECURITY)?;
                Ok(32)
            }
        }
        DapPublicKey::Ec { point, parameter } => {
            let curve = Curve::from_parameter(parameter).ok_or(SECURITY)?;
            if point.first() != Some(&4) || point.len() != 1 + 2 * curve.width() {
                return Err(SECURITY);
            }
            let digest = match curve.width() {
                32 => Sha256::digest(message).to_vec(),
                48 => Sha384::digest(message).to_vec(),
                _ => Sha512::digest(message).to_vec(),
            };
            curve
                .verify_prehash(point, &digest, signature, SignatureEncoding::Fixed)
                .map_err(|_| SECURITY)?;
            Ok(digest.len())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::parse_hex_octets;

    #[test]
    fn verifies_independent_appendix_b_signatures() {
        let vectors = include_str!("../../../vesta-testkit/fixtures/gp-dap.txt");
        let message = b"Vesta GP Load File DAP test";
        let parameters = [0, 1, 2, 3, 4, 5, 6, 7, 8, 1024, 2048];
        assert_eq!(vectors.lines().count(), parameters.len());
        for (line, parameter) in vectors.lines().zip(parameters) {
            let mut fields = line.split_ascii_whitespace();
            assert_eq!(fields.next().unwrap().parse::<u16>().unwrap(), parameter);
            let public = parse_hex_octets(fields.next().unwrap()).unwrap();
            let signature = parse_hex_octets(fields.next().unwrap()).unwrap();
            assert_eq!(fields.next(), None);
            let key = || match parameter {
                1024 | 2048 => DapPublicKey::Rsa {
                    modulus: &public,
                    exponent: &[1, 0, 1],
                },
                _ => DapPublicKey::Ec {
                    point: &public,
                    parameter: parameter as u8,
                },
            };
            let digest_size = match parameter {
                1024 => 20,
                0 | 3 | 4 | 2048 => 32,
                1 | 5 | 6 => 48,
                _ => 64,
            };
            assert_eq!(
                verify_signature(key(), message, &signature),
                Ok(digest_size)
            );
            assert_eq!(
                verify_signature(key(), b"changed", &signature),
                Err(Sw(0x6982))
            );
        }
    }
}
