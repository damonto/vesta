//! USIM GET IDENTITY, TS 31.102 §7.5 and TCA SAIP Annexes D/E.
use vesta_aka::suci::Scheme;
pub(crate) use vesta_aka::suci::{applet_identity, imsi_digits};
use vesta_card::Result;
pub(super) fn identity(image: &InstalledProfile, aid: &[u8], context: u8) -> Result<Vec<u8>> {
    vesta_aka::suci::identity(protect, image, aid, context)
}
use crate::crypto::{
    aes128_ctr,
    ec::{Curve, PrivateKey},
};
use crate::identity::crypto;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use vesta_card::Sw;
use vesta_profile::InstalledProfile;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;
fn protect(scheme: &Scheme<'_>, msin: &[u8]) -> Result<Vec<u8>> {
    match scheme.id {
        0 => Ok(msin.to_vec()),
        1 => {
            let mut scalar = Zeroizing::new([0u8; 32]);
            crypto(getrandom::fill(scalar.as_mut_slice()))?;
            profile_a(&StaticSecret::from(*scalar), scheme.key, msin)
        }
        2 => {
            let key = PrivateKey::generate(Curve::P256)?;
            ecies(&key.agree(scheme.key)?, key.compressed_public_point(), msin)
        }
        _ => Err(Sw::CONDITIONS),
    }
}

fn profile_a(key: &StaticSecret, peer: &[u8], msin: &[u8]) -> Result<Vec<u8>> {
    let peer = PublicKey::from(<[u8; 32]>::try_from(peer).map_err(|_| Sw::DATA)?);
    let shared = key.diffie_hellman(&peer);
    if !shared.was_contributory() {
        return Err(Sw(0x6982));
    }
    ecies(
        shared.as_bytes(),
        PublicKey::from(key).as_bytes().to_vec(),
        msin,
    )
}

fn ecies(secret: &[u8], mut public: Vec<u8>, msin: &[u8]) -> Result<Vec<u8>> {
    let block = |counter: u32| {
        let mut hash = Sha256::new();
        hash.update(secret);
        hash.update(counter.to_be_bytes());
        hash.update(&public);
        Zeroizing::new(<[u8; 32]>::from(hash.finalize()))
    };
    let cipher_key_iv = block(1);
    let ciphertext = aes128_ctr(&cipher_key_iv[..16], &cipher_key_iv[16..], msin)?;
    let mut signer = crypto(Hmac::<Sha256>::new_from_slice(block(2).as_slice()))?;
    signer.update(&ciphertext);
    let mac = signer.finalize().into_bytes();
    public.extend(ciphertext);
    public.extend_from_slice(&mac[..8]);
    Ok(public)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn ts_33501_annex_c_profile_a() {
        let private = StaticSecret::from(
            <[u8; 32]>::try_from(hex(
                "c80949f13ebe61af4ebdbd293ea4f942696b9e815d7e8f0096bbf6ed7de62256",
            ))
            .unwrap(),
        );
        let result = profile_a(
            &private,
            &hex("5a8d38864820197c3394b92613b20b91633cbd897119273bf8e4a6f4eec0a650"),
            &hex("00012080f6"),
        )
        .unwrap();
        assert_eq!(result,hex("b2e92f836055a255837debf850b528997ce0201cb82adfe4be1f587d07d8457dcb02352410cddd9e730ef3fa87"));
    }

    #[test]
    fn ts_33501_annex_c_profile_b() {
        let home = hex("0272DA71976234CE833A6907425867B82E074D44EF907DFB4B3E21C1C2256EBCD1");
        let ephemeral = hex("039AAB8376597021E855679A9778EA0B67396E68C66DF32C0F41E9ACCA2DA9B9D1");
        let key = PrivateKey::import(
            Curve::P256,
            &hex("99798858A1DC6A2C68637149A4B1DBFD1FDFF5ADDD62A2142F06699ED7602529"),
        )
        .unwrap();
        assert_eq!(key.compressed_public_point(), ephemeral);
        let result = ecies(
            &key.agree(&home).unwrap(),
            key.compressed_public_point(),
            &hex("00012080f6"),
        )
        .unwrap();
        assert_eq!(
            result,
            [ephemeral, hex("46A33FC2716AC7DAE96AA30A4D")].concat()
        );
    }

    #[test]
    fn rejects_invalid_peer_and_preserves_null_scheme() {
        let null = Scheme {
            id: 0,
            key_id: 0,
            key: &[],
        };
        assert!(protect(
            &Scheme {
                id: 1,
                key_id: 1,
                key: &[0; 32]
            },
            &[1]
        )
        .is_err());
        assert_eq!(
            protect(&null, &hex("00012080f6")).unwrap(),
            hex("00012080f6")
        );
    }
}
