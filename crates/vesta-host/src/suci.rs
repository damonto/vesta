//! USIM GET IDENTITY, TS 31.102 §7.5 and TCA SAIP Annexes D/E.
use vesta_aka::suci::Scheme;
pub(crate) use vesta_aka::suci::{applet_identity, imsi_digits};
use vesta_card::Result;
pub(super) fn identity(image: &InstalledProfile, aid: &[u8], context: u8) -> Result<Vec<u8>> {
    vesta_aka::suci::identity(protect, image, aid, context)
}
use crate::identity::crypto;
use openssl::{
    bn::BigNumContext,
    derive::Deriver,
    ec::{EcGroup, EcKey, EcPoint, PointConversionForm},
    hash::MessageDigest,
    nid::Nid,
    pkey::{Id, PKey, Private, Public},
    sha::Sha256,
    sign::Signer,
    symm::{encrypt, Cipher},
};
use vesta_card::Sw;
use vesta_profile::InstalledProfile;
use zeroize::Zeroizing;
fn protect(scheme: &Scheme<'_>, msin: &[u8]) -> Result<Vec<u8>> {
    let (own, public, peer) = match scheme.id {
        0 => return Ok(msin.to_vec()),
        1 => {
            let private = crypto(PKey::generate_x25519())?;
            let public = crypto(private.raw_public_key())?;
            let peer = crypto(PKey::public_key_from_raw_bytes(scheme.key, Id::X25519))?;
            (private, public, peer)
        }
        2 => {
            let group = crypto(EcGroup::from_curve_name(Nid::X9_62_PRIME256V1))?;
            let mut ctx = crypto(BigNumContext::new())?;
            let point = crypto(EcPoint::from_bytes(&group, scheme.key, &mut ctx))?;
            let peer = crypto(EcKey::from_public_key(&group, &point))?;
            crypto(peer.check_key())?;
            let private = crypto(EcKey::generate(&group))?;
            let public = crypto(private.public_key().to_bytes(
                &group,
                PointConversionForm::COMPRESSED,
                &mut ctx,
            ))?;
            (
                crypto(PKey::from_ec_key(private))?,
                public,
                crypto(PKey::from_ec_key(peer))?,
            )
        }
        _ => return Err(Sw::CONDITIONS),
    };
    ecies(&own, public, &peer, msin)
}

// TS 33.501 Annex C.3.4. Both profiles use the transmitted ephemeral public
// key as SharedInfo1. P-256's cofactor is one.
fn ecies(
    own: &PKey<Private>,
    mut public: Vec<u8>,
    peer: &PKey<Public>,
    msin: &[u8],
) -> Result<Vec<u8>> {
    let mut deriver = crypto(Deriver::new(own))?;
    crypto(deriver.set_peer(peer))?;
    let secret = Zeroizing::new(crypto(deriver.derive_to_vec())?);
    let block = |counter: u32| {
        let mut hash = Sha256::new();
        hash.update(&secret);
        hash.update(&counter.to_be_bytes());
        hash.update(&public);
        Zeroizing::new(hash.finish())
    };
    let cipher_key_iv = block(1);
    let mac_key = crypto(PKey::hmac(&block(2)[..]))?;
    let ciphertext = crypto(encrypt(
        Cipher::aes_128_ctr(),
        &cipher_key_iv[..16],
        Some(&cipher_key_iv[16..]),
        msin,
    ))?;
    let mut signer = crypto(Signer::new(MessageDigest::sha256(), &mac_key))?;
    let mac = crypto(signer.sign_oneshot_to_vec(&ciphertext))?;
    public.extend(ciphertext);
    public.extend_from_slice(&mac[..8]);
    Ok(public)
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::bn::BigNum;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn ts_33501_annex_c_profile_a() {
        let private = PKey::private_key_from_raw_bytes(
            &hex("c80949f13ebe61af4ebdbd293ea4f942696b9e815d7e8f0096bbf6ed7de62256"),
            Id::X25519,
        )
        .unwrap();
        let peer = PKey::public_key_from_raw_bytes(
            &hex("5a8d38864820197c3394b92613b20b91633cbd897119273bf8e4a6f4eec0a650"),
            Id::X25519,
        )
        .unwrap();
        let result = ecies(
            &private,
            private.raw_public_key().unwrap(),
            &peer,
            &hex("00012080f6"),
        )
        .unwrap();
        assert_eq!(result,hex("b2e92f836055a255837debf850b528997ce0201cb82adfe4be1f587d07d8457dcb02352410cddd9e730ef3fa87"));
    }

    #[test]
    fn ts_33501_annex_c_profile_b() {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let mut ctx = BigNumContext::new().unwrap();
        let point = |bytes: &[u8], ctx: &mut BigNumContext| {
            EcPoint::from_bytes(&group, bytes, ctx).unwrap()
        };
        let home = point(
            &hex("0272DA71976234CE833A6907425867B82E074D44EF907DFB4B3E21C1C2256EBCD1"),
            &mut ctx,
        );
        let peer = PKey::from_ec_key(EcKey::from_public_key(&group, &home).unwrap()).unwrap();
        let ephemeral = hex("039AAB8376597021E855679A9778EA0B67396E68C66DF32C0F41E9ACCA2DA9B9D1");
        let number = BigNum::from_slice(&hex(
            "99798858A1DC6A2C68637149A4B1DBFD1FDFF5ADDD62A2142F06699ED7602529",
        ))
        .unwrap();
        let private = PKey::from_ec_key(
            EcKey::from_private_components(&group, &number, &point(&ephemeral, &mut ctx)).unwrap(),
        )
        .unwrap();
        let result = ecies(&private, ephemeral.clone(), &peer, &hex("00012080f6")).unwrap();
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
