//! Named curves used by the host protocols and their public fixtures.
mod brainpool512;

use ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use p256::elliptic_curve::{
    self, array::typenum::Unsigned, ecdh::diffie_hellman, sec1::ToSec1Point, FieldBytes,
    FieldBytesSize, Generate, PublicKey, SecretKey,
};
use pkcs8::{
    der::{Decode, SecretDocument},
    AssociatedOid, EncodePrivateKey, LineEnding, ObjectIdentifier,
};
use vesta_card::{Result, Sw};
use zeroize::Zeroizing;

pub const EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
pub const ECDSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
#[derive(Clone, Copy)]
pub enum SignatureEncoding {
    Fixed,
    Der,
}

macro_rules! named_curves {
    ($($parameter:literal => $name:ident($curve:ty)),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Curve { $($name),+ }

        pub enum PrivateKey { $($name(SecretKey<$curve>)),+ }

        impl Curve {
            pub fn from_parameter(parameter: u8) -> Option<Self> {
                match parameter {
                    $($parameter => Some(Self::$name),)+
                    _ => None,
                }
            }

            pub fn from_oid(oid: ObjectIdentifier) -> Option<Self> {
                match oid {
                    $(<$curve>::OID => Some(Self::$name),)+
                    _ => None,
                }
            }
        }

        impl PrivateKey {
            pub fn curve(&self) -> Curve {
                match self { $(Self::$name(_) => Curve::$name),+ }
            }

            pub fn generate(curve: Curve) -> Result<Self> {
                match curve { $(Curve::$name => SecretKey::try_generate().map(Self::$name)),+ }
                    .map_err(|_| Sw(0x6982))
            }

            pub fn import(curve: Curve, scalar: &[u8]) -> Result<Self> {
                match curve { $(Curve::$name => import_scalar(scalar).map(Self::$name)),+ }
            }
        }

        macro_rules! with_curve {
            ($value:expr, |$ty:ident| $operation:expr) => {
                match $value { $(Curve::$name => { type $ty = $curve; $operation }),+ }
            };
        }

        macro_rules! with_key {
            ($value:expr, |$key:ident| $operation:expr) => {
                match $value { $(PrivateKey::$name($key) => $operation),+ }
            };
        }
    };
}

named_curves! {
    0 => P256(p256::NistP256),
    1 => P384(p384::NistP384),
    2 => P521(p521::NistP521),
    3 => BrainpoolP256r1(bp256::BrainpoolP256r1),
    4 => BrainpoolP256t1(bp256::BrainpoolP256t1),
    5 => BrainpoolP384r1(bp384::BrainpoolP384r1),
    6 => BrainpoolP384t1(bp384::BrainpoolP384t1),
    7 => BrainpoolP512r1(brainpool512::R1),
    8 => BrainpoolP512t1(brainpool512::T1),
}

impl Curve {
    pub fn width(self) -> usize {
        with_curve!(self, |C| FieldBytesSize::<C>::USIZE)
    }

    pub fn oid(self) -> ObjectIdentifier {
        with_curve!(self, |C| C::OID)
    }

    pub fn validate(self, point: &[u8]) -> Result<()> {
        with_curve!(self, |C| PublicKey::<C>::from_sec1_bytes(point).map(drop))
            .map_err(|_| Sw(0x6982))
    }

    pub fn verify_prehash(
        self,
        point: &[u8],
        digest: &[u8],
        signature: &[u8],
        encoding: SignatureEncoding,
    ) -> Result<()> {
        with_curve!(self, |C| {
            let key = ecdsa::VerifyingKey::<C>::from_sec1_bytes(point).map_err(|_| Sw(0x6982))?;
            let signature = match encoding {
                SignatureEncoding::Fixed => ecdsa::Signature::<C>::from_slice(signature),
                SignatureEncoding::Der => ecdsa::Signature::<C>::from_der(signature),
            }
            .map_err(|_| Sw(0x6982))?;
            key.verify_prehash(digest, &signature)
                .map_err(|_| Sw(0x6982))
        })
    }
}

fn import_scalar<C: elliptic_curve::Curve>(scalar: &[u8]) -> Result<SecretKey<C>> {
    let mut padded = Zeroizing::new(FieldBytes::<C>::default());
    if scalar.is_empty() || scalar.len() > padded.len() {
        return Err(Sw::DATA);
    }
    let offset = padded.len() - scalar.len();
    padded[offset..].copy_from_slice(scalar);
    SecretKey::from_bytes(&padded).map_err(|_| Sw(0x6982))
}

impl PrivateKey {
    pub fn from_pem(pem: &[u8]) -> std::result::Result<Self, Box<dyn std::error::Error>> {
        let pem = std::str::from_utf8(pem)?.trim_ascii_start();
        let (parameters, pem) = if pem.starts_with("-----BEGIN EC PARAMETERS-----") {
            let end = "-----END EC PARAMETERS-----";
            let pos = pem.find(end).ok_or("unterminated EC parameters")? + end.len();
            let (_, bytes) = pkcs8::der::pem::decode_vec(&pem.as_bytes()[..pos])?;
            (
                Some(ObjectIdentifier::from_der(&bytes)?),
                pem[pos..].trim_ascii_start(),
            )
        } else {
            (None, pem)
        };
        let (label, doc) = SecretDocument::from_pem(pem)?;
        let (outer, bytes, public) = match label {
            "EC PRIVATE KEY" => (None, doc.as_bytes(), None),
            "PRIVATE KEY" => {
                let info = pkcs8::PrivateKeyInfoRef::from_der(doc.as_bytes())?;
                info.algorithm.assert_algorithm_oid(EC_PUBLIC_KEY)?;
                (
                    Some(info.algorithm.parameters_oid()?),
                    info.private_key.as_bytes(),
                    info.public_key
                        .map(|bits| bits.as_bytes().ok_or("unaligned EC key"))
                        .transpose()?,
                )
            }
            _ => return Err("expected an EC private key".into()),
        };
        let inner = sec1::EcPrivateKey::from_der(bytes)?;
        let named = inner.parameters.and_then(|params| params.named_curve());
        if outer
            .zip(named)
            .is_some_and(|(outer, inner)| outer != inner)
        {
            return Err("inconsistent EC parameters".into());
        }
        let oid = outer
            .or(named)
            .or(parameters)
            .ok_or("missing EC parameters")?;
        if parameters.is_some_and(|declared| declared != oid) {
            return Err("inconsistent EC parameters".into());
        }
        let curve = Curve::from_oid(oid).ok_or("unsupported EC parameters")?;
        let key = Self::import(curve, inner.private_key).map_err(|_| "invalid EC scalar")?;
        for encoded in [public, inner.public_key].into_iter().flatten() {
            if !key.matches(curve, encoded) {
                return Err("inconsistent EC public key".into());
            }
        }
        Ok(key)
    }

    pub fn matches(&self, curve: Curve, point: &[u8]) -> bool {
        self.curve() == curve && self.encode_point(matches!(point.first(), Some(2 | 3))) == point
    }

    fn encode_point(&self, compressed: bool) -> Vec<u8> {
        with_key!(self, |key| key
            .public_key()
            .to_sec1_point(compressed)
            .as_bytes()
            .to_vec())
    }

    pub fn public_point(&self) -> Vec<u8> {
        self.encode_point(false)
    }

    pub fn compressed_public_point(&self) -> Vec<u8> {
        self.encode_point(true)
    }

    pub fn agree(&self, point: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        fn shared_secret<C: elliptic_curve::CurveArithmetic>(
            key: &SecretKey<C>,
            peer: PublicKey<C>,
        ) -> Zeroizing<Vec<u8>> {
            let secret = diffie_hellman::<C>(key.to_nonzero_scalar(), peer.as_affine());
            Zeroizing::new(secret.raw_secret_bytes().to_vec())
        }
        with_key!(self, |key| {
            let peer = PublicKey::from_sec1_bytes(point).map_err(|_| Sw(0x6982))?;
            Ok(shared_secret(key, peer))
        })
    }

    pub fn sign_prehash(&self, digest: &[u8], encoding: SignatureEncoding) -> Result<Vec<u8>> {
        with_key!(self, |key| {
            let signature: ecdsa::Signature<_> = ecdsa::SigningKey::from(key)
                .sign_prehash(digest)
                .map_err(|_| Sw(0x6982))?;
            Ok(match encoding {
                SignatureEncoding::Fixed => signature.to_bytes().to_vec(),
                SignatureEncoding::Der => signature.to_der().as_bytes().to_vec(),
            })
        })
    }

    pub fn sec1_pem(&self) -> Result<Zeroizing<String>> {
        with_key!(self, |key| key.to_sec1_pem(LineEnding::LF)).map_err(|_| Sw(0x6982))
    }

    pub fn pkcs8_pem(&self) -> pkcs8::Result<Zeroizing<String>> {
        with_key!(self, |key| key.to_pkcs8_pem(LineEnding::LF))
    }
}
