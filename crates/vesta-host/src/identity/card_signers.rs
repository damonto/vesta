//! Card credentials selected by the CI identifier and the legacy or v3 signing list.
use super::card_chain::CardIssuers;
use super::token::TokenKey;
use super::{credential_directories, crypto, verify, SigningChain, TokenConfig};
use crate::{der, Error};
use openssl::{
    ecdsa::EcdsaSig,
    pkey::{PKey, Private},
    sha::sha256,
    x509::X509,
};
use std::{fs, path::Path, sync::Arc};
use vesta_platform::CryptoProvider;
use zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct SignerId {
    pub ci: [u8; 20],
    pub v3: bool,
}

enum SigningKey {
    Pem(PKey<Private>),
    Token(TokenKey),
}

pub(crate) struct CardSigner {
    pub variant: SigningChain,
    ci: [u8; 20],
    pub euicc: X509,
    pub issuers: CardIssuers,
    pub root: X509,
    key: SigningKey,
}

impl CryptoProvider for SigningKey {
    type Error = vesta_card::Sw;
    fn sign(&self, input: &[u8]) -> der::Result<[u8; 64]> {
        let digest = sha256(input);
        let signature = match self {
            SigningKey::Token(key) => key.sign(&digest),
            SigningKey::Pem(key) => {
                let key = crypto(key.ec_key())?;
                let sig = crypto(EcdsaSig::sign(&digest, &key))?;
                Ok([
                    crypto(sig.r().to_vec_padded(32))?,
                    crypto(sig.s().to_vec_padded(32))?,
                ]
                .concat())
            }
        }?;
        signature.try_into().map_err(|_| vesta_card::Sw(0x6581))
    }
}

impl CardSigner {
    fn load(dir: &Path, eid: &[u8; 16], token: Option<TokenKey>) -> Result<Self, Error> {
        let cert =
            |name: &str| -> Result<X509, Error> { Ok(X509::from_der(&fs::read(dir.join(name))?)?) };
        let euicc = cert("euicc.der")?;
        let root = cert("ci.der")?;
        let (variant, issuers) = CardIssuers::load(dir, &euicc, cert("eum.der")?, &root, eid)?;
        let ci = root
            .subject_key_id()
            .ok_or("missing signing CI key identifier")?
            .as_slice()
            .try_into()?;
        let key = match token {
            Some(key) => SigningKey::Token(key),
            None => {
                let key = PKey::private_key_from_pem(&Zeroizing::new(fs::read(
                    dir.join("euicc-key.pem"),
                )?))?;
                if !key.public_eq(euicc.public_key()?.as_ref()) {
                    return Err("eUICC key mismatch".into());
                }
                SigningKey::Pem(key)
            }
        };
        let signer = Self {
            ci,
            variant,
            euicc,
            issuers,
            root,
            key,
        };
        if matches!(signer.key, SigningKey::Token(_)) {
            let mut challenge = [0; 32];
            openssl::rand::rand_bytes(&mut challenge)?;
            let proof = signer
                .key
                .sign(&challenge)
                .map_err(|_| "token identity signing failed")?;
            verify(&signer.euicc, &challenge, &proof).map_err(|_| "eUICC token key mismatch")?;
        }
        Ok(signer)
    }

    pub fn id(&self) -> SignerId {
        SignerId {
            ci: self.ci,
            v3: self.variant != SigningChain::O,
        }
    }

    pub fn sign(&self, input: &[u8]) -> der::Result<Vec<u8>> {
        Ok(der::wrap(0x5f37, &self.key.sign(input)?))
    }
}

pub(crate) struct CardSigners {
    primary: Arc<CardSigner>,
    additional: Vec<Arc<CardSigner>>,
}

impl CardSigners {
    pub(super) fn load(
        dir: &Path,
        eid: &[u8; 16],
        token: Option<TokenConfig<'_>>,
    ) -> Result<Self, Error> {
        let primary = CardSigner::load(dir, eid, token.map(TokenKey::open).transpose()?)?;
        let mut signers = Self {
            primary: Arc::new(primary),
            additional: Vec::new(),
        };
        for path in credential_directories(&dir.join("signing"))? {
            let token = match &signers.primary.key {
                SigningKey::Pem(_) => None,
                SigningKey::Token(key) => {
                    Some(key.additional(fs::read_to_string(path.join("pkcs11-key-id"))?.trim())?)
                }
            };
            let signer = CardSigner::load(&path, eid, token)?;
            for existing in signers.iter().filter(|existing| existing.ci == signer.ci) {
                if existing.id() == signer.id() {
                    return Err("duplicate CI identifier in card signing list".into());
                }
                if !existing
                    .root
                    .public_key()?
                    .public_eq(signer.root.public_key()?.as_ref())
                {
                    return Err("distinct signing CI keys have the same identifier".into());
                }
            }
            signers.additional.push(Arc::new(signer));
        }
        Ok(signers)
    }

    pub fn primary(&self) -> &Arc<CardSigner> {
        &self.primary
    }

    pub fn iter(&self) -> impl Iterator<Item = &Arc<CardSigner>> {
        std::iter::once(&self.primary).chain(&self.additional)
    }

    pub fn get(&self, id: SignerId) -> Option<&Arc<CardSigner>> {
        self.iter().find(|signer| signer.id() == id)
    }

    pub fn select(&self, legacy: Option<&[u8]>, v3: Option<&[u8]>) -> Option<&Arc<CardSigner>> {
        let (ci, v3) = match (
            legacy.filter(|id| !id.is_empty()),
            v3.filter(|id| !id.is_empty()),
        ) {
            (Some(ci), None) => (ci, false),
            (None, Some(ci)) if vesta_card::RSP_V3 => (ci, true),
            _ => return None,
        };
        self.get(SignerId {
            ci: ci.try_into().ok()?,
            v3,
        })
    }
}
