//! GlobalPlatform Appendix C.2, C.3 and C.6. UICC Configuration §6 reserves
//! key identifier 01 in versions 73 and 75 for DAP and decryption respectively.
use super::{Error, KeyComponent, KeyObject, Result, SecurityDomain};
use alloc::vec::Vec;
use zeroize::Zeroizing;

/// GP Appendix C.2 hashes the Load File Data Block value, excluding its tag and length.
pub fn load_hash_matches(digest: &[u8], cap: &[u8]) -> bool {
    use sha2::{Digest, Sha256, Sha384, Sha512};
    match digest.len() {
        20 => digest == &sha1::Sha1::digest(cap)[..],
        32 => digest == &Sha256::digest(cap)[..],
        48 => digest == &Sha384::digest(cap)[..],
        64 => digest == &Sha512::digest(cap)[..],
        _ => false,
    }
}

/// Public verification components from a single SAIP key object.
pub enum DapPublicKey<'a> {
    Rsa {
        modulus: &'a [u8],
        exponent: &'a [u8],
    },
    Ec {
        point: &'a [u8],
        parameter: u8,
    },
}

enum LoadKey<'a> {
    Tdes(&'a [u8; 16]),
    Aes128(&'a [u8; 16]),
    Aes192(&'a [u8; 24]),
    Aes256(&'a [u8; 32]),
}

impl<'a> SecurityDomain<'a> {
    pub(super) fn security_key(&self, version: u8) -> Result<KeyObject<'a>> {
        let mut keys = self.keys;
        let mut selected = None;
        while !keys.is_empty() {
            let key = KeyObject::read(&mut keys)?;
            if (key.version, key.id) != (version, 1) {
                continue;
            }
            if !matches!(key.access, [0] | [1]) || selected.is_some() {
                return Err(Error::Conflict);
            }
            selected = Some(key);
        }
        selected.ok_or(Error::Unsupported)
    }

    /// Resolve a named-curve EC or RSA verification key in the DAP slot.
    /// Symmetric DAP keys are verified by the card core.
    pub fn dap_public_key(&self) -> Result<Option<DapPublicKey<'a>>> {
        Self::public_key(self.security_key(0x73)?.components)
    }

    pub(super) fn public_key(mut components: &'a [u8]) -> Result<Option<DapPublicKey<'a>>> {
        let mut modulus = None;
        let mut exponent = None;
        let mut point = None;
        let mut parameter = None;
        while !components.is_empty() {
            let component = KeyComponent::read(&mut components)?;
            let destination = match component.kind {
                0x80 | 0x88 => return Ok(None),
                0xa0 => &mut exponent,
                0xa1 => &mut modulus,
                0xb0 => &mut point,
                0xf0 => &mut parameter,
                _ => return Err(Error::Unsupported),
            };
            if destination.replace(component.value).is_some() {
                return Err(Error::Encoding);
            }
        }
        match (modulus, exponent, point, parameter) {
            (Some(modulus), Some(exponent), None, None) => {
                Ok(Some(DapPublicKey::Rsa { modulus, exponent }))
            }
            (None, None, Some(point), Some([parameter])) => Ok(Some(DapPublicKey::Ec {
                point,
                parameter: *parameter,
            })),
            _ => Err(Error::Encoding),
        }
    }

    fn load_key(&self, version: u8, digest_len: usize) -> Result<LoadKey<'a>> {
        let component = KeyComponent::single(self.security_key(version)?.components)?;
        let bytes = component.value;
        // Table C-3 binds the LFDBH algorithm to the key strength.
        Ok(match (component.kind, bytes.len(), digest_len) {
            (0x80, 16, 20 | 32 | 48 | 64) => {
                LoadKey::Tdes(bytes.try_into().map_err(|_| Error::Encoding)?)
            }
            (0x88, 16, 32 | 48 | 64) => {
                LoadKey::Aes128(bytes.try_into().map_err(|_| Error::Encoding)?)
            }
            (0x88, 24, 48 | 64) => LoadKey::Aes192(bytes.try_into().map_err(|_| Error::Encoding)?),
            (0x88, 32, 64) => LoadKey::Aes256(bytes.try_into().map_err(|_| Error::Encoding)?),
            _ => return Err(Error::Unsupported),
        })
    }

    /// Authenticate the INSTALL digest on behalf of this DAP verification domain.
    pub fn verify_load_dap(&self, hash: &[u8], signature: &[u8]) -> Result<()> {
        use crate::parameter_dap::verify_cmac;
        let valid = match self.load_key(0x73, hash.len())? {
            LoadKey::Tdes(key) => crate::jcvm::signature::verify_retail_mac(key, hash, signature),
            LoadKey::Aes128(key) if signature.len() == 16 => {
                verify_cmac::<cmac::Cmac<aes::Aes128>>(key, hash, signature)
            }
            LoadKey::Aes192(key) if signature.len() == 16 => {
                verify_cmac::<cmac::Cmac<aes::Aes192>>(key, hash, signature)
            }
            LoadKey::Aes256(key) if signature.len() == 16 => {
                verify_cmac::<cmac::Cmac<aes::Aes256>>(key, hash, signature)
            }
            _ => false,
        };
        valid.then_some(()).ok_or(Error::Encoding)
    }

    /// Recover the clear CAP for the caller's LFDBH check before registry publication.
    pub fn decrypt_load_file(
        &self,
        iv: Option<&[u8]>,
        ciphertext: &[u8],
        digest_len: usize,
    ) -> Result<Zeroizing<Vec<u8>>> {
        // TS 102 226 §10.1 requires an explicit ICV when using AES.
        let (des, key, iv): (_, &[u8], _) = match self.load_key(0x75, digest_len)? {
            LoadKey::Tdes(key) => (true, key, iv.unwrap_or(&[0; 8])),
            LoadKey::Aes128(key) => (false, key, iv.ok_or(Error::Encoding)?),
            LoadKey::Aes192(key) => (false, key, iv.ok_or(Error::Encoding)?),
            LoadKey::Aes256(key) => (false, key, iv.ok_or(Error::Encoding)?),
        };
        let mut data = Zeroizing::new(ciphertext.to_vec());
        let len = crate::jcvm::cipher::decrypt_load_blocks(des, key, iv, &mut data)
            .ok_or(Error::Encoding)?;
        data.truncate(len);
        Ok(data)
    }
}
