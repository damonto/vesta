//! GP Appendix C and TCA SAIP §8.6.3. The two operations use dedicated key slots.
use super::{DapPublicKey, Error, KeyComponent, KeyObject, Result, SecurityDomain};
use aes::cipher::KeyInit;
use alloc::vec::Vec;
use cmac::Mac;
use subtle::ConstantTimeEq;

impl<'a> SecurityDomain<'a> {
    fn management_key(&self, version: u8, usage: u8) -> Result<KeyObject<'a>> {
        let key = self.security_key(version)?;
        if key.usage != [usage] {
            return Err(Error::UnsupportedKey);
        }
        Ok(key)
    }

    /// Resolve an RSA or EC Token verification key from the UICC Token slot.
    pub fn management_token_public_key(&self) -> Result<Option<DapPublicKey<'a>>> {
        Self::public_key(self.management_key(0x70, 0x81)?.components)
    }

    /// Verify a symmetric token and return the minimum LFDBH size for LOAD.
    pub fn verify_management_token(&self, message: &[u8], token: &[u8]) -> Result<usize> {
        let (expected, minimum) = management_mac(self.management_key(0x70, 0x81)?, message)?;
        bool::from(expected.as_slice().ct_eq(token))
            .then_some(minimum)
            .ok_or(Error::Encoding)
    }

    pub fn sign_management_receipt(&self, message: &[u8]) -> Result<Vec<u8>> {
        management_mac(self.management_key(0x71, 0x44)?, message).map(|(mac, _)| mac)
    }
}

fn management_mac(key: KeyObject<'_>, message: &[u8]) -> Result<(Vec<u8>, usize)> {
    let component = KeyComponent::single(key.components)?;
    let bytes = component.value;
    match (component.kind, bytes.len()) {
        (0x80, 16) => {
            let key = bytes.try_into().map_err(|_| Error::Encoding)?;
            let tag =
                crate::jcvm::signature::retail_mac_method_2(key, message).ok_or(Error::Encoding)?;
            Ok((tag.to_vec(), 20))
        }
        (0x88, 16) => Ok((mac::<cmac::Cmac<aes::Aes128>>(bytes, message)?, 32)),
        (0x88, 24) => Ok((mac::<cmac::Cmac<aes::Aes192>>(bytes, message)?, 48)),
        (0x88, 32) => Ok((mac::<cmac::Cmac<aes::Aes256>>(bytes, message)?, 64)),
        _ => Err(Error::UnsupportedKey),
    }
}

fn mac<M: Mac + KeyInit>(key: &[u8], message: &[u8]) -> Result<Vec<u8>> {
    let mut mac = <M as KeyInit>::new_from_slice(key).map_err(|_| Error::UnsupportedKey)?;
    mac.update(message);
    Ok(mac.finalize().into_bytes().to_vec())
}
