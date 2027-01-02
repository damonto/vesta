//! AES-128 BPP security protocol, SGP.22 section 2.6.4.
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use alloc::vec::Vec;
use cmac::{Cmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use vesta_card::{
    der::{end, next},
    Result, Sw,
};
use vesta_rsp::download::SecureChannel;
use zeroize::Zeroizing;

/// A resident AES-128 key for [`Bsp`]. Implementations may own a hardware slot.
pub trait AesKey: Sized {
    /// Import a new key without overwriting any live key.
    fn import(key: &[u8; 16]) -> Result<Self>;
    /// Compute a single CMAC over the concatenated parts.
    fn cmac(&self, parts: &[&[u8]]) -> Result<[u8; 16]>;
    fn encrypt_block(&self, block: &mut [u8; 16]) -> Result<()>;
    /// Decrypt complete blocks in place without removing padding.
    fn decrypt_cbc(&self, iv: &[u8; 16], data: &mut [u8]) -> Result<()>;
}

/// The default BSP key, cleared from memory on drop.
pub struct SoftwareKey(Zeroizing<[u8; 16]>);

impl SoftwareKey {
    pub fn new(key: [u8; 16]) -> Self {
        Self(Zeroizing::new(key))
    }
}

impl AesKey for SoftwareKey {
    fn import(key: &[u8; 16]) -> Result<Self> {
        Ok(Self::new(*key))
    }

    fn cmac(&self, parts: &[&[u8]]) -> Result<[u8; 16]> {
        let mut mac = Cmac::<aes::Aes128>::new((&*self.0).into());
        for part in parts {
            mac.update(part);
        }
        Ok(mac.finalize().into_bytes().into())
    }

    fn encrypt_block(&self, block: &mut [u8; 16]) -> Result<()> {
        aes::Aes128::new((&*self.0).into()).encrypt_block(block.into());
        Ok(())
    }

    fn decrypt_cbc(&self, iv: &[u8; 16], data: &mut [u8]) -> Result<()> {
        crate::scp03::cbc(self.0.as_slice(), false, iv, data)
    }
}

/// Bound Profile Package secure channel with separate encryption and MAC keys.
pub struct Bsp<K = SoftwareKey> {
    enc: K,
    mac: K,
    chain: Zeroizing<[u8; 16]>,
    counter: u64,
}

impl<K: AesKey> Bsp<K> {
    /// Start a channel with resident encryption and MAC keys.
    pub fn new(enc: K, mac: K, chain: [u8; 16]) -> Self {
        Self {
            enc,
            mac,
            chain: Zeroizing::new(chain),
            counter: 1,
        }
    }

    /// Derive the session keys from the shared secret and import them into the provider.
    pub fn derive(secret: &[u8], host: &[u8], eid: &[u8; 16]) -> Result<Self> {
        let size = u8::try_from(host.len()).map_err(|_| Sw::DATA)?;
        let kdf = |count: u32| {
            let hash = Sha256::new()
                .chain_update(secret)
                .chain_update(count.to_be_bytes())
                .chain_update([0x88, 16, size])
                .chain_update(host)
                .chain_update([16])
                .chain_update(eid);
            Zeroizing::new(<[u8; 32]>::from(hash.finalize()))
        };
        let first = kdf(1);
        let second = kdf(2);
        Ok(Self::new(
            K::import(first[16..].try_into().unwrap())?,
            K::import(second[..16].try_into().unwrap())?,
            first[..16].try_into().unwrap(),
        ))
    }
}

impl<K: AesKey> SecureChannel for Bsp<K> {
    fn open(&mut self, raw: &[u8], expected: u16) -> Result<Zeroizing<Vec<u8>>> {
        let mut input = raw;
        let field = next(&mut input, expected)?;
        end(input)?;
        let n = field.value.len().checked_sub(8).ok_or(Sw::DATA)?;
        let (data, received) = field.value.split_at(n);
        let mac = self
            .mac
            .cmac(&[self.chain.as_slice(), &raw[..raw.len() - 8]])?;
        if !bool::from(received.ct_eq(&mac[..8])) {
            return Err(Sw(0x6982));
        }
        self.chain.copy_from_slice(&mac);
        let count = self.counter;
        self.counter = self.counter.checked_add(1).ok_or(Sw::DATA)?;
        if expected == 0x88 {
            return Ok(Zeroizing::new(data.to_vec()));
        }
        if data.is_empty() || data.len() % 16 != 0 {
            return Err(Sw::DATA);
        }
        let mut iv = u128::from(count).to_be_bytes();
        self.enc.encrypt_block(&mut iv)?;
        let mut plain = Zeroizing::new(data.to_vec());
        self.enc.decrypt_cbc(&iv, &mut plain)?;
        let padding = plain.iter().rposition(|x| *x != 0).ok_or(Sw::DATA)?;
        if plain[padding] != 0x80 || plain.len() - padding > 16 {
            return Err(Sw::DATA);
        }
        plain.truncate(padding);
        Ok(plain)
    }

    fn replace(&mut self, raw: &[u8]) -> Result<()> {
        let mut s = raw;
        let mut body = next(&mut s, 0xbf26)?.value;
        end(s)?;

        let chain = next(&mut body, 0x80)?
            .value
            .try_into()
            .map_err(|_| Sw::DATA)?;
        let enc = next(&mut body, 0x81)?
            .value
            .try_into()
            .map_err(|_| Sw::DATA)?;
        let mac = next(&mut body, 0x82)?
            .value
            .try_into()
            .map_err(|_| Sw::DATA)?;
        end(body)?;
        *self = Self::new(K::import(enc)?, K::import(mac)?, chain);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vesta_card::der::wrap;

    #[test]
    fn replace_validates_all_fields_before_publishing_keys() {
        let mut state = Bsp::new(
            SoftwareKey::new([2; 16]),
            SoftwareKey::new([3; 16]),
            [1; 16],
        );
        state.counter = 7;
        let keys = [
            wrap(0x80, &[4; 16]),
            wrap(0x81, &[5; 16]),
            wrap(0x82, &[6; 16]),
        ]
        .concat();
        for invalid in [&keys[..36], &[keys.as_slice(), &[0]].concat()] {
            assert_eq!(state.replace(&wrap(0xbf26, invalid)), Err(Sw::DATA));
            assert_eq!(
                (*state.chain, *state.enc.0, *state.mac.0, state.counter),
                ([1; 16], [2; 16], [3; 16], 7)
            );
        }
        state.replace(&wrap(0xbf26, &keys)).unwrap();
        assert_eq!(
            (*state.chain, *state.enc.0, *state.mac.0, state.counter),
            ([4; 16], [5; 16], [6; 16], 1)
        );
    }
}
