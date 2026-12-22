//! AES-128 BPP security protocol, SGP.22 section 2.6.4.
use crate::der::{end, next, wrap, Result};
use crate::download::{InstallResult, Reason};
use crate::identity::{crypto, verify};
use openssl::{
    bn::BigNumContext,
    derive::Deriver,
    ec::{EcKey, EcPoint},
    pkey::{PKey, Private},
    sha::Sha256,
    sign::Signer,
    symm::{Cipher, Crypter, Mode},
    x509::X509,
};
use vesta_card::Sw;
use zeroize::{Zeroize, Zeroizing};
pub struct Bsp {
    enc: [u8; 16],
    mac: [u8; 16],
    chain: [u8; 16],
    counter: u64,
}
impl Drop for Bsp {
    fn drop(&mut self) {
        self.enc.zeroize();
        self.mac.zeroize();
        self.chain.zeroize();
    }
}

pub(crate) struct ControlRefTemplate<'a> {
    key_type: &'a [u8],
    key_len: &'a [u8],
    host: &'a [u8],
}

impl<'a> ControlRefTemplate<'a> {
    pub(crate) fn parse(mut fields: &'a [u8]) -> Result<Self> {
        let crt = Self {
            key_type: next(&mut fields, 0x80)?.value,
            key_len: next(&mut fields, 0x81)?.value,
            host: next(&mut fields, 0x84)?.value,
        };
        end(fields)?;
        Ok(crt)
    }

    pub(crate) fn aes128_host(&self) -> Option<&'a [u8]> {
        (self.key_type == [0x88] && self.key_len == [16] && (1..=16).contains(&self.host.len()))
            .then_some(self.host)
    }
}

impl Bsp {
    pub fn start(
        input: &[u8],
        transaction: &[u8],
        key: &EcKey<Private>,
        otpk: &[u8],
        pb: &X509,
        eid: &[u8; 16],
    ) -> InstallResult<Self> {
        let mut fields = input;
        let op = next(&mut fields, 0x82)?.value;
        let tx = next(&mut fields, 0x80)?.value;
        let crt = ControlRefTemplate::parse(next(&mut fields, 0xa6)?.value)?;
        let point = next(&mut fields, 0x5f49)?.value;
        let len = input.len() - fields.len();
        let signature = next(&mut fields, 0x5f37)?.value;
        end(fields)?;
        verify(
            pb,
            &[&input[..len], &wrap(0x5f49, otpk)].concat(),
            signature,
        )
        .map_err(|_| Reason::Signature)?;
        if op != [1] {
            return Err(Reason::Operation);
        }
        if tx != transaction {
            return Err(Reason::Transaction);
        }
        let host = crt.aes128_host().ok_or(Reason::Crt)?;
        Ok(Self::derive(key, point, host, eid)?)
    }

    pub(crate) fn derive(
        key: &EcKey<Private>,
        point: &[u8],
        host: &[u8],
        eid: &[u8; 16],
    ) -> Result<Self> {
        let mut ctx = crypto(BigNumContext::new())?;
        let point = crypto(EcPoint::from_bytes(key.group(), point, &mut ctx))?;
        let peer = crypto(EcKey::from_public_key(key.group(), &point))?;
        crypto(peer.check_key())?;
        let local = crypto(PKey::from_ec_key(key.clone()))?;
        let peer = crypto(PKey::from_ec_key(peer))?;
        let mut derive = crypto(Deriver::new(&local))?;
        crypto(derive.set_peer(&peer))?;
        let secret = Zeroizing::new(crypto(derive.derive_to_vec())?);
        let shared = [&[0x88, 16, host.len() as u8][..], host, &[16], eid].concat();
        let kdf = |count: u32| {
            let mut hash = Sha256::new();
            hash.update(&secret);
            hash.update(&count.to_be_bytes());
            hash.update(&shared);
            Zeroizing::new(hash.finish())
        };
        let first = kdf(1);
        let second = kdf(2);
        Ok(Self {
            chain: first[..16].try_into().unwrap(),
            enc: first[16..].try_into().unwrap(),
            mac: second[..16].try_into().unwrap(),
            counter: 1,
        })
    }
    pub fn open(&mut self, raw: &[u8], expected: u16) -> Result<Zeroizing<Vec<u8>>> {
        let mut input = raw;
        let field = next(&mut input, expected)?;
        end(input)?;
        let n = field.value.len().checked_sub(8).ok_or(Sw::DATA)?;
        let (data, received) = field.value.split_at(n);
        let key = crypto(PKey::cmac(&Cipher::aes_128_cbc(), &self.mac))?;
        let mut signer = crypto(Signer::new_without_digest(&key))?;
        crypto(signer.update(&self.chain))?;
        crypto(signer.update(&raw[..raw.len() - 8]))?;
        let mac = crypto(signer.sign_to_vec())?;
        if !openssl::memcmp::eq(received, &mac[..8]) {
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
        let iv = crypt(
            Cipher::aes_128_ecb(),
            Mode::Encrypt,
            &self.enc,
            None,
            &(count as u128).to_be_bytes(),
        )?;
        let mut plain = Zeroizing::new(crypt(
            Cipher::aes_128_cbc(),
            Mode::Decrypt,
            &self.enc,
            Some(&iv),
            data,
        )?);
        let padding = plain.iter().rposition(|x| *x != 0).ok_or(Sw::DATA)?;
        if plain[padding] != 0x80 || plain.len() - padding > 16 {
            return Err(Sw::DATA);
        }
        plain.truncate(padding);
        Ok(plain)
    }
    pub fn replace(&mut self, raw: &[u8]) -> Result<()> {
        let mut s = raw;
        let mut body = next(&mut s, 0xbf26)?.value;
        end(s)?;
        let mut key = |tag| -> Result<[u8; 16]> {
            next(&mut body, tag)?.value.try_into().map_err(|_| Sw::DATA)
        };
        let replacement = Self {
            chain: key(0x80)?,
            enc: key(0x81)?,
            mac: key(0x82)?,
            counter: 1,
        };
        end(body)?;
        *self = replacement;
        Ok(())
    }
}
pub(crate) fn crypt(
    cipher: Cipher,
    mode: Mode,
    key: &[u8],
    iv: Option<&[u8]>,
    input: &[u8],
) -> Result<Vec<u8>> {
    let mut c = crypto(Crypter::new(cipher, mode, key, iv))?;
    c.pad(false);
    let mut out = vec![0; input.len() + cipher.block_size()];
    let n = crypto(c.update(input, &mut out))?;
    let m = crypto(c.finalize(&mut out[n..]))?;
    out.truncate(n + m);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replace_validates_all_fields_before_publishing_keys() {
        let mut state = Bsp {
            chain: [1; 16],
            enc: [2; 16],
            mac: [3; 16],
            counter: 7,
        };
        let keys = [
            wrap(0x80, &[4; 16]),
            wrap(0x81, &[5; 16]),
            wrap(0x82, &[6; 16]),
        ]
        .concat();
        for invalid in [&keys[..36], &[keys.as_slice(), &[0]].concat()] {
            assert_eq!(state.replace(&wrap(0xbf26, invalid)), Err(Sw::DATA));
            assert_eq!(
                (state.chain, state.enc, state.mac, state.counter),
                ([1; 16], [2; 16], [3; 16], 7)
            );
        }
        state.replace(&wrap(0xbf26, &keys)).unwrap();
        assert_eq!(
            (state.chain, state.enc, state.mac, state.counter),
            ([4; 16], [5; 16], [6; 16], 1)
        );
    }
}
