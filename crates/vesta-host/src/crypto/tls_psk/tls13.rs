//! RFC 8446 external-PSK binder, key schedule and TLSInnerPlaintext.
use super::{mac, wire, Result, INVALID, MAX_PLAIN};
use aes_gcm::{
    aead::{Aead, Payload},
    Aes128Gcm, KeyInit,
};
use ccm::consts::{U12, U16};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const HASH_LEN: usize = 32;
type Secret = Zeroizing<[u8; HASH_LEN]>;
type Aes128Ccm = ccm::Ccm<aes::Aes128, U16, U12>;

#[derive(Clone, Copy)]
pub(super) enum Suite {
    Gcm,
    Ccm,
}

fn extract(salt: Option<&[u8]>, input: &[u8]) -> Secret {
    Zeroizing::new(Hkdf::<Sha256>::extract(salt, input).0.into())
}

fn label<const N: usize>(secret: &[u8], name: &[u8], context: &[u8]) -> Result<Zeroizing<[u8; N]>> {
    let mut info = u16::try_from(N)
        .map_err(|_| INVALID)?
        .to_be_bytes()
        .to_vec();
    info.push(u8::try_from(6 + name.len()).map_err(|_| INVALID)?);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(name);
    info.push(u8::try_from(context.len()).map_err(|_| INVALID)?);
    info.extend_from_slice(context);
    let mut output = Zeroizing::new([0; N]);
    Hkdf::<Sha256>::from_prk(secret)
        .map_err(|_| INVALID)?
        .expand(&info, output.as_mut_slice())
        .map_err(|_| INVALID)?;
    Ok(output)
}

fn finished(secret: &[u8], hash: &[u8]) -> Result<[u8; HASH_LEN]> {
    let key = label::<HASH_LEN>(secret, b"finished", &[])?;
    Ok(mac(&*key, &[hash]))
}

pub(super) fn binder(psk: &[u8], truncated_hello: &[u8]) -> Result<[u8; HASH_LEN]> {
    let early = extract(None, psk);
    let key = label::<HASH_LEN>(&*early, b"ext binder", &Sha256::digest([]))?;
    finished(&*key, &Sha256::digest(truncated_hello))
}

pub(super) struct Handshake {
    suite: Suite,
    master: Secret,
}

impl Handshake {
    pub(super) fn new(
        suite: Suite,
        psk: &[u8],
        shared: &[u8],
        hash: &[u8],
    ) -> Result<(Self, Keys, Keys)> {
        let empty = Sha256::digest([]);
        let early = extract(None, psk);
        let salt = label::<HASH_LEN>(&*early, b"derived", &empty)?;
        let handshake = extract(Some(&*salt), shared);
        let client = Keys::new(suite, label(&*handshake, b"c hs traffic", hash)?)?;
        let server = Keys::new(suite, label(&*handshake, b"s hs traffic", hash)?)?;
        let salt = label::<HASH_LEN>(&*handshake, b"derived", &empty)?;
        let master = extract(Some(&*salt), &[0; HASH_LEN]);
        Ok((Self { suite, master }, client, server))
    }

    pub(super) fn application_keys(&self, hash: &[u8]) -> Result<(Keys, Keys)> {
        Ok((
            Keys::new(self.suite, label(&*self.master, b"c ap traffic", hash)?)?,
            Keys::new(self.suite, label(&*self.master, b"s ap traffic", hash)?)?,
        ))
    }
}

pub(super) struct Keys {
    suite: Suite,
    secret: Secret,
    key: Zeroizing<[u8; 16]>,
    iv: Zeroizing<[u8; 12]>,
}

impl Keys {
    fn new(suite: Suite, secret: Secret) -> Result<Self> {
        let key = label(&*secret, b"key", &[])?;
        let iv = label(&*secret, b"iv", &[])?;
        Ok(Self {
            suite,
            secret,
            key,
            iv,
        })
    }

    pub(super) fn finished(&self, hash: &[u8]) -> Result<[u8; HASH_LEN]> {
        finished(&*self.secret, hash)
    }

    pub(super) fn update(&self) -> Result<Self> {
        Self::new(self.suite, label(&*self.secret, b"traffic upd", &[])?)
    }

    fn nonce(&self, sequence: u64) -> [u8; 12] {
        let mut nonce = *self.iv;
        for (byte, counter) in nonce[4..].iter_mut().zip(sequence.to_be_bytes()) {
            *byte ^= counter;
        }
        nonce
    }

    pub(super) fn seal(&self, sequence: u64, kind: u8, data: &[u8]) -> Result<Vec<u8>> {
        let mut plain = Zeroizing::new(data.to_vec());
        plain.push(kind);
        let nonce = self.nonce(sequence).into();
        let header = wire::header(23, plain.len() + 16)?;
        let payload = Payload {
            msg: &plain,
            aad: &header,
        };
        match self.suite {
            Suite::Gcm => Aes128Gcm::new((&*self.key).into()).encrypt(&nonce, payload),
            Suite::Ccm => Aes128Ccm::new((&*self.key).into()).encrypt(&nonce, payload),
        }
        .map_err(|_| INVALID)
    }

    pub(super) fn open(&self, sequence: u64, data: &[u8]) -> Result<(u8, Vec<u8>)> {
        let nonce = self.nonce(sequence).into();
        let header = wire::header(23, data.len())?;
        let payload = Payload {
            msg: data,
            aad: &header,
        };
        let mut plain = match self.suite {
            Suite::Gcm => Aes128Gcm::new((&*self.key).into()).decrypt(&nonce, payload),
            Suite::Ccm => Aes128Ccm::new((&*self.key).into()).decrypt(&nonce, payload),
        }
        .map_err(|_| INVALID)?;
        if plain.len() > MAX_PLAIN + 1 {
            return Err(INVALID);
        }
        let index = plain.iter().rposition(|&byte| byte != 0).ok_or(INVALID)?;
        let kind = plain[index];
        plain.truncate(index);
        Ok((kind, plain))
    }
}
