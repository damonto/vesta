//! TLS 1.2 PSK key exchange (RFC 4279), SHA-256 PRF and record protection.
use super::{mac, wire, Result, INVALID, MAX_PLAIN};
use aes::cipher::{block_padding::NoPadding, BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use aes_gcm::{
    aead::{Aead, Payload},
    Aes128Gcm, KeyInit,
};
use sha2::Sha256;
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub(super) enum Suite {
    Gcm = 0x00a8,
    Cbc = 0x00ae,
}

fn prf<const N: usize>(secret: &[u8], label: &[u8], seed: &[u8]) -> Zeroizing<[u8; N]> {
    let mut block = Zeroizing::new(mac(secret, &[label, seed]));
    let mut output = Zeroizing::new([0; N]);
    for part in output.chunks_mut(32) {
        let bytes = Zeroizing::new(mac(secret, &[&*block, label, seed]));
        part.copy_from_slice(&bytes[..part.len()]);
        *block = mac(secret, &[&*block]);
    }
    output
}

pub(super) struct Hello {
    pub(super) random: [u8; 32],
    pub(super) suite: Suite,
    pub(super) extended_master_secret: bool,
    pub(super) encrypt_then_mac: bool,
    pub(super) received_hint: bool,
}

impl Hello {
    pub(super) fn keys(
        &self,
        psk: &[u8],
        random: &[u8; 32],
        transcript: &Sha256,
    ) -> Result<(Zeroizing<[u8; 48]>, Keys, Keys)> {
        use sha2::Digest;
        let length = u16::try_from(psk.len()).map_err(|_| INVALID)?.to_be_bytes();
        let mut premaster = Zeroizing::new(vec![0; 4 + psk.len() * 2]);
        premaster[..2].copy_from_slice(&length);
        premaster[2 + psk.len()..4 + psk.len()].copy_from_slice(&length);
        premaster[4 + psk.len()..].copy_from_slice(psk);
        let master = if self.extended_master_secret {
            prf::<48>(
                &premaster,
                b"extended master secret",
                &transcript.clone().finalize(),
            )
        } else {
            prf::<48>(
                &premaster,
                b"master secret",
                &[&random[..], &self.random].concat(),
            )
        };
        let block = prf::<96>(
            &*master,
            b"key expansion",
            &[&self.random[..], random].concat(),
        );
        let keys = |side: usize| match self.suite {
            Suite::Gcm => {
                let mut key = Zeroizing::new([0; 16]);
                key.copy_from_slice(&block[16 * side..16 * side + 16]);
                let mut salt = [0; 4];
                salt.copy_from_slice(&block[32 + 4 * side..36 + 4 * side]);
                Keys::Gcm { key, salt }
            }
            Suite::Cbc => {
                let mut key = Zeroizing::new([0; 16]);
                key.copy_from_slice(&block[64 + 16 * side..80 + 16 * side]);
                let mut auth = Zeroizing::new([0; 32]);
                auth.copy_from_slice(&block[32 * side..32 * side + 32]);
                Keys::Cbc {
                    key,
                    auth,
                    etm: self.encrypt_then_mac,
                }
            }
        };
        Ok((master, keys(0), keys(1)))
    }
}

pub(super) fn finished(master: &[u8; 48], label: &[u8], hash: &[u8]) -> [u8; 12] {
    *prf(master, label, hash)
}

pub(super) enum Keys {
    Gcm {
        key: Zeroizing<[u8; 16]>,
        salt: [u8; 4],
    },
    Cbc {
        key: Zeroizing<[u8; 16]>,
        auth: Zeroizing<[u8; 32]>,
        etm: bool,
    },
}

fn aad(seq: u64, kind: u8, len: usize) -> Result<[u8; 13]> {
    let mut bytes = [0; 13];
    bytes[..8].copy_from_slice(&seq.to_be_bytes());
    bytes[8..].copy_from_slice(&wire::header(kind, len)?);
    Ok(bytes)
}

fn nonce(salt: &[u8; 4], explicit: &[u8]) -> [u8; 12] {
    let mut nonce = [0; 12];
    nonce[..4].copy_from_slice(salt);
    nonce[4..].copy_from_slice(explicit);
    nonce
}

impl Keys {
    pub(super) fn seal(&self, seq: u64, kind: u8, data: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Gcm { key, salt } => {
                let explicit = seq.to_be_bytes();
                let mut out = explicit.to_vec();
                out.extend(
                    Aes128Gcm::new((&**key).into())
                        .encrypt(
                            &nonce(salt, &explicit).into(),
                            Payload {
                                msg: data,
                                aad: &aad(seq, kind, data.len())?,
                            },
                        )
                        .map_err(|_| INVALID)?,
                );
                Ok(out)
            }
            Self::Cbc { key, auth, etm } => {
                let mut iv = [0u8; 16];
                getrandom::fill(&mut iv).map_err(|_| INVALID)?;
                let mut out = iv.to_vec();
                out.extend_from_slice(data);
                if !etm {
                    out.extend(mac(&**auth, &[&aad(seq, kind, data.len())?, data]));
                }
                let padding = 16 - out.len() % 16;
                out.resize(out.len() + padding, (padding - 1) as u8);
                let body = &mut out[16..];
                let len = body.len();
                cbc::Encryptor::<aes::Aes128>::new((&**key).into(), (&iv).into())
                    .encrypt_padded::<NoPadding>(body, len)
                    .map_err(|_| INVALID)?;
                if *etm {
                    out.extend(mac(&**auth, &[&aad(seq, kind, out.len())?, &out]));
                }
                Ok(out)
            }
        }
    }

    pub(super) fn open(&self, seq: u64, kind: u8, data: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Gcm { key, salt } => {
                let len = data.len().checked_sub(24).ok_or(INVALID)?;
                Aes128Gcm::new((&**key).into())
                    .decrypt(
                        &nonce(salt, &data[..8]).into(),
                        Payload {
                            msg: &data[8..],
                            aad: &aad(seq, kind, len)?,
                        },
                    )
                    .map_err(|_| INVALID)
            }
            Self::Cbc { key, auth, etm } => {
                let ciphertext = if *etm {
                    let (body, tag) = data
                        .split_at_checked(data.len().checked_sub(32).ok_or(INVALID)?)
                        .ok_or(INVALID)?;
                    let expected = mac(&**auth, &[&aad(seq, kind, body.len())?, body]);
                    if !bool::from(tag.ct_eq(&expected)) {
                        return Err(INVALID);
                    }
                    body
                } else {
                    data
                };
                let (iv, body) = ciphertext.split_first_chunk::<16>().ok_or(INVALID)?;
                if body.is_empty() || !body.len().is_multiple_of(16) {
                    return Err(INVALID);
                }
                let mut plain = Zeroizing::new(body.to_vec());
                cbc::Decryptor::<aes::Aes128>::new((&**key).into(), iv.into())
                    .decrypt_padded::<NoPadding>(&mut plain)
                    .map_err(|_| INVALID)?;
                let last = *plain.last().ok_or(INVALID)?;
                let padding = usize::from(last) + 1;
                let mut valid_pad = Choice::from((padding <= plain.len()) as u8);
                for (offset, value) in plain.iter().rev().take(256).enumerate() {
                    valid_pad &= Choice::from((offset >= padding) as u8) | value.ct_eq(&last);
                }
                if !etm {
                    let mut valid_mac = Choice::from(0);
                    for pad in 1..=plain.len().saturating_sub(32).min(256) {
                        let len = plain.len() - 32 - pad;
                        let expected = mac(&**auth, &[&aad(seq, kind, len)?, &plain[..len]]);
                        valid_mac |= (pad as u16).ct_eq(&(padding as u16))
                            & plain[len..len + 32].ct_eq(&expected);
                    }
                    valid_pad &= valid_mac;
                }
                if !bool::from(valid_pad) {
                    return Err(INVALID);
                }
                let len = plain.len() - padding - if *etm { 0 } else { 32 };
                if len > MAX_PLAIN {
                    return Err(INVALID);
                }
                Ok(plain[..len].to_vec())
            }
        }
    }
}
