//! ETSI TS 102 226 §8.2.1.3.2.2.3 and §8.2.1.3.2.5.3, TCA §8.6.3.
use crate::{Error, Result};
use aes::cipher::{consts::U8, BlockCipherEncrypt, KeyInit};
use alloc::vec::Vec;
use cmac::Mac;
use subtle::ConstantTimeEq;

#[derive(Clone, Copy)]
pub(crate) enum Policy<'a> {
    ProfilePackage,
    Online(Option<Key<'a>>),
}

#[derive(Clone, Copy)]
pub(crate) enum Key<'a> {
    Aes { bytes: &'a [u8], mac_len: usize },
    TripleDes(&'a [u8]),
}

impl Policy<'_> {
    pub(crate) fn verify(self, fields: &[&[u8]], signature: &[u8]) -> Result<()> {
        let key = match self {
            Self::ProfilePackage => return Ok(()),
            Self::Online(None) if signature.is_empty() => return Ok(()),
            Self::Online(None) => return Err(Error::Unsupported),
            Self::Online(Some(key)) => key,
        };
        let mut input = Vec::new();
        for field in fields {
            input.push(u8::try_from(field.len()).map_err(|_| Error::Encoding)?);
            input.extend_from_slice(field);
        }
        let valid = match key {
            Key::Aes { bytes, mac_len } if signature.len() == mac_len => match bytes.len() {
                16 => verify_cmac::<cmac::Cmac<aes::Aes128>>(bytes, &input, signature),
                24 => verify_cmac::<cmac::Cmac<aes::Aes192>>(bytes, &input, signature),
                32 => verify_cmac::<cmac::Cmac<aes::Aes256>>(bytes, &input, signature),
                _ => false,
            },
            Key::TripleDes(bytes) if signature.len() == 8 => {
                input.push(0x80);
                input.resize(input.len().next_multiple_of(8), 0);
                match bytes.len() {
                    16 => verify_des::<des::TdesEde2>(bytes, &input, signature),
                    24 => verify_des::<des::TdesEde3>(bytes, &input, signature),
                    _ => false,
                }
            }
            _ => false,
        };
        valid.then_some(()).ok_or(Error::Encoding)
    }
}

pub(crate) fn verify_cmac<M: Mac + KeyInit>(key: &[u8], input: &[u8], signature: &[u8]) -> bool {
    let Ok(mut mac) = <M as KeyInit>::new_from_slice(key) else {
        return false;
    };
    mac.update(input);
    mac.verify_truncated_left(signature).is_ok()
}

fn verify_des<C: BlockCipherEncrypt<BlockSize = U8> + KeyInit>(
    key: &[u8],
    padded: &[u8],
    signature: &[u8],
) -> bool {
    let Ok(cipher) = C::new_from_slice(key) else {
        return false;
    };
    let mut block = aes::cipher::Block::<C>::default();
    for message in padded.as_chunks::<8>().0 {
        for (byte, add) in block.iter_mut().zip(message) {
            *byte ^= add;
        }
        cipher.encrypt_block(&mut block);
    }
    block.as_slice().ct_eq(signature).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parameter_macs_bind_length_fields_and_enforce_the_configured_tag_width() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let aid = [0xf0, 0x11, 0x22, 0x33, 0x44];
        let toolkit: &[&[u8]] = &[&aid, &[0]];
        let mf: &[&[u8]] = &[&aid, &[], &[0]];
        // Independent CMAC and CBC known answers. The toolkit input ends on a DES block.
        for (width, toolkit_tag, mf_tag) in [
            (16, 0xabbfc4912ce15fc6u64, 0x7c19b0842fcab9ffu64),
            (24, 0x0d85228ae9fe1205, 0x87cacdb67126680c),
            (32, 0xe5c0c67be1a4caa9, 0x9792ea4bc1d528aa),
        ] {
            for mac_len in [4, 8] {
                let policy = Policy::Online(Some(Key::Aes {
                    bytes: &key[..width],
                    mac_len,
                }));
                let tk = toolkit_tag.to_be_bytes();
                let fs = mf_tag.to_be_bytes();
                assert!(policy.verify(toolkit, &tk[..mac_len]).is_ok());
                assert!(policy.verify(mf, &fs[..mac_len]).is_ok());
                assert!(policy.verify(mf, &tk[..mac_len]).is_err());
                assert!(policy.verify(toolkit, &tk[..mac_len - 1]).is_err());
                assert!(policy.verify(mf, &[]).is_err());
            }
        }
        for (width, toolkit_tag, mf_tag) in [
            (16, 0x2d8a4780f731524fu64, 0x4f456643070f34eau64),
            (24, 0x01ea7995c9fdb49c, 0x838db776d76b2137),
        ] {
            let policy = Policy::Online(Some(Key::TripleDes(&key[..width])));
            assert!(policy.verify(toolkit, &toolkit_tag.to_be_bytes()).is_ok());
            assert!(policy.verify(mf, &mf_tag.to_be_bytes()).is_ok());
            assert!(policy.verify(mf, &toolkit_tag.to_be_bytes()).is_err());
            assert!(policy.verify(mf, &mf_tag.to_be_bytes()[..4]).is_err());
        }
    }
}
