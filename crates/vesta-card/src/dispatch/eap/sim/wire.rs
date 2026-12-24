//! RFC 4186 packets, authenticated attributes and encrypted counter responses.
use super::{MethodError, MethodResult, INVALID};
use crate::CardBackend;
use aes::cipher::{
    block_padding::NoPadding, BlockModeDecrypt, BlockModeEncrypt, KeyInit, KeyIvInit,
};
use alloc::{vec, vec::Vec};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use zeroize::Zeroizing;

pub(super) struct Attributes<'a>(Vec<&'a [u8]>);
impl<'a> Attributes<'a> {
    pub(super) fn parse(mut tail: &'a [u8], allowed: &[u8]) -> MethodResult<Self> {
        let mut attrs = Self(Vec::new());
        while !tail.is_empty() {
            let &[tag, len, ..] = tail else {
                return Err(INVALID);
            };
            if len == 0 {
                return Err(INVALID);
            }
            let (field, rest) = tail.split_at_checked(usize::from(len) * 4).ok_or(INVALID)?;
            tail = rest;
            if allowed.contains(&tag) {
                if attrs.get(tag).is_some() {
                    return Err(INVALID);
                }
                attrs.0.push(field);
            } else if tag < 128 || matches!(tag, 129 | 130 | 132 | 133 | 135) {
                return Err(INVALID);
            }
        }
        Ok(attrs)
    }

    pub(super) fn decrypt(&self, key: &[u8]) -> MethodResult<Zeroizing<Vec<u8>>> {
        let iv = self.required(129)?;
        let data = self.required(130)?;
        if iv.len() != 20 || data.len() <= 4 {
            return Err(INVALID);
        }
        let mut plain = Zeroizing::new(data[4..].to_vec());
        cbc::Decryptor::<aes::Aes128>::new_from_slices(key, &iv[4..])
            .map_err(|_| INVALID)?
            .decrypt_padded::<NoPadding>(&mut plain)
            .map_err(|_| INVALID)?;
        Ok(plain)
    }

    pub(super) fn nested(plain: &'a [u8], allowed: &[u8]) -> MethodResult<Self> {
        let attrs = Self::parse(plain, allowed)?;
        if let Some(pad) = attrs.get(6) {
            if pad.len() > 12
                || pad.as_ptr_range().end != plain.as_ptr_range().end
                || pad[2..].iter().any(|&b| b != 0)
            {
                return Err(INVALID);
            }
        }
        Ok(attrs)
    }

    pub(super) fn identity(&self, tag: u8) -> MethodResult<Option<Vec<u8>>> {
        self.get(tag)
            .map(|field| {
                let value = actual(field)?;
                core::str::from_utf8(value).map_err(|_| INVALID)?;
                Ok(value.to_vec())
            })
            .transpose()
    }

    pub(super) fn counter(&self) -> MethodResult<u16> {
        let &[_, _, hi, lo] = self.required(19)? else {
            return Err(INVALID);
        };
        Ok(u16::from_be_bytes([hi, lo]))
    }

    pub(super) fn result_indication(&self, out: &mut Vec<u8>) -> MethodResult<bool> {
        if let Some(field) = self.get(135) {
            if field.len() != 4 {
                return Err(INVALID);
            }
            out.extend([135, 1, 0, 0]);
            return Ok(true);
        }
        Ok(false)
    }

    pub(super) fn get(&self, tag: u8) -> Option<&'a [u8]> {
        self.0.iter().copied().find(|a| a[0] == tag)
    }

    pub(super) fn required(&self, tag: u8) -> MethodResult<&'a [u8]> {
        self.get(tag).ok_or(INVALID)
    }
}

pub(super) fn encrypted_counter(
    key: &[u8],
    counter: u16,
    stale: bool,
    backend: &mut impl CardBackend,
) -> MethodResult<Vec<u8>> {
    let mut iv = [0; 16];
    backend
        .random_bytes(&mut iv)
        .map_err(MethodError::Backend)?;
    let mut block = [0; 16];
    block[..2].copy_from_slice(&[19, 1]);
    block[2..4].copy_from_slice(&counter.to_be_bytes());
    if stale {
        block[4..10].copy_from_slice(&[20, 1, 0, 0, 6, 2]);
    } else {
        block[4..6].copy_from_slice(&[6, 3]);
    }
    cbc::Encryptor::<aes::Aes128>::new_from_slices(key, &iv)
        .map_err(|_| INVALID)?
        .encrypt_padded::<NoPadding>(&mut block, 16)
        .map_err(|_| INVALID)?;
    let mut out = vec![129, 5, 0, 0];
    out.extend(iv);
    out.extend([130, 5, 0, 0]);
    out.extend(block);
    Ok(out)
}

pub(super) fn actual(field: &[u8]) -> MethodResult<&[u8]> {
    let len = usize::from(u16::from_be_bytes([field[2], field[3]]));
    if len == 0 || len.next_multiple_of(4) != field.len() - 4 {
        return Err(INVALID);
    }
    Ok(&field[4..4 + len])
}

pub(super) fn packet(id: u8, kind: &[u8], body: &[u8]) -> Vec<u8> {
    let mut out = vec![2, id];
    out.extend(((4 + kind.len() + body.len()) as u16).to_be_bytes());
    out.extend(kind);
    out.extend(body);
    out
}

pub(super) fn response(id: u8, subtype: u8, body: &[u8]) -> Vec<u8> {
    packet(id, &[18, subtype, 0, 0], body)
}

pub(super) fn verify(key: &[u8], input: &[u8], field: &[u8], extra: &[u8]) -> MethodResult<()> {
    if field.len() != 20 {
        return Err(INVALID);
    }
    let offset = field.as_ptr() as usize - input.as_ptr() as usize + 4;
    let mut mac = Hmac::<Sha1>::new_from_slice(key).map_err(|_| INVALID)?;
    mac.update(&input[..offset]);
    mac.update(&[0; 16]);
    mac.update(&input[offset + 16..]);
    mac.update(extra);
    mac.verify_truncated_left(&field[4..]).map_err(|_| INVALID)
}

pub(super) fn signed_response(
    key: &[u8],
    id: u8,
    subtype: u8,
    attrs: &mut Vec<u8>,
    extra: &[u8],
) -> MethodResult<Vec<u8>> {
    attrs.extend([11, 5, 0, 0]);
    attrs.resize(attrs.len() + 16, 0);
    let mut response = response(id, subtype, attrs);
    let mut mac = Hmac::<Sha1>::new_from_slice(key).map_err(|_| INVALID)?;
    mac.update(&response);
    mac.update(extra);
    let end = response.len();
    response[end - 16..].copy_from_slice(&mac.finalize().into_bytes()[..16]);
    Ok(response)
}
