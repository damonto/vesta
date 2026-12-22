//! Fixed-size TRANSACT DATA containers (ETSI TS 102 484 §§10.1.3 and 10.2.3).
use crate::{ApduTransport, Command, Result, Sw};
use alloc::vec::Vec;
use vesta_profile::ber_file::{object_size, ObjectError};

#[derive(Default)]
pub(super) enum Transaction {
    #[default]
    Idle,
    Receiving {
        remaining: u8,
        blob: Vec<u8>,
    },
    Reply {
        blob: Vec<u8>,
        next: usize,
        last: Option<usize>,
    },
}

impl Transaction {
    pub(super) fn receive(&mut self, c: &Command<'_>, size: usize) -> Result<Option<Vec<u8>>> {
        let (0x80, block) = crate::wire::single(c.data)? else {
            return Err(Sw::DATA);
        };
        if size != block.len() {
            return Err(Sw::LENGTH);
        }
        let mut bytes = match self {
            Self::Receiving { remaining, blob } if *remaining == c.p2 => core::mem::take(blob),
            Self::Idle => Vec::new(),
            Self::Reply { blob, next, .. } if *next == blob.len() => Vec::new(),
            _ => return Err(Sw::CONDITIONS),
        };
        bytes.extend(block);
        *self = Self::Idle;
        if bytes.first() != Some(&0x81) {
            return Err(Sw::DATA);
        }
        // P2 advertises the remaining *fixed-width* containers, including final padding.
        let padded = bytes.len() + usize::from(c.p2) * size;
        match object_size(&bytes, 1) {
            Ok(end) if end.div_ceil(size) * size == padded => {
                if c.p2 == 0 {
                    if bytes[end..].iter().any(|b| *b != 0) {
                        return Err(Sw::DATA);
                    }
                    bytes.truncate(end);
                    return Ok(Some(bytes));
                }
            }
            Err(ObjectError::Length) if c.p2 != 0 => (),
            _ => return Err(Sw::DATA),
        }
        *self = Self::Receiving {
            remaining: c.p2 - 1,
            blob: bytes,
        };
        Ok(None)
    }

    pub(super) fn read(
        &mut self,
        c: &Command<'_>,
        transport: ApduTransport,
        size: usize,
        sw: u16,
    ) -> Result<(Vec<u8>, u16)> {
        let Self::Reply { blob, next, last } = self else {
            return Err(Sw::CONDITIONS);
        };
        let start = if c.p1 & 1 == 1 {
            last.ok_or(Sw::CONDITIONS)?
        } else {
            *next
        };
        if start >= blob.len() {
            return Err(Sw::CONDITIONS);
        }
        let end = (start + size).min(blob.len());
        let mut value = blob[start..end].to_vec();
        value.resize(size, 0);
        let data = crate::wire::tlv(0x80, &value);
        let le = c.le.ok_or(Sw::LENGTH)?;
        if le < data.len() || transport == ApduTransport::T0 && le != data.len() {
            return Err(Sw::correct_length(data.len()));
        }
        *last = Some(start);
        *next = end;
        Ok((data, sw | u16::from(end < blob.len())))
    }
}
