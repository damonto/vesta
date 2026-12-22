//! Symmetric key material and its initialization flag occupy one private byte array.
//! Its lifetime governs both reset/deselect clearing and transaction rollback.
use super::{
    util, ArrayKind, Error, ExceptionClass, Execution, HeapArray, HeapObject, Lifetime, MethodType,
    Result, Value,
};
use util::UtilError;

const DES: u8 = 10;
const AES: u8 = 20;
const HMAC: u8 = 23;

fn supported_size(class: u8, bits: usize) -> bool {
    if class == HMAC {
        return (8..=32760).contains(&bits) && bits.is_multiple_of(8);
    }
    matches!(
        (class, bits),
        (DES, 64 | 128 | 192) | (AES, 128 | 192 | 256)
    )
}

pub(super) fn validate(obj: &HeapObject, arrays: &[HeapArray]) -> Result<()> {
    let array = obj
        .private_bytes()
        .and_then(|id| arrays.get(id))
        .ok_or(Error::Encoding)?;
    let class = obj.class.ok_or(Error::Encoding)? as u8;
    let (used, material) = key_parts(class, &array.bytes).ok_or(Error::Encoding)?;
    if array.kind != ArrayKind::Byte
        || array.read_only
        || array.global
        || !supported_size(class, material.len() * 8)
        || material[used..].iter().any(|&byte| byte != 0)
    {
        return Err(Error::Encoding);
    }
    Ok(())
}

// Fixed-size key snapshots retain their one-byte initialization flag.
// HMAC snapshots record the active length separately from the allocated capacity.
pub(super) fn key_parts(class: u8, bytes: &[u8]) -> Option<(usize, &[u8])> {
    if class == HMAC {
        let (length, material) = bytes.split_first_chunk::<2>()?;
        let used = usize::from(u16::from_be_bytes(*length));
        return (used <= material.len()).then_some((used, material));
    }
    let (&flag, material) = bytes.split_first()?;
    match flag {
        0 => Some((0, material)),
        1 => Some((material.len(), material)),
        _ => None,
    }
}

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Method {
    Build,
    BuildByAlgorithm,
    MemoryType,
    Clear,
    Size,
    Type,
    Initialized,
    Set,
    SetVariable,
    Get,
}

impl Method {
    pub(super) fn interface(class: u8, token: u8) -> Result<Self> {
        Ok(match token {
            0 => Self::Clear,
            1 => Self::Size,
            2 => Self::Type,
            3 => Self::Initialized,
            4 if class == HMAC => Self::SetVariable,
            4 if class == AES => Self::Set,
            5 if class == DES => Self::Set,
            5 if matches!(class, AES | HMAC) => Self::Get,
            4 if class == DES => Self::Get,
            _ => return Err(Error::Unsupported),
        })
    }

    pub(super) fn args(self) -> &'static [MethodType] {
        use MethodType::{Buffer, Short};
        match self {
            Self::Build => &[Short, Short, Short],
            Self::BuildByAlgorithm => &[Short, Short, Short, Short],
            Self::SetVariable => &[Buffer, Short, Short],
            Self::Set | Self::Get => &[Buffer, Short],
            _ => &[],
        }
    }

    pub(super) fn builds(self) -> bool {
        matches!(self, Self::Build | Self::BuildByAlgorithm)
    }

    pub(super) fn result(self, owner: u16) -> Option<MethodType> {
        Some(match self {
            Self::Clear | Self::Set | Self::SetVariable => return None,
            Self::Build | Self::BuildByAlgorithm => MethodType::Interface(owner),
            _ => MethodType::Short,
        })
    }

    pub(super) fn invoke(
        self,
        owner: u16,
        cx: &mut Execution<'_>,
        args: &[Value],
    ) -> core::result::Result<Option<Value>, UtilError> {
        use Value::Short;
        if self.builds() {
            let (class, lifetime, bits, encrypted) = match *args {
                [Short(kind), Short(bits), Short(enc)] => {
                    let class = match kind {
                        1..=3 => DES,
                        13..=15 => AES,
                        19..=21 => HMAC,
                        _ => 0,
                    };
                    let lifetime = match kind {
                        1 | 13 | 19 => Some(Lifetime::Reset),
                        2 | 14 | 20 => Some(Lifetime::Deselect),
                        3 | 15 | 21 => Some(Lifetime::Persistent),
                        _ => None,
                    };
                    (class, lifetime, bits, enc)
                }
                [Short(alg), Short(memory), Short(bits), Short(enc)] => {
                    let class = match alg {
                        1 => DES,
                        2 => AES,
                        9 => HMAC,
                        _ => 0,
                    };
                    (
                        class,
                        u8::try_from(memory).ok().and_then(Lifetime::from_tag),
                        bits,
                        enc,
                    )
                }
                _ => return Err(UtilError::InvalidArguments),
            };
            let Some(lifetime) =
                lifetime.filter(|_| supported_size(class, bits as usize) && encrypted == 0)
            else {
                cx.raise_with_reason(ExceptionClass::Crypto, 3);
                return Ok(None);
            };
            let len = bits / 8 + if class == HMAC { 2 } else { 1 };
            return Ok(cx.new_byte_object((owner & 0xff00) | u16::from(class), len, lifetime));
        }
        let [Value::Object(object), tail @ ..] = args else {
            return Err(UtilError::InvalidArguments);
        };
        let obj = cx.objects.get(*object).ok_or(UtilError::InvalidArguments)?;
        let [pkg, class] = obj.class.ok_or(UtilError::InvalidArguments)?.to_be_bytes();
        let [expected_pkg, declared] = owner.to_be_bytes();
        if pkg != expected_pkg
            || !matches!(class, AES | DES | HMAC)
            || !(declared == class || matches!(declared, 0 | 4))
        {
            return Err(UtilError::InvalidArguments);
        }
        let id = obj.private_bytes().ok_or(UtilError::InvalidArguments)?;
        let key = cx.arrays.get(id).ok_or(UtilError::InvalidArguments)?;
        let (used, material) = key_parts(class, &key.bytes).ok_or(UtilError::InvalidArguments)?;
        let capacity = material.len() as i16;
        let header = (key.bytes.len() - material.len()) as i16;
        let full_range = 0..key.bytes.len();
        let key_ref = Value::Array(id, ArrayKind::Byte);
        match (self, tail) {
            (Self::Size, []) => Ok(Some(Short(capacity * 8))),
            (Self::MemoryType, []) => Ok(Some(Short(key.lifetime as i16))),
            (Self::Type, []) => {
                let base = match class {
                    DES => 1,
                    AES => 13,
                    HMAC => 19,
                    _ => return Err(UtilError::InvalidArguments),
                };
                Ok(Some(Short(
                    base + match key.lifetime {
                        Lifetime::Reset => 0,
                        Lifetime::Deselect => 1,
                        Lifetime::Persistent => 2,
                    },
                )))
            }
            (Self::Initialized, []) => Ok(Some(Short(i16::from(used != 0)))),
            (Self::Clear, []) => {
                cx.arrays[id].bytes.fill(0);
                if matches!(class, HMAC | AES) {
                    super::signature::invalidate_key(cx.objects, *object);
                }
                cx.record_mutation(util::mutation(key_ref, full_range, false));
                Ok(None)
            }
            (Self::Set | Self::SetVariable, [source, Short(offset), length @ ..]) => {
                let len = match length {
                    [] => capacity,
                    [Short(n)] if (1..=capacity).contains(n) => *n,
                    [Short(_)] => {
                        cx.raise_with_reason(ExceptionClass::Crypto, 1);
                        return Ok(None);
                    }
                    _ => return Err(UtilError::InvalidArguments),
                };
                util::copy(
                    (*source, *offset),
                    (key_ref, header),
                    len,
                    cx.buffer,
                    cx.arrays,
                )?;
                let bytes = &mut cx.arrays[id].bytes;
                if class == HMAC {
                    bytes[..2].copy_from_slice(&len.to_be_bytes());
                    bytes[2 + len as usize..].fill(0);
                } else {
                    bytes[0] = 1;
                }
                if matches!(class, HMAC | AES) {
                    super::signature::invalidate_key(cx.objects, *object);
                }
                cx.record_mutation(util::mutation(key_ref, full_range, false));
                Ok(None)
            }
            (Self::Get, [target, Short(offset)]) => {
                if used == 0 {
                    cx.raise_with_reason(ExceptionClass::Crypto, 2);
                    return Ok(None);
                }
                let written = util::copy(
                    (key_ref, header),
                    (*target, *offset),
                    used as i16,
                    cx.buffer,
                    cx.arrays,
                )?;
                cx.record_mutation(util::mutation(*target, written, false));
                Ok(Some(Short(i8::try_from(used).map_or(-1, i16::from))))
            }
            _ => Err(UtilError::InvalidArguments),
        }
    }
}
