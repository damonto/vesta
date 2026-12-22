//! Java Card 3.1 monotonic counters store 1–8 unsigned big-endian bytes.
use super::{util, ArrayKind, Error, ExceptionClass, Execution, Lifetime, MethodType, Value};
use util::UtilError;

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Method {
    Instance,
    Memory,
    Size,
    Set,
    Get,
    Increment,
    CompareBytes,
    CompareObject,
    Maximum,
}

fn significant(bytes: &[u8]) -> &[u8] {
    &bytes[bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len())..]
}

impl Method {
    pub(super) fn resolve(op: u8, kind: u8, token: u8) -> Result<Self, Error> {
        Ok(match (op, kind, token) {
            (0x8d, 6, 0) => Self::Instance,
            (0x8b, 3, 1) => Self::Memory,
            (0x8b, 3, 2) => Self::Size,
            (0x8b, 3, 3) => Self::Set,
            (0x8b, 3, 4) => Self::Get,
            (0x8b, 3, 5) => Self::Increment,
            (0x8b, 3, 6) => Self::CompareBytes,
            (0x8b, 3, 7) => Self::CompareObject,
            (0x8b, 3, 8) => Self::Maximum,
            _ => return Err(Error::Unsupported),
        })
    }
    pub(super) fn arguments(
        self,
        owner: u16,
    ) -> impl ExactSizeIterator<Item = MethodType> + DoubleEndedIterator {
        use MethodType::{Buffer, Helper, Short};
        let mut args = [Helper(owner), Short, Short, Short];
        let count = match self {
            Self::Instance => {
                args[0] = Short;
                2
            }
            Self::Set | Self::CompareBytes => {
                args[1] = Buffer;
                4
            }
            Self::Get => {
                args[1] = Buffer;
                3
            }
            Self::Increment => 2,
            Self::CompareObject => {
                args[1] = Helper(owner);
                2
            }
            _ => 1,
        };
        args.into_iter().take(count)
    }
    pub(super) fn result(self, owner: u16) -> MethodType {
        if self == Self::Instance {
            MethodType::Helper(owner)
        } else {
            MethodType::Short
        }
    }
    pub(super) fn invoke(
        self,
        owner: u16,
        cx: &mut Execution<'_>,
        args: &[Value],
    ) -> Result<Option<Value>, UtilError> {
        use Value::Short;
        if let (Self::Instance, [Short(size), Short(memory)]) = (self, args) {
            let lifetime = u8::try_from(*memory).ok().and_then(Lifetime::from_tag);
            let Some(lifetime) = lifetime.filter(|_| (1..=8).contains(size)) else {
                cx.raise_with_reason(ExceptionClass::System, 1);
                return Ok(None);
            };
            return Ok(cx.new_byte_object(owner, *size, lifetime));
        }
        let storage = |v: Value| -> Result<usize, UtilError> {
            match v {
                Value::Null => Err(UtilError::Raised(ExceptionClass::NullPointer)),
                Value::Object(id) => cx
                    .objects
                    .get(id)
                    .filter(|obj| obj.class == Some(owner))
                    .and_then(|obj| obj.private_bytes())
                    .ok_or(UtilError::InvalidArguments),
                _ => Err(UtilError::InvalidArguments),
            }
        };
        let (receiver, args) = args.split_first().ok_or(UtilError::InvalidArguments)?;
        let id = storage(*receiver)?;
        let array = &cx.arrays[id];
        let length = array.bytes.len();
        let backing = Value::Array(id, ArrayKind::Byte);
        let invalid = UtilError::Raised(ExceptionClass::Arithmetic);
        let result = match (self, args) {
            (Self::Memory, []) => array.lifetime as i16,
            (Self::Size, []) => length as i16,
            (Self::Maximum, []) => i16::from(array.bytes.iter().all(|&b| b == 255)),
            (Self::Get, [out, Short(off)]) => {
                let range = util::copy(
                    (backing, 0),
                    (*out, *off),
                    length as i16,
                    cx.buffer,
                    cx.arrays,
                )?;
                let end = range.end;
                cx.record_mutation(util::mutation(*out, range, false));
                end as i16
            }
            (Self::Increment, [Short(amount)]) => {
                if *amount <= 0 {
                    return Err(invalid);
                }
                let mut bytes = [0; 8];
                bytes[8 - length..].copy_from_slice(&array.bytes);
                let next = u64::from_be_bytes(bytes)
                    .checked_add(*amount as u64)
                    .ok_or(UtilError::Raised(ExceptionClass::Arithmetic))?
                    .to_be_bytes();
                if next[..8 - length].iter().any(|&b| b != 0) {
                    return Err(invalid);
                }
                cx.arrays[id].bytes.copy_from_slice(&next[8 - length..]);
                cx.record_mutation(util::mutation(backing, 0..length, true));
                *amount
            }
            (Self::CompareObject, [other]) => {
                compare(&array.bytes, &cx.arrays[storage(*other)?].bytes)
            }
            (Self::Set | Self::CompareBytes, [input, Short(off), Short(len)]) => {
                let bytes = util::read(*input, cx.buffer, cx.arrays)?;
                let range = util::range(*off, *len, bytes.len())?;
                let end = range.end;
                let value = &bytes[range];
                let order = compare(&array.bytes, value);
                if self == Self::CompareBytes {
                    order
                } else {
                    let pad = length
                        .checked_sub(value.len())
                        .ok_or(UtilError::Raised(ExceptionClass::ArrayBounds))?;
                    if order >= 0 {
                        return Err(invalid);
                    }
                    let mut next = [0; 8];
                    next[pad..length].copy_from_slice(value);
                    cx.arrays[id].bytes.copy_from_slice(&next[..length]);
                    cx.record_mutation(util::mutation(backing, 0..length, true));
                    end as i16
                }
            }
            _ => return Err(UtilError::InvalidArguments),
        };
        Ok(Some(Short(result)))
    }
}
fn compare(a: &[u8], b: &[u8]) -> i16 {
    let (a, b) = (significant(a), significant(b));
    a.len().cmp(&b.len()).then_with(|| a.cmp(b)) as i16
}
