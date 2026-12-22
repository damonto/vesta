//! Java Card Classic directed durations, stored as signed microseconds.
use super::{util, ArrayKind, Error, ExceptionClass, Execution, Lifetime, MethodType, Value};
use util::UtilError;

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Method {
    New,
    NewAmount,
    Memory,
    Negative,
    Abs,
    Neg,
    Reset,
    Compare,
    CompareAmount,
    Minus,
    MinusAmount,
    Plus,
    PlusAmount,
    Set,
    Bytes,
    Length,
}

impl Method {
    pub(super) fn resolve(op: u8, kind: u8, token: u8) -> Result<Self, Error> {
        Ok(match (op, kind, token) {
            (0x8d, 6, 0) => Self::New,
            (0x8d, 6, 1) => Self::NewAmount,
            (0x8b, 3, 1..=14) => [
                Self::Memory,
                Self::Negative,
                Self::Abs,
                Self::Neg,
                Self::Reset,
                Self::Compare,
                Self::CompareAmount,
                Self::Minus,
                Self::MinusAmount,
                Self::Plus,
                Self::PlusAmount,
                Self::Set,
                Self::Bytes,
                Self::Length,
            ][usize::from(token - 1)],
            _ => return Err(Error::Unsupported),
        })
    }
    pub(super) fn factory(self) -> bool {
        matches!(self, Self::New | Self::NewAmount)
    }
    pub(super) fn arguments(
        self,
        owner: u16,
    ) -> impl DoubleEndedIterator<Item = MethodType> + ExactSizeIterator {
        use MethodType::{Buffer, Helper, Short};
        let mut args = [Short; 5];
        if !self.factory() {
            args[0] = Helper(owner);
        }
        let count = match self {
            Self::NewAmount | Self::PlusAmount | Self::MinusAmount | Self::CompareAmount => 3,
            Self::Plus | Self::Minus | Self::Compare => {
                args[1] = Helper(owner);
                2
            }
            Self::Set | Self::Bytes => {
                args[1] = Buffer;
                5
            }
            Self::Length => 2,
            _ => 1,
        };
        args.into_iter().take(count)
    }
    pub(super) fn result(self, owner: u16) -> MethodType {
        if matches!(
            self,
            Self::Memory
                | Self::Negative
                | Self::Compare
                | Self::CompareAmount
                | Self::Bytes
                | Self::Length
        ) {
            MethodType::Short
        } else {
            MethodType::Helper(owner)
        }
    }

    pub(super) fn invoke(
        self,
        owner: u16,
        cx: &mut Execution<'_>,
        args: &[Value],
    ) -> Result<Option<Value>, UtilError> {
        use Value::Short;
        let (first, args) = args.split_first().ok_or(UtilError::InvalidArguments)?;
        // All overloads taking a unit pass it as the final short argument.
        let scale: i64 = match args.last() {
            None | Some(Value::Object(_) | Value::Null) | Some(Short(2)) => 1,
            Some(Short(3)) => 1000,
            Some(Short(4)) => 1_000_000,
            Some(Short(5)) => 60_000_000,
            Some(Short(6)) => 3_600_000_000,
            Some(Short(7)) => 86_400_000_000,
            _ => {
                cx.raise_with_reason(ExceptionClass::DateTime, 2);
                return Ok(None);
            }
        };
        let receiver = if self.factory() {
            let Short(memory) = *first else {
                return Err(UtilError::InvalidArguments);
            };
            let Some(lifetime) = u8::try_from(memory).ok().and_then(Lifetime::from_tag) else {
                cx.raise_with_reason(ExceptionClass::System, 1);
                return Ok(None);
            };
            let Some(value) = cx.new_byte_object(owner, 8, lifetime) else {
                return Ok(None);
            };
            value
        } else {
            *first
        };
        let id = storage(owner, cx, receiver)?;
        let value = |id: usize| -> Result<i64, UtilError> {
            Ok(i64::from_be_bytes(
                cx.arrays[id]
                    .bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| UtilError::InvalidArguments)?,
            ))
        };
        let current = value(id)?;
        let other = match args {
            [Short(n), Short(_)] => i64::from(*n) * scale,
            [other @ (Value::Object(_) | Value::Null)] => value(storage(owner, cx, *other)?)?,
            _ => 0,
        };
        let next = match self {
            Self::Memory => return Ok(Some(Short(cx.arrays[id].lifetime as i16))),
            Self::Negative => return Ok(Some(Short(i16::from(current < 0)))),
            Self::Compare | Self::CompareAmount => {
                return Ok(Some(Short(current.cmp(&other) as i16)));
            }
            Self::Abs => current.checked_abs(),
            Self::Neg => current.checked_neg(),
            Self::Reset | Self::New => Some(0),
            Self::NewAmount => Some(other),
            Self::Plus | Self::PlusAmount => current.checked_add(other),
            Self::Minus | Self::MinusAmount => current.checked_sub(other),
            Self::Set => {
                let [source, Short(off), Short(len), _] = *args else {
                    return Err(UtilError::InvalidArguments);
                };
                let bytes = util::read(source, cx.buffer, cx.arrays)?;
                let bytes = &bytes[util::range(off, len, bytes.len())?];
                let mut signed = if bytes.first().is_some_and(|b| b & 0x80 != 0) {
                    -1i64
                } else {
                    0
                };
                for byte in bytes {
                    signed = signed
                        .checked_mul(256)
                        .and_then(|v| v.checked_add(i64::from(*byte)))
                        .ok_or(UtilError::Raised(ExceptionClass::Arithmetic))?;
                }
                signed.checked_mul(scale)
            }
            Self::Length | Self::Bytes => {
                let converted = current / scale;
                let bits = if converted < 0 { !converted } else { converted };
                let width = (65 - bits.leading_zeros()).div_ceil(8) as usize;
                if self == Self::Length {
                    return Ok(Some(Short(width as i16)));
                }
                let [dst, Short(off), Short(len), _] = *args else {
                    return Err(UtilError::InvalidArguments);
                };
                let out = util::write(dst, cx.buffer, cx.arrays)?;
                let range = util::range(off, len, out.len())?;
                if range.len() < width {
                    return Err(UtilError::Raised(ExceptionClass::IndexBounds));
                }
                let end = range.end;
                out[range.clone()].fill(if converted < 0 { 0xff } else { 0 });
                out[end - width..end].copy_from_slice(&converted.to_be_bytes()[8 - width..]);
                cx.record_mutation(util::mutation(dst, range, false));
                return Ok(Some(Short(end as i16)));
            }
        }
        .ok_or(UtilError::Raised(ExceptionClass::Arithmetic))?;
        cx.arrays[id].bytes.copy_from_slice(&next.to_be_bytes());
        cx.record_mutation(util::mutation(
            Value::Array(id, ArrayKind::Byte),
            0..8,
            false,
        ));
        Ok(Some(receiver))
    }
}

fn storage(owner: u16, cx: &Execution<'_>, object: Value) -> Result<usize, UtilError> {
    match object {
        Value::Null => Err(UtilError::Raised(ExceptionClass::NullPointer)),
        Value::Object(index) => cx
            .objects
            .get(index)
            .filter(|o| o.class == Some(owner))
            .and_then(|o| o.private_bytes())
            .ok_or(UtilError::InvalidArguments),
        _ => Err(UtilError::InvalidArguments),
    }
}

pub(super) fn uptime(owner: u16, cx: &mut Execution<'_>, output: Value) -> Result<(), UtilError> {
    let id = storage(owner, cx, output)?;
    if let Some(clock) = cx.environment.clock {
        cx.arrays[id]
            .bytes
            .copy_from_slice(&clock.elapsed().to_be_bytes());
        cx.record_mutation(util::mutation(
            Value::Array(id, ArrayKind::Byte),
            0..8,
            false,
        ));
    } else {
        cx.raise_with_reason(ExceptionClass::System, 5);
    }
    Ok(())
}
