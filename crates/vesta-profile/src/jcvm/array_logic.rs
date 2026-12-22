//! Java Card ArrayLogic operates on component offsets, including for repacked writes.
use super::{util, ArrayKind, ExceptionClass, HeapArray, MethodType, Value};
use core::ops::Range;

#[derive(Clone, Copy)]
pub(super) enum Method {
    Copy { atomic: bool },
    Fill { atomic: bool },
    Compare,
    Find,
}

#[derive(Clone, Copy)]
pub(super) enum Failure {
    ReadOnly,
    Bounds,
    Null,
    IllegalValue,
    Mismatched,
}

impl Failure {
    pub(super) fn exception(self) -> (ExceptionClass, u16) {
        match self {
            Self::Bounds => (ExceptionClass::ArrayBounds, 0),
            Self::ReadOnly => (ExceptionClass::Security, 0),
            Self::Null => (ExceptionClass::NullPointer, 0),
            Self::IllegalValue => (ExceptionClass::Util, 1),
            Self::Mismatched => (ExceptionClass::Util, 2),
        }
    }
}

struct Array<'a> {
    bytes: &'a [u8],
    width: usize,
}

impl<'a> Array<'a> {
    fn resolve(value: Value, buffer: &'a [u8], arrays: &'a [HeapArray]) -> Result<Self, Failure> {
        match value {
            Value::Buffer => Ok(Self {
                bytes: buffer,
                width: 1,
            }),
            Value::Array(id, kind @ (ArrayKind::Byte | ArrayKind::Short | ArrayKind::Int)) => {
                let a = arrays.get(id).ok_or(Failure::IllegalValue)?;
                Ok(Self {
                    bytes: &a.bytes,
                    width: kind.width(),
                })
            }
            Value::Null => Err(Failure::Null),
            _ => Err(Failure::IllegalValue),
        }
    }

    fn components(&self, range: Range<usize>) -> impl Iterator<Item = i32> + '_ {
        self.bytes[range]
            .chunks_exact(self.width)
            .map(|component| match component {
                [a, b, c, d] => i32::from_be_bytes([*a, *b, *c, *d]),
                [high, low] => i32::from(i16::from_be_bytes([*high, *low])),
                [byte] => i32::from(*byte as i8),
                _ => unreachable!("invalid primitive array width"),
            })
    }

    fn range(&self, offset: i16, components: usize) -> Result<Range<usize>, Failure> {
        let start = usize::try_from(offset).map_err(|_| Failure::Bounds)?;
        let end = start + components;
        if end > self.bytes.len() / self.width {
            return Err(Failure::Bounds);
        }
        Ok(start * self.width..end * self.width)
    }
}

impl Method {
    pub(super) fn arguments(self) -> &'static [MethodType] {
        use MethodType::{Buffer, Object, Short};
        match self {
            Self::Copy { .. } | Self::Fill { .. } => &[Object, Short, Short, Object, Short],
            Self::Compare => &[Object, Short, Object, Short, Short],
            Self::Find => &[Object, Short, Buffer, Short],
        }
    }

    pub(super) fn invoke(
        self,
        args: &[Value],
        buffer: &mut [u8],
        arrays: &mut [HeapArray],
    ) -> Result<(i16, Option<util::Mutation>), Failure> {
        use Value::Short;
        let (target, range, width, atomic) = match (self, args) {
            (Self::Find, [array, Short(off), value, Short(vo)]) => {
                let a = Array::resolve(*array, buffer, arrays)?;
                let v = Array::resolve(*value, buffer, arrays)?;
                let needle = &v.bytes[v.range(*vo, a.width)?];
                let start = a.range(*off, 0)?.start;
                let index = a.bytes[start..]
                    .chunks_exact(a.width)
                    .position(|s| s == needle);
                return Ok((index.map_or(-1, |i| *off + i as i16), None));
            }
            (Self::Compare, [src, Short(so), dst, Short(doff), Short(len)]) => {
                let a = Array::resolve(*src, buffer, arrays)?;
                let b = Array::resolve(*dst, buffer, arrays)?;
                if a.width != b.width {
                    return Err(Failure::Mismatched);
                }
                let count = usize::try_from(*len).map_err(|_| Failure::Bounds)?;
                let left = a.components(a.range(*so, count)?);
                let right = b.components(b.range(*doff, count)?);
                let cmp = left.cmp(right);
                return Ok((cmp as i16, None));
            }
            (Self::Fill { atomic }, [dst, Short(off), Short(len), value, Short(vo)]) => {
                let a = Array::resolve(*dst, buffer, arrays)?;
                let v = Array::resolve(*value, buffer, arrays)?;
                if a.width != v.width {
                    return Err(Failure::Mismatched);
                }
                let width = a.width;
                let range = a.range(*off, usize::try_from(*len).map_err(|_| Failure::Bounds)?)?;
                let mut component = [0; 4];
                component[..width].copy_from_slice(&v.bytes[v.range(*vo, 1)?]);
                let out = destination(*dst, buffer, arrays)?;
                for chunk in out[range.clone()].chunks_exact_mut(width) {
                    chunk.copy_from_slice(&component[..width]);
                }
                (*dst, range, width, atomic)
            }
            (Self::Copy { atomic }, [src, Short(so), Short(len), dst, Short(doff)]) => {
                let a = Array::resolve(*src, buffer, arrays)?;
                let b = Array::resolve(*dst, buffer, arrays)?;
                let width = b.width;
                let src_range =
                    a.range(*so, usize::try_from(*len).map_err(|_| Failure::Bounds)?)?;
                if !src_range.len().is_multiple_of(width) {
                    return Err(Failure::IllegalValue);
                }
                let range = b.range(*doff, src_range.len() / width)?;
                util::copy_ranges((*src, src_range), (*dst, range.clone()), buffer, arrays)
                    .map_err(|err| match err {
                        util::UtilError::Raised(ExceptionClass::Security) => Failure::ReadOnly,
                        _ => Failure::IllegalValue,
                    })?;
                (*dst, range, width, atomic)
            }
            _ => return Err(Failure::IllegalValue),
        };
        Ok((
            (range.end / width) as i16,
            util::mutation(target, range, !atomic),
        ))
    }
}

fn destination<'a>(
    value: Value,
    buffer: &'a mut [u8],
    arrays: &'a mut [HeapArray],
) -> Result<&'a mut [u8], Failure> {
    match value {
        Value::Buffer => Ok(buffer),
        Value::Array(id, _) => arrays
            .get_mut(id)
            .ok_or(Failure::IllegalValue)?
            .writable()
            .map_err(|_| Failure::ReadOnly),
        _ => Err(Failure::IllegalValue),
    }
}
