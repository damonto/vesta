//! Static PrimitiveBERTLV and ConstructedBERTLV byte-array operations.
use super::{header, object, util, Failure, HeapArray, MethodType, Tag, Tlv, UtilError, Value};
use alloc::vec::Vec;

#[derive(Clone, Copy)]
pub(in crate::jcvm) enum Method {
    ValueOffset,
    Encode,
    AppendValue,
    AppendChild,
    Find,
    FindNext,
}

fn tail(bytes: &[u8], offset: i16) -> Result<&[u8], Failure> {
    Ok(&bytes[util::range(offset, 0, bytes.len())?.start..])
}

/// Build the whole result before writing, including when input and output overlap.
pub(super) fn encoded(tag: &[u8], prefix: &[u8], suffix: &[u8]) -> Result<Vec<u8>, Failure> {
    let len = u16::try_from(prefix.len() + suffix.len()).map_err(|_| Failure::Tlv(10))?;
    let [hi, lo] = len.to_be_bytes();
    let length = [0x82, hi, lo];
    let short = [0x81, lo];
    let length = match len {
        0..=127 => &short[1..],
        128..=255 => &short,
        _ => &length,
    };
    if tag.len() + length.len() + usize::from(len) > i16::MAX as usize {
        return Err(Failure::Tlv(10));
    }
    Ok([tag, length, prefix, suffix].concat())
}

fn typed(bytes: &[u8], constructed: bool) -> Result<Tlv<'_>, Failure> {
    let tlv = object(bytes)?;
    if tlv.constructed() != constructed {
        return Err(Failure::Tlv(6));
    }
    Ok(tlv)
}

fn find(
    bytes: &[u8],
    base: i16,
    after: Option<i16>,
    wanted: Option<&[u8]>,
) -> Result<i16, Failure> {
    let tlv = typed(tail(bytes, base)?, true)?;
    let mut children = tlv.value;
    let mut pos = base as usize + tlv.value_offset();
    let mut after = after
        .map(usize::try_from)
        .transpose()
        .map_err(|_| UtilError::Raised(super::ExceptionClass::ArrayBounds))?;
    while !children.is_empty() {
        let (tag, offset, len) = header(children)?;
        if after == Some(pos) {
            after = None;
        } else if after.is_none() && wanted.is_none_or(|value| value == &children[..tag.size]) {
            return i16::try_from(pos).map_err(|_| Failure::Tlv(10));
        }
        let size = offset + len;
        children = &children[size..];
        pos += size;
    }
    if after.is_some() {
        Err(Failure::Tlv(1))
    } else {
        Ok(-1)
    }
}

impl Method {
    pub(in crate::jcvm) fn from_token(class: u8, token: u8) -> Option<Self> {
        Some(match (class, token) {
            (2, 1) => Self::AppendChild,
            (2, 2) => Self::Find,
            (2, 3) => Self::FindNext,
            (4, 1) => Self::ValueOffset,
            (4, 2) => Self::Encode,
            (4, 3) => Self::AppendValue,
            _ => return None,
        })
    }

    pub(super) fn arguments(self) -> &'static [MethodType] {
        use MethodType::{Buffer, Short};
        match self {
            Self::ValueOffset => &[Buffer, Short],
            Self::Encode => &[Buffer, Short, Buffer, Short, Short, Buffer, Short],
            Self::AppendValue => &[Buffer, Short, Buffer, Short, Short],
            Self::AppendChild | Self::Find => &[Buffer, Short, Buffer, Short],
            Self::FindNext => &[Buffer, Short, Short, Buffer, Short],
        }
    }

    pub(super) fn invoke(
        self,
        args: &[Value],
        buffer: &mut [u8],
        arrays: &mut [HeapArray],
    ) -> Result<(i16, Option<util::Mutation>), Failure> {
        use Value::Short;
        let read = |reference| util::read(reference, buffer, arrays);
        let (output, offset, result) = match (self, args) {
            (Self::ValueOffset, [src, Short(off)]) => {
                let tlv = typed(tail(read(*src)?, *off)?, false)?;
                let head = tlv.value_offset();
                return Ok((
                    i16::try_from(*off as usize + head).map_err(|_| Failure::Tlv(10))?,
                    None,
                ));
            }
            (Self::Find | Self::FindNext, [src, Short(off), rest @ ..]) => {
                let (after, tag, toff) = match rest {
                    [tag, Short(toff)] => (None, tag, toff),
                    [Short(pos), tag, Short(toff)] => (Some(*pos), tag, toff),
                    _ => return Err(UtilError::InvalidArguments.into()),
                };
                let tag = if *tag == Value::Null {
                    if *toff < 0 {
                        return Err(UtilError::Raised(super::ExceptionClass::ArrayBounds).into());
                    }
                    None
                } else {
                    let tag = tail(read(*tag)?, *toff)?;
                    Some(&tag[..Tag::parse(tag)?.size])
                };
                return Ok((find(read(*src)?, *off, after, tag)?, None));
            }
            (Self::Encode, [tag, Short(toff), src, Short(off), Short(len), out, Short(dest)]) => {
                let bytes = tail(read(*tag)?, *toff)?;
                let tag = Tag::parse(bytes)?;
                if tag.first == 0 || tag.first & 0x20 != 0 {
                    return Err(Failure::Tlv(5));
                }
                let src = read(*src)?;
                let range = util::range(*off, *len, src.len())?;
                (*out, *dest, encoded(&bytes[..tag.size], &[], &src[range])?)
            }
            (Self::AppendValue, [out, Short(dest), src, Short(off), Short(len)]) => {
                let tlv = typed(tail(read(*out)?, *dest)?, false)?;
                let src = read(*src)?;
                let range = util::range(*off, *len, src.len())?;
                (*out, *dest, encoded(tlv.tag, tlv.value, &src[range])?)
            }
            (Self::AppendChild, [src, Short(off), out, Short(dest)]) => {
                let dst = typed(tail(read(*out)?, *dest)?, true)?;
                let child = tail(read(*src)?, *off)?;
                let size = object(child)?.size;
                (*out, *dest, encoded(dst.tag, dst.value, &child[..size])?)
            }
            _ => return Err(UtilError::InvalidArguments.into()),
        };
        let out = util::write(output, buffer, arrays)?;
        let size = i16::try_from(result.len()).map_err(|_| Failure::Tlv(10))?;
        let range = util::range(offset, size, out.len())?;
        out[range.clone()].copy_from_slice(&result);
        Ok((size, util::mutation(output, range, false)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appending_preserves_overlapping_value_when_length_field_grows() {
        for n in [127usize, 255] {
            let prefix: Vec<_> = (0..n).map(|i| i as u8).collect();
            let mut buf = encoded(&[4], &prefix, &[]).unwrap();
            let source = (buf.len() - 1) as i16;
            let args = [
                Value::Buffer,
                Value::Short(0),
                Value::Buffer,
                Value::Short(source),
                Value::Short(1),
            ];
            let original = buf.clone();
            assert!(matches!(
                Method::AppendValue.invoke(&args, &mut buf, &mut []),
                Err(Failure::Array(UtilError::Raised(
                    super::super::ExceptionClass::ArrayBounds
                )))
            ));
            assert_eq!(buf, original);
            let mut expected = prefix;
            expected.push(*expected.last().unwrap());
            let expected = encoded(&[4], &expected, &[]).unwrap();
            buf.resize(expected.len(), 0);
            assert!(matches!(
                Method::AppendValue.invoke(&args, &mut buf, &mut []),
                Ok((size, None)) if size as usize == expected.len()
            ));
            assert_eq!(buf, expected);
        }
    }

    #[test]
    fn find_visits_only_top_level_and_returns_absolute_offsets() {
        let bytes = [0, 0xe1, 7, 0xe1, 2, 4, 0, 4, 1, 0xaf];
        assert!(matches!(find(&bytes, 1, None, Some(&[4])), Ok(7)));
        assert!(matches!(find(&bytes, 1, Some(3), None), Ok(7)));
        assert!(matches!(
            find(&bytes, 1, Some(5), None),
            Err(Failure::Tlv(1))
        ));
        assert!(matches!(find(&bytes, 1, Some(7), None), Ok(-1)));
        let nested = [0xe1, 2, 0xe1, 0];
        assert!(matches!(find(&nested, 0, None, Some(&[4])), Ok(-1)));
    }
}
