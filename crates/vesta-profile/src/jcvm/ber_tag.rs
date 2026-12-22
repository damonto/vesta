//! Static Java Card BER tag and definite-length TLV operations.
use super::{util, ExceptionClass, Execution, HeapArray, MethodType, Value};
use util::UtilError;
pub(super) mod constructed;
pub(super) mod object_api;
pub(super) mod primitive;
pub(super) mod value;

#[derive(Clone, Copy)]
pub(super) enum Method {
    Encode,
    Size,
    Number,
    Constructed,
    Class,
    Verify,
    VerifyTlv,
    CopyTag,
    ValueLength,
    Value(value::Method),
}

#[derive(Debug)]
pub(super) enum Failure {
    Array(UtilError),
    Tlv(u16),
}

impl From<UtilError> for Failure {
    fn from(error: UtilError) -> Self {
        Self::Array(error)
    }
}

impl Failure {
    pub(super) fn raise(self, cx: &mut Execution<'_>) -> super::Exec<()> {
        match self {
            Self::Tlv(reason) => cx.raise_with_reason(ExceptionClass::Tlv, reason),
            Self::Array(UtilError::Raised(class)) => cx.raised = Some(class),
            Self::Array(UtilError::InvalidArguments) => return Err(super::FAULT),
        }
        Ok(())
    }
}

struct Tag {
    first: u8,
    size: usize,
    // Class, size and format queries also work for numbers exceeding Java short.
    number: Option<i16>,
}

impl Tag {
    fn parse(bytes: &[u8]) -> Result<Self, Failure> {
        let bounds = || UtilError::Raised(ExceptionClass::ArrayBounds);
        let (&first, rest) = bytes.split_first().ok_or_else(bounds)?;
        let low = first & 0x1f;
        if low != 0x1f {
            return Ok(Self {
                first,
                size: 1,
                number: Some(low.into()),
            });
        }
        let mut number = Some(0i16);
        for (i, &octet) in rest.iter().enumerate() {
            let digit = octet & 0x7f;
            // X.690 §8.1.2. High-tag-number form has no leading zero
            // digit and is reserved for tag numbers of at least 31.
            if i == 0 && (digit == 0 || octet < 31) {
                return Err(Failure::Tlv(5));
            }
            number = number
                .and_then(|n| n.checked_mul(128))
                .and_then(|n| n.checked_add(i16::from(digit)));
            if octet & 0x80 == 0 {
                return Ok(Self {
                    first,
                    size: i + 2,
                    number,
                });
            }
        }
        Err(bounds().into())
    }
}

// Parse one header. BER permits a definite length to have leading zero octets.
fn header(bytes: &[u8]) -> Result<(Tag, usize, usize), Failure> {
    let tag = Tag::parse(bytes).map_err(|_| Failure::Tlv(6))?;
    if tag.first == 0 {
        return Err(Failure::Tlv(6)); // EOC is reserved for indefinite-length encodings.
    }
    let (&first, rest) = bytes[tag.size..].split_first().ok_or(Failure::Tlv(6))?;
    let mut offset = tag.size + 1;
    let length = match first {
        0..=127 => usize::from(first),
        0x80 | 0xff => return Err(Failure::Tlv(6)),
        _ => {
            let count = usize::from(first & 127);
            let digits = rest.get(..count).ok_or(Failure::Tlv(6))?;
            offset += count;
            digits.iter().try_fold(0usize, |len, &digit| {
                len.checked_mul(256)
                    .and_then(|v| v.checked_add(usize::from(digit)))
                    .ok_or(Failure::Tlv(11))
            })?
        }
    };
    Ok((tag, offset, length))
}

struct Tlv<'a> {
    tag: &'a [u8],
    value: &'a [u8],
    size: usize,
}

impl Tlv<'_> {
    fn value_offset(&self) -> usize {
        self.size - self.value.len()
    }

    fn constructed(&self) -> bool {
        self.tag[0] & 0x20 != 0
    }
}

// Walk nested constructed values without recursion on the native thread stack.
fn object(bytes: &[u8]) -> Result<Tlv<'_>, Failure> {
    let (tag, offset, length) = header(bytes)?;
    if length > i16::MAX as usize {
        return Err(Failure::Tlv(11));
    }
    let total = offset + length;
    let body = bytes.get(..total).ok_or(Failure::Tlv(6))?;
    if tag.first & 0x20 != 0 {
        let mut ends = alloc::vec![total];
        let mut pos = offset;
        while let Some(&end) = ends.last() {
            if pos == end {
                ends.pop();
                continue;
            }
            let (child, head, len) = header(&body[pos..end])?;
            pos += head;
            if len > end - pos {
                return Err(Failure::Tlv(6));
            }
            if child.first & 0x20 != 0 {
                ends.push(pos + len);
            } else {
                pos += len;
            }
        }
    }
    Ok(Tlv {
        tag: &body[..tag.size],
        value: &body[offset..],
        size: total,
    })
}

fn encode_tag(class: i16, constructed: bool, number: i16, encoded: &mut [u8; 4]) -> &[u8] {
    let first = (class as u8) << 6 | u8::from(constructed) << 5;
    let number = number as u16;

    let mut start = 3;
    if number < 31 {
        encoded[start] = first | number as u8;
    } else {
        encoded[start] = (number & 0x7f) as u8;
        let mut remaining = number >> 7;
        while remaining != 0 {
            start -= 1;
            encoded[start] = 0x80 | (remaining & 0x7f) as u8;
            remaining >>= 7;
        }
        start -= 1;
        encoded[start] = first | 0x1f;
    }
    &encoded[start..]
}

impl Method {
    pub(super) fn arguments(self) -> &'static [MethodType] {
        use MethodType::{Buffer, Short};
        match self {
            Self::Encode => &[Short, Short, Short, Buffer, Short],
            Self::Value(method) => method.arguments(),
            Self::VerifyTlv => &[Buffer, Short, Short],
            Self::CopyTag => &[Buffer, Short, Buffer, Short],
            _ => &[Buffer, Short],
        }
    }

    pub(super) fn invoke(
        self,
        args: &[Value],
        buffer: &mut [u8],
        arrays: &mut [HeapArray],
    ) -> Result<(i16, Option<util::Mutation>), Failure> {
        use Value::Short;
        match (self, args) {
            (Self::Value(method), args) => return method.invoke(args, buffer, arrays),
            (Self::VerifyTlv, [src, Short(off), Short(len)]) => {
                let bytes = util::read(*src, buffer, arrays)?;
                let slice = &bytes[util::range(*off, *len, bytes.len())?];
                let valid = object(slice).is_ok_and(|tlv| tlv.size == slice.len());
                return Ok((i16::from(valid), None));
            }
            (Self::CopyTag | Self::ValueLength, [src, Short(off), tail @ ..]) => {
                let bytes = util::read(*src, buffer, arrays)?;
                let start = util::range(*off, 0, bytes.len())?.start;
                let tlv = object(&bytes[start..])?;
                if matches!(self, Self::ValueLength) {
                    return Ok((tlv.value.len() as i16, None));
                }
                let [dst, Short(out)] = tail else {
                    return Err(UtilError::InvalidArguments.into());
                };
                let size = i16::try_from(tlv.tag.len()).map_err(|_| Failure::Tlv(2))?;
                let (_, mutation) = util::invoke(
                    1,
                    &[*src, Short(*off), *dst, Short(*out), Short(size)],
                    buffer,
                    arrays,
                )?;
                return Ok((size, mutation));
            }
            _ => (),
        }
        if matches!(self, Self::Encode) {
            let [Short(class), Short(constructed), Short(number), dest, Short(off)] = args else {
                return Err(UtilError::InvalidArguments.into());
            };
            if !(0..4).contains(class) || *number < 0 {
                return Err(Failure::Tlv(1));
            }
            let mut encoded = [0; 4];
            let encoded = encode_tag(*class, *constructed != 0, *number, &mut encoded);
            let bytes = util::write(*dest, buffer, arrays)?;
            let size = encoded.len() as i16;
            let range = util::range(*off, size, bytes.len())?;
            bytes[range.clone()].copy_from_slice(encoded);
            return Ok((size, util::mutation(*dest, range, false)));
        }
        let [src, Short(off)] = args else {
            return Err(UtilError::InvalidArguments.into());
        };
        let bytes = util::read(*src, buffer, arrays)?;
        let start = util::range(*off, 0, bytes.len())?.start;
        let tag = match Tag::parse(&bytes[start..]) {
            Err(Failure::Tlv(_)) if matches!(self, Self::Verify) => return Ok((0, None)),
            other => other?,
        };
        let result = match self {
            Self::Class => i16::from(tag.first >> 6),
            Self::Constructed => i16::from(tag.first & 0x20 != 0),
            Self::Number => tag.number.ok_or(Failure::Tlv(9))?,
            Self::Size => i16::from(i8::try_from(tag.size).map_err(|_| Failure::Tlv(8))?),
            Self::Verify => 1,
            Self::Value(_) | Self::Encode | Self::ValueLength | Self::CopyTag | Self::VerifyTlv => {
                return Err(UtilError::InvalidArguments.into());
            }
        };
        Ok((result, None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn queries_preserve_large_tags_and_report_the_narrow_result_type() {
        let mut tag = vec![0xff; 128];
        tag[127] = 0x7f;
        let args = [Value::Buffer, Value::Short(0)];
        assert!(matches!(
            Method::Verify.invoke(&args, &mut tag, &mut []),
            Ok((1, None))
        ));
        assert!(matches!(
            Method::Size.invoke(&args, &mut tag, &mut []),
            Err(Failure::Tlv(8))
        ));
        assert!(matches!(
            Method::Number.invoke(&args, &mut tag, &mut []),
            Err(Failure::Tlv(9))
        ));
        assert!(matches!(
            Method::Class.invoke(&args, &mut tag, &mut []),
            Ok((3, None))
        ));
    }

    #[test]
    fn out_of_bounds_encode_leaves_destination_intact() {
        let mut buffer = [0xaa; 4];
        let args = [
            Value::Short(0),
            Value::Short(0),
            Value::Short(32767),
            Value::Buffer,
            Value::Short(1),
        ];
        assert!(matches!(
            Method::Encode.invoke(&args, &mut buffer, &mut []),
            Err(Failure::Array(UtilError::Raised(
                ExceptionClass::ArrayBounds
            )))
        ));
        assert_eq!(buffer, [0xaa; 4]);
    }
}
