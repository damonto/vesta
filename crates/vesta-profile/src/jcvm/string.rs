//! Byte-oriented StringUtil operations in the Java Card Classic string extension.
mod encoding;
use super::{util, Error, ExceptionClass, HeapArray, Value};
use alloc::{
    borrow::Cow,
    string::{String, ToString},
    vec::Vec,
};
use encoding::{Direction, Encoding};

/// Encode the GSM default alphabet and extension table as one octet per
/// septet (TS 23.038 §6.2.1). Return None for unrepresentable text or an
/// encoded length exceeding the Java Card string limit of 32,767 octets.
pub fn gsm_septets(text: &str) -> Option<Vec<u8>> {
    encoding::convert(
        text.as_bytes(),
        Direction::FromUtf8,
        Encoding::Gsm7,
        i16::MAX as usize,
    )
    .ok()
}

#[derive(Clone, Copy)]
pub(crate) enum Method {
    Count,
    Output(Output),
    Offset,
    StartsWith,
    EndsWith,
    Compare,
    IndexOf,
    ParseBoolean,
    Check,
    ParseShort,
    ParseLong,
    Convert(Direction),
}

#[derive(Clone, Copy)]
pub(crate) enum Output {
    At,
    Before,
    Lower,
    Upper,
    Trim,
    Boolean,
    Short,
    Substring,
    Long,
    Replace,
}

impl Method {
    pub(crate) fn resolve(token: u8) -> Result<Self, Error> {
        match token {
            0 => Ok(Self::Count),
            1 => Ok(Self::Output(Output::At)),
            2 => Ok(Self::Output(Output::Before)),
            3 => Ok(Self::Offset),
            6 => Ok(Self::Output(Output::Replace)),
            13 => Ok(Self::ParseShort),
            14 => Ok(Self::Output(Output::Long)),
            15 => Ok(Self::ParseLong),
            16 => Ok(Self::Convert(Direction::FromUtf8)),
            17 => Ok(Self::Convert(Direction::ToUtf8)),
            7 => Ok(Self::Output(Output::Lower)),
            8 => Ok(Self::Output(Output::Upper)),
            9 => Ok(Self::Output(Output::Trim)),
            10 => Ok(Self::Output(Output::Boolean)),
            12 => Ok(Self::Output(Output::Short)),
            21 => Ok(Self::Output(Output::Substring)),
            19 => Ok(Self::StartsWith),
            20 => Ok(Self::EndsWith),
            4 => Ok(Self::Compare),
            5 => Ok(Self::IndexOf),
            11 => Ok(Self::ParseBoolean),
            18 => Ok(Self::Check),
            _ => Err(Error::Unsupported),
        }
    }

    // Descriptor type nibbles in argument order, followed by the return type.
    pub(crate) fn signature(self) -> &'static [u8] {
        const BYTE_ARRAY: u8 = 0xb;
        const SHORT: u8 = 4;
        const BOOLEAN: u8 = 2;
        match self {
            Self::Output(Output::At | Output::Before) => {
                &[BYTE_ARRAY, SHORT, SHORT, SHORT, BYTE_ARRAY, SHORT, SHORT]
            }
            Self::Output(Output::Lower | Output::Upper | Output::Trim) => {
                &[BYTE_ARRAY, SHORT, SHORT, BYTE_ARRAY, SHORT, SHORT]
            }
            Self::Output(Output::Boolean) => &[BOOLEAN, BYTE_ARRAY, SHORT, SHORT],
            Self::Output(Output::Short) => &[SHORT, BYTE_ARRAY, SHORT, SHORT],
            Self::Output(Output::Substring) => &[
                BYTE_ARRAY, SHORT, SHORT, SHORT, SHORT, BYTE_ARRAY, SHORT, SHORT,
            ],
            Self::Output(Output::Replace) => &[
                BYTE_ARRAY, SHORT, SHORT, BYTE_ARRAY, SHORT, SHORT, BYTE_ARRAY, SHORT, SHORT,
                BYTE_ARRAY, SHORT, SHORT,
            ],
            Self::Output(Output::Long) => &[0xc, BYTE_ARRAY, SHORT, SHORT],
            Self::Convert(_) => &[BYTE_ARRAY, SHORT, SHORT, BYTE_ARRAY, SHORT, 3, SHORT],
            Self::ParseLong => &[BYTE_ARRAY, SHORT, SHORT, 0xc, SHORT, SHORT],
            Self::ParseShort => &[BYTE_ARRAY, SHORT, SHORT, SHORT],
            Self::Count => &[BYTE_ARRAY, SHORT, SHORT, SHORT],
            Self::Offset => &[BYTE_ARRAY, SHORT, SHORT, SHORT, SHORT, SHORT],
            Self::StartsWith | Self::EndsWith => &[
                BYTE_ARRAY, SHORT, SHORT, BYTE_ARRAY, SHORT, SHORT, SHORT, BOOLEAN,
            ],
            Self::Compare => &[
                BOOLEAN, BYTE_ARRAY, SHORT, SHORT, BYTE_ARRAY, SHORT, SHORT, SHORT,
            ],
            Self::IndexOf => &[BYTE_ARRAY, SHORT, SHORT, BYTE_ARRAY, SHORT, SHORT, SHORT],
            Self::ParseBoolean | Self::Check => &[BYTE_ARRAY, SHORT, SHORT, BOOLEAN],
        }
    }

    pub(super) fn invoke(
        self,
        args: &[Value],
        buffer: &[u8],
        arrays: &[HeapArray],
    ) -> Result<i16, util::UtilError> {
        let slice = |args: &[Value]| byte_slice(args, buffer, arrays);
        match self {
            Self::Convert(_) | Self::ParseShort | Self::ParseLong | Self::Output(_) => {
                Err(util::UtilError::InvalidArguments)
            }
            Self::Count => Ok(code_point_widths(slice(args)?).count() as i16),
            Self::Offset => {
                let (text, position) = args.split_at(3);
                let [Value::Short(index), Value::Short(distance)] = position else {
                    return Err(util::UtilError::InvalidArguments);
                };
                Ok(offset_by_code_points(slice(text)?, *index, *distance)? as i16)
            }
            Self::StartsWith | Self::EndsWith => {
                let (text, rest) = args.split_at(3);
                let (pattern, count) = rest.split_at(3);
                let [Value::Short(count)] = count else {
                    return Err(util::UtilError::InvalidArguments);
                };
                let text = slice(text)?;
                let mut pattern = slice(pattern)?;
                if *count >= 0 {
                    pattern = &pattern[..offset_by_code_points(pattern, 0, *count)?];
                }
                Ok(i16::from(if matches!(self, Self::StartsWith) {
                    text.starts_with(pattern)
                } else {
                    text.ends_with(pattern)
                }))
            }
            Self::Check => Ok(i16::from(core::str::from_utf8(slice(args)?).is_ok())),
            Self::ParseBoolean => {
                let text = slice(args)?;
                Ok(i16::from(if text.is_ascii() {
                    text.eq_ignore_ascii_case(b"true")
                } else {
                    normalized_case(text) == "true"
                }))
            }
            Self::IndexOf => {
                let (text, sub) = args.split_at(3);
                let (text, sub) = (slice(text)?, slice(sub)?);
                if sub.is_empty() {
                    return Ok(0);
                }
                Ok(text
                    .windows(sub.len())
                    .position(|v| v == sub)
                    .map_or(-1, |v| v as i16))
            }
            Self::Compare => {
                let (flag, args) = args
                    .split_first()
                    .ok_or(util::UtilError::InvalidArguments)?;
                let Value::Short(ignore_case) = flag else {
                    return Err(util::UtilError::InvalidArguments);
                };
                let (first, second) = args.split_at(3);
                let (first, second) = (slice(first)?, slice(second)?);
                if *ignore_case == 0 {
                    return Ok(compare_bytes(first, second));
                }
                Ok(compare_bytes(
                    normalized_case(first).as_bytes(),
                    normalized_case(second).as_bytes(),
                ))
            }
        }
    }
}

// Case conversion ignores malformed UTF-8. Join the valid spans before
// mapping so context-sensitive conversions see the entire character string.
fn valid_text(bytes: &[u8]) -> Cow<'_, str> {
    match core::str::from_utf8(bytes) {
        Ok(text) => Cow::Borrowed(text),
        Err(_) => Cow::Owned(bytes.utf8_chunks().map(|chunk| chunk.valid()).collect()),
    }
}

fn normalized_case(bytes: &[u8]) -> String {
    valid_text(bytes).to_uppercase().to_lowercase()
}

fn compare_bytes(first: &[u8], second: &[u8]) -> i16 {
    for (&a, &b) in first.iter().zip(second) {
        if a != b {
            return i16::from(a) - i16::from(b);
        }
    }
    // Case expansion can take the normalized length past Short.MAX_VALUE.
    let difference = first.len() as i32 - second.len() as i32;
    difference.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16
}

// A malformed subsequence contributes one character, including a truncated tail.
fn code_point_widths(bytes: &[u8]) -> impl Iterator<Item = usize> + '_ {
    bytes.utf8_chunks().flat_map(|chunk| {
        chunk
            .valid()
            .chars()
            .map(char::len_utf8)
            .chain((!chunk.invalid().is_empty()).then_some(chunk.invalid().len()))
    })
}

fn offset_by_code_points(
    bytes: &[u8],
    index: i16,
    distance: i16,
) -> Result<usize, util::UtilError> {
    let bounds = || util::UtilError::Raised(ExceptionClass::IndexBounds);
    let index = usize::try_from(index).map_err(|_| bounds())?;
    let (before, after) = bytes.split_at_checked(index).ok_or_else(bounds)?;
    let (text, steps, start) = if distance < 0 {
        let steps = code_point_widths(before)
            .count()
            .checked_sub(usize::from(distance.unsigned_abs()))
            .ok_or_else(bounds)?;
        (before, steps, 0)
    } else {
        (after, distance as usize, index)
    };
    let mut widths = code_point_widths(text);
    (0..steps).try_fold(start, |offset, _| {
        Ok(offset + widths.next().ok_or_else(bounds)?)
    })
}

fn byte_slice<'a>(
    args: &[Value],
    buffer: &'a [u8],
    arrays: &'a [HeapArray],
) -> Result<&'a [u8], util::UtilError> {
    let [array, Value::Short(off), Value::Short(len)] = args else {
        return Err(util::UtilError::InvalidArguments);
    };
    let bytes = util::read(*array, buffer, arrays)?;
    Ok(&bytes[util::range(*off, *len, bytes.len())?])
}

impl Output {
    pub(super) fn invoke(
        self,
        args: &[Value],
        buffer: &mut [u8],
        arrays: &mut [HeapArray],
    ) -> Result<(i16, Option<util::Mutation>), util::UtilError> {
        let [input @ .., dst, Value::Short(offset)] = args else {
            return Err(util::UtilError::InvalidArguments);
        };
        // Stage output so aliases work even when source and destination overlap.
        let output: Vec<u8> = match (self, input) {
            (Self::Long, [source]) => {
                let words = match *source {
                    Value::Null => {
                        return Err(util::UtilError::Raised(ExceptionClass::NullPointer));
                    }
                    Value::Array(id, super::ArrayKind::Short) => {
                        &arrays
                            .get(id)
                            .ok_or(util::UtilError::InvalidArguments)?
                            .bytes
                    }
                    _ => return Err(util::UtilError::InvalidArguments),
                };
                if words.is_empty() || words.len() > 8 {
                    return Err(util::UtilError::Raised(ExceptionClass::ArrayBounds));
                }
                let mut full = [if words[0] & 128 == 0 { 0 } else { 255 }; 8];
                full[8 - words.len()..].copy_from_slice(words);
                i64::from_be_bytes(full).to_string().into_bytes()
            }
            (Self::Replace, _) => {
                let (src, rest) = input.split_at(3);
                let (old, new) = rest.split_at(3);
                let text = byte_slice(src, buffer, arrays)?;
                let old = byte_slice(old, buffer, arrays)?;
                let new = byte_slice(new, buffer, arrays)?;
                let mut out = Vec::new();
                let max = util::read(*dst, buffer, arrays)?
                    .len()
                    .saturating_sub(usize::try_from(*offset).unwrap_or(usize::MAX))
                    .min(i16::MAX as usize);
                let mut append = |bytes: &[u8]| {
                    if bytes.len() > max - out.len() {
                        return Err(util::UtilError::Raised(ExceptionClass::ArrayBounds));
                    }
                    out.extend_from_slice(bytes);
                    Ok(())
                };
                if old.is_empty() {
                    append(new)?;
                    for byte in text {
                        append(core::slice::from_ref(byte))?;
                        append(new)?;
                    }
                } else {
                    let mut remaining = text;
                    while let Some(i) = remaining.windows(old.len()).position(|p| p == old) {
                        append(&remaining[..i])?;
                        append(new)?;
                        remaining = &remaining[i + old.len()..];
                    }
                    append(remaining)?;
                }
                out
            }
            (Self::Boolean, [Value::Short(value)]) => {
                if *value == 0 {
                    b"false".to_vec()
                } else {
                    b"true".to_vec()
                }
            }
            (Self::Short, [Value::Short(value)]) => value.to_string().into_bytes(),
            (Self::At | Self::Before, [source @ .., Value::Short(index)]) => {
                let text = byte_slice(source, buffer, arrays)?;
                let step = if matches!(self, Self::At) { 1 } else { -1 };
                let limit = offset_by_code_points(text, *index, step)?;
                let index = *index as usize;
                text[index.min(limit)..index.max(limit)].to_vec()
            }
            (Self::Substring, [source @ .., Value::Short(begin), Value::Short(end)]) => {
                let text = byte_slice(source, buffer, arrays)?;
                let start = offset_by_code_points(text, 0, *begin)?;
                let limit = if *end < 0 {
                    text.len()
                } else {
                    offset_by_code_points(text, 0, *end)?
                };
                text.get(start..limit)
                    .ok_or(util::UtilError::Raised(ExceptionClass::IndexBounds))?
                    .to_vec()
            }
            (Self::Lower | Self::Upper, _) => {
                let text = valid_text(byte_slice(input, buffer, arrays)?);
                if matches!(self, Self::Lower) {
                    text.to_lowercase().into_bytes()
                } else {
                    text.to_uppercase().into_bytes()
                }
            }
            (Self::Trim, _) => {
                let text = byte_slice(input, buffer, arrays)?;
                match (
                    text.iter().position(|b| *b > 32),
                    text.iter().rposition(|b| *b > 32),
                ) {
                    (Some(first), Some(last)) => text[first..=last].to_vec(),
                    _ => Vec::new(),
                }
            }
            _ => return Err(util::UtilError::InvalidArguments),
        };
        let count = i16::try_from(output.len())
            .map_err(|_| util::UtilError::Raised(ExceptionClass::ArrayBounds))?;
        let bytes = util::write(*dst, buffer, arrays)?;
        let range = util::range(*offset, count, bytes.len())?;
        bytes[range.clone()].copy_from_slice(&output);
        Ok((count, util::mutation(*dst, range, false)))
    }
}

impl Method {
    pub(super) fn execute(
        self,
        args: &[Value],
        cx: &mut super::Execution<'_>,
    ) -> Result<Option<i16>, util::UtilError> {
        let (value, mutation) = match self {
            Self::Output(write) => write.invoke(args, cx.buffer, cx.arrays)?,
            Self::Convert(direction) => {
                let [src @ .., dst, Value::Short(off), Value::Short(token)] = args else {
                    return Err(util::UtilError::InvalidArguments);
                };
                let Some(encoding) = Encoding::from_token(*token) else {
                    cx.raise_with_reason(ExceptionClass::String, 1);
                    return Ok(None);
                };
                let source = byte_slice(src, cx.buffer, cx.arrays)?;
                let output_len = util::read(*dst, cx.buffer, cx.arrays)?.len();
                let start = util::range(*off, 0, output_len)?.start;
                let bytes = match encoding::convert(source, direction, encoding, output_len - start)
                {
                    Ok(bytes) => bytes,
                    Err(encoding::Error::Sequence) => {
                        cx.raise_with_reason(ExceptionClass::String, 3);
                        return Ok(None);
                    }
                    Err(encoding::Error::Capacity) => {
                        return Err(util::UtilError::Raised(ExceptionClass::ArrayBounds));
                    }
                };
                let value = bytes.len() as i16;
                let target = util::write(*dst, cx.buffer, cx.arrays)?;
                let range = util::range(*off, value, target.len())?;
                target[range.clone()].copy_from_slice(&bytes);
                (value, util::mutation(*dst, range, false))
            }
            Self::ParseShort | Self::ParseLong => {
                let (src, rest) = args.split_at(3);
                let parsed = parse_integer(byte_slice(src, cx.buffer, cx.arrays)?);
                if matches!(self, Self::ParseShort) {
                    if let Some(value) = parsed.and_then(|v| i16::try_from(v).ok()) {
                        return Ok(Some(value));
                    }
                } else if let Some(value) = parsed {
                    let [dst, Value::Short(offset)] = rest else {
                        return Err(util::UtilError::InvalidArguments);
                    };
                    let id = match *dst {
                        Value::Null => {
                            return Err(util::UtilError::Raised(ExceptionClass::NullPointer));
                        }
                        Value::Array(id, super::ArrayKind::Short) => id,
                        _ => return Err(util::UtilError::InvalidArguments),
                    };
                    let bytes = value.to_be_bytes();
                    // Negative longs have no leading zero words.
                    let first = ((value.leading_zeros() / 16) as usize).min(3);
                    let count = (4 - first) as i16;
                    let array = cx
                        .arrays
                        .get_mut(id)
                        .ok_or(util::UtilError::InvalidArguments)?;
                    let target = array.writable().map_err(util::UtilError::Raised)?;
                    let indices = util::range(*offset, count, target.len() / 2)?;
                    let range = indices.start * 2..indices.end * 2;
                    target[range.clone()].copy_from_slice(&bytes[first * 2..]);
                    cx.record_mutation(Some((id, range, false)));
                    return Ok(Some(count));
                }
                cx.raise_with_reason(ExceptionClass::String, 2);
                return Ok(None);
            }
            _ => return self.invoke(args, cx.buffer, cx.arrays).map(Some),
        };
        cx.record_mutation(mutation);
        Ok(Some(value))
    }
}

fn parse_integer(input: &[u8]) -> Option<i64> {
    let negative = input.starts_with(b"-");
    let digits = input.strip_prefix(b"-").unwrap_or(input);
    let hex = digits
        .strip_prefix(b"0x")
        .or_else(|| digits.strip_prefix(b"0X"))
        .or_else(|| digits.strip_prefix(b"#"));
    let (digits, radix) = hex.map_or((digits, 10), |s| (s, 16));
    // DecimalNumeral and HexDigits allow runs of underscores between digits.
    if digits.is_empty() || digits.first() == Some(&b'_') || digits.last() == Some(&b'_') {
        return None;
    }
    digits
        .iter()
        .filter(|&&b| b != b'_')
        .try_fold(0i64, |n, b| {
            let digit = i64::from(char::from(*b).to_digit(radix)?);
            n.checked_mul(i64::from(radix))?
                .checked_add(if negative { -digit } else { digit })
        })
}
