//! Definite-length wire objects. Keep signed input slices byte-for-byte intact.
use vesta_card::Sw;
pub type Result<T> = std::result::Result<T, Sw>;
#[derive(Clone, Copy)]
pub struct Field<'a> {
    pub tag: u16,
    pub value: &'a [u8],
    pub raw: &'a [u8],
}
pub fn header(data: &[u8]) -> Result<(u16, usize, usize)> {
    let mut iter = data.iter();
    let &first = iter.next().ok_or(Sw::DATA)?;
    let tag = if first & 31 == 31 {
        let &second = iter.next().ok_or(Sw::DATA)?;
        if second == 0 || second >= 128 {
            return Err(Sw::DATA);
        }
        u16::from_be_bytes([first, second])
    } else {
        first.into()
    };
    let tag_len = data.len() - iter.len();
    let (prefix, len) = length(iter.as_slice())?;
    let header_len = tag_len + prefix;
    header_len.checked_add(len).ok_or(Sw::DATA)?;
    Ok((tag, header_len, len))
}

fn length(data: &[u8]) -> Result<(usize, usize)> {
    let (&lead, rest) = data.split_first().ok_or(Sw::DATA)?;
    if lead < 128 {
        return Ok((1, usize::from(lead)));
    }
    let count = usize::from(lead & 127);
    if !(1..=size_of::<usize>()).contains(&count) || rest.first() == Some(&0) {
        return Err(Sw::DATA);
    }
    let bytes = rest.get(..count).ok_or(Sw::DATA)?;
    let len = bytes.iter().fold(0usize, |n, &b| n * 256 + usize::from(b));
    if len < 128 {
        return Err(Sw::DATA);
    }
    Ok((1 + count, len))
}

pub use vesta_card::{skip_der_object, validate_oid};

pub fn take<'a>(input: &mut &'a [u8]) -> Result<Field<'a>> {
    let (tag, h, n) = header(input)?;
    let raw = input.get(..h + n).ok_or(Sw::DATA)?;
    *input = &input[h + n..];
    Ok(Field {
        tag,
        value: &raw[h..],
        raw,
    })
}
pub fn next<'a>(input: &mut &'a [u8], tag: u16) -> Result<Field<'a>> {
    let field = take(input)?;
    if field.tag != tag {
        return Err(Sw::DATA);
    }
    Ok(field)
}
/// Decode exactly one complete field and return its contents.
pub fn single(input: &[u8], tag: u16) -> Result<&[u8]> {
    let mut fields = input;
    let value = next(&mut fields, tag)?.value;
    end(fields)?;
    Ok(value)
}

pub fn end(input: &[u8]) -> Result<()> {
    if input.is_empty() {
        Ok(())
    } else {
        Err(Sw::DATA)
    }
}
/// The RFC 5280 Extension type is shared by certificates and CRLs.
pub(crate) struct Extension<'a> {
    pub oid: &'a [u8],
    pub critical: bool,
    pub contents: &'a [u8],
}

pub(crate) fn extension<'a>(input: &mut &'a [u8]) -> Result<Extension<'a>> {
    let mut fields = next(input, 0x30)?.value;
    let oid = next(&mut fields, 6)?.value;
    validate_oid(oid)?;
    let critical = fields.first() == Some(&1);
    if critical && next(&mut fields, 1)?.value != [0xff] {
        return Err(Sw::DATA);
    }
    let contents = next(&mut fields, 4)?.value;
    end(fields)?;
    Ok(Extension {
        oid,
        critical,
        contents,
    })
}

pub fn wrap(tag: u16, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 6);
    if tag > 255 {
        out.push((tag >> 8) as u8)
    }
    out.push(tag as u8);
    put_length(&mut out, value.len());
    out.extend_from_slice(value);
    out
}

pub fn put_length(out: &mut Vec<u8>, len: usize) {
    if len < 128 {
        out.push(len as u8)
    } else {
        let bytes = len.to_be_bytes();
        let start = bytes.iter().position(|x| *x != 0).unwrap();
        out.push(128 + (bytes.len() - start) as u8);
        out.extend_from_slice(&bytes[start..]);
    }
}

/// Return the magnitude of a canonical nonnegative DER INTEGER without narrowing it.
pub(crate) fn unsigned_magnitude(value: &[u8]) -> Result<&[u8]> {
    match value {
        [] => Err(Sw::DATA),
        [first, ..] if first & 0x80 != 0 => Err(Sw::DATA),
        [0, next, ..] if next & 0x80 == 0 => Err(Sw::DATA),
        _ => Ok(value.strip_prefix(&[0]).unwrap_or(value)),
    }
}

pub fn uint(tag: u16, n: u32) -> Vec<u8> {
    uint64(tag, u64::from(n))
}

pub fn uint64(tag: u16, n: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(12); // tag, length and up to nine content octets
    vesta_card::put_der_uint(&mut out, tag, n);
    out
}

#[cfg(test)]
mod tests {
    use super::uint64;

    #[test]
    fn large_sequence_numbers_have_minimal_positive_der_encodings() {
        let high_bit = 1u64 << 63;
        assert_eq!(
            uint64(0x80, high_bit - 1),
            [0x80, 8, 127, 255, 255, 255, 255, 255, 255, 255]
        );
        assert_eq!(
            uint64(0x80, high_bit),
            [0x80, 9, 0, 128, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            uint64(0x80, u64::MAX),
            [0x80, 9, 0, 255, 255, 255, 255, 255, 255, 255, 255]
        );
    }
}
