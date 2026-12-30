//! DER identifiers, lengths and field validation for Profile Elements.
use super::{Error, Result};

pub(super) fn take<'a>(input: &mut &'a [u8]) -> Result<(u16, &'a [u8])> {
    let mut rest = *input;
    let tag = take_tag(&mut rest)?;
    let value = take_value(&mut rest)?;
    *input = rest;
    Ok((tag, value))
}

pub(super) fn take_tag(input: &mut &[u8]) -> Result<u16> {
    let (&first, rest) = input.split_first().ok_or(Error::Encoding)?;
    let (tag, rest) = if first & 31 == 31 {
        let (&n, r) = rest.split_first().ok_or(Error::Encoding)?;
        if !(31..128).contains(&n) {
            return Err(Error::Encoding);
        }
        (u16::from_be_bytes([first, n]), r)
    } else {
        (u16::from(first), rest)
    };
    *input = rest;
    Ok(tag)
}

// A future PE or a field whose contents are skipped can use a longer DER
// identifier than any defined PE. Its first octet alone cannot name a known
// PE because its low five bits are the high-tag-number marker.
pub(super) fn take_extensible<'a>(input: &mut &'a [u8]) -> Result<(u16, &'a [u8])> {
    if matches!(*input, [first, 0x80..=0xff, ..] if first & 31 == 31) {
        take_unmapped_tag(input)
    } else {
        take(input)
    }
}

// Application-dependent templates allow additional private objects. Only their
// framing matters, so even a private tag wider than u16 needs no allocation.
pub(super) fn take_file_property<'a>(input: &mut &'a [u8]) -> Result<(u16, &'a [u8])> {
    if !matches!(input.first(), Some(0xdf | 0xff)) {
        return take(input);
    }
    take_unmapped_tag(input)
}

// The caller dispatches only on single-octet identifiers. Validate a high-tag
// number and its value, returning its first octet even if it exceeds two bytes.
pub(super) fn take_unmapped_tag<'a>(input: &mut &'a [u8]) -> Result<(u16, &'a [u8])> {
    let (&first, number) = input.split_first().ok_or(Error::Encoding)?;
    if !matches!(number.first(), Some(0x1f..=0x7f | 0x81..=0xff)) {
        return Err(Error::Encoding);
    }
    let end = number
        .iter()
        .position(|n| n & 0x80 == 0)
        .ok_or(Error::Encoding)?;
    let mut rest = &number[end + 1..];
    let value = take_value(&mut rest)?;
    *input = rest;
    Ok((u16::from(first), value))
}

// Automatically tagged sequences number their known fields consecutively.
pub(super) fn has_trailing_extension(fields: &[u8], last_component: u8) -> Result<bool> {
    has_unknown_component(fields, |number| number <= last_component)
}

// TCA §§7.3, 8.11. Only a well-formed, unknown context-specific field is
// an extension. An invalid identifier, length or nested TLV is a format error.
pub(super) fn has_unknown_component(mut fields: &[u8], known: impl Fn(u8) -> bool) -> Result<bool> {
    let Some(&first) = fields.first() else {
        return Ok(false);
    };
    if first & 0xc0 != 0x80 {
        return Ok(false);
    }
    let number = match first & 31 {
        31 => *fields.get(1).ok_or(Error::Encoding)?,
        number => number,
    };
    // All supported tag numbers fit in one base-128 digit.
    if number < 128 && known(number) {
        return Ok(false);
    }
    validate_field(&mut fields, 0)?;
    Ok(true)
}

pub(super) fn take_value<'a>(input: &mut &'a [u8]) -> Result<&'a [u8]> {
    let mut rest = *input;
    let n = take_length(&mut rest)?;
    let (value, tail) = rest.split_at_checked(n).ok_or(Error::Encoding)?;
    *input = tail;
    Ok(value)
}

pub(super) fn take_length(input: &mut &[u8]) -> Result<usize> {
    let (&l, rest) = input.split_first().ok_or(Error::Encoding)?;
    let (n, r) = if l < 128 {
        (usize::from(l), rest)
    } else {
        let k = usize::from(l & 127);
        if !(1..=3).contains(&k) || rest.len() < k || rest[0] == 0 {
            return Err(Error::Encoding);
        }
        let n = rest[..k]
            .iter()
            .fold(0usize, |v, b| (v << 8) + usize::from(*b));
        if n < 128 {
            return Err(Error::Encoding);
        }
        (n, &rest[k..])
    };
    *input = r;
    Ok(n)
}
pub(super) fn unsigned(input: &[u8]) -> Result<u16> {
    if input.is_empty()
        || input.len() > 3
        || input[0] & 128 != 0
        || (input.len() > 1 && input[0] == 0 && input[1] & 128 == 0)
    {
        return Err(Error::Encoding);
    }
    let value = input.iter().fold(0u32, |n, b| n * 256 + u32::from(*b));
    u16::try_from(value).map_err(|_| Error::Encoding)
}

pub(super) fn required<'a>(data: &mut &'a [u8], tag: u16) -> Result<&'a [u8]> {
    let (t, value) = take(data)?;
    if tag != t {
        return Err(Error::Encoding);
    }
    Ok(value)
}

pub(super) fn required_aid<'a>(fields: &mut &'a [u8], tag: u16) -> Result<&'a [u8]> {
    let value = required(fields, tag)?;
    (5..=16)
        .contains(&value.len())
        .then_some(value)
        .ok_or(Error::Encoding)
}

/// Consume one field, checking the nested framing of a constructed value.
pub(super) fn validate_field(fields: &mut &[u8], depth: u8) -> Result<()> {
    let constructed = fields.first().is_some_and(|tag| tag & 0x20 != 0);
    let (_, value) = take_extensible(fields)?;
    if constructed {
        validate_fields(value, depth + 1)?;
    }
    Ok(())
}

/// Check nested TLV boundaries before retaining a provisioning record.
pub(super) fn validate_fields(mut fields: &[u8], depth: u8) -> Result<()> {
    if depth > 16 {
        return Err(Error::Limit);
    }
    while !fields.is_empty() {
        validate_field(&mut fields, depth)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn application_identifier_accepts_only_five_to_sixteen_bytes() {
        for size in [4, 5, 16, 17] {
            let mut field = [0; 19];
            field[0] = 0x4f;
            field[1] = size;
            let mut input = &field[..2 + usize::from(size)];
            let result = required_aid(&mut input, 0x4f);
            match size {
                5 | 16 => assert_eq!(result, Ok(&field[2..2 + usize::from(size)])),
                _ => assert_eq!(result, Err(Error::Encoding)),
            }
        }
    }
}
