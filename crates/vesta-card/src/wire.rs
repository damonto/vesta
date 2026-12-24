use super::{Result, Sw};
use alloc::{vec, vec::Vec};
const DATA: Sw = Sw::DATA;
const LENGTH: Sw = Sw::LENGTH;

pub struct Command<'a> {
    pub cla: u8,
    pub ins: u8,
    pub p1: u8,
    pub p2: u8,
    pub data: &'a [u8],
    pub le: Option<usize>,
    pub extended: bool,
}

/// Origin channel bits are shared by interindustry and proprietary APDU classes.
pub fn encoded_channel(cla: u8) -> usize {
    if cla & 0x40 == 0 {
        usize::from(cla & 3)
    } else {
        4 + usize::from(cla & 15)
    }
}

impl<'a> Command<'a> {
    pub(super) fn is_scp11_mutual(&self) -> bool {
        matches!(self.cla, 0x80..=0x83 | 0xc0..=0xcf)
            && self.ins == 0x82
            && (self.p2 != 0 || self.p1 == 0 && self.data.first() == Some(&0xa6))
    }

    /// Amendment F case 4 with maximum Le, including the T=0 input TPDU.
    pub(super) fn check_scp11_length(&self, transport: super::ApduTransport) -> Result<()> {
        if !self.data.is_empty()
            && (self.le == Some(if self.extended { 65536 } else { 256 })
                || transport == super::ApduTransport::T0 && self.le.is_none() && !self.extended)
        {
            Ok(())
        } else {
            Err(LENGTH)
        }
    }

    /// GP Tables D-4 and D-7. T=0 omits Le from the incoming case-4S TPDU.
    pub(super) fn check_scp_initiation_length(
        &self,
        transport: super::ApduTransport,
    ) -> Result<()> {
        match self.ins {
            0x50 if self.le != Some(256)
                && !(self.le.is_none()
                    && !self.extended
                    && transport == super::ApduTransport::T0) =>
            {
                Err(LENGTH)
            }
            0x82 if self.le.is_some() => Err(LENGTH),
            _ => Ok(()),
        }
    }

    /// A T=0 case-1 TPDU encodes the absent length as P3=00.
    pub(super) fn t0_case_one(&self, protocol: super::ApduTransport) -> bool {
        protocol == super::ApduTransport::T0
            && self.data.is_empty()
            && !self.extended
            && self.le == Some(256)
    }

    /// TS 51.011 §9.1 case 2b requests the available length via 9Fxx.
    pub(super) fn sim_length_query(&self) -> bool {
        self.cla == 0xa0 && !self.extended && self.le == Some(256) && self.data.is_empty()
    }

    pub(super) fn is_get_response(&self) -> bool {
        self.ins == 0xc0
            && self.p1 == 0
            && self.p2 == 0
            && self.data.is_empty()
            && self.le.is_some()
    }

    pub fn channel(&self) -> Result<usize> {
        let class = self.cla & 0x7f;
        if class <= 3 {
            return Ok(class as usize);
        }
        if (0x40..=0x4f).contains(&class) {
            return Ok((class - 0x40 + 4) as usize);
        }
        Err(Sw::CLASS)
    }
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        let [cla, ins, p1, p2, rest @ ..] = bytes else {
            return Err(LENGTH);
        };
        let body = vesta_profile::apdu::CommandBody::parse(rest).ok_or(LENGTH)?;
        Ok(Self {
            cla: *cla,
            ins: *ins,
            p1: *p1,
            p2: *p2,
            data: body.data,
            le: body.le,
            extended: body.extended,
        })
    }
}
/// Return the compact tag used by card handlers. Longer, well-formed tags
/// still advance the cursor so tag-list queries can skip unknown objects.
pub(super) fn read_tag(input: &mut &[u8]) -> Result<Option<u16>> {
    let (&first, rest) = input.split_first().ok_or(DATA)?;
    if first & 0x1f != 0x1f {
        *input = rest;
        return Ok(Some(u16::from(first)));
    }
    let (&second, _) = rest.split_first().ok_or(DATA)?;
    if second & 0x7f == 0 {
        return Err(DATA);
    }
    let end = rest
        .iter()
        .position(|octet| octet & 0x80 == 0)
        .ok_or(DATA)?;
    *input = &rest[end + 1..];
    Ok((end == 0).then(|| u16::from_be_bytes([first, second])))
}

/// DER reserves the end-of-contents identifier and requires short-form tag
/// numbers below 31. ISO 7816 tag lists have different encoding rules.
pub(super) fn read_der_tag(input: &mut &[u8]) -> Result<Option<u16>> {
    let first = *input.first().ok_or(DATA)?;
    if matches!(first, 0 | 0x20)
        || (first & 31 == 31 && input.get(1).is_some_and(|&byte| byte < 31))
    {
        return Err(DATA);
    }
    read_tag(input)
}

/// Consume a definite-length DER object. Return its encoded tag if it fits in two octets.
pub fn skip_der_object(input: &mut &[u8]) -> Result<Option<u16>> {
    let mut rest = *input;
    let tag = read_der_tag(&mut rest)?;
    take_value(&mut rest)?;
    *input = rest;
    Ok(tag)
}

pub fn take<'a>(input: &mut &'a [u8]) -> Result<(u16, &'a [u8])> {
    let tag = read_tag(input)?.ok_or(DATA)?;
    Ok((tag, take_value(input)?))
}

pub(super) fn take_value<'a>(input: &mut &'a [u8]) -> Result<&'a [u8]> {
    let len = take_length(input)?;
    let (value, tail) = input.split_at_checked(len).ok_or(DATA)?;
    *input = tail;
    Ok(value)
}

pub(super) fn take_length(input: &mut &[u8]) -> Result<usize> {
    let (lead, rest) = input.split_first().ok_or(DATA)?;
    let (len, value) = match *lead {
        0..=127 => (*lead as usize, rest),
        0x81..=0x83 => {
            let n = (*lead & 127) as usize;
            if rest.len() < n || rest[0] == 0 {
                return Err(DATA);
            }
            let (digits, value) = rest.split_at(n);
            let len = digits.iter().fold(0usize, |n, b| n * 256 + *b as usize);
            if len < 128 {
                return Err(DATA);
            }
            (len, value)
        }
        _ => return Err(DATA),
    };
    *input = value;
    Ok(len)
}
pub(super) fn field<'a>(input: &mut &'a [u8], expected: u16) -> Result<&'a [u8]> {
    let (tag, data) = take(input)?;
    (tag == expected).then_some(data).ok_or(Sw::DATA)
}

/// Read an optional one-octet tag in an ordered record.
pub(super) fn optional<T: Default>(
    input: &mut &[u8],
    tag: u8,
    decode: impl FnOnce(&[u8]) -> Result<T>,
) -> Result<T> {
    if input.first() == Some(&tag) {
        decode(field(input, u16::from(tag))?)
    } else {
        Ok(T::default())
    }
}

pub fn single(input: &[u8]) -> Result<(u16, &[u8])> {
    let mut remaining = input;
    let value = take(&mut remaining)?;
    if !remaining.is_empty() {
        return Err(DATA);
    }
    Ok(value)
}
pub fn put(dst: &mut Vec<u8>, tag: u16, value: &[u8]) {
    if tag > 255 {
        dst.extend_from_slice(&tag.to_be_bytes())
    } else {
        dst.push(tag as u8)
    }
    if value.len() < 128 {
        dst.push(value.len() as u8)
    } else {
        let bytes = value.len().to_be_bytes();
        let first = bytes
            .iter()
            .position(|b| *b != 0)
            .unwrap_or(bytes.len() - 1);
        dst.push(0x80 | (bytes.len() - first) as u8);
        dst.extend_from_slice(&bytes[first..]);
    }
    dst.extend_from_slice(value)
}
/// Append a tagged nonnegative DER INTEGER, retaining a sign octet when needed.
pub fn put_der_uint(dst: &mut Vec<u8>, tag: u16, n: u64) {
    let mut padded = [0; 9];
    padded[1..].copy_from_slice(&n.to_be_bytes());
    let mut value = padded.as_slice();
    while matches!(value, [0, 0..=0x7f, ..]) {
        value = &value[1..];
    }
    put(dst, tag, value);
}

pub fn tlv(tag: u16, value: &[u8]) -> Vec<u8> {
    let mut r = vec![];
    put(&mut r, tag, value);
    r
}

pub fn validate_oid(oid: &[u8]) -> Result<()> {
    if oid.is_empty()
        || oid.last().is_some_and(|b| b & 128 != 0)
        || oid
            .split_inclusive(|b| b & 128 == 0)
            .any(|arc| arc[0] == 0x80)
    {
        Err(Sw::DATA)
    } else {
        Ok(())
    }
}
