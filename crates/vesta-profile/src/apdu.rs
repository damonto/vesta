//! ISO 7816-4 command bodies and response data shared by native services and the Java Card runtime.
use alloc::vec::Vec;

pub struct CommandBody<'a> {
    pub data: &'a [u8],
    pub le: Option<usize>,
    pub extended: bool,
}

impl<'a> CommandBody<'a> {
    pub fn parse(rest: &'a [u8]) -> Option<Self> {
        let (data, le) = match rest {
            [] => (&[][..], None),
            [le] => (&[][..], Some(short_le(*le))),
            [0, a, b] => (&[][..], Some(long_le(*a, *b))),
            [0, a, b, tail @ ..] => {
                let lc = u16::from_be_bytes([*a, *b]) as usize;
                if lc == 0 || tail.len() < lc {
                    return None;
                }
                let (data, trailer) = tail.split_at(lc);
                let le = match trailer {
                    [] => None,
                    [a, b] => Some(long_le(*a, *b)),
                    _ => return None,
                };
                (data, le)
            }
            [lc, tail @ ..] if *lc != 0 && tail.len() >= *lc as usize => {
                let (data, trailer) = tail.split_at(*lc as usize);
                let le = match trailer {
                    [] => None,
                    [le] => Some(short_le(*le)),
                    _ => return None,
                };
                (data, le)
            }
            _ => return None,
        };
        Some(Self {
            data,
            le,
            extended: rest.len() >= 3 && rest[0] == 0,
        })
    }
}
fn short_le(v: u8) -> usize {
    if v == 0 {
        256
    } else {
        v as usize
    }
}
fn long_le(a: u8, b: u8) -> usize {
    let v = u16::from_be_bytes([a, b]);
    if v == 0 {
        65536
    } else {
        v as usize
    }
}

/// Append a BER-TLV with a one- or two-byte tag.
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

/// Encode one response data object.
pub fn tlv(tag: u16, value: &[u8]) -> Vec<u8> {
    let mut r = Vec::new();
    put(&mut r, tag, value);
    r
}
