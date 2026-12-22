//! The Java Card string API represents lengths as signed shorts. Stage a
//! bounded result before copying, including for overlapping source and target.
use alloc::vec::Vec;

#[derive(Clone, Copy)]
pub(crate) enum Direction {
    FromUtf8,
    ToUtf8,
}

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Encoding {
    Utf8,
    Utf16,
    Utf16Le,
    Utf16Be,
    Ucs2,
    Gsm7,
    Latin1,
}

impl Encoding {
    pub(super) fn from_token(token: i16) -> Option<Self> {
        Some(match token {
            1 => Self::Utf8,
            2 => Self::Utf16,
            3 => Self::Utf16Le,
            4 => Self::Utf16Be,
            5 => Self::Ucs2,
            6 => Self::Gsm7,
            7 => Self::Latin1,
            _ => return None,
        })
    }
}

#[derive(Debug, PartialEq)]
pub(super) enum Error {
    Sequence,
    Capacity,
}

// TS 23.038 sections 6.2.1 and 6.2.1.1. In a UICC string, each septet
// occupies one octet. SMS TP-UD packing is handled by the messaging layer.
const GSM_BASE: &str = concat!(
    "@£$¥èéùìòÇ\nØø\rÅå",
    "Δ_ΦΓΛΩΠΨΣΘΞ\u{1b}ÆæßÉ",
    " !\"#¤%&'()*+,-./",
    "0123456789:;<=>?",
    "¡ABCDEFGHIJKLMNO",
    "PQRSTUVWXYZÄÖÑÜ§",
    "¿abcdefghijklmno",
    "pqrstuvwxyzäöñüà"
);
const GSM_EXTENSION: &[(u8, char)] = &[
    (0x0a, '\x0c'),
    (0x14, '^'),
    (0x28, '{'),
    (0x29, '}'),
    (0x2f, '\\'),
    (0x3c, '['),
    (0x3d, '~'),
    (0x3e, ']'),
    (0x40, '|'),
    (0x65, '€'),
];

pub(super) fn convert(
    input: &[u8],
    direction: Direction,
    encoding: Encoding,
    capacity: usize,
) -> Result<Vec<u8>, Error> {
    use Encoding::*;
    let mut bytes = Vec::new();
    let limit = capacity.min(i16::MAX as usize);
    let mut append = |slice: &[u8]| {
        if slice.len() > limit - bytes.len() {
            return Err(Error::Capacity);
        }
        bytes.extend_from_slice(slice);
        Ok(())
    };
    match (direction, encoding) {
        (_, Utf8) => {
            core::str::from_utf8(input).map_err(|_| Error::Sequence)?;
            append(input)?;
        }
        (Direction::FromUtf8, Gsm7) => {
            for ch in core::str::from_utf8(input)
                .map_err(|_| Error::Sequence)?
                .chars()
            {
                if let Some(&(code, _)) = GSM_EXTENSION.iter().find(|(_, c)| *c == ch) {
                    append(&[0x1b, code])?;
                } else {
                    let index = GSM_BASE
                        .chars()
                        .position(|c| c == ch && c != '\u{1b}')
                        .ok_or(Error::Sequence)?;
                    append(&[index as u8])?;
                }
            }
        }
        (Direction::ToUtf8, Gsm7) => {
            let mut septets = input.iter().copied();
            while let Some(code) = septets.next() {
                let ch = if code == 0x1b {
                    let next = septets.next().ok_or(Error::Sequence)?;
                    GSM_EXTENSION
                        .iter()
                        .find(|(code, _)| *code == next)
                        .map(|(_, c)| *c)
                } else {
                    GSM_BASE.chars().nth(usize::from(code))
                }
                .ok_or(Error::Sequence)?;
                append(ch.encode_utf8(&mut [0; 4]).as_bytes())?;
            }
        }
        (Direction::FromUtf8, _) => {
            let text = core::str::from_utf8(input).map_err(|_| Error::Sequence)?;
            if encoding == Utf16 && !input.is_empty() {
                append(&[0xfe, 0xff])?;
            }
            for ch in text.chars() {
                if encoding == Latin1 {
                    append(&[u8::try_from(u32::from(ch)).map_err(|_| Error::Sequence)?])?;
                    continue;
                }
                if encoding == Ucs2 && ch.len_utf16() != 1 {
                    return Err(Error::Sequence);
                }
                for word in ch.encode_utf16(&mut [0; 2]) {
                    let unit = if encoding == Utf16Le {
                        word.to_le_bytes()
                    } else {
                        word.to_be_bytes()
                    };
                    append(&unit)?;
                }
            }
        }
        (Direction::ToUtf8, Latin1) => {
            for &byte in input {
                append(char::from(byte).encode_utf8(&mut [0; 4]).as_bytes())?;
            }
        }
        (Direction::ToUtf8, _) => {
            // Generic UTF-16 consumes a leading BOM, defaulting to big endian.
            // The fixed-endian encodings preserve a leading U+FEFF as data.
            let (input, little) = match (encoding, input) {
                (Utf16, [0xfe, 0xff, rest @ ..]) => (rest, false),
                (Utf16, [0xff, 0xfe, rest @ ..]) => (rest, true),
                _ => (input, encoding == Utf16Le),
            };
            let (units, trailing) = input.as_chunks::<2>();
            if !trailing.is_empty() {
                return Err(Error::Sequence);
            }
            let words = units.iter().map(|&u| {
                if little {
                    u16::from_le_bytes(u)
                } else {
                    u16::from_be_bytes(u)
                }
            });
            for ch in char::decode_utf16(words) {
                let ch = ch.map_err(|_| Error::Sequence)?;
                if encoding == Ucs2 && ch.len_utf16() != 1 {
                    return Err(Error::Sequence);
                }
                append(ch.encode_utf8(&mut [0; 4]).as_bytes())?;
            }
        }
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Direction::*;
    use Encoding::*;

    #[test]
    fn capacity_counts_encoded_bytes() {
        assert_eq!(convert(&[0xe9; 3], ToUtf8, Latin1, 5), Err(Error::Capacity));
        assert_eq!(convert(b"A", FromUtf8, Utf16, 3), Err(Error::Capacity));
        assert_eq!(convert(&[], FromUtf8, Utf16, 0).unwrap(), []);
        let large = alloc::vec![b'a'; i16::MAX as usize];
        assert_eq!(
            convert(&large, FromUtf8, Utf16Be, usize::MAX),
            Err(Error::Capacity)
        );
    }
}
