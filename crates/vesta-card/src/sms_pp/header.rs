//! TS 23.040 §9.2.3.24 user data header elements for SMS-PP download.
use crate::{Result, Sw};
use alloc::vec::Vec;

#[derive(Default)]
pub(super) struct Header {
    pub concat: Option<(u32, u8, u8)>,
    pub secured: bool,
    ports: Option<Ports>,
    pub retained: Vec<u8>,
}

enum Ports {
    Short(u16),
    Wide(u32),
}

impl Header {
    pub fn group_reference(&self, reference: u32, from_record: bool) -> i64 {
        // The low 18 bits encode the concatenation reference, its width and transport.
        // The upper bits distinguish port pairs, including their width.
        let ports = match self.ports {
            None => 0,
            Some(Ports::Short(pair)) => (1_i64 << 32) | i64::from(pair),
            Some(Ports::Wide(pair)) => (2_i64 << 32) | i64::from(pair),
        };
        (ports << 18) | (i64::from(from_record) << 17) | i64::from(reference)
    }

    pub fn parse(mut header: &[u8]) -> Result<Self> {
        let mut parsed = Self::default();
        while !header.is_empty() {
            let [id, length, tail @ ..] = header else {
                return Err(Sw::DATA);
            };
            let (value, rest) = tail
                .split_at_checked(usize::from(*length))
                .ok_or(Sw::DATA)?;
            let element = &header[..2 + value.len()];
            header = rest;
            match (*id, value) {
                (0, [reference, total, seq]) if parsed.concat.is_none() => {
                    parsed.concat = Some((u32::from(*reference), *total, *seq));
                }
                (8, [hi, lo, total, seq]) if parsed.concat.is_none() => {
                    let reference = u32::from(u16::from_be_bytes([*hi, *lo]));
                    parsed.concat = Some((0x10000 | reference, *total, *seq));
                }
                (4, [dest, src]) if parsed.ports.is_none() => {
                    parsed.ports = Some(Ports::Short(u16::from_be_bytes([*dest, *src])));
                    parsed.retained.extend_from_slice(element);
                }
                (5, [dh, dl, sh, sl]) if parsed.ports.is_none() => {
                    parsed.ports = Some(Ports::Wide(u32::from_be_bytes([*dh, *dl, *sh, *sl])));
                    parsed.retained.extend_from_slice(element);
                }
                (0x70, []) if !parsed.secured => parsed.secured = true,
                (0 | 4 | 5 | 8, _) => return Err(Sw::DATA),
                // TS 31.115 command, response and reserved (U)SIM Toolkit security headers.
                (0x70..=0x7f, _) => return Err(Sw(0x6a81)),
                _ => parsed.retained.extend_from_slice(element),
            }
        }
        // The card handles a standalone CPI before reassembly. Ordinary
        // single messages go to the receiver with their original UDH.
        let unsupported = match parsed.concat {
            None => parsed.secured,
            Some(_) => !parsed.retained.is_empty() && (parsed.secured || parsed.ports.is_none()),
        };
        if unsupported {
            return Err(Sw(0x6a81));
        }
        Ok(parsed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_port_and_other_application_ies_in_order() {
        // Remove only the 16-bit concatenation IE, even from the middle.
        let header = [0x24, 1, 1, 8, 4, 0x12, 0x34, 3, 2, 4, 2, 1, 2];
        let parsed = Header::parse(&header).unwrap();
        assert_eq!(parsed.concat, Some((0x11234, 3, 2)));
        assert!(matches!(parsed.ports, Some(Ports::Short(0x0102))));
        assert_eq!(parsed.retained, [0x24, 1, 1, 4, 2, 1, 2]);
    }

    #[test]
    fn rejects_truncated_duplicate_and_mixed_security_headers() {
        for header in [
            &[4, 2, 1][..],
            &[5, 2, 1, 2],
            &[4, 2, 1, 2, 5, 4, 0, 1, 0, 2],
            &[0, 3, 1, 2, 1, 8, 4, 0, 1, 2, 1],
        ] {
            assert!(matches!(Header::parse(header), Err(Sw::DATA)));
        }
        for id in 0x70..=0x7f {
            let header = [4, 2, 1, 2, id, 0, 0, 3, 1, 2, 1];
            assert!(matches!(Header::parse(&header), Err(Sw(0x6a81))));
        }
    }
}
