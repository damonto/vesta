//! TS 102 484 §12.2 uses UTF-8 for Terminal_appli_ID. The profile
//! container carries a CAT Text String instead (TS 102 223 §8.15).
use alloc::{string::String, vec::Vec};

pub(super) struct ClientName {
    text: String,
    septets: Option<Vec<u8>>,
}

impl ClientName {
    pub(super) fn new(text: &str, encrypted: bool) -> Option<Self> {
        if text.is_empty() || text.chars().any(|c| c.is_control() || c.len_utf16() != 1) {
            return None;
        }
        // A short secured profile must hold at least 32 profile bytes.
        // Plaintext overhead: sequence (5), text tag/length + DCS (4),
        // profile (34). CBC fits 224 bytes including at least one pad
        // byte. Without CBC, BER + event + devices + MAC use 20 bytes.
        let max_bytes = if encrypted { 223 } else { 255 - 20 } - 43;
        let septets = vesta_profile::gsm_septets(text);
        let shortest = septets.as_ref().map_or_else(
            || text.chars().count() * 2,
            |codes| (codes.len() * 7).div_ceil(8),
        );
        (shortest <= max_bytes).then(|| Self {
            text: text.into(),
            septets,
        })
    }

    pub(super) fn label(&self) -> &[u8] {
        self.text.as_bytes()
    }

    pub(super) fn matches(&self, value: &[u8]) -> bool {
        let Some((&dcs, data)) = value.split_first() else {
            return false;
        };
        match (dcs, &self.septets) {
            (0, Some(codes)) => packed(codes) == data,
            (4, Some(codes)) => codes == data,
            (8, _) => self
                .text
                .encode_utf16()
                .flat_map(u16::to_be_bytes)
                .eq(data.iter().copied()),
            _ => false,
        }
    }
}

fn packed(codes: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity((codes.len() * 7).div_ceil(8));
    let mut bits = 0;
    let mut carry = 0u16;
    for &code in codes {
        carry |= u16::from(code) << bits;
        bits += 7;
        if bits >= 8 {
            bytes.push(carry as u8);
            carry >>= 8;
            bits -= 8;
        }
    }
    if bits != 0 {
        // Seven spare zero bits would encode an extra '@' (§8.15.2).
        if bits == 1 {
            carry |= 0x0d << 1;
        }
        bytes.push(carry as u8);
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packed_name_distinguishes_cr_padding_from_a_trailing_at_sign() {
        let name = ClientName::new("ABCDEFG", true).unwrap();
        let mut text = [0, 0x41, 0xe1, 0x90, 0x58, 0x34, 0x1e, 0x1b];
        assert!(name.matches(&text));
        text[7] = 1;
        assert!(!name.matches(&text));
        assert!(ClientName::new("ABCDEFG@", true).unwrap().matches(&text));
    }

    #[test]
    fn at_least_one_encoding_must_fit_the_protected_profile() {
        // Each caret consumes two GSM septets or two UCS-2 octets.
        for (encrypted, count) in [(true, 102), (false, 109)] {
            assert!(ClientName::new(&"^".repeat(count), encrypted).is_some());
            assert!(ClientName::new(&"^".repeat(count + 1), encrypted).is_none());
        }
    }
}
