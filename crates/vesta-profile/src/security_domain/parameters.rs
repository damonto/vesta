//! GP Amendment B §§3.8 and 3.11. STORE DATA replaces a full parameter set
//! or edits individual fields of the set already stored by this domain.
use super::{take, Error, Result};
use alloc::vec::Vec;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ParameterSet {
    Administration,
    Dns,
}

impl ParameterSet {
    pub fn from_tag(tag: u16) -> Option<Self> {
        match tag {
            0x85 | 0xa5 => Some(Self::Administration),
            0xf4 | 0xf5 => Some(Self::Dns),
            _ => None,
        }
    }

    pub(crate) fn tag(self) -> u8 {
        match self {
            Self::Administration => 0x85,
            Self::Dns => 0xf4,
        }
    }

    pub fn allows(self, tag: u16) -> bool {
        match self {
            Self::Administration => matches!(tag, 0x84..=0x86 | 0x89..=0x8b | 0xa5),
            Self::Dns => matches!(tag, 0xd0..=0xd2 | 0xd6 | 0xf7 | 0xf9..=0xfc),
        }
    }

    fn fields(self, mut body: &[u8], patch: bool) -> Result<Vec<(u16, &[u8])>> {
        let mut fields = Vec::new();
        while !body.is_empty() {
            let encoded = body;
            let (tag, value) = take(&mut body)?;
            if !self.allows(tag) || fields.iter().any(|(key, _)| *key == tag) {
                return Err(Error::Encoding);
            }
            if !patch || !value.is_empty() {
                self.validate_value(tag, value)?;
            }
            fields.push((tag, &encoded[..encoded.len() - body.len()]));
        }
        Ok(fields)
    }

    fn validate_value(self, tag: u16, value: &[u8]) -> Result<()> {
        let valid = match (self, tag) {
            (Self::Administration, 0x85) => security_parameters(value),
            (Self::Administration, 0xa5) => {
                let mut nested = value;
                while !nested.is_empty() {
                    if !security_parameters(crate::required(&mut nested, 0x85)?) {
                        return Err(Error::Encoding);
                    }
                }
                !value.is_empty()
            }
            (Self::Administration, 0x89) => {
                let mut fields = value;
                let mut seen = [false; 3];
                while !fields.is_empty() {
                    let (tag @ 0x8a..=0x8c, data) = take(&mut fields)? else {
                        return Err(Error::Encoding);
                    };
                    if data.is_empty()
                        || core::mem::replace(&mut seen[usize::from(tag - 0x8a)], true)
                    {
                        return Err(Error::Encoding);
                    }
                }
                !value.is_empty()
            }
            (Self::Administration, 0x8b) => value.len() == 5,
            (Self::Administration, 0x86) => value.len() >= 7,
            (Self::Administration, 0x8a) | (Self::Dns, 0xd1 | 0xd2) => value.len() == 7,
            (Self::Dns, 0xd0) => matches!(value, [0 | 1]),
            (Self::Dns, 0xd6) => valid_dns_name(value),
            (Self::Dns, 0xf7 | 0xf9 | 0xfb | 0xfc) => {
                let mut list = value;
                while !list.is_empty() {
                    let (0xbe | 0x3e, address) = take(&mut list)? else {
                        return Err(Error::Encoding);
                    };
                    if !matches!(
                        (address.first(), address.len()),
                        (Some(0x21), 5) | (Some(0x57), 17)
                    ) {
                        return Err(Error::Encoding);
                    }
                }
                !value.is_empty()
            }
            // RAS and DNS connection parameters contain OPEN CHANNEL comprehension TLVs.
            (_, 0x84 | 0xfa) => {
                let mut params = value;
                while !params.is_empty() {
                    // CAT uses a three-octet tag after 7F, regardless of
                    // the continuation bits used by BER tag numbers.
                    let width = if params[0] == 0x7f { 3 } else { 1 };
                    params = params.get(width..).ok_or(Error::Encoding)?;
                    crate::take_value(&mut params)?;
                }
                !value.is_empty()
            }
            _ => false,
        };
        valid.then_some(()).ok_or(Error::Encoding)
    }

    pub(crate) fn validate(self, body: &[u8]) -> Result<()> {
        let fields = self.fields(body, false)?;
        let has = |key| fields.iter().any(|(tag, _)| *tag == key);
        if (has(0x85) && has(0xa5)) || ((has(0xf7) || has(0xfb)) && !has(0xd6)) {
            return Err(Error::Encoding);
        }
        Ok(())
    }

    pub(crate) fn patch(self, base: &[u8], changes: &[u8]) -> Result<Vec<u8>> {
        if changes.is_empty() {
            return Err(Error::Encoding);
        }
        let mut fields = self.fields(base, false)?;
        for (key, encoded) in self.fields(changes, true)? {
            if encoded.len() == 2 && encoded[1] == 0 {
                fields.retain(|(tag, _)| *tag != key);
            } else if let Some(field) = fields.iter_mut().find(|(tag, _)| *tag == key) {
                field.1 = encoded;
            } else {
                fields.push((key, encoded));
            }
        }
        let len = u16::try_from(fields.iter().map(|(_, bytes)| bytes.len()).sum::<usize>())
            .map_err(|_| Error::Limit)?;
        let [hi, lo] = len.to_be_bytes();
        let mut encoded = alloc::vec![self.tag()];
        match len {
            0..128 => encoded.push(lo),
            128..256 => encoded.extend([0x81, lo]),
            _ => encoded.extend([0x82, hi, lo]),
        }
        let header = encoded.len();
        for (_, field) in fields {
            encoded.extend_from_slice(field);
        }
        self.validate(&encoded[header..])?;
        Ok(encoded)
    }
}

fn security_parameters(value: &[u8]) -> bool {
    let Some((&length, rest)) = value.split_first() else {
        return false;
    };
    length != 0
        && matches!(
            rest.get(usize::from(length)..),
            Some([2, _, _] | [2, _, _, _])
        )
}

/// Validate an uncompressed RFC 1035 QNAME for a RAS host.
pub fn valid_dns_name(mut name: &[u8]) -> bool {
    if name.len() > 255 || name.first() == Some(&0) {
        return false;
    }
    while let Some((&length, rest)) = name.split_first() {
        if length == 0 {
            return rest.is_empty();
        }
        let Some(next) = rest.get(usize::from(length)..).filter(|_| length <= 63) else {
            return false;
        };
        name = next;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parameter_patch_checks_result_after_all_fields_are_applied() {
        let full = ParameterSet::Dns;
        let initial = [0xd6, 3, 1, b'a', 0, 0xf7, 7, 0xbe, 5, 0x21, 127, 0, 0, 1];
        assert_eq!(full.patch(&initial, &[0xd6, 0]), Err(Error::Encoding));
        assert_eq!(
            full.patch(&initial, &[0xd6, 0, 0xf7, 0]).unwrap(),
            [0xf4, 0]
        );
        assert_eq!(
            full.patch(&[], &[0xd0, 1, 0, 0xd0, 1, 1]),
            Err(Error::Encoding)
        );
        let basic = [0x85, 5, 1, b'x', 2, 0x40, 1];
        let extended = [0xa5, 7, 0x85, 5, 1, b'x', 2, 0x40, 1];
        assert_eq!(
            ParameterSet::Administration.patch(&basic, &extended),
            Err(Error::Encoding)
        );
        let update = [extended.as_slice(), &[0x85, 0]].concat();
        assert_eq!(
            ParameterSet::Administration.patch(&basic, &update).unwrap()[2..],
            extended
        );
    }

    #[test]
    fn invalid_network_parameters_and_extended_open_channel_tags() {
        for name in [&[0][..], &[4, b'a', 0], &[0xc0, 0x0c], &[1, b'a']] {
            assert!(!valid_dns_name(name));
        }
        let dns = ParameterSet::Dns;
        assert_eq!(
            dns.validate(&[0xf9, 3, 0xbe, 1, 0x57]),
            Err(Error::Encoding)
        );
        assert!(dns.validate(&[0xfa, 5, 0x7f, 0x81, 0x23, 1, 3]).is_ok());
        assert_eq!(
            dns.validate(&[0xfa, 3, 0x7f, 0x81, 0x23]),
            Err(Error::Encoding)
        );
    }
}
