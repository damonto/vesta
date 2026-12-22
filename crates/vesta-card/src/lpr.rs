//! SGP.22 §2.4a.1.5. Local Proxy Configuration stored in Profile Metadata.
use crate::{addresses::Addresses, wire, Result, Sw};
use alloc::boxed::Box;
use core::{ops::Range, str};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LprConfiguration {
    fields: Box<[u8]>,
    address: Range<usize>,
}

impl LprConfiguration {
    /// Validate the contents of BC, including the order of its optional fields.
    pub fn parse(value: &[u8]) -> Result<Self> {
        let mut fields = value;
        let (tag, address) = wire::take(&mut fields)?;
        if tag != 0x80 {
            return Err(Sw::DATA);
        }
        let name = str::from_utf8(address).map_err(|_| Sw::DATA)?;
        if !name.is_empty() {
            Addresses::validate_name(name)?;
        }
        let end = value.len() - fields.len();
        if fields.first() == Some(&0x81) {
            str::from_utf8(wire::take(&mut fields)?.1).map_err(|_| Sw::DATA)?;
        }
        if fields.first() == Some(&0x82) && !wire::take(&mut fields)?.1.is_empty() {
            return Err(Sw::DATA);
        }
        if !fields.is_empty() {
            return Err(Sw::DATA);
        }
        Ok(Self {
            fields: value.into(),
            address: end - address.len()..end,
        })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.fields
    }

    pub fn pcmp_address(&self) -> &str {
        str::from_utf8(&self.fields[self.address.clone()]).expect("validated PCMP address")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::tlv;
    use alloc::vec::Vec;

    #[test]
    fn preserves_optional_fields_and_validates_their_order() {
        let address = tlv(0x80, b"pcmp.example");
        let dpi = tlv(0x81, "/路径".as_bytes());
        let trigger = tlv(0x82, &[]);
        for suffix in [
            Vec::new(),
            dpi.clone(),
            trigger.clone(),
            [&dpi[..], &trigger].concat(),
        ] {
            let bytes = [&address[..], &suffix].concat();
            let config = LprConfiguration::parse(&bytes).unwrap();
            assert_eq!(config.pcmp_address(), "pcmp.example");
            assert_eq!(config.as_bytes(), bytes);
        }
        assert_eq!(
            LprConfiguration::parse(&[0x80, 0]).unwrap().pcmp_address(),
            ""
        );
        for invalid in [
            address.clone(),
            [trigger.clone(), dpi].concat(),
            tlv(0x82, &[0]),
            tlv(0x81, &[255]),
        ] {
            assert_eq!(
                LprConfiguration::parse(&[&address[..], &invalid].concat()),
                Err(Sw::DATA)
            );
        }
        assert!(LprConfiguration::parse(&tlv(0x80, b"bad..name")).is_err());
    }
}
