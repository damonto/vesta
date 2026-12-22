//! SGP.22 §2.4a.1.9. Validated contents of the explicitly tagged BF20 choice.
use crate::{addresses::Addresses, wire, Result, Sw};
use alloc::boxed::Box;

#[derive(Clone, PartialEq, Eq)]
pub struct DeviceChangeConfiguration(Box<[u8]>);

impl DeviceChangeConfiguration {
    pub fn parse(value: &[u8]) -> Result<Self> {
        let (choice, mut fields) = wire::single(value)?;
        let (tag, text) = wire::take(&mut fields)?;
        if tag != 0x80 {
            return Err(Sw::DATA);
        }
        let text = core::str::from_utf8(text).map_err(|_| Sw::DATA)?;
        match choice {
            0xa0 => {
                Addresses::validate_name(text)?;
                if fields.first() == Some(&0x81) && wire::take(&mut fields)?.1.len() != 20 {
                    return Err(Sw::DATA);
                }
                take_optional_null(&mut fields, 0x82)?;
                take_optional_null(&mut fields, 0x83)?;
            }
            0xa1 => {
                if text.chars().count() > 255 {
                    return Err(Sw::DATA);
                }
                take_optional_null(&mut fields, 0x81)?;
            }
            _ => return Err(Sw::DATA),
        }
        if !fields.is_empty() {
            return Err(Sw::DATA);
        }
        Ok(Self(value.into()))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

fn take_optional_null(fields: &mut &[u8], tag: u8) -> Result<()> {
    if fields.first() == Some(&tag) && !wire::take(fields)?.1.is_empty() {
        return Err(Sw::DATA);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::tlv;
    #[test]
    fn validates_each_choice_and_its_ordered_optional_fields() {
        let dp = tlv(0x80, b"dp.example");
        for suffix in [
            tlv(0x81, &[0; 20]),
            tlv(0x82, &[]),
            tlv(0x83, &[]),
            [tlv(0x81, &[0; 20]), tlv(0x82, &[]), tlv(0x83, &[])].concat(),
        ] {
            let bytes = tlv(0xa0, &[dp.as_slice(), &suffix].concat());
            assert_eq!(
                DeviceChangeConfiguration::parse(&bytes).unwrap().as_bytes(),
                bytes
            );
        }
        for bytes in [
            tlv(0xa0, &tlv(0x80, b".bad")),
            tlv(0xa0, &[dp.as_slice(), &[0x81, 0]].concat()),
            tlv(0xa0, &[dp.as_slice(), &[0x83, 0, 0x82, 0]].concat()),
            tlv(0xa1, &[0x80, 0, 0x81, 1, 0]),
            tlv(0xa1, &[0x80, 1, 0xff]),
            tlv(0xa1, &tlv(0x80, &[b'A'; 256])),
            tlv(0xa2, &[]),
        ] {
            assert!(DeviceChangeConfiguration::parse(&bytes).is_err());
        }
        let bytes = tlv(
            0xa1,
            &[tlv(0x80, "卡".repeat(255).as_bytes()), tlv(0x81, &[])].concat(),
        );
        assert_eq!(
            DeviceChangeConfiguration::parse(&bytes).unwrap().as_bytes(),
            bytes
        );
    }
}
