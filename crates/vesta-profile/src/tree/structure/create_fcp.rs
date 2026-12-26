//! TS 102 222 §6.3.2.2 command parameters, distinct from a SAIP file definition.
use super::*;

pub(super) struct Parameters<'a> {
    pub fid: u16,
    pub life_cycle: u8,
    pub arr: &'a [u8],
    pub compact_rule: Option<Vec<u8>>,
    pub directory: Option<DirectoryFields<'a>>,
    pub ber: Option<crate::ber_file::Limits>,
}

pub(super) struct DirectoryFields<'a> {
    pub kind: u8,
    pub name: Option<&'a [u8]>,
    pub references: Vec<u8>,
    pub pin_objects: &'a [u8],
}

pub(super) fn parse(mut fields: &[u8]) -> Result<Parameters<'_>> {
    let descriptor = required(&mut fields, 0x82)?;
    let directory = match descriptor {
        [0x38 | 0x78, 0x21] => true,
        [0x01 | 0x41 | 0x39 | 0x79, 0x21] | [0x02 | 0x42, 0x21, 0, 1..=255] => false,
        [0x06 | 0x46, 0x21, 0, 1..=254] => false,
        _ => return Err(Error::Unsupported),
    };
    let fid = u16::from_be_bytes(
        required(&mut fields, 0x83)?
            .try_into()
            .map_err(|_| Error::Encoding)?,
    );
    let name = if directory && fields.first() == Some(&0x84) {
        let name = required(&mut fields, 0x84)?;
        if !(1..=16).contains(&name.len()) {
            return Err(Error::Encoding);
        }
        Some(name)
    } else {
        None
    };
    let [life_cycle @ (0 | 1 | 3..=7 | 12..=15)] = required(&mut fields, 0x8a)? else {
        return Err(Error::Encoding);
    };
    let mut compact_rule = None;
    let arr = match take(&mut fields)? {
        (0x8b, reference)
            if reference.len() >= 3
                && access::valid_reference(reference)
                && !matches!(reference, [_, _, 0 | 255]) =>
        {
            reference
        }
        (0x8c, rule) => {
            compact_rule = Some(access::expand_compact(rule)?);
            &[]
        }
        (0xab, rule) if access::valid_expanded(rule) => &[],
        (0x8b | 0xab, _) => return Err(Error::Encoding),
        _ => return Err(Error::Unsupported),
    };
    let mut ber = None;
    let data = if directory {
        if required(&mut fields, 0x81)?.len() < 2 {
            return Err(Error::Encoding);
        }
        let mut directory = directory_fields(descriptor[0], required(&mut fields, 0xc6)?)?;
        directory.name = name;
        Some(directory)
    } else {
        let size = required(&mut fields, 0x80)?;
        if size.is_empty() {
            return Err(Error::Encoding);
        }
        if descriptor[0] & 0x3f == 0x39 {
            ber = Some(crate::ber_file::Limits {
                reserved: file_size(size)?,
                maximum: None,
            });
        }
        if fields.first() == Some(&0x88) {
            required(&mut fields, 0x88)?;
        }
        None
    };
    match fields.first() {
        Some(0x85) if ber.is_none() => {
            required(&mut fields, 0x85)?;
        }
        Some(0xa5) => {
            let mut data = required(&mut fields, 0xa5)?;
            if !directory
                && data.first() == Some(&0xc0)
                && !matches!(required(&mut data, 0xc0)?, [flags] if flags & 0x3f == 0)
            {
                return Err(Error::Encoding);
            }
            if !directory
                && ber.is_none()
                && matches!(data.first(), Some(0xc1 | 0xc2))
                && take(&mut data)?.1.is_empty()
            {
                return Err(Error::Encoding);
            }
            if let Some(limits) = &mut ber {
                let mut details = false;
                while matches!(data.first(), Some(0x84 | 0x86)) {
                    match take(&mut data)? {
                        (0x84, [1]) if !details => details = true,
                        (0x86, value) if limits.maximum.is_none() => {
                            limits.maximum = Some(file_size(value)?);
                        }
                        _ => return Err(Error::Encoding),
                    }
                }
                if !details {
                    return Err(Error::Encoding);
                }
            }
            while !data.is_empty() {
                let (tag, _) = take_file_property(&mut data)?;
                if !private_tag(tag) || matches!(tag, 0xc0..=0xc2) {
                    return Err(Error::Unsupported);
                }
            }
        }
        None if ber.is_none() => (),
        _ => return Err(Error::Unsupported),
    }
    if !fields.is_empty() {
        return Err(Error::Encoding);
    }
    Ok(Parameters {
        fid,
        life_cycle: *life_cycle,
        arr,
        compact_rule,
        directory: data,
        ber,
    })
}

fn private_tag(tag: u16) -> bool {
    let first = if tag > 255 { tag >> 8 } else { tag };
    first & 0xc0 == 0xc0
}

/// Decode the TS 102 221 PIN status template while preserving optional usage qualifiers.
pub(super) fn directory_fields(kind: u8, mut pins: &[u8]) -> Result<DirectoryFields<'_>> {
    let bitmap = required(&mut pins, 0x90)?;
    let pin_objects = pins;
    let mut references = Vec::new();
    while !pins.is_empty() {
        let qualifier = pins.first() == Some(&0x95);
        if qualifier && !matches!(required(&mut pins, 0x95)?, [] | [0 | 8]) {
            return Err(Error::Unsupported);
        }
        let [key @ (1..=8 | 0x0a..=0x0e | 0x11 | 0x81..=0x88 | 0x8a..=0x8e)] =
            required(&mut pins, 0x83)?
        else {
            return Err(Error::Unsupported);
        };
        if references.contains(key) || (*key == 0x11 && !qualifier) {
            return Err(Error::Encoding);
        }
        references.push(*key);
    }
    let used = references.len() % 8;
    if bitmap.len() != references.len().div_ceil(8)
        || (used > 0 && bitmap.last().is_some_and(|b| b & (0xff >> used) != 0))
    {
        return Err(Error::Encoding);
    }
    Ok(DirectoryFields {
        kind,
        name: None,
        references,
        pin_objects,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Table 4 orders the access rule before the size. Rejecting unknown types is
    // essential here because SAIP file definitions also carry vendor metadata.
    #[test]
    fn validate_create_fields_before_using_saip_initialization() {
        let ef = [
            0x82, 2, 0x41, 0x21, 0x83, 2, 0x4f, 1, 0x8a, 1, 5, 0x8b, 3, 0x2f, 6, 2, 0x80, 2, 0, 4,
        ];
        assert_eq!(parse(&ef).unwrap().fid, 0x4f01);
        for (offset, byte) in [(2, 0x43), (3, 0), (10, 2), (11, 0x8c), (15, 0), (16, 0x81)] {
            let mut malformed = ef;
            malformed[offset] = byte;
            assert!(parse(&malformed).is_err());
        }
        for suffix in [
            &[0x85, 2, 0x80, 0xff][..],
            &[0xa5, 7, 0xc1, 1, 0x11, 0xdf, 0x81, 1, 0],
        ] {
            assert!(parse(&[ef.as_slice(), suffix].concat()).is_ok());
        }
        for suffix in [&[0xc7, 0][..], &[0x80, 1, 1], &[0xa5, 4, 0xc1, 0, 0xc2, 0]] {
            assert!(parse(&[ef.as_slice(), suffix].concat()).is_err());
        }
    }

    #[test]
    fn ber_create_accepts_unsigned_limits_and_requires_der_file_details() {
        let mut fcp = [
            0x82, 2, 0x79, 0x21, 0x83, 2, 0x4f, 1, 0x8a, 1, 5, 0x8b, 3, 0x2f, 6, 2, 0x80, 2, 0,
            0x80, 0xa5, 7, 0x86, 2, 0xff, 0xff, 0x84, 1, 1,
        ];
        let limits = parse(&fcp).unwrap().ber.unwrap();
        assert_eq!(limits.reserved, 128);
        assert_eq!(limits.maximum, Some(65535));
        *fcp.last_mut().unwrap() = 0;
        assert!(parse(&fcp).is_err());
    }

    #[test]
    fn pin_status_requires_unique_keys_and_a_matching_bitmap() {
        let empty = directory_fields(0x78, &[0x90, 0]).unwrap();
        assert!(empty.references.is_empty());
        assert!(empty.pin_objects.is_empty());
        assert!(directory_fields(0x78, &[]).is_err());
        assert!(directory_fields(0x78, &[0x90, 1, 0]).is_err());
        let good = [0x90, 1, 0x80, 0x95, 1, 8, 0x83, 1, 1];
        let result = directory_fields(0x78, &good).unwrap();
        assert_eq!(result.references, [1]);
        assert_eq!(result.pin_objects, &good[3..]);
        let mut invalid = good;
        invalid[2] |= 1;
        assert!(directory_fields(0x78, &invalid).is_err());
        assert!(directory_fields(0x78, &[&good[..], &[0x83, 1, 1]].concat()).is_err());
        assert!(directory_fields(0x78, &[0x90, 1, 0x80, 0x83, 1, 0x11]).is_err());
    }
}
