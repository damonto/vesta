//! C.S0016-D §§4.5.7.2–3. Downloaded NAI entries are packed MSB first.
use super::fields::Fields;

impl Fields<'_> {
    fn mobile_auth(&mut self, supported: u8, mismatch: u8) -> Result<(), u8> {
        match self.read(4)? {
            0 => (),
            1 if supported & 0x80 != 0 => (),
            _ => return Err(mismatch),
        }
        if self.read(1)? != 0 {
            self.skip(32)?;
        }
        Ok(())
    }
}

/// Return the OTASP result code for a syntactically valid DOWNLOAD APDU.
/// The caller checks EF structure and service availability before entry.
pub(super) fn validate(data: &[u8], caps: &[u8], mobile: bool) -> Result<(), u8> {
    let mut capability = Fields::new(caps);
    let max_entries = capability.read(4)?;
    let max_length = capability.read(8)?;
    capability.skip(5)?;
    let algorithm = capability.read(8)?;
    let home_algorithm = if mobile {
        capability.skip(5)?;
        capability.read(8)?
    } else {
        0
    };
    let mut fields = Fields::new(data);
    if mobile && fields.read(1)? != 0 {
        fields.skip(11)?;
    }
    let limit_error = if mobile { 0x15 } else { 0x13 };
    let count = fields.read(4)?;
    if count > max_entries {
        return Err(limit_error);
    }
    let mut seen = 0u16;
    for _ in 0..count {
        let index = fields.read(4)?;
        if index >= max_entries {
            return Err(limit_error);
        }
        let bit = 1u16 << index;
        if seen & bit != 0 {
            return Err(4);
        }
        seen |= bit;
        let length = fields.read(8)?;
        if length > max_length {
            return Err(if mobile { 0x16 } else { 0x14 });
        }
        for _ in 0..length {
            if !fields.read(8)?.is_ascii() {
                return Err(4);
            }
        }
        if mobile {
            // Reverse tunnelling flag and three IPv4 addresses.
            fields.skip(1 + 3 * 32)?;
            fields.mobile_auth(algorithm, 0x1b)?;
            fields.mobile_auth(home_algorithm, 0x1c)?;
        } else {
            let required = match fields.read(4)? {
                0 => 0,
                1 => 0x80,
                2 => 0x40,
                3 => 0xc0,
                _ => return Err(4),
            };
            if algorithm & required != required {
                return Err(4);
            }
        }
    }
    fields.finish()
}

#[cfg(test)]
mod tests {
    use super::validate;

    #[test]
    fn mobile_ip_retry_fields_and_two_optional_spis() {
        // Retry tuple (1, 2, 3), one NAI "a@b", addresses 1, 2, 3,
        // and two MD5 SPIs (42 and 99).
        let profile = [
            0xa8, 0x31, 0x00, 0x36, 0x14, 0x06, 0x20, 0, 0, 0, 0x08, 0, 0, 0, 0x10, 0, 0, 0, 0x18,
            0xc0, 0, 0, 0x0a, 0x86, 0, 0, 0, 0xc6,
        ];
        let caps = [0x64, 0x88, 0x40, 0x42, 0];
        assert_eq!(validate(&profile, &caps, true), Ok(()));
        assert_eq!(validate(&profile[..27], &caps, true), Err(2));
        let mut caps = caps;
        caps[3] &= !2;
        assert_eq!(validate(&profile, &caps, true), Err(0x1c));
        caps[2] &= !0x40;
        assert_eq!(validate(&profile, &caps, true), Err(0x1b));
    }

    #[test]
    fn simple_ip_rejects_bad_lengths_indices_and_spare_bits() {
        let caps = [0x64, 0x88, 0x60, 0];
        let profile = [0x15, 3, b'a', b'@', b'b', 0x30];
        assert_eq!(validate(&profile, &caps, false), Ok(()));
        let mut bad = profile;
        bad[0] = 0x16;
        assert_eq!(validate(&bad, &caps, false), Err(0x13));
        bad = profile;
        bad[1] = 73;
        assert_eq!(validate(&bad, &caps, false), Err(0x14));
        bad = profile;
        bad[5] |= 1;
        assert_eq!(validate(&bad, &caps, false), Err(4));
    }
}
