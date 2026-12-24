//! Reader-side PIN verification for CCID Secure commands.
use zeroize::Zeroizing;

/// UICC PIN supplied by the Linux lab operator for simulated reader-side verification.
pub struct ReaderPin(Zeroizing<Vec<u8>>);

impl ReaderPin {
    pub fn new(digits: &[u8]) -> std::io::Result<Self> {
        if !(4..=8).contains(&digits.len()) || !digits.iter().all(u8::is_ascii_digit) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "expected 4 to 8 PIN digits",
            ));
        }
        Ok(Self(Zeroizing::new(digits.to_vec())))
    }

    // CCID §6.1.11.2 and §8.1.5, left-justified ASCII in the UICC eight-byte field.
    pub(super) fn verify(&self, data: &[u8]) -> Result<Zeroizing<Vec<u8>>, u8> {
        let (header, apdu) = data.split_first_chunk::<15>().ok_or(1u8)?;
        // bError identifies the invalid field by its byte offset in the CCID frame.
        let &[operation, _, format, block, length_format, max, min, validation, messages, ..] =
            header;
        if operation != 0 {
            return Err(10);
        }
        if !matches!(format, 2 | 0x82) {
            return Err(12);
        }
        if block != 8 {
            return Err(13);
        }
        if length_format != 0 {
            return Err(14);
        }
        if !(1..=8).contains(&max) || min > max {
            return Err(15);
        }
        if !(1..=7).contains(&validation) {
            return Err(17);
        }
        if !matches!(messages, 0 | 0xff) {
            return Err(18);
        }
        // Plain interindustry VERIFY on a basic or supplementary logical channel.
        let [0x00..=0x03 | 0x40..=0x4f, 0x20, 0, _, 8, field @ ..] = apdu else {
            return Err(1);
        };
        if field != [0xff; 8] {
            return Err(1);
        }
        if !(usize::from(min)..=usize::from(max)).contains(&self.0.len()) {
            return Err(0xef);
        }
        let mut command = Zeroizing::new(apdu.to_vec());
        command[5..5 + self.0.len()].copy_from_slice(&self.0);
        Ok(command)
    }
}
