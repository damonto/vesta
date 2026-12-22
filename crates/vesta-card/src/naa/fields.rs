//! MSB-first OTASP fields with size and parameter rejection codes (C.S0016-D).
#[derive(Clone)]
pub(super) struct Fields<'a> {
    bytes: &'a [u8],
    bit: usize,
    end: usize,
}

impl<'a> Fields<'a> {
    pub(super) fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            bit: 0,
            end: bytes.len() * 8,
        }
    }

    pub(super) fn read(&mut self, width: usize) -> Result<u8, u8> {
        debug_assert!(width <= 8);
        Ok(self.read_word(width)? as u8)
    }

    pub(super) fn read_word(&mut self, width: usize) -> Result<u32, u8> {
        debug_assert!(width <= 32);
        if width > self.end - self.bit {
            return Err(2);
        }
        let mut value = 0;
        for _ in 0..width {
            let byte = self.bytes[self.bit / 8];
            value = value << 1 | u32::from(byte >> (7 - self.bit % 8) & 1);
            self.bit += 1;
        }
        Ok(value)
    }

    pub(super) fn skip(&mut self, width: usize) -> Result<(), u8> {
        if width > self.end - self.bit {
            return Err(2);
        }
        self.bit += width;
        Ok(())
    }

    /// A length-delimited field may start between octets in its parent.
    pub(super) fn take(&mut self, width: usize) -> Result<Self, u8> {
        let bit = self.bit;
        self.skip(width)?;
        Ok(Self {
            bytes: self.bytes,
            bit,
            end: self.bit,
        })
    }

    pub(super) fn padding(&mut self) -> Result<(), u8> {
        self.padding_from(0)
    }

    pub(super) fn position(&self) -> usize {
        self.bit
    }

    pub(super) fn padding_from(&mut self, start: usize) -> Result<(), u8> {
        let width = (8 - (self.bit - start) % 8) % 8;
        (self.read(width)? == 0).then_some(()).ok_or(4)
    }

    pub(super) fn finish(mut self) -> Result<(), u8> {
        let remaining = self.end - self.bit;
        if remaining > 7 {
            return Err(2);
        }
        (self.read(remaining)? == 0).then_some(()).ok_or(4)
    }
}

/// Builds MSB-first response fields, zero-filling the last partial octet.
#[derive(Default)]
pub(super) struct FieldWriter {
    bytes: alloc::vec::Vec<u8>,
    used: usize,
}

impl FieldWriter {
    pub(super) fn push(&mut self, width: usize, value: u32) {
        debug_assert!(width <= 32 && (width == 32 || value >> width == 0));
        for shift in (0..width).rev() {
            if self.used == 0 {
                self.bytes.push(0);
            }
            let byte = self.bytes.last_mut().expect("octet allocated above");
            *byte |= (((value >> shift) & 1) as u8) << (7 - self.used);
            self.used = (self.used + 1) % 8;
        }
    }

    pub(super) fn finish(self) -> alloc::vec::Vec<u8> {
        self.bytes
    }
}
