//! Java Card Checksum uses a zero initial register and a complemented result.
#[derive(Clone, Copy)]
pub(crate) enum ChecksumState {
    Crc16(u16),
    Crc32(u32),
}

impl ChecksumState {
    pub(super) fn new(algorithm: i16) -> Option<Self> {
        match algorithm {
            1 => Some(Self::Crc16(0)),
            2 => Some(Self::Crc32(0)),
            _ => None,
        }
    }

    pub(super) fn algorithm(self) -> i16 {
        match self {
            Self::Crc16(_) => 1,
            Self::Crc32(_) => 2,
        }
    }

    pub(super) fn length(self) -> usize {
        match self {
            Self::Crc16(_) => 2,
            Self::Crc32(_) => 4,
        }
    }

    pub(super) fn init(&mut self, seed: &[u8]) -> bool {
        match (self, seed) {
            (Self::Crc16(crc), &[hi, lo]) => *crc = u16::from_be_bytes([hi, lo]),
            (Self::Crc32(crc), &[a, b, c, d]) => {
                *crc = u32::from_be_bytes([a, b, c, d]).reverse_bits()
            }
            _ => return false,
        }
        true
    }

    pub(super) fn update(&mut self, input: &[u8]) {
        match self {
            Self::Crc16(crc) => {
                for &byte in input {
                    *crc ^= u16::from(byte) << 8;
                    for _ in 0..8 {
                        *crc = (*crc << 1) ^ if *crc & 0x8000 != 0 { 0x1021 } else { 0 };
                    }
                }
            }
            Self::Crc32(crc) => {
                // Reflected form of 0x04c11db7; the register is already in output bit order.
                for &byte in input {
                    *crc ^= u32::from(byte);
                    for _ in 0..8 {
                        *crc = (*crc >> 1) ^ if *crc & 1 != 0 { 0xedb88320 } else { 0 };
                    }
                }
            }
        }
    }

    pub(super) fn finalize_reset(&mut self, output: &mut [u8]) {
        match self {
            Self::Crc16(crc) => output.copy_from_slice(&(!core::mem::take(crc)).to_be_bytes()),
            Self::Crc32(crc) => output.copy_from_slice(&(!core::mem::take(crc)).to_be_bytes()),
        }
    }

    pub(super) fn reset(&mut self) {
        match self {
            Self::Crc16(crc) => *crc = 0,
            Self::Crc32(crc) => *crc = 0,
        }
    }
}
