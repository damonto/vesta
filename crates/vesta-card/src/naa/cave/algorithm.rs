//! 3GPP2 S.S0053-0 v2.0 §§2.1, 2.3–2.5. The running register file and
//! offsets belong to one invocation on one subscription.
use zeroize::{Zeroize, Zeroizing};

// S.S0053-0 exhibit 2-5, in row order.
const TABLE: [u8; 256] = [
    0xd9, 0x23, 0x5f, 0xe6, 0xca, 0x68, 0x97, 0xb0, 0x7b, 0xf2, 0x0c, 0x34, 0x11, 0xa5, 0x8d, 0x4e,
    0x0a, 0x46, 0x77, 0x8d, 0x10, 0x9f, 0x5e, 0x62, 0xf1, 0x34, 0xec, 0xa5, 0xc9, 0xb3, 0xd8, 0x2b,
    0x59, 0x47, 0xe3, 0xd2, 0xff, 0xae, 0x64, 0xca, 0x15, 0x8b, 0x7d, 0x38, 0x21, 0xbc, 0x96, 0x00,
    0x49, 0x56, 0x23, 0x15, 0x97, 0xe4, 0xcb, 0x6f, 0xf2, 0x70, 0x3c, 0x88, 0xba, 0xd1, 0x0d, 0xae,
    0xe2, 0x38, 0xba, 0x44, 0x9f, 0x83, 0x5d, 0x1c, 0xde, 0xab, 0xc7, 0x65, 0xf1, 0x76, 0x09, 0x20,
    0x86, 0xbd, 0x0a, 0xf1, 0x3c, 0xa7, 0x29, 0x93, 0xcb, 0x45, 0x5f, 0xe8, 0x10, 0x74, 0x62, 0xde,
    0xb8, 0x77, 0x80, 0xd1, 0x12, 0x26, 0xac, 0x6d, 0xe9, 0xcf, 0xf3, 0x54, 0x3a, 0x0b, 0x95, 0x4e,
    0xb1, 0x30, 0xa4, 0x96, 0xf8, 0x57, 0x49, 0x8e, 0x05, 0x1f, 0x62, 0x7c, 0xc3, 0x2b, 0xda, 0xed,
    0xbb, 0x86, 0x0d, 0x7a, 0x97, 0x13, 0x6c, 0x4e, 0x51, 0x30, 0xe5, 0xf2, 0x2f, 0xd8, 0xc4, 0xa9,
    0x91, 0x76, 0xf0, 0x17, 0x43, 0x38, 0x29, 0x84, 0xa2, 0xdb, 0xef, 0x65, 0x5e, 0xca, 0x0d, 0xbc,
    0xe7, 0xfa, 0xd8, 0x81, 0x6f, 0x00, 0x14, 0x42, 0x25, 0x7c, 0x5d, 0xc9, 0x9e, 0xb6, 0x33, 0xab,
    0x5a, 0x6f, 0x9b, 0xd9, 0xfe, 0x71, 0x44, 0xc5, 0x37, 0xa2, 0x88, 0x2d, 0x00, 0xb6, 0x13, 0xec,
    0x4e, 0x96, 0xa8, 0x5a, 0xb5, 0xd7, 0xc3, 0x8d, 0x3f, 0xf2, 0xec, 0x04, 0x60, 0x71, 0x1b, 0x29,
    0x04, 0x79, 0xe3, 0xc7, 0x1b, 0x66, 0x81, 0x4a, 0x25, 0x9d, 0xdc, 0x5f, 0x3e, 0xb0, 0xf8, 0xa2,
    0x91, 0x34, 0xf6, 0x5c, 0x67, 0x89, 0x73, 0x05, 0x22, 0xaa, 0xcb, 0xee, 0xbf, 0x18, 0xd0, 0x4d,
    0xf5, 0x36, 0xae, 0x01, 0x2f, 0x94, 0xc3, 0x49, 0x8b, 0xbd, 0x58, 0x12, 0xe0, 0x77, 0x6c, 0xda,
];

pub(super) struct Registers {
    mixing: [u8; 16],
    lfsr: u32,
    offsets: [u8; 2],
}

impl Drop for Registers {
    fn drop(&mut self) {
        self.mixing.zeroize();
        self.lfsr.zeroize();
        self.offsets.zeroize();
    }
}

impl Registers {
    fn load(&mut self, key: &[u8; 8], random: u32, data: [u8; 3], esn: [u8; 4]) {
        let (a, b) = key.split_at(4);
        self.lfsr ^= u32::from_be_bytes(core::array::from_fn(|i| a[i] ^ b[i]));
        if self.lfsr == 0 {
            self.lfsr = random;
        }
        self.mixing[..8].copy_from_slice(key);
        self.mixing[8] = 0xc7;
        self.mixing[9..12].copy_from_slice(&data);
        self.mixing[12..].copy_from_slice(&esn);
    }

    pub(super) fn calculate(key: &[u8; 8], random: [u8; 4], data: [u8; 3], esn: [u8; 4]) -> Self {
        let random = u32::from_be_bytes(random);
        let mut state = Self {
            mixing: [0; 16],
            lfsr: random,
            offsets: [128; 2],
        };
        state.load(key, random, data, esn);
        state.rounds(8);
        state
    }

    fn cycle(&mut self) {
        let feedback = (self.lfsr ^ (self.lfsr >> 1) ^ (self.lfsr >> 2) ^ (self.lfsr >> 22)) & 1;
        self.lfsr = (self.lfsr >> 1) | (feedback << 31);
    }

    fn nibble(&mut self, register: u8, high: bool) -> u8 {
        let (index, shift, mask) = if high { (1, 16, 0xf0) } else { (0, 24, 0x0f) };
        let mut nibble = 0;
        for _ in 0..32 {
            let offset = self.offsets[index].wrapping_add((self.lfsr >> shift) as u8 ^ register);
            self.offsets[index] = offset;
            nibble = TABLE[usize::from(offset)] & mask;
            if nibble != register & mask {
                return nibble;
            }
            self.cycle();
        }
        // The escape increments byte D without carrying into C.
        self.lfsr = (self.lfsr & !0xff) | u32::from((self.lfsr as u8).wrapping_add(1));
        nibble
    }

    fn rounds(&mut self, count: usize) {
        for row in TABLE.as_chunks::<16>().0.iter().take(count).rev() {
            let first = self.mixing[0];
            for i in 0..16 {
                let register = self.mixing[i];
                let low = self.nibble(register, false);
                let high = self.nibble(register, true);
                let next = self.mixing.get(i + 1).copied().unwrap_or(first);
                self.mixing[i] = next ^ (low | high);
                self.cycle();
            }
            let rotated = Zeroizing::new(
                u128::from_be_bytes(self.mixing)
                    .rotate_right(1)
                    .to_be_bytes(),
            );
            for (&value, &destination) in rotated.iter().zip(row) {
                self.mixing[usize::from(destination & 15)] = value;
            }
        }
    }

    pub(super) fn signature(&self) -> [u8; 3] {
        let r = &self.mixing;
        [(r[0] ^ r[13]) & 3, r[1] ^ r[14], r[2] ^ r[15]]
    }

    pub(super) fn shared_secret(&self) -> Zeroizing<[u8; 16]> {
        Zeroizing::new(self.mixing)
    }

    /// Continue from the post-signature LFSR and offsets. Store the CMEA
    /// key followed by the complete mask, so later VPM range reads are stable.
    pub(super) fn key_and_vpm(
        mut self,
        ssd_b: &[u8; 8],
        random: [u8; 4],
        data: [u8; 3],
        esn: [u8; 4],
    ) -> Zeroizing<[u8; 73]> {
        let random = u32::from_be_bytes(random);
        self.load(ssd_b, random, data, esn);
        self.rounds(8);
        let mut output = Zeroizing::new([0; 73]);
        let (key, mask) = output.split_at_mut(8);
        for block in key.as_chunks_mut::<4>().0 {
            self.roll(random);
            for (i, value) in block.iter_mut().enumerate() {
                *value = self.mixing[i + 4] ^ self.mixing[i + 8];
            }
        }
        for block in mask.chunks_mut(6) {
            self.roll(random);
            for (i, value) in block.iter_mut().enumerate() {
                *value = self.mixing[i + 2] ^ self.mixing[i + 8];
            }
        }
        output
    }

    fn roll(&mut self, random: u32) {
        let r = &self.mixing;
        self.lfsr = u32::from_be_bytes([r[0], r[1], r[14], r[15]]);
        if self.lfsr == 0 {
            self.lfsr = random;
        }
        self.rounds(4);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // S.S0053-0 v2.0 §3.1. The two signatures continue with different
    // saved register states, although they share the same SSD and ESN.
    #[test]
    fn published_shared_secret_signature_key_and_voice_mask() {
        let esn = [0xd7, 0x5a, 0x96, 0xec];
        let data = [0x79, 0x29, 0x71];
        let ssd = Registers::calculate(
            &0xc442_f56b_e9e1_7158_u64.to_be_bytes(),
            0xaa05_895c_u32.to_be_bytes(),
            [0x4d, 0x18, 0xee],
            esn,
        )
        .shared_secret();
        assert_eq!(*ssd, 0xcc3812949f4dcd0d31050234580e63b4_u128.to_be_bytes());
        let (ssd_a, ssd_b) = ssd.as_chunks::<8>().0.split_at(1);
        let challenge = 0x34a2_b05f_u32.to_be_bytes();
        let registers = Registers::calculate(&ssd_a[0], challenge, data, esn);
        assert_eq!(registers.signature(), [3, 0x66, 0xf6]);
        let result = registers.key_and_vpm(&ssd_b[0], challenge, data, esn);
        assert_eq!(result[..8], 0xa07b_1cd1_0275_6914_u64.to_be_bytes());
        assert_eq!(
            result[8..],
            [
                0x18, 0x93, 0x94, 0x82, 0x4a, 0x1a, 0x2f, 0x99, 0xa5, 0x39, 0xf9, 0x5b, 0x4d, 0x22,
                0xd5, 0x7c, 0xee, 0x32, 0xac, 0x21, 0x6b, 0x26, 0x0d, 0x36, 0xa7, 0xc9, 0x63, 0x88,
                0x57, 0x8c, 0xb9, 0x57, 0xe2, 0xd6, 0xca, 0x1d, 0x77, 0xb6, 0x1f, 0xd5, 0xc7, 0x1a,
                0x73, 0xa4, 0x17, 0xb2, 0x12, 0x1e, 0x95, 0x34, 0x70, 0xe3, 0x9b, 0xca, 0x3f, 0xd0,
                0x50, 0xbe, 0x4f, 0xd6, 0x47, 0x80, 0xcc, 0xb8, 0xdf,
            ]
        );
        let challenge = 0x5375_df99_u32.to_be_bytes();
        let registers = Registers::calculate(&ssd_a[0], challenge, data, esn);
        assert_eq!(registers.signature(), [0, 0x25, 0x5a]);
        let result = registers.key_and_vpm(&ssd_b[0], challenge, data, esn);
        assert_eq!(result[..8], 0xf006_a85a_05cd_b32a_u64.to_be_bytes());
    }
}
