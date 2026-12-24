//! 3GPP2 S.S0078-B f0, f3 and UMAC, and S.S0055-A f11.
use zeroize::Zeroizing;

/// The standard takes the first 64 bits of (A·X + B) modulo x^160+x^5+x^3+x^2+1.
fn whiten(digest: &[u32; 5]) -> Zeroizing<[u8; 8]> {
    const A: [u32; 5] = [0x9de9c9c8, 0xefd57811, 0x48231401, 0x901f2d49, 0x3f4c6365];
    const B_HIGH: u64 = 0x75ef_d15c_4b8f_8f51;
    let mut product = Zeroizing::new([0u32; 5]);
    for &word in digest {
        for bit in (0..32).rev() {
            let mask = 0u32.wrapping_sub((word >> bit) & 1);
            let mut carry = 0;
            for (limb, coefficient) in product.iter_mut().zip(A).rev() {
                let next = *limb >> 31;
                *limb = ((*limb << 1) | carry) ^ (coefficient & mask);
                carry = next;
            }
            product[4] ^= 0x2d & 0u32.wrapping_sub(carry);
        }
    }
    let high = (u64::from(product[0]) << 32) | u64::from(product[1]);
    Zeroizing::new((high ^ B_HIGH).to_be_bytes())
}

fn keyed_state(seed: &[u8; 16], block: &[u8; 64]) -> Zeroizing<[u32; 5]> {
    let mut state = Zeroizing::new([0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0]);
    for (word, bytes) in state.iter_mut().zip(seed.as_chunks::<4>().0) {
        *word ^= u32::from_be_bytes(*bytes);
    }
    sha1::block_api::compress(&mut state, core::slice::from_ref(block));
    state
}

fn compress(seed: &[u8; 16], block: &[u8; 64]) -> Zeroizing<[u8; 8]> {
    whiten(&keyed_state(seed, block))
}

/// S.S0078-B §2.1.2.3, with a 32-bit MAC-I as specified in C.S0023-C §4.12.1.
pub(in crate::naa) fn umac(key: &[u8; 16], mac_i: &[u8; 4]) -> [u8; 4] {
    let mut block = [0; 64];
    block[..4].copy_from_slice(mac_i);
    block[4] = 0x80;
    keyed_state(key, &block)[0].to_be_bytes()
}

fn payload(function: u8, family: &[u8; 4]) -> [u8; 64] {
    let mut block = [0x5c; 64];
    block[11] ^= function;
    for (byte, key) in block[12..16].iter_mut().zip(family) {
        *byte ^= key;
    }
    block
}

pub(super) fn f0(seed: &[u8; 16], family: &[u8; 4], counter: u64) -> Zeroizing<[u8; 8]> {
    let mut block = payload(0x41, family);
    for chunk in block.as_chunks_mut::<16>().0 {
        for (byte, count) in chunk.iter_mut().zip(counter.to_be_bytes()) {
            *byte ^= count;
        }
    }
    compress(seed, &block)
}

pub(in crate::naa) fn f3(
    key: &[u8; 16],
    family: &[u8; 4],
    random: &[u8; 16],
) -> Zeroizing<[u8; 16]> {
    derive_128(0x45, key, family, random)
}

/// S.S0055-A §2.2.2.10, using the subscriber's active 128-bit 3G Access key.
pub(in crate::naa) fn f11(
    key: &[u8; 16],
    family: &[u8; 4],
    random: &[u8; 16],
) -> Zeroizing<[u8; 16]> {
    derive_128(0x50, key, family, random)
}

fn derive_128(
    function: u8,
    key: &[u8; 16],
    family: &[u8; 4],
    random: &[u8; 16],
) -> Zeroizing<[u8; 16]> {
    let mut block = payload(function, family);
    for (byte, salt) in block[24..40].iter_mut().zip(random) {
        *byte ^= salt;
    }
    let mut result = Zeroizing::new([0; 16]);
    result[..8].copy_from_slice(compress(key, &block).as_slice());
    for byte in block[3..].iter_mut().step_by(16) {
        *byte ^= 1;
    }
    result[8..].copy_from_slice(compress(key, &block).as_slice());
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn published_f0_vector() {
        let seed = 0xb0ab_b99d_6ac6_a74e_b98e_b6c2_dab1_a551u128.to_be_bytes();
        // S.S0078-B Exhibit 4-3 combines consecutive invocations into RAND.
        assert_eq!(
            *f0(&seed, b"AHAG", 0),
            0x4b05_2b20_e2a0_6c8fu64.to_be_bytes()
        );
        assert_eq!(
            *f0(&seed, b"AHAG", 1),
            0xf700_da51_2b4e_111eu64.to_be_bytes()
        );
    }

    #[test]
    fn published_f11_and_umac_vectors() {
        // S.S0055-A §4.1 and S.S0078-B §4.2.1.
        let key = 0xad1b_5a15_9be8_6b2c_a66c_7ae4_0bba_9b9du128.to_be_bytes();
        let rand = 0x4b05_2b20_e2a0_6c8f_f700_da51_2b4e_111eu128.to_be_bytes();
        let uak = f11(&key, b"AHAG", &rand);
        assert_eq!(
            *uak,
            0x5501_c020_869b_8fef_7a33_bb12_a0d0_2e63u128.to_be_bytes()
        );
        assert_eq!(umac(&uak, &[0, 1, 2, 3]), [0x90, 0x9c, 0x1d, 0xca]);
        let mut block = [0; 64];
        block[..20].copy_from_slice(&[
            0x70, 0x3b, 0xde, 0xd1, 0x34, 0x3d, 0x73, 0xe9, 0x80, 0xe7, 0x6a, 0x22, 0x9b, 0xc3,
            0x74, 0xcd, 0x43, 0xbb, 0xc2, 0xe6,
        ]);
        block[20] = 0x80;
        assert_eq!(
            *keyed_state(&uak, &block),
            [0xc10454af, 0x0b8f6b6b, 0x00b43254, 0xc28a5a36, 0x3790ee16]
        );
    }

    #[test]
    fn published_f3_vector() {
        let key = 0xad1b_5a15_9be8_6b2c_a66c_7ae4_0bba_9b9du128.to_be_bytes();
        let random = 0x4b05_2b20_e2a0_6c8f_f700_da51_2b4e_111eu128.to_be_bytes();
        assert_eq!(
            *f3(&key, b"AHAG", &random),
            0x6efd_d832_f6ff_d4dc_a84a_5496_fa6e_2993u128.to_be_bytes()
        );
    }
}
