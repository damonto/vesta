use zeroize::Zeroizing;

// FIPS 186-2 change notice 1 with the SHA-1 compression function, RFC 4186 Appendix B.
pub(super) fn expand(seed: &[u8; 20]) -> Zeroizing<[u8; 160]> {
    let mut xkey = Zeroizing::new([0; 64]);
    xkey[..20].copy_from_slice(seed);
    let mut output = Zeroizing::new([0; 160]);
    for w in output.as_chunks_mut::<20>().0 {
        let mut state =
            Zeroizing::new([0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0]);
        sha1::block_api::compress(&mut state, core::slice::from_ref(&*xkey));
        for (part, word) in w.as_chunks_mut::<4>().0.iter_mut().zip(state.iter()) {
            part.copy_from_slice(&word.to_be_bytes());
        }
        let mut carry = 1u16;
        for (byte, add) in xkey[..20].iter_mut().zip(w.iter()).rev() {
            let sum = u16::from(*byte) + u16::from(*add) + carry;
            *byte = sum as u8;
            carry = sum >> 8;
        }
    }
    output
}
