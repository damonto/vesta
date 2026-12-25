//! TS 35.231 §6, with output sizes provisioned by TCA PE-AKAParameter.
use super::{fixed, Context, Outputs};
use alloc::vec::Vec;
use vesta_card::Result;
use vesta_card::Sw;
use zeroize::Zeroize;

#[derive(Clone)]
pub struct Tuak {
    pub key: Vec<u8>,
    topc: [u8; 32],
    res_len: usize,
    pub(super) mac_len: usize,
    key_output_len: usize,
    pub(super) iterations: u8,
}

impl Drop for Tuak {
    fn drop(&mut self) {
        self.key.zeroize();
        self.topc.zeroize();
    }
}

impl Tuak {
    pub fn new(key: &[u8], topc: &[u8], options: u8) -> Result<Self> {
        let res = options & 7;
        let mac = (options >> 3) & 7;
        if !matches!(key.len(), 16 | 32) || options & 0x80 != 0 || res > 3 || mac > 2 {
            return Err(Sw::DATA);
        }
        Ok(Self {
            topc: fixed(topc)?,
            key: key.to_vec(),
            res_len: 4 << res,
            mac_len: 8 << mac,
            key_output_len: 16 << ((options >> 6) & 1),
            iterations: 1,
        })
    }

    pub(super) fn supports(&self, context: &Context<'_>, gsm_key_service: bool) -> bool {
        // TS 33.102 c2 accepts at most 128 bits of RES; c3 takes two
        // 128-bit keys. GBA_U and CSIM 3G Access AKA use the standard quintet.
        match context {
            Context::Umts => !gsm_key_service || self.key_output_len == 16,
            Context::Gsm => self.key_output_len == 16 && self.res_len <= 16,
            Context::Bootstrap(_) | Context::Csim => {
                self.key_output_len == 16 && self.res_len <= 16 && self.mac_len == 8
            }
        }
    }
    fn permutation(
        &self,
        domain: u8,
        rand: [u8; 16],
        amf: [u8; 2],
        sqn: [u8; 6],
        mac_s: &[u8],
    ) -> [u8; 200] {
        // TUAK reverses the byte order within each input field. Keccak lanes
        // are little-endian independent of the host machine's byte order.
        let mut input = [0u8; 200];
        let instance = [domain | u8::from(self.key.len() == 32)];
        let fields = [
            &self.topc[..],
            &instance,
            b"TUAK1.0",
            &rand,
            &amf,
            &sqn,
            &self.key,
        ];
        for (byte, value) in input
            .iter_mut()
            .zip(fields.iter().flat_map(|field| field.iter().rev()))
        {
            *byte = *value;
        }
        if mac_s.is_empty() {
            input[96] = 0x1f;
        } else {
            for (dest, src) in input[96..128].iter_mut().zip(mac_s.iter().rev()) {
                *dest = *src;
            }
            input[128] = 0x1f;
        }
        input[135] = 0x80;
        let mut lanes: [u64; 25] = core::array::from_fn(|i| {
            u64::from_le_bytes(input[8 * i..8 * i + 8].try_into().unwrap())
        });
        keccak::Keccak::new().with_f1600(|f1600| {
            for _ in 0..self.iterations {
                f1600(&mut lanes);
            }
        });
        for (chunk, lane) in input.as_chunks_mut::<8>().0.iter_mut().zip(&lanes) {
            chunk.copy_from_slice(&lane.to_le_bytes());
        }
        lanes.zeroize();
        input
    }
    pub(super) fn enhanced_ak(&self, rand: [u8; 16], mac_s: &[u8]) -> [u8; 6] {
        debug_assert_eq!(mac_s.len(), self.mac_len);
        let mut state = self.permutation(0xc0 | self.mac_len as u8, rand, [0; 2], [0; 6], mac_s);
        let ak = extract(&state, 96);
        state.zeroize();
        ak
    }
    pub fn outputs(&self, rand: [u8; 16]) -> Outputs {
        let long_keys = if self.key_output_len == 32 { 0x06 } else { 0 };
        let domain = 0x40 | (self.res_len as u8 & 0x38) | long_keys;
        let mut state = self.permutation(domain, rand, [0; 2], [0; 6], &[]);
        let mut star = self.permutation(0xc0, rand, [0; 2], [0; 6], &[]);
        let out = Outputs {
            res: state[..self.res_len].iter().rev().copied().collect(),
            ck: state[32..32 + self.key_output_len]
                .iter()
                .rev()
                .copied()
                .collect(),
            ik: state[64..64 + self.key_output_len]
                .iter()
                .rev()
                .copied()
                .collect(),
            ak: extract(&state, 96),
            ak_star: extract(&star, 96),
        };
        state.zeroize();
        star.zeroize();
        out
    }
    pub fn mac(&self, rand: [u8; 16], sqn: [u8; 6], amf: [u8; 2], resync: bool) -> Vec<u8> {
        let domain = self.mac_len as u8 | if resync { 0x80 } else { 0 };
        let mut state = self.permutation(domain, rand, amf, sqn, &[]);
        let mac = state[..self.mac_len].iter().rev().copied().collect();
        state.zeroize();
        mac
    }
}
fn extract<const N: usize>(state: &[u8; 200], offset: usize) -> [u8; N] {
    core::array::from_fn(|i| state[offset + N - 1 - i])
}
