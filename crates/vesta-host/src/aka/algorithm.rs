//! TS 35.206 MILENAGE and the TS 34.108 conformance-test algorithm.
use crate::{bsp::crypt, der::Result};
use openssl::symm::{Cipher, Mode};
use vesta_card::Sw;
use zeroize::Zeroize;

type Block = [u8; 16];
#[derive(Clone)]
pub(super) struct Milenage {
    pub key: Block,
    pub opc: Block,
    pub rotations: [u8; 5],
    pub constants: [Block; 5],
}
impl Drop for Milenage {
    fn drop(&mut self) {
        self.key.zeroize();
        self.opc.zeroize();
    }
}
#[derive(Clone)]
pub(super) enum Algorithm {
    Milenage(Milenage),
    Tuak(super::tuak::Tuak),
    Test { key: Block, res_len: usize },
}
pub(super) struct Outputs {
    pub res: Vec<u8>,
    pub ck: Vec<u8>,
    pub ik: Vec<u8>,
    pub ak: [u8; 6],
    pub ak_star: [u8; 6],
}
impl Drop for Outputs {
    fn drop(&mut self) {
        self.ck.zeroize();
        self.ik.zeroize();
        self.ak.zeroize();
        self.ak_star.zeroize();
        self.res.zeroize();
    }
}
fn xor(left: Block, right: Block) -> Block {
    core::array::from_fn(|i| left[i] ^ right[i])
}
impl Milenage {
    pub fn new(key: Block, opc: Block) -> Self {
        let constants = [0u128, 1, 2, 4, 8].map(u128::to_be_bytes);
        Self {
            key,
            opc,
            rotations: [64, 0, 32, 64, 96],
            constants,
        }
    }
    fn encrypt(&self, block: Block) -> Result<Block> {
        crypt(
            Cipher::aes_128_ecb(),
            Mode::Encrypt,
            &self.key,
            None,
            &block,
        )?
        .try_into()
        .map_err(|_| Sw::DATA)
    }
    /// C.S0016-D §3.5.8.16 and TS 35.206 §4.1. OPc depends on the current K.
    pub(super) fn set_operator(&mut self, parameter: &[u8; 17]) -> Result<()> {
        self.opc = match *parameter {
            [value @ .., 0] => xor(self.encrypt(value)?, value),
            [value @ .., 0x80] => value,
            _ => return Err(super::STORE),
        };
        Ok(())
    }
    fn round(&self, index: usize, input: Block, extra: Block) -> Result<Block> {
        let rotated = u128::from_be_bytes(xor(input, self.opc))
            .rotate_left(u32::from(self.rotations[index]))
            .to_be_bytes();
        let cipher = self.encrypt(xor(xor(rotated, self.constants[index]), extra))?;
        Ok(xor(cipher, self.opc))
    }
}
impl Algorithm {
    pub(super) fn set_key(&mut self, value: &Block) -> Result<()> {
        let key: &mut Block = match self {
            Self::Milenage(m) => &mut m.key,
            Self::Test { key, .. } => key,
            Self::Tuak(t) => t.key.as_mut_slice().try_into().map_err(|_| super::STORE)?,
        };
        key.copy_from_slice(value);
        Ok(())
    }
    pub fn outputs(&self, rand: Block) -> Result<Outputs> {
        match self {
            Self::Tuak(t) => Ok(t.outputs(rand)),
            Self::Milenage(m) => {
                let temp = m.encrypt(xor(rand, m.opc))?;
                let out2 = m.round(1, temp, [0; 16])?;
                Ok(Outputs {
                    res: out2[8..].into(),
                    ck: m.round(2, temp, [0; 16])?.into(),
                    ik: m.round(3, temp, [0; 16])?.into(),
                    ak: out2[..6].try_into().unwrap(),
                    ak_star: m.round(4, temp, [0; 16])?[..6].try_into().unwrap(),
                })
            }
            Self::Test { key, res_len } => {
                let xd = xor(*key, rand);
                let mut ck = xd;
                ck.rotate_left(1);
                let mut ik = xd;
                ik.rotate_left(2);
                let ak = xd[3..9].try_into().unwrap();
                Ok(Outputs {
                    res: xd[..*res_len].into(),
                    ck: ck.into(),
                    ik: ik.into(),
                    ak,
                    ak_star: ak,
                })
            }
        }
    }
    /// TS 35.249 §§8–9, resynchronisation anonymity key bound to MAC-S.
    pub(super) fn enhanced_ak(&self, rand: Block, mac_s: &[u8]) -> Result<[u8; 6]> {
        match self {
            Self::Milenage(m) => {
                let mac: &[u8; 8] = mac_s.try_into().map_err(|_| Sw::DATA)?;
                let mut input = [0; 16];
                input[..8].copy_from_slice(mac);
                input[8..].copy_from_slice(mac);
                input[0] ^= 0xc0;
                let temp = m.encrypt(xor(rand, m.opc))?;
                let result = m.round(0, input, temp)?;
                Ok(result[..6].try_into().unwrap())
            }
            Self::Tuak(t) => Ok(t.enhanced_ak(rand, mac_s)),
            Self::Test { .. } => Err(Sw::CONDITIONS),
        }
    }
    pub fn mac(&self, rand: Block, sqn: [u8; 6], amf: [u8; 2], resync: bool) -> Result<Vec<u8>> {
        let mut input = [0; 8];
        input[..6].copy_from_slice(&sqn);
        input[6..].copy_from_slice(&amf);
        match self {
            Self::Tuak(t) => Ok(t.mac(rand, sqn, amf, resync)),
            Self::Milenage(m) => {
                let mut in1 = [0; 16];
                in1[..8].copy_from_slice(&input);
                in1[8..].copy_from_slice(&input);
                let temp = m.encrypt(xor(rand, m.opc))?;
                let out = m.round(0, in1, temp)?;
                Ok(if resync { &out[8..] } else { &out[..8] }.into())
            }
            Self::Test { key, .. } => {
                let xd = xor(*key, rand);
                Ok(input.into_iter().zip(xd).map(|(a, b)| a ^ b).collect())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn bytes<const N: usize>(s: &str) -> [u8; N] {
        assert_eq!(s.len(), N * 2);
        core::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
    }
    #[test]
    fn ts_35_232_sets_one_and_two() {
        use super::super::tuak::Tuak;
        let topc = bytes::<32>("bd04d9530e87513c5d837ac2ad954623a8e2330c115305a73eb45d1f40cccbff");
        let t = Tuak::new(&[0xab; 16], &topc, 0).unwrap();
        let rand = [0x42; 16];
        assert_eq!(
            t.mac(rand, [0x11; 6], [0xff; 2], false),
            bytes::<8>("f9a54e6aeaa8618d")
        );
        assert_eq!(
            t.mac(rand, [0x11; 6], [0xff; 2], true),
            bytes::<8>("e94b4dc6c7297df3")
        );
        let out = t.outputs(rand);
        assert_eq!(out.res, bytes::<4>("657acd64"));
        assert_eq!(out.ck, bytes::<16>("d71a1e5c6caffe986a26f783e5c78be1"));
        assert_eq!(out.ik, bytes::<16>("be849fa2564f869aecee6f62d4337e72"));
        assert_eq!(out.ak, bytes("719f1e9b9054"));
        assert_eq!(out.ak_star, bytes("e7af6b3d0e38"));
        let topc = bytes::<32>("305425427e18c503c8a4b294ea72c95d0c36c6c6b29d0c65de5974d5977f8524");
        let key: [u8; 32] = core::array::from_fn(|i| 255 - i as u8);
        let t = Tuak::new(&key, &topc, 1).unwrap();
        let out = t.outputs(bytes::<16>("0123456789abcdef0123456789abcdef"));
        assert_eq!(out.res, bytes::<8>("e9d749dc4eea0035"));
        assert_eq!(out.ck, bytes::<16>("a4cb6f6529ab17f8337f27baa8234d47"));
        assert_eq!(out.ik, bytes::<16>("2274155ccf4199d5e2abcbf621907f90"));
        assert_eq!(out.ak, bytes("480a9345cc1e"));
        assert_eq!(out.ak_star, bytes("f84eb338848c"));
    }
    // TS 35.249 §11.2 covers both key sizes, all three MAC sizes, and two iterations.
    #[test]
    fn ts_35_249_tuak_resynchronisation_vectors() {
        use super::super::tuak::Tuak;
        fn check(
            key: &[u8],
            topc: [u8; 32],
            rand: [u8; 16],
            mac_s: &[u8],
            iterations: u8,
            expected: [u8; 6],
        ) {
            let options = match mac_s.len() {
                8 => 0,
                16 => 0x08,
                32 => 0x10,
                _ => unreachable!(),
            };
            let mut tuak = Tuak::new(key, &topc, options).unwrap();
            tuak.iterations = iterations;
            assert_eq!(tuak.enhanced_ak(rand, mac_s), expected);
        }

        check(
            &bytes::<16>("abababababababababababababababab"),
            bytes("bd04d9530e87513c5d837ac2ad954623a8e2330c115305a73eb45d1f40cccbff"),
            bytes("42424242424242424242424242424242"),
            &bytes::<8>("e94b4dc6c7297df3"),
            1,
            bytes("7d62a418664f"),
        );
        check(
            &bytes::<32>("fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0efeeedecebeae9e8e7e6e5e4e3e2e1e0"),
            bytes("305425427e18c503c8a4b294ea72c95d0c36c6c6b29d0c65de5974d5977f8524"),
            bytes("0123456789abcdef0123456789abcdef"),
            &bytes::<16>("ef81af7290f7842c6ceafa537fa0745b"),
            1,
            bytes("be467a690783"),
        );
        check(
            &bytes::<32>("fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0efeeedecebeae9e8e7e6e5e4e3e2e1e0"),
            bytes("305425427e18c503c8a4b294ea72c95d0c36c6c6b29d0c65de5974d5977f8524"),
            bytes("0123456789abcdef0123456789abcdef"),
            &bytes::<32>("427bbf07c6e3a86c54f8c5216499f3909a6fd4a164c9fe235b1550258111b821"),
            1,
            bytes("de5c85ef6ddf"),
        );
        check(
            &bytes::<16>("b8da837a50652d6ac7c97da14f6acc61"),
            bytes("2bc16eb657a68e1f446f08f57c0efb1d493527a2e652ce281eb6ca0e4487760a"),
            bytes("6887e55425a966bd86c9661a5fa72be8"),
            &bytes::<16>("619e865afe80e382aee13063f9dfb56d"),
            1,
            bytes("b8ba11e45766"),
        );
        check(
            &bytes::<32>("1574ca56881d05c189c82880f789c9cd4244955f4426aa2b69c29f15770e5aa5"),
            bytes("3c6052e41532a28a47aa3cbb89f223e8f3aaa976aecd48bc3e7d6165a55eff62"),
            bytes("c570aac68cde651fb1e3088322498bef"),
            &bytes::<8>("c6021e2e66accb15"),
            1,
            bytes("248e86eba837"),
        );
        check(
            &bytes::<32>("1574ca56881d05c189c82880f789c9cd4244955f4426aa2b69c29f15770e5aa5"),
            bytes("b04a66f26c62fcd6c82de22a179ab65506ecf47f56245cd149966cfa9cec7a51"),
            bytes("c570aac68cde651fb1e3088322498bef"),
            &bytes::<32>("427355dbac30e825063aba61b556e87583abac638e3ab01c4c884ad9d458dc2f"),
            2,
            bytes("8e14d27886ae"),
        );
    }

    // TS 35.249 §11.1 inputs; expected outputs independently calculated using
    // the MSB-first numbering of §§5.1.2 and 8.2.2 (see profile-download.md).
    #[test]
    fn ts_35_249_milenage_resynchronisation_msb_first() {
        for (key, opc, rand, mac_s, expected) in [
            (
                "465b5ce8b199b49faa5f0a2ee238a6bc",
                "cd63cb71954a9f4e48a5994e37a02baf",
                "23553cbe9637a89d218ae64dae47bf35",
                "01cfaf9ec4e871e9",
                "a2c9ab4819c2",
            ),
            (
                "0396eb317b6d1c36f19c1c84cd6ffd16",
                "53c15671c60a4b731c55b4a441c0bde2",
                "c00d603103dcee52c4478119494202e8",
                "a8c016e51ef4a343",
                "7c16fa14778c",
            ),
            (
                "fec86ba6eb707ed08905757b1bb44b8f",
                "1006020f0a478bf6b699f15c062e42b3",
                "9f7c8d021accf4db213ccff0c7f71a6a",
                "95814ba2b3044324",
                "d8504ba80cf0",
            ),
            (
                "9e5944aea94b81165c82fbf9f32db751",
                "a64a507ae1a2a98bb88eb4210135dc87",
                "ce83dbc54ac0274a157c17f80d017bd6",
                "ac2cc74a96871837",
                "3a14d1b030d3",
            ),
            (
                "4ab1deb05ca6ceb051fc98e77d026a84",
                "dcf07cbd51855290b92a07a9891e523e",
                "74b0cd6031a1c8339b2b6ce2b8c4a186",
                "9e85790336bb3fa2",
                "348e65d405d8",
            ),
            (
                "6c38a116ac280c454f59332ee35c8c4f",
                "3803ef5363b947c6aaa225e58fae3934",
                "ee6466bc96202c5a557abbeff8babf63",
                "80246b8d0186bcf1",
                "85207e4c1476",
            ),
        ] {
            let algorithm = Algorithm::Milenage(Milenage::new(bytes(key), bytes(opc)));
            assert_eq!(
                algorithm
                    .enhanced_ak(bytes(rand), &bytes::<8>(mac_s))
                    .unwrap(),
                bytes::<6>(expected)
            );
        }
    }

    #[test]
    fn ts_35_208_set_one() {
        let m = Algorithm::Milenage(Milenage::new(
            bytes("465b5ce8b199b49faa5f0a2ee238a6bc"),
            bytes("cd63cb71954a9f4e48a5994e37a02baf"),
        ));
        let rand = bytes("23553cbe9637a89d218ae64dae47bf35");
        let sqn = bytes("ff9bb4d0b607");
        assert_eq!(
            m.mac(rand, sqn, bytes("b9b9"), false).unwrap(),
            bytes::<8>("4a9ffac354dfafb3")
        );
        assert_eq!(
            m.mac(rand, sqn, bytes("b9b9"), true).unwrap(),
            bytes::<8>("01cfaf9ec4e871e9")
        );
        let out = m.outputs(rand).unwrap();
        assert_eq!(out.res, bytes::<8>("a54211d5e3ba50bf"));
        assert_eq!(out.ck, bytes::<16>("b40ba9a3c58b2a05bbf0d987b21bf8cb"));
        assert_eq!(out.ik, bytes::<16>("f769bcd751044604127672711c6d3441"));
        assert_eq!(out.ak, bytes("aa689c648370"));
        assert_eq!(out.ak_star, bytes("451e8beca43b"));
    }
}
