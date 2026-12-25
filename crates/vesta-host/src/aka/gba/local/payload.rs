//! Application-to-application encrypted APDU objects (ETSI TS 102 484 §10).
use crate::{
    der::{next, put_length, single, wrap, Result},
    identity::crypto,
    scp::bsp::crypt,
    scp::scp03::cmac,
};
use openssl::{
    memcmp,
    rand::rand_bytes,
    symm::{Cipher, Mode},
};
use vesta_card::Sw;
use zeroize::Zeroizing;

#[cfg(test)]
const BLOCK: usize = 16;
const CHECKSUM: usize = 8;
const AUTHENTICATION: Sw = Sw(0x9862);

/// Cipher and integrity selections are independent algorithm bitmaps on the wire.
pub(super) struct Protection {
    suite: [u8; 2],
    enc: Zeroizing<Vec<u8>>,
    mac: Zeroizing<[u8; 16]>,
}

impl Protection {
    pub(super) fn choose(offered: &[u8]) -> Result<[u8; 2]> {
        let [cipher, integrity] = offered else {
            return Err(Sw::DATA);
        };
        let select = |mask: u8, values: &[u8]| {
            values
                .iter()
                .copied()
                .find(|bit| mask & bit != 0)
                .ok_or(Sw(0x6400))
        };
        Ok([select(*cipher, &[4, 2, 1])?, select(*integrity, &[4, 2])?])
    }

    /// TS 102 484 allocates effective key bits (112/168 for TDEA). Insert each
    /// DES parity bit after taking seven successive bits from the Kexp stream.
    pub(super) fn derive(suite: [u8; 2], material: &[u8; 42]) -> Result<Self> {
        let (width, enc) = match suite[0] {
            4 => (16, Zeroizing::new(material[..16].to_vec())),
            code @ (1 | 2) => {
                let width = if code == 1 { 14 } else { 21 };
                let mut enc = des_keys(&material[..width]);
                if code == 1 {
                    enc.extend_from_within(..8);
                }
                (width, enc)
            }
            _ => return Err(Sw::DATA),
        };
        let mut mac = Zeroizing::new([0; 16]);
        match suite[1] {
            4 => mac.copy_from_slice(&material[width..width + 16]),
            2 => mac.copy_from_slice(&des_keys(&material[width..width + 14])),
            _ => return Err(Sw::DATA),
        }
        Ok(Self { suite, enc, mac })
    }

    pub(super) fn algorithms(&self) -> &[u8; 2] {
        &self.suite
    }

    fn cipher(&self) -> Cipher {
        if self.suite[0] == 4 {
            Cipher::aes_128_cbc()
        } else {
            Cipher::des_ede3_cbc()
        }
    }

    fn check_value(&self, bytes: &[u8]) -> Result<[u8; 8]> {
        if self.suite[1] == 4 {
            return cmac(self.mac.as_slice(), bytes)?[..8]
                .try_into()
                .map_err(|_| Sw::DATA);
        }
        vesta_profile::retail_mac_method_1(&self.mac, bytes).ok_or(Sw::DATA)
    }

    fn cbc(&self, mode: Mode, bytes: &[u8]) -> Result<Vec<u8>> {
        let cipher = self.cipher();
        crypt(
            cipher,
            mode,
            &self.enc,
            Some(&[0; 16][..cipher.block_size()]),
            bytes,
        )
    }
    /// Verify a complete terminal-to-card encrypted data object before returning its C-APDU.
    pub(super) fn open(&self, counter: u64, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let encrypted = single(blob, 0x81)?;
        let block = self.cipher().block_size();
        if encrypted.len() < 32
            || encrypted.len() > usize::from(u16::MAX)
            || !encrypted.len().is_multiple_of(block)
        {
            return Err(Sw::DATA);
        }
        let clear = Zeroizing::new(self.cbc(Mode::Decrypt, encrypted)?);
        let (body, checksum) = clear.split_at(clear.len() - CHECKSUM);
        if !memcmp::eq(&self.check_value(body)?, checksum) || body[8..16] != counter.to_be_bytes() {
            return Err(AUTHENTICATION);
        }
        // Padding is non-deterministic and can exceed one cipher block (§10.0).
        let command = next(&mut &body[16..], 0x82)?.value;
        Ok(Zeroizing::new(command.to_vec()))
    }

    /// Protect a card-to-terminal R-APDU, including its status word.
    pub(super) fn seal(&self, counter: u64, apdu: &[u8]) -> Result<Vec<u8>> {
        self.seal_with_random(counter, apdu, |bytes| crypto(rand_bytes(bytes)))
    }

    fn seal_with_random(
        &self,
        counter: u64,
        apdu: &[u8],
        mut fill: impl FnMut(&mut [u8]) -> Result<()>,
    ) -> Result<Vec<u8>> {
        if !(2..=usize::from(u16::MAX)).contains(&apdu.len()) {
            return Err(Sw::LENGTH);
        }
        let mut clear = Zeroizing::new(Vec::with_capacity(apdu.len() + 48));
        clear.resize(8, 0);
        fill(&mut clear)?;
        clear.extend_from_slice(&counter.to_be_bytes());
        clear.push(0x83);
        put_length(&mut clear, apdu.len());
        clear.extend_from_slice(apdu);
        let end = clear.len();
        let padded = (end + CHECKSUM).next_multiple_of(self.cipher().block_size());
        if padded > usize::from(u16::MAX) {
            return Err(Sw::LENGTH);
        }
        clear.resize(padded - CHECKSUM, 0);
        fill(&mut clear[end..])?;
        let checksum = self.check_value(&clear)?;
        clear.extend_from_slice(&checksum[..CHECKSUM]);
        let encrypted = self.cbc(Mode::Encrypt, &clear)?;
        Ok(wrap(0x81, &encrypted))
    }
}

fn des_keys(packed: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut result = Zeroizing::new(Vec::with_capacity(packed.len() / 7 * 8));
    for component in packed.as_chunks::<7>().0 {
        let mut octets = Zeroizing::new([0; 8]);
        octets[..7].copy_from_slice(component);
        let mut stream = Zeroizing::new(u64::from_be_bytes(*octets));
        for _ in 0..8 {
            let bits = (*stream >> 56) as u8 & 0xfe;
            result.push(bits | u8::from(bits.count_ones().is_multiple_of(2)));
            *stream <<= 7;
        }
    }
    result
}
#[cfg(test)]
mod tests {
    use super::*;

    fn aes(enc: &[u8; 16], mac: &[u8; 16]) -> Protection {
        Protection {
            suite: [4, 4],
            enc: Zeroizing::new(enc.to_vec()),
            mac: Zeroizing::new(*mac),
        }
    }
    #[test]
    fn matches_terminal_aes_vectors_in_both_directions() {
        // Computed independently with Python cryptography AES-CBC and CMAC.
        let enc: [u8; BLOCK] = core::array::from_fn(|n| n as u8);
        let mac: [u8; BLOCK] = core::array::from_fn(|n| 16 + n as u8);
        let counter = 0x0102_0304_0506_0708;
        let command = crate::cli::parse_hex_octets(
            "8120c175f8cadda1807c98a83958b7ba53810aeb311f6015b8ffce8a25943d15bf35",
        )
        .unwrap();
        let response = crate::cli::parse_hex_octets(
            "8120c175f8cadda1807c98a83958b7ba538149b4e632b6f66b3103eac269a16420f1",
        )
        .unwrap();
        assert_eq!(
            &**aes(&enc, &mac).open(counter, &command).unwrap(),
            &[0, 0xb0, 0, 0, 10]
        );
        assert_eq!(
            aes(&enc, &mac).open(counter + 1, &command),
            Err(AUTHENTICATION)
        );
        assert_eq!(aes(&enc, &mac).open(counter, &response), Err(Sw::DATA));
        let mut corrupt = command;
        corrupt[2] ^= 1;
        assert_eq!(aes(&enc, &mac).open(counter, &corrupt), Err(AUTHENTICATION));

        let mut start = 32;
        let sealed = aes(&enc, &mac)
            .seal_with_random(counter, &[0xde, 0xad, 0x90, 0], |out| {
                for (i, byte) in out.iter_mut().enumerate() {
                    *byte = start + i as u8;
                }
                start = 128;
                Ok(())
            })
            .unwrap();
        assert_eq!(sealed, response);
    }

    #[test]
    fn full_short_apdu_response_uses_long_ber_lengths() {
        let mut response: Vec<u8> = (0..=255).collect();
        response.extend([0x90, 0]);
        let sealed = aes(&[0x51; 16], &[0x7f; 16])
            .seal_with_random(3, &response, |out| {
                out.fill(0xa5);
                Ok(())
            })
            .unwrap();
        let expected = crate::cli::parse_hex_octets(
            "16206a99a9ca6711aa3bc838ab48ac0e49d804718362b57b502c1307fe4b5da3",
        )
        .unwrap();
        assert_eq!(&sealed[..4], &[0x81, 0x82, 1, 32]);
        assert_eq!(&openssl::sha::sha256(&sealed)[..], expected);
        assert_eq!(aes(&[0; 16], &[0; 16]).seal(1, &[0x90]), Err(Sw::LENGTH));
    }
}
