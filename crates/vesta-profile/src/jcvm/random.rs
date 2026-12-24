//! RandomData handles use the card's entropy source on every generation.
use super::super::EntropySource;
use sha2::{Digest, Sha256};
use shake::{ExtendableOutput, Shake256, Update, XofReader};

pub(crate) struct RandomState {
    pub(super) algorithm: u8,
    seed: Option<[u8; 32]>,
}

impl RandomState {
    pub(super) fn new(algorithm: u8) -> Option<Self> {
        // PSEUDO_RANDOM, SECURE_RANDOM, FAST and KEYGENERATION use the
        // platform CSPRNG. A hardware TRNG and a deterministic DRBG require
        // distinct backend contracts.
        matches!(algorithm, 1 | 2 | 5 | 6).then_some(Self {
            algorithm,
            seed: None,
        })
    }

    pub(super) fn set_seed(&mut self, seed: &[u8]) {
        self.seed = Some(Sha256::digest(seed).into());
    }

    pub(super) fn reset(&mut self) {
        self.seed = None;
    }

    pub(super) fn encode_session(&self, out: &mut alloc::vec::Vec<u8>) {
        out.push(u8::from(self.seed.is_some()));
        if let Some(seed) = self.seed {
            out.extend(seed);
        }
    }

    pub(super) fn restore_session(&mut self, input: &mut &[u8]) -> crate::Result<()> {
        let (&flag, rest) = input.split_first().ok_or(crate::Error::Encoding)?;
        match flag {
            0 => {
                self.seed = None;
                *input = rest;
            }
            1 => {
                let (seed, rest) = rest
                    .split_first_chunk::<32>()
                    .ok_or(crate::Error::Encoding)?;
                self.seed = Some(*seed);
                *input = rest;
            }
            _ => return Err(crate::Error::Encoding),
        }
        Ok(())
    }

    pub(super) fn fill(
        &self,
        entropy: EntropySource,
        output: &mut [u8],
    ) -> Result<(), crate::EntropyUnavailable> {
        if let Some(seed) = &self.seed {
            // Fixed-width inputs separate the new independent entropy sample
            // and caller-provided personalization without retaining a stream.
            let mut fresh = [0; 32];
            entropy(&mut fresh)?;
            let mut xof = Shake256::default();
            xof.update(b"Vesta Java Card RandomData");
            xof.update(&[self.algorithm]);
            xof.update(&fresh);
            xof.update(seed);
            xof.finalize_xof().read(output);
            Ok(())
        } else {
            entropy(output)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixed_entropy(bytes: &mut [u8]) -> Result<(), crate::EntropyUnavailable> {
        bytes.fill(0x55);
        Ok(())
    }

    #[test]
    fn supplementary_seed_influences_output_and_expires_on_reset() {
        let mut state = RandomState::new(2).unwrap();
        let mut first = [0; 32];
        state.set_seed(b"first");
        state.fill(fixed_entropy, &mut first).unwrap();
        assert_eq!(
            first,
            [
                0x57, 0x89, 0x33, 0xaf, 0x55, 0xa1, 0xa5, 0x66, 0x2e, 0x30, 0xeb, 0x89, 0xc3, 0x72,
                0x97, 0x2b, 0x2c, 0x38, 0xf3, 0xaa, 0xe2, 0x5f, 0xea, 0xa6, 0x42, 0xb9, 0x69, 0xcc,
                0x15, 0xb6, 0x3b, 0xc0,
            ]
        );

        let mut second = [0; 32];
        state.set_seed(b"second");
        state.fill(fixed_entropy, &mut second).unwrap();
        assert_ne!(first, second);

        state.reset();
        state.fill(fixed_entropy, &mut second).unwrap();
        assert_eq!(second, [0x55; 32]);
    }
}
