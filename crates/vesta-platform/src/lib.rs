//! Hardware services shared by the card, profile interpreter and provisioning code.
#![no_std]

/// Monotonic platform ticks in microseconds, relative to one card's reset.
#[derive(Clone, Copy)]
pub struct CardClock {
    ticks: fn() -> u64,
    origin: u64,
    offset: u64,
}

impl CardClock {
    pub fn new(ticks: fn() -> u64) -> Self {
        Self {
            ticks,
            origin: ticks(),
            offset: 0,
        }
    }
    pub fn restart(self) -> Self {
        Self::new(self.ticks)
    }
    /// Resume the suspended epoch using a fresh monotonic origin on this host.
    pub fn resume(self, elapsed: u64) -> Self {
        Self {
            offset: elapsed,
            ..self.restart()
        }
    }
    pub fn elapsed(self) -> i64 {
        let since_origin = (self.ticks)().saturating_sub(self.origin);
        i64::try_from(self.offset.saturating_add(since_origin)).unwrap_or(i64::MAX)
    }
}

/// A platform entropy source fills the entire output or signals failure.
pub type EntropySource = fn(&mut [u8]) -> core::result::Result<(), EntropyUnavailable>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EntropyUnavailable;

/// An opaque signing credential. Implementations keep key material in the provider.
/// Sign the SHA-256 digest of the input and return fixed-width ECDSA r || s.
pub trait CryptoProvider {
    type Error;
    fn sign(&self, input: &[u8]) -> Result<[u8; 64], Self::Error>;
}

/// A resident AES key. Implementations may own a hardware slot instead of key bytes.
/// CBC operates in place on complete blocks without padding.
pub trait AesKey: Sized {
    type Error;
    fn import(key: &[u8; 16]) -> Result<Self, Self::Error>;
    fn cmac(&self, parts: &[&[u8]]) -> Result<[u8; 16], Self::Error>;
    fn encrypt_block(&self, block: &mut [u8; 16]) -> Result<(), Self::Error>;
    fn decrypt_cbc(&self, iv: &[u8; 16], data: &mut [u8]) -> Result<(), Self::Error>;
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn resume_preserves_elapsed_time_and_restart_clears_it() {
        let clock = CardClock::new(|| 100);
        assert_eq!(clock.resume(55).elapsed(), 55);
        assert_eq!(clock.resume(55).restart().elapsed(), 0);
        assert_eq!(clock.resume(u64::MAX).elapsed(), i64::MAX);
    }
}
