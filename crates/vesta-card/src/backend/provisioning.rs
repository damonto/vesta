use crate::{Card, CardProfile, Result, Sw};
use alloc::vec::Vec;

/// Terminal state on the port delivering the current BPP segment.
#[derive(Clone, Copy, Default)]
pub struct DownloadTerminal<'a> {
    pub profile: &'a [u8],
    /// Value of the most recent TERMINAL CAPABILITY A9, including private fields.
    pub capability: Option<&'a [u8]>,
    /// Negotiated LPA interfaces remain in force when a later A9 omits tag 83.
    pub lpa_capabilities: u8,
}

/// Remote Profile provisioning, metadata and eUICC memory reset.
pub trait RspBackend {
    /// Persist an accepted ES10c reset before applying its directory changes.
    fn begin_memory_reset(&mut self, _mask: u8) -> Result<()> {
        Ok(())
    }

    /// A successful eUICC memory reset discards any ongoing RSP session.
    fn discard_session(&mut self) {}

    /// Capture the card's remaining space after any first-APDU Toolkit callbacks.
    fn exchange_download(
        &mut self,
        segment: &[u8],
        _terminal: DownloadTerminal<'_>,
        _free_nvm: u32,
    ) -> Result<Vec<u8>> {
        self.exchange(segment)
    }

    /// A persistent platform commits this change with the STORE DATA response.
    fn persist_metadata(&mut self, _profile: &CardProfile) -> Result<()> {
        Ok(())
    }

    fn verify_device_change(&mut self, _card: &mut Card, _value: &[u8]) -> Result<Vec<u8>> {
        Err(Sw::UNKNOWN)
    }

    fn load_rpm_package(&mut self, _card: &mut Card, _value: &[u8]) -> Result<Vec<u8>> {
        Err(Sw::UNKNOWN)
    }

    /// Handle a complete STORE DATA segment delegated by ISD-R.
    fn exchange(&mut self, segment: &[u8]) -> Result<Vec<u8>>;
}
