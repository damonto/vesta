//! Platform services used while processing a card command.
mod csim;
mod messaging;
mod network;
mod provisioning;
mod security_domain;
mod sessions;

pub use csim::CsimBackend;
pub use messaging::MessagingBackend;
pub use network::{EapSimReauth, EapSimState, NetworkBackend};
pub use provisioning::{DownloadTerminal, RspBackend};
pub use security_domain::SecurityDomainBackend;

pub use sessions::{
    AraManagement, AraSession, CsimKeyAgreement, CsimRootKeyAgreement, CsimService, CsimUak,
    GsmDiallingNumber, IsimDigestResponse, MobileIpSession, ProseResponse, ProseUpload,
    SmsPpOutcome, SmsPpReceiver,
};

use crate::{Card, DeferredCatTpOta, Result, Sw};
use alloc::vec::Vec;

/// The platform backing one card command. All service implementations on this
/// value participate in the same transaction and observe the same session.
pub trait CardBackend:
    RspBackend + SecurityDomainBackend + MessagingBackend + CsimBackend + NetworkBackend
{
    /// Fill the UICC challenge with fresh bytes from the platform RNG.
    fn random_bytes(&mut self, _out: &mut [u8]) -> Result<()> {
        Err(Sw(0x6a81))
    }

    /// Reject a busy platform before sending suspension requests to applets.
    fn check_suspension(&self) -> Result<()> {
        Ok(())
    }

    /// Save the session for the negotiated duration and issue a fresh resume token.
    fn store_suspension(&mut self, _context: &[u8], _seconds: u32) -> Result<[u8; 8]> {
        Err(Sw::CONDITIONS)
    }

    /// Consume a saved session even if its token is wrong or its time has elapsed.
    fn take_suspension(&mut self, _token: &[u8; 8]) -> Result<Vec<u8>> {
        Err(Sw::CONDITIONS)
    }

    /// Invalidate a saved session before executing an unrelated APDU.
    fn discard_suspension(&mut self) -> Result<()> {
        Err(Sw::CONDITIONS)
    }

    /// Resume a protected OTA command using the backend for this APDU transaction.
    fn resume_cat_tp_ota(&mut self, card: &mut Card, command: DeferredCatTpOta) -> Result<Vec<u8>>
    where
        Self: Sized,
    {
        command(card, self)
    }
}

pub(super) struct Unsupported;
impl RspBackend for Unsupported {
    fn exchange(&mut self, segment: &[u8]) -> Result<Vec<u8>> {
        crate::wire::single(segment)?;
        Err(Sw::UNKNOWN)
    }
}

impl SecurityDomainBackend for Unsupported {}

impl MessagingBackend for Unsupported {}

impl CsimBackend for Unsupported {}

impl NetworkBackend for Unsupported {}

impl CardBackend for Unsupported {
    fn check_suspension(&self) -> Result<()> {
        Err(Sw::CONDITIONS)
    }
}
