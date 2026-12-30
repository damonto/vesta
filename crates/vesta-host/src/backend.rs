//! Host services shared by all card commands in an APDU transaction.
mod csim;
mod domain_key_move;
mod load_dap;
mod messaging;
mod network;
mod ram_keys;
mod scp11;
mod scp11_cert;
mod security_domain;

use crate::storage::Store;
use crate::{identity::Identity, rsp::Session, storage::suspension};
use vesta_card::{CardProfile, Result, Sw};

pub(crate) struct Backend<'a> {
    pub(crate) port: u8,
    pub(crate) file_control: vesta_card::InstallerFileControl,
    pub(crate) free_nvm_bytes: u32,
    pub(crate) free_ram_bytes: u32,
    pub(crate) session: &'a mut Session,
    pub(crate) identity: Option<&'a Identity>,
    pub(crate) info2: Result<Vec<u8>>,
    pub(crate) transport: vesta_card::ApduTransport,
    pub(crate) clock: Option<vesta_profile::CardClock>,
    pub(crate) eid: [u8; 16],
    pub(crate) db: &'a Store,
    /// APDU transaction, rotated when a command needs a durable interruption record.
    pub(crate) transaction: Option<crate::storage::Transaction<'a>>,
    pub(crate) installed: Option<(CardProfile, zeroize::Zeroizing<Vec<u8>>)>,
    pub(crate) storage_failed: bool,
    pub(crate) report_storage_changed: bool,
}

#[track_caller]
pub(crate) fn map_storage_error<T>(v: crate::storage::Result<T>) -> Result<T> {
    match v {
        Ok(value) => Ok(value),
        Err(error) => {
            log::debug!(
                "Card storage error at {}: {error}; SW=6581",
                std::panic::Location::caller()
            );
            Err(Sw(0x6581))
        }
    }
}

impl Backend<'_> {
    // Applets may return arbitrary ISO status words, including 6581. Only a
    // backend storage error poisons the host transaction.
    pub(crate) fn storage_result<T>(&mut self, result: Result<T>) -> Result<T> {
        self.storage_failed |= result.as_ref().err() == Some(&Sw(0x6581));
        result
    }
}

impl vesta_card::CardBackend for Backend<'_> {
    fn resume_cat_tp_ota(
        &mut self,
        card: &mut vesta_card::Card,
        command: vesta_card::DeferredCatTpOta,
    ) -> Result<Vec<u8>> {
        let result = command(card, self);
        self.storage_result(result)
    }

    fn random_bytes(&mut self, out: &mut [u8]) -> Result<()> {
        crate::runtime::platform_entropy(out).map_err(|_| Sw(0x6982))
    }

    fn check_suspension(&self) -> Result<()> {
        if self.session.is_active() {
            return Err(Sw::CONDITIONS);
        }
        Ok(())
    }

    fn store_suspension(&mut self, context: &[u8], seconds: u32) -> Result<[u8; 8]> {
        let mut token = [0; 8];
        self.random_bytes(&mut token)?;
        self.storage_result(suspension::store(self.db, &token, context, seconds))?;
        Ok(token)
    }

    fn take_suspension(&mut self, token: &[u8; 8]) -> Result<Vec<u8>> {
        self.storage_result(suspension::take(self.db, token))
    }

    fn discard_suspension(&mut self) -> Result<()> {
        self.storage_result(suspension::discard(self.db))
    }
}
