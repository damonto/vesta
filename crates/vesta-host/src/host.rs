//! Card runtime, platform resources and APDU transaction boundaries.
pub(crate) mod configuration;
mod persistence;
mod restore;

use crate::identity::Identity;
use crate::{identity, rsp, scp81, Error};
use rusqlite::Connection;
use std::fs::File;
use std::path::Path;
use vesta_card::lsi::LsiBase;
use vesta_card::{lsi, ApduTransport, Card, CardProfile};
use vesta_ccid::ReaderCard;
use vesta_profile::InstalledProfile;

pub(crate) const PROFILE_CAPACITY: u32 = 8 * 1024 * 1024;
pub(crate) const RAM_CAPACITY: u32 = 1024 * 1024;

// Charge the encoded UPP and the management records added after provisioning.
pub(crate) fn free_profile_space(db: &Connection) -> rusqlite::Result<u32> {
    db.query_row(
        "SELECT ? - (SELECT coalesce(sum(length(upp)), 0) FROM profiles)
                         - (SELECT coalesce(sum(length(fields)), 0) FROM gp_records)
                         - (SELECT coalesce(sum(length(data)), 0) FROM cat_prose_reports)
                         - (SELECT coalesce(sum(bytes), 0) FROM scp03_domain_allocations)
                         - (SELECT coalesce(sum(bytes), 0) FROM scp80_net_allocations)
                         - (SELECT coalesce(sum(length(aid)+length(records)+1), 0) FROM ara_clients)
                         - (SELECT coalesce(sum(length(domain)), 0) FROM ara_client_registry)",
        [PROFILE_CAPACITY],
        |row| row.get(0),
    )
}

pub(crate) fn available_profile_space(db: &Connection, card: &Card) -> Result<u32, Error> {
    card.profiles().iter().try_fold(
        free_profile_space(db)?
            .checked_sub(card.pending_content_reservation())
            .ok_or("pending rollback records exceed available NVM")?,
        |remaining, profile| {
            let metadata_bytes = profile.details.vendor_services.as_ref().map_or(0, Vec::len)
                + profile
                    .details
                    .android_carrier_rules
                    .as_ref()
                    .map_or(0, Vec::len);
            remaining
                .checked_sub(profile.image.file_tree().file_growth())
                .and_then(|n| n.checked_sub(profile.image.profile_memory_charge().nonvolatile))
                .and_then(|n| n.checked_sub(u32::try_from(metadata_bytes).ok()?))
                .ok_or_else(|| "profile allocations exceed available NVM".into())
        },
    )
}

pub(crate) fn available_ram(card: &Card) -> Result<u32, Error> {
    card.profiles()
        .iter()
        .try_fold(RAM_CAPACITY, |remaining, p| {
            remaining
                .checked_sub(p.image.profile_memory_charge().volatile)
                .ok_or_else(|| "instance allocations exceed available RAM".into())
        })
}

pub(crate) fn monotonic_micros() -> u64 {
    use std::{sync::OnceLock, time::Instant};
    static START: OnceLock<Instant> = OnceLock::new();
    u64::try_from(START.get_or_init(Instant::now).elapsed().as_micros()).unwrap_or(u64::MAX)
}

pub(crate) fn platform_entropy(out: &mut [u8]) -> Result<(), vesta_profile::EntropyUnavailable> {
    openssl::rand::rand_bytes(out).map_err(|_| vesta_profile::EntropyUnavailable)
}

pub(crate) fn profile_image(data: &[u8]) -> Result<InstalledProfile, Error> {
    vesta_profile::interpret_with_clock(
        data,
        ApduTransport::default(),
        platform_entropy,
        Some(vesta_profile::CardClock::new(monotonic_micros)),
        |_| {},
    )
    .map_err(|e| format!("invalid profile: {e:?}").into())
}
pub(crate) fn wire_iccid(p: &InstalledProfile) -> [u8; 10] {
    vesta_profile::swap_iccid_nibbles(p.iccid)
}

// Release the open-file-description lock when the owner closes, even if a
// child process briefly inherited a descriptor between fork and exec.
struct CardLock(File);

impl Drop for CardLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

pub(crate) struct Host {
    pub(crate) card: Card,
    pub(crate) db: Connection,
    pub(crate) session: rsp::Session,
    pub(crate) id: Option<Identity>,
    pub(crate) eid: [u8; 16],
    pub(crate) failed: bool,
    pub(crate) base: Option<LsiBase>,
    _lock: CardLock,
}
pub(crate) struct IdentityConfig<'a> {
    pub(crate) directory: &'a Path,
    pub(crate) server: &'a str,
    pub(crate) token: Option<identity::TokenConfig<'a>>,
}

impl Host {
    fn reset_interface(&mut self, target: Option<u8>) -> Result<Vec<u8>, Error> {
        log::debug!("Card reset target_port={target:?}");
        let previously_enabled = Self::enabled_profiles(&self.card);
        let old: Vec<_> = self
            .card
            .profiles()
            .iter()
            .map(CardProfile::wire_iccid)
            .collect();
        let atr = match target {
            Some(port) => {
                self.card
                    .select_port(port)
                    .map_err(|_| "invalid logical port")?;
                self.session.reset_port(port);
                self.card.reset_port()
            }
            None if self.base.is_some() => self.card.power_on_with_lsi(),
            None => self.card.power_on(),
        };
        let tx = self.db.transaction()?;
        let ports = self
            .card
            .port_states()
            .map(|port| port.number)
            .filter(|n| target.is_none_or(|p| p == *n))
            .collect::<Vec<_>>();
        for port in ports {
            self.card
                .select_port(port)
                .map_err(|_| "invalid logical port")?;
            if self.card.is_terminated() {
                scp81::recovery::clear(&tx, port)?;
                continue;
            }
            scp81::recovery::park(&tx, port)?;
            let capabilities = [0x80, 0xaa, 0, 0, 5, 0xa9, 3, 0x83, 1, 7];
            let mut reply = self.card.transmit(&capabilities);
            if reply == [0x93, 0] {
                reply = self.card.transmit(&capabilities);
            }
            if !matches!(reply.as_slice(), [0x90, 0] | [0x91, _]) {
                return Err("terminal capability negotiation failed".into());
            }
        }
        self.card
            .select_port(target.unwrap_or(0))
            .map_err(|_| "invalid logical port")?;
        Self::sync(&self.card, &tx, &old, &previously_enabled, self.id.as_ref())?;
        if old.len() != self.card.profiles().len() {
            self.card.free_nvm_bytes = available_profile_space(&tx, &self.card)?;
            self.card.free_ram_bytes = available_ram(&self.card)?;
        }
        let receipt_available = rsp::receipt_number_available(&tx)?;
        tx.commit()?;
        self.card.installation_receipt_available = receipt_available;
        self.card.clear_modified_files();
        log::debug!("Reset committed ATR={atr:02X?}");
        Ok(atr)
    }

    fn exchange(&mut self, raw: &[u8]) -> Result<Vec<u8>, Error> {
        let result = self.card_transaction(|card, handler| card.transmit_with(raw, handler));
        if let Err(error) = &result {
            log::debug!(
                "APDU transaction failed port={} error={error}",
                self.card.current_port()
            );
            // An explicit processing failure rolls back the reset. A power
            // interruption instead leaves the accepted operation for recovery.
            self.cancel_memory_reset()?;
        }
        result
    }

    pub(crate) fn card_transaction<T>(
        &mut self,
        process: impl FnOnce(&mut Card, &mut rsp::Handler<'_>) -> T,
    ) -> Result<T, Error> {
        let old: Vec<_> = self
            .card
            .profiles()
            .iter()
            .map(|p| wire_iccid(&p.image))
            .collect();
        let tx = self.db.unchecked_transaction()?;
        let previously_enabled = Self::enabled_profiles(&self.card);
        log::trace!(
            "SQLite card transaction started port={}",
            self.card.current_port()
        );
        let previous_free = self.card.free_nvm_bytes;
        let mut handler = rsp::Handler {
            port: self.card.current_port(),
            file_control: self.card.personalization_file_control(),
            db: &self.db,
            transaction: Some(tx),
            eid: self.eid,
            info2: self.card.info2(),
            transport: self.card.transport(),
            clock: self.card.clock(),
            session: &mut self.session,
            identity: self.id.as_ref(),
            installed: None,
            storage_failed: false,
            report_storage_changed: false,
            free_nvm_bytes: self.card.free_nvm_bytes,
            free_ram_bytes: self.card.free_ram_bytes,
        };
        let scp81_before = self.card.scp81_checkpoints();
        let reply = process(&mut self.card, &mut handler);
        if handler.storage_failed {
            return Err("storage operation failed".into());
        }
        if let Some((p, pins)) = handler.installed.take() {
            self.card
                .add_profile_with_pin_state(p, &pins)
                .map_err(|_| "profile directory conflict")?;
        }
        let tx = handler
            .transaction
            .take()
            .ok_or("missing APDU transaction")?;
        let report_storage_changed = handler.report_storage_changed;
        drop(handler);
        scp81::recovery::save(&tx, &self.card, &scp81_before)?;
        Self::sync(&self.card, &tx, &old, &previously_enabled, self.id.as_ref())?;
        if report_storage_changed
            || previous_free != self.card.free_nvm_bytes
            || old.len() != self.card.profiles().len()
            || self.card.profiles().iter().any(|p| {
                !p.image.pending_gp_records().is_empty() || !p.image.removed_gp_records().is_empty()
            })
        {
            self.card.free_nvm_bytes = available_profile_space(&tx, &self.card)?;
            self.card.free_ram_bytes = available_ram(&self.card)?;
        }
        let receipt_available = rsp::receipt_number_available(&tx)?;
        tx.commit()?;
        self.card.installation_receipt_available = receipt_available;
        if self.card.is_terminated() {
            self.session.reset_port(self.card.current_port());
        }
        self.card.clear_modified_files();
        log::trace!(
            "SQLite card transaction committed port={}",
            self.card.current_port()
        );
        Ok(reply)
    }
}
impl ReaderCard for Host {
    fn set_protocol(&mut self, protocol: vesta_ccid::Protocol) {
        self.card.set_transport(match protocol {
            vesta_ccid::Protocol::T0 => ApduTransport::T0,
            vesta_ccid::Protocol::T1 { ifsc, ifsd, nad } => ApduTransport::T1 { ifsc, ifsd, nad },
        });
    }
    fn power_on(&mut self) -> Vec<u8> {
        self.session = Default::default();
        if self.failed {
            return vec![];
        }
        if let Some(base) = &mut self.base {
            base.restart();
            self.card.apply_lsi_configuration(None);
        }
        self.reset_interface(None).unwrap_or_else(|e| {
            eprintln!("card reset failed: {e}");
            self.failed = true;
            vec![]
        })
    }
    fn power_off(&mut self) {
        self.card.power_off();
        self.session = Default::default();
    }
    fn response_abandoned(&mut self) {
        self.card.interrupt_direct_receipt();
    }

    fn response_delivered(&mut self, response: &[u8]) {
        if !self.failed && self.card.direct_receipt_delivered(response) {
            if let Err(error) =
                self.card_transaction(|card, handler| card.finish_direct_receipt(handler))
            {
                eprintln!("card storage error after OTA receipt delivery: {error}");
                self.failed = true;
            }
        }
    }

    fn transmit(&mut self, cmd: &[u8]) -> Vec<u8> {
        if self.failed {
            return vec![0x65, 0x81];
        }
        if let Some(mut base) = self.base.take() {
            let protocol = self.card.transport();
            let response = base.transmit(self, protocol, cmd);
            self.card.apply_lsi_configuration(base.configuration());
            self.base = Some(base);
            return response;
        }
        lsi::LogicalElements::transmit(self, 0, cmd)
    }
}

impl lsi::LogicalElements for Host {
    fn basic_response_pending(&self, port: u8) -> bool {
        self.card.current_port() == port && self.card.basic_t0_response_pending()
    }

    fn interrupt_t0(&mut self, port: u8) -> vesta_card::Result<()> {
        self.card.select_port(port)?;
        self.card_transaction(|card, backend| card.interrupt_t0_with(backend))
            .map_err(|error| {
                eprintln!("card storage error after interrupted Java send: {error}");
                self.failed = true;
                vesta_card::Sw(0x6581)
            })
    }

    fn reset(&mut self, port: u8) -> vesta_card::Result<Vec<u8>> {
        self.reset_interface(Some(port)).map_err(|e| {
            eprintln!("logical reset failed: {e}");
            self.failed = true;
            vesta_card::Sw(0x6581)
        })
    }

    fn transmit(&mut self, port: u8, cmd: &[u8]) -> Vec<u8> {
        if let Err(sw) = self.card.select_port(port) {
            return sw.0.to_be_bytes().to_vec();
        }
        let failure_status = self.card.storage_failure_status(cmd);
        match self.exchange(cmd) {
            Ok(data) => data,
            Err(e) => {
                eprintln!("card storage error: {e}");
                self.failed = true;
                failure_status.0.to_be_bytes().to_vec()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Host;
    use crate::personalisation::init;

    #[test]
    fn closing_database_owner_releases_even_with_a_duplicated_descriptor() {
        let path = std::env::temp_dir().join(format!("vesta-owner-lock-{}.db", std::process::id()));
        init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
        let owner = Host::open(&path, None).unwrap();
        let duplicate = owner._lock.0.try_clone().unwrap();
        assert!(Host::open(&path, None).is_err());
        drop(owner);
        let reopened = Host::open(&path, None).unwrap();
        drop(duplicate);
        assert!(Host::open(&path, None).is_err());
        drop(reopened);
        std::fs::remove_file(path).unwrap();
    }
}
