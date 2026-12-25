//! Own the transaction across command execution, persistence and commit.
use super::{available_profile_space, available_ram, Host};
use crate::{backend::Backend, rsp, scp::scp81, Error};
use vesta_card::Card;

impl Host {
    pub(super) fn reset_interface(&mut self, target: Option<u8>) -> Result<Vec<u8>, Error> {
        log::debug!("Card reset target_port={target:?}");
        let previously_enabled = crate::storage::enabled_profiles(&self.card);
        let old_len = self.card.profile_count();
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
        crate::storage::sync(&self.card, &tx, &previously_enabled, self.id.as_ref())?;
        if old_len != self.card.profile_count() {
            self.card.free_nvm_bytes = available_profile_space(&tx, &self.card)?;
            self.card.free_ram_bytes = available_ram(&self.card)?;
        }
        commit(tx, &mut self.card)?;
        self.card.clear_modified_files();
        log::debug!("Reset committed ATR={atr:02X?}");
        Ok(atr)
    }

    pub(super) fn exchange(&mut self, raw: &[u8]) -> Result<Vec<u8>, Error> {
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
        process: impl FnOnce(&mut Card, &mut Backend<'_>) -> T,
    ) -> Result<T, Error> {
        let old_len = self.card.profile_count();
        let tx = self.db.unchecked_transaction()?;
        let previously_enabled = crate::storage::enabled_profiles(&self.card);
        log::trace!(
            "SQLite card transaction started port={}",
            self.card.current_port()
        );
        let previous_free = self.card.free_nvm_bytes;
        let mut handler = Backend {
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
        crate::storage::sync(&self.card, &tx, &previously_enabled, self.id.as_ref())?;
        if report_storage_changed
            || previous_free != self.card.free_nvm_bytes
            || old_len != self.card.profile_count()
            || self.card.touched_profiles().any(|p| {
                !p.image.pending_gp_records().is_empty() || !p.image.removed_gp_records().is_empty()
            })
        {
            self.card.free_nvm_bytes = available_profile_space(&tx, &self.card)?;
            self.card.free_ram_bytes = available_ram(&self.card)?;
        }
        commit(tx, &mut self.card)?;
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

// Publish receipt availability only after the database accepts the commit.
fn commit(tx: rusqlite::Transaction<'_>, card: &mut Card) -> Result<(), Error> {
    let receipt_available = rsp::receipt_number_available(&tx)?;
    tx.commit()?;
    card.installation_receipt_available = receipt_available;
    Ok(())
}
