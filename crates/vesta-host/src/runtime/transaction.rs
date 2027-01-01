//! Own the transaction across command execution, persistence and commit.
use super::{available_profile_space, available_ram, Host};
use crate::{backend::Backend, rsp, scp::scp81, Error};
use crate::{
    identity::Identity,
    storage::{self, Transaction},
};
use vesta_card::Card;

/// Snapshot only the inputs needed to detect resource and assignment changes.
struct CardChanges {
    enabled: Vec<(u8, [u8; 10], u8)>,
    profiles: usize,
    free: u32,
}

impl CardChanges {
    fn capture(card: &Card) -> Self {
        Self {
            enabled: storage::enabled_profiles(card),
            profiles: card.profile_count(),
            free: card.free_nvm_bytes,
        }
    }

    fn commit(
        self,
        tx: Transaction<'_>,
        card: &mut Card,
        identity: Option<&Identity>,
        reports_changed: bool,
    ) -> Result<(), Error> {
        storage::sync(card, &tx, &self.enabled, identity)?;
        let recalculate = reports_changed
            || self.free != card.free_nvm_bytes
            || self.profiles != card.profile_count()
            || card.touched_profiles().any(|p| {
                p.image.resident().is_some_and(|image| {
                    !image.pending_gp_records().is_empty() || !image.removed_gp_records().is_empty()
                })
            });
        let resources = if recalculate {
            Some((available_profile_space(&tx, card)?, available_ram(card)?))
        } else {
            None
        };
        let receipt_available = rsp::receipt_number_available(&tx)?;
        tx.commit()?;

        // Only acknowledge persisted changes once the commit succeeds.
        if let Some((nvm, ram)) = resources {
            card.free_nvm_bytes = nvm;
            card.free_ram_bytes = ram;
        }
        card.installation_receipt_available = receipt_available;
        card.clear_modified_files();
        Ok(())
    }
}

impl Host {
    pub(super) fn reset_interface(&mut self, target: Option<u8>) -> Result<Vec<u8>, Error> {
        log::debug!("Card reset target_port={target:?}");
        let changes = CardChanges::capture(&self.card);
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
        changes.commit(tx, &mut self.card, self.id.as_ref(), false)?;
        log::debug!("Reset committed ATR={atr:02X?}");
        Ok(atr)
    }

    pub(super) fn exchange(&mut self, raw: &[u8]) -> Result<Vec<u8>, Error> {
        self.card_transaction(|card, handler| card.transmit_with(raw, handler))
            .map_err(|error| {
                log::debug!(
                    "APDU transaction failed port={} error={error}",
                    self.card.current_port()
                );
                self.cancel_reset_after_error(error)
            })
    }

    pub(crate) fn card_transaction<T>(
        &mut self,
        process: impl FnOnce(&mut Card, &mut Backend<'_>) -> T,
    ) -> Result<T, Error> {
        let changes = CardChanges::capture(&self.card);
        let tx = self.db.command_transaction()?;
        log::trace!("Card transaction started port={}", self.card.current_port());
        let mut handler = Backend {
            port: self.card.current_port(),
            file_control: self.card.personalization_file_control(),
            tx,
            eid: self.eid,
            info2: self.card.info2(),
            transport: self.card.transport(),
            clock: self.card.clock(),
            session: &mut self.session,
            identity: self.id.as_ref(),
            effects: Default::default(),
            free_nvm_bytes: self.card.free_nvm_bytes,
            free_ram_bytes: self.card.free_ram_bytes,
        };
        let scp81_before = self.card.scp81_checkpoints();
        let reply = process(&mut self.card, &mut handler);
        let (tx, effects) = handler.into_parts();
        tx.finish_services()?;
        if let Some((p, pins)) = effects.installed {
            self.card
                .add_profile_with_pin_state(p, &pins)
                .map_err(|_| "profile directory conflict")?;
        }
        scp81::recovery::save(&tx, &self.card, &scp81_before)?;
        changes.commit(
            tx,
            &mut self.card,
            self.id.as_ref(),
            effects.report_storage_changed,
        )?;
        if self.card.is_terminated() {
            self.session.reset_port(self.card.current_port());
        }
        log::trace!(
            "Card transaction committed port={}",
            self.card.current_port()
        );
        Ok(reply)
    }
}
