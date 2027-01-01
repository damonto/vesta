//! SGP.22 §5.7.19. An accepted memory reset survives loss of power.
use crate::runtime::Host;
use crate::storage::access::card as card_records;
use crate::storage::{fields, OptionalRecord, Transaction};
use crate::{backend, storage::schema, Error};

fn clear(tx: &Transaction<'_>) -> crate::storage::Result<()> {
    schema::execute_one(tx, card_records::REMOVE_PENDING_MEMORY_RESET, [])
}

impl backend::Backend<'_> {
    pub(crate) fn stage_memory_reset(&mut self, mask: u8) -> crate::storage::Result<()> {
        schema::execute_one(
            &self.tx,
            card_records::INSERT_PENDING_MEMORY_RESET,
            fields![self.port, mask],
        )?;
        self.tx.checkpoint()?;
        // The marker disappears in the same commit as the deletion notifications,
        // directory, port assignments and restored discovery configuration.
        clear(&self.tx)
    }
}

impl Host {
    /// Reported errors cancel an accepted reset. Process loss leaves the
    /// marker committed so that opening the card resumes it.
    pub(super) fn cancel_reset_after_error(&self, cause: Error) -> Error {
        match self.cancel_memory_reset() {
            Ok(()) => cause,
            Err(cleanup) => {
                format!("{cause} (could not cancel pending memory reset: {cleanup})").into()
            }
        }
    }

    fn cancel_memory_reset(&self) -> crate::storage::Result<()> {
        // A cleanup failure must not revive the failed reset on a later open.
        // Commit an empty selection before attempting to delete the marker.
        let tx = self.db.transaction()?;
        if !tx.query_row(card_records::HAS_PENDING_MEMORY_RESET, [], |row| {
            row.get::<_, bool>(0)
        })? {
            return Ok(());
        }
        schema::execute_one(&tx, card_records::SET_PENDING_MEMORY_RESET_MASK, [])?;
        tx.commit()?;
        let tx = self.db.transaction()?;
        clear(&tx)?;
        tx.commit()
    }

    pub(crate) fn recover_memory_reset(&mut self) -> Result<(), Error> {
        let pending = self
            .db
            .query_row(card_records::READ_PENDING_MEMORY_RESET, [], |r| {
                Ok((r.get::<_, u8>(0)?, r.get::<_, u8>(1)?))
            })
            .optional()?;
        if let Some((port, mask)) = pending {
            self.card
                .select_port(port)
                .map_err(|_| "invalid pending memory reset port")?;
            self.card_transaction(|card, handler| {
                card.apply_memory_reset(mask);
                let _ = handler.tx.card_result(clear(&handler.tx));
            })
            .map_err(|error| self.cancel_reset_after_error(error))?;
            self.card.select_port(0).map_err(|_| "missing basic port")?;
        }
        Ok(())
    }
}
