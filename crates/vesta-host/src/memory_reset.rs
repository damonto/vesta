//! SGP.22 §5.7.19. An accepted memory reset survives loss of power.
use crate::host::Host;
use crate::{rsp, schema, Error};
use rusqlite::{params, OptionalExtension, Transaction};
use vesta_card::Sw;

pub(super) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS pending_memory_reset(
    slot INTEGER PRIMARY KEY CHECK(slot=1), port INTEGER NOT NULL CHECK(port BETWEEN 0 AND 31),
    mask INTEGER NOT NULL CHECK(mask BETWEEN 0 AND 248 AND (mask & 7)=0));";

fn clear(tx: &Transaction<'_>) -> rusqlite::Result<()> {
    schema::execute_one(tx, "DELETE FROM pending_memory_reset WHERE slot=1", [])
}

impl rsp::Handler<'_> {
    pub(crate) fn stage_memory_reset(&mut self, mask: u8) -> vesta_card::Result<()> {
        let tx = self.transaction.take().ok_or(Sw(0x6581))?;
        rsp::sql(schema::execute_one(
            &tx,
            "INSERT INTO pending_memory_reset(slot,port,mask) VALUES(1,?1,?2)",
            params![self.port, mask],
        ))?;
        rsp::sql(tx.commit())?;
        // The marker disappears in the same commit as the deletion notifications,
        // directory, port assignments and restored discovery configuration.
        let tx = rsp::sql(self.db.unchecked_transaction())?;
        rsp::sql(clear(&tx))?;
        self.transaction = Some(tx);
        Ok(())
    }
}

impl Host {
    /// Reported errors cancel an accepted reset. Process loss leaves the
    /// marker committed so that opening the card resumes it.
    pub(crate) fn cancel_memory_reset(&mut self) -> rusqlite::Result<()> {
        // A cleanup failure must not revive the failed reset on a later open.
        // Commit an empty selection before attempting to delete the marker.
        let tx = self.db.transaction()?;
        if !tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM pending_memory_reset WHERE slot=1)",
            [],
            |row| row.get::<_, bool>(0),
        )? {
            return Ok(());
        }
        schema::execute_one(
            &tx,
            "UPDATE pending_memory_reset SET mask=0 WHERE slot=1",
            [],
        )?;
        tx.commit()?;
        let tx = self.db.transaction()?;
        clear(&tx)?;
        tx.commit()
    }

    pub(crate) fn recover_memory_reset(&mut self) -> Result<(), Error> {
        let pending = self
            .db
            .query_row(
                "SELECT port,mask FROM pending_memory_reset WHERE slot=1",
                [],
                |r| Ok((r.get::<_, u8>(0)?, r.get::<_, u8>(1)?)),
            )
            .optional()?;
        if let Some((port, mask)) = pending {
            self.card
                .select_port(port)
                .map_err(|_| "invalid pending memory reset port")?;
            let result = self.card_transaction(|card, handler| {
                card.apply_memory_reset(mask);
                handler.storage_failed = handler
                    .transaction
                    .as_ref()
                    .is_none_or(|tx| clear(tx).is_err());
            });
            if let Err(error) = result {
                self.cancel_memory_reset()?;
                return Err(error);
            }
            self.card.select_port(0).map_err(|_| "missing basic port")?;
        }
        Ok(())
    }
}
