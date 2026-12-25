//! Durable RFM file contexts are committed with the file changes and incoming OTA counter.
use super::schema;
use crate::Error;
use rusqlite::{params, Connection};
use vesta_card::Card;

pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS rfm_chains(
        port INTEGER PRIMARY KEY CHECK(port BETWEEN 0 AND 31),
        iccid BLOB NOT NULL UNIQUE REFERENCES profiles(iccid) ON DELETE CASCADE,
        context BLOB NOT NULL)";

pub(crate) fn restore(db: &Connection, card: &mut Card) -> Result<(), Error> {
    let mut statement = db.prepare("SELECT port,iccid,context FROM rfm_chains")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        card.select_port(row.get(0)?)
            .map_err(|_| "invalid stored RFM port")?;
        card.restore_rfm_chain(row.get(1)?, row.get_ref(2)?.as_blob()?)
            .map_err(|_| "invalid stored RFM context")?;
    }
    Ok(())
}

pub(super) fn save(db: &Connection, card: &Card) -> rusqlite::Result<()> {
    for (port, checkpoint) in card.modified_rfm_chains() {
        if let Some(checkpoint) = checkpoint {
            schema::execute_one(
                db,
                "INSERT INTO rfm_chains(port,iccid,context) VALUES(?1,?2,?3)
                 ON CONFLICT(port) DO UPDATE SET iccid=?2,context=?3",
                params![port, checkpoint.iccid, checkpoint.context],
            )?;
        } else {
            schema::DeleteRows::prepare(db, "rfm_chains WHERE port=?")?.execute(params![port])?;
        }
    }
    Ok(())
}
