//! Durable RFM file contexts are committed with the file changes and incoming OTA counter.
use super::schema;
use crate::storage::access::card as card_records;
use crate::storage::{fields, Store};
use crate::Error;
use vesta_card::Card;

pub(crate) fn restore(db: &Store, card: &mut Card) -> Result<(), Error> {
    let statement = db.request(card_records::READ_RFM_CHAINS);
    let rows = statement.query([])?;
    for row in rows {
        card.select_port(row.get(0)?)
            .map_err(|_| "invalid stored RFM port")?;
        card.restore_rfm_chain(row.get(1)?, row.get_ref(2)?.as_blob()?)
            .map_err(|_| "invalid stored RFM context")?;
    }
    Ok(())
}

pub(super) fn save(db: &Store, card: &Card) -> crate::storage::Result<()> {
    for (port, checkpoint) in card.modified_rfm_chains() {
        if let Some(checkpoint) = checkpoint {
            schema::execute_one(
                db,
                card_records::SAVE_RFM_CHAINS,
                fields![port, checkpoint.iccid, checkpoint.context],
            )?;
        } else {
            db.execute(card_records::REMOVE_RFM_CHAINS, fields![port])?;
        }
    }
    Ok(())
}
