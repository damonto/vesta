//! The resume token and card session are issued and consumed in the APDU transaction.
use crate::storage::access::card as card_records;
use crate::storage::{fields, OptionalRecord, Store};
use crate::Error;
use std::time::{SystemTime, UNIX_EPOCH};
use vesta_card::{Card, Sw};

fn now_ms() -> Result<i64, Error> {
    let time = SystemTime::now().duration_since(UNIX_EPOCH)?;
    Ok(i64::try_from(time.as_millis())?)
}

fn record_exists(db: &Store) -> crate::storage::Result<bool> {
    db.query_row(card_records::HAS_UICC_SUSPENSION, [], |r| r.get(0))
}

fn ensure_consumed(db: &Store) -> Result<(), Sw> {
    if db.card_result(record_exists(db))? {
        return Err(db.card_error("suspension marker survived removal"));
    }
    Ok(())
}

pub(crate) fn restore_marker(db: &Store, card: &mut Card) -> Result<(), Error> {
    if record_exists(db)? {
        card.restore_suspension_marker()
            .map_err(|_| "invalid UICC suspension marker")?;
    }
    Ok(())
}

pub(crate) fn store(db: &Store, token: &[u8; 8], context: &[u8], seconds: u32) -> Result<(), Sw> {
    let issued = db.card_result(now_ms())?;
    let expires = issued
        .checked_add(i64::from(seconds) * 1000)
        .ok_or_else(|| db.card_error("suspension expiry overflow"))?;
    let written = db
        .execute(
            card_records::INSERT_UICC_SUSPENSION,
            fields![token.as_slice(), issued, expires, context],
        )
        .map_err(|error| db.card_error(error))?;
    if written != 1 {
        return Err(db.card_error("suspension marker was not stored"));
    }
    Ok(())
}

pub(crate) fn take(db: &Store, supplied: &[u8; 8]) -> Result<Vec<u8>, Sw> {
    // Read and consume the same row. A protocol error still commits the deletion.
    let removed = db
        .query_row(card_records::REMOVE_UICC_SUSPENSION, [], |r| {
            Ok((
                r.get::<_, [u8; 8]>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, Vec<u8>>(3)?,
            ))
        })
        .optional()
        .map_err(|error| db.card_error(error))?;
    ensure_consumed(db)?;
    let (token, issued, expires, context) = removed.ok_or(Sw::CONDITIONS)?;
    if !(issued..expires).contains(&db.card_result(now_ms())?) {
        return Err(Sw::CONDITIONS);
    }
    if !crate::crypto::equal(&token, supplied) {
        return Err(Sw(0x6982));
    }
    Ok(context)
}

pub(crate) fn discard(db: &Store) -> Result<(), Sw> {
    db.execute(card_records::REMOVE_UICC_SUSPENSION_BY_SLOT, [])
        .map_err(|error| db.card_error(error))?;
    ensure_consumed(db)
}
