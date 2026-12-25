//! The resume token and card session are issued and consumed in the APDU transaction.
use crate::Error;
use openssl::memcmp;
use rusqlite::{params, Connection, OptionalExtension};
use std::time::{SystemTime, UNIX_EPOCH};
use vesta_card::{Card, Sw};

pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS uicc_suspension(
        slot INTEGER PRIMARY KEY CHECK(slot=1),
        token BLOB NOT NULL CHECK(length(token)=8),
        issued_ms INTEGER NOT NULL,
        expires_ms INTEGER NOT NULL CHECK(expires_ms>=issued_ms),
        context BLOB NOT NULL)";

const STORAGE: Sw = Sw(0x6581);

fn now_ms() -> Result<i64, Sw> {
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| STORAGE)?;
    i64::try_from(time.as_millis()).map_err(|_| STORAGE)
}

fn record_exists(db: &Connection) -> rusqlite::Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM uicc_suspension WHERE slot=1)",
        [],
        |r| r.get(0),
    )
}

fn ensure_consumed(db: &Connection) -> Result<(), Sw> {
    if record_exists(db).map_err(|_| STORAGE)? {
        return Err(STORAGE);
    }
    Ok(())
}

pub(crate) fn restore_marker(db: &Connection, card: &mut Card) -> Result<(), Error> {
    if record_exists(db)? {
        card.restore_suspension_marker()
            .map_err(|_| "invalid UICC suspension marker")?;
    }
    Ok(())
}

pub(crate) fn store(
    db: &Connection,
    token: &[u8; 8],
    context: &[u8],
    seconds: u32,
) -> Result<(), Sw> {
    let issued = now_ms()?;
    let expires = issued
        .checked_add(i64::from(seconds) * 1000)
        .ok_or(STORAGE)?;
    let written = db
        .execute(
            "INSERT INTO uicc_suspension(slot,token,issued_ms,expires_ms,context)
                VALUES(1,?1,?2,?3,?4)",
            params![token.as_slice(), issued, expires, context],
        )
        .map_err(|_| STORAGE)?;
    if written != 1 {
        return Err(STORAGE);
    }
    Ok(())
}

pub(crate) fn take(db: &Connection, supplied: &[u8; 8]) -> Result<Vec<u8>, Sw> {
    // Read and consume the same row. A protocol error still commits the deletion.
    let removed = db
        .query_row(
            "DELETE FROM uicc_suspension WHERE slot=1 RETURNING token,issued_ms,expires_ms,context",
            [],
            |r| {
                Ok((
                    r.get::<_, [u8; 8]>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                ))
            },
        )
        .optional()
        .map_err(|_| STORAGE)?;
    ensure_consumed(db)?;
    let (token, issued, expires, context) = removed.ok_or(Sw::CONDITIONS)?;
    if !(issued..expires).contains(&now_ms()?) {
        return Err(Sw::CONDITIONS);
    }
    if !memcmp::eq(&token, supplied) {
        return Err(Sw(0x6982));
    }
    Ok(context)
}

pub(crate) fn discard(db: &Connection) -> Result<(), Sw> {
    db.execute("DELETE FROM uicc_suspension WHERE slot=1", [])
        .map_err(|_| STORAGE)?;
    ensure_consumed(db)
}
