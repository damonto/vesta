//! Durable RPM work is committed with its signed result. A terminal response
//! or reset consumes the work in the transaction that updates the directory.
use super::schema;
use crate::Error;
use rusqlite::{params, Connection, Row};
use vesta_card::{Card, RpmSwitch};

pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS rpm_pending(
        port INTEGER PRIMARY KEY CHECK(port BETWEEN 0 AND 31),
        disable_iccid BLOB REFERENCES profiles(iccid),
        delete_disabled INTEGER NOT NULL CHECK(delete_disabled IN (0,1)),
        enable_iccid BLOB REFERENCES profiles(iccid),
        CHECK(disable_iccid IS NOT NULL OR enable_iccid IS NOT NULL),
        CHECK(delete_disabled=0 OR disable_iccid IS NOT NULL))";

// Both recovery and incremental writes must reject a malformed flag.
// SQLite's bool conversion would interpret any nonzero integer as a deletion.
fn read_plan(row: &Row<'_>) -> Result<RpmSwitch, Error> {
    let delete = match row.get::<_, i64>(1)? {
        0 => false,
        1 => true,
        _ => return Err("invalid stored RPM delete flag".into()),
    };
    Ok(RpmSwitch {
        disable: row.get(0)?,
        delete,
        enable: row.get(2)?,
    })
}

pub(crate) fn restore(db: &Connection, card: &mut Card) -> Result<(), Error> {
    // Load local switches first so cross-port conflicts are visible to the card.
    let mut stmt = db.prepare(
        "SELECT disable_iccid,delete_disabled,enable_iccid,port FROM rpm_pending ORDER BY port",
    )?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let plan = read_plan(row)?;
        card.select_port(row.get(3)?)
            .map_err(|_| "invalid stored RPM port")?;
        card.restore_rpm_switch(Some(plan))
            .map_err(|_| "invalid stored RPM switch")?;
    }
    Ok(())
}

pub(super) fn save(db: &Connection, port: u8, plan: Option<RpmSwitch>) -> Result<(), Error> {
    let mut stmt = db.prepare_cached(
        "SELECT disable_iccid,delete_disabled,enable_iccid FROM rpm_pending WHERE port=?",
    )?;
    let stored = stmt.query([port])?.next()?.map(read_plan).transpose()?;
    if plan == stored {
        return Ok(());
    }
    if let Some(plan) = plan {
        schema::execute_one(
            db,
            "INSERT INTO rpm_pending(port,disable_iccid,delete_disabled,enable_iccid)
             VALUES(?1,?2,?3,?4) ON CONFLICT(port) DO UPDATE SET
             disable_iccid=?2,delete_disabled=?3,enable_iccid=?4",
            params![port, plan.disable, plan.delete, plan.enable],
        )?;
    } else {
        schema::execute_one(db, "DELETE FROM rpm_pending WHERE port=?", [port])?;
    }
    Ok(())
}
