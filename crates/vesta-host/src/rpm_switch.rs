//! Durable RPM work is committed with its signed result. A terminal response
//! or reset consumes the work in the transaction that updates the directory.
use crate::{schema, Error};
use rusqlite::{params, Connection, OptionalExtension};
use vesta_card::{Card, RpmSwitch};

pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS rpm_pending(
        port INTEGER PRIMARY KEY CHECK(port BETWEEN 0 AND 31),
        disable_iccid BLOB REFERENCES profiles(iccid),
        delete_disabled INTEGER NOT NULL CHECK(delete_disabled IN (0,1)),
        enable_iccid BLOB REFERENCES profiles(iccid),
        CHECK(disable_iccid IS NOT NULL OR enable_iccid IS NOT NULL),
        CHECK(delete_disabled=0 OR disable_iccid IS NOT NULL))";

pub(super) fn restore(db: &Connection, card: &mut Card) -> Result<(), Error> {
    // Load local switches first so cross-port conflicts are visible to the card.
    let mut stmt = db.prepare(
        "SELECT port,disable_iccid,delete_disabled,enable_iccid FROM rpm_pending ORDER BY port",
    )?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let plan = RpmSwitch {
            disable: row.get(1)?,
            delete: row.get(2)?,
            enable: row.get(3)?,
        };
        card.select_port(row.get(0)?)
            .map_err(|_| "invalid stored RPM port")?;
        card.restore_rpm_switch(Some(plan))
            .map_err(|_| "invalid stored RPM switch")?;
    }
    Ok(())
}

pub(super) fn save(db: &Connection, port: u8, plan: Option<RpmSwitch>) -> rusqlite::Result<()> {
    let stored = db
        .query_row(
            "SELECT disable_iccid,delete_disabled,enable_iccid FROM rpm_pending WHERE port=?",
            [port],
            |row| {
                Ok(RpmSwitch {
                    disable: row.get(0)?,
                    delete: row.get(1)?,
                    enable: row.get(2)?,
                })
            },
        )
        .optional()?;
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
