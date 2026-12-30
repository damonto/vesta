//! Durable RPM work is committed with its signed result. A terminal response
//! or reset consumes the work in the transaction that updates the directory.
use super::schema;
use crate::storage::access::card as card_records;
use crate::storage::{fields, Row, Store};
use crate::Error;
use vesta_card::{Card, RpmSwitch};

// Both recovery and incremental writes must reject a malformed flag.
fn read_plan(row: &Row) -> Result<RpmSwitch, Error> {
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

pub(crate) fn restore(db: &Store, card: &mut Card) -> Result<(), Error> {
    // Load local switches first so cross-port conflicts are visible to the card.
    let stmt = db.request(card_records::READ_RPM_PENDING);
    let rows = stmt.query([])?;
    for row in rows {
        let plan = read_plan(&row)?;
        card.select_port(row.get(3)?)
            .map_err(|_| "invalid stored RPM port")?;
        card.restore_rpm_switch(Some(plan))
            .map_err(|_| "invalid stored RPM switch")?;
    }
    Ok(())
}

pub(super) fn save(db: &Store, port: u8, plan: Option<RpmSwitch>) -> Result<(), Error> {
    let stmt = db.request(card_records::READ_RPM_PENDING_BY_PORT);
    let stored = stmt
        .query([port])?
        .next()
        .as_ref()
        .map(read_plan)
        .transpose()?;
    if plan == stored {
        return Ok(());
    }
    if let Some(plan) = plan {
        schema::execute_one(
            db,
            card_records::SAVE_RPM_PENDING,
            fields![port, plan.disable, plan.delete, plan.enable],
        )?;
    } else {
        schema::execute_one(db, card_records::REMOVE_RPM_PENDING, [port])?;
    }
    Ok(())
}
