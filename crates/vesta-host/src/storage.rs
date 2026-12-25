//! Synchronize incremental changes inside the caller's transaction.
mod applets;
mod files;
pub(crate) mod ports;
pub(crate) mod profiles;
pub(crate) mod registry;
pub(crate) mod rfm_chain;
pub(crate) mod rpm_switch;
pub(crate) mod schema;
pub(crate) mod suspension;

use crate::{identity::Identity, rsp, Error};
use rusqlite::{params, Connection};
use vesta_card::Card;

#[cfg(test)]
pub(crate) use applets::save_applet_fields;
pub(crate) use ports::enabled_profiles;

pub(crate) fn sync(
    card: &Card,
    db: &Connection,
    previously_enabled: &[(u8, [u8; 10], u8)],
    identity: Option<&Identity>,
) -> Result<(), Error> {
    save_card_state(card, db)?;
    ports::save_file_updates(db, card)?;
    save_pending_content(card, db)?;
    rfm_chain::save(db, card)?;
    // Release the previous port assignments before writing replacements.
    ports::sync(card, db, previously_enabled, identity)?;
    for p in card.touched_profiles() {
        profiles::save(db, p)?;
    }
    profiles::save_pins(db, card)?;
    for id in card.removed_profiles() {
        if !card.rpm_events().contains(&(*id, 2)) {
            rsp::management_notification(db, identity, id, 16)?;
        }
        schema::expect_one(db.execute("DELETE FROM profiles WHERE iccid=?", [id.as_slice()])?)?;
    }
    Ok(())
}

fn save_card_state(card: &Card, db: &Connection) -> Result<(), Error> {
    let history = card.cold_atr_history();
    let unchanged = db
        .prepare_cached("SELECT cold_atr_history IS ?1 FROM card")?
        .query_one([history.as_ref()], |row| row.get::<_, bool>(0))?;
    if !unchanged {
        schema::execute_one(
            db,
            "UPDATE card SET cold_atr_history=?1",
            [history.as_ref()],
        )?;
    }
    let desired_dp = card.addresses.default_dp();
    let dp_fields = params![desired_dp, card.addresses.allowed_ci()];
    let matches_dp = || {
        db.prepare_cached(
            "SELECT (SELECT address FROM configured_dp WHERE slot=1) IS ?1
                    AND (SELECT allowed_ci FROM configured_dp WHERE slot=1) IS ?2",
        )?
        .query_row(dp_fields, |row| row.get::<_, bool>(0))
    };
    if !matches_dp()? {
        if desired_dp.is_some() {
            schema::execute_one(
                    db,
                    "INSERT INTO configured_dp VALUES(1,?1,?2) ON CONFLICT(slot) DO UPDATE SET address=?1,allowed_ci=?2",
                    dp_fields,
                )?;
        } else {
            schema::execute_one(db, "DELETE FROM configured_dp WHERE slot=1", [])?;
        }
        if !matches_dp()? {
            return Err(
                "stored default SM-DP+ address or CI differs from the requested value".into(),
            );
        }
    }
    Ok(())
}

fn save_pending_content(card: &Card, db: &Connection) -> rusqlite::Result<()> {
    if card.pending_content_modified() {
        schema::DeleteRows::prepare(db, "scp11_pending_content")?.execute(&[])?;
        let mut insert =
            db.prepare("INSERT INTO scp11_pending_content(position,iccid,aid) VALUES(?,?,?)")?;
        for (position, (iccid, aid)) in card.pending_content().enumerate() {
            insert
                .execute(params![position, iccid, aid])
                .and_then(schema::expect_one)?;
        }
    }
    Ok(())
}
