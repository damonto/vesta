//! SQLite switch and termination markers, restored before the card is powered.
use super::{schema, Error};
use rusqlite::{params, Connection};
use vesta_card::{lsi::MepMode, Card, PortState};

pub(super) fn layout(db: &Connection) -> Result<(u8, MepMode), Error> {
    let (highest_port, count): (u8, u8) =
        db.query_one("SELECT max(port),count(*) FROM card_ports", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })?;
    let mode = db.query_one("SELECT mep_mode FROM card", [], |row| {
        row.get::<_, Option<u8>>(0)
    })?;
    let mode = match (mode, highest_port) {
        (None, 0) => MepMode::B,
        (Some(1), 1..=31) => MepMode::A1,
        (Some(2), 1..=31) => MepMode::A2,
        (Some(3), 1..=31) => MepMode::B,
        _ => return Err("invalid MEP port configuration".into()),
    };
    if count != highest_port + 1 {
        return Err("noncontiguous port configuration".into());
    }
    Ok((highest_port, mode))
}

pub(super) fn restore(db: &Connection, card: &mut Card, highest_port: u8) -> Result<(), Error> {
    for port in 0..=highest_port {
        let (prior, target, enable, terminated) = db.query_row(
            "SELECT prior_operational,pending_iccid,pending_enable,terminated FROM card_ports WHERE port=?",
            [port],
            |row| Ok((row.get(0)?, row.get(1)?, row.get::<_, Option<i64>>(2)?, row.get::<_, i64>(3)?)),
        )?;
        let pending = match (target, enable) {
            (None, None) => None,
            (Some(id), Some(0)) => Some((id, false)),
            (Some(id), Some(1)) => Some((id, true)),
            _ => return Err(format!("invalid pending REFRESH state on port {port}").into()),
        };
        card.select_port(port).map_err(|_| "invalid port")?;
        card.restore_switch_state(prior, pending)
            .map_err(|_| "invalid stored switch state")?;
        match terminated {
            0 => {}
            1 if pending.is_none() => card.restore_termination(),
            1 => return Err(format!("pending REFRESH on terminated port {port}").into()),
            _ => return Err(format!("invalid termination state on port {port}").into()),
        }
    }
    Ok(())
}

pub(super) fn save(db: &Connection, port: PortState) -> rusqlite::Result<()> {
    let pending = port.pending_refresh;
    let pending_id = pending.as_ref().map(|(id, _)| id.as_slice());
    let action = pending.map(|(_, action)| action);
    let prior = port.prior_operational.as_ref().map(|id| id.as_slice());
    let fields = params![prior, pending_id, action, port.terminated, port.number];
    let matches: bool = db.query_row(
        "SELECT prior_operational IS ?1 AND pending_iccid IS ?2
                    AND pending_enable IS ?3 AND terminated=?4 FROM card_ports WHERE port=?5",
        fields,
        |row| row.get(0),
    )?;
    if !matches {
        schema::execute_one(db,
                "UPDATE card_ports SET prior_operational=?1,pending_iccid=?2,pending_enable=?3,terminated=?4 WHERE port=?5",
                fields)?;
    }
    Ok(())
}
