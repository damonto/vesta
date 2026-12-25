//! SQLite switch and termination markers, restored before the card is powered.
use super::{rpm_switch, schema};
use crate::{identity::Identity, rsp, scp::scp81, Error};
use rusqlite::{params, Connection};
use vesta_card::{lsi::MepMode, Card, PortState};

pub(crate) fn layout(db: &Connection) -> Result<(u8, MepMode), Error> {
    let (highest_port, count): (u8, u8) = db
        .prepare_cached("SELECT max(port),count(*) FROM card_ports")?
        .query_one([], |row| Ok((row.get(0)?, row.get(1)?)))?;
    let mode = db
        .prepare_cached("SELECT mep_mode FROM card")?
        .query_one([], |row| row.get::<_, Option<u8>>(0))?;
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

pub(crate) fn restore(db: &Connection, card: &mut Card, highest_port: u8) -> Result<(), Error> {
    for port in 0..=highest_port {
        let (prior, target, enable, terminated) = db.prepare_cached("SELECT prior_operational,pending_iccid,pending_enable,terminated FROM card_ports WHERE port=?")?.query_row(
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

fn save(db: &Connection, port: PortState) -> rusqlite::Result<()> {
    let pending = port.pending_refresh;
    let pending_id = pending.as_ref().map(|(id, _)| id.as_slice());
    let action = pending.map(|(_, action)| action);
    let prior = port.prior_operational.as_ref().map(|id| id.as_slice());
    let fields = params![prior, pending_id, action, port.terminated, port.number];
    let matches: bool = db
        .prepare_cached(
            "SELECT prior_operational IS ?1 AND pending_iccid IS ?2
                    AND pending_enable IS ?3 AND terminated=?4 FROM card_ports WHERE port=?5",
        )?
        .query_row(fields, |row| row.get(0))?;
    if !matches {
        schema::execute_one(db,
                "UPDATE card_ports SET prior_operational=?1,pending_iccid=?2,pending_enable=?3,terminated=?4 WHERE port=?5",
                fields)?;
    }
    Ok(())
}

pub(crate) fn restore_file_updates(db: &Connection, card: &mut Card) -> Result<(), Error> {
    {
        let mut query = db.prepare(
            "SELECT port,channel,iccid,aid,path,tag FROM cat_file_updates ORDER BY port,channel",
        )?;
        let mut rows = query.query([])?;
        while let Some(row) = rows.next()? {
            card.select_port(row.get(0)?)
                .map_err(|_| "invalid port in pending file update")?;
            card.restore_file_update(vesta_card::PendingFileUpdate {
                channel: row.get(1)?,
                iccid: row.get(2)?,
                aid: row.get(3)?,
                path: row.get(4)?,
                tag: row.get(5)?,
            })
            .map_err(|_| "invalid pending file update")?;
        }
    }
    Ok(())
}

pub(super) fn save_file_updates(db: &Connection, card: &Card) -> rusqlite::Result<()> {
    for (port, markers) in card.modified_file_updates() {
        schema::DeleteRows::prepare(db, "cat_file_updates WHERE port=?")?.execute(params![port])?;
        for marker in markers {
            schema::execute_one(
                db,
                "INSERT INTO cat_file_updates(port,channel,iccid,aid,path,tag) VALUES(?,?,?,?,?,?)",
                params![
                    port,
                    marker.channel,
                    marker.iccid.as_slice(),
                    marker.aid,
                    marker.path,
                    marker.tag
                ],
            )?;
        }
    }
    Ok(())
}

pub(crate) fn enabled_profiles(card: &Card) -> Vec<(u8, [u8; 10], u8)> {
    card.port_states()
        .filter_map(|port| card.profile_on_port(port.number))
        .filter_map(|p| Some((p.assigned_port()?, p.wire_iccid(), p.class)))
        .collect()
}

pub(super) fn sync(
    card: &Card,
    db: &Connection,
    previously_enabled: &[(u8, [u8; 10], u8)],
    identity: Option<&Identity>,
) -> Result<(), Error> {
    let remote_events = card.rpm_events();
    for (id, event) in remote_events {
        rsp::management_notification(db, identity, id, *event)?;
    }
    let current = enabled_profiles(card);
    for port in card.port_states() {
        rpm_switch::save(db, port.number, port.pending_rpm)?;
        save(db, port)?;
        let old = previously_enabled
            .iter()
            .find(|entry| entry.0 == port.number);
        let new = current.iter().find(|entry| entry.0 == port.number);
        if old == new {
            continue;
        }
        scp81::recovery::clear(db, port.number)?;
        // Release assignments before writing replacements in installation order.
        db.execute(
            "UPDATE profiles SET esim_port=NULL WHERE esim_port=?",
            [port.number],
        )?;
        if matches!(old, Some((_, _, 0))) || matches!(new, Some((_, _, 0))) {
            continue;
        }
        if let Some((_, id, _)) = old {
            if !remote_events.contains(&(*id, 4)) && card.profile_by_iccid(id).is_some() {
                rsp::management_notification(db, identity, id, 32)?;
            }
        }
        if let Some((_, id, _)) = new {
            if !remote_events.contains(&(*id, 8)) {
                rsp::management_notification(db, identity, id, 64)?;
            }
        }
    }
    Ok(())
}
