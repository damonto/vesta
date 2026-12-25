//! Offline assignment of a Profile's GSM-context USIM to its native DF.GSM.
use super::{applications, STORE};
use crate::cli::{parse_hex_octets, parse_iccid};
use crate::runtime::Host;
use crate::{der::Result, Error};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;

pub(crate) fn binding(db: &Connection, iccid: &[u8; 10]) -> Result<Option<Vec<u8>>> {
    db.query_row(
        "SELECT aid FROM sim_aka_binding WHERE iccid=?",
        [iccid],
        |row| row.get(0),
    )
    .optional()
    .map_err(|_| STORE)
}

pub(crate) fn bind(db: &Path, digits: &str, target: &str) -> std::result::Result<(), Error> {
    let iccid = parse_iccid(digits)?;
    let aid = parse_hex_octets(target)?;
    // Host::open holds the exclusive card lock across verification and commit.
    let mut host = Host::open(db, None)?;
    let profile = host
        .card
        .profiles()
        .iter()
        .find(|p| p.wire_iccid() == iccid)
        .ok_or("Profile is not installed")?;
    let image = &profile.image;
    if !image
        .directory(&[0x7f, 0x20])
        .is_some_and(|d| d.is_provisioned() && !d.is_application())
    {
        return Err("Profile has no native DF.GSM".into());
    }
    if !aid.starts_with(vesta_profile::IMSI_USIM_PREFIX)
        || !image.adf(&aid).is_some_and(|d| d.is_provisioned())
        || !image
            .application_content(&aid, 0x6f38)
            .and_then(|t| t.get(4))
            .is_some_and(|b| b & 0x20 != 0)
        || !applications(image)
            .map_err(|_| "invalid AKA parameters")?
            .0
            .contains_key(aid.as_slice())
    {
        return Err("expected a provisioned IMSI-based USIM with GSM authentication".into());
    }
    let tx = host.db.transaction()?;
    let inserted = tx.execute(
        "INSERT INTO sim_aka_binding(iccid,aid) VALUES(?,?) ON CONFLICT(iccid) DO NOTHING",
        params![iccid, aid],
    )?;
    if inserted == 0
        && binding(&tx, &iccid)
            .map_err(|_| "unreadable SIM binding")?
            .as_deref()
            != Some(&aid)
    {
        return Err("DF.GSM already has a different subscription".into());
    }
    tx.commit()?;
    Ok(())
}
