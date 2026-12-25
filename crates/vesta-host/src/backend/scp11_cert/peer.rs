//! GP Amendment F §§7.5, 7.6 and 7.9. A list replacement invalidates every
//! outstanding PSO in this SD, including on another logical channel.
use super::{Certificate, Result, Scp11Domain, Sw};
use crate::{backend::sql, storage::schema::execute_one};
use rusqlite::{params, Connection, OptionalExtension};

fn generation(db: &Connection, domain: &Scp11Domain<'_>) -> Result<i64> {
    Ok(sql(db
        .query_row(
            "SELECT generation FROM scp11_peers WHERE iccid=? AND aid=?",
            params![domain.iccid, domain.sd.aid],
            |row| row.get(0),
        )
        .optional())?
    .unwrap_or(0))
}

fn context(generation: i64, certificate: &[u8]) -> Vec<u8> {
    [generation.to_be_bytes().as_slice(), certificate].concat()
}

pub(super) fn present(
    db: &Connection,
    domain: &Scp11Domain<'_>,
    raw: &[u8],
    persist: bool,
) -> Result<Vec<u8>> {
    if persist {
        sql(execute_one(
            db,
            "INSERT INTO scp11_peers(iccid,aid,certificate) VALUES(?,?,?)
             ON CONFLICT(iccid,aid) DO UPDATE SET certificate=excluded.certificate",
            params![domain.iccid, domain.sd.aid, raw],
        ))?;
        // With persistent storage, MUTUAL authenticates the latest published peer.
        return Ok(Vec::new());
    }
    Ok(context(generation(db, domain)?, raw))
}

pub(in crate::backend) fn checked_peer<'a>(
    db: &Connection,
    domain: &Scp11Domain<'_>,
    verified: &'a [u8],
) -> Result<Certificate<'a>> {
    let (stamp, raw) = verified.split_at_checked(8).ok_or(Sw::CONDITIONS)?;
    if stamp != generation(db, domain)?.to_be_bytes() {
        return Err(Sw::CONDITIONS);
    }
    Certificate::parse(raw)
}

pub(in crate::backend) fn persistent_peer(
    db: &Connection,
    domain: &Scp11Domain<'_>,
) -> Result<Option<Vec<u8>>> {
    sql(db.query_row(
        "SELECT generation,certificate FROM scp11_peers WHERE iccid=? AND aid=? AND certificate IS NOT NULL",
        params![domain.iccid, domain.sd.aid],
        |row| Ok(context(row.get(0)?, row.get_ref(1)?.as_blob()?)),
    ).optional())
}

pub(in crate::backend) fn invalidate(db: &Connection, iccid: &[u8; 10], aid: &[u8]) -> Result<()> {
    sql(execute_one(
        db,
        "INSERT INTO scp11_peers(iccid,aid,generation) VALUES(?,?,1)
         ON CONFLICT(iccid,aid) DO UPDATE SET generation=generation+1, certificate=NULL",
        params![iccid, aid],
    ))
}
