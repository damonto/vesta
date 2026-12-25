//! GP Amendment B §§3.5 and 3.8.3. Checkpoint the next HTTP request and
//! remaining session attempts in the same transaction as accepted card APDUs.
use super::{query_id, Transport};
use crate::der;
use crate::storage::schema;

use rusqlite::{params, Connection};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use vesta_card::{Card, Result, Scp81Checkpoint, Sw};

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS scp81_sessions(
    port INTEGER NOT NULL, position INTEGER NOT NULL CHECK(position BETWEEN 0 AND 8),
    iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
    domain BLOB NOT NULL CHECK(length(domain) BETWEEN 5 AND 16),
    tar BLOB NOT NULL CHECK(length(tar)=3),
    attempts INTEGER NOT NULL CHECK(attempts BETWEEN 1 AND 65535),
    addresses BLOB NOT NULL, client BLOB NOT NULL,
    parked INTEGER NOT NULL CHECK(parked IN (0,1)),
    PRIMARY KEY(port,position)) WITHOUT ROWID";

fn addresses(ips: &[IpAddr]) -> Vec<u8> {
    let mut encoded = Vec::new();
    for ip in ips {
        match ip {
            IpAddr::V4(v) => encoded.extend(der::wrap(0x80, &v.octets())),
            IpAddr::V6(v) => encoded.extend(der::wrap(0x81, &v.octets())),
        }
    }
    encoded
}

fn decode_addresses(mut data: &[u8]) -> Result<Vec<IpAddr>> {
    let mut result = Vec::new();
    while !data.is_empty() {
        let f = der::take(&mut data)?;
        result.push(match (f.tag, f.value) {
            (0x80, [a, b, c, d]) => Ipv4Addr::new(*a, *b, *c, *d).into(),
            (0x81, v) => Ipv6Addr::from(<[u8; 16]>::try_from(v).map_err(|_| Sw::DATA)?).into(),
            _ => return Err(Sw::DATA),
        });
    }
    Ok(result)
}

pub(crate) fn clear(db: &Connection, port: u8) -> rusqlite::Result<()> {
    schema::DeleteRows::prepare(db, "scp81_sessions WHERE port=?")?.execute(params![port])
}

pub(crate) fn save(
    db: &Connection,
    card: &Card,
    previous: &[Scp81Checkpoint],
) -> rusqlite::Result<()> {
    let jobs = card.scp81_checkpoints();
    if previous == jobs {
        return Ok(());
    }
    let port = card.current_port();
    clear(db, port)?;
    for (i, job) in jobs.iter().enumerate() {
        schema::execute_one(
            db,
            "INSERT INTO scp81_sessions VALUES(?,?,?,?,?,?,?,?,0)",
            params![
                port,
                i,
                job.iccid,
                job.domain,
                job.tar,
                job.attempts,
                addresses(&job.addresses),
                job.client
            ],
        )?;
    }
    Ok(())
}

pub(crate) fn park(db: &Connection, port: u8) -> rusqlite::Result<()> {
    db.execute(
        "UPDATE scp81_sessions SET parked=1 WHERE port=? AND parked=0",
        [port],
    )?;
    let live: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM scp81_sessions WHERE port=? AND parked=0)",
        [port],
        |r| r.get(0),
    )?;
    if live {
        return Err(rusqlite::Error::StatementChangedRows(0));
    }
    Ok(())
}

pub(crate) fn restore(db: &Connection, card: &mut Card) -> Result<()> {
    let store = |_| Sw(0x6581);
    let port = card.current_port();
    let mut stmt = db.prepare("SELECT iccid,domain,tar,attempts,addresses,client FROM scp81_sessions WHERE port=? AND parked=1 ORDER BY position").map_err(store)?;
    let mut rows = stmt.query([port]).map_err(store)?;
    let mut count = 0;
    while let Some(row) = rows.next().map_err(store)? {
        let address_blob: Vec<u8> = row.get(4).map_err(store)?;
        let job = Scp81Checkpoint {
            iccid: row.get(0).map_err(store)?,
            domain: row.get(1).map_err(store)?,
            tar: row.get(2).map_err(store)?,
            attempts: row.get(3).map_err(store)?,
            addresses: decode_addresses(&address_blob).map_err(|_| Sw(0x6581))?,
            client: row.get(5).map_err(store)?,
        };

        if let Err(sw @ Sw(0x6581)) = vesta_scp::scp81::restore::<Transport>(card, &job, query_id) {
            return Err(sw);
        }
        count += 1;
    }
    drop(rows);
    drop(stmt);
    if count != 0
        && db
            .execute(
                "DELETE FROM scp81_sessions WHERE port=? AND parked=1",
                [port],
            )
            .map_err(store)?
            != count
    {
        return Err(Sw(0x6581));
    }
    Ok(())
}
