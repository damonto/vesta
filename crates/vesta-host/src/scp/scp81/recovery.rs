//! GP Amendment B §§3.5 and 3.8.3. Checkpoint the next HTTP request and
//! remaining session attempts in the same transaction as accepted card APDUs.
use super::{query_id, Transport};
use crate::der;
use crate::storage::access::registry as registry_records;
use crate::storage::schema;

use crate::storage::{fields, Store};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use vesta_card::{Card, Result, Scp81Checkpoint, Sw};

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

pub(crate) fn clear(db: &Store, port: u8) -> crate::storage::Result<()> {
    db.execute(registry_records::REMOVE_SCP81_SESSIONS, fields![port])
        .map(drop)
}

pub(crate) fn save(
    db: &Store,
    card: &Card,
    previous: &[Scp81Checkpoint],
) -> crate::storage::Result<()> {
    let jobs = card.scp81_checkpoints();
    if previous == jobs {
        return Ok(());
    }
    let port = card.current_port();
    clear(db, port)?;
    for (i, job) in jobs.iter().enumerate() {
        schema::execute_one(
            db,
            registry_records::INSERT_SCP81_SESSIONS,
            fields![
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

pub(crate) fn park(db: &Store, port: u8) -> crate::storage::Result<()> {
    db.execute(registry_records::SET_SCP81_SESSIONS_PARKED, [port])?;
    let live: bool = db.query_row(registry_records::HAS_SCP81_SESSIONS, [port], |r| r.get(0))?;
    if live {
        return Err("card record change failed".into());
    }
    Ok(())
}

pub(crate) fn restore(db: &Store, card: &mut Card) -> Result<()> {
    let store = |error| db.card_error(error);
    let port = card.current_port();
    let stmt = db.request(registry_records::READ_SCP81_SESSIONS);
    let rows = stmt.query([port]).map_err(store)?;
    let mut count = 0;
    for row in rows {
        let address_blob: Vec<u8> = row.get(4).map_err(store)?;
        let job = Scp81Checkpoint {
            iccid: row.get(0).map_err(store)?,
            domain: row.get(1).map_err(store)?,
            tar: row.get(2).map_err(store)?,
            attempts: row.get(3).map_err(store)?,
            addresses: decode_addresses(&address_blob)
                .map_err(|_| db.card_error("invalid persisted SCP81 addresses"))?,
            client: row.get(5).map_err(store)?,
        };

        if let Err(sw @ Sw(0x6581)) = vesta_scp::scp81::restore::<Transport>(card, &job, query_id) {
            return Err(sw);
        }
        count += 1;
    }

    if count != 0
        && db
            .execute(
                registry_records::REMOVE_SCP81_SESSIONS_BY_PORT_PARKED,
                [port],
            )
            .map_err(store)?
            != count
    {
        return Err(db.card_error("SCP81 session count changed"));
    }
    Ok(())
}
