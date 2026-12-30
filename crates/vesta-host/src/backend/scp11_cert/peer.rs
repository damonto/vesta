//! GP Amendment F §§7.5, 7.6 and 7.9. A list replacement invalidates every
//! outstanding PSO in this SD, including on another logical channel.
use super::{Certificate, Result, Scp11Domain, Sw};
use crate::storage::access::registry as registry_records;
use crate::storage::{fields, OptionalRecord, Store};
use crate::{backend::map_storage_error, storage::schema::execute_one};

fn generation(db: &Store, domain: &Scp11Domain<'_>) -> Result<i64> {
    Ok(map_storage_error(
        db.query_row(
            registry_records::SCP11_PEERS_GENERATION,
            fields![domain.iccid, domain.sd.aid],
            |row| row.get(0),
        )
        .optional(),
    )?
    .unwrap_or(0))
}

fn context(generation: i64, certificate: &[u8]) -> Vec<u8> {
    [generation.to_be_bytes().as_slice(), certificate].concat()
}

pub(super) fn present(
    db: &Store,
    domain: &Scp11Domain<'_>,
    raw: &[u8],
    persist: bool,
) -> Result<Vec<u8>> {
    if persist {
        map_storage_error(execute_one(
            db,
            registry_records::SAVE_SCP11_PEERS,
            fields![domain.iccid, domain.sd.aid, raw],
        ))?;
        // With persistent storage, MUTUAL authenticates the latest published peer.
        return Ok(Vec::new());
    }
    Ok(context(generation(db, domain)?, raw))
}

pub(in crate::backend) fn checked_peer<'a>(
    db: &Store,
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
    db: &Store,
    domain: &Scp11Domain<'_>,
) -> Result<Option<Vec<u8>>> {
    map_storage_error(
        db.query_row(
            registry_records::READ_SCP11_PEERS,
            fields![domain.iccid, domain.sd.aid],
            |row| Ok(context(row.get(0)?, row.get_ref(1)?.as_blob()?)),
        )
        .optional(),
    )
}

pub(in crate::backend) fn invalidate(db: &Store, iccid: &[u8; 10], aid: &[u8]) -> Result<()> {
    map_storage_error(execute_one(
        db,
        registry_records::SAVE_SCP11_PEERS_BY_ICCID_AID_GENERATION,
        fields![iccid, aid],
    ))
}
