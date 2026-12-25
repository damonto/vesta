//! GlobalPlatform journal, domain cleanup and interrupted installation records.
use super::schema;
use crate::{ara, Error};
use rusqlite::{params, Connection};
use vesta_card::CardProfile;

fn clear_domain_resources(db: &Connection, iccid: &[u8; 10], aid: &[u8]) -> rusqlite::Result<()> {
    for table in [
        "scp11_peers WHERE iccid=? AND aid=?",
        "scp03_keysets WHERE iccid=? AND aid=?",
        "scp03_incomplete WHERE iccid=? AND aid=?",
        "scp03_managed_versions WHERE iccid=? AND aid=?",
        "scp03_domain_allocations WHERE iccid=? AND aid=?",
        "scp80_keys WHERE iccid=? AND aid=?",
        "scp80_added_sets WHERE iccid=? AND aid=?",
        "scp80_managed_factory_sets WHERE iccid=? AND aid=?",
        "domain_key_allocations WHERE iccid=? AND aid=?",
        "domain_receipt_counters WHERE iccid=? AND aid=?",
    ] {
        schema::DeleteRows::prepare(db, table)?.execute(params![iccid, aid])?;
    }
    Ok(())
}

pub(super) fn save(db: &Connection, p: &CardProfile) -> Result<(), Error> {
    let iccid = p.wire_iccid();
    // A sequence of valid transfers may visit the same owners more than once.
    let mut removals = std::collections::BTreeMap::new();
    for prefix in p.image.removed_gp_records() {
        *removals.entry(prefix).or_insert(0usize) += 1;
    }
    for (prefix, expected) in removals {
        let count = db.execute(
                    "DELETE FROM gp_records WHERE iccid=?1 AND position IN
                       (SELECT position FROM gp_records WHERE iccid=?1 AND substr(fields,1,length(?2))=?2
                        ORDER BY position DESC LIMIT ?3)",
                    params![iccid.as_slice(), prefix, expected],
                )?;
        if count != expected {
            return Err("missing GP registry record".into());
        }
    }
    let records = p.image.pending_gp_records();
    if !records.is_empty() {
        if p.image.has_pending_ara_master_deletion() {
            ara::remove_master(db, &iccid)?;
        }
        let mut insert = db.prepare(
            "INSERT INTO gp_records(iccid,position,fields)
                     SELECT ?1,coalesce(max(position)+1,0),?2 FROM gp_records WHERE iccid=?1",
        )?;
        for fields in records {
            if let [vesta_profile::security_domain::DELETE_DOMAIN_RECORD
            | vesta_profile::security_domain::ROLLBACK_DOMAIN_RECORD
            | vesta_profile::security_domain::CUMULATIVE_DOMAIN_RECORD, _, aid @ ..] =
                fields.as_slice()
            {
                clear_domain_resources(db, &iccid, aid)?;
            }
            insert
                .execute(params![iccid.as_slice(), fields])
                .and_then(schema::expect_one)?;
        }
    }
    Ok(())
}

type PendingContent = ([u8; 10], Vec<u8>);

pub(crate) fn pending_content(db: &Connection) -> rusqlite::Result<Vec<PendingContent>> {
    let mut stmt =
        db.prepare("SELECT iccid,aid FROM scp11_pending_content ORDER BY position DESC")?;
    let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
    rows.collect()
}

pub(super) fn load(db: &Connection, iccid: &[u8; 10]) -> rusqlite::Result<Vec<Vec<u8>>> {
    let records = db
        .prepare_cached("SELECT fields FROM gp_records WHERE iccid=? ORDER BY position")?
        .query_map([iccid.as_slice()], |row| row.get(0))?
        .collect::<rusqlite::Result<Vec<Vec<u8>>>>()?;
    Ok(records)
}
