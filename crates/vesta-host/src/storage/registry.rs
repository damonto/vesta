//! GlobalPlatform journal, domain cleanup and interrupted installation records.
use super::{fields::Field, layout, schema};
use crate::storage::access::registry as registry_records;
use crate::storage::{fields, Store};
use crate::{ara, Error};
use std::collections::BTreeMap;
use vesta_card::CardProfile;

pub(super) fn key_allocations(db: &Store) -> crate::storage::Result<BTreeMap<[u8; 10], i64>> {
    let mut totals = BTreeMap::<[u8; 10], i64>::new();
    for added in db.matching(&layout::SCP80_ADDED_SETS, &[])? {
        let owner = [
            ("iccid", &added["iccid"]),
            ("aid", &added["aid"]),
            ("version", &added["version"]),
        ];
        let total = totals.entry(added.get("iccid")?).or_default();
        for key in db.matching(&layout::SCP80_KEYS, &owner)? {
            let bytes = key["key"].size()? + i64::from(key["id"] == Field::Integer(2));
            *total = total
                .checked_add(bytes)
                .ok_or("card key allocation overflow")?;
        }
    }
    for managed in db.matching(&layout::SCP80_MANAGED_FACTORY_SETS, &[])? {
        let total = totals.entry(managed.get("iccid")?).or_default();
        *total = total
            .checked_sub(managed.get("prepaid")?)
            .ok_or("card key allocation overflow")?;
    }
    for allocation in db.matching(&layout::SCP03_DOMAIN_ALLOCATIONS, &[])? {
        let total = totals.entry(allocation.get("iccid")?).or_default();
        *total = total
            .checked_add(allocation.get("bytes")?)
            .ok_or("card key allocation overflow")?;
    }
    Ok(totals)
}

fn clear_domain_resources(db: &Store, iccid: &[u8; 10], aid: &[u8]) -> crate::storage::Result<()> {
    for table in [
        registry_records::REMOVE_SCP11_PEERS,
        registry_records::REMOVE_SCP03_KEYSETS_BY_ICCID_AID,
        registry_records::REMOVE_SCP03_INCOMPLETE_BY_ICCID_AID,
        registry_records::REMOVE_SCP03_MANAGED_VERSIONS,
        registry_records::REMOVE_SCP03_DOMAIN_ALLOCATIONS,
        registry_records::REMOVE_SCP80_KEYS,
        registry_records::REMOVE_SCP80_ADDED_SETS_BY_ICCID_AID,
        registry_records::REMOVE_SCP80_MANAGED_FACTORY_SETS,
        registry_records::REMOVE_DOMAIN_KEY_ALLOCATIONS,
        registry_records::REMOVE_DOMAIN_RECEIPT_COUNTERS,
    ] {
        db.execute(table, fields![iccid, aid])?;
    }
    Ok(())
}

pub(super) fn save(db: &Store, p: &CardProfile) -> Result<(), Error> {
    let iccid = p.wire_iccid();
    // A sequence of valid transfers may visit the same owners more than once.
    let mut removals = std::collections::BTreeMap::new();
    for prefix in p.image.removed_gp_records() {
        *removals.entry(prefix).or_insert(0usize) += 1;
    }
    for (prefix, expected) in removals {
        let count = db.execute(
            registry_records::REMOVE_GP_RECORDS,
            fields![iccid.as_slice(), prefix, expected],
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
        let insert = db.request(registry_records::INSERT_GP_RECORDS);
        for fields in records {
            if let [vesta_profile::security_domain::DELETE_DOMAIN_RECORD
            | vesta_profile::security_domain::ROLLBACK_DOMAIN_RECORD
            | vesta_profile::security_domain::CUMULATIVE_DOMAIN_RECORD, _, aid @ ..] =
                fields.as_slice()
            {
                clear_domain_resources(db, &iccid, aid)?;
            }
            insert
                .execute(fields![iccid.as_slice(), fields])
                .and_then(schema::expect_one)?;
        }
    }
    Ok(())
}

type PendingContent = ([u8; 10], Vec<u8>);

pub(crate) fn pending_content(db: &Store) -> crate::storage::Result<Vec<PendingContent>> {
    let stmt = db.request(registry_records::READ_SCP11_PENDING_CONTENT);
    let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
    rows.collect()
}

pub(super) fn load(db: &Store, iccid: &[u8; 10]) -> crate::storage::Result<Vec<Vec<u8>>> {
    let records = db
        .request(registry_records::GP_RECORDS_FIELDS)
        .query_map([iccid.as_slice()], |row| row.get(0))?
        .collect::<crate::storage::Result<Vec<Vec<u8>>>>()?;
    Ok(records)
}
