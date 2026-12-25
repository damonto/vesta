//! ETSI TS 102 225 §5.1.4 and Annex A. One incoming counter per SD and KVN.
use crate::backend::sql;
use rusqlite::{params, Connection, OptionalExtension};
use vesta_card::{Result, Sw};

pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS scp80_counters(
        iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
        sd BLOB NOT NULL, version INTEGER NOT NULL CHECK(version BETWEEN 1 AND 15),
        value INTEGER NOT NULL CHECK(value BETWEEN 0 AND 1099511627775),
        PRIMARY KEY(iccid,sd,version)) WITHOUT ROWID;";

#[derive(Clone, Copy)]
pub(super) enum CounterMode {
    Higher,
    Next,
}

/// Returns the standardized PoR status. The caller's APDU transaction also
/// commits the resulting file changes. Only authenticated packets reach here.
pub(super) fn accept(
    db: &Connection,
    iccid: &[u8; 10],
    domain: &[u8],
    version: u8,
    initial: u64,
    received: u64,
    mode: CounterMode,
) -> Result<u8> {
    const MAX: u64 = (1 << 40) - 1;
    if db.is_autocommit() || !(1..=15).contains(&version) || initial > MAX || received > MAX {
        return Err(Sw(0x6581));
    }
    let previous: Option<u64> = sql(db
        .query_row(
            "SELECT value FROM scp80_counters WHERE iccid=?1 AND sd=?2 AND version=?3",
            params![iccid, domain, version],
            |row| row.get(0),
        )
        .optional())?;
    let previous = previous.unwrap_or(initial);
    if previous == MAX {
        return Ok(4);
    }
    if received <= previous {
        return Ok(2);
    }
    if matches!(mode, CounterMode::Next) && received != previous + 1 {
        return Ok(3);
    }
    sql(db.execute(
        "INSERT INTO scp80_counters VALUES(?1,?2,?3,?4)
         ON CONFLICT(iccid,sd,version) DO UPDATE SET value=excluded.value",
        params![iccid, domain, version, received],
    ))?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use CounterMode::{Higher, Next};

    const PROFILE: [u8; 10] = [1; 10];
    const OTHER_PROFILE: [u8; 10] = [2; 10];
    const DOMAIN: &[u8] = b"issuer";

    fn database() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("PRAGMA foreign_keys=ON; CREATE TABLE profiles(iccid BLOB PRIMARY KEY)")
            .unwrap();
        db.execute_batch(SCHEMA).unwrap();
        for iccid in [PROFILE, OTHER_PROFILE] {
            db.execute("INSERT INTO profiles VALUES(?)", [iccid])
                .unwrap();
        }
        db
    }

    #[test]
    fn rolled_back_insert_and_update_can_be_retried() {
        let mut db = database();
        let receive = |db: &Connection, value| accept(db, &PROFILE, DOMAIN, 1, 3, value, Next);
        assert_eq!(receive(&db, 4), Err(Sw(0x6581)));
        let tx = db.transaction().unwrap();
        assert_eq!(receive(&tx, 4), Ok(0));
        tx.rollback().unwrap();

        let tx = db.transaction().unwrap();
        assert_eq!(receive(&tx, 4), Ok(0));
        tx.commit().unwrap();

        let tx = db.transaction().unwrap();
        assert_eq!(receive(&tx, 5), Ok(0));
        tx.rollback().unwrap();
        let tx = db.transaction().unwrap();
        assert_eq!(receive(&tx, 4), Ok(2));
        assert_eq!(receive(&tx, 6), Ok(3));
        assert_eq!(receive(&tx, 5), Ok(0));
        tx.commit().unwrap();
    }

    #[test]
    fn profile_domain_and_key_version_each_have_independent_counters() {
        let mut db = database();
        let tx = db.transaction().unwrap();
        let receive = |profile, domain, version, value| {
            accept(&tx, profile, domain, version, 0, value, Higher)
        };
        assert_eq!(receive(&PROFILE, DOMAIN, 1, 0), Ok(2));
        assert_eq!(receive(&PROFILE, DOMAIN, 1, 10), Ok(0));
        assert_eq!(receive(&OTHER_PROFILE, DOMAIN, 1, 1), Ok(0));
        assert_eq!(receive(&PROFILE, b"supplementary", 1, 1), Ok(0));
        assert_eq!(receive(&PROFILE, DOMAIN, 2, 1), Ok(0));
        assert_eq!(receive(&PROFILE, DOMAIN, 1, 10), Ok(2));
        tx.commit().unwrap();
    }

    #[test]
    fn exhausted_counter_stays_blocked() {
        const LAST: u64 = 0xff_ffff_ffff;
        let mut db = database();
        let tx = db.transaction().unwrap();
        let receive = |value, mode| accept(&tx, &PROFILE, DOMAIN, 1, LAST - 1, value, mode);
        assert_eq!(receive(LAST + 1, Next), Err(Sw(0x6581)));
        assert_eq!(receive(LAST, Next), Ok(0));
        assert_eq!(receive(LAST, Next), Ok(4));
        assert_eq!(receive(0, Higher), Ok(4));
        assert_eq!(accept(&tx, &PROFILE, DOMAIN, 2, LAST, 1, Next), Ok(4));
        tx.commit().unwrap();
    }
}
