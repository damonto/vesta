//! ETSI TS 102 225 §5.1.4 and Annex A. One incoming counter per SD and KVN.
use crate::storage::access::registry as registry_records;
use crate::storage::{fields, OptionalRecord, Store};
use vesta_card::{Result, Sw};

#[derive(Clone, Copy)]
pub(super) enum CounterMode {
    Higher,
    Next,
}

/// Returns the standardized PoR status. The caller's APDU transaction also
/// commits the resulting file changes. Only authenticated packets reach here.
pub(super) fn accept(
    db: &Store,
    iccid: &[u8; 10],
    domain: &[u8],
    version: u8,
    initial: u64,
    received: u64,
    mode: CounterMode,
) -> Result<u8> {
    const MAX: u64 = (1 << 40) - 1;
    if db.is_autocommit() {
        return Err(db.card_error("SCP80 counter update outside a card transaction"));
    }
    if !(1..=15).contains(&version) || initial > MAX || received > MAX {
        return Err(Sw(0x6581));
    }
    let previous: Option<u64> = db.card_result(
        db.query_row(
            registry_records::SCP80_COUNTERS_VALUE,
            fields![iccid, domain, version],
            |row| row.get(0),
        )
        .optional(),
    )?;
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
    db.card_result(db.execute(
        registry_records::SAVE_SCP80_COUNTERS_BY_ALL,
        fields![iccid, domain, version, received],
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

    fn database() -> Store {
        let db = Store::in_memory().unwrap();

        for iccid in [PROFILE, OTHER_PROFILE] {
            db.seed_profile(&iccid, &iccid);
        }
        db
    }

    #[test]
    fn rolled_back_insert_and_update_can_be_retried() {
        let db = database();
        let receive = |db: &Store, value| accept(db, &PROFILE, DOMAIN, 1, 3, value, Next);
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
        let db = database();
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
        let db = database();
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
