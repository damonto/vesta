use crate::{
    backend::{sql, Backend},
    identity::{Identity, SignerId},
    storage::schema::{expect_one, DeleteRows},
};
use rusqlite::{params, Connection};
use vesta_card::Result;

pub(crate) fn receipt_number_available(db: &Connection) -> rusqlite::Result<bool> {
    db.prepare_cached("SELECT seq BETWEEN 0 AND ?1 FROM card")?
        .query_one([i64::MAX - 1], |row| row.get(0))
}

fn allocate_sequence(db: &Connection) -> rusqlite::Result<u64> {
    // Guard the addition: SQLite would promote an overflowing INTEGER to REAL.
    let seq = db.query_row(
        "UPDATE card SET seq=seq+1 WHERE seq BETWEEN 0 AND ?1 RETURNING seq",
        [i64::MAX - 1],
        |r| r.get(0),
    )?;
    Ok(seq)
}

// SGP.22 §§2.5.6, 2.10.2 and 3.5: installation and RPM results share
// eviction order. Other notifications have separate storage.
// A signed OtherNotification starts with SEQUENCE, even for notificationInstall.
pub(super) fn store_notification(
    db: &Connection,
    seq: u64,
    event: u8,
    metadata: &[u8],
    result: &[u8],
) -> rusqlite::Result<()> {
    let other = result.first() == Some(&0x30);
    let capacity = if other { 48 } else { 16 };
    expect_one(db.execute(
        "INSERT INTO notifications VALUES(?,?,?,?)",
        params![seq, event, metadata, result],
    )?)?;
    DeleteRows::prepare(
        db,
        "notifications WHERE seq IN (
        SELECT seq FROM notifications WHERE (substr(result,1,1)=x'30')=?1
        ORDER BY seq DESC LIMIT -1 OFFSET ?2)",
    )?
    .execute(params![other, capacity])
}

/// Verify that every matching notification recipient was removed.
pub(super) fn clear_subscriptions(db: &Connection, iccid: &[u8]) -> rusqlite::Result<()> {
    DeleteRows::prepare(db, "subscriptions WHERE iccid=?")?.execute(params![iccid])
}

// The enclosing APDU transaction covers both the configuration and its recipients.
pub(super) fn save_subscriptions(
    db: &Connection,
    iccid: &[u8],
    entries: Option<&[(u8, String)]>,
) -> rusqlite::Result<()> {
    clear_subscriptions(db, iccid)?;
    DeleteRows::prepare(db, "profile_empty_notification_config WHERE iccid=?")?
        .execute(params![iccid])?;
    match entries {
        Some([]) => {
            expect_one(db.execute(
                "INSERT INTO profile_empty_notification_config VALUES(?)",
                [iccid],
            )?)?;
        }
        Some(entries) => {
            let mut insert = db.prepare("INSERT INTO subscriptions VALUES(?,?,?)")?;
            for (event, address) in entries {
                expect_one(insert.execute(params![iccid, event, address])?)?;
            }
        }
        None => (),
    }
    Ok(())
}

pub(crate) fn management_notification(
    db: &Connection,
    identity: Option<&Identity>,
    iccid: &[u8; 10],
    event: u8,
) -> std::result::Result<(), crate::Error> {
    ordered_management_notification(db, identity, iccid, event, None)
}

pub(super) fn ordered_management_notification(
    db: &Connection,
    identity: Option<&Identity>,
    iccid: &[u8; 10],
    event: u8,
    last_address: Option<&str>,
) -> std::result::Result<(), crate::Error> {
    let mut stmt = db.prepare(
        "SELECT address FROM subscriptions WHERE iccid=?1 AND (event & ?2) != 0
         ORDER BY (rtrim(address, '.') = rtrim(?3, '.') COLLATE NOCASE), address",
    )?;
    let addresses = stmt
        .query_map(params![iccid.as_slice(), event, last_address], |r| {
            r.get::<_, String>(0)
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if addresses.is_empty() {
        return Ok(());
    }
    use rusqlite::OptionalExtension;
    let id = identity.ok_or("subscribed notification requires a signing identity")?;
    let selected = db
        .query_row(
            "SELECT ci,v3 FROM profile_signers WHERE iccid=?",
            [iccid.as_slice()],
            |r| {
                Ok(SignerId {
                    ci: r.get(0)?,
                    v3: r.get(1)?,
                })
            },
        )
        .optional()?;
    // Factory Profiles use the primary identity. Downloads bind a signer at installation.
    let signer = match selected {
        Some(selected) => id
            .signers
            .get(selected)
            .ok_or("Profile notification signing credential unavailable")?,
        None if db.query_row(
            "SELECT EXISTS(SELECT 1 FROM factory_test_profiles WHERE iccid=?)",
            [iccid.as_slice()],
            |row| row.get::<_, bool>(0),
        )? =>
        {
            id.signers.primary()
        }
        None => return Err("missing Profile notification signing credential".into()),
    };
    if !vesta_card::RSP_V3 && signer.id().v3 {
        return Err("Profile notification requires its v3 signing credential".into());
    }
    let euicc_certificate = signer.euicc.to_der()?;
    let issuers = signer.issuers.encoded(0xa1)?;
    for address in addresses {
        let seq = allocate_sequence(db)?;
        let (meta, result) = vesta_rsp::notification::management(
            seq,
            event,
            &address,
            iccid,
            &euicc_certificate,
            &issuers,
            |input| signer.sign(input),
        )
        .map_err(|_| "notification signing failed")?;
        store_notification(db, seq, event, &meta, &result)?;
    }
    Ok(())
}

impl Backend<'_> {
    pub(super) fn notifications(&self, tag: u16, v: &[u8]) -> Result<Vec<u8>> {
        vesta_rsp::notification::exchange(
            tag,
            v,
            |seq, mask| {
                let mut delete = sql(DeleteRows::prepare(
                    self.db,
                    "notifications WHERE seq=?1 AND (event & ?2) != 0",
                ))?;
                let rows = sql(delete.execute_count(params![seq, mask]))?;
                Ok(rows != 0)
            },
            |metadata, seq, mask| {
                let mut data = vec![];
                {
                    let q = if metadata {
                        "SELECT metadata FROM notifications WHERE (?1 IS NULL OR seq=?1) AND (event & ?2) != 0 ORDER BY seq"
                    } else {
                        "SELECT result FROM notifications WHERE (?1 IS NULL OR seq=?1) AND (event & ?2) != 0 ORDER BY seq"
                    };
                    let mut stmt = sql(self.db.prepare(q))?;
                    for row in sql(stmt.query_map(params![seq, mask], |r| r.get::<_, Vec<u8>>(0)))?
                    {
                        data.extend(sql(row)?);
                    }
                }
                Ok(data)
            },
        )
    }
    pub(super) fn next_sequence(&self) -> Result<u64> {
        sql(allocate_sequence(self.db))
    }
}

#[cfg(test)]
mod notification_tests {
    use super::*;
    use vesta_card::Sw;
    use vesta_rsp::provisioning::parse_int;

    #[test]
    fn counter_exhaustion_keeps_the_high_water_mark() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE card(seq INTEGER NOT NULL)")
            .unwrap();
        db.execute("INSERT INTO card VALUES(?)", [i64::MAX - 1])
            .unwrap();
        assert_eq!(allocate_sequence(&db).unwrap(), i64::MAX as u64);
        assert!(matches!(
            allocate_sequence(&db),
            Err(rusqlite::Error::QueryReturnedNoRows)
        ));
        let seq: i64 = db
            .query_row("SELECT seq FROM card", [], |r| r.get(0))
            .unwrap();
        assert_eq!(seq, i64::MAX);
    }

    #[test]
    fn queues_evict_the_oldest_entry_of_the_same_kind() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE notifications(seq INTEGER PRIMARY KEY,event INTEGER,metadata BLOB,result BLOB)").unwrap();
        // Both queues straddle the first sequence number wider than u32.
        let base = u64::from(u32::MAX) - 69;
        for n in 1..=49 {
            let (event, result) = if n % 2 == 0 {
                (128, &[0xbf, 0x37][..]) // ProfileInstallationResult
            } else {
                (1, &[0xa1][..]) // LoadRpmPackageResultSigned
            };
            store_notification(&db, base + 2 * n, event, &[], result).unwrap();
            // An OtherSignedNotification can also report an install event.
            store_notification(&db, base + 2 * n + 1, 128, &[], &[0x30]).unwrap();
        }
        let check = |result: &[u8], first, last, step| {
            let mut query = db
                .prepare("SELECT seq FROM notifications WHERE result=? ORDER BY seq")
                .unwrap();
            let stored = query
                .query_map([result], |row| row.get::<_, u64>(0))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            let expected: Vec<_> = (base + first..=base + last).step_by(step).collect();
            assert_eq!(stored, expected);
        };
        let before_retry = || {
            check(&[0xbf, 0x37], 68u64, 96u64, 4);
            check(&[0xa1], 70, 98, 4);
            check(&[0x30], 5, 99, 2);
        };
        before_retry();
        db.execute_batch(
            "CREATE TEMP TRIGGER keep_oldest BEFORE DELETE ON notifications
             BEGIN SELECT RAISE(IGNORE); END;",
        )
        .unwrap();
        for (offset, result) in [(100, &[0xbf, 0x37][..]), (101, &[0x30])] {
            let tx = db.unchecked_transaction().unwrap();
            assert!(matches!(
                store_notification(&tx, base + offset, 128, &[], result),
                Err(rusqlite::Error::StatementChangedRows(_))
            ));
            tx.rollback().unwrap();
            before_retry();
        }
        db.execute_batch("DROP TRIGGER keep_oldest").unwrap();
        store_notification(&db, base + 100, 128, &[], &[0xbf, 0x37]).unwrap();
        store_notification(&db, base + 101, 128, &[], &[0x30]).unwrap();
        check(&[0xbf, 0x37], 72, 100, 4);
        check(&[0xa1], 70, 98, 4);
        check(&[0x30], 7, 101, 2);
        assert_eq!(parse_int(&[0, 255, 255, 255, 255]), Ok(u32::MAX));
        assert_eq!(parse_int(&[0, 127]), Err(Sw::DATA));
    }
}
