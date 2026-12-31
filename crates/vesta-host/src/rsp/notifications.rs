use crate::storage::access::card as card_records;
use crate::storage::access::profiles as profile_records;
use crate::storage::{fields, Store};
use crate::{
    backend::{map_storage_error, Backend},
    identity::{Identity, SignerId},
    storage::schema::expect_one,
};
use vesta_card::Result;

pub(crate) fn receipt_number_available(db: &Store) -> crate::storage::Result<bool> {
    db.request(card_records::CAN_ALLOCATE_NOTIFICATION)
        .query_one([i64::MAX - 1], |row| row.get(0))
}

fn allocate_sequence(db: &Store) -> crate::storage::Result<u64> {
    // Keep the next sequence within the signed storage range.
    let seq = db.query_row(
        card_records::NEXT_NOTIFICATION_SEQUENCE,
        [i64::MAX - 1],
        |r| r.get(0),
    )?;
    Ok(seq)
}

/// Queue a fixture notification in a stopped card using the normal sequence and capacity rules.
#[cfg(feature = "fixture-tools")]
pub fn seed_notification(
    path: &std::path::Path,
    event: u8,
    metadata: &[u8],
    result: &[u8],
) -> std::result::Result<u64, crate::Error> {
    let db = Store::open(path)?;
    let tx = db.transaction()?;
    let sequence = allocate_sequence(&tx)?;
    store_notification(&tx, sequence, event, metadata, result)?;
    tx.commit()?;
    Ok(sequence)
}

// SGP.22 §§2.5.6, 2.10.2 and 3.5: installation and RPM results share
// eviction order. Other notifications have separate storage.
// A signed OtherNotification starts with SEQUENCE, even for notificationInstall.
pub(super) fn store_notification(
    db: &Store,
    seq: u64,
    event: u8,
    metadata: &[u8],
    result: &[u8],
) -> crate::storage::Result<()> {
    let other = result.first() == Some(&0x30);
    let capacity = if other { 48 } else { 16 };
    expect_one(db.execute(
        card_records::INSERT_NOTIFICATIONS,
        fields![seq, event, metadata, result],
    )?)?;
    db.execute(card_records::PRUNE_NOTIFICATIONS, fields![other, capacity])
        .map(drop)
}

/// Verify that every matching notification recipient was removed.
pub(super) fn clear_subscriptions(db: &Store, iccid: &[u8]) -> crate::storage::Result<()> {
    db.execute(profile_records::REMOVE_SUBSCRIPTIONS, fields![iccid])
        .map(drop)
}

// The enclosing APDU transaction covers both the configuration and its recipients.
pub(super) fn save_subscriptions(
    db: &Store,
    iccid: &[u8],
    entries: Option<&[(u8, String)]>,
) -> crate::storage::Result<()> {
    clear_subscriptions(db, iccid)?;
    db.execute(
        profile_records::REMOVE_PROFILE_EMPTY_NOTIFICATION_CONFIG,
        fields![iccid],
    )?;
    match entries {
        Some([]) => {
            expect_one(db.execute(
                profile_records::INSERT_PROFILE_EMPTY_NOTIFICATION_CONFIG,
                [iccid],
            )?)?;
        }
        Some(entries) => {
            let insert = db.request(profile_records::INSERT_SUBSCRIPTIONS);
            for (event, address) in entries {
                expect_one(insert.execute(fields![iccid, event, address])?)?;
            }
        }
        None => (),
    }
    Ok(())
}

pub(crate) fn management_notification(
    db: &Store,
    identity: Option<&Identity>,
    iccid: &[u8; 10],
    event: u8,
) -> std::result::Result<(), crate::Error> {
    ordered_management_notification(db, identity, iccid, event, None)
}

pub(super) fn ordered_management_notification(
    db: &Store,
    identity: Option<&Identity>,
    iccid: &[u8; 10],
    event: u8,
    last_address: Option<&str>,
) -> std::result::Result<(), crate::Error> {
    let stmt = db.request(profile_records::SUBSCRIPTIONS_ADDRESS);
    let addresses = stmt
        .query_map(fields![iccid.as_slice(), event, last_address], |r| {
            r.get::<_, String>(0)
        })?
        .collect::<crate::storage::Result<Vec<_>>>()?;
    if addresses.is_empty() {
        return Ok(());
    }
    use crate::storage::OptionalRecord;
    let id = identity.ok_or("subscribed notification requires a signing identity")?;
    let selected = db
        .query_row(
            profile_records::READ_PROFILE_SIGNERS,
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
            profile_records::HAS_FACTORY_TEST_PROFILES,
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
                let delete = self
                    .db
                    .request(card_records::REMOVE_NOTIFICATIONS_BY_SEQ_EVENT);
                let rows = map_storage_error(delete.execute(fields![seq, mask]))?;
                Ok(rows != 0)
            },
            |metadata, seq, mask| {
                let mut data = vec![];
                {
                    let q = if metadata {
                        card_records::NOTIFICATIONS_METADATA
                    } else {
                        card_records::NOTIFICATIONS_RESULT
                    };
                    let stmt = self.db.request(q);
                    for row in map_storage_error(
                        stmt.query_map(fields![seq, mask], |r| r.get::<_, Vec<u8>>(0)),
                    )? {
                        data.extend(map_storage_error(row)?);
                    }
                }
                Ok(data)
            },
        )
    }
    pub(super) fn next_sequence(&self) -> Result<u64> {
        map_storage_error(allocate_sequence(self.db))
    }
}

#[cfg(test)]
mod notification_tests {
    use super::*;
    use crate::storage::access::card as card_records;
    use crate::storage::testing::{Fault, Write};
    use vesta_card::Sw;
    use vesta_rsp::provisioning::parse_int;

    #[test]
    fn counter_exhaustion_keeps_the_high_water_mark() {
        let db = Store::in_memory().unwrap();

        db.execute(card_records::INSERT_CARD_BY_EID, [[0; 16]])
            .unwrap();
        db.execute(card_records::SEED_NOTIFICATION_SEQUENCE, [i64::MAX - 1])
            .unwrap();
        assert_eq!(allocate_sequence(&db).unwrap(), i64::MAX as u64);
        assert!(allocate_sequence(&db)
            .unwrap_err()
            .is::<crate::storage::fields::Missing>());
        let seq: i64 = db
            .query_row(card_records::CARD_SEQ, [], |r| r.get(0))
            .unwrap();
        assert_eq!(seq, i64::MAX);
    }

    #[test]
    fn queues_evict_the_oldest_entry_of_the_same_kind() {
        let db = Store::in_memory().unwrap();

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
            let query = db.request(card_records::NOTIFICATIONS_SEQ);
            let stored = query
                .query_map([result], |row| row.get::<_, u64>(0))
                .unwrap()
                .collect::<crate::storage::Result<Vec<_>>>()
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
        db.fail_write(Fault::new(Write::Delete, "notifications"));
        for (offset, result) in [(100, &[0xbf, 0x37][..]), (101, &[0x30])] {
            let tx = db.transaction().unwrap();
            assert!(store_notification(&tx, base + offset, 128, &[], result).is_err());
            tx.rollback().unwrap();
            before_retry();
        }
        db.clear_fault();
        store_notification(&db, base + 100, 128, &[], &[0xbf, 0x37]).unwrap();
        store_notification(&db, base + 101, 128, &[], &[0x30]).unwrap();
        check(&[0xbf, 0x37], 72, 100, 4);
        check(&[0xa1], 70, 98, 4);
        check(&[0x30], 7, 101, 2);
        assert_eq!(parse_int(&[0, 255, 255, 255, 255]), Ok(u32::MAX));
        assert_eq!(parse_int(&[0, 127]), Err(Sw::DATA));
    }
}
