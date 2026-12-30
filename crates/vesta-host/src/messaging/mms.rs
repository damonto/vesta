//! Native MMS transfer reports and notification receiver (ETSI TS 102 223 §§7.6–7.7).
use crate::storage::access::messaging as message_records;
use crate::storage::{fields, OptionalRecord, Store};
use crate::{backend::map_storage_error, storage::schema::expect_one};
use vesta_card::{MmsTransfer, MmsTransferUpdate, Result, Sw};

/// ENVELOPE carries no sequence number. Append in arrival order and publish
/// only after Last Envelope, in the same host transaction as its acknowledgement.
pub(crate) fn receive(
    db: &Store,
    iccid: &[u8; 10],
    aid: &[u8],
    fragment: &[u8],
    last: bool,
) -> Result<()> {
    let pending: Option<Vec<u8>> = map_storage_error(
        db.query_row(
            message_records::CAT_MMS_NOTIFICATIONS_DATA,
            fields![iccid, aid],
            |row| row.get(0),
        )
        .optional(),
    )?;
    let had_pending = pending.is_some();
    let mut data = pending.unwrap_or_default();
    let oversized = data.len() + fragment.len() > usize::from(u16::MAX);
    if had_pending && (last || oversized) {
        // No message identifier is available to resynchronize an oversized chain.
        // Retire the pending message in the same transaction as publication.
        map_storage_error(
            db.execute(
                message_records::REMOVE_CAT_MMS_NOTIFICATIONS,
                fields![iccid, aid],
            )
            .and_then(expect_one),
        )?;
    }
    if oversized {
        return Err(Sw(0x6f00));
    }
    data.extend_from_slice(fragment);
    map_storage_error(
        db.execute(
            message_records::SAVE_CAT_MMS_NOTIFICATIONS,
            fields![iccid, aid, last, data],
        )
        .and_then(expect_one),
    )?;
    Ok(())
}

/// Keep up to eight outstanding requests and the latest completed report for each USIM.
pub(crate) fn update_transfer(
    db: &Store,
    iccid: &[u8; 10],
    aid: &[u8],
    transfer: MmsTransfer<'_>,
    update: MmsTransferUpdate<'_>,
) -> Result<()> {
    let key = fields![
        iccid,
        aid,
        transfer.path,
        transfer.identifier,
        transfer.submission
    ];
    match update {
        MmsTransferUpdate::Requested => {
            let outstanding: usize = map_storage_error(db.query_row(
                message_records::COUNT_CAT_MMS_TRANSFERS,
                fields![iccid, aid],
                |r| r.get(0),
            ))?;
            if outstanding >= 8 {
                return Err(Sw(0x6a84));
            }
            let changed =
                map_storage_error(db.execute(message_records::SAVE_CAT_MMS_TRANSFERS, key))?;
            if changed == 0 {
                return Err(Sw::CONDITIONS);
            }
        }
        MmsTransferUpdate::Report { fragment, last } => {
            let length: usize = map_storage_error(
                db.query_row(
                    message_records::UPDATE_TRANSFER_CAT_MMS_TRANSFERS,
                    key,
                    |r| r.get(0),
                )
                .optional(),
            )?
            .ok_or(Sw::CONDITIONS)?;
            if length + fragment.len() > usize::from(u16::MAX) {
                map_storage_error(
                    db.execute(message_records::REMOVE_CAT_MMS_TRANSFERS, key)
                        .and_then(expect_one),
                )?;
                return Err(Sw(0x6f00));
            }
            if last {
                map_storage_error(db.execute(
                    message_records::REMOVE_CAT_MMS_TRANSFERS_BY_COMPLETE_ICCID_AID,
                    fields![iccid, aid],
                ))?;
            }
            map_storage_error(
                db.execute(
                    message_records::SET_CAT_MMS_TRANSFERS_DATA,
                    fields![
                        iccid,
                        aid,
                        transfer.path,
                        transfer.identifier,
                        transfer.submission,
                        fragment,
                        last
                    ],
                )
                .and_then(expect_one),
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::access::fixtures as fixture_records;
    use crate::storage::access::messaging as message_records;
    use crate::storage::access::profiles as profile_records;
    use crate::storage::testing::{Fault, Write};

    fn initialise(db: &mut Store) {
        let tx = db.transaction().unwrap();

        tx.commit().unwrap();
    }

    #[test]
    fn resume_pending_transfers() {
        let mut db = Store::in_memory().unwrap();
        db.seed_profile(&[0; 10], &[0; 10]);
        initialise(&mut db);
        db.execute(fixture_records::INSERT_CAT_MMS_TRANSFERS, [])
            .unwrap();
        db.execute(fixture_records::INSERT_CAT_MMS_TRANSFERS_BY_ALL, [])
            .unwrap();
        initialise(&mut db);
        let request = MmsTransfer {
            submission: false,
            path: &[0x3f, 0, 0x7f, 0xff],
            identifier: &[],
        };
        update_transfer(&db, &[0; 10], &[1], request, MmsTransferUpdate::Requested).unwrap();
        initialise(&mut db);
        let rows = || {
            db.request(message_records::READ_CAT_MMS_TRANSFERS)
                .query_map([], |r| {
                    Ok((
                        r.get::<_, bool>(0)?,
                        r.get::<_, bool>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                    ))
                })
                .unwrap()
                .collect::<crate::storage::Result<Vec<_>>>()
                .unwrap()
        };
        assert_eq!(
            rows(),
            [
                (false, false, vec![]),
                (false, true, vec![1]),
                (true, false, vec![2])
            ]
        );
        update_transfer(
            &db,
            &[0; 10],
            &[1],
            MmsTransfer {
                submission: true,
                ..request
            },
            MmsTransferUpdate::Report {
                fragment: &[3],
                last: true,
            },
        )
        .unwrap();
        assert_eq!(rows(), [(false, false, vec![]), (true, true, vec![2, 3])]);
    }

    #[test]
    fn transfer_limit_recipient_isolation_and_publish_rollback() {
        let mut db = Store::in_memory().unwrap();

        initialise(&mut db);
        let iccid = [1; 10];
        let peer = [2; 10];
        for id in [iccid, peer] {
            db.seed_profile(&id, &id);
        }
        let request = MmsTransfer {
            submission: true,
            path: &[0x3f, 0, 0x4f, 1],
            identifier: &[1],
        };
        let aid = &[1];
        let report = |byte, last| MmsTransferUpdate::Report {
            fragment: byte,
            last,
        };
        update_transfer(&db, &iccid, aid, request, MmsTransferUpdate::Requested).unwrap();
        for (id, app) in [(&peer, aid.as_slice()), (&iccid, &[2][..])] {
            assert_eq!(
                update_transfer(&db, id, app, request, report(b"A", true)),
                Err(Sw::CONDITIONS)
            );
        }
        update_transfer(&db, &iccid, aid, request, report(b"old", true)).unwrap();
        for id in 1..=8 {
            let next = MmsTransfer {
                identifier: &[id],
                ..request
            };
            update_transfer(&db, &iccid, aid, next, MmsTransferUpdate::Requested).unwrap();
        }
        assert_eq!(
            update_transfer(
                &db,
                &iccid,
                aid,
                MmsTransfer {
                    identifier: &[9],
                    ..request
                },
                MmsTransferUpdate::Requested
            ),
            Err(Sw(0x6a84))
        );
        update_transfer(&db, &iccid, aid, request, report(b"A", false)).unwrap();
        db.fail_write(Fault::new(Write::Update, "cat_mms_transfers").field("complete", 1));
        {
            let tx = db.transaction().unwrap();
            assert_eq!(
                update_transfer(&tx, &iccid, aid, request, report(b"B", true)),
                Err(Sw(0x6581))
            );
        }
        db.clear_fault();
        db.fail_write(Fault::new(Write::Delete, "cat_mms_transfers").field("complete", 1));
        let other = MmsTransfer {
            identifier: &[2],
            ..request
        };
        {
            let tx = db.transaction().unwrap();
            assert_eq!(
                update_transfer(&tx, &iccid, aid, other, report(b"C", true)),
                Err(Sw(0x6581))
            );
        }
        assert_eq!(
            db.query_row(message_records::CAT_MMS_TRANSFERS_DATA, [], |row| row
                .get::<_, Vec<u8>>(0),)
                .unwrap(),
            b""
        );
        let state = |complete: bool| {
            db.query_row(
                message_records::CAT_MMS_TRANSFERS_DATA_BY_IDENTIFIER_COMPLETE,
                [complete],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .unwrap()
        };
        assert_eq!(state(true), b"old");
        assert_eq!(state(false), b"A");
        db.clear_fault();
        update_transfer(&db, &iccid, aid, request, report(b"B", true)).unwrap();
        assert_eq!(state(true), b"AB");
        db.execute(profile_records::REMOVE_PROFILES, [iccid])
            .unwrap();
        assert_eq!(
            db.query_row(message_records::COUNT_CAT_MMS_TRANSFERS_BY_ALL, [], |row| {
                row.get::<_, usize>(0)
            })
            .unwrap(),
            0
        );
    }

    #[test]
    fn incomplete_notifications_are_scoped_and_survive_a_failed_publish() {
        let db = Store::in_memory().unwrap();

        let iccid = [1; 10];
        db.seed_profile(&iccid, &iccid);
        receive(&db, &iccid, &[1], &[42], true).unwrap();
        receive(&db, &iccid, &[1], &[1], false).unwrap();
        receive(&db, &iccid, &[2], &[2], false).unwrap();
        db.fail_write(Fault::new(Write::Delete, "cat_mms_notifications"));
        {
            let tx = db.transaction().unwrap();
            assert_eq!(receive(&tx, &iccid, &[1], &[3], true), Err(Sw(0x6581)));
        }
        db.clear_fault();
        db.fail_write(Fault::new(Write::Insert, "cat_mms_notifications").field("complete", 1));
        {
            let tx = db.transaction().unwrap();
            assert_eq!(receive(&tx, &iccid, &[1], &[3], true), Err(Sw(0x6581)));
        }
        let data = |aid, complete| {
            db.query_row(
                message_records::CAT_MMS_NOTIFICATIONS_DATA_BY_COMPLETE_ICCID_AID,
                fields![iccid, [aid], complete],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()
            .unwrap()
        };
        assert_eq!(data(1u8, true), Some(vec![42]));
        assert_eq!(data(1, false), Some(vec![1]));
        db.clear_fault();
        receive(&db, &iccid, &[1], &[3], true).unwrap();
        assert_eq!(data(1, true), Some(vec![1, 3]));
        assert_eq!(data(1, false), None);
        // An oversized chain leaves other recipients and published messages intact.
        assert_eq!(
            receive(&db, &iccid, &[2], &vec![4; 65535], true),
            Err(Sw(0x6f00))
        );
        assert_eq!(data(2, false), None);
        assert_eq!(data(1, true), Some(vec![1, 3]));
    }
}
