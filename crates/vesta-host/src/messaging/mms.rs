//! Native MMS transfer reports and notification receiver (ETSI TS 102 223 §§7.6–7.7).
use crate::{backend::sql, storage::schema::expect_one};
use rusqlite::{params, Connection, OptionalExtension};
use vesta_card::{MmsTransfer, MmsTransferUpdate, Result, Sw};

pub(crate) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS cat_mms_notifications(
        iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
        aid BLOB NOT NULL, complete INTEGER NOT NULL CHECK(complete IN (0,1)),
        data BLOB NOT NULL CHECK(length(data) BETWEEN 1 AND 65535),
        PRIMARY KEY(iccid,aid,complete)) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS cat_mms_transfers(
        iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
        aid BLOB NOT NULL, path BLOB NOT NULL, identifier BLOB NOT NULL,
        submission INTEGER NOT NULL CHECK(submission IN (0,1)),
        complete INTEGER NOT NULL CHECK(complete IN (0,1)),
        data BLOB NOT NULL CHECK(length(data)<=65535),
        PRIMARY KEY(iccid,aid,path,identifier,submission,complete)) WITHOUT ROWID;";

/// ENVELOPE carries no sequence number. Append in arrival order and publish
/// only after Last Envelope, in the same host transaction as its acknowledgement.
pub(crate) fn receive(
    db: &Connection,
    iccid: &[u8; 10],
    aid: &[u8],
    fragment: &[u8],
    last: bool,
) -> Result<()> {
    let pending: Option<Vec<u8>> = sql(db
        .query_row(
            "SELECT data FROM cat_mms_notifications WHERE iccid=? AND aid=? AND complete=0",
            params![iccid, aid],
            |row| row.get(0),
        )
        .optional())?;
    let had_pending = pending.is_some();
    let mut data = pending.unwrap_or_default();
    let oversized = data.len() + fragment.len() > usize::from(u16::MAX);
    if had_pending && (last || oversized) {
        // No message identifier is available to resynchronize an oversized chain.
        // Retire the pending message in the same transaction as publication.
        sql(db
            .execute(
                "DELETE FROM cat_mms_notifications WHERE iccid=? AND aid=? AND complete=0",
                params![iccid, aid],
            )
            .and_then(expect_one))?;
    }
    if oversized {
        return Err(Sw(0x6f00));
    }
    data.extend_from_slice(fragment);
    sql(db
        .execute(
            "INSERT INTO cat_mms_notifications(iccid,aid,complete,data) VALUES(?,?,?,?)
         ON CONFLICT(iccid,aid,complete) DO UPDATE SET data=excluded.data",
            params![iccid, aid, last, data],
        )
        .and_then(expect_one))?;
    Ok(())
}

/// Keep up to eight outstanding requests and the latest completed report for each USIM.
pub(crate) fn update_transfer(
    db: &Connection,
    iccid: &[u8; 10],
    aid: &[u8],
    transfer: MmsTransfer<'_>,
    update: MmsTransferUpdate<'_>,
) -> Result<()> {
    let key = params![
        iccid,
        aid,
        transfer.path,
        transfer.identifier,
        transfer.submission
    ];
    match update {
        MmsTransferUpdate::Requested => {
            let outstanding: usize = sql(db.query_row(
                "SELECT count(*) FROM cat_mms_transfers WHERE iccid=? AND aid=? AND complete=0",
                params![iccid, aid],
                |r| r.get(0),
            ))?;
            if outstanding >= 8 {
                return Err(Sw(0x6a84));
            }
            let changed = sql(db.execute(
                "INSERT INTO cat_mms_transfers VALUES(?1,?2,?3,?4,?5,0,x'')
                 ON CONFLICT DO NOTHING",
                key,
            ))?;
            if changed == 0 {
                return Err(Sw::CONDITIONS);
            }
        }
        MmsTransferUpdate::Report { fragment, last } => {
            let length: usize = sql(db
                .query_row(
                    "SELECT length(data) FROM cat_mms_transfers WHERE iccid=? AND aid=? AND path=?
                 AND identifier=? AND submission=? AND complete=0",
                    key,
                    |r| r.get(0),
                )
                .optional())?
            .ok_or(Sw::CONDITIONS)?;
            if length + fragment.len() > usize::from(u16::MAX) {
                sql(db
                    .execute(
                        "DELETE FROM cat_mms_transfers WHERE iccid=? AND aid=? AND path=?
                     AND identifier=? AND submission=? AND complete=0",
                        key,
                    )
                    .and_then(expect_one))?;
                return Err(Sw(0x6f00));
            }
            if last {
                sql(db.execute(
                    "DELETE FROM cat_mms_transfers WHERE iccid=? AND aid=? AND complete=1",
                    params![iccid, aid],
                ))?;
            }
            sql(db.execute(
                "UPDATE cat_mms_transfers SET data=CAST(data || ?6 AS BLOB),complete=?7
                 WHERE iccid=?1 AND aid=?2 AND path=?3 AND identifier=?4 AND submission=?5 AND complete=0
                   AND (?7=0 OR NOT EXISTS(SELECT 1 FROM cat_mms_transfers
                                           WHERE iccid=?1 AND aid=?2 AND complete=1))",
                params![
                    iccid,
                    aid,
                    transfer.path,
                    transfer.identifier,
                    transfer.submission,
                    fragment,
                    last
                ],
            ).and_then(expect_one))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn initialise(db: &mut Connection) {
        let tx = db.transaction().unwrap();
        tx.execute_batch(SCHEMA).unwrap();
        tx.commit().unwrap();
    }

    #[test]
    fn resume_pending_transfers() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "PRAGMA foreign_keys=ON;
             CREATE TABLE profiles(iccid BLOB PRIMARY KEY);
             INSERT INTO profiles VALUES(zeroblob(10));
             ",
        )
        .unwrap();
        initialise(&mut db);
        db.execute_batch("             INSERT INTO cat_mms_transfers VALUES(zeroblob(10),x'01',x'3f007fff',x'',0,1,x'01');
             INSERT INTO cat_mms_transfers VALUES(zeroblob(10),x'01',x'3f007fff',x'',1,0,x'02');",
        )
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
            db.prepare("SELECT submission,complete,data FROM cat_mms_transfers ORDER BY 1,2")
                .unwrap()
                .query_map([], |r| {
                    Ok((
                        r.get::<_, bool>(0)?,
                        r.get::<_, bool>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                    ))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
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
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch("PRAGMA foreign_keys=ON; CREATE TABLE profiles(iccid BLOB PRIMARY KEY)")
            .unwrap();
        initialise(&mut db);
        let iccid = [1; 10];
        let peer = [2; 10];
        for id in [iccid, peer] {
            db.execute("INSERT INTO profiles VALUES(?)", [id]).unwrap();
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
        db.execute_batch(
            "CREATE TEMP TRIGGER fail_publish BEFORE UPDATE ON cat_mms_transfers
                          WHEN NEW.complete=1 BEGIN SELECT RAISE(IGNORE); END;",
        )
        .unwrap();
        {
            let tx = db.transaction().unwrap();
            assert_eq!(
                update_transfer(&tx, &iccid, aid, request, report(b"B", true)),
                Err(Sw(0x6581))
            );
        }
        db.execute_batch(
            "DROP TRIGGER fail_publish;
             CREATE TEMP TRIGGER refuse_retirement BEFORE DELETE ON cat_mms_transfers
             WHEN OLD.complete=1 BEGIN SELECT RAISE(IGNORE); END;",
        )
        .unwrap();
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
            db.query_row(
                "SELECT data FROM cat_mms_transfers WHERE identifier=x'02' AND complete=0",
                [],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .unwrap(),
            b""
        );
        let state = |complete: bool| {
            db.query_row(
                "SELECT data FROM cat_mms_transfers WHERE identifier=x'01' AND complete=?",
                [complete],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .unwrap()
        };
        assert_eq!(state(true), b"old");
        assert_eq!(state(false), b"A");
        db.execute_batch("DROP TRIGGER refuse_retirement").unwrap();
        update_transfer(&db, &iccid, aid, request, report(b"B", true)).unwrap();
        assert_eq!(state(true), b"AB");
        db.execute("DELETE FROM profiles WHERE iccid=?", [iccid])
            .unwrap();
        assert_eq!(
            db.query_row("SELECT count(*) FROM cat_mms_transfers", [], |row| row
                .get::<_, usize>(0))
                .unwrap(),
            0
        );
    }

    #[test]
    fn incomplete_notifications_are_scoped_and_survive_a_failed_publish() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE profiles(iccid BLOB PRIMARY KEY)")
            .unwrap();
        db.execute_batch(SCHEMA).unwrap();
        let iccid = [1; 10];
        db.execute("INSERT INTO profiles VALUES(?)", [iccid])
            .unwrap();
        receive(&db, &iccid, &[1], &[42], true).unwrap();
        receive(&db, &iccid, &[1], &[1], false).unwrap();
        receive(&db, &iccid, &[2], &[2], false).unwrap();
        db.execute_batch(
            "CREATE TEMP TRIGGER refuse_retirement BEFORE DELETE ON cat_mms_notifications
             BEGIN SELECT RAISE(IGNORE); END;",
        )
        .unwrap();
        {
            let tx = db.transaction().unwrap();
            assert_eq!(receive(&tx, &iccid, &[1], &[3], true), Err(Sw(0x6581)));
        }
        db.execute_batch(
            "DROP TRIGGER refuse_retirement;
             CREATE TEMP TRIGGER refuse_publish BEFORE INSERT ON cat_mms_notifications
             WHEN NEW.complete=1 BEGIN SELECT RAISE(IGNORE); END;",
        )
        .unwrap();
        {
            let tx = db.transaction().unwrap();
            assert_eq!(receive(&tx, &iccid, &[1], &[3], true), Err(Sw(0x6581)));
        }
        let data = |aid, complete| {
            db.query_row(
                "SELECT data FROM cat_mms_notifications WHERE iccid=? AND aid=? AND complete=?",
                params![iccid, [aid], complete],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()
            .unwrap()
        };
        assert_eq!(data(1u8, true), Some(vec![42]));
        assert_eq!(data(1, false), Some(vec![1]));
        db.execute_batch("DROP TRIGGER refuse_publish").unwrap();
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
