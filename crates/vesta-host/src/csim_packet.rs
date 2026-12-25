//! Committed 3GPD packet-data credentials. An absent row selects the SAIP personalization.
use rusqlite::{params, Connection, OptionalExtension};
use vesta_card::CsimPacketData;
use zeroize::Zeroizing;

pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS csim_packet_data(
        iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
        aid BLOB NOT NULL CHECK(typeof(aid)='blob' AND length(aid) BETWEEN 5 AND 16),
        block_id INTEGER NOT NULL CHECK(block_id IN (9,10,12)),
        data BLOB NOT NULL CHECK(typeof(data)='blob' AND length(data) BETWEEN 1 AND 253),
        PRIMARY KEY(iccid,aid,block_id)) WITHOUT ROWID;";

pub(super) fn read(
    db: &Connection,
    iccid: &[u8; 10],
    aid: &[u8],
    kind: CsimPacketData,
) -> rusqlite::Result<Option<Zeroizing<Vec<u8>>>> {
    db.query_row(
        "SELECT data FROM csim_packet_data WHERE iccid=? AND aid=? AND block_id=?",
        params![iccid, aid, kind as u8],
        |row| row.get(0).map(Zeroizing::new),
    )
    .optional()
}

/// The enclosing COMMIT APDU transaction also persists the corresponding file edits.
pub(super) fn write(
    db: &Connection,
    iccid: &[u8; 10],
    aid: &[u8],
    kind: CsimPacketData,
    data: &[u8],
) -> rusqlite::Result<()> {
    let changed = db.execute(
        "INSERT INTO csim_packet_data(iccid,aid,block_id,data) VALUES(?,?,?,?)
         ON CONFLICT(iccid,aid,block_id) DO UPDATE SET data=excluded.data",
        params![iccid, aid, kind as u8, data],
    )?;
    crate::storage::schema::expect_one(changed)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use CsimPacketData::{HrpdChap, MobileIp, SimpleChap};

    #[test]
    fn credential_overrides_are_scoped_to_profile_application_and_block() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch("PRAGMA foreign_keys=ON; CREATE TABLE profiles(iccid BLOB PRIMARY KEY)")
            .unwrap();
        db.execute_batch(SCHEMA).unwrap();
        let first = [1u8; 10];
        let second = [2u8; 10];
        let app = [0xa0, 0, 0, 3, 0x43, 1];
        let sibling = [0xa0, 0, 0, 3, 0x43, 2];
        for iccid in [first, second] {
            db.execute("INSERT INTO profiles VALUES(?)", [iccid])
                .unwrap();
        }
        assert!(read(&db, &first, &app, SimpleChap).unwrap().is_none());

        let tx = db.transaction().unwrap();
        write(&tx, &first, &app, SimpleChap, &[0x10, 0]).unwrap();
        write(&tx, &first, &app, MobileIp, &[0]).unwrap();
        write(&tx, &first, &sibling, SimpleChap, &[0]).unwrap();
        write(&tx, &second, &app, SimpleChap, &[0]).unwrap();
        tx.commit().unwrap();
        assert_eq!(
            read(&db, &first, &app, SimpleChap)
                .unwrap()
                .unwrap()
                .as_slice(),
            [0x10, 0]
        );
        assert_eq!(
            read(&db, &first, &app, MobileIp)
                .unwrap()
                .unwrap()
                .as_slice(),
            [0]
        );
        assert_eq!(
            read(&db, &first, &sibling, SimpleChap)
                .unwrap()
                .unwrap()
                .as_slice(),
            [0]
        );
        assert!(read(&db, &first, &app, HrpdChap).unwrap().is_none());
        db.execute("DELETE FROM profiles WHERE iccid=?", [first])
            .unwrap();
        let count: usize = db
            .query_row("SELECT count(*) FROM csim_packet_data", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 1);
        assert_eq!(
            read(&db, &second, &app, SimpleChap)
                .unwrap()
                .unwrap()
                .as_slice(),
            [0]
        );
        assert!(write(&db, &first, &app, SimpleChap, &[0]).is_err());
    }
}
