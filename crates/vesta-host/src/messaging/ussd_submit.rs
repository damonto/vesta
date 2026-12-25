//! TS 31.115 §6.4 and Annex A. A long PoR is sent in 160-octet USSD strings.
use crate::{backend::sql, der::wrap};
use rusqlite::{params, Connection, OptionalExtension};
use vesta_card::{Result, Sw};

const PART_SIZE: usize = 156; // PFI and the three-octet CCF precede the data.
pub(crate) use vesta_scp::scp80::USSD_LIMIT as PACKET_LIMIT;

pub(crate) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS scp80_naa_ussd_submit(
        iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
        aid BLOB NOT NULL CHECK(length(aid) BETWEEN 5 AND 16),
        ref INTEGER NOT NULL CHECK(ref BETWEEN 0 AND 255),
        seq INTEGER NOT NULL CHECK(seq BETWEEN 1 AND 255),
        packet BLOB CHECK(packet IS NULL OR length(packet) BETWEEN 160 AND 39780),
        PRIMARY KEY(iccid,aid)) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS scp80_short_ussd_submit(
        iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
        aid BLOB NOT NULL CHECK(length(aid) BETWEEN 5 AND 16),
        packet BLOB NOT NULL CHECK(length(packet) BETWEEN 1 AND 159),
        PRIMARY KEY(iccid,aid)) WITHOUT ROWID;";

pub(crate) fn ensure_slot(db: &Connection, iccid: &[u8; 10], aid: &[u8]) -> Result<()> {
    let busy: bool = sql(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM scp80_naa_ussd_submit
         WHERE iccid=?1 AND aid=?2 AND packet IS NOT NULL
         UNION ALL SELECT 1 FROM scp80_short_ussd_submit WHERE iccid=?1 AND aid=?2)",
        params![iccid, aid],
        |r| r.get(0),
    ))?;
    if busy {
        Err(Sw(0x9300))
    } else {
        Ok(())
    }
}

pub(crate) fn queue(db: &Connection, iccid: &[u8; 10], aid: &[u8], packet: &[u8]) -> Result<()> {
    if !(1..=PACKET_LIMIT).contains(&packet.len()) {
        return Err(Sw::LENGTH);
    }
    ensure_slot(db, iccid, aid)?;
    if packet.len() < 160 {
        sql(crate::storage::schema::execute_one(
            db,
            "INSERT INTO scp80_short_ussd_submit(iccid,aid,packet) VALUES(?,?,?)",
            params![iccid, aid, packet],
        ))?;
        return Ok(());
    }
    // Keep the last reference even after the terminal consumes the final part.
    let changed = sql(db.execute(
        "INSERT INTO scp80_naa_ussd_submit(iccid,aid,ref,seq,packet) VALUES(?1,?2,0,1,?3)
         ON CONFLICT(iccid,aid) DO UPDATE SET ref=(ref+1)%256,seq=1,packet=excluded.packet
         WHERE packet IS NULL",
        params![iccid, aid, packet],
    ))?;
    if changed == 0 {
        ensure_slot(db, iccid, aid)?;
        return Err(Sw(0x6581));
    }
    Ok(())
}

pub(crate) fn pending(db: &Connection, iccid: &[u8; 10], aid: &[u8]) -> Result<Option<Vec<u8>>> {
    sql(db
        .query_row(
            "SELECT ref,seq,(length(packet)+?3-1)/?3,substr(packet,(seq-1)*?3+1,?3)
         FROM scp80_naa_ussd_submit WHERE iccid=?1 AND aid=?2 AND packet IS NOT NULL
         UNION ALL SELECT 0,1,1,packet FROM scp80_short_ussd_submit WHERE iccid=?1 AND aid=?2",
            params![iccid, aid, PART_SIZE],
            |r| {
                let seq = r.get::<_, u8>(1)?;
                let total: u8 = r.get(2)?;
                let mut data = if total == 1 {
                    vec![0x96, 1] // No concatenation control field.
                } else {
                    vec![0x96, 5, r.get(0)?, total, seq]
                };
                data.extend(r.get::<_, Vec<u8>>(3)?);
                // The USSD segment counter reaches FF, while CAT command numbers wrap at FE.
                let number = vesta_profile::next_proactive_command_number(seq - 1);
                let mut fields = vec![0x81, 3, number, 0x12, 0, 0x82, 2, 0x81, 0x83];
                fields.extend(wrap(0x8a, &data));
                Ok(wrap(0xd0, &fields))
            },
        )
        .optional())
}

pub(crate) fn complete(
    db: &Connection,
    iccid: &[u8; 10],
    aid: &[u8],
    performed: bool,
) -> Result<()> {
    if sql(db.execute(
        "DELETE FROM scp80_short_ussd_submit WHERE iccid=?1 AND aid=?2",
        params![iccid, aid],
    ))? == 1
    {
        return Ok(());
    }
    if performed
        && sql(db.execute(
            "UPDATE scp80_naa_ussd_submit SET seq=seq+1
             WHERE iccid=?1 AND aid=?2 AND seq*?3 < length(packet)",
            params![iccid, aid, PART_SIZE],
        ))? != 0
    {
        return Ok(());
    }
    let finished = sql(db.execute(
        "UPDATE scp80_naa_ussd_submit SET packet=NULL
         WHERE iccid=?1 AND aid=?2 AND packet IS NOT NULL AND (NOT ?3 OR seq*?4 >= length(packet))",
        params![iccid, aid, performed, PART_SIZE],
    ))?;
    if finished != 1 {
        return Err(Sw(0x6581));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_length_receipt_keeps_sequence_and_reference_across_attempts() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("PRAGMA foreign_keys=ON; CREATE TABLE profiles(iccid BLOB PRIMARY KEY)")
            .unwrap();
        db.execute_batch(SCHEMA).unwrap();
        let iccid = [1; 10];
        let aid = vesta_profile::IMSI_USIM_PREFIX;
        db.execute("INSERT INTO profiles VALUES(?)", [iccid])
            .unwrap();
        let packet: Vec<_> = (0..PACKET_LIMIT).map(|i| i as u8).collect();
        queue(&db, &iccid, aid, &packet[..159]).unwrap();
        assert_eq!(ensure_slot(&db, &iccid, aid), Err(Sw(0x9300)));
        let single = pending(&db, &iccid, aid).unwrap().unwrap();
        assert!(single.ends_with(&[&[0x96, 1], &packet[..159]].concat()));
        complete(&db, &iccid, aid, true).unwrap();
        assert_eq!(
            queue(&db, &iccid, aid, &vec![0; PACKET_LIMIT + 1]),
            Err(Sw::LENGTH)
        );
        queue(&db, &iccid, aid, &packet).unwrap();
        assert_eq!(queue(&db, &iccid, aid, &packet), Err(Sw(0x9300)));
        let first = pending(&db, &iccid, aid).unwrap();
        db.execute_batch(
            "CREATE TEMP TRIGGER ignore_ack BEFORE UPDATE OF seq ON scp80_naa_ussd_submit
                          BEGIN SELECT RAISE(IGNORE); END",
        )
        .unwrap();
        assert_eq!(complete(&db, &iccid, aid, true), Err(Sw(0x6581)));
        assert_eq!(pending(&db, &iccid, aid).unwrap(), first);
        db.execute_batch("DROP TRIGGER ignore_ack").unwrap();
        for (index, part) in packet.chunks(PART_SIZE).enumerate() {
            let command = pending(&db, &iccid, aid).unwrap().unwrap();
            let mut body = crate::der::next(&mut command.as_slice(), 0xd0)
                .unwrap()
                .value;
            let seq = (index + 1) as u8;
            assert_eq!(
                crate::der::next(&mut body, 0x81).unwrap().value,
                [if seq == 255 { 1 } else { seq }, 0x12, 0]
            );
            assert_eq!(
                crate::der::next(&mut body, 0x82).unwrap().value,
                [0x81, 0x83]
            );
            let data = crate::der::next(&mut body, 0x8a).unwrap().value;
            assert_eq!(&data[..5], &[0x96, 5, 0, 255, seq]);
            assert_eq!(&data[5..], part);
            assert!(body.is_empty());
            complete(&db, &iccid, aid, true).unwrap();
        }
        assert_eq!(pending(&db, &iccid, aid).unwrap(), None);
        queue(&db, &iccid, aid, &packet[..160]).unwrap();
        let command = pending(&db, &iccid, aid).unwrap().unwrap();
        assert!(command.windows(5).any(|part| part == [0x96, 5, 1, 2, 1]));
        complete(&db, &iccid, aid, false).unwrap();
        assert_eq!(ensure_slot(&db, &iccid, aid), Ok(()));
    }
}
