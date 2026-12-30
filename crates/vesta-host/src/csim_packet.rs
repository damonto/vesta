//! Committed 3GPD packet-data credentials. An absent row selects the SAIP personalization.
use crate::storage::access::credentials as credential_records;
use crate::storage::{fields, OptionalRecord, Store};
use vesta_card::CsimPacketData;
use zeroize::Zeroizing;

pub(super) fn read(
    db: &Store,
    iccid: &[u8; 10],
    aid: &[u8],
    kind: CsimPacketData,
) -> crate::storage::Result<Option<Zeroizing<Vec<u8>>>> {
    db.query_row(
        credential_records::CSIM_PACKET_DATA_DATA,
        fields![iccid, aid, kind as u8],
        |row| row.get(0).map(Zeroizing::new),
    )
    .optional()
}

/// The enclosing COMMIT APDU transaction also persists the corresponding file edits.
pub(super) fn write(
    db: &Store,
    iccid: &[u8; 10],
    aid: &[u8],
    kind: CsimPacketData,
    data: &[u8],
) -> crate::storage::Result<()> {
    let changed = db.execute(
        credential_records::SAVE_CSIM_PACKET_DATA,
        fields![iccid, aid, kind as u8, data],
    )?;
    crate::storage::schema::expect_one(changed)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::access::credentials as credential_records;
    use crate::storage::access::profiles as profile_records;
    use CsimPacketData::{HrpdChap, MobileIp, SimpleChap};

    #[test]
    fn credential_overrides_are_scoped_to_profile_application_and_block() {
        let db = Store::in_memory().unwrap();

        let first = [1u8; 10];
        let second = [2u8; 10];
        let app = [0xa0, 0, 0, 3, 0x43, 1];
        let sibling = [0xa0, 0, 0, 3, 0x43, 2];
        for iccid in [first, second] {
            db.seed_profile(&iccid, &iccid);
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
        db.execute(profile_records::REMOVE_PROFILES, [first])
            .unwrap();
        let count: usize = db
            .query_row(credential_records::COUNT_CSIM_PACKET_DATA, [], |r| r.get(0))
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
