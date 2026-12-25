//! SCP03 PUT KEY version changes. The caller's APDU transaction covers both
//! versions. Moving equal-width slots leaves the Profile allocation unchanged.
use super::sql;
use crate::storage::schema::expect_one;
use rusqlite::{params, Connection, OptionalExtension};
use vesta_card::{Result, Sw};
use vesta_profile::security_domain::SecurityDomain;
use zeroize::Zeroizing;

pub(super) struct Slots {
    mask: u8,
    keys: Zeroizing<Vec<u8>>,
    has_factory: bool,
    stored_mask: u8,
}

impl Slots {
    pub(super) fn read(
        db: &Connection,
        iccid: &[u8; 10],
        domain: &SecurityDomain<'_>,
        version: u8,
        width: usize,
    ) -> Result<Self> {
        let initial = domain.scp03_key_slots(version).ok_or(Sw::DATA)?;
        let id = params![iccid, domain.aid, version];
        let managed = sql(db.query_row(
            "SELECT EXISTS(SELECT 1 FROM scp03_managed_versions
             WHERE iccid=? AND aid=? AND version=?)",
            id,
            |row| row.get::<_, bool>(0),
        ))?;
        let row = sql(db
            .query_row(
                "SELECT 7,keys FROM scp03_keysets WHERE iccid=?1 AND aid=?2 AND version=?3
             UNION ALL
             SELECT slots,keys FROM scp03_incomplete WHERE iccid=?1 AND aid=?2 AND version=?3",
                id,
                |row| {
                    Ok((
                        row.get::<_, u8>(0)?,
                        Zeroizing::new(row.get::<_, Vec<u8>>(1)?),
                    ))
                },
            )
            .optional())?;
        let (stored_mask, mut keys) =
            row.unwrap_or_else(|| (0, Zeroizing::new(vec![0; 3 * width])));
        if keys.len() != 3 * width {
            return Err(Sw::DATA);
        }
        let mut mask = stored_mask;
        for (i, key) in initial.into_iter().enumerate() {
            if let Some(key) = key.filter(|_| !managed && mask & (1 << i) == 0) {
                if key.len() != width {
                    return Err(Sw::DATA);
                }
                keys[i * width..(i + 1) * width].copy_from_slice(key);
                mask |= 1 << i;
            }
        }
        Ok(Self {
            mask,
            keys,
            has_factory: !managed && initial.iter().any(Option::is_some),
            stored_mask,
        })
    }

    pub(super) fn components(&self) -> [Option<&[u8]>; 3] {
        let width = self.keys.len() / 3;
        std::array::from_fn(|slot| {
            (self.mask & (1 << slot) != 0).then(|| &self.keys[slot * width..(slot + 1) * width])
        })
    }

    fn save(&self, db: &Connection, iccid: &[u8; 10], aid: &[u8], version: u8) -> Result<()> {
        let id = params![iccid, aid, version];
        if self.stored_mask != 0 {
            let delete = if self.stored_mask == 7 {
                "DELETE FROM scp03_keysets WHERE iccid=? AND aid=? AND version=?"
            } else {
                "DELETE FROM scp03_incomplete WHERE iccid=? AND aid=? AND version=?"
            };
            sql(db.execute(delete, id).and_then(expect_one))?;
        }
        if self.mask == 7 {
            sql(db
                .execute(
                    "INSERT INTO scp03_keysets(iccid,aid,version,keys) VALUES(?,?,?,?)",
                    params![iccid, aid, version, self.keys.as_slice()],
                )
                .and_then(expect_one))?;
        } else if self.mask != 0 {
            sql(db
                .execute(
                    "INSERT INTO scp03_incomplete(iccid,aid,version,slots,keys) VALUES(?,?,?,?,?)",
                    params![iccid, aid, version, self.mask, self.keys.as_slice()],
                )
                .and_then(expect_one))?;
        }
        if self.has_factory {
            sql(db
                .execute(
                    "INSERT INTO scp03_managed_versions(iccid,aid,version) VALUES(?,?,?)",
                    id,
                )
                .and_then(expect_one))?;
        }
        Ok(())
    }
}

pub(super) fn apply(
    db: &Connection,
    iccid: &[u8; 10],
    domain: &SecurityDomain<'_>,
    [previous, version]: [u8; 2],
    first: usize,
    width: usize,
    keys: &[u8],
) -> Result<()> {
    if db.is_autocommit() {
        return Err(Sw(0x6581));
    }
    if previous == version
        || !matches!(width, 16 | 24 | 32)
        || keys.is_empty()
        || !keys.len().is_multiple_of(width)
    {
        return Err(Sw::DATA);
    }
    let count = keys.len() / width;
    if first >= 3 || count > 3 - first {
        return Err(Sw::DATA);
    }
    let moved = ((1u8 << count) - 1) << first;
    let mut source = Slots::read(db, iccid, domain, previous, width)?;
    let mut target = Slots::read(db, iccid, domain, version, width)?;
    if source.mask & moved != moved || target.mask & moved != 0 {
        return Err(Sw::DATA);
    }
    let range = first * width..(first + count) * width;
    target.keys[range.clone()].copy_from_slice(keys);
    source.keys[range].fill(0);
    source.mask &= !moved;
    target.mask |= moved;
    source.save(db, iccid, domain.aid, previous)?;
    target.save(db, iccid, domain.aid, version)
}
