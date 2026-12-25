//! Persistent AES transport keys loaded through a security domain’s authenticated RAM interface.
use crate::backend::sql;
use rusqlite::{params, Connection, OptionalExtension};
use vesta_card::{Result, Sw};
use vesta_profile::security_domain::{Scp80Key, Scp80Keyset, SecurityDomain};
use zeroize::Zeroizing;

pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS scp80_keys(
    iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
    aid BLOB NOT NULL CHECK(length(aid) BETWEEN 5 AND 16),
    version INTEGER NOT NULL CHECK(version BETWEEN 1 AND 15),
    id INTEGER NOT NULL CHECK(id BETWEEN 1 AND 3),
    key BLOB NOT NULL CHECK(length(key) IN (16,24,32)),
    PRIMARY KEY(iccid,aid,version,id)) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS scp80_added_sets(
    iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
    aid BLOB NOT NULL CHECK(length(aid) BETWEEN 5 AND 16),
    version INTEGER NOT NULL CHECK(version BETWEEN 1 AND 15),
    mac_len INTEGER NOT NULL CHECK(mac_len IN (4,8)),
    PRIMARY KEY(iccid,aid,version)) WITHOUT ROWID;
    CREATE VIEW IF NOT EXISTS scp80_allocations AS
        SELECT iccid, sum(length(key) + (id=2)) AS bytes FROM scp80_keys
        JOIN scp80_added_sets USING (iccid,aid,version) GROUP BY iccid;
    CREATE TABLE IF NOT EXISTS scp80_managed_factory_sets(
        iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
        aid BLOB NOT NULL, version INTEGER NOT NULL CHECK(version BETWEEN 1 AND 15),
        prepaid INTEGER NOT NULL CHECK(prepaid BETWEEN 1 AND 97),
        PRIMARY KEY(iccid,aid,version)) WITHOUT ROWID;
    CREATE VIEW IF NOT EXISTS scp80_net_allocations AS
        SELECT iccid,sum(bytes) AS bytes FROM (
            SELECT iccid,bytes FROM scp80_allocations
            UNION ALL SELECT iccid,-prepaid FROM scp80_managed_factory_sets
        ) GROUP BY iccid";

#[derive(Default)]
pub(crate) struct TransportKeys {
    slots: [Option<Zeroizing<Vec<u8>>>; 3],
    added_mac_len: Option<usize>,
}

impl TransportKeys {
    pub fn load(db: &Connection, iccid: &[u8; 10], aid: &[u8], version: u8) -> Result<Self> {
        let mut statement = sql(db.prepare_cached(
            "SELECT id,key FROM scp80_keys WHERE iccid=? AND aid=? AND version=?",
        ))?;
        let mut rows = sql(statement.query(params![iccid, aid, version]))?;
        let mut result = Self::default();
        while let Some(row) = sql(rows.next())? {
            let id: u8 = sql(row.get(0))?;
            if !(1..=3).contains(&id) {
                return Err(Sw(0x6581));
            }
            result.slots[usize::from(id - 1)] = Some(Zeroizing::new(sql(row.get(1))?));
        }
        result.added_mac_len = sql(db
            .query_row(
                "SELECT mac_len FROM scp80_added_sets WHERE iccid=? AND aid=? AND version=?",
                params![iccid, aid, version],
                |r| r.get(0),
            )
            .optional())?;
        Ok(result)
    }

    pub fn added(&self) -> bool {
        self.added_mac_len.is_some()
    }

    pub fn has_slot(&self, slot: usize) -> bool {
        self.slots[slot].is_some()
    }

    fn added_slot(&self, slot: usize) -> Result<&[u8]> {
        let key = self.slots[slot].as_ref().ok_or(Sw::UNKNOWN)?;
        if !matches!(key.len(), 16 | 24 | 32) {
            return Err(Sw(0x6581));
        }
        Ok(key)
    }

    /// The expected width and optional MAC length for a single AES slot.
    /// A partial set can rotate its DEK before KIc or KID has been added.
    pub fn aes_slot(
        &self,
        domain: &SecurityDomain<'_>,
        version: u8,
        id: u8,
    ) -> Result<(usize, Option<usize>)> {
        if !(1..=3).contains(&id) {
            return Err(Sw::DATA);
        }
        if let Some(mac_len) = self.added_mac_len {
            let width = self.added_slot(usize::from(id - 1))?.len();
            return Ok((width, (id == 2).then_some(mac_len)));
        }
        if id == 3 {
            return Ok((self.dek(domain, version)?.len(), None));
        }
        let transport = self.transport(domain, version)?;
        let key = if id == 1 {
            transport.cipher.ok_or(Sw::DATA)?
        } else {
            transport.integrity
        };
        if !key.aes {
            return Err(Sw::DATA);
        }
        Ok((key.bytes.len(), (id == 2).then_some(key.mac_len)))
    }

    pub fn transport<'a>(
        &'a self,
        domain: &SecurityDomain<'a>,
        version: u8,
    ) -> Result<Scp80Keyset<'a>> {
        if let Some(mac_len) = self.added_mac_len {
            if !matches!(mac_len, 4 | 8) {
                return Err(Sw(0x6581));
            }
            return Ok(Scp80Keyset {
                cipher: if self.has_slot(0) {
                    Some(Scp80Key {
                        bytes: self.added_slot(0)?,
                        aes: true,
                        mac_len: 0,
                    })
                } else {
                    None
                },
                integrity: Scp80Key {
                    bytes: self.added_slot(1)?,
                    aes: true,
                    mac_len,
                },
                initial_counter: domain
                    .scp80_keyset(version)
                    .map_or(0, |keys| keys.initial_counter),
            });
        }
        let mut keys = domain.scp80_keyset(version).ok_or(Sw::UNKNOWN)?;
        if let Some(cipher) = &mut keys.cipher {
            cipher.bytes = self.resolve(0, cipher.bytes)?;
        }
        keys.integrity.bytes = self.resolve(1, keys.integrity.bytes)?;
        Ok(keys)
    }

    pub fn dek<'a>(&'a self, domain: &SecurityDomain<'a>, version: u8) -> Result<&'a [u8]> {
        if self.added_mac_len.is_some() {
            return self
                .added_slot(2)
                .map_err(|err| if err == Sw::UNKNOWN { Sw(0x6982) } else { err });
        }
        self.resolve(2, domain.scp80_aes_dek(version).ok_or(Sw(0x6982))?)
    }

    fn resolve<'a>(&'a self, index: usize, provisioned: &'a [u8]) -> Result<&'a [u8]> {
        match &self.slots[index] {
            Some(key) if key.len() == provisioned.len() => Ok(key),
            Some(_) => Err(Sw(0x6581)),
            None => Ok(provisioned),
        }
    }
}
