//! Persistent AES transport keys loaded through a security domain’s authenticated RAM interface.
use crate::storage::access::registry as registry_records;
use crate::storage::{fields, OptionalRecord, Store};
use vesta_card::{Result, Sw};
use vesta_profile::security_domain::{Scp80Key, Scp80Keyset, SecurityDomain};
use zeroize::Zeroizing;

pub(crate) struct TransportKeys<'store> {
    store: &'store Store,
    slots: [Option<Zeroizing<Vec<u8>>>; 3],
    added_mac_len: Option<usize>,
}

impl<'store> TransportKeys<'store> {
    pub fn load(db: &'store Store, iccid: &[u8; 10], aid: &[u8], version: u8) -> Result<Self> {
        let statement = db.request(registry_records::READ_SCP80_KEYS_BY_VERSION_ICCID_AID);
        let rows = db.card_result(statement.query(fields![iccid, aid, version]))?;
        let mut slots = [None, None, None];
        for row in rows {
            let id: u8 = db.card_result(row.get(0))?;
            if !(1..=3).contains(&id) {
                return Err(db.card_error("invalid stored SCP80 key slot"));
            }
            let key = Zeroizing::new(db.card_result(row.get::<_, Vec<u8>>(1))?);
            if !matches!(key.len(), 16 | 24 | 32) {
                return Err(db.card_error("invalid stored SCP80 key length"));
            }
            slots[usize::from(id - 1)] = Some(key);
        }
        let added_mac_len = db.card_result(
            db.query_row(
                registry_records::SCP80_ADDED_SETS_MAC_LEN,
                fields![iccid, aid, version],
                |r| r.get(0),
            )
            .optional(),
        )?;
        if added_mac_len.is_some_and(|len| !matches!(len, 4 | 8)) {
            return Err(db.card_error("invalid stored SCP80 MAC length"));
        }
        Ok(Self {
            store: db,
            slots,
            added_mac_len,
        })
    }

    pub fn added(&self) -> bool {
        self.added_mac_len.is_some()
    }

    pub fn has_slot(&self, slot: usize) -> bool {
        self.slots[slot].is_some()
    }

    fn added_slot(&self, slot: usize) -> Result<&[u8]> {
        self.slots[slot]
            .as_ref()
            .map(|key| key.as_slice())
            .ok_or(Sw::UNKNOWN)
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
            Some(_) => Err(self
                .store
                .card_error("stored SCP80 key length differs from the provisioned slot")),
            None => Ok(provisioned),
        }
    }
}
