//! ETSI TS 102 226 §8.2.1.5. AES key loading from authenticated RAM scripts.
use super::{sql, Backend};
use crate::scp::scp03::unwrap_aes_component;
use crate::scp::scp80::keys::TransportKeys;
use crate::storage::schema::expect_one;
use rusqlite::params;
use vesta_card::{Result, SecurityDomainBackend, Sw};
use vesta_profile::security_domain::SecurityDomain;
use zeroize::Zeroizing;

impl Backend<'_> {
    pub(super) fn ram_aes_keys(
        &mut self,
        iccid: &[u8; 10],
        domain: &SecurityDomain<'_>,
        packet_version: u8,
        [p1, p2]: [u8; 2],
        data: &[u8],
        available: u32,
    ) -> Result<(Vec<u8>, u32)> {
        if !(1..=15).contains(&packet_version) {
            return Err(Sw(0x6982));
        }
        let (&version, mut fields) = data.split_first().ok_or(Sw::DATA)?;
        let first = match p2 & 0x7f {
            id @ 1..=3 => usize::from(id - 1),
            _ => return Err(Sw::PARAM),
        };
        if (1..=15).contains(&version) {
            if p1 > 15 {
                return Err(Sw::DATA);
            }
            let update = if p1 == 0 {
                self.create_transport_keys(
                    iccid,
                    domain,
                    [packet_version, version],
                    p2,
                    fields,
                    available,
                )
            } else {
                self.replace_transport_keys(iccid, domain, [p1, version], p2, fields)
                    .map(|reply| (reply, 0))
            };
            return self.storage_result(update);
        }
        let source = if p1 == 0 { version } else { p1 };
        if !(0x30..=0x3f).contains(&version) || !(0x30..=0x3f).contains(&source) {
            return Err(Sw::DATA);
        }
        let &[0x88, _, width @ (16 | 24 | 32), ..] = fields else {
            return Err(Sw::DATA);
        };
        let width = usize::from(width);
        let current = self.storage_result(super::domain_key_move::Slots::read(
            self.db, iccid, domain, source, width,
        ))?;
        let slots = current.components();
        // New sets use the submitting packet's DEK. Any change to an
        // existing set uses its own current DEK, including partial additions.
        let replacements;
        let dek = if slots.iter().any(Option::is_some) {
            slots[2].ok_or(Sw(0x6982))?
        } else if p1 == 0 {
            replacements = self.storage_result(TransportKeys::load(
                self.db,
                iccid,
                domain.aid,
                packet_version,
            ))?;
            self.storage_result(replacements.dek(domain, packet_version))?
        } else {
            return Err(Sw::UNKNOWN);
        };
        if width > dek.len() {
            return Err(Sw::DATA);
        }
        let mut keys = Zeroizing::new(Vec::with_capacity(3 * width));
        let mut response = vec![version];
        let mut next = first;
        while !fields.is_empty() {
            if next >= 3 || slots[next].is_some() != (p1 != 0) {
                return Err(Sw::DATA);
            }
            let component = Component::take(&mut fields, dek, width, None)?;
            keys.extend_from_slice(&component.key);
            response.extend(component.check);
            next += 1;
        }
        if (p2 & 0x80 != 0) != (next - first > 1) {
            return Err(Sw::DATA);
        }
        let charge = if p1 == 0 { keys.len() as u32 } else { 0 };
        if charge > available {
            return Err(Sw(0x6a84));
        }
        if p1 == 0 {
            self.add_domain_keys(iccid, domain.aid, version, first..next, &keys, slots)?;
        } else if source != version {
            self.move_domain_keys(iccid, domain, [source, version], first, width, &keys)?;
        } else if let [Some(enc), Some(mac), Some(dek)] = slots {
            self.replace_domain_keys(iccid, domain.aid, version, [enc, mac, dek], first, &keys)?;
        } else {
            // Preserve the slot mask. Missing keys must remain unavailable for
            // secure-channel establishment until separately provisioned.
            let mut combined = Zeroizing::new(vec![0; 3 * width]);
            let mut occupied = 0u8;
            for (index, slot) in slots.into_iter().enumerate() {
                if let Some(key) = slot {
                    occupied |= 1 << index;
                    combined[index * width..(index + 1) * width].copy_from_slice(key);
                }
            }
            combined[first * width..next * width].copy_from_slice(&keys);
            self.save_partial_domain_keys(iccid, domain.aid, version, occupied, &combined)?;
        }
        Ok((response, charge))
    }

    fn create_transport_keys(
        &mut self,
        iccid: &[u8; 10],
        domain: &SecurityDomain<'_>,
        [packet_version, version]: [u8; 2],
        p2: u8,
        mut fields: &[u8],
        available: u32,
    ) -> Result<(Vec<u8>, u32)> {
        if self.db.is_autocommit() {
            return Err(Sw(0x6581));
        }
        let target = TransportKeys::load(self.db, iccid, domain.aid, version)?;
        if !target.added() && domain.has_key_version(version).map_err(|_| Sw::DATA)? {
            return Err(Sw::DATA);
        }
        let submitting;
        let dek = if (0..3).any(|slot| target.has_slot(slot)) {
            target.dek(domain, version)?
        } else {
            submitting = TransportKeys::load(self.db, iccid, domain.aid, packet_version)?;
            submitting.dek(domain, packet_version)?
        };
        let mut response = vec![version];
        let mut components = Vec::new();
        let first = usize::from(p2 & 0x7f) - 1;
        let mut charge = 0;
        let mut mac_len = None;
        while !fields.is_empty() {
            let slot = first + components.len();
            if slot >= 3 || target.has_slot(slot) {
                return Err(Sw::DATA);
            }
            let component = Component::read(&mut fields, dek, slot == 1)?;
            if slot == 1 {
                mac_len = component.mac_len;
            }
            charge += component.key.len() as u32 + u32::from(slot == 1);
            response.extend(component.check);
            components.push(component);
        }
        if components.is_empty() || (p2 & 0x80 != 0) != (components.len() > 1) {
            return Err(Sw::DATA);
        }
        if charge > available {
            return Err(Sw(0x6a84));
        }
        // Until KID is installed no packet can authenticate. Preserve its
        // configured length when adding KIc or DEK to a set that already has KID.
        self.set_transport_mac_len(iccid, domain.aid, version, mac_len)?;
        for (index, component) in components.iter().enumerate() {
            sql(self
                .db
                .execute(
                    "INSERT INTO scp80_keys(iccid,aid,version,id,key) VALUES(?,?,?,?,?)",
                    params![
                        iccid,
                        domain.aid,
                        version,
                        first + index + 1,
                        component.key.as_slice()
                    ],
                )
                .and_then(expect_one))?;
        }

        Ok((response, charge))
    }

    fn replace_transport_keys(
        &self,
        iccid: &[u8; 10],
        domain: &SecurityDomain<'_>,
        [previous, version]: [u8; 2],
        p2: u8,
        mut fields: &[u8],
    ) -> Result<Vec<u8>> {
        let stored = TransportKeys::load(self.db, iccid, domain.aid, previous)?;
        let moving = previous != version;
        let dek = stored.dek(domain, previous)?;
        let first_id = p2 & 0x7f;
        let mut components = Vec::new();
        let mut response = vec![version];
        while !fields.is_empty() {
            let id = first_id + components.len() as u8;
            let (width, mac_len) = stored.aes_slot(domain, previous, id)?;
            let component = Component::take(&mut fields, dek, width, mac_len)?;
            response.extend(component.check);
            components.push((id, component));
        }
        if components.is_empty() || (p2 & 0x80 != 0) != (components.len() > 1) {
            return Err(Sw::DATA);
        }
        if self.db.is_autocommit() {
            return Err(Sw(0x6581));
        }
        if moving {
            let target = TransportKeys::load(self.db, iccid, domain.aid, version)?;
            if !target.added() && domain.has_key_version(version).map_err(|_| Sw::DATA)? {
                return Err(Sw::DATA);
            }
            if components
                .iter()
                .any(|(id, _)| target.has_slot(usize::from(*id - 1)))
            {
                return Err(Sw::DATA);
            }
            let mac_len = components
                .iter()
                .find_map(|(_, component)| component.mac_len);
            if !stored.added() {
                self.manage_factory_transport(iccid, domain, previous, &stored, dek)?;
            }
            self.set_transport_mac_len(iccid, domain.aid, version, mac_len)?;
            if mac_len.is_some() {
                let initial = domain
                    .scp80_keyset(previous)
                    .map_or(0, |set| set.initial_counter);
                let target_initial = domain
                    .scp80_keyset(version)
                    .map_or(0, |set| set.initial_counter);
                sql(self
                    .db
                    .execute(
                        "INSERT INTO scp80_counters(iccid,sd,version,value)
                     VALUES(?1,?2,?4,max(?6,coalesce((SELECT value FROM scp80_counters
                         WHERE iccid=?1 AND sd=?2 AND version=?3),?5)))
                     ON CONFLICT(iccid,sd,version) DO UPDATE SET value=max(value,excluded.value)",
                        params![
                            iccid,
                            domain.aid,
                            previous,
                            version,
                            initial,
                            target_initial
                        ],
                    )
                    .and_then(expect_one))?;
            }
        }
        for (id, component) in components {
            let changed = if moving {
                self.db.execute(
                    "UPDATE scp80_keys SET version=?4,key=?5 WHERE iccid=?1 AND aid=?2 AND version=?3 AND id=?6",
                    params![iccid,domain.aid,previous,version,component.key.as_slice(),id],
                )
            } else {
                self.db.execute(
                    "INSERT INTO scp80_keys(iccid,aid,version,id,key) VALUES(?,?,?,?,?)
                     ON CONFLICT(iccid,aid,version,id) DO UPDATE SET key=excluded.key",
                    params![iccid, domain.aid, version, id, component.key.as_slice()],
                )
            };
            sql(changed.and_then(expect_one))?;
        }
        if moving {
            sql(self.db.execute(
                "DELETE FROM scp80_added_sets WHERE iccid=?1 AND aid=?2 AND version=?3 AND NOT EXISTS
                 (SELECT 1 FROM scp80_keys WHERE iccid=?1 AND aid=?2 AND version=?3)
                 AND NOT EXISTS (SELECT 1 FROM scp80_managed_factory_sets WHERE iccid=?1 AND aid=?2 AND version=?3)",
                params![iccid, domain.aid, previous],
            ))?;
        }
        Ok(response)
    }
    fn set_transport_mac_len(
        &self,
        iccid: &[u8; 10],
        aid: &[u8],
        version: u8,
        mac_len: Option<usize>,
    ) -> Result<()> {
        sql(self.db.execute(
            "INSERT INTO scp80_added_sets(iccid,aid,version,mac_len) VALUES(?1,?2,?3,coalesce(?4,8))
             ON CONFLICT(iccid,aid,version) DO UPDATE SET mac_len=coalesce(?4,mac_len)",
            params![iccid,aid,version,mac_len],
        ).and_then(expect_one))
    }

    // On first move, make the complete current AES inventory authoritative,
    // including earlier in-place replacements. An empty set thereafter means
    // all slots were moved. Falling back to the Profile would resurrect them.
    fn manage_factory_transport(
        &self,
        iccid: &[u8; 10],
        domain: &SecurityDomain<'_>,
        version: u8,
        stored: &TransportKeys,
        dek: &[u8],
    ) -> Result<()> {
        let keys = stored.transport(domain, version)?;
        if !keys.integrity.aes || keys.cipher.as_ref().is_some_and(|cipher| !cipher.aes) {
            return Err(Sw::DATA);
        }
        self.set_transport_mac_len(iccid, domain.aid, version, Some(keys.integrity.mac_len))?;
        let mut prepaid = 1; // the KID MAC length is already charged in the UPP
        for (id, key) in [
            (1, keys.cipher.map(|cipher| cipher.bytes)),
            (2, Some(keys.integrity.bytes)),
            (3, Some(dek)),
        ] {
            if let Some(key) = key {
                prepaid += key.len();
                sql(self
                    .db
                    .execute(
                        "INSERT INTO scp80_keys(iccid,aid,version,id,key) VALUES(?,?,?,?,?)
                     ON CONFLICT(iccid,aid,version,id) DO UPDATE SET key=excluded.key",
                        params![iccid, domain.aid, version, id, key],
                    )
                    .and_then(expect_one))?;
            }
        }
        sql(self
            .db
            .execute(
                "INSERT INTO scp80_managed_factory_sets(iccid,aid,version,prepaid) VALUES(?,?,?,?)",
                params![iccid, domain.aid, version, prepaid],
            )
            .and_then(expect_one))?;
        Ok(())
    }
}

struct Component {
    key: Zeroizing<Vec<u8>>,
    check: [u8; 3],
    mac_len: Option<usize>,
}

impl Component {
    fn take(fields: &mut &[u8], dek: &[u8], width: usize, mac_len: Option<usize>) -> Result<Self> {
        let component = Self::read(fields, dek, mac_len.is_some())?;
        if component.key.len() != width || component.mac_len != mac_len {
            return Err(Sw::DATA);
        }
        Ok(component)
    }

    fn read(fields: &mut &[u8], dek: &[u8], integrity: bool) -> Result<Self> {
        let [0x88, length, rest @ ..] = *fields else {
            return Err(Sw::DATA);
        };
        let (value, rest) = rest
            .split_at_checked(usize::from(*length))
            .ok_or(Sw::DATA)?;
        let (&clear_width, wrapped) = value.split_first().ok_or(Sw::DATA)?;
        let width = usize::from(clear_width);
        if !matches!(width, 16 | 24 | 32) || width > dek.len() {
            return Err(Sw::DATA);
        }
        let (ciphertext, options) = wrapped
            .split_at_checked(width.next_multiple_of(16))
            .ok_or(Sw::DATA)?;
        let mac_len = match (integrity, options) {
            (false, []) => None,
            (true, [byte @ (4 | 8)]) => Some(usize::from(*byte)),
            _ => return Err(Sw::DATA),
        };
        let [3, rest @ ..] = rest else {
            return Err(Sw::DATA);
        };
        let (check, rest) = rest.split_first_chunk::<3>().ok_or(Sw::DATA)?;
        let mut key = Zeroizing::new(vec![0; width]);
        unwrap_aes_component(dek, ciphertext, check, &mut key)?;
        *fields = rest;
        Ok(Self {
            key,
            check: *check,
            mac_len,
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::runtime::Host;
    use crate::scp::{bsp::crypt, scp03::cbc};
    use openssl::symm::Mode;
    use vesta_card::OtaOrigin;
    use vesta_ccid::ReaderCard;

    fn open(path: &std::path::Path) -> Host {
        let mut host = Host::open(path, None).unwrap();
        host.power_on();
        host
    }

    fn run(host: &mut Host, command: &[u8]) -> Result<Vec<u8>, crate::Error> {
        let origin = OtaOrigin::authenticated([0xc0, 0, 3], 1).unwrap();
        host.card_transaction(|card, backend| {
            card.execute_ota_script_with(origin, command, 32, backend)
                .unwrap()
        })
    }

    fn put(version: u8, dek: &[u8], p1: u8, p2: u8, keys: &[&[u8]]) -> Vec<u8> {
        let mut data = vec![version];
        for (offset, key) in keys.iter().enumerate() {
            let encrypted = crypt(
                cbc(dek.len()).unwrap(),
                Mode::Encrypt,
                dek,
                Some(&[0; 16]),
                key,
            )
            .unwrap();
            let check = crypt(
                cbc(key.len()).unwrap(),
                Mode::Encrypt,
                key,
                Some(&[0; 16]),
                &[1; 16],
            )
            .unwrap();
            let kid = (1..=15).contains(&version) && usize::from(p2 & 0x7f) + offset == 2;
            data.extend([
                0x88,
                1 + encrypted.len() as u8 + u8::from(kid),
                key.len() as u8,
            ]);
            data.extend(encrypted);
            if kid {
                data.push(8);
            }
            data.push(3);
            data.extend_from_slice(&check[..3]);
        }
        let mut apdu = vec![0x80, 0xd8, p1, p2, data.len() as u8];
        apdu.extend(data);
        apdu
    }

    #[test]
    #[ignore = "requires the controlled RAM-KEY-QUOTA order from prepare-lab.py"]
    fn transport_and_management_keys_share_the_domain_quota_across_restarts() {
        let path = crate::restart_tests::ota_database(
            "ram-key-private-quota",
            "VESTA-RAM-KEY-QUOTA.der",
            None,
        );
        let mut host = open(&path);
        let aid = [0xf0, 0x56, 0x45, 0x53, 0x54, 0xd0];
        let capacity = |host: &Host, free| {
            host.card
                .active_profile()
                .unwrap()
                .image
                .domain_private_nvm_capacity(&aid, free)
                .unwrap()
        };
        let initial = host.card.free_nvm_bytes;
        let reserved = capacity(&host, 0);
        let maximum = capacity(&host, initial);
        assert_eq!((reserved, maximum), (32, 49));
        let dek = (48..64).collect::<Vec<_>>();
        let keys = [&[0x44; 16][..], &[0x55; 16], &[0x66; 16]];
        let management = put(0x31, &dek, 0, 3, &keys[2..]);
        let transport = put(2, &dek, 0, 3, &keys[2..]);
        let too_large = put(0x32, &dek, 0, 0x81, &keys);

        // Replacing a factory slot consumes no additional bytes and leaves the quota untouched.
        let factory_dek: Vec<_> = (32..48).collect();
        let replace = put(0x30, &factory_dek, 0x30, 1, &keys[..1]);
        assert_eq!(run(&mut host, &replace).unwrap(), [1, 0x61, 4]);
        assert_eq!(host.card.free_nvm_bytes, initial);
        assert_eq!(
            host.db
                .query_row("SELECT count(*) FROM domain_key_allocations", [], |row| row
                    .get::<_, usize>(0))
                .unwrap(),
            0
        );

        // The failed sync must roll back the newly created key and its allocation together.
        host.db
            .execute_batch(
                "CREATE TEMP TRIGGER fail_key_quota BEFORE INSERT ON domain_key_allocations
            BEGIN SELECT RAISE(IGNORE); END",
            )
            .unwrap();
        assert!(run(&mut host, &management).is_err());
        drop(host);
        let mut host = open(&path);
        assert_eq!(capacity(&host, initial), maximum);
        host.card.free_nvm_bytes = 0;
        assert_eq!(run(&mut host, &management).unwrap(), [1, 0x61, 4]);
        assert_eq!(host.card.free_nvm_bytes, 0);
        drop(host);
        let mut host = open(&path);
        assert_eq!(host.card.free_nvm_bytes, initial);
        assert_eq!(capacity(&host, initial), maximum - 16);
        assert_eq!(run(&mut host, &transport).unwrap(), [1, 0x61, 4]);
        assert_eq!(host.card.free_nvm_bytes, initial);
        drop(host);
        let mut host = open(&path);
        assert_eq!(host.card.free_nvm_bytes, initial);
        assert_eq!(capacity(&host, initial), maximum - 32);
        assert_eq!(run(&mut host, &too_large).unwrap(), [1, 0x6a, 0x84]);
        // A KID also stores its one-byte MAC length. At 49 bytes the quota is full.
        let kid = put(2, keys[2], 0, 2, &keys[1..2]);
        assert_eq!(run(&mut host, &kid).unwrap(), [1, 0x61, 4]);
        assert_eq!(host.card.free_nvm_bytes, initial - 17);
        drop(host);
        let mut host = open(&path);
        assert_eq!(host.card.free_nvm_bytes, initial - 17);
        assert_eq!(capacity(&host, initial), 0);
        assert_eq!(run(&mut host, &too_large).unwrap(), [1, 0x6a, 0x84]);
        let saved: u32 = host
            .db
            .query_row("SELECT bytes FROM domain_key_allocations", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(saved, 49);
        drop(host);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    #[ignore = "requires the controlled RAM-KEY order from prepare-lab.py"]
    fn moving_factory_scp03_slots_retires_the_original_dek_across_restarts() {
        let path = crate::restart_tests::ota_database("ram-move-scp03", "VESTA-RAM-KEY.der", None);
        let factory: Vec<_> = (32..48).collect();
        let keys = [&[0x58; 16][..], &[0x62; 16], &[0x79; 16]];
        let pair = put(0x3c, &factory, 0x30, 0x81, &keys[..2]);
        let dek = put(0x3c, &factory, 0x30, 3, &keys[2..]);
        let mut host = open(&path);
        let free = host.card.free_nvm_bytes;
        host.db.execute_batch("CREATE TEMP TRIGGER interrupt_move BEFORE INSERT ON scp03_incomplete WHEN new.version=60 BEGIN SELECT RAISE(IGNORE); END").unwrap();
        assert!(run(&mut host, &pair).is_err());
        drop(host);
        let mut host = open(&path);
        assert_eq!(run(&mut host, &pair).unwrap(), [1, 0x61, 7]);
        drop(host);
        let mut host = open(&path);
        assert_eq!(run(&mut host, &pair).unwrap(), [1, 0x6a, 0x80]);
        assert_eq!(run(&mut host, &dek).unwrap(), [1, 0x61, 4]);
        drop(host);
        let mut host = open(&path);
        assert_eq!(host.card.free_nvm_bytes, free);
        assert_eq!(run(&mut host, &dek).unwrap(), [1, 0x6a, 0x88]);
        assert_eq!(
            run(&mut host, &put(0x3c, keys[2], 0x3c, 1, &keys[..1])).unwrap(),
            [1, 0x61, 4]
        );
        drop(host);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    #[ignore = "requires the controlled RAM-KEY order from prepare-lab.py"]
    fn moving_transport_slots_commits_the_keys_and_counter_together() {
        let path =
            crate::restart_tests::ota_database("ram-move-transport", "VESTA-RAM-KEY.der", None);
        let mut host = open(&path);
        let dek: Vec<_> = (48..64).collect();
        let old = [&[0x55; 16][..], &[0x66; 16], &[0x77; 16]];
        let new = [&[0x81; 16][..], &[0x82; 16], &[0x83; 16]];
        assert_eq!(
            run(&mut host, &put(2, &dek, 0, 0x81, &old)).unwrap(),
            [1, 0x61, 10]
        );
        let free = host.card.free_nvm_bytes;
        host.db.execute_batch("INSERT INTO scp80_counters SELECT iccid,aid,version,15 FROM scp80_added_sets WHERE version=2;
            CREATE TEMP TRIGGER interrupted BEFORE UPDATE ON scp80_keys WHEN new.version=4 AND new.id=2 BEGIN SELECT RAISE(IGNORE); END").unwrap();
        let move_pair = put(4, old[2], 2, 0x81, &new[..2]);
        assert!(run(&mut host, &move_pair).is_err());
        drop(host);
        let mut host = open(&path);
        assert_eq!(
            host.db
                .query_row(
                    "SELECT count(*) FROM scp80_added_sets WHERE version=4",
                    [],
                    |r| r.get::<_, u8>(0)
                )
                .unwrap(),
            0
        );
        assert_eq!(run(&mut host, &move_pair).unwrap(), [1, 0x61, 7]);
        assert_eq!(
            run(&mut host, &put(4, old[2], 2, 3, &new[2..])).unwrap(),
            [1, 0x61, 4]
        );
        drop(host);
        let host = open(&path);
        assert_eq!(host.card.free_nvm_bytes, free);
        assert_eq!(
            host.db
                .query_row(
                    "SELECT count(*) FROM scp80_added_sets WHERE version=2",
                    [],
                    |r| r.get::<_, u8>(0)
                )
                .unwrap(),
            0
        );
        assert_eq!(
            host.db
                .query_row(
                    "SELECT value FROM scp80_counters WHERE version=4",
                    [],
                    |r| r.get::<_, u64>(0)
                )
                .unwrap(),
            15
        );
        drop(host);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    #[ignore = "requires the controlled RAM-KEY order from prepare-lab.py"]
    fn factory_slots_stay_retired_after_migration_and_reopen() {
        let path =
            crate::restart_tests::ota_database("ram-factory-move", "VESTA-RAM-KEY.der", None);
        let mut host = open(&path);
        let free = host.card.free_nvm_bytes;
        let factory: Vec<_> = (48..64).collect();
        let replacement = [&[0x41; 16][..], &[0x42; 16], &[0x43; 16]];
        host.db.execute_batch("INSERT INTO scp80_counters SELECT iccid,x'f056455354d0',4,19 FROM profiles;
            CREATE TEMP TRIGGER ignored_counter BEFORE UPDATE ON scp80_counters BEGIN SELECT RAISE(IGNORE); END").unwrap();
        let pair = put(4, &factory, 1, 0x81, &replacement[..2]);
        assert!(run(&mut host, &pair).is_err());
        drop(host);
        let mut host = open(&path);
        assert_eq!(
            host.db
                .query_row("SELECT count(*) FROM scp80_managed_factory_sets", [], |r| r
                    .get::<_, usize>(0))
                .unwrap(),
            0
        );
        assert_eq!(run(&mut host, &pair).unwrap(), [1, 0x61, 7]);
        drop(host);
        let mut host = open(&path);
        assert_eq!(host.card.free_nvm_bytes, free);
        assert_eq!(
            run(&mut host, &put(4, &factory, 1, 3, &replacement[2..])).unwrap(),
            [1, 0x61, 4]
        );
        drop(host);
        let mut host = open(&path);
        assert_eq!(host.card.free_nvm_bytes, free);
        assert_eq!(
            host.db
                .query_row(
                    "SELECT value FROM scp80_counters WHERE version=4",
                    [],
                    |r| r.get::<_, u64>(0)
                )
                .unwrap(),
            19
        );
        assert_eq!(run(&mut host, &pair).unwrap(), [1, 0x69, 0x82]);
        drop(host);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    #[ignore = "requires the controlled RAM-KEY order from prepare-lab.py"]
    fn creating_a_transport_set_rolls_back_all_slots_and_uses_its_own_dek_after_reopen() {
        let path =
            crate::restart_tests::ota_database("ram-create-transport", "VESTA-RAM-KEY.der", None);
        let packet_dek: Vec<_> = (48..64).collect();
        let keys = [&[0x55; 16][..], &[0x66; 16], &[0x77; 16]];
        let command = put(2, &packet_dek, 0, 0x81, &keys);
        let mut host = open(&path);
        let free = host.card.free_nvm_bytes;
        let size = host.card.active_profile().unwrap().details.size;
        host.card.free_nvm_bytes = 48;
        assert_eq!(run(&mut host, &command).unwrap(), [1, 0x6a, 0x84]);
        assert_eq!(host.card.active_profile().unwrap().details.size, size);
        host.card.free_nvm_bytes = free;
        host.db.execute_batch("CREATE TEMP TRIGGER interrupted BEFORE INSERT ON scp80_keys WHEN new.id=2 BEGIN SELECT RAISE(ABORT,'interrupted'); END").unwrap();
        assert!(run(&mut host, &command).is_err());
        drop(host);
        let mut host = open(&path);
        assert_eq!(host.card.free_nvm_bytes, free);
        assert_eq!(run(&mut host, &command).unwrap(), [1, 0x61, 10]);
        assert_eq!(host.card.free_nvm_bytes, free - 49);
        assert_eq!(host.card.active_profile().unwrap().details.size, size + 49);
        assert_eq!(run(&mut host, &command).unwrap(), [1, 0x6a, 0x80]);
        drop(host);
        let mut host = open(&path);
        assert_eq!(host.card.free_nvm_bytes, free - 49);
        assert_eq!(host.card.active_profile().unwrap().details.size, size + 49);
        assert_eq!(
            run(&mut host, &put(2, &packet_dek, 2, 1, &keys[..1])).unwrap(),
            [1, 0x69, 0x82]
        );
        assert_eq!(
            run(&mut host, &put(2, keys[2], 2, 1, &keys[..1])).unwrap(),
            [1, 0x61, 4]
        );
        drop(host);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    #[ignore = "requires the controlled RAM-KEY order from prepare-lab.py"]
    fn transport_dek_can_be_provisioned_first_and_all_additions_use_it() {
        let path =
            crate::restart_tests::ota_database("ram-transport-slots", "VESTA-RAM-KEY.der", None);
        let packet_dek: Vec<_> = (48..64).collect();
        let dek = &[0xb3; 16][..];
        let new_dek = &[0xd3; 16][..];
        let pair = [&[0xc1; 16][..], &[0xc2; 16]];
        let mut host = open(&path);
        let free = host.card.free_nvm_bytes;
        assert_eq!(
            run(&mut host, &put(2, &packet_dek, 0, 3, &[dek])).unwrap(),
            [1, 0x61, 4]
        );
        assert_eq!(host.card.free_nvm_bytes, free - 16);
        drop(host);
        let mut host = open(&path);
        assert_eq!(host.card.free_nvm_bytes, free - 16);
        assert_eq!(
            run(&mut host, &put(2, dek, 2, 3, &[new_dek])).unwrap(),
            [1, 0x61, 4]
        );
        assert_eq!(
            run(&mut host, &put(2, dek, 0, 0x81, &pair)).unwrap(),
            [1, 0x69, 0x82]
        );
        assert_eq!(
            run(&mut host, &put(2, new_dek, 0, 0x81, &pair)).unwrap(),
            [1, 0x61, 7]
        );
        drop(host);
        let host = open(&path);
        assert_eq!(host.card.free_nvm_bytes, free - 49);
        drop(host);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    #[ignore = "requires the controlled RAM-KEY order from prepare-lab.py"]
    fn partial_ota_creation_switches_to_the_new_sets_dek_after_reopen() {
        let path =
            crate::restart_tests::ota_database("ram-partial-keyset", "VESTA-RAM-KEY.der", None);
        let packet_dek: Vec<_> = (48..64).collect();
        let installed = [0x4c; 16];
        let add_dek = put(0x31, &packet_dek, 0, 3, &[&installed]);

        let mut host = open(&path);
        assert_eq!(run(&mut host, &add_dek).unwrap(), [1, 0x61, 4]);
        let remaining = host.card.free_nvm_bytes;
        drop(host);
        let mut host = open(&path);
        let rotated = [0xa6; 16];
        let replace = put(0x31, &installed, 0x31, 3, &[&rotated]);
        host.db.execute_batch("CREATE TEMP TRIGGER interrupt_rotation BEFORE UPDATE ON scp03_incomplete BEGIN SELECT RAISE(ABORT,'interruption'); END").unwrap();
        assert!(run(&mut host, &replace).is_err());
        drop(host);
        let mut host = open(&path);
        assert_eq!(run(&mut host, &replace).unwrap(), [1, 0x61, 4]);
        assert_eq!(host.card.free_nvm_bytes, remaining);
        drop(host);
        let mut host = open(&path);
        assert_eq!(host.card.free_nvm_bytes, remaining);
        assert_eq!(run(&mut host, &replace).unwrap(), [1, 0x69, 0x82]);
        let new = [&[0x84; 16][..], &[0xab; 16]];
        assert_eq!(
            run(&mut host, &put(0x31, &packet_dek, 0, 0x81, &new)).unwrap(),
            [1, 0x69, 0x82]
        );
        let add = put(0x31, &rotated, 0, 0x81, &new);
        let mut bad_check = add.clone();
        *bad_check.last_mut().unwrap() ^= 1;
        assert_eq!(run(&mut host, &bad_check).unwrap(), [1, 0x69, 0x82]);
        host.db.execute_batch("CREATE TEMP TRIGGER interrupt_key BEFORE DELETE ON scp03_incomplete BEGIN SELECT RAISE(ABORT,'interruption'); END").unwrap();
        assert!(run(&mut host, &add).is_err());
        drop(host);
        let mut host = open(&path);
        assert_eq!(run(&mut host, &add).unwrap(), [1, 0x61, 7]);
        assert_eq!(run(&mut host, &add).unwrap(), [1, 0x6a, 0x80]);
        drop(host);
        let mut host = open(&path);
        assert_eq!(
            run(&mut host, &put(0x31, &rotated, 0x31, 1, &new[1..])).unwrap(),
            [1, 0x61, 4]
        );
        drop(host);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    #[ignore = "requires the controlled RAM-KEY order from prepare-lab.py"]
    fn completing_a_provisioned_partial_set_preserves_the_rotated_dek() {
        let path =
            crate::restart_tests::ota_database("partial-factory-dek", "VESTA-RAM-KEY.der", None);
        let db = rusqlite::Connection::open(&path).unwrap();
        let mut upp: Vec<u8> = db
            .query_row("SELECT upp FROM profiles", [], |r| r.get(0))
            .unwrap();
        // Move only the factory DEK's key-version TLV to 31, leaving ENC and MAC at 30.
        let selector = [0x82, 1, 3, 0x83, 1, 0x30];
        let offsets: Vec<_> = upp
            .windows(selector.len())
            .enumerate()
            .filter_map(|(i, window)| (window == selector).then_some(i))
            .collect();
        let [offset] = offsets.as_slice() else {
            panic!("expected one factory SCP03 DEK")
        };
        upp[offset + 5] = 0x31;
        db.execute("UPDATE profiles SET upp=?", [upp]).unwrap();
        drop(db);

        let mut host = open(&path);
        let before = host.card.free_nvm_bytes;
        let factory: Vec<_> = (32..48).collect();
        let rotated = [0xab; 16];
        assert_eq!(
            run(&mut host, &put(0x31, &factory, 0x31, 3, &[&rotated])).unwrap(),
            [1, 0x61, 4]
        );
        drop(host);
        let mut host = open(&path);
        let pair = [&[0x21; 16][..], &[0x22; 16]];
        assert_eq!(host.card.free_nvm_bytes, before);
        assert_eq!(
            run(&mut host, &put(0x31, &rotated, 0, 0x81, &pair)).unwrap(),
            [1, 0x61, 7]
        );
        drop(host);
        let mut host = open(&path);
        assert_eq!(host.card.free_nvm_bytes, before - 32);
        assert_eq!(
            run(&mut host, &put(0x31, &rotated, 0x31, 1, &pair[..1])).unwrap(),
            [1, 0x61, 4]
        );
        drop(host);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    #[ignore = "requires the controlled RAM-KEY order from prepare-lab.py"]
    fn transport_rotation_is_atomic_and_new_sets_use_the_current_dek() {
        let path =
            crate::restart_tests::ota_database("ram-transport-keys", "VESTA-RAM-KEY.der", None);

        let mut host = open(&path);
        // pySim SMS command vectors for GET DATA FF21, protected with either key set.
        let old_packet = crate::cli::parse_hex_octets(
            "0028151e001212c00003dc5d2f8e31fb5ac0fb1e9c9da32c9f47715b4b978f59067ff5ff79dc050c44a8",
        )
        .unwrap();
        let new_packet = crate::cli::parse_hex_octets(
            "0028151e001212c00003af0964ecfb9c3accb4cc7760acd21a13e8fa77006ca79bcd4bd3566a1273f662",
        )
        .unwrap();
        let authenticate = |host: &Host, packet: &[u8]| {
            let command = crate::scp::scp80::SecuredCommand::sms(packet).unwrap();
            let profile = host.card.active_profile().unwrap();
            let domain = profile.ota_target(command.tar()).unwrap().domain;
            crate::scp::scp80::authenticate_with_body(
                &command,
                &host.db,
                &profile.wire_iccid(),
                &domain,
                |_| (),
            )
            .map(|verified| verified.data.to_vec())
        };
        let get_data = [0x80, 0xca, 0xff, 0x21, 0];
        assert_eq!(authenticate(&host, &old_packet).unwrap(), get_data);
        assert_eq!(
            authenticate(&host, &new_packet),
            Err(vesta_card::Sw(0x6982))
        );
        let old = (48..64).collect::<Vec<_>>();
        let keys = [&[0x61; 16][..], &[0x72; 16], &[0x83; 16]];
        let replace = put(1, &old, 1, 0x81, &keys);
        let mut bad_check = replace.clone();
        *bad_check.last_mut().unwrap() ^= 1;
        assert_eq!(run(&mut host, &bad_check).unwrap(), [1, 0x69, 0x82]);
        let mut bad_mac_len = put(1, &old, 1, 2, &keys[1..2]);
        bad_mac_len[25] = 7;
        assert_eq!(run(&mut host, &bad_mac_len).unwrap(), [1, 0x6a, 0x80]);
        let count = |host: &Host| {
            host.db
                .query_row("SELECT count(*) FROM scp80_keys", [], |r| r.get::<_, u8>(0))
                .unwrap()
        };
        assert_eq!(count(&host), 0);
        host.db.execute_batch("CREATE TEMP TRIGGER interrupt_rotation BEFORE INSERT ON scp80_keys WHEN new.id=2 BEGIN SELECT RAISE(ABORT,'interruption'); END").unwrap();
        assert!(run(&mut host, &replace).is_err());
        drop(host);
        let mut host = open(&path);
        assert_eq!(count(&host), 0);
        assert_eq!(run(&mut host, &replace).unwrap(), [1, 0x61, 10]);
        drop(host);
        let mut host = open(&path);
        assert_eq!(count(&host), 3);
        assert_eq!(authenticate(&host, &new_packet).unwrap(), get_data);
        assert_eq!(
            authenticate(&host, &old_packet),
            Err(vesta_card::Sw(0x6982))
        );
        assert_eq!(
            run(&mut host, &put(0x31, &old, 0, 3, &keys[2..])).unwrap(),
            [1, 0x69, 0x82]
        );
        assert_eq!(
            run(&mut host, &put(0x31, keys[2], 0, 3, &keys[2..])).unwrap(),
            [1, 0x61, 4]
        );
        assert_eq!(
            run(&mut host, &put(1, keys[2], 1, 2, &keys[1..2])).unwrap(),
            [1, 0x61, 4]
        );
        drop(host);
        std::fs::remove_file(path).unwrap();
    }
}
