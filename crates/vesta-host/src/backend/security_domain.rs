use super::{domain_key_move, load_dap, sql, Backend};
use crate::storage::schema;
use rusqlite::params;
use vesta_card::{Result, Sw};

impl vesta_card::SecurityDomainBackend for Backend<'_> {
    fn receipt_counter(&mut self, iccid: &[u8; 10], domain: &[u8]) -> Result<u16> {
        use rusqlite::OptionalExtension;
        let result = self
            .db
            .query_row(
                "SELECT value FROM domain_receipt_counters WHERE iccid=? AND aid=?",
                params![iccid.as_slice(), domain],
                |row| row.get(0),
            )
            .optional();
        self.storage_result(sql(result))
            .map(Option::unwrap_or_default)
    }

    fn advance_receipt_counter(
        &mut self,
        iccid: &[u8; 10],
        domain: &[u8],
        signed: u16,
    ) -> Result<()> {
        let result = schema::execute_one(
            self.db,
            "INSERT INTO domain_receipt_counters(iccid,aid,value)
             SELECT ?1,?2,?3+1 WHERE ?3=coalesce((SELECT value FROM domain_receipt_counters
                WHERE iccid=?1 AND aid=?2),0)
             ON CONFLICT(iccid,aid) DO UPDATE SET value=excluded.value",
            params![iccid.as_slice(), domain, signed],
        );
        self.storage_result(sql(result))
    }

    fn start_domain_scp11(
        &mut self,
        domain: &vesta_profile::security_domain::Scp11Domain<'_>,
        reference: [u8; 2],
        verified: Option<&[u8]>,
        request: &[u8],
    ) -> Result<(vesta_card::AraSession, Vec<u8>)> {
        let result = super::scp11::start(self.db, domain, reference, verified, request);
        self.storage_result(result)
    }

    fn verify_scp11_certificate(
        &mut self,
        domain: &vesta_profile::security_domain::Scp11Domain<'_>,
        reference: [u8; 2],
        previous: Option<&[u8]>,
        certificate: &[u8],
        last: bool,
    ) -> Result<Vec<u8>> {
        let result =
            super::scp11_cert::verify(self.db, domain, reference, previous, certificate, last);
        self.storage_result(result)
    }

    fn invalidate_scp11_peer(&mut self, iccid: &[u8; 10], aid: &[u8]) -> Result<()> {
        let result = super::scp11_cert::invalidate(self.db, iccid, aid);
        self.storage_result(result)
    }

    fn verify_public_token(
        &mut self,
        key: vesta_profile::security_domain::DapPublicKey<'_>,
        message: &[u8],
        signature: &[u8],
    ) -> Result<usize> {
        load_dap::verify_signature(key, message, signature)
    }

    fn verify_public_dap(
        &mut self,
        key: vesta_profile::security_domain::DapPublicKey<'_>,
        hash: &[u8],
        signature: &[u8],
    ) -> Result<()> {
        load_dap::verify(key, hash, signature)
    }

    fn stored_domain_keysets(&mut self, iccid: &[u8; 10], aid: &[u8]) -> Result<Vec<(u8, u8)>> {
        let result = (|| {
            let mut statement = self.db.prepare(
                "SELECT version, length(keys)/3 FROM scp03_keysets WHERE iccid=? AND aid=? ORDER BY version",
            )?;
            let rows = statement.query_map(params![iccid.as_slice(), aid], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })?;
            rows.collect()
        })();
        self.storage_result(sql(result))
    }

    fn incomplete_domain_keysets(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
    ) -> Result<Vec<(u8, u8, u8)>> {
        let result = (|| {
            let mut statement = self.db.prepare(
                "SELECT version, length(keys)/3, slots FROM scp03_incomplete WHERE iccid=? AND aid=? ORDER BY version",
            )?;
            let rows = statement.query_map(params![iccid.as_slice(), aid], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })?;
            rows.collect()
        })();
        self.storage_result(sql(result))
    }

    fn managed_key_versions(&mut self, iccid: &[u8; 10], aid: &[u8]) -> Result<Vec<u8>> {
        let result = (|| {
            let mut statement = self.db.prepare_cached(
                "SELECT version FROM scp80_managed_factory_sets WHERE iccid=?1 AND aid=?2
                 UNION ALL SELECT version FROM scp03_managed_versions WHERE iccid=?1 AND aid=?2",
            )?;
            let rows = statement.query_map(params![iccid, aid], |row| row.get(0))?;
            rows.collect()
        })();
        self.storage_result(sql(result))
    }

    fn transport_key_slots(&mut self, iccid: &[u8; 10], aid: &[u8]) -> Result<Vec<(u8, u8, u8)>> {
        let result = (|| {
            let mut statement = self.db.prepare_cached(
                "SELECT version,length(key),1 << (id-1) FROM scp80_keys
                 WHERE iccid=? AND aid=? ORDER BY version,id",
            )?;
            let rows = statement.query_map(params![iccid, aid], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })?;
            rows.collect()
        })();
        self.storage_result(sql(result))
    }

    fn add_domain_keys(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
        version: u8,
        slots: core::ops::Range<usize>,
        keys: &[u8],
        provisioned: [Option<&[u8]>; 3],
    ) -> Result<()> {
        use rusqlite::OptionalExtension;
        use zeroize::Zeroizing;
        let count = slots.len();
        if count == 0 || slots.end > 3 || !keys.len().is_multiple_of(count) {
            return Err(Sw::DATA);
        }
        let first = slots.start;
        let width = keys.len() / count;
        if !matches!(width, 16 | 24 | 32)
            || provisioned.iter().flatten().any(|key| key.len() != width)
        {
            return Err(Sw::DATA);
        }
        let occupied = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM scp03_keysets WHERE iccid=? AND aid=? AND version=?)",
            params![iccid.as_slice(), aid, version],
            |row| row.get::<_, bool>(0),
        );
        if self.storage_result(sql(occupied))? {
            return Err(Sw::DATA);
        }
        let pending = self
            .db
            .query_row(
                "SELECT slots, keys FROM scp03_incomplete WHERE iccid=? AND aid=? AND version=?",
                params![iccid.as_slice(), aid, version],
                |row| {
                    Ok((
                        row.get::<_, u8>(0)?,
                        Zeroizing::new(row.get::<_, Vec<u8>>(1)?),
                    ))
                },
            )
            .optional();
        let (stored, mut combined) = self
            .storage_result(sql(pending))?
            .unwrap_or_else(|| (0, Zeroizing::new(vec![0; 3 * width])));
        let added = ((1u8 << count) - 1) << first;
        if combined.len() != 3 * width {
            return Err(Sw::DATA);
        }
        let mut occupied = stored;
        for (index, key) in provisioned.iter().enumerate() {
            if let Some(key) = key.filter(|_| stored & (1 << index) == 0) {
                occupied |= 1 << index;
                combined[index * width..(index + 1) * width].copy_from_slice(key);
            }
        }
        if occupied & added != 0 {
            return Err(Sw::DATA);
        }
        let charge = keys.len() as u32;
        combined[first * width..(first + count) * width].copy_from_slice(keys);
        if occupied | added == 7 {
            self.add_domain_keyset(iccid, aid, version, &combined)?;
            if stored != 0 {
                let deleted = self.db.execute(
                    "DELETE FROM scp03_incomplete WHERE iccid=? AND aid=? AND version=?",
                    params![iccid.as_slice(), aid, version],
                );
                self.storage_result(sql(deleted.and_then(schema::expect_one)))?;
            }
        } else {
            self.save_partial_domain_keys(iccid, aid, version, occupied | added, &combined)?;
        }
        // Preloaded keys are already charged to the UPP.
        let allocated = self
            .db
            .execute(
                "INSERT INTO scp03_domain_allocations(iccid,aid,bytes) VALUES(?1,?2,?3)
             ON CONFLICT(iccid,aid) DO UPDATE SET bytes=bytes+excluded.bytes",
                params![iccid, aid, charge],
            )
            .and_then(schema::expect_one);
        self.storage_result(sql(allocated))?;
        Ok(())
    }

    fn added_domain_keys(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
        version: u8,
        width: usize,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        self.saved_domain_keyset(iccid, aid, version, width)?
            .ok_or(Sw::UNKNOWN)
    }

    fn start_domain_scp03(
        &mut self,
        provisioned: Option<(&[u8; 10], &[u8])>,
        version: u8,
        keys: [&[u8]; 3],
        challenge: &[u8],
        option: u8,
    ) -> Result<(vesta_card::AraSession, Vec<u8>)> {
        let width = keys[0].len();
        let saved = match provisioned {
            Some((iccid, aid)) => self.saved_domain_keyset(iccid, aid, version, width)?,
            None => None,
        };
        let effective = if let Some(ref saved) = saved {
            let (enc, rest) = saved.split_at(width);
            let (mac, dek) = rest.split_at(width);
            [enc, mac, dek]
        } else {
            keys
        };
        let (session, reply) = crate::scp::scp03::begin(version, effective, challenge, option)?;
        Ok((Box::new(session), reply))
    }

    fn ram_put_key(
        &mut self,
        iccid: &[u8; 10],
        domain: &vesta_profile::security_domain::SecurityDomain<'_>,
        packet_version: u8,
        [p1, p2]: [u8; 2],
        data: &[u8],
        available: u32,
    ) -> Result<(Vec<u8>, u32)> {
        self.ram_aes_keys(iccid, domain, packet_version, [p1, p2], data, available)
    }

    fn move_domain_keys(
        &mut self,
        iccid: &[u8; 10],
        domain: &vesta_profile::security_domain::SecurityDomain<'_>,
        versions: [u8; 2],
        first: usize,
        width: usize,
        keys: &[u8],
    ) -> Result<()> {
        let result = domain_key_move::apply(self.db, iccid, domain, versions, first, width, keys);
        self.storage_result(result)
    }

    fn replace_domain_keys(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
        version: u8,
        provisioned: [&[u8]; 3],
        first: usize,
        keys: &[u8],
    ) -> Result<()> {
        let width = provisioned[0].len();
        if first == 0 && keys.len() == 3 * width {
            return self.replace_domain_keyset(iccid, aid, version, keys);
        }
        let mut updated = self
            .saved_domain_keyset(iccid, aid, version, width)?
            .unwrap_or_else(|| zeroize::Zeroizing::new(provisioned.concat()));
        let offset = first.checked_mul(width).ok_or(Sw::DATA)?;
        updated
            .get_mut(offset..)
            .and_then(|tail| tail.get_mut(..keys.len()))
            .ok_or(Sw::DATA)?
            .copy_from_slice(keys);
        self.replace_domain_keyset(iccid, aid, version, &updated)
    }

    fn start_ara(
        &mut self,
        id: &[u8; 10],
        challenge: &[u8],
    ) -> Result<(vesta_card::AraSession, Vec<u8>)> {
        self.storage_result(crate::ara::start(self.db, id, None, challenge))
    }

    fn start_ara_client(
        &mut self,
        id: &[u8; 10],
        aid: &[u8],
        challenge: &[u8],
    ) -> Result<(vesta_card::AraSession, Vec<u8>)> {
        self.storage_result(crate::ara::start(self.db, id, Some(aid), challenge))
    }

    fn edit_ara(
        &mut self,
        id: &[u8; 10],
        current: &vesta_card::AraRules,
        command: &[u8],
        limit: Option<u32>,
    ) -> Result<(vesta_card::AraRules, u16)> {
        self.storage_result(crate::ara::update_with_limit(
            self.db, id, current, command, limit,
        ))
    }

    fn delete_ara_client(
        &mut self,
        id: &[u8; 10],
        aid: &[u8],
        rules: &vesta_card::AraRules,
    ) -> Result<vesta_card::AraRules> {
        self.storage_result(crate::ara::delete_client(self.db, id, aid, rules))
    }

    fn edit_ara_client(
        &mut self,
        id: &[u8; 10],
        aid: &[u8],
        current: &vesta_card::AraRules,
        command: &[u8],
    ) -> Result<(vesta_card::AraRules, u16)> {
        self.storage_result(crate::ara::update_client(
            self.db,
            id,
            aid,
            current,
            command,
            self.free_nvm_bytes,
        ))
    }
}

impl Backend<'_> {
    fn add_domain_keyset(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
        version: u8,
        keys: &[u8],
    ) -> Result<()> {
        let result = self.db.execute(
            "INSERT INTO scp03_keysets(iccid,aid,version,keys) VALUES(?,?,?,?)
             ON CONFLICT(iccid,aid,version) DO NOTHING",
            params![iccid.as_slice(), aid, version, keys],
        );
        if self.storage_result(sql(result))? == 0 {
            return Err(Sw::DATA);
        }
        Ok(())
    }

    fn replace_domain_keyset(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
        version: u8,
        keys: &[u8],
    ) -> Result<()> {
        let saved = self
            .db
            .execute(
                "INSERT INTO scp03_keysets(iccid,aid,version,keys) VALUES(?,?,?,?)
             ON CONFLICT(iccid,aid,version) DO UPDATE SET keys=excluded.keys",
                params![iccid.as_slice(), aid, version, keys],
            )
            .and_then(schema::expect_one);
        self.storage_result(sql(saved))
    }
}

impl Backend<'_> {
    pub(super) fn save_partial_domain_keys(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
        version: u8,
        slots: u8,
        keys: &[u8],
    ) -> Result<()> {
        let saved = self.db.execute(
            "INSERT INTO scp03_incomplete(iccid,aid,version,slots,keys) VALUES(?,?,?,?,?)
             ON CONFLICT(iccid,aid,version) DO UPDATE SET slots=excluded.slots,keys=excluded.keys",
            params![iccid, aid, version, slots, keys],
        );
        self.storage_result(sql(saved.and_then(schema::expect_one)))
    }

    fn saved_domain_keyset(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
        version: u8,
        width: usize,
    ) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
        use rusqlite::OptionalExtension;
        let saved = sql(self
            .db
            .query_row(
                "SELECT keys FROM scp03_keysets WHERE iccid=? AND aid=? AND version=?",
                params![iccid.as_slice(), aid, version],
                |row| row.get::<_, Vec<u8>>(0).map(zeroize::Zeroizing::new),
            )
            .optional());
        let saved = self.storage_result(saved)?;
        if saved.as_ref().is_some_and(|keys| keys.len() != 3 * width) {
            return self.storage_result(Err(Sw(0x6581)));
        }
        Ok(saved)
    }
}
