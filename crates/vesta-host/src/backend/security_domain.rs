use super::{domain_key_move, load_dap, Backend};
use crate::storage::access::registry as registry_records;
use crate::storage::fields;
use crate::storage::schema;
use vesta_card::{Result, Sw};

impl vesta_card::SecurityDomainBackend for Backend<'_> {
    fn receipt_counter(&mut self, iccid: &[u8; 10], domain: &[u8]) -> Result<u16> {
        use crate::storage::OptionalRecord;
        let result = self
            .tx
            .query_row(
                registry_records::DOMAIN_RECEIPT_COUNTERS_VALUE,
                fields![iccid.as_slice(), domain],
                |row| row.get(0),
            )
            .optional();
        self.storage(result).map(Option::unwrap_or_default)
    }

    fn advance_receipt_counter(
        &mut self,
        iccid: &[u8; 10],
        domain: &[u8],
        signed: u16,
    ) -> Result<()> {
        let result = schema::execute_one(
            &self.tx,
            registry_records::SAVE_DOMAIN_RECEIPT_COUNTERS,
            fields![iccid.as_slice(), domain, signed],
        );
        self.storage(result)
    }

    fn start_domain_scp11(
        &mut self,
        domain: &vesta_profile::security_domain::Scp11Domain<'_>,
        reference: [u8; 2],
        verified: Option<&[u8]>,
        request: &[u8],
    ) -> Result<(vesta_card::AraSession, Vec<u8>)> {
        super::scp11::start(&self.tx, domain, reference, verified, request)
    }

    fn verify_scp11_certificate(
        &mut self,
        domain: &vesta_profile::security_domain::Scp11Domain<'_>,
        reference: [u8; 2],
        previous: Option<&[u8]>,
        certificate: &[u8],
        last: bool,
    ) -> Result<Vec<u8>> {
        super::scp11_cert::verify(&self.tx, domain, reference, previous, certificate, last)
    }

    fn invalidate_scp11_peer(&mut self, iccid: &[u8; 10], aid: &[u8]) -> Result<()> {
        super::scp11_cert::invalidate(&self.tx, iccid, aid)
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
            let statement = self
                .tx
                .request(registry_records::READ_SCP03_KEYSETS_BY_ICCID_AID);
            let rows = statement.query_map(fields![iccid.as_slice(), aid], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })?;
            rows.collect()
        })();
        self.storage(result)
    }

    fn incomplete_domain_keysets(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
    ) -> Result<Vec<(u8, u8, u8)>> {
        let result = (|| {
            let statement = self.tx.request(registry_records::READ_SCP03_INCOMPLETE);
            let rows = statement.query_map(fields![iccid.as_slice(), aid], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })?;
            rows.collect()
        })();
        self.storage(result)
    }

    fn managed_key_versions(&mut self, iccid: &[u8; 10], aid: &[u8]) -> Result<Vec<u8>> {
        let result = (|| {
            let statement = self
                .tx
                .request(registry_records::SCP80_MANAGED_FACTORY_SETS_VERSION);
            let rows = statement.query_map(fields![iccid, aid], |row| row.get(0))?;
            rows.collect()
        })();
        self.storage(result)
    }

    fn transport_key_slots(&mut self, iccid: &[u8; 10], aid: &[u8]) -> Result<Vec<(u8, u8, u8)>> {
        let result = (|| {
            let statement = self.tx.request(registry_records::READ_SCP80_KEYS);
            let rows = statement.query_map(fields![iccid, aid], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })?;
            rows.collect()
        })();
        self.storage(result)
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
        use crate::storage::OptionalRecord;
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
        let occupied = self.tx.query_row(
            registry_records::HAS_SCP03_KEYSETS,
            fields![iccid.as_slice(), aid, version],
            |row| row.get::<_, bool>(0),
        );
        if self.storage(occupied)? {
            return Err(Sw::DATA);
        }
        let pending = self
            .tx
            .query_row(
                registry_records::READ_SCP03_INCOMPLETE_BY_VERSION_ICCID_AID,
                fields![iccid.as_slice(), aid, version],
                |row| {
                    Ok((
                        row.get::<_, u8>(0)?,
                        Zeroizing::new(row.get::<_, Vec<u8>>(1)?),
                    ))
                },
            )
            .optional();
        let (stored, mut combined) = self
            .storage(pending)?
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
                let deleted = self.tx.execute(
                    registry_records::REMOVE_SCP03_INCOMPLETE,
                    fields![iccid.as_slice(), aid, version],
                );
                self.storage(deleted.and_then(schema::expect_one))?;
            }
        } else {
            self.save_partial_domain_keys(iccid, aid, version, occupied | added, &combined)?;
        }
        // Preloaded keys are already charged to the UPP.
        let allocated = self
            .tx
            .execute(
                registry_records::SAVE_SCP03_DOMAIN_ALLOCATIONS,
                fields![iccid, aid, charge],
            )
            .and_then(schema::expect_one);
        self.storage(allocated)?;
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
        domain_key_move::apply(&self.tx, iccid, domain, versions, first, width, keys)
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
        crate::ara::start(&self.tx, id, None, challenge)
    }

    fn start_ara_client(
        &mut self,
        id: &[u8; 10],
        aid: &[u8],
        challenge: &[u8],
    ) -> Result<(vesta_card::AraSession, Vec<u8>)> {
        crate::ara::start(&self.tx, id, Some(aid), challenge)
    }

    fn edit_ara(
        &mut self,
        id: &[u8; 10],
        current: &vesta_card::AraRules,
        command: &[u8],
        limit: Option<u32>,
    ) -> Result<(vesta_card::AraRules, u16)> {
        crate::ara::update_with_limit(&self.tx, id, current, command, limit)
    }

    fn delete_ara_client(
        &mut self,
        id: &[u8; 10],
        aid: &[u8],
        rules: &vesta_card::AraRules,
    ) -> Result<vesta_card::AraRules> {
        crate::ara::delete_client(&self.tx, id, aid, rules)
    }

    fn edit_ara_client(
        &mut self,
        id: &[u8; 10],
        aid: &[u8],
        current: &vesta_card::AraRules,
        command: &[u8],
    ) -> Result<(vesta_card::AraRules, u16)> {
        crate::ara::update_client(&self.tx, id, aid, current, command, self.free_nvm_bytes)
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
        let result = self.tx.execute(
            registry_records::SAVE_SCP03_KEYSETS,
            fields![iccid.as_slice(), aid, version, keys],
        );
        if self.storage(result)? == 0 {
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
            .tx
            .execute(
                registry_records::SAVE_SCP03_KEYSETS_BY_ICCID_AID_VERSION_KEYS,
                fields![iccid.as_slice(), aid, version, keys],
            )
            .and_then(schema::expect_one);
        self.storage(saved)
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
        let saved = self.tx.execute(
            registry_records::SAVE_SCP03_INCOMPLETE,
            fields![iccid, aid, version, slots, keys],
        );
        self.storage(saved.and_then(schema::expect_one))
    }

    fn saved_domain_keyset(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
        version: u8,
        width: usize,
    ) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
        use crate::storage::OptionalRecord;
        let saved = self.tx.card_result(
            self.tx
                .query_row(
                    registry_records::SCP03_KEYSETS_KEYS,
                    fields![iccid.as_slice(), aid, version],
                    |row| row.get::<_, Vec<u8>>(0).map(zeroize::Zeroizing::new),
                )
                .optional(),
        );
        let saved = saved?;
        if saved.as_ref().is_some_and(|keys| keys.len() != 3 * width) {
            return Err(self.tx.card_error("invalid stored SCP03 keyset width"));
        }
        Ok(saved)
    }
}
