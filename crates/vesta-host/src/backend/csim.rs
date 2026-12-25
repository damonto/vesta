use super::{sql, Backend};
use crate::storage::schema;
use rusqlite::params;
use vesta_card::{CardProfile, Result};

impl vesta_card::CsimBackend for Backend<'_> {
    fn mobile_ip_session(
        &mut self,
        profile: &CardProfile,
        aid: &[u8],
    ) -> Result<Box<dyn vesta_card::MobileIpSession>> {
        let data = self.csim_packet_update(
            &profile.wire_iccid(),
            aid,
            vesta_card::CsimPacketData::MobileIp,
        )?;
        Ok(Box::new(crate::aka::csim::MobileIp::new(data)))
    }

    fn csim_key_agreement(
        &mut self,
        prime: &[u8; 64],
        generator: &[u8; 20],
    ) -> Result<Box<dyn vesta_card::CsimKeyAgreement>> {
        crate::aka::csim_agreement::start(prime, generator)
    }

    fn csim_root_key_agreement(
        &mut self,
        profile: &CardProfile,
        aid: &[u8],
    ) -> Result<Box<dyn vesta_card::CsimRootKeyAgreement>> {
        crate::aka::root_key_owner(profile, aid)?;
        crate::aka::csim_agreement::start_root(crate::aka::csim_agreement::Root::Access)
    }

    fn csim_enhanced_root_key_agreement(
        &mut self,
        profile: &CardProfile,
        aid: &[u8],
    ) -> Result<Box<dyn vesta_card::CsimRootKeyAgreement>> {
        crate::aka::root_key_owner(profile, aid)?;
        self.storage_result(crate::aka::csim_agreement::start_enhanced(
            self.db,
            &profile.wire_iccid(),
            aid,
            crate::aka::csim_agreement::Root::Access,
        ))
    }

    fn csim_ehrpd_agreement(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
        with_password: bool,
    ) -> Result<Box<dyn vesta_card::CsimRootKeyAgreement>> {
        use crate::aka::csim_agreement::{self, Root};
        if with_password {
            self.storage_result(csim_agreement::start_enhanced(
                self.db,
                iccid,
                aid,
                Root::Ehrpd,
            ))
        } else {
            csim_agreement::start_root(Root::Ehrpd)
        }
    }

    fn supports_csim_ehrpd_milenage(&self) -> bool {
        true
    }

    fn csim_ehrpd_operator(
        &mut self,
        profile: &CardProfile,
        aid: &[u8],
    ) -> Result<Option<zeroize::Zeroizing<[u8; 17]>>> {
        self.storage_result(crate::aka::service_credentials::operator(
            self.db, profile, aid,
        ))
    }

    fn store_csim_ehrpd(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
        key: Option<&[u8; 16]>,
        operator: Option<&[u8; 17]>,
    ) -> Result<()> {
        self.storage_result(sql(crate::aka::service_credentials::store_ehrpd(
            self.db, iccid, aid, key, operator,
        )))
    }

    fn store_csim_root_key(
        &mut self,
        profile: &CardProfile,
        aid: &[u8],
        key: &[u8; 16],
    ) -> Result<()> {
        let owner = crate::aka::root_key_owner(profile, aid)?;
        let saved = self.db.query_row(
            "INSERT INTO csim_root_key(iccid,owner_aid,root_key) VALUES(?,?,?)
             ON CONFLICT(iccid,owner_aid) DO UPDATE SET root_key=excluded.root_key RETURNING 1",
            params![profile.wire_iccid(), owner, key],
            |_| Ok(()),
        );
        self.storage_result(sql(saved))
    }

    fn csim_a_key(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
    ) -> Result<Option<zeroize::Zeroizing<[u8; 8]>>> {
        use rusqlite::OptionalExtension;
        let saved = self
            .db
            .query_row(
                "SELECT a_key FROM csim_a_key WHERE iccid=? AND aid=?",
                params![iccid, aid],
                |row| row.get(0).map(zeroize::Zeroizing::new),
            )
            .optional();
        self.storage_result(sql(saved))
    }

    fn csim_packet_update(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
        kind: vesta_card::CsimPacketData,
    ) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
        self.storage_result(sql(crate::csim_packet::read(self.db, iccid, aid, kind)))
    }

    fn store_csim_packet_update(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
        kind: vesta_card::CsimPacketData,
        data: &[u8],
    ) -> Result<()> {
        self.storage_result(sql(crate::csim_packet::write(
            self.db, iccid, aid, kind, data,
        )))
    }

    fn csim_root_key(
        &mut self,
        profile: &CardProfile,
        aid: &[u8],
    ) -> Result<zeroize::Zeroizing<[u8; 16]>> {
        self.storage_result(crate::aka::permanent_csim_root(self.db, profile, aid))
    }

    fn csim_service_key(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
        service: vesta_card::CsimService,
    ) -> Result<Option<zeroize::Zeroizing<[u8; 16]>>> {
        use rusqlite::OptionalExtension;
        let result = self
            .db
            .query_row(
                "SELECT service_key FROM csim_service_key WHERE iccid=? AND aid=? AND service=?",
                params![iccid, aid, service as u8],
                |row| row.get(0).map(zeroize::Zeroizing::new),
            )
            .optional();
        self.storage_result(sql(result))
    }

    fn csim_bak(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
        fid: u16,
        metadata: &[u8],
    ) -> Result<Option<zeroize::Zeroizing<[u8; 16]>>> {
        use rusqlite::OptionalExtension;
        let result = self
            .db
            .query_row(
                "SELECT key FROM csim_bak WHERE iccid=? AND aid=? AND fid=? AND metadata=?",
                params![iccid, aid, fid, metadata],
                |row| row.get(0).map(zeroize::Zeroizing::new),
            )
            .optional();
        self.storage_result(sql(result))
    }

    fn set_csim_bak(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
        fid: u16,
        metadata: &[u8],
        value: Option<&[u8; 16]>,
    ) -> Result<()> {
        let result = match value {
            Some(key) => schema::execute_one(
                self.db,
                "INSERT INTO csim_bak(iccid,aid,fid,metadata,key) VALUES(?,?,?,?,?)
                 ON CONFLICT(iccid,aid,fid,metadata) DO UPDATE SET key=excluded.key",
                params![iccid, aid, fid, metadata, key],
            ),
            None => schema::DeleteRows::prepare(
                self.db,
                "csim_bak WHERE iccid=? AND aid=? AND fid=? AND metadata=?",
            )
            .and_then(|mut delete| delete.execute(&[iccid, &aid, &fid, &metadata])),
        };
        self.storage_result(sql(result))
    }

    fn store_csim_service_key(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
        service: vesta_card::CsimService,
        key: &[u8; 16],
    ) -> Result<()> {
        let initial_sqn = (service == vesta_card::CsimService::Wlan).then_some([0u8; 6]);
        let saved = self.db.query_row(
            "INSERT INTO csim_service_key(iccid,aid,service,service_key,wlan_sqn) VALUES(?,?,?,?,?)
             ON CONFLICT(iccid,aid,service) DO UPDATE SET service_key=excluded.service_key RETURNING 1",
            params![iccid, aid, service as u8, key, initial_sqn], |_| Ok(()),
        );
        self.storage_result(sql(saved))
    }

    fn store_csim_a_key(&mut self, iccid: &[u8; 10], aid: &[u8], key: &[u8; 8]) -> Result<()> {
        let saved = self.db.query_row(
            "INSERT INTO csim_a_key(iccid,aid,a_key) VALUES(?,?,?)
                 ON CONFLICT(iccid,aid) DO UPDATE SET a_key=excluded.a_key RETURNING 1",
            params![iccid, aid, key],
            |_| Ok(()),
        );
        self.storage_result(sql(saved))
    }

    fn csim_ssd(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
    ) -> Result<Option<zeroize::Zeroizing<[u8; 16]>>> {
        use rusqlite::OptionalExtension;
        let saved = self
            .db
            .query_row(
                "SELECT ssd FROM csim_ssd WHERE iccid=? AND aid=?",
                params![iccid, aid],
                |row| row.get(0).map(zeroize::Zeroizing::new),
            )
            .optional();
        self.storage_result(sql(saved))
    }

    fn store_csim_ssd(&mut self, iccid: &[u8; 10], aid: &[u8], ssd: &[u8; 16]) -> Result<()> {
        let saved = self.db.query_row(
            "INSERT INTO csim_ssd(iccid,aid,ssd) VALUES(?,?,?)
                 ON CONFLICT(iccid,aid) DO UPDATE SET ssd=excluded.ssd RETURNING 1",
            params![iccid, aid, ssd],
            |_| Ok(()),
        );
        self.storage_result(sql(saved))
    }

    fn csim_uak(&mut self, iccid: &[u8; 10], aid: &[u8]) -> Result<Option<vesta_card::CsimUak>> {
        use rusqlite::OptionalExtension;
        let saved = self
            .db
            .query_row(
                "SELECT family,key FROM csim_uak WHERE iccid=? AND aid=?",
                params![iccid, aid],
                |r| {
                    Ok(vesta_card::CsimUak {
                        family: zeroize::Zeroizing::new(r.get(0)?),
                        key: zeroize::Zeroizing::new(r.get(1)?),
                    })
                },
            )
            .optional();
        self.storage_result(sql(saved))
    }

    fn confirm_csim_uak(&mut self, iccid: &[u8; 10], aid: &[u8], key: &[u8; 16]) -> Result<()> {
        let saved = schema::execute_one(
            self.db,
            "UPDATE csim_uak SET key=? WHERE iccid=? AND aid=?",
            params![key, iccid, aid],
        );
        self.storage_result(sql(saved))
    }

    fn csim_access_aka(
        &mut self,
        profile: &CardProfile,
        aid: &[u8],
        data: &[u8],
    ) -> Result<Vec<u8>> {
        self.storage_result(crate::aka::run_aka(
            self.db,
            profile,
            aid,
            crate::aka::Context::Csim,
            data,
        ))
    }

    fn csim_wlan_aka(&mut self, profile: &CardProfile, aid: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        self.storage_result(crate::aka::wlan::authenticate(self.db, profile, aid, data))
    }

    fn csim_ip_authentication(
        &mut self,
        profile: &CardProfile,
        aid: &[u8],
        option: u8,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        self.storage_result(crate::aka::csim::chap(self.db, profile, aid, option, data))
    }
}
