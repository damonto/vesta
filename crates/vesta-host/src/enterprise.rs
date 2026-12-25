//! Store validated EnterpriseConfiguration values with the Profile directory.
use crate::{
    backend::sql,
    download::{Metadata, Reason},
    Error,
};
use rusqlite::{params, Connection, OptionalExtension};
use vesta_card::{EnterpriseConfiguration, ProfilePolicyRules, Sw};

pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS profile_enterprise_configuration(
        iccid BLOB PRIMARY KEY REFERENCES profiles(iccid) ON DELETE CASCADE,
        configuration BLOB NOT NULL)";

pub(super) fn load(
    db: &Connection,
    iccid: &[u8; 10],
) -> Result<Option<EnterpriseConfiguration>, Error> {
    db.query_row(
        "SELECT configuration FROM profile_enterprise_configuration WHERE iccid=?",
        [iccid.as_slice()],
        |r| r.get::<_, Vec<u8>>(0),
    )
    .optional()?
    .as_deref()
    .map(EnterpriseConfiguration::parse)
    .transpose()
    .map_err(|_| "invalid stored enterprise configuration".into())
}

pub(super) fn save(
    db: &Connection,
    iccid: &[u8; 10],
    config: &EnterpriseConfiguration,
) -> rusqlite::Result<()> {
    crate::storage::schema::execute_one(
        db,
        "INSERT INTO profile_enterprise_configuration(iccid,configuration) VALUES(?1,?2)
         ON CONFLICT(iccid) DO UPDATE SET configuration=?2",
        params![iccid.as_slice(), config.as_bytes()],
    )?;
    Ok(())
}

pub(super) struct Directory<'a>(pub(super) &'a Connection);

impl vesta_rsp::policy::Directory for Directory<'_> {
    fn contains(&self, iccid: &[u8; 10]) -> vesta_card::Result<bool> {
        sql(self.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM profiles WHERE iccid=?)",
            [iccid.as_slice()],
            |r| r.get(0),
        ))
    }
    fn isdp_in_use(&self, aid: &[u8; 16]) -> vesta_card::Result<bool> {
        sql(self.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM profiles WHERE aid=?)",
            [aid.as_slice()],
            |r| r.get(0),
        ))
    }
    fn rat(&self) -> vesta_card::Result<std::borrow::Cow<'_, vesta_card::RulesAuthorisationTable>> {
        crate::runtime::configuration::factory_rat(self.0)
            .map(std::borrow::Cow::Owned)
            .map_err(|_| Sw(0x6581))
    }
    fn has_operational(&self) -> vesta_card::Result<bool> {
        sql(self.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM profiles WHERE class=2)",
            [],
            |r| r.get(0),
        ))
    }
    fn has_ppr1(&self) -> vesta_card::Result<bool> {
        sql(self.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM profiles WHERE (policy & ?) != 0)",
            [ProfilePolicyRules::PPR1],
            |r| r.get(0),
        ))
    }
    fn scan_enterprise(
        &self,
        mut check: impl FnMut(&EnterpriseConfiguration) -> Option<Reason>,
    ) -> vesta_card::Result<Option<Reason>> {
        let db = self.0;
        let mut stmt =
            sql(db.prepare("SELECT configuration FROM profile_enterprise_configuration"))?;
        let mut rows = sql(stmt.query([]))?;
        while let Some(row) = sql(rows.next())? {
            let bytes: Vec<u8> = sql(row.get(0))?;
            let current = EnterpriseConfiguration::parse(&bytes).map_err(|_| Sw(0x6581))?;

            if let Some(reason) = check(&current) {
                return Ok(Some(reason));
            }
        }
        Ok(None)
    }
}
use vesta_rsp::provisioning::DeviceCapabilities;
pub(super) fn metadata_rejection(
    db: &Connection,
    data: &Metadata,
    capabilities: DeviceCapabilities,
) -> vesta_card::Result<Option<Reason>> {
    vesta_rsp::policy::metadata_rejection(&Directory(db), data, capabilities)
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::der::wrap;

    fn reject_install(
        db: &Connection,
        data: &Metadata,
        enterprise: bool,
    ) -> vesta_card::Result<Option<Reason>> {
        metadata_rejection(
            db,
            data,
            DeviceCapabilities {
                enterprise,
                lpa_proxy: false,
            },
        )
    }
    fn config(oid: u8, flags: Option<u8>) -> EnterpriseConfiguration {
        let mut fields = [wrap(0x80, &[42, oid]), wrap(0x81, b"Enterprise")].concat();
        if let Some(flags) = flags {
            let bits = if flags == 0 {
                vec![0]
            } else {
                vec![flags.trailing_zeros() as u8, flags]
            };
            fields.extend(wrap(0xa2, &[wrap(0x80, &bits), wrap(0x81, &[0])].concat()));
        }
        EnterpriseConfiguration::parse(&fields).unwrap()
    }

    #[test]
    fn enforces_installation_policy_against_committed_enterprise_metadata() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "PRAGMA foreign_keys=ON;
        CREATE TABLE profiles(iccid BLOB PRIMARY KEY, policy INTEGER);",
        )
        .unwrap();
        db.execute_batch(SCHEMA).unwrap();
        let installed = [2u8; 10];
        db.execute(
            "INSERT INTO profiles(iccid,policy) VALUES(?,?)",
            params![installed, ProfilePolicyRules::PPR1],
        )
        .unwrap();
        let mut profile = Metadata::parse(&wrap(
            0xbf25,
            &[
                wrap(0x5a, &[1; 10]),
                wrap(0x91, b"SP"),
                wrap(0x92, b"Profile"),
            ]
            .concat(),
        ))
        .unwrap();
        profile.enterprise = Some(config(3, Some(0)));
        assert_eq!(
            reject_install(&db, &profile, false),
            Ok(Some(Reason::EnterpriseRulesNotAllowed))
        );
        assert_eq!(
            reject_install(&db, &profile, true),
            Ok(Some(Reason::EnterpriseProfileNotAllowed))
        );
        db.execute("UPDATE profiles SET policy=0", []).unwrap();
        assert_eq!(reject_install(&db, &profile, true), Ok(None));
        profile.enterprise = Some(config(3, Some(0x80)));
        assert_eq!(
            reject_install(&db, &profile, true),
            Ok(Some(Reason::EnterpriseRulesError))
        );
        let reference = config(5, Some(0xa0));
        db.execute_batch(
            "CREATE TEMP TRIGGER ignore_policy BEFORE INSERT ON profile_enterprise_configuration
                          BEGIN SELECT RAISE(IGNORE); END",
        )
        .unwrap();
        assert!(save(&db, &installed, &reference).is_err());
        assert_eq!(load(&db, &installed).unwrap(), None);
        db.execute_batch("DROP TRIGGER ignore_policy").unwrap();
        save(&db, &installed, &reference).unwrap();
        assert_eq!(load(&db, &installed).unwrap(), Some(reference));
        assert_eq!(
            reject_install(&db, &profile, true),
            Ok(Some(Reason::EnterpriseOidMismatch))
        );
        profile.enterprise = Some(config(5, None));
        assert_eq!(reject_install(&db, &profile, false), Ok(None));
        profile.enterprise = None;
        assert_eq!(
            reject_install(&db, &profile, false),
            Ok(Some(Reason::EnterpriseProfilesOnly))
        );
        db.execute("DELETE FROM profiles", []).unwrap();
        assert_eq!(load(&db, &installed).unwrap(), None);
        assert_eq!(reject_install(&db, &profile, true), Ok(None));
    }
}
