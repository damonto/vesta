//! Store validated EnterpriseConfiguration values with the Profile directory.
use crate::storage::access::profiles as profile_records;
use crate::storage::{fields, OptionalRecord, Store};
use crate::{
    download::{Metadata, Reason},
    Error,
};
use vesta_card::{EnterpriseConfiguration, ProfilePolicyRules};

pub(super) fn load(db: &Store, iccid: &[u8; 10]) -> Result<Option<EnterpriseConfiguration>, Error> {
    db.query_row(
        profile_records::PROFILE_ENTERPRISE_CONFIGURATION_CONFIGURATION,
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
    db: &Store,
    iccid: &[u8; 10],
    config: &EnterpriseConfiguration,
) -> crate::storage::Result<()> {
    crate::storage::schema::execute_one(
        db,
        profile_records::SAVE_PROFILE_ENTERPRISE_CONFIGURATION,
        fields![iccid.as_slice(), config.as_bytes()],
    )?;
    Ok(())
}

pub(super) struct Directory<'a>(pub(super) &'a Store);

impl vesta_rsp::policy::Directory for Directory<'_> {
    fn contains(&self, iccid: &[u8; 10]) -> vesta_card::Result<bool> {
        self.0.card_result(self.0.query_row(
            profile_records::HAS_PROFILES,
            [iccid.as_slice()],
            |r| r.get(0),
        ))
    }
    fn isdp_in_use(&self, aid: &[u8; 16]) -> vesta_card::Result<bool> {
        self.0.card_result(self.0.query_row(
            profile_records::HAS_PROFILES_BY_ALL,
            [aid.as_slice()],
            |r| r.get(0),
        ))
    }
    fn rat(&self) -> vesta_card::Result<std::borrow::Cow<'_, vesta_card::RulesAuthorisationTable>> {
        crate::runtime::configuration::factory_rat(self.0)
            .map(std::borrow::Cow::Owned)
            .map_err(|e| self.0.card_error(e))
    }
    fn has_operational(&self) -> vesta_card::Result<bool> {
        self.0.card_result(self.0.query_row(
            profile_records::HAS_PROFILES_BY_ALL_HAS_OPERATIONAL,
            [],
            |r| r.get(0),
        ))
    }
    fn has_ppr1(&self) -> vesta_card::Result<bool> {
        self.0.card_result(self.0.query_row(
            profile_records::HAS_PROFILES_BY_ALL_HAS_PPR1,
            [ProfilePolicyRules::PPR1],
            |r| r.get(0),
        ))
    }
    fn scan_enterprise(
        &self,
        mut check: impl FnMut(&EnterpriseConfiguration) -> Option<Reason>,
    ) -> vesta_card::Result<Option<Reason>> {
        let db = self.0;
        let stmt =
            db.request(profile_records::PROFILE_ENTERPRISE_CONFIGURATION_CONFIGURATION_BY_ALL);
        let rows = self.0.card_result(stmt.query([]))?;
        for row in rows {
            let bytes: Vec<u8> = self.0.card_result(row.get(0))?;
            let current = EnterpriseConfiguration::parse(&bytes)
                .map_err(|_| db.card_error("invalid stored enterprise configuration"))?;

            if let Some(reason) = check(&current) {
                return Ok(Some(reason));
            }
        }
        Ok(None)
    }
}
use vesta_rsp::provisioning::DeviceCapabilities;
pub(super) fn metadata_rejection(
    db: &Store,
    data: &Metadata,
    capabilities: DeviceCapabilities,
) -> vesta_card::Result<Option<Reason>> {
    vesta_rsp::policy::metadata_rejection(&Directory(db), data, capabilities)
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::der::wrap;
    use crate::storage::access::profiles as profile_records;
    use crate::storage::testing::{Fault, Write};

    fn reject_install(
        db: &Store,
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
        let db = Store::in_memory().unwrap();

        let installed = [2u8; 10];
        db.seed_profile(&installed, &installed);
        db.execute(
            profile_records::SET_PROFILES_POLICY_BY_ALL_DIRECT,
            [ProfilePolicyRules::PPR1],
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
        db.execute(profile_records::SET_PROFILES_POLICY, [])
            .unwrap();
        assert_eq!(reject_install(&db, &profile, true), Ok(None));
        profile.enterprise = Some(config(3, Some(0x80)));
        assert_eq!(
            reject_install(&db, &profile, true),
            Ok(Some(Reason::EnterpriseRulesError))
        );
        let reference = config(5, Some(0xa0));
        db.fail_write(Fault::new(
            Write::Insert,
            "profile_enterprise_configuration",
        ));
        assert!(save(&db, &installed, &reference).is_err());
        assert_eq!(load(&db, &installed).unwrap(), None);
        db.clear_fault();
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
        db.execute(profile_records::REMOVE_PROFILES_BY_ALL, [])
            .unwrap();
        assert_eq!(load(&db, &installed).unwrap(), None);
        assert_eq!(reject_install(&db, &profile, true), Ok(None));
    }
}
