//! 3GPP TS 31.102 §7.1 and TCA PE-AKAParameter. Each NAA owns its replay state.
use crate::storage::access::credentials as credential_records;
pub(crate) mod bcmcs;
pub(crate) mod classic_sim;
pub(crate) mod csim;
pub(crate) mod csim_agreement;
pub(super) mod gba;
pub(crate) mod mbms;
pub(crate) mod service_credentials;
#[cfg(any(test, feature = "cli-support"))]
pub(crate) mod uak;
pub(crate) mod voice_group;
pub(crate) mod wlan;
use crate::storage::{fields, OptionalRecord, Store};
use vesta_aka::{algorithm, algorithm::Algorithm, applications, csim_success};
pub(crate) use vesta_aka::{root_key_owner, validate_profile, Context, ValidationError};
use vesta_card::Result;
use vesta_card::{CardProfile, Sw};
use vesta_profile::is_test_network_key as is_test_key;
const STORE: Sw = Sw(0x6581);

/// A pre-existing card can have an OTASP rotation newer than its installed UPP.
pub(crate) fn validate_saved_test_keys(db: &Store) -> std::result::Result<(), crate::Error> {
    let statement = db.request(credential_records::TEST_PROFILE_KEYS);
    let rows = statement.query([])?;
    for row in rows {
        if !is_test_key(row.get_ref(0)?.as_blob()?) {
            return Err("invalid stored Test Profile network key".into());
        }
    }
    Ok(())
}

fn rotated_root(
    db: &Store,
    iccid: &[u8; 10],
    owner: &[u8],
) -> Result<Option<zeroize::Zeroizing<[u8; 16]>>> {
    db.query_row(
        credential_records::CSIM_ROOT_KEY_ROOT_KEY,
        fields![iccid, owner],
        |r| r.get::<_, [u8; 16]>(0).map(zeroize::Zeroizing::new),
    )
    .optional()
    .map_err(|e| db.card_error(e))
}

pub(crate) fn permanent_csim_root(
    db: &Store,
    profile: &CardProfile,
    aid: &[u8],
) -> Result<zeroize::Zeroizing<[u8; 16]>> {
    let (apps, _) = applications(&profile.image).map_err(|_| Sw::DATA)?;
    let app = apps.get(aid);
    let owner = app.map_or(aid, |a| a.key_owner);
    if let Some(key) = rotated_root(db, &profile.wire_iccid(), owner)? {
        return Ok(key);
    }
    let key = match &app.ok_or(Sw::CONDITIONS)?.config.algorithm {
        Algorithm::Milenage(m) => m.key,
        Algorithm::Tuak(t) => t.key.as_slice().try_into().map_err(|_| Sw::CONDITIONS)?,
        Algorithm::Test { key, .. } => *key,
    };
    Ok(zeroize::Zeroizing::new(key))
}

pub fn authenticate(
    db: &Store,
    profile: &CardProfile,
    aid: &[u8],
    context: u8,
    cmd: &[u8],
) -> Result<Vec<u8>> {
    let context = match context {
        0x80 => Context::Gsm,
        0x81 => Context::Umts,
        0x82 => return voice_group::authenticate(db, profile, aid, cmd),
        _ => return Err(Sw::PARAM),
    };
    run_aka(db, profile, aid, context, cmd)
}

/// TCA PE-AKAParameter.authCounterMax counts AUTHENTICATE across every NAA.
fn count_authentication(db: &Store, iccid: &[u8; 10], limit: Option<u32>) -> Result<()> {
    if let Some(limit) = limit {
        let count: u32 = db
            .query_row(
                credential_records::COUNT_AUTHENTICATION_AKA_USES,
                [iccid],
                |r| r.get(0),
            )
            .map_err(|e| db.card_error(e))?;
        if count >= limit {
            return Err(Sw(0x6f00));
        }
        crate::storage::schema::execute_one(db, credential_records::SAVE_AKA_USES, [iccid])
            .map_err(|e| db.card_error(e))?;
    }
    Ok(())
}

pub(crate) fn run_aka(
    db: &Store,
    profile: &CardProfile,
    aid: &[u8],
    context: Context<'_>,
    cmd: &[u8],
) -> Result<Vec<u8>> {
    vesta_aka::run_aka(
        &Credentials {
            db,
            iccid: profile.wire_iccid(),
        },
        &profile.image,
        aid,
        context,
        cmd,
    )
}
struct Credentials<'a> {
    db: &'a Store,
    iccid: [u8; 10],
}
impl vesta_aka::Backend for Credentials<'_> {
    fn credentials(&self, owner: &[u8], algorithm: &mut Algorithm) -> Result<()> {
        if let Some(root) = rotated_root(self.db, &self.iccid, owner)? {
            algorithm.set_key(&root)?;
        }
        service_credentials::apply(self.db, &self.iccid, owner, algorithm)
    }
    fn count(&self, limit: Option<u32>) -> Result<()> {
        count_authentication(self.db, &self.iccid, limit)
    }
    fn sequence(&self, owner: &[u8]) -> Result<Option<Vec<u8>>> {
        self.db
            .query_row(
                credential_records::AKA_SEQUENCE_SEQUENCE,
                fields![self.iccid, owner],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| self.db.card_error(e))
    }
    fn save_sequence(&self, owner: &[u8], state: &[u8]) -> Result<()> {
        crate::storage::schema::execute_one(
            self.db,
            credential_records::SAVE_AKA_SEQUENCE,
            fields![self.iccid, owner, state],
        )
        .map_err(|e| self.db.card_error(e))
    }
}
#[cfg(test)]
mod tests;
