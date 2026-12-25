//! 3GPP TS 31.102 §7.1 and TCA PE-AKAParameter. Each NAA owns its replay state.
pub(crate) mod bcmcs;
pub(crate) mod classic_sim;
pub(crate) mod csim;
pub(crate) mod csim_agreement;
pub(super) mod gba;
pub(crate) mod mbms;
pub(crate) mod service_credentials;
pub(crate) mod uak;
pub(crate) mod voice_group;
pub(crate) mod wlan;
use rusqlite::{params, Connection, OptionalExtension};
use vesta_aka::{algorithm, algorithm::Algorithm, applications, csim_success};
pub(crate) use vesta_aka::{root_key_owner, validate_profile, Context, ValidationError};
use vesta_card::Result;
use vesta_card::{CardProfile, Sw};
use vesta_profile::is_test_network_key as is_test_key;
const STORE: Sw = Sw(0x6581);

pub fn init(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS aka_sequence (
         iccid BLOB REFERENCES profiles(iccid) ON DELETE CASCADE,
         aid BLOB NOT NULL, sequence BLOB NOT NULL CHECK(length(sequence)=192),
         PRIMARY KEY(iccid,aid));
        CREATE TABLE IF NOT EXISTS sim_aka_binding (
         iccid BLOB PRIMARY KEY REFERENCES profiles(iccid) ON DELETE CASCADE,
         aid BLOB NOT NULL CHECK(typeof(aid)='blob' AND length(aid) BETWEEN 7 AND 16)) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS csim_uak (
         iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
         aid BLOB NOT NULL CHECK(typeof(aid)='blob' AND length(aid) BETWEEN 5 AND 16),
         family BLOB NOT NULL CHECK(typeof(family)='blob' AND length(family)=4),
         key BLOB NOT NULL CHECK(typeof(key)='blob' AND length(key)=16),
         PRIMARY KEY(iccid,aid)) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS csim_bak (
         iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
         aid BLOB NOT NULL CHECK(typeof(aid)='blob' AND length(aid) BETWEEN 5 AND 16),
         fid INTEGER NOT NULL CHECK(fid IN (0x6f63,0x6f64)),
         metadata BLOB NOT NULL CHECK(typeof(metadata)='blob' AND length(metadata) BETWEEN 10 AND 12),
         key BLOB NOT NULL CHECK(typeof(key)='blob' AND length(key)=16),
         PRIMARY KEY(iccid,aid,fid,metadata)) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS csim_ssd (
         iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
         aid BLOB NOT NULL, ssd BLOB NOT NULL CHECK(typeof(ssd)='blob' AND length(ssd)=16),
         PRIMARY KEY(iccid,aid)) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS csim_a_key (
         iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
         aid BLOB NOT NULL, a_key BLOB NOT NULL CHECK(typeof(a_key)='blob' AND length(a_key)=8),
         PRIMARY KEY(iccid,aid)) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS csim_root_key (
         iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
         owner_aid BLOB NOT NULL, root_key BLOB NOT NULL CHECK(typeof(root_key)='blob' AND length(root_key)=16),
         PRIMARY KEY(iccid,owner_aid)) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS csim_otasp_password (
         iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
         aid BLOB NOT NULL, password BLOB NOT NULL CHECK(typeof(password)='blob' AND length(password)=16),
         PRIMARY KEY(iccid,aid)) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS csim_service_key (
         iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
         aid BLOB NOT NULL, service INTEGER NOT NULL CHECK(service IN (32,64,128)),
         service_key BLOB NOT NULL CHECK(typeof(service_key)='blob' AND length(service_key)=16),
         wlan_sqn BLOB CHECK((service=32 AND typeof(wlan_sqn)='blob' AND length(wlan_sqn)=6)
                          OR (service<>32 AND wlan_sqn IS NULL)),
         PRIMARY KEY(iccid,aid,service)) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS csim_wlan (
         iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
         aid BLOB NOT NULL, k BLOB NOT NULL CHECK(length(k)=16),
         opc BLOB NOT NULL CHECK(length(opc)=16), sqn BLOB NOT NULL CHECK(length(sqn)=6),
         PRIMARY KEY(iccid,aid));
        CREATE TABLE IF NOT EXISTS usim_group_cmac (
         iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
         aid BLOB NOT NULL, list_fid INTEGER NOT NULL CHECK(list_fid IN (0x6fb1,0x6fb3)),
         group_id BLOB NOT NULL CHECK(length(group_id)=4), slot INTEGER NOT NULL CHECK(slot IN (1,2)),
         key BLOB NOT NULL CHECK(length(key)=16), PRIMARY KEY(iccid,aid,list_fid,group_id,slot)) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS aka_uses (
         iccid BLOB PRIMARY KEY REFERENCES profiles(iccid) ON DELETE CASCADE,
         uses INTEGER NOT NULL CHECK(uses>=0));
        CREATE TABLE IF NOT EXISTS gba_bootstrap (
         iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
         aid BLOB NOT NULL, rand BLOB NOT NULL CHECK(length(rand)=16),
         ks BLOB NOT NULL CHECK(length(ks)=32), PRIMARY KEY(iccid,aid));
        CREATE TABLE IF NOT EXISTS gba_naf (last_use INTEGER PRIMARY KEY,
         iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
         aid BLOB NOT NULL, record INTEGER NOT NULL CHECK(record BETWEEN 1 AND 254),
         naf BLOB NOT NULL, btid BLOB NOT NULL, internal_key BLOB NOT NULL CHECK(length(internal_key)=32),
         UNIQUE(iccid,aid,record));",
    )?;
    service_credentials::init(db)?;
    gba::local::init(db)?;
    mbms::init(db)
}

/// A pre-existing card can have an OTASP rotation newer than its installed UPP.
pub(crate) fn validate_saved_test_keys(db: &Connection) -> std::result::Result<(), crate::Error> {
    let mut statement = db.prepare(
        "SELECT a_key FROM csim_a_key JOIN profiles USING(iccid) WHERE profiles.class=0
         UNION ALL SELECT root_key FROM csim_root_key JOIN profiles USING(iccid) WHERE profiles.class=0
         UNION ALL SELECT root_key FROM csim_ehrpd JOIN profiles USING(iccid)
             WHERE profiles.class=0 AND root_key IS NOT NULL
         UNION ALL SELECT k FROM csim_wlan JOIN profiles USING(iccid) WHERE profiles.class=0
         UNION ALL SELECT service_key FROM csim_service_key JOIN profiles USING(iccid) WHERE profiles.class=0",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        if !is_test_key(row.get_ref(0)?.as_blob()?) {
            return Err("invalid stored Test Profile network key".into());
        }
    }
    Ok(())
}

fn rotated_root(
    db: &Connection,
    iccid: &[u8; 10],
    owner: &[u8],
) -> Result<Option<zeroize::Zeroizing<[u8; 16]>>> {
    db.query_row(
        "SELECT root_key FROM csim_root_key WHERE iccid=? AND owner_aid=?",
        params![iccid, owner],
        |r| r.get::<_, [u8; 16]>(0).map(zeroize::Zeroizing::new),
    )
    .optional()
    .map_err(|_| STORE)
}

pub(crate) fn permanent_csim_root(
    db: &Connection,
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
    db: &Connection,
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
fn count_authentication(db: &Connection, iccid: &[u8; 10], limit: Option<u32>) -> Result<()> {
    if let Some(limit) = limit {
        let count: u32 = db
            .query_row(
                "SELECT coalesce((SELECT uses FROM aka_uses WHERE iccid=?),0)",
                [iccid],
                |r| r.get(0),
            )
            .map_err(|_| STORE)?;
        if count >= limit {
            return Err(Sw(0x6f00));
        }
        crate::storage::schema::execute_one(
            db,
            "INSERT INTO aka_uses(iccid,uses) VALUES(?,1)
             ON CONFLICT(iccid) DO UPDATE SET uses=uses+1",
            [iccid],
        )
        .map_err(|_| STORE)?;
    }
    Ok(())
}

pub(crate) fn run_aka(
    db: &Connection,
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
    db: &'a Connection,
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
                "SELECT sequence FROM aka_sequence WHERE iccid=? AND aid=?",
                params![self.iccid, owner],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| STORE)
    }
    fn save_sequence(&self, owner: &[u8], state: &[u8]) -> Result<()> {
        crate::storage::schema::execute_one(
            self.db,
            "INSERT INTO aka_sequence VALUES(?,?,?)
 ON CONFLICT(iccid,aid) DO UPDATE SET sequence=excluded.sequence",
            params![self.iccid, owner, state],
        )
        .map_err(|_| STORE)
    }
}
#[cfg(test)]
mod tests;
