//! 3GPP TS 31.102 §7.1 and TCA PE-AKAParameter. Each NAA owns its replay state.
mod algorithm;
pub(crate) mod bcmcs;
pub(crate) mod classic_sim;
pub(crate) mod csim;
pub(crate) mod csim_agreement;
pub(super) mod gba;
pub(crate) mod mbms;
pub(crate) mod service_credentials;
mod tuak;
pub(crate) mod uak;
pub(crate) mod voice_group;
pub(crate) mod wlan;
use crate::der::{end, next, Result};
use algorithm::{Algorithm, Milenage, Outputs};
use openssl::memcmp;
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::BTreeMap;
use vesta_card::{CardProfile, Sw};
use vesta_profile::{
    is_test_network_key as is_test_key, InstalledProfile, PeStatus, ProvisioningRecord,
};

const MAX_SEQ: u64 = (1 << 43) - 1;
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

fn fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N]> {
    bytes.try_into().map_err(|_| Sw::DATA)
}
fn number(bytes: &[u8]) -> Parameters<u64> {
    let n = fixed::<6>(bytes)?;
    let value = n.iter().fold(0u64, |n, b| n * 256 + u64::from(*b));
    if value > MAX_SEQ {
        return Err(ParameterError::Value);
    }
    Ok(value)
}
// Preserve the interpreter failure until the enclosing PE can attach its ID.
#[derive(Clone, Copy)]
enum ParameterError {
    Format,
    Value,
    Unsupported,
}

impl From<Sw> for ParameterError {
    fn from(_: Sw) -> Self {
        Self::Format
    }
}

impl ParameterError {
    fn for_pe(self, pe: &ProvisioningRecord) -> PeStatus {
        let error = match self {
            Self::Format => vesta_profile::Error::Encoding,
            Self::Value => vesta_profile::Error::Conflict,
            Self::Unsupported => vesta_profile::Error::Unsupported,
        };
        PeStatus::for_error(&error, Some(pe.identification))
    }
}

type Parameters<T> = std::result::Result<T, ParameterError>;

// Reordered or duplicate fields are malformed; a well-formed extension
// outside this SEQUENCE's schema is an unsupported parameter (TCA §8.11).
fn end_parameters(mut fields: &[u8], known_tags: &[u16]) -> Parameters<()> {
    if fields.is_empty() {
        return Ok(());
    }
    let field = crate::der::take(&mut fields)?;
    if known_tags.contains(&field.tag) {
        Err(ParameterError::Format)
    } else {
        Err(ParameterError::Unsupported)
    }
}

#[derive(Clone)]
struct Config {
    algorithm: Algorithm,
    options: u8,
    delta: u64,
    age_limit: u64,
    sequence: [u64; 32],
    max_uses: Option<u32>,
}
impl Config {
    fn direct(mut params: &[u8]) -> Parameters<Self> {
        let [id] = fixed(next(&mut params, 0x80)?.value)?;
        let [options] = fixed(next(&mut params, 0x81)?.value)?;
        let key = next(&mut params, 0x82)?.value;
        let opc = next(&mut params, 0x83)?.value;
        let algorithm = match id {
            1 => {
                let mut m = Milenage::new(
                    fixed(key).map_err(|_| ParameterError::Value)?,
                    fixed(opc).map_err(|_| ParameterError::Value)?,
                );
                if params.first() == Some(&0x84) {
                    m.rotations = fixed(next(&mut params, 0x84)?.value)?;
                }
                if params.first() == Some(&0x85) {
                    let constants = fixed::<80>(next(&mut params, 0x85)?.value)?;
                    for (out, chunk) in m.constants.iter_mut().zip(constants.as_chunks::<16>().0) {
                        out.copy_from_slice(chunk);
                    }
                }
                Algorithm::Milenage(m)
            }
            2 | 3 => {
                for tag in [0x84, 0x85] {
                    if params.first() == Some(&tag) {
                        next(&mut params, tag.into())?;
                    }
                }
                if id == 2 {
                    Algorithm::Tuak(
                        tuak::Tuak::new(key, opc, options).map_err(|_| ParameterError::Value)?,
                    )
                } else {
                    let res_len = match options & 7 {
                        0 => 4,
                        1 => 8,
                        2 => 16,
                        _ => return Err(ParameterError::Value),
                    };
                    Algorithm::Test {
                        key: fixed(key).map_err(|_| ParameterError::Value)?,
                        res_len,
                    }
                }
            }
            _ => return Err(ParameterError::Unsupported),
        };
        let mut cfg = Self {
            algorithm,
            options: 2,
            delta: 1 << 28,
            age_limit: 1 << 28,
            sequence: [0; 32],
            max_uses: None,
        };
        if params.first() == Some(&0x86) {
            let [a, b, c] = fixed(next(&mut params, 0x86)?.value)?;
            if id != 3 {
                cfg.max_uses = Some(u32::from_be_bytes([0, a, b, c]));
            }
        }
        if params.first() == Some(&0x87) {
            let n = next(&mut params, 0x87)?.value;
            if let Algorithm::Tuak(t) = &mut cfg.algorithm {
                t.iterations = match n {
                    &[n @ 1..=127] | &[0, n @ 128..=255] => n,
                    _ => return Err(ParameterError::Value),
                };
            }
        }
        end_parameters(params, &[0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87])?;
        Ok(cfg)
    }
    fn sequence_params(&mut self, mut body: &[u8]) -> Parameters<()> {
        if body.first() == Some(&0x82) {
            self.options = fixed::<1>(next(&mut body, 0x82)?.value)?[0];
        }
        if body.first() == Some(&0x83) {
            self.delta = number(next(&mut body, 0x83)?.value)?;
        }
        if body.first() == Some(&0x84) {
            self.age_limit = number(next(&mut body, 0x84)?.value)?;
        }
        if body.first() == Some(&0xa5) {
            let mut list = next(&mut body, 0xa5)?.value;
            for seq in &mut self.sequence {
                *seq = number(next(&mut list, 4)?.value)?;
            }
            end(list)?;
        }
        end_parameters(body, &[0xa1, 0x82, 0x83, 0x84, 0xa5])
    }
    fn check_sequence(&mut self, sqn: [u8; 6]) -> Option<[u8; 6]> {
        let n = sqn.iter().fold(0u64, |n, b| n * 256 + u64::from(*b));
        let index = (n & 31) as usize;
        let seq = n >> 5;
        let maximum = self
            .sequence
            .iter()
            .enumerate()
            .map(|(i, s)| s << 5 | i as u64)
            .max()
            .unwrap();
        let high = maximum >> 5;
        if self.options & 2 == 0 && self.sequence[index] == MAX_SEQ {
            return None;
        }
        let too_far = self.options & 4 == 0 && seq > high + self.delta;
        let too_old = self.options & 8 == 0 && high >= seq + self.age_limit;
        if too_far || too_old || seq <= self.sequence[index] {
            return Some(maximum.to_be_bytes()[2..].try_into().unwrap());
        }
        self.sequence[index] = seq;
        None
    }
}
struct Application<'a> {
    config: Config,
    key_owner: &'a [u8],
    sequence_owner: &'a [u8],
}
type Applications<'a> = BTreeMap<&'a [u8], Application<'a>>;

// A mapping refers to a previously provisioned NAA. Resolve in PE order to
// preserve transitive mapping and reject forward references and cycles.
fn applications(
    image: &InstalledProfile,
) -> std::result::Result<(Applications<'_>, Option<u32>), PeStatus> {
    let mut apps = BTreeMap::new();
    let mut use_limit = None;
    for pe in image.provisioning.iter().filter(|p| p.tag == 0xa4) {
        load_application(image, pe, &mut apps, &mut use_limit).map_err(|e| e.for_pe(pe))?;
    }
    Ok((apps, use_limit))
}

fn load_application<'a>(
    image: &'a InstalledProfile,
    pe: &ProvisioningRecord,
    apps: &mut Applications<'a>,
    use_limit: &mut Option<u32>,
) -> Parameters<()> {
    let directory = image
        .provisioned_directory(&pe.scope)
        .ok_or(ParameterError::Value)?;
    let aid = directory.application.as_slice();
    if aid.is_empty() {
        return Err(ParameterError::Value);
    }
    let mut body = pe.encoded_fields.as_slice();
    let mut choice = next(&mut body, 0xa1)?.value;
    let field = crate::der::take(&mut choice)?;
    end(choice)?;
    let mut cfg;
    let mut key_owner = aid;
    let mut owner = aid;
    match field.tag {
        0xa1 => {
            cfg = Config::direct(field.value)?;
            cfg.sequence_params(body)?;
            if let Some(limit) = cfg.max_uses {
                if use_limit.replace(limit).is_some() {
                    return Err(ParameterError::Value);
                }
            }
        }
        0xa0 => {
            let mut fields = field.value;
            let [mode] = fixed(next(&mut fields, 0x80)?.value)?;
            let source = next(&mut fields, 0x81)?.value;
            end_parameters(fields, &[0x80, 0x81])?;
            let base = apps.get(source).ok_or(ParameterError::Value)?;
            key_owner = base.key_owner;
            cfg = base.config.clone();
            if mode == 0 || mode == 4 {
                cfg.sequence = [0; 32];
            }
            let defaults = (cfg.options, cfg.delta, cfg.age_limit, cfg.sequence);
            if mode == 0 {
                cfg.options = 2;
                cfg.delta = 1 << 28;
                cfg.age_limit = 1 << 28;
            }
            cfg.sequence_params(body)?;
            match mode {
                0 => (),
                2 | 4 | 6 => {
                    (cfg.options, cfg.delta, cfg.age_limit) = (defaults.0, defaults.1, defaults.2);
                    if mode != 4 {
                        cfg.sequence = defaults.3;
                    }
                    if mode == 6 {
                        owner = base.sequence_owner;
                    }
                }
                _ => return Err(ParameterError::Value),
            }
        }
        _ => return Err(ParameterError::Unsupported),
    }
    if apps
        .insert(
            aid,
            Application {
                config: cfg,
                key_owner,
                sequence_owner: owner,
            },
        )
        .is_some()
    {
        return Err(ParameterError::Value);
    }
    Ok(())
}

fn bytes6(n: u64) -> [u8; 6] {
    n.to_be_bytes()[2..].try_into().unwrap()
}

fn test_imsi(bytes: &[u8]) -> bool {
    if bytes.len() != 9
        || !matches!(
            &bytes[..4],
            [0x08, 0x09, 0x10, 0x10] | [0x08, 0x49, 0x24, 0x10]
        )
        || bytes[4..].iter().any(|&b| b >> 4 > 9 || b & 15 > 9)
    {
        return false;
    }
    // EF.IMSI encodes the earlier digit in the low nibble of each pair.
    let suffix =
        100 * u16::from(bytes[7] >> 4) + 10 * u16::from(bytes[8] & 15) + u16::from(bytes[8] >> 4);
    // TS 34.108 §8.3.2.2 lists the allowed values of IMSI mod 1000.
    matches!(
        suffix,
        63..=125 | 189..=251 | 315..=377 | 441..=503 | 567..=629 | 693..=755 | 819..=881 | 945..=999
    )
}

#[derive(Debug, PartialEq, Eq)]
pub enum ValidationError {
    Interpreter(PeStatus),
    InvalidTestKey,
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

/// TCA SAIP §8.4.2: mapped NAAs share the authentication key even when they
/// maintain independent sequence numbers. Revisions 3–5 provision a 128-bit root.
pub(crate) fn root_key_owner<'a>(profile: &'a CardProfile, aid: &'a [u8]) -> Result<&'a [u8]> {
    let (apps, _) = applications(&profile.image).map_err(|_| Sw::DATA)?;
    match apps.get(aid) {
        Some(app) if matches!(&app.config.algorithm, Algorithm::Tuak(t) if t.key.len() != 16) => {
            Err(Sw::CONDITIONS)
        }
        Some(app) => Ok(app.key_owner),
        None => Ok(aid),
    }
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

/// SGP.22 §2.4.5.3. Verify the effective keys, including mapped NAAs.
pub fn validate_profile(
    image: &InstalledProfile,
    class: u8,
) -> std::result::Result<(), ValidationError> {
    let (apps, _) = applications(image).map_err(ValidationError::Interpreter)?;
    if class != 0 {
        return Ok(());
    }
    for (aid, app) in apps {
        let key: &[u8] = match &app.config.algorithm {
            Algorithm::Test { .. } => continue,
            Algorithm::Milenage(m) => &m.key,
            Algorithm::Tuak(t) => &t.key,
        };
        if !is_test_key(key)
            && ![aid, app.key_owner]
                .iter()
                .any(|id| image.application_content(id, 0x6f07).is_some_and(test_imsi))
        {
            return Err(ValidationError::InvalidTestKey);
        }
    }
    for pe in image.provisioning.iter().filter(|pe| pe.tag == 0xa5) {
        let mut body = pe.encoded_fields.as_slice();
        let key = next(&mut body, 0x81)
            .and_then(|field| fixed::<8>(field.value))
            .map_err(|e| ValidationError::Interpreter(ParameterError::from(e).for_pe(pe)))?;
        if !vesta_profile::CdmaParameters::is_test_a_key(&key) {
            return Err(ValidationError::InvalidTestKey);
        }
    }
    Ok(())
}
fn verify_umts(
    cfg: &mut Config,
    rand: [u8; 16],
    autn: &[u8],
    out: &Outputs,
    csim: bool,
    enhanced: bool,
) -> Result<Option<Vec<u8>>> {
    let test = matches!(cfg.algorithm, Algorithm::Test { .. });
    let use_ak = test || cfg.options & 1 == 0;
    let sqn = core::array::from_fn(|i| autn[i] ^ if use_ak { out.ak[i] } else { 0 });
    let amf = fixed(&autn[6..8])?;
    let mac = cfg.algorithm.mac(rand, sqn, amf, false)?;
    if !memcmp::eq(&mac, &autn[8..]) {
        return Err(if csim { Sw(0x9804) } else { Sw(0x9862) });
    }
    let resync = if test {
        (amf == [0xff, 0xff]).then_some(sqn)
    } else {
        cfg.check_sequence(sqn)
    };
    if let Some(last) = resync {
        let mac_s = cfg.algorithm.mac(rand, last, [0; 2], true)?;
        let mut ret = if csim {
            vec![1]
        } else {
            vec![0xdc, (last.len() + mac_s.len()) as u8]
        };
        let ak = if !use_ak {
            [0; 6]
        } else if enhanced && !test {
            cfg.algorithm.enhanced_ak(rand, &mac_s)?
        } else {
            out.ak_star
        };
        ret.extend(last.iter().zip(ak).map(|(s, ak)| s ^ ak));
        ret.extend(mac_s);
        return Ok(Some(ret));
    }
    Ok(None)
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

pub(crate) enum Context<'a> {
    Gsm,
    Umts,
    Csim,
    Bootstrap(&'a mut [u8; 32]),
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
        crate::schema::execute_one(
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
    let gsm = matches!(context, Context::Gsm);
    let is_usim = vesta_profile::is_usim_aid(aid);
    let ust = profile.image.application_content(aid, 0x6f38);
    let service = |n: usize| {
        is_usim
            && ust.is_some_and(|f| {
                f.get((n - 1) / 8)
                    .is_some_and(|b| b & (1 << ((n - 1) % 8)) != 0)
            })
    };
    if gsm && !service(38) {
        return Err(Sw(0x9864));
    }
    let csim = matches!(context, Context::Csim);
    let payload = if csim {
        cmd
    } else {
        cmd.strip_prefix(&[16]).ok_or(Sw::LENGTH)?
    };
    let (rand, token) = payload.split_first_chunk::<16>().ok_or(Sw::LENGTH)?;
    let rand = *rand;
    let autn = match (gsm, token) {
        (true, []) => &[][..],
        (false, [length @ (16 | 24 | 40), value @ ..]) if usize::from(*length) == value.len() => {
            value
        }
        _ => return Err(Sw::LENGTH),
    };
    let (mut apps, limit) = applications(&profile.image).map_err(|_| Sw::DATA)?;
    let app = apps.remove(aid).ok_or(Sw::UNKNOWN)?;
    let mut cfg = app.config;
    let mac_len = match &cfg.algorithm {
        Algorithm::Tuak(t) => {
            if !t.supports(&context, service(27)) {
                return Err(if csim { Sw(0x6a81) } else { Sw(0x9864) });
            }
            t.mac_len
        }
        _ => 8,
    };
    if !gsm && autn.len() != 8 + mac_len {
        return Err(Sw::LENGTH);
    }
    let iccid = profile.wire_iccid();
    if let Some(root_key) = rotated_root(db, &iccid, app.key_owner)? {
        cfg.algorithm.set_key(&root_key)?;
    }
    service_credentials::apply(db, &iccid, app.key_owner, &mut cfg.algorithm)?;
    count_authentication(db, &iccid, limit)?;
    let out = cfg.algorithm.outputs(rand)?;
    let kc = || -> [u8; 8] {
        core::array::from_fn(|i| out.ck[i] ^ out.ck[i + 8] ^ out.ik[i] ^ out.ik[i + 8])
    };
    if gsm {
        let mut sres = [0u8; 4];
        for (i, b) in out.res.iter().enumerate() {
            sres[i % 4] ^= b;
        }
        return Ok([&[4][..], &sres, &[8], &kc()].concat());
    }
    if !matches!(cfg.algorithm, Algorithm::Test { .. }) {
        let state: Option<Vec<u8>> = db
            .query_row(
                "SELECT sequence FROM aka_sequence WHERE iccid=? AND aid=?",
                params![iccid, app.sequence_owner],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| STORE)?;
        if let Some(bytes) = state {
            if bytes.len() != 192 {
                return Err(STORE);
            }
            for (s, chunk) in cfg.sequence.iter_mut().zip(bytes.as_chunks::<6>().0) {
                *s = number(chunk).map_err(|_| STORE)?;
            }
        }
    }
    let mut bootstrap_autn;
    let autn = if matches!(context, Context::Bootstrap(_)) {
        bootstrap_autn = autn.to_vec();
        let mask = zeroize::Zeroizing::new(openssl::sha::sha256(&out.ik));
        for (tag, mask) in bootstrap_autn[8..].iter_mut().zip(mask.iter()) {
            *tag ^= mask;
        }
        bootstrap_autn.as_slice()
    } else {
        autn
    };
    // TS 31.102 §4.2.114: read EF.eAKA for the selected USIM, including OTA updates.
    let enhanced = is_usim
        && profile
            .image
            .application_content(aid, 0x6f01)
            .and_then(|file| file.first())
            .is_some_and(|flags| flags & 1 != 0);
    if let Some(response) = verify_umts(&mut cfg, rand, autn, &out, csim, enhanced)? {
        return Ok(response);
    }
    if !matches!(cfg.algorithm, Algorithm::Test { .. }) {
        let state: Vec<u8> = cfg.sequence.into_iter().flat_map(bytes6).collect();
        crate::schema::execute_one(
            db,
            "INSERT INTO aka_sequence VALUES(?,?,?)
             ON CONFLICT(iccid,aid) DO UPDATE SET sequence=excluded.sequence",
            params![iccid, app.sequence_owner, state],
        )
        .map_err(|_| STORE)?;
    }
    if csim {
        return Ok(csim_success(&out));
    }
    let mut result = vec![0xdb, out.res.len() as u8];
    result.extend_from_slice(&out.res);
    if let Context::Bootstrap(ks) = context {
        ks[..16].copy_from_slice(&out.ck);
        ks[16..].copy_from_slice(&out.ik);
        *result.last_mut().ok_or(Sw::DATA)? ^= 1;
        return Ok(result);
    }
    result.push(out.ck.len() as u8);
    result.extend_from_slice(&out.ck);
    result.push(out.ik.len() as u8);
    result.extend_from_slice(&out.ik);
    if service(27) {
        result.push(8);
        result.extend(kc());
    }
    Ok(result)
}

fn csim_success(out: &Outputs) -> Vec<u8> {
    [&[0][..], &out.ck, &out.ik, &[out.res.len() as u8], &out.res].concat()
}

#[cfg(test)]
mod tests;
