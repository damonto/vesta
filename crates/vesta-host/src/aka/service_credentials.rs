//! Factory assignment of CSIM-provisioned IMS and eHRPD credentials to a network application.
use super::{applications, Algorithm, STORE};
use crate::cli::{parse_hex_octets, parse_iccid};
use crate::runtime::Host;
use crate::{der::Result, Error};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;
use vesta_card::{CardProfile, Sw};
use zeroize::Zeroizing;

pub(super) fn init(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS csim_ehrpd (
            iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
            aid BLOB NOT NULL CHECK(typeof(aid)='blob' AND length(aid) BETWEEN 5 AND 16),
            root_key BLOB CHECK(root_key IS NULL OR (typeof(root_key)='blob' AND length(root_key)=16)),
            operator BLOB CHECK(operator IS NULL OR (typeof(operator)='blob' AND length(operator)=17
                AND substr(operator,17) IN (X'00',X'80'))),
            CHECK(root_key IS NOT NULL OR operator IS NOT NULL),
            PRIMARY KEY(iccid,aid)) WITHOUT ROWID;
         CREATE TABLE IF NOT EXISTS csim_aka_binding (
            iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
            aid BLOB NOT NULL CHECK(typeof(aid)='blob' AND length(aid) BETWEEN 5 AND 16),
            purpose TEXT NOT NULL CHECK(purpose IN ('ehrpd','ims')),
            owner_aid BLOB NOT NULL CHECK(typeof(owner_aid)='blob' AND length(owner_aid) BETWEEN 5 AND 16),
            PRIMARY KEY(iccid,aid,purpose), UNIQUE(iccid,owner_aid)) WITHOUT ROWID",
    )
}

/// A dual-mode Profile does not by itself identify the consumer of a service key.
/// Bind the operator-selected subscription's SAIP key owner while the card is offline.
pub(crate) fn bind(
    db: &Path,
    digits: &str,
    source: &str,
    purpose: &str,
    target: &str,
) -> std::result::Result<(), Error> {
    let iccid = parse_iccid(digits)?;
    let source = parse_hex_octets(source)?;
    let target = parse_hex_octets(target)?;
    let mut host = Host::open(db, None)?;
    let profile = super::csim::installed_csim(&host, &iccid, &source)?;
    let target_prefix: &[u8] = match purpose {
        "ehrpd" => vesta_profile::IMSI_USIM_PREFIX,
        "ims" => vesta_profile::ISIM_PREFIX,
        _ => return Err("expected ehrpd or ims".into()),
    };
    if !target.starts_with(target_prefix)
        || !profile
            .image
            .adf(&target)
            .is_some_and(|d| d.is_provisioned())
    {
        return Err("expected an installed IMSI-based USIM for eHRPD or ISIM for IMS".into());
    }
    let (apps, _) = applications(&profile.image).map_err(|_| "invalid AKA parameters")?;
    let app = apps
        .get(target.as_slice())
        .ok_or("target application has no AKA parameters")?;
    if purpose == "ehrpd" && !matches!(app.config.algorithm, Algorithm::Milenage(_)) {
        return Err("eHRPD requires a MILENAGE subscription".into());
    }
    if matches!(&app.config.algorithm, Algorithm::Tuak(t) if t.key.len() != 16) {
        return Err("the CSIM service root requires a 128-bit network key".into());
    }
    // A CSIM that uses this root for 3G Access must keep its RKp independent
    // of both IMS_Kp and eHRPD_Kp. All other SAIP aliases follow their key owner.
    if apps.iter().any(|(aid, other)| {
        aid.starts_with(&[0xa0, 0, 0, 3, 0x43, 0x10, 2]) && other.key_owner == app.key_owner
    }) {
        return Err("the service subscription shares its 3G Access key with a CSIM".into());
    }
    let owner = app.key_owner.to_vec();
    let tx = host.db.transaction()?;
    tx.execute(
        "INSERT INTO csim_aka_binding(iccid,aid,purpose,owner_aid) VALUES(?,?,?,?)
         ON CONFLICT(iccid,aid,purpose) DO NOTHING",
        params![iccid, source, purpose, owner],
    )?;
    let stored: Vec<u8> = tx.query_row(
        "SELECT owner_aid FROM csim_aka_binding WHERE iccid=? AND aid=? AND purpose=?",
        params![iccid, source, purpose],
        |r| r.get(0),
    )?;
    if stored != owner {
        return Err("the CSIM service already has a different subscription".into());
    }
    tx.commit()?;
    Ok(())
}

pub(crate) fn store_ehrpd(
    db: &Connection,
    iccid: &[u8; 10],
    aid: &[u8],
    key: Option<&[u8; 16]>,
    operator: Option<&[u8; 17]>,
) -> rusqlite::Result<()> {
    crate::storage::schema::execute_one(
        db,
        "INSERT INTO csim_ehrpd(iccid,aid,root_key,operator) VALUES(?,?,?,?)
         ON CONFLICT(iccid,aid) DO UPDATE SET
           root_key=coalesce(excluded.root_key,csim_ehrpd.root_key),
           operator=coalesce(excluded.operator,csim_ehrpd.operator)",
        params![iccid, aid, key, operator],
    )?;
    Ok(())
}

pub(crate) fn operator(
    db: &Connection,
    profile: &CardProfile,
    aid: &[u8],
) -> Result<Option<Zeroizing<[u8; 17]>>> {
    let iccid = profile.wire_iccid();
    let stored = db
        .query_row(
            "SELECT operator FROM csim_ehrpd WHERE iccid=? AND aid=? AND operator IS NOT NULL",
            params![iccid, aid],
            |r| r.get::<_, [u8; 17]>(0).map(Zeroizing::new),
        )
        .optional()
        .map_err(|_| STORE)?;
    if stored.is_some() {
        return Ok(stored);
    }
    let owner: Option<Vec<u8>> = db
        .query_row(
            "SELECT owner_aid FROM csim_aka_binding WHERE iccid=? AND aid=? AND purpose='ehrpd'",
            params![iccid, aid],
            |r| r.get(0),
        )
        .optional()
        .map_err(|_| STORE)?;
    let Some(owner) = owner else { return Ok(None) };
    let (apps, _) = applications(&profile.image).map_err(|_| Sw::DATA)?;
    let Some(Algorithm::Milenage(m)) = apps.get(owner.as_slice()).map(|app| &app.config.algorithm)
    else {
        return Err(STORE);
    };
    let mut value = Zeroizing::new([0; 17]);
    value[..16].copy_from_slice(&m.opc);
    value[16] = 0x80;
    Ok(Some(value))
}

/// Apply only committed material. A missing component retains the factory
/// value, and rotating K with a stored OP recomputes OPc for the new key.
pub(super) fn apply(
    db: &Connection,
    iccid: &[u8; 10],
    owner: &[u8],
    algorithm: &mut Algorithm,
) -> Result<()> {
    let material = db.query_row(
        "SELECT coalesce(e.root_key,s.service_key),e.operator FROM csim_aka_binding b
         LEFT JOIN csim_ehrpd e ON b.purpose='ehrpd' AND e.iccid=b.iccid AND e.aid=b.aid
         LEFT JOIN csim_service_key s ON b.purpose='ims' AND s.iccid=b.iccid AND s.aid=b.aid AND s.service=128
         WHERE b.iccid=? AND b.owner_aid=?",
        params![iccid, owner], |r| Ok((r.get::<_, Option<[u8; 16]>>(0)?.map(Zeroizing::new),
                                     r.get::<_, Option<[u8; 17]>>(1)?.map(Zeroizing::new))),
    ).optional().map_err(|_| STORE)?;
    if let Some((key, operator)) = material {
        if let Some(key) = key {
            algorithm.set_key(&key)?;
        }
        if let Some(operator) = operator {
            let Algorithm::Milenage(m) = algorithm else {
                return Err(STORE);
            };
            m.set_operator(&operator)?;
        }
    }
    Ok(())
}
