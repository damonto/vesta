//! Factory assignment of CSIM-provisioned IMS and eHRPD credentials to a network application.
use super::{applications, Algorithm};
use crate::der::Result;
use crate::storage::access::credentials as credential_records;
use crate::storage::{fields, OptionalRecord, Store};
#[cfg(any(test, feature = "cli-support"))]
use crate::{
    input::{parse_hex_octets, parse_iccid},
    runtime::Host,
    Error,
};
#[cfg(any(test, feature = "cli-support"))]
use std::path::Path;
use vesta_card::{CardProfile, Sw};
use zeroize::Zeroizing;

/// A dual-mode Profile does not by itself identify the consumer of a service key.
/// Bind the operator-selected subscription's SAIP key owner while the card is offline.
#[cfg(any(test, feature = "cli-support"))]
pub fn bind(
    db: &Path,
    digits: &str,
    source: &str,
    purpose: &str,
    target: &str,
) -> std::result::Result<(), Error> {
    let iccid = parse_iccid(digits)?;
    let source = parse_hex_octets(source)?;
    let target = parse_hex_octets(target)?;
    let host = Host::open(db, None)?;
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
        credential_records::SAVE_CSIM_AKA_BINDING,
        fields![iccid, source, purpose, owner],
    )?;
    let stored: Vec<u8> = tx.query_row(
        credential_records::CSIM_AKA_BINDING_OWNER_AID,
        fields![iccid, source, purpose],
        |r| r.get(0),
    )?;
    if stored != owner {
        return Err("the CSIM service already has a different subscription".into());
    }
    tx.commit()?;
    Ok(())
}

pub(crate) fn store_ehrpd(
    db: &Store,
    iccid: &[u8; 10],
    aid: &[u8],
    key: Option<&[u8; 16]>,
    operator: Option<&[u8; 17]>,
) -> crate::storage::Result<()> {
    crate::storage::schema::execute_one(
        db,
        credential_records::SAVE_CSIM_EHRPD,
        fields![iccid, aid, key, operator],
    )?;
    Ok(())
}

pub(crate) fn operator(
    db: &Store,
    profile: &CardProfile,
    aid: &[u8],
) -> Result<Option<Zeroizing<[u8; 17]>>> {
    let iccid = profile.wire_iccid();
    let stored = db
        .query_row(
            credential_records::CSIM_EHRPD_OPERATOR,
            fields![iccid, aid],
            |r| r.get::<_, [u8; 17]>(0).map(Zeroizing::new),
        )
        .optional()
        .map_err(|e| db.card_error(e))?;
    if stored.is_some() {
        return Ok(stored);
    }
    let owner: Option<Vec<u8>> = db
        .query_row(
            credential_records::CSIM_AKA_BINDING_OWNER_AID_BY_PURPOSE_ICCID_AID,
            fields![iccid, aid],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| db.card_error(e))?;
    let Some(owner) = owner else { return Ok(None) };
    let (apps, _) = applications(&profile.image).map_err(|_| Sw::DATA)?;
    let Some(Algorithm::Milenage(m)) = apps.get(owner.as_slice()).map(|app| &app.config.algorithm)
    else {
        return Err(db.card_error("stored eHRPD binding has no MILENAGE subscription"));
    };
    let mut value = Zeroizing::new([0; 17]);
    value[..16].copy_from_slice(&m.opc);
    value[16] = 0x80;
    Ok(Some(value))
}

/// Apply only committed material. A missing component retains the factory
/// value, and rotating K with a stored OP recomputes OPc for the new key.
pub(super) fn apply(
    db: &Store,
    iccid: &[u8; 10],
    owner: &[u8],
    algorithm: &mut Algorithm,
) -> Result<()> {
    let material = db
        .query_row(
            credential_records::READ_CSIM_AKA_BINDING,
            fields![iccid, owner],
            |r| {
                Ok((
                    r.get::<_, Option<[u8; 16]>>(0)?.map(Zeroizing::new),
                    r.get::<_, Option<[u8; 17]>>(1)?.map(Zeroizing::new),
                ))
            },
        )
        .optional()
        .map_err(|e| db.card_error(e))?;
    if let Some((key, operator)) = material {
        if let Some(key) = key {
            algorithm.set_key(&key).map_err(|_| {
                db.card_error("stored CSIM key is incompatible with its subscription")
            })?;
        }
        if let Some(operator) = operator {
            let Algorithm::Milenage(m) = algorithm else {
                return Err(db.card_error("stored CSIM operator requires a MILENAGE subscription"));
            };
            m.set_operator(&operator)
                .map_err(|_| db.card_error("invalid stored CSIM operator parameters"))?;
        }
    }
    Ok(())
}
