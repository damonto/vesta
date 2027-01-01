//! TS 102 484 §§5.1.4, 7.2 and 7.5. Master associations survive card resets.
//! The parent row and MSA_ID suffice to reconstruct MS without storing a second secret.
use super::{hmac, Identifier};
use crate::der::{end, next, single, take, wrap, Result};
use crate::storage::access::credentials as credential_records;
use crate::storage::schema::execute_one;
use crate::storage::{fields, OptionalRecord, Store};
use vesta_card::{CardProfile, Sw};
use zeroize::Zeroizing;

const DECLINED: Sw = Sw(0x6400);
const EXPIRED: Sw = Sw(0x9863);

pub(crate) fn manage(
    db: &Store,
    profile: &CardProfile,
    aid: &[u8],
    procedure: u8,
    request: &[u8],
) -> Result<Vec<u8>> {
    let fields = single(request, 0x73)?;
    match procedure {
        1 => establish(db, profile, aid, fields),
        4 => terminate(db, &profile.wire_iccid(), aid, fields),
        _ => Err(Sw::PARAM),
    }
}

pub(crate) fn endpoints(db: &Store, profile: &vesta_card::CardProfile) -> Result<Vec<Vec<u8>>> {
    let stmt = db.request(credential_records::READ_GBA_LOCAL_KEY);
    let rows = stmt
        .query([profile.wire_iccid()])
        .map_err(|e| db.card_error(e))?;
    let mut aids = std::collections::BTreeSet::new();
    for row in rows {
        let id = row.get::<_, Vec<u8>>(0).map_err(|e| db.card_error(e))?;
        let aid = Identifier::body(&id)
            .map_err(|_| db.card_error("invalid stored GBA identifier"))?
            .card_app;
        if profile
            .image
            .adf(aid)
            .is_some_and(|adf| adf.is_provisioned())
            || row
                .get::<_, Option<Vec<u8>>>(1)
                .map_err(|e| db.card_error(e))?
                .as_deref()
                == Some(aid)
                && profile
                    .image
                    .applets
                    .iter()
                    .any(|app| app.aid() == aid && app.menu_selectable())
        {
            aids.insert(aid.to_vec());
        }
    }
    Ok(aids.into_iter().collect())
}

/// Application DELETE invalidates keys for that instance, including retired
/// identifiers. A replacement with the same AID must establish its own key.
pub(crate) fn remove_endpoints(
    db: &Store,
    iccid: &[u8; 10],
    removed: &[Vec<u8>],
) -> crate::storage::Result<()> {
    if removed.is_empty() {
        return Ok(());
    }
    let delete = db.request(credential_records::REMOVE_GBA_LOCAL_KEY);
    for aid in removed {
        delete.execute(fields![iccid, aid])?;
    }
    Ok(())
}

pub(super) fn endpoint_keys(
    db: &Store,
    iccid: &[u8; 10],
    terminal: &[u8],
    terminal_app: &[u8],
    aid: &[u8],
) -> Result<Vec<i64>> {
    let stmt = db.request(credential_records::READ_GBA_LOCAL_KEY_BY_ICCID_PARENT_LAST_USE);
    let rows = stmt.query([iccid]).map_err(|e| db.card_error(e))?;
    let mut result = Vec::new();
    for row in rows {
        let identifier: Vec<u8> = row.get(1).map_err(|e| db.card_error(e))?;
        let id = Identifier::body(&identifier)
            .map_err(|_| db.card_error("invalid stored GBA identifier"))?;
        if (id.card_app, id.terminal, id.terminal_app) == (aid, terminal, terminal_app) {
            result.push(row.get(0).map_err(|e| db.card_error(e))?);
        }
    }
    Ok(result)
}

/// Older GBA identifiers remain queryable under TS 33.110. They can no longer
/// open or authenticate an SA, including after the replacement itself expires.
pub(super) fn retire(db: &Store, parents: &[i64]) -> Result<()> {
    for parent in parents {
        execute_one(
            db,
            credential_records::INSERT_GBA_RETIRED_ENDPOINT_KEY,
            [parent],
        )
        .map_err(|e| db.card_error(e))?;
        db.execute(credential_records::REMOVE_GBA_MASTER_SA_BY_PARENT, [parent])
            .map_err(|e| db.card_error(e))?;
    }
    Ok(())
}

fn establish(db: &Store, profile: &CardProfile, aid: &[u8], mut fields: &[u8]) -> Result<Vec<u8>> {
    let iccid = &profile.wire_iccid();
    let mechanisms = next(&mut fields, 0x87)?.value;
    let terminal = next(&mut fields, 0x83)?.value;
    let terminal_app = next(&mut fields, 0x84)?.value;
    let card = next(&mut fields, 0x85)?.value;
    let card_app = next(&mut fields, 0x86)?.value;
    end(fields)?;
    if mechanisms.is_empty() || terminal.is_empty() || terminal_app.is_empty() {
        return Err(Sw::DATA);
    }
    if mechanisms[0] & 1 == 0 || card != iccid || card_app != aid {
        return Err(DECLINED);
    }
    let parents = endpoint_keys(db, iccid, terminal, terminal_app, aid)?;
    let (&parent, older) = parents.split_first().ok_or(DECLINED)?;
    if profile.image.applets.iter().any(|app| app.aid() == aid)
        && !db
            .query_row(
                credential_records::HAS_GBA_APPLET_KEY,
                fields![parent, aid],
                |r| r.get::<_, bool>(0),
            )
            .map_err(|e| db.card_error(e))?
    {
        return Err(DECLINED);
    }
    // Databases predating this feature can contain several copies of the reference.
    retire(db, older)?;
    let mut limit: [u8; 16] = db
        .query_row(
            credential_records::GBA_LOCAL_KEY_COUNTER_LIMIT,
            [parent],
            |row| row.get(0),
        )
        .map_err(|e| db.card_error(e))?;
    let remaining = u16::from_be_bytes([limit[2], limit[3]]).saturating_sub(1);
    if remaining == 0 {
        // §5.1.4.5: reaching the limit expires the key and all of its SAs.
        execute_one(
            db,
            credential_records::REMOVE_GBA_LOCAL_KEY_BY_LAST_USE,
            [parent],
        )
        .map_err(|e| db.card_error(e))?;
        return Err(EXPIRED);
    }
    limit[2..4].copy_from_slice(&remaining.to_be_bytes());
    let connections = u32::from_be_bytes(limit[4..8].try_into().map_err(|e| db.card_error(e))?);
    if connections == 0 {
        return Err(EXPIRED);
    }
    let mut id = [0u8; 16];
    crate::identity::crypto(getrandom::fill(&mut id))?;
    execute_one(
        db,
        credential_records::INSERT_GBA_MASTER_SA,
        fields![id, parent, aid, connections],
    )
    .map_err(|e| db.card_error(e))?;
    execute_one(
        db,
        credential_records::SET_GBA_LOCAL_KEY_COUNTER_LIMIT,
        fields![limit, parent],
    )
    .map_err(|e| db.card_error(e))?;
    Ok(wrap(0x73, &[wrap(0x87, &[0x81]), wrap(0x88, &id)].concat()))
}

fn terminate(db: &Store, iccid: &[u8; 10], aid: &[u8], mut fields: &[u8]) -> Result<Vec<u8>> {
    let first = take(&mut fields)?;
    if first.tag != 0x88 || first.value.len() != 32 {
        return Err(Sw::DATA);
    }
    end(fields)?;
    let (id, mac) = first.value.split_at(16);
    let key = db
        .query_row(
            credential_records::GBA_MASTER_SA_KEY,
            fields![iccid, aid, id],
            |r| r.get::<_, [u8; 32]>(0).map(Zeroizing::new),
        )
        .optional()
        .map_err(|e| db.card_error(e))?;
    if let Some(key) = key {
        let master = hmac(key.as_slice(), id)?;
        if !crate::crypto::equal(&hmac(&master, id)?[..16], mac) {
            return Err(Sw(0x9862));
        }
        execute_one(db, credential_records::REMOVE_GBA_MASTER_SA, [id])
            .map_err(|e| db.card_error(e))?;
    }
    Ok(Vec::new())
}
