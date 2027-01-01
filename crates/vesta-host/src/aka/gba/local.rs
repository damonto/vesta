//! GBA-based local key establishment (TS 33.110 §4.5.2 and Annexes A–B).
use crate::storage::access::credentials as credential_records;
pub(crate) mod connection;
pub(crate) mod master;
mod payload;

use super::{derive_key, hmac, naf_record_index, Files};
use crate::der::{end, next, single, wrap, Result};
use crate::storage::schema::execute_one;
use crate::storage::{fields, OptionalRecord, Store};
use vesta_card::{CardProfile, Sw};
use zeroize::Zeroizing;

const MISSING: Sw = Sw(0x6a88);

pub(crate) fn init(db: &Store) -> crate::storage::Result<()> {
    if !db.query_row(credential_records::HAS_GBA_LOCAL_POLICY, [], |row| {
        row.get::<_, bool>(0)
    })? {
        execute_one(db, credential_records::INSERT_GBA_LOCAL_POLICY, [])?;
    }
    Ok(())
}

/// Optional pre-issuance authorization rules. An empty component matches any ID.
#[derive(Clone, Debug)]
pub struct Rule {
    terminal: Vec<u8>,
    terminal_app: Vec<u8>,
    card_app: Vec<u8>,
}

impl Rule {
    /// Parse three hexadecimal identifiers. A dash matches any identifier.
    pub fn parse(
        terminal: &str,
        terminal_app: &str,
        card_app: &str,
    ) -> std::result::Result<Self, crate::Error> {
        fn component(value: &str, maximum: usize) -> std::result::Result<Vec<u8>, crate::Error> {
            if value == "-" {
                return Ok(Vec::new());
            }
            let bytes = crate::input::parse_hex_octets(value)?;
            if !(1..=maximum).contains(&bytes.len()) {
                return Err(
                    format!("GBA local key rule expects 1..{maximum} octets or '-'").into(),
                );
            }
            Ok(bytes)
        }
        Ok(Self {
            terminal: component(terminal, 10)?,
            terminal_app: component(terminal_app, 32)?,
            card_app: component(card_app, 16)?,
        })
    }
}

pub(crate) fn personalise(
    db: &Store,
    slots: Option<std::num::NonZeroU8>,
    rules: &[Rule],
) -> crate::storage::Result<()> {
    if let Some(slots) = slots {
        execute_one(
            db,
            credential_records::SET_GBA_LOCAL_POLICY_SLOTS,
            [slots.get()],
        )?;
    }
    for rule in rules {
        let fields = fields![rule.terminal, rule.terminal_app, rule.card_app];
        let exists: bool = db.query_row(credential_records::HAS_GBA_LOCAL_RULE, fields, |row| {
            row.get(0)
        })?;
        if !exists {
            execute_one(db, credential_records::INSERT_GBA_LOCAL_RULE, fields)?;
        }
    }
    Ok(())
}

struct Identifier<'a> {
    encoded: &'a [u8],
    naf: &'a [u8],
    terminal: &'a [u8],
    terminal_app: &'a [u8],
    card_app: &'a [u8],
    rand: &'a [u8],
}

impl<'a> Identifier<'a> {
    fn parse(fields: &'a [u8]) -> Result<Self> {
        Self::body(single(fields, 0xa0)?)
    }

    fn body(mut id: &'a [u8]) -> Result<Self> {
        let encoded = id;
        let naf = next(&mut id, 0x83)?.value;
        let terminal = next(&mut id, 0x84)?.value;
        let terminal_app = next(&mut id, 0x85)?.value;
        let card_app = next(&mut id, 0x86)?.value;
        let rand = next(&mut id, 0x87)?.value;
        end(id)?;
        if !(6..=260).contains(&naf.len())
            || !(1..=10).contains(&terminal.len())
            || !(1..=32).contains(&terminal_app.len())
            || !(1..=16).contains(&card_app.len())
            || !(1..=16).contains(&rand.len())
        {
            return Err(Sw::DATA);
        }
        Ok(Self {
            encoded,
            naf,
            terminal,
            terminal_app,
            card_app,
            rand,
        })
    }
}

fn records<'a>(
    profile: &'a CardProfile,
    aid: &[u8],
    fid: u16,
) -> Result<std::slice::ChunksExact<'a, u8>> {
    let tree = profile.image.file_tree();
    let path = &tree.adf(aid).ok_or(MISSING)?.path;
    let file = tree.entry(path, fid).ok_or(MISSING)?;
    let [kind, _, hi, lo] = file.descriptor.as_slice() else {
        return Err(MISSING);
    };
    let width = usize::from(u16::from_be_bytes([*hi, *lo]));
    if kind & 0x3f != 2
        || width == 0
        || tree.file_in_terminated_subtree(path, file)
        || file.is_terminated()
        || matches!(file.life_cycle, 4 | 6)
    {
        return Err(MISSING);
    }
    let data = tree.content(path, fid).ok_or(MISSING)?;
    let records = data.chunks_exact(width);
    if !records.remainder().is_empty() {
        return Err(MISSING);
    }
    Ok(records)
}

struct NafKey {
    record: usize,
    btid: Vec<u8>,
    key: Zeroizing<[u8; 32]>,
}

fn parent_key(db: &Store, profile: &CardProfile, aid: &[u8], naf: &[u8]) -> Result<NafKey> {
    let iccid = profile.wire_iccid();
    let (record, btid, parent_key) = db
        .query_row(
            credential_records::READ_GBA_NAF,
            fields![iccid, aid, naf],
            |r| {
                Ok((
                    r.get::<_, usize>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    Zeroizing::new(r.get::<_, [u8; 32]>(2)?),
                ))
            },
        )
        .optional()
        .map_err(|e| db.card_error(e))?
        .ok_or(MISSING)?;
    // An administrator can replace EF.GBANL records independently of the private keys.
    let files = Files::selected(profile, aid)?;
    let mut entry = records(profile, aid, files.list)?
        .nth(naf_record_index(db, record)?)
        .ok_or(MISSING)?;
    if !next(&mut entry, 0x80).is_ok_and(|f| f.value == naf)
        || !next(&mut entry, 0x81).is_ok_and(|f| f.value == btid)
        || !entry.iter().all(|b| *b == 0xff)
    {
        return Err(MISSING);
    }
    Ok(NafKey {
        record,
        btid,
        key: parent_key,
    })
}

fn authorize(db: &Store, profile: &CardProfile, aid: &[u8], id: &Identifier<'_>) -> Result<()> {
    // The last five octets of NAF_ID are the Ua security protocol identifier.
    let host = &id.naf[..id.naf.len() - 5];
    if !records(profile, aid, 0x6fdd)?.any(|mut record| {
        next(&mut record, 0x80).is_ok_and(|f| f.value.eq_ignore_ascii_case(host))
            && record.iter().all(|b| *b == 0xff)
    }) {
        return Err(Sw::CONDITIONS);
    }
    let allowed: bool = db
        .query_row(
            credential_records::AUTHORIZE_GBA_LOCAL_RULE,
            fields![id.terminal, id.terminal_app, id.card_app],
            |r| r.get(0),
        )
        .map_err(|e| db.card_error(e))?;
    if !allowed {
        return Err(Sw::CONDITIONS);
    }
    Ok(())
}

fn establish(
    db: &Store,
    profile: &CardProfile,
    aid: &[u8],
    id: &Identifier<'_>,
    limit: &[u8; 16],
    request_mac: &[u8; 16],
) -> Result<Vec<u8>> {
    let iccid = profile.wire_iccid();
    let parent = parent_key(db, profile, aid, id.naf)?;
    authorize(db, profile, aid, id)?;
    let fields: [&[u8]; 6] = [
        id.terminal,
        &iccid,
        id.terminal_app,
        id.card_app,
        id.rand,
        limit,
    ];
    let key = derive_key(&parent.key, &parent.btid, &fields)?;
    let mut input = id.naf.to_vec();
    for field in fields {
        input.extend_from_slice(field);
    }
    let computed = hmac(&key, &input)?;
    if !crate::crypto::equal(&computed[..16], request_mac) {
        return Err(Sw(0x9862));
    }
    let confirmation = hmac(&key, b"verification successful")?;
    // TS 31.102 §7.1.1.5: a successful AUTHENTICATE uses this NAF record.
    execute_one(
        db,
        credential_records::SET_GBA_NAF_LAST_USE,
        fields![iccid, aid, parent.record],
    )
    .map_err(|e| db.card_error(e))?;
    // TS 33.110 retains distinct full identifiers for availability queries.
    // TS 102 484 §5.1.4.1 gives each endpoint reference a single active key.
    let previous = master::endpoint_keys(db, &iccid, id.terminal, id.terminal_app, id.card_app)?;
    master::retire(db, &previous)?;
    let applet = profile
        .image
        .applets
        .iter()
        .any(|app| app.aid() == id.card_app);
    match replace_local_key(db, &iccid, aid, id.encoded, &key, limit)? {
        Some(parent) if applet => {
            execute_one(
                db,
                credential_records::INSERT_GBA_APPLET_KEY,
                fields![parent, id.card_app],
            )
            .map_err(|e| db.card_error(e))?;
        }
        _ => (),
    };
    Ok(wrap(0x82, &confirmation[..16]))
}

/// Replacement and LRU eviction belong to the same APDU transaction.
fn replace_local_key(
    db: &Store,
    iccid: &[u8; 10],
    aid: &[u8],
    identifier: &[u8],
    key: &[u8],
    limit: &[u8; 16],
) -> Result<Option<i64>> {
    let fields = fields![iccid, aid, identifier];
    let previous: Option<i64> = db
        .query_row(credential_records::GBA_LOCAL_KEY_LAST_USE, fields, |row| {
            row.get(0)
        })
        .optional()
        .map_err(|e| db.card_error(e))?;
    if let Some(previous) = previous {
        execute_one(
            db,
            credential_records::REMOVE_GBA_LOCAL_KEY_BY_LAST_USE,
            [previous],
        )
        .map_err(|e| db.card_error(e))?;
    }
    // TS 102 484 §5.1.4.5: a key with no remaining Master SAs cannot be used.
    if limit[2..4] == [0, 0] {
        return Ok(None);
    }
    let parent = db
        .query_one(
            credential_records::INSERT_GBA_LOCAL_KEY,
            fields![iccid, aid, identifier, key, limit],
            |row| row.get(0),
        )
        .map_err(|e| db.card_error(e))?;
    let excess: usize = db
        .query_row(
            credential_records::EXCESS_LOCAL_KEYS,
            fields![iccid, aid],
            |row| row.get(0),
        )
        .map_err(|e| db.card_error(e))?;
    if excess > 0 {
        let removed = db
            .execute(
                credential_records::EVICT_OLDEST_LOCAL_KEYS,
                fields![iccid, aid, excess],
            )
            .map_err(|e| db.card_error(e))?;
        if removed != excess {
            return Err(db.card_error(format!(
                "expected to evict {excess} GBA local keys, removed {removed}"
            )));
        }
    }
    Ok(Some(parent))
}

pub(crate) fn authenticate(
    db: &Store,
    profile: &CardProfile,
    aid: &[u8],
    request: &[u8],
) -> Result<Vec<u8>> {
    let mut fields = single(request, 0x73)?;
    let mode = next(&mut fields, 0x80)?.value;
    let mut response = wrap(0x80, &[0xdb]);
    match mode {
        [1] => {
            let limit = next(&mut fields, 0x81)?
                .value
                .try_into()
                .map_err(|_| Sw::DATA)?;
            let mac = next(&mut fields, 0x82)?
                .value
                .try_into()
                .map_err(|_| Sw::DATA)?;
            let id = Identifier::parse(fields)?;
            response.extend(establish(db, profile, aid, &id, limit, mac)?);
        }
        [2] => {
            // TS 31.102 table 6 and TS 31.103 table 5 require a Key Identifier.
            let id = Identifier::parse(fields)?;
            let available: bool = db
                .query_row(
                    credential_records::HAS_GBA_LOCAL_KEY,
                    fields![profile.wire_iccid(), aid, id.encoded],
                    |r| r.get(0),
                )
                .map_err(|e| db.card_error(e))?;
            if !available {
                return Err(MISSING);
            }
        }
        _ => return Err(Sw::DATA),
    }
    Ok(wrap(0x73, &response))
}
