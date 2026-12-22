//! Offline personalization and recovery of card and Profile ARA policies.
use super::{der, schema::expect_one, Error};
use crate::cli::parse_iccid;
use crate::host::Host;
use rusqlite::{params, Connection, OptionalExtension};
use std::{io::Read, path::Path};
use vesta_profile::ara::{validate_records, CardPolicy, RuleSet};

pub const KEY_SCHEMA: &str = "CREATE TABLE ara_keys(
    iccid BLOB PRIMARY KEY REFERENCES profiles(iccid) ON DELETE CASCADE,
    keyset BLOB NOT NULL CHECK(length(keyset) IN (48,72,96))
    ) WITHOUT ROWID;";

pub fn init(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE TABLE card_ara_policy(
        slot INTEGER PRIMARY KEY CHECK(slot=1),
        records BLOB NOT NULL CHECK(length(records)<=65535),
        refresh BLOB NOT NULL CHECK(length(refresh)=8)
    ) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS ara_policy(
        iccid BLOB PRIMARY KEY REFERENCES profiles(iccid) ON DELETE CASCADE,
        records BLOB NOT NULL, refresh BLOB NOT NULL CHECK(length(refresh)=8)
    ) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS ara_absent_masters(
        iccid BLOB PRIMARY KEY REFERENCES ara_policy(iccid) ON DELETE CASCADE
    ) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS ara_clients(
        iccid BLOB NOT NULL REFERENCES ara_policy(iccid) ON DELETE CASCADE,
        aid BLOB NOT NULL CHECK(length(aid) BETWEEN 5 AND 16),
        records BLOB NOT NULL CHECK(length(records)<=65535),
        registered INTEGER NOT NULL DEFAULT 0 CHECK(registered IN (0,1)),
        PRIMARY KEY(iccid,aid)
    ) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS ara_client_registry(
        iccid BLOB NOT NULL, aid BLOB NOT NULL,
        domain BLOB CHECK(length(domain) BETWEEN 5 AND 16),
        locked INTEGER NOT NULL CHECK(locked IN (0,1)),
        PRIMARY KEY(iccid,aid),
        FOREIGN KEY(iccid,aid) REFERENCES ara_clients(iccid,aid) ON DELETE CASCADE
    ) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS ara_client_keys(
        iccid BLOB NOT NULL, aid BLOB NOT NULL,
        keyset BLOB NOT NULL CHECK(length(keyset) IN (48,72,96)),
        PRIMARY KEY(iccid,aid),
        FOREIGN KEY(iccid,aid) REFERENCES ara_clients(iccid,aid) ON DELETE CASCADE
    ) WITHOUT ROWID",
    )
}

pub fn load_registry(
    db: &Connection,
    iccid: &[u8; 10],
    rules: Option<&RuleSet>,
    image: &vesta_profile::InstalledProfile,
) -> Result<vesta_card::AraClientRegistry, Error> {
    let mut registry = vesta_card::AraClientRegistry::default();
    let mut query =
        db.prepare("SELECT aid,domain,locked FROM ara_client_registry WHERE iccid=?")?;
    let mut rows = query.query([iccid])?;
    while let Some(row) = rows.next()? {
        let aid: Vec<u8> = row.get(0)?;
        let owner: Option<Vec<u8>> = row.get(1)?;
        if !rules.is_some_and(|r| r.has_client(&aid))
            || owner
                .as_ref()
                .is_some_and(|aid| !image.security_domains().any(|sd| sd.aid == aid))
        {
            return Err("invalid stored ARA-C registry association".into());
        }
        registry.restore(aid, owner, row.get(2)?);
    }
    Ok(registry)
}

pub fn save_registry(
    db: &Connection,
    iccid: &[u8; 10],
    registry: &vesta_card::AraClientRegistry,
    policy: Option<&RuleSet>,
) -> rusqlite::Result<()> {
    let mut changes = registry.changed_entries().peekable();
    if changes.peek().is_some() {
        if let Some(rules) = policy.filter(|rules| rules.has_master()) {
            expect_one(db.execute(
                "UPDATE ara_policy SET refresh=? WHERE iccid=?",
                params![rules.refresh, iccid],
            )?)?;
        }
    }
    for (aid, locked) in changes {
        let owner = registry.owner(aid);
        if locked || owner.is_some() {
            expect_one(db.execute(
                "INSERT INTO ara_client_registry(iccid,aid,domain,locked) VALUES(?,?,?,?)
                 ON CONFLICT(iccid,aid) DO UPDATE SET domain=excluded.domain,locked=excluded.locked",
                params![iccid, aid, owner, locked],
            )?)?;
        } else {
            // Several changes in one APDU may leave the default association
            // absent already. An ignored deletion must still leave it absent.
            let changed = db.execute(
                "DELETE FROM ara_client_registry WHERE iccid=? AND aid=?",
                params![iccid, aid],
            )?;
            if changed == 0
                && db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM ara_client_registry WHERE iccid=? AND aid=?)",
                    params![iccid, aid],
                    |row| row.get::<_, bool>(0),
                )?
            {
                return Err(rusqlite::Error::StatementChangedRows(0));
            }
        }
    }
    Ok(())
}

pub fn load(db: &Connection, iccid: &[u8; 10]) -> Result<Option<RuleSet>, Error> {
    let policy: Option<(Vec<u8>, [u8; 8])> = db
        .query_row(
            "SELECT records,refresh FROM ara_policy WHERE iccid=?",
            [iccid.as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    policy
        .map(|(records, refresh)| {
            let mut rules = aggregate(db, iccid, &records, refresh)
                .map_err(|e| format!("invalid stored ARA policy: {e:?}"))?;
            let absent: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM ara_absent_masters WHERE iccid=?)",
                [iccid],
                |row| row.get(0),
            )?;
            if absent {
                if !records.is_empty() || rules.client_aids().next().is_some() {
                    return Err("removed ARA-M still owns rules or registrations".into());
                }
                rules.remove_master();
            }
            Ok(rules)
        })
        .transpose()
}

// Read a bounded set of client policies for this Profile in stable AID order.
fn aggregate(
    db: &Connection,
    id: &[u8; 10],
    master: &[u8],
    refresh: [u8; 8],
) -> CardResult<RuleSet> {
    let storage = |_| Sw(0x6581);
    let mut query = db
        .prepare("SELECT aid,records,registered FROM ara_clients WHERE iccid=? ORDER BY aid")
        .map_err(storage)?;
    let mut rows = query.query([id]).map_err(storage)?;
    let mut clients = Vec::<(Vec<u8>, Vec<u8>, bool)>::new();
    let mut length = master.len();
    while let Some(row) = rows.next().map_err(storage)? {
        let records: Vec<u8> = row.get(1).map_err(storage)?;
        length += records.len();
        if length > 65535 || clients.len() >= 255 {
            return Err(Sw(0x6a84));
        }
        clients.push((
            row.get(0).map_err(storage)?,
            records,
            row.get(2).map_err(storage)?,
        ));
    }
    RuleSet::with_clients(
        master,
        refresh,
        clients
            .iter()
            .map(|(aid, records, registered)| (aid.as_slice(), records.as_slice(), *registered)),
    )
    .map_err(policy_error)
}

fn policy_error(error: vesta_profile::Error) -> Sw {
    match error {
        vesta_profile::Error::Conflict => Sw(0x6a89),
        vesta_profile::Error::Limit => Sw(0x6a84),
        _ => Sw::DATA,
    }
}

pub(super) fn refresh_tag(
    previous: Option<[u8; 8]>,
) -> Result<[u8; 8], openssl::error::ErrorStack> {
    loop {
        let mut next = [0; 8];
        openssl::rand::rand_bytes(&mut next)?;
        if Some(next) != previous {
            return Ok(next);
        }
    }
}

pub(super) fn insert_policy(
    db: &Connection,
    id: &[u8; 10],
    policy: &RuleSet,
) -> rusqlite::Result<()> {
    expect_one(db.execute(
        "INSERT INTO ara_policy(iccid,records,refresh) VALUES(?,?,?)",
        params![id, policy.master(), policy.refresh],
    )?)
}

/// GP deletion and the native registry journal are committed by the same APDU transaction.
pub fn remove_master(db: &Connection, id: &[u8; 10]) -> rusqlite::Result<()> {
    expect_one(db.execute(
        "UPDATE ara_policy SET records=x'',refresh=zeroblob(8) WHERE iccid=?",
        [id],
    )?)?;
    db.execute(
        "UPDATE ara_clients SET registered=0 WHERE iccid=? AND registered=1",
        [id],
    )?;
    db.execute("DELETE FROM ara_keys WHERE iccid=?", [id])?;
    if db.query_row(
        "SELECT EXISTS(SELECT 1 FROM ara_clients WHERE iccid=?1 AND registered=1)
             OR EXISTS(SELECT 1 FROM ara_keys WHERE iccid=?1)",
        [id],
        |row| row.get::<_, bool>(0),
    )? {
        return Err(rusqlite::Error::StatementChangedRows(0));
    }
    expect_one(db.execute("INSERT INTO ara_absent_masters VALUES(?)", [id])?)
}

fn read_policy(input: &Path) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    std::fs::File::open(input)?
        .take(65541)
        .read_to_end(&mut bytes)?;
    let mut data = bytes.as_slice();
    let records = der::next(&mut data, 0xff40)
        .map_err(|_| "expected binary FF40 policy")?
        .value;
    der::end(data).map_err(|_| "trailing data after FF40")?;
    if records.len() > 65535 || bytes.len() > 65540 {
        return Err("ARA-M policy too large".into());
    }
    validate_records(records).map_err(|e| format!("invalid ARA-M policy: {e:?}"))?;
    Ok(records.into())
}

pub(super) fn load_card(db: &Connection) -> Result<Option<CardPolicy>, Error> {
    let policy: Option<(Vec<u8>, [u8; 8])> = db
        .query_row(
            "SELECT records,refresh FROM card_ara_policy WHERE slot=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    policy
        .map(|(records, refresh)| {
            CardPolicy::parse(&records, refresh)
                .map_err(|e| format!("invalid stored card ARA policy: {e:?}").into())
        })
        .transpose()
}

pub(super) fn provision_card(db: &Path, input: Option<&Path>) -> Result<(), Error> {
    let records = input.map(read_policy).transpose()?;
    let mut host = Host::open(db, None)?;
    let old = host.card.card_ara();
    if old.map(CardPolicy::records) == records.as_deref() {
        return Ok(());
    }
    let tx = host.db.transaction()?;
    if let Some(records) = records {
        let refresh = refresh_tag(old.map(|policy| policy.refresh))?;
        expect_one(tx.execute(
            "INSERT INTO card_ara_policy(slot,records,refresh) VALUES(1,?,?)
             ON CONFLICT(slot) DO UPDATE SET records=excluded.records,refresh=excluded.refresh",
            params![records, refresh],
        )?)?;
    } else {
        expect_one(tx.execute("DELETE FROM card_ara_policy WHERE slot=1", [])?)?;
    }
    tx.commit()?;
    Ok(())
}

pub fn provision(db: &Path, digits: &str, input: &Path) -> Result<(), Error> {
    let id = parse_iccid(digits)?;
    let records = read_policy(input)?;
    let mut host = Host::open(db, None)?;
    let profile = host
        .card
        .profiles()
        .iter()
        .find(|profile| profile.wire_iccid() == id)
        .ok_or("unknown ICCID")?;
    let old = profile.details.ara.as_ref();
    if old.is_none_or(|old| !old.has_master() || old.master() != records) {
        let tx = host.db.transaction()?;
        if profile
            .image
            .ara_master_limit(host.card.free_nvm_bytes)
            .is_some_and(|bytes| records.len() > bytes as usize)
        {
            return Err("ARA-M policy exceeds available instance storage".into());
        }
        let refresh = refresh_tag(old.map(|rules| rules.refresh))?;
        aggregate(&tx, &id, &records, refresh)
            .map_err(|e| format!("incompatible ARA policy: {e:?}"))?;
        expect_one(tx.execute("INSERT INTO ara_policy VALUES(?,?,?) ON CONFLICT(iccid) DO UPDATE SET records=excluded.records, refresh=excluded.refresh",
                   params![id.as_slice(),records,refresh.as_slice()])?)?;
        if old.is_some_and(|rules| !rules.has_master()) {
            expect_one(tx.execute("DELETE FROM ara_absent_masters WHERE iccid=?", [id])?)?;
        }
        tx.commit()?;
    }
    Ok(())
}

fn client_aid(aid: &str) -> Result<Vec<u8>, Error> {
    if !(10..=32).contains(&aid.len())
        || !aid.len().is_multiple_of(2)
        || !aid.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("expected a 5 to 16 byte hexadecimal client AID".into());
    }
    Ok((0..aid.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&aid[i..i + 2], 16))
        .collect::<Result<Vec<_>, _>>()?)
}

/// Install an offline-personalized policy provider for the ARA-M's internal interface.
pub fn provision_client(
    db: &Path,
    digits: &str,
    aid: &str,
    input: &Path,
    security_domain: Option<&str>,
) -> Result<(), Error> {
    let aid = client_aid(aid)?;
    let id = parse_iccid(digits)?;
    let records = read_policy(input)?;
    let mut host = Host::open(db, None)?;
    let profile = host
        .card
        .profiles()
        .iter()
        .find(|profile| profile.wire_iccid() == id)
        .ok_or("unknown ICCID")?;
    let master = profile
        .details
        .ara
        .as_ref()
        .filter(|r| r.has_master())
        .ok_or("Profile has no ARA-M")?;
    if host.card.profiles().iter().any(|p| p.isdp_aid == aid)
        || !profile.gp_aid_available(&aid) && !master.has_client(&aid)
    {
        return Err("client AID already identifies another application".into());
    }
    let requested = security_domain.map(client_aid).transpose()?;
    let existing = master.has_client(&aid);
    let mno = profile.image.security_domains().next().map(|sd| sd.aid);
    let current_owner = profile.details.ara_client_registry.owner(&aid).or(mno);
    if let Some(owner) = requested.as_deref() {
        if existing && Some(owner) != current_owner {
            return Err(
                "ARA-C import cannot change an installed application's Security Domain".into(),
            );
        }
        if !existing
            && !profile
                .image
                .security_domains()
                .any(|sd| sd.aid == owner && sd.life_cycle == 15)
        {
            return Err("initial ARA-C association requires a personalized Security Domain".into());
        }
    }
    let explicit_owner = requested
        .as_deref()
        .filter(|owner| !existing && Some(*owner) != mno);
    let tx = host.db.transaction()?;
    tx.execute(
        "INSERT OR IGNORE INTO ara_policy VALUES(?,?,?)",
        params![id, master.master(), master.refresh],
    )?;
    tx.execute("INSERT INTO ara_clients(iccid,aid,records) VALUES(?1,?2,?3)
        ON CONFLICT(iccid,aid) DO UPDATE SET records=excluded.records WHERE records<>excluded.records",
        params![id,aid,records])?;
    let updated = aggregate(&tx, &id, master.master(), master.refresh)
        .map_err(|e| format!("incompatible ARA-C policy: {e:?}"))?;
    if updated.provider_rules(&aid) != Some(records.as_slice()) {
        return Err("failed to persist ARA-C policy".into());
    }
    if let Some(owner) = explicit_owner {
        expect_one(tx.execute(
            "INSERT INTO ara_client_registry(iccid,aid,domain,locked) VALUES(?,?,?,0)",
            params![id, aid, owner],
        )?)?;
    }
    if updated
        .client_storage()
        .saturating_add(explicit_owner.map_or(0, <[u8]>::len))
        .saturating_sub(master.client_storage())
        > host.card.free_nvm_bytes as usize
    {
        return Err("insufficient card NVM for ARA-C policy".into());
    }
    if master.client(&aid).is_some_and(|old| old != records) {
        expect_one(tx.execute(
            "UPDATE ara_policy SET refresh=? WHERE iccid=?",
            params![refresh_tag(Some(master.refresh))?, id],
        )?)?;
    }
    tx.commit()?;
    Ok(())
}

pub fn provision_keys(
    db: &Path,
    digits: &str,
    aid: Option<&str>,
    input: &Path,
) -> Result<(), Error> {
    let id = parse_iccid(digits)?;
    let mut keys = zeroize::Zeroizing::new(Vec::new());
    std::fs::File::open(input)?
        .take(97)
        .read_to_end(&mut keys)?;
    if !matches!(keys.len(), 48 | 72 | 96) {
        return Err("expected 48, 72 or 96 binary bytes (equal-length ENC, MAC, DEK)".into());
    }
    let host = Host::open(db, None)?;
    if let Some(aid) = aid {
        expect_one(host.db.execute(
            "INSERT INTO ara_client_keys VALUES(?,?,?)
             ON CONFLICT(iccid,aid) DO UPDATE SET keyset=excluded.keyset",
            params![id.as_slice(), client_aid(aid)?, keys.as_slice()],
        )?)?;
    } else {
        expect_one(host.db.execute(
            "INSERT INTO ara_keys VALUES(?,?) ON CONFLICT(iccid) DO UPDATE SET keyset=excluded.keyset",
            params![id.as_slice(), keys.as_slice()],
        )?)?;
    }
    Ok(())
}

use crate::der::{end, next, take, wrap, Field};
use std::collections::{BTreeMap, BTreeSet};
use vesta_card::{Result as CardResult, Sw};

struct Rule<'a> {
    target: Field<'a>,
    permissions: BTreeMap<u16, &'a [u8]>,
}

impl<'a> Rule<'a> {
    fn parse(mut data: &'a [u8]) -> CardResult<Self> {
        let target = next(&mut data, 0xe1)?;
        let mut values = next(&mut data, 0xe3)?.value;
        end(data)?;
        let mut permissions = BTreeMap::new();
        while !values.is_empty() {
            let field = take(&mut values)?;
            if permissions.insert(field.tag, field.value).is_some() {
                return Err(Sw::DATA);
            }
        }
        Ok(Self {
            target,
            permissions,
        })
    }

    fn encode(&self) -> Vec<u8> {
        let values: Vec<_> = self
            .permissions
            .iter()
            .flat_map(|(tag, value)| wrap(*tag, value))
            .collect();
        wrap(0xe2, &[self.target.raw, &wrap(0xe3, &values)].concat())
    }
}

// Strip extension objects only in the three containers defined by SEAC §5.1.1.
fn recognized(parent: u16, mut input: &[u8], discarded: &mut bool) -> CardResult<Vec<u8>> {
    let mut output = Vec::new();
    while !input.is_empty() {
        let child = take(&mut input)?;
        match (parent, child.tag) {
            (0xe2, 0xe1 | 0xe3) => output.extend(recognized(child.tag, child.value, discarded)?),
            (0xe1, 0x4f | 0xc0 | 0xc1 | 0xca) | (0xe3, 0xd0 | 0xd1 | 0xdb) => {
                output.extend(child.raw)
            }
            _ => *discarded = true,
        }
    }
    Ok(wrap(parent, &output))
}

fn edited(mut records: &[u8], mut command: &[u8], refresh: [u8; 8]) -> CardResult<(RuleSet, u16)> {
    let field = take(&mut command)?;
    end(command)?;
    let mut rules = Vec::new();
    while !records.is_empty() {
        rules.push(Rule::parse(next(&mut records, 0xe2)?.value)?);
    }
    let mut arg = field.value;
    let cleaned;
    let mut discarded = false;
    match field.tag {
        0xf0 => {
            cleaned = recognized(0xe2, next(&mut arg, 0xe2)?.value, &mut discarded)?;
            end(arg)?;
            RuleSet::parse(&cleaned, refresh).map_err(|_| Sw::DATA)?;
            let new = Rule::parse(next(&mut cleaned.as_slice(), 0xe2)?.value)?;
            if let Some(old) = rules
                .iter_mut()
                .find(|r| r.target.value == new.target.value)
            {
                old.permissions.extend(new.permissions);
            } else {
                rules.push(new);
            }
        }
        0xf1 if arg.is_empty() => rules.clear(),
        0xf1 => {
            let selector = take(&mut arg)?;
            end(arg)?;
            match selector.tag {
                0x4f | 0xc0 | 0xe1 => {
                    let len = rules.len();
                    rules.retain(|r| {
                        if selector.tag == 0xe1 {
                            r.target.value != selector.value
                        } else {
                            !r.target.value.starts_with(selector.raw)
                        }
                    });
                    if rules.len() == len {
                        return Err(Sw::UNKNOWN);
                    }
                }
                0xe2 => {
                    let selector = Rule::parse(selector.value)?;
                    if selector.permissions.is_empty()
                        || !selector
                            .permissions
                            .iter()
                            .all(|(tag, v)| matches!(tag, 0xd0 | 0xd1 | 0xdb) && v.is_empty())
                    {
                        return Err(Sw::DATA);
                    }
                    let rule = rules
                        .iter_mut()
                        .find(|r| r.target.value == selector.target.value)
                        .ok_or(Sw::UNKNOWN)?;
                    rule.permissions
                        .retain(|tag, _| !selector.permissions.contains_key(tag));
                    rules.retain(|r| !r.permissions.is_empty());
                }
                _ => return Err(Sw::DATA),
            }
        }
        0xf2 if arg.is_empty() => (),
        _ => return Err(Sw::DATA),
    }
    let data: Vec<_> = rules.iter().flat_map(Rule::encode).collect();
    let rules = RuleSet::parse(&data, refresh).map_err(|e| match e {
        vesta_profile::Error::Limit => Sw(0x6a84),
        _ => Sw::DATA,
    })?;
    Ok((rules, if discarded { 0x6382 } else { 0x9000 }))
}

#[cfg(test)]
pub fn update(
    db: &Connection,
    id: &[u8; 10],
    current: &RuleSet,
    command: &[u8],
) -> CardResult<(RuleSet, u16)> {
    update_with_limit(db, id, current, command, None)
}

pub fn update_with_limit(
    db: &Connection,
    id: &[u8; 10],
    current: &RuleSet,
    command: &[u8],
    limit: Option<u32>,
) -> CardResult<(RuleSet, u16)> {
    let next_refresh = || crate::identity::crypto(refresh_tag(Some(current.refresh)));
    let (rules, status) = if command.first() == Some(&0xf7) {
        let mut input = command;
        let mut aids = next(&mut input, 0xf7)?.value;
        end(input)?;
        if aids.is_empty() {
            return Err(Sw::DATA);
        }
        let mut requested = BTreeSet::new();
        while !aids.is_empty() {
            let aid = next(&mut aids, 0x4f)?.value;
            if !(5..=16).contains(&aid.len()) {
                return Err(Sw::DATA);
            }
            if current.has_client(aid) && current.client(aid).is_none() {
                requested.insert(aid);
            }
        }
        if requested.is_empty() {
            return Ok((current.clone(), 0x9000));
        }
        let tag = next_refresh()?;
        for aid in requested {
            db.execute(
                "UPDATE ara_clients SET registered=1 WHERE iccid=? AND aid=? AND registered=0",
                params![id, aid],
            )
            .and_then(expect_one)
            .map_err(|_| Sw(0x6581))?;
        }
        // Existing stores were validated together at import. Inconsistency at
        // this point is a storage failure and must roll back any registrations.
        (
            aggregate(db, id, current.master(), tag).map_err(|_| Sw(0x6581))?,
            0x9000,
        )
    } else {
        let refresh = next_refresh()?;
        let (master, status) = edited(current.master(), command, refresh)?;
        if limit.is_some_and(|bytes| master.master().len() > bytes as usize) {
            return Err(Sw(0x6a84));
        }
        (aggregate(db, id, master.master(), refresh)?, status)
    };
    db.execute("INSERT INTO ara_policy VALUES(?,?,?) ON CONFLICT(iccid) DO UPDATE SET records=excluded.records, refresh=excluded.refresh",
        params![id,rules.master(),rules.refresh]).and_then(expect_one).map_err(|_| Sw(0x6581))?;
    Ok((rules, status))
}

/// The caller owns the APDU transaction, including rollback on storage failure.
pub fn delete_client(
    db: &Connection,
    id: &[u8; 10],
    aid: &[u8],
    current: &RuleSet,
) -> CardResult<RuleSet> {
    let storage = |_| Sw(0x6581);
    let registered = current.client(aid).is_some();
    let refresh = if registered {
        crate::identity::crypto(refresh_tag(Some(current.refresh)))?
    } else {
        current.refresh
    };
    let removed = db
        .execute(
            "DELETE FROM ara_clients WHERE iccid=? AND aid=?",
            params![id, aid],
        )
        .map_err(storage)?;
    if removed != 1 {
        return Err(Sw(0x6581));
    }
    if registered {
        let changed = db
            .execute(
                "UPDATE ara_policy SET refresh=? WHERE iccid=?",
                params![refresh, id],
            )
            .map_err(storage)?;
        if changed != 1 {
            return Err(Sw(0x6581));
        }
    }
    // All surviving providers already belonged to this validated aggregate.
    // A mismatch after DELETE must roll the entire APDU transaction back.
    let mut rules = aggregate(db, id, current.master(), refresh).map_err(|_| Sw(0x6581))?;
    if !current.has_master() {
        rules.remove_master();
    }
    Ok(rules)
}

pub fn update_client(
    db: &Connection,
    id: &[u8; 10],
    aid: &[u8],
    current: &RuleSet,
    command: &[u8],
    free_nvm: u32,
) -> CardResult<(RuleSet, u16)> {
    let records = current.provider_rules(aid).ok_or(Sw::UNKNOWN)?;
    if command.first() == Some(&0xf0) && current.client(aid).is_none() {
        return Err(Sw::CONDITIONS);
    }
    let refresh = crate::identity::crypto(refresh_tag(Some(current.refresh)))?;
    let (local, status) = edited(records, command, refresh)?;
    if local.master().len().saturating_sub(records.len()) > free_nvm as usize {
        return Err(Sw(0x6a84));
    }
    let updated = current
        .with_provider_rules(aid, local.master(), refresh)
        .map_err(policy_error)?;
    let client_rows = db
        .execute(
            "UPDATE ara_clients SET records=? WHERE iccid=? AND aid=?",
            params![local.master(), id, aid],
        )
        .map_err(|_| Sw(0x6581))?;
    let policy_rows = db
        .execute(
            "UPDATE ara_policy SET refresh=? WHERE iccid=?",
            params![refresh, id],
        )
        .map_err(|_| Sw(0x6581))?;
    if client_rows != 1 || policy_rows != 1 {
        return Err(Sw(0x6581));
    }
    Ok((updated, status))
}

pub fn start(
    db: &Connection,
    id: &[u8; 10],
    aid: Option<&[u8]>,
    challenge: &[u8],
) -> CardResult<(vesta_card::AraSession, Vec<u8>)> {
    let keyset = if let Some(aid) = aid {
        db.query_row(
            "SELECT keyset FROM ara_client_keys WHERE iccid=? AND aid=?",
            params![id.as_slice(), aid],
            |row| row.get::<_, Vec<u8>>(0),
        )
    } else {
        db.query_row(
            "SELECT keyset FROM ara_keys WHERE iccid=?",
            [id.as_slice()],
            |row| row.get(0),
        )
    };
    let keys = zeroize::Zeroizing::new(
        keyset
            .optional()
            .map_err(|_| Sw(0x6581))?
            .ok_or(Sw(0x6982))?,
    );
    if !matches!(keys.len(), 48 | 72 | 96) {
        return Err(Sw(0x6581));
    }
    let width = keys.len() / 3;
    let (enc, rest) = keys.split_at(width);
    let (mac, dek) = rest.split_at(width);
    let (session, reply) = crate::scp03::Session::begin(0x30, [enc, mac, dek], challenge)?;
    Ok((Box::new(session), reply))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ara_key_table_enforces_key_widths_and_profile_ownership() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("PRAGMA foreign_keys=ON; CREATE TABLE profiles(iccid BLOB PRIMARY KEY); INSERT INTO profiles VALUES(x'01')").unwrap();
        db.execute_batch(KEY_SCHEMA).unwrap();
        db.execute("INSERT INTO ara_keys VALUES(x'01',zeroblob(48))", [])
            .unwrap();
        for width in [72, 96] {
            db.execute("UPDATE ara_keys SET keyset=zeroblob(?)", [width])
                .unwrap();
        }
        assert!(db
            .execute("UPDATE ara_keys SET keyset=zeroblob(49)", [])
            .is_err());
        db.execute("DELETE FROM profiles", []).unwrap();
        assert_eq!(
            db.query_row("SELECT count(*) FROM ara_keys", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            0
        );
    }

    #[test]
    fn store_merges_permissions_delete_can_remove_one_or_all() {
        let reference = wrap(0xe1, &[0x4f, 0, 0xc1, 0]);
        let rule = |permissions: &[u8]| {
            wrap(
                0xe2,
                &[reference.as_slice(), &wrap(0xe3, permissions)].concat(),
            )
        };
        let apdu = [0xd0, 1, 1];
        let nfc = [0xd1, 1, 0];
        let old = RuleSet::parse(&rule(&apdu), [0; 8]).unwrap();
        let (both, _) = edited(old.master(), &wrap(0xf0, &rule(&nfc)), [1; 8]).unwrap();
        assert_eq!(both.all(), rule(&[apdu, nfc].concat()));
        let (only_nfc, _) = edited(both.master(), &wrap(0xf1, &rule(&[0xd0, 0])), [2; 8]).unwrap();
        assert_eq!(only_nfc.all(), rule(&nfc));
        let (cleared, _) = edited(only_nfc.master(), &wrap(0xf1, &[0x4f, 0]), [3; 8]).unwrap();
        assert!(cleared.all().is_empty());
        assert_eq!(
            edited(cleared.master(), &wrap(0xf1, &reference), [4; 8]).err(),
            Some(Sw::UNKNOWN)
        );
        let invalid = wrap(0xf0, &rule(&[0xd1, 1, 2]));
        assert!(edited(old.master(), &invalid, [4; 8]).is_err());
        assert_eq!(old.all(), rule(&apdu));
        let (filtered, status) = edited(
            old.master(),
            &wrap(0xf0, &rule(&[0xd0, 1, 1, 0xdc, 2, 0, 1])),
            [5; 8],
        )
        .unwrap();
        assert_eq!(status, 0x6382);
        assert_eq!(filtered.all(), old.all());
        assert!(edited(old.master(), &wrap(0xf0, &rule(&[0xdc, 0])), [6; 8]).is_err());
    }
}
