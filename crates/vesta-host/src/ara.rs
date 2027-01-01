//! Offline personalization and recovery of card and Profile ARA policies.
use super::{storage::schema::expect_one, Error};
use crate::storage::access::registry as registry_records;
use crate::storage::{fields, OptionalRecord, Store};
#[cfg(any(test, feature = "cli-support"))]
use crate::{der, input::parse_iccid, runtime::Host};
#[cfg(any(test, feature = "cli-support"))]
use std::{io::Read, path::Path};
#[cfg(any(test, feature = "cli-support"))]
use vesta_profile::ara::validate_records;
use vesta_profile::ara::{CardPolicy, RuleSet};

pub fn load_registry(
    db: &Store,
    iccid: &[u8; 10],
    rules: Option<&RuleSet>,
    image: &vesta_profile::InstalledProfile,
) -> Result<vesta_card::AraClientRegistry, Error> {
    let mut registry = vesta_card::AraClientRegistry::default();
    let query = db.request(registry_records::READ_ARA_CLIENT_REGISTRY);
    let rows = query.query([iccid])?;
    for row in rows {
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
    db: &Store,
    iccid: &[u8; 10],
    registry: &vesta_card::AraClientRegistry,
    policy: Option<&RuleSet>,
) -> crate::storage::Result<()> {
    let mut changes = registry.changed_entries().peekable();
    if changes.peek().is_some() {
        if let Some(rules) = policy.filter(|rules| rules.has_master()) {
            expect_one(db.execute(
                registry_records::SET_ARA_POLICY_REFRESH,
                fields![rules.refresh, iccid],
            )?)?;
        }
    }
    for (aid, locked) in changes {
        let owner = registry.owner(aid);
        if locked || owner.is_some() {
            expect_one(db.execute(
                registry_records::SAVE_ARA_CLIENT_REGISTRY,
                fields![iccid, aid, owner, locked],
            )?)?;
        } else {
            // Several changes in one APDU may leave the default association
            // absent already. An ignored deletion must still leave it absent.
            let changed = db.execute(
                registry_records::REMOVE_ARA_CLIENT_REGISTRY,
                fields![iccid, aid],
            )?;
            if changed == 0
                && db.query_row(
                    registry_records::HAS_ARA_CLIENT_REGISTRY,
                    fields![iccid, aid],
                    |row| row.get::<_, bool>(0),
                )?
            {
                return Err("card record change failed".into());
            }
        }
    }
    Ok(())
}

pub fn load(db: &Store, iccid: &[u8; 10]) -> Result<Option<RuleSet>, Error> {
    let policy: Option<(Vec<u8>, [u8; 8])> = db
        .query_row(
            registry_records::READ_ARA_POLICY,
            [iccid.as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    policy
        .map(|(records, refresh)| {
            let mut rules = aggregate(db, iccid, &records, refresh)
                .map_err(|e| format!("invalid stored ARA policy: {e:?}"))?;
            let absent: bool =
                db.query_row(registry_records::HAS_ARA_ABSENT_MASTERS, [iccid], |row| {
                    row.get(0)
                })?;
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
fn aggregate(db: &Store, id: &[u8; 10], master: &[u8], refresh: [u8; 8]) -> CardResult<RuleSet> {
    let storage = |error| db.card_error(error);
    let query = db.request(registry_records::READ_ARA_CLIENTS);
    let rows = query.query([id]).map_err(storage)?;
    let mut clients = Vec::<(Vec<u8>, Vec<u8>, bool)>::new();
    let mut length = master.len();
    for row in rows {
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

pub(super) fn refresh_tag(previous: Option<[u8; 8]>) -> Result<[u8; 8], getrandom::Error> {
    loop {
        let mut next = [0; 8];
        getrandom::fill(&mut next)?;
        if Some(next) != previous {
            return Ok(next);
        }
    }
}

pub(super) fn insert_policy(
    db: &Store,
    id: &[u8; 10],
    policy: &RuleSet,
) -> crate::storage::Result<()> {
    expect_one(db.execute(
        registry_records::INSERT_ARA_POLICY,
        fields![id, policy.master(), policy.refresh],
    )?)
}

/// GP deletion and the native registry journal are committed by the same APDU transaction.
pub fn remove_master(db: &Store, id: &[u8; 10]) -> crate::storage::Result<()> {
    expect_one(db.execute(registry_records::SET_ARA_POLICY_RECORDS, [id])?)?;
    db.execute(registry_records::SET_ARA_CLIENTS_REGISTERED, [id])?;
    db.execute(registry_records::REMOVE_ARA_KEYS, [id])?;
    if db.query_row(registry_records::REMOVE_MASTER_ARA_CLIENTS, [id], |row| {
        row.get::<_, bool>(0)
    })? {
        return Err("card record change failed".into());
    }
    expect_one(db.execute(registry_records::INSERT_ARA_ABSENT_MASTERS, [id])?)
}

#[cfg(any(test, feature = "cli-support"))]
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

pub(super) fn load_card(db: &Store) -> Result<Option<CardPolicy>, Error> {
    let policy: Option<(Vec<u8>, [u8; 8])> = db
        .query_row(registry_records::READ_CARD_ARA_POLICY, [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .optional()?;
    policy
        .map(|(records, refresh)| {
            CardPolicy::parse(&records, refresh)
                .map_err(|e| format!("invalid stored card ARA policy: {e:?}").into())
        })
        .transpose()
}

#[cfg(any(test, feature = "cli-support"))]
pub fn provision_card(db: &Path, input: Option<&Path>) -> Result<(), Error> {
    let records = input.map(read_policy).transpose()?;
    let host = Host::open(db, None)?;
    let old = host.card.card_ara();
    if old.map(CardPolicy::records) == records.as_deref() {
        return Ok(());
    }
    let tx = host.db.transaction()?;
    if let Some(records) = records {
        let refresh = refresh_tag(old.map(|policy| policy.refresh))?;
        expect_one(tx.execute(
            registry_records::SAVE_CARD_ARA_POLICY,
            fields![records, refresh],
        )?)?;
    } else {
        expect_one(tx.execute(registry_records::REMOVE_CARD_ARA_POLICY, [])?)?;
    }
    tx.commit()?;
    Ok(())
}

#[cfg(any(test, feature = "cli-support"))]
pub fn provision(db: &Path, digits: &str, input: &Path) -> Result<(), Error> {
    let id = parse_iccid(digits)?;
    let records = read_policy(input)?;
    let host = Host::open(db, None)?;
    let profile = host
        .card
        .profiles()
        .iter()
        .find(|profile| profile.wire_iccid() == id)
        .ok_or("unknown ICCID")?;
    // Installing a second master would make the Profile fail directory
    // validation on the next open. Leave the applet and its policy intact.
    if profile
        .image
        .applets
        .iter()
        .any(|app| app.aid() == vesta_card::ARA_M_AID)
    {
        return Err("Profile already provides ARA-M through a Java Card applet".into());
    }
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
        expect_one(tx.execute(
            registry_records::SAVE_ARA_POLICY,
            fields![id.as_slice(), records, refresh.as_slice()],
        )?)?;
        if old.is_some_and(|rules| !rules.has_master()) {
            expect_one(tx.execute(registry_records::REMOVE_ARA_ABSENT_MASTERS, [id])?)?;
        }
        tx.commit()?;
    }
    Ok(())
}

#[cfg(any(test, feature = "cli-support"))]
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
#[cfg(any(test, feature = "cli-support"))]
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
    let host = Host::open(db, None)?;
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
        registry_records::SAVE_ARA_POLICY_BY_ALL,
        fields![id, master.master(), master.refresh],
    )?;
    tx.execute(
        registry_records::SAVE_ARA_CLIENTS,
        fields![id, aid, records],
    )?;
    let updated = aggregate(&tx, &id, master.master(), master.refresh)
        .map_err(|e| format!("incompatible ARA-C policy: {e:?}"))?;
    if updated.provider_rules(&aid) != Some(records.as_slice()) {
        return Err("failed to persist ARA-C policy".into());
    }
    if let Some(owner) = explicit_owner {
        expect_one(tx.execute(
            registry_records::INSERT_ARA_CLIENT_REGISTRY,
            fields![id, aid, owner],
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
            registry_records::SET_ARA_POLICY_REFRESH,
            fields![refresh_tag(Some(master.refresh))?, id],
        )?)?;
    }
    tx.commit()?;
    Ok(())
}

#[cfg(any(test, feature = "cli-support"))]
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
            registry_records::SAVE_ARA_CLIENT_KEYS,
            fields![id.as_slice(), client_aid(aid)?, keys.as_slice()],
        )?)?;
    } else {
        expect_one(host.db.execute(
            registry_records::SAVE_ARA_KEYS,
            fields![id.as_slice(), keys.as_slice()],
        )?)?;
    }
    Ok(())
}

#[cfg(test)]
use crate::der::wrap;
use crate::der::{end, next};
use std::collections::BTreeSet;
use vesta_card::ara_edit::edited;
use vesta_card::{Result as CardResult, Sw};
#[cfg(test)]
pub fn update(
    db: &Store,
    id: &[u8; 10],
    current: &RuleSet,
    command: &[u8],
) -> CardResult<(RuleSet, u16)> {
    update_with_limit(db, id, current, command, None)
}

pub fn update_with_limit(
    db: &Store,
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
                registry_records::SET_ARA_CLIENTS_REGISTERED_BY_REGISTERED_ICCID_AID,
                fields![id, aid],
            )
            .and_then(expect_one)
            .map_err(|e| db.card_error(e))?;
        }
        // Existing stores were validated together at import. Inconsistency at
        // this point is a storage failure and must roll back any registrations.
        (
            aggregate(db, id, current.master(), tag)
                .map_err(|_| db.card_error("inconsistent stored ARA policy"))?,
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
    db.execute(
        registry_records::SAVE_ARA_POLICY,
        fields![id, rules.master(), rules.refresh],
    )
    .and_then(expect_one)
    .map_err(|e| db.card_error(e))?;
    Ok((rules, status))
}

/// The caller owns the APDU transaction, including rollback on storage failure.
pub fn delete_client(
    db: &Store,
    id: &[u8; 10],
    aid: &[u8],
    current: &RuleSet,
) -> CardResult<RuleSet> {
    let storage = |error| db.card_error(error);
    let registered = current.client(aid).is_some();
    let refresh = if registered {
        crate::identity::crypto(refresh_tag(Some(current.refresh)))?
    } else {
        current.refresh
    };
    let removed = db
        .execute(registry_records::REMOVE_ARA_CLIENTS, fields![id, aid])
        .map_err(storage)?;
    if removed != 1 {
        return Err(db.card_error("inconsistent stored ARA record"));
    }
    if registered {
        let changed = db
            .execute(
                registry_records::SET_ARA_POLICY_REFRESH,
                fields![refresh, id],
            )
            .map_err(storage)?;
        if changed != 1 {
            return Err(db.card_error("inconsistent stored ARA record"));
        }
    }
    // All surviving providers already belonged to this validated aggregate.
    // A mismatch after DELETE must roll the entire APDU transaction back.
    let mut rules = aggregate(db, id, current.master(), refresh)
        .map_err(|_| db.card_error("inconsistent stored ARA policy"))?;
    if !current.has_master() {
        rules.remove_master();
    }
    Ok(rules)
}

pub fn update_client(
    db: &Store,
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
            registry_records::SET_ARA_CLIENTS_RECORDS,
            fields![local.master(), id, aid],
        )
        .map_err(|e| db.card_error(e))?;
    let policy_rows = db
        .execute(
            registry_records::SET_ARA_POLICY_REFRESH,
            fields![refresh, id],
        )
        .map_err(|e| db.card_error(e))?;
    if client_rows != 1 || policy_rows != 1 {
        return Err(db.card_error("inconsistent stored ARA record"));
    }
    Ok((updated, status))
}

pub fn start(
    db: &Store,
    id: &[u8; 10],
    aid: Option<&[u8]>,
    challenge: &[u8],
) -> CardResult<(vesta_card::AraSession, Vec<u8>)> {
    let keyset = if let Some(aid) = aid {
        db.query_row(
            registry_records::ARA_CLIENT_KEYS_KEYSET,
            fields![id.as_slice(), aid],
            |row| row.get::<_, Vec<u8>>(0),
        )
    } else {
        db.query_row(registry_records::ARA_KEYS_KEYSET, [id.as_slice()], |row| {
            row.get(0)
        })
    };
    let keys = zeroize::Zeroizing::new(
        keyset
            .optional()
            .map_err(|e| db.card_error(e))?
            .ok_or(Sw(0x6982))?,
    );
    if !matches!(keys.len(), 48 | 72 | 96) {
        return Err(db.card_error("inconsistent stored ARA record"));
    }
    let width = keys.len() / 3;
    let (enc, rest) = keys.split_at(width);
    let (mac, dek) = rest.split_at(width);
    let (session, reply) = crate::scp::scp03::begin(
        0x30,
        [enc, mac, dek],
        challenge,
        u8::from(challenge.len() == 16),
    )?;
    Ok((Box::new(session), reply))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::access::profiles as profile_records;
    use crate::storage::access::registry as registry_records;

    #[test]
    fn ara_key_table_enforces_key_widths_and_profile_ownership() {
        let db = Store::in_memory().unwrap();
        db.seed_profile(&[1; 10], &[1; 10]);

        db.execute(registry_records::INSERT_ARA_KEYS, []).unwrap();
        for width in [72, 96] {
            db.execute(registry_records::SET_ARA_KEYS_KEYSET, [width])
                .unwrap();
        }
        assert!(db
            .execute(registry_records::SET_ARA_KEYS_KEYSET_BY_ALL, [])
            .is_err());
        db.execute(profile_records::REMOVE_PROFILES_BY_ALL, [])
            .unwrap();
        assert_eq!(
            db.query_row(registry_records::COUNT_ARA_KEYS, [], |r| r.get::<_, i64>(0))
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
