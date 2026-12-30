//! Synchronize incremental changes inside the caller's transaction.
use crate::storage::access::card as card_records;
use crate::storage::access::profiles as profile_records;
use crate::storage::access::registry as registry_records;
pub(crate) mod access;
mod applets;
mod database;
pub(crate) mod fields;
#[cfg(feature = "fixture-tools")]
pub(crate) mod fixture_tools;
mod layout;
mod operations;
pub(crate) mod packages;
mod records;
#[cfg(test)]
pub(crate) mod testing;
pub(crate) use database::{Result, Store, Transaction};
pub(crate) use fields::{fields, Arguments, OptionalRecord, Row};
pub(crate) use operations::Operation;
mod files;
pub(crate) mod ports;
pub(crate) mod profiles;
pub(crate) mod registry;
pub(crate) mod rfm_chain;
pub(crate) mod rpm_switch;
pub(crate) mod schema;
pub(crate) mod suspension;

use crate::{identity::Identity, rsp, Error};
use vesta_card::Card;

#[cfg(test)]
pub(crate) use applets::save_applet_fields;
pub(crate) use ports::enabled_profiles;

pub(crate) fn sync(
    card: &Card,
    db: &Store,
    previously_enabled: &[(u8, [u8; 10], u8)],
    identity: Option<&Identity>,
) -> Result<(), Error> {
    save_card_state(card, db)?;
    ports::save_file_updates(db, card)?;
    save_pending_content(card, db)?;
    rfm_chain::save(db, card)?;
    // Release the previous port assignments before writing replacements.
    ports::sync(card, db, previously_enabled, identity)?;
    for p in card.touched_profiles() {
        profiles::save(db, p)?;
    }
    profiles::save_pins(db, card)?;
    for id in card.removed_profiles() {
        if !card.rpm_events().contains(&(*id, 2)) {
            rsp::management_notification(db, identity, id, 16)?;
        }
        schema::expect_one(db.execute(profile_records::REMOVE_PROFILES, [id.as_slice()])?)?;
    }
    Ok(())
}

fn save_card_state(card: &Card, db: &Store) -> Result<(), Error> {
    let history = card.cold_atr_history();
    let unchanged = db
        .request(card_records::ATR_HISTORY_MATCHES)
        .query_one([history.as_ref()], |row| row.get::<_, bool>(0))?;
    if !unchanged {
        schema::execute_one(
            db,
            card_records::SET_CARD_COLD_ATR_HISTORY,
            [history.as_ref()],
        )?;
    }
    let desired_dp = card.addresses.default_dp();
    let dp_fields = fields![desired_dp, card.addresses.allowed_ci()];
    let matches_dp = || {
        db.request(card_records::CONFIGURED_DP_MATCHES)
            .query_row(dp_fields, |row| row.get::<_, bool>(0))
    };
    if !matches_dp()? {
        if desired_dp.is_some() {
            schema::execute_one(db, card_records::SAVE_CONFIGURED_DP, dp_fields)?;
        } else {
            schema::execute_one(db, card_records::REMOVE_CONFIGURED_DP, [])?;
        }
        if !matches_dp()? {
            return Err(
                "stored default SM-DP+ address or CI differs from the requested value".into(),
            );
        }
    }
    Ok(())
}

fn save_pending_content(card: &Card, db: &Store) -> crate::storage::Result<()> {
    if card.pending_content_modified() {
        db.execute(registry_records::REMOVE_SCP11_PENDING_CONTENT, [])?;
        let insert = db.request(registry_records::INSERT_SCP11_PENDING_CONTENT);
        for (position, (iccid, aid)) in card.pending_content().enumerate() {
            insert
                .execute(fields![position, iccid, aid])
                .and_then(schema::expect_one)?;
        }
    }
    Ok(())
}
