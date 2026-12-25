//! Account for durable allocations and the volatile memory of all instances.
use crate::Error;
use rusqlite::Connection;
use vesta_card::Card;

pub(crate) const PROFILE_CAPACITY: u32 = 256 * 1024 * 1024;
pub(crate) const RAM_CAPACITY: u32 = 64 * 1024 * 1024;

// Charge the encoded UPP and the management records added after provisioning.
pub(crate) fn free_profile_space(db: &Connection) -> rusqlite::Result<u32> {
    db.query_row(
        "SELECT ? - (SELECT coalesce(sum(length(upp)), 0) FROM profiles)
                         - (SELECT coalesce(sum(length(fields)), 0) FROM gp_records)
                         - (SELECT coalesce(sum(length(data)), 0) FROM cat_prose_reports)
                         - (SELECT coalesce(sum(bytes), 0) FROM scp03_domain_allocations)
                         - (SELECT coalesce(sum(bytes), 0) FROM scp80_net_allocations)
                         - (SELECT coalesce(sum(length(aid)+length(records)+1), 0) FROM ara_clients)
                         - (SELECT coalesce(sum(length(domain)), 0) FROM ara_client_registry)",
        [PROFILE_CAPACITY],
        |row| row.get(0),
    )
}

pub(crate) fn available_profile_space(db: &Connection, card: &Card) -> Result<u32, Error> {
    card.profiles().iter().try_fold(
        free_profile_space(db)?
            .checked_sub(card.pending_content_reservation())
            .ok_or("pending rollback records exceed available NVM")?,
        |remaining, profile| {
            let metadata_bytes = profile.details.vendor_services.as_ref().map_or(0, Vec::len)
                + profile
                    .details
                    .android_carrier_rules
                    .as_ref()
                    .map_or(0, Vec::len);
            remaining
                .checked_sub(profile.image.file_tree().file_growth())
                .and_then(|n| n.checked_sub(profile.image.profile_memory_charge().nonvolatile))
                .and_then(|n| n.checked_sub(u32::try_from(metadata_bytes).ok()?))
                .ok_or_else(|| "profile allocations exceed available NVM".into())
        },
    )
}

pub(crate) fn available_ram(card: &Card) -> Result<u32, Error> {
    card.profiles()
        .iter()
        .try_fold(RAM_CAPACITY, |remaining, p| {
            remaining
                .checked_sub(p.image.profile_memory_charge().volatile)
                .ok_or_else(|| "instance allocations exceed available RAM".into())
        })
}
