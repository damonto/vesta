//! Account for durable allocations and the volatile memory of all instances.
use crate::storage::access::registry as registry_records;
use crate::storage::Store;
use crate::Error;
use vesta_card::{Bf76Metadata, Card};

pub(crate) const PROFILE_CAPACITY: u32 = 256 * 1024 * 1024;
pub(crate) const RAM_CAPACITY: u32 = 64 * 1024 * 1024;

// Charge the stored BF22 and BF76 values without their outer TLV headers.
pub(crate) fn metadata_bytes(services: Option<&[u8]>, bf76: Option<&Bf76Metadata>) -> usize {
    services.map_or(0, <[u8]>::len) + bf76.map_or(0, |value| value.as_bytes().len())
}

// Charge the encoded UPP and the management records added after provisioning.
pub(crate) fn free_profile_space(db: &Store) -> crate::storage::Result<u32> {
    db.query_row(
        registry_records::AVAILABLE_PROFILE_BYTES,
        [PROFILE_CAPACITY],
        |row| row.get(0),
    )
}

pub(crate) fn available_profile_space(db: &Store, card: &Card) -> Result<u32, Error> {
    card.profiles().iter().try_fold(
        free_profile_space(db)?
            .checked_sub(card.pending_content_reservation())
            .ok_or("pending rollback records exceed available NVM")?,
        |remaining, profile| {
            let details = &profile.details;
            let metadata =
                metadata_bytes(details.vendor_services.as_deref(), details.bf76.as_ref());
            remaining
                .checked_sub(profile.image.file_growth())
                .and_then(|n| n.checked_sub(profile.image.profile_memory_charge().nonvolatile))
                .and_then(|n| n.checked_sub(u32::try_from(metadata).ok()?))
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
