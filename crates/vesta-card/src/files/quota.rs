use crate::{CardProfile, Result, Sw};

/// Storage already charged for the UPP and GP records, and the space available for EF growth.
pub(crate) struct FileQuota {
    instance_bytes: u32,
    base: u32,
    available: u64,
}

impl FileQuota {
    pub(crate) fn new(profile: &CardProfile, charge: i32, free: u32) -> Result<Self> {
        let growth = profile.image.file_tree().file_growth();
        let instance_bytes = profile.image.profile_memory_charge().nonvolatile;
        let base = profile
            .details
            .size
            .checked_sub(growth)
            .and_then(|n| n.checked_sub(instance_bytes))
            .ok_or(Sw::DATA)?;
        Ok(Self {
            instance_bytes,
            base: base.checked_add_signed(charge).ok_or(Sw(0x6a84))?,
            available: u64::from(free.checked_sub_signed(charge).ok_or(Sw(0x6a84))?)
                + u64::from(growth)
                + u64::from(instance_bytes),
        })
    }

    pub(crate) fn limit(&self) -> u32 {
        self.combined_limit().saturating_sub(self.instance_bytes)
    }

    pub(crate) fn combined_limit(&self) -> u32 {
        self.available.min(u64::from(u32::MAX - self.base)) as u32
    }

    pub(crate) fn settle(self, profile: &mut CardProfile, free: &mut u32) {
        // The VM enforces limit() including all tentative resizes in a transaction.
        let growth = profile.image.file_tree().file_growth();
        let growth = growth + profile.image.profile_memory_charge().nonvolatile;
        let reclaimed = profile.image.take_reclaimed_load_bytes();
        profile.details.size = self.base + growth - reclaimed;
        *free = (self.available - u64::from(growth) + u64::from(reclaimed)).min(u64::from(u32::MAX))
            as u32;
    }
}
