//! Residency of validated Profile images.
use crate::{security_domain::LoadMemory, InstalledProfile};
use alloc::{boxed::Box, vec::Vec};
use core::{
    cell::LazyCell,
    ops::{Deref, DerefMut},
};

/// Reconstruct a validated, committed image from immutable recovery inputs.
pub type ReloadProfile = Box<dyn FnOnce() -> Box<InstalledProfile> + Send>;

struct Summary {
    iccid: [u8; 10],
    growth: u32,
    charge: LoadMemory,
    has_applets: bool,
    remote_ids: Vec<u16>,
}

/// A Profile directory can read identity, memory usage and allocated remote
/// object IDs without loading the file tree or the Java Card runtime.
pub struct ProfileImage {
    image: LazyCell<Box<InstalledProfile>, ReloadProfile>,
    summary: Option<Summary>,
}

impl From<InstalledProfile> for ProfileImage {
    fn from(image: InstalledProfile) -> Self {
        Self {
            image: LazyCell::from(Box::new(image)),
            summary: None,
        }
    }
}

impl ProfileImage {
    /// Release the validated runtime. The loader must reproduce this committed
    /// image without storage I/O, installer execution or personalization.
    pub fn park(&mut self, reload: ReloadProfile) {
        if let Some(image) = self.resident() {
            let mut remote_ids = Vec::new();
            for applet in &image.applets {
                applet.append_remote_ids(&mut remote_ids);
            }
            self.summary = Some(Summary {
                iccid: image.iccid,
                growth: image.file_tree().file_growth(),
                charge: image.profile_memory_charge(),
                has_applets: !image.applets.is_empty(),
                remote_ids,
            });
        }
        self.image = LazyCell::new(reload);
    }

    /// Inspect the live runtime without loading a parked Profile.
    pub fn resident(&self) -> Option<&InstalledProfile> {
        LazyCell::get(&self.image).map(Box::as_ref)
    }

    pub fn is_resident(&self) -> bool {
        self.resident().is_some()
    }

    /// Load the validated file and applet state on first access.
    pub fn materialize(&self) -> &InstalledProfile {
        &self.image
    }

    // Shared access can materialize the image and change its applets. From
    // that point the live runtime owns the authoritative values.
    fn dormant_summary(&self) -> Option<&Summary> {
        self.summary.as_ref().filter(|_| !self.is_resident())
    }

    pub fn iccid(&self) -> [u8; 10] {
        self.dormant_summary()
            .map_or_else(|| self.image.iccid, |s| s.iccid)
    }

    pub fn file_growth(&self) -> u32 {
        self.dormant_summary()
            .map_or_else(|| self.image.file_tree().file_growth(), |s| s.growth)
    }

    pub fn profile_memory_charge(&self) -> LoadMemory {
        self.dormant_summary()
            .map_or_else(|| self.image.profile_memory_charge(), |s| s.charge)
    }

    pub fn has_applets(&self) -> bool {
        self.dormant_summary()
            .map_or_else(|| !self.image.applets.is_empty(), |s| s.has_applets)
    }

    pub fn append_remote_ids(&self, ids: &mut Vec<u16>) {
        if let Some(summary) = self.dormant_summary() {
            ids.extend_from_slice(&summary.remote_ids);
        } else {
            for applet in &self.image.applets {
                applet.append_remote_ids(ids);
            }
        }
    }
}

impl Deref for ProfileImage {
    type Target = InstalledProfile;

    fn deref(&self) -> &Self::Target {
        self.materialize()
    }
}

impl DerefMut for ProfileImage {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.summary = None;
        &mut self.image
    }
}
