//! Installation order, Profile identity, PIN ownership and commit tracking.
use super::{isdp_aid_slot, pin::PinSet, CardProfile, EnterpriseConfiguration, EnterpriseRules};
use alloc::{
    borrow::Cow,
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use core::cell::RefCell;
use core::ops::{Deref, Index, IndexMut};
use vesta_profile::{InstalledProfile, ReloadProfile};

pub(super) enum Registration {
    Installed,
    Restored(Option<ReloadProfile>),
}

/// An installed Profile and its PINs move and disappear together.
struct ProfileEntry {
    profile: CardProfile,
    pins: PinSet,
    /// B7 derived from the committed files when a disabled image is parked.
    dormant_owner: Option<Box<[u8]>>,
}

/// Directory identity is independent of the position in installation order.
type ProfileId = [u8; 10];

/// Installed Profiles in installation order. Only entries actually accessed
/// by the caller can have their applets run through a shared reference.
#[derive(Default)]
pub struct Profiles {
    entries: Vec<ProfileEntry>,
    exposed: RefCell<BTreeSet<ProfileId>>,
}

impl Profiles {
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get(&self, index: usize) -> Option<&CardProfile> {
        let entry = self.entries.get(index)?;
        if entry.profile.image.has_applets() {
            self.exposed.borrow_mut().insert(entry.pins.iccid);
        }
        Some(&entry.profile)
    }

    pub fn last(&self) -> Option<&CardProfile> {
        self.get(self.len().checked_sub(1)?)
    }

    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &CardProfile> + ExactSizeIterator {
        (0..self.len()).map(|i| &self[i])
    }
}

impl Index<usize> for Profiles {
    type Output = CardProfile;
    fn index(&self, index: usize) -> &CardProfile {
        self.get(index).expect("profile index")
    }
}

#[derive(Default)]
pub(super) struct Directory {
    profiles: Profiles,
    index: Indexes,
    // Sorted by installation order. Active applets can also mutate via &self.
    touched: Vec<usize>,
    removed: Vec<ProfileId>,
}

#[derive(Default)]
struct Indexes {
    iccids: BTreeMap<ProfileId, usize>,
    slots: BTreeMap<u16, ProfileId>,
    active: [Option<usize>; 32],
    has_operational: bool,
    enterprise_members: BTreeSet<usize>,
    enterprise_reference: Option<usize>,
}

impl Indexes {
    fn insert(&mut self, index: usize, profile: &CardProfile) {
        let slot = isdp_aid_slot(&profile.isdp_aid).expect("validated ISD-P");
        self.iccids.insert(profile.wire_iccid(), index);
        self.slots.insert(slot, profile.wire_iccid());
        self.has_operational |= profile.class == 2;
        self.record_enterprise(index, profile);
        if let Some(port) = profile.assigned_port() {
            self.active[usize::from(port)] = Some(index);
        }
    }

    fn record_enterprise(&mut self, index: usize, profile: &CardProfile) {
        if let Some(config) = &profile.details.enterprise {
            self.enterprise_members.insert(index);
            if config.rules().is_some_and(EnterpriseRules::is_reference) {
                self.enterprise_reference = Some(index);
                return;
            }
        } else {
            self.enterprise_members.remove(&index);
        }
        if self.enterprise_reference == Some(index) {
            self.enterprise_reference = None;
        }
    }
}

impl Directory {
    pub(super) fn has_operational(&self) -> bool {
        self.index.has_operational
    }

    pub(super) fn enterprise_oid(&self) -> Option<&[u8]> {
        let i = *self.index.enterprise_members.first()?;
        self[i]
            .details
            .enterprise
            .as_ref()
            .map(EnterpriseConfiguration::oid)
    }

    pub(super) fn enterprise_reference(&self) -> Option<&CardProfile> {
        Some(&self[self.index.enterprise_reference?])
    }

    // Call only after metadata persistence succeeds. Promotion also changes
    // the old reference, which can be disabled and must be marked touched.
    pub(super) fn update_enterprise(&mut self, index: usize) {
        let old = self.index.enterprise_reference;
        self.index
            .record_enterprise(index, &self.profiles.entries[index].profile);
        if let Some(i) =
            old.filter(|&i| i != index && self.index.enterprise_reference == Some(index))
        {
            let details = &mut self[i].details;
            if details
                .enterprise
                .as_mut()
                .is_some_and(EnterpriseConfiguration::demote)
            {
                details.enterprise_modified = true;
            }
        }
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &CardProfile> {
        self.profiles.entries.iter().map(|entry| &entry.profile)
    }

    fn pending(&self) -> impl Iterator<Item = &CardProfile> {
        // Do not keep a RefCell borrow across iteration. A caller may obtain
        // another shared view while inspecting a pending Profile.
        let dirty: Vec<_> = self
            .profiles
            .exposed
            .borrow()
            .iter()
            .filter_map(|id| self.by_iccid(id))
            .filter(|i| {
                self.touched.binary_search(i).is_err()
                    && self[*i]
                        .image
                        .resident()
                        .is_some_and(InstalledProfile::has_modified_vm_state)
            })
            .collect();
        self.touched.iter().copied().chain(dirty).map(|i| &self[i])
    }

    fn touch(&mut self, index: usize) {
        if let Err(pos) = self.touched.binary_search(&index) {
            self.touched.insert(pos, index);
        }
    }

    pub(super) fn acknowledge(&mut self, mut clear: impl FnMut(&mut CardProfile)) {
        for index in self.touched.drain(..) {
            clear(&mut self.profiles.entries[index].profile);
        }
        for id in core::mem::take(self.profiles.exposed.get_mut()) {
            if let Some(index) = self.by_iccid(&id) {
                let profile = &mut self.profiles.entries[index].profile;
                if profile
                    .image
                    .resident()
                    .is_some_and(InstalledProfile::has_modified_vm_state)
                {
                    clear(profile);
                }
            }
        }
        self.removed.clear();
        self.touched
            .extend(self.index.active.iter().flatten().copied());
        self.touched.sort_unstable();
    }

    pub(super) fn by_iccid(&self, id: &[u8]) -> Option<usize> {
        self.index.iccids.get(id).copied()
    }

    pub(super) fn by_aid(&self, aid: &[u8]) -> Option<usize> {
        self.by_iccid(self.index.slots.get(&isdp_aid_slot(aid)?)?)
    }

    pub(super) fn active_index(&self, port: u8) -> Option<usize> {
        *self.index.active.get(usize::from(port))?
    }

    pub(super) fn active(&self, port: u8) -> Option<&CardProfile> {
        Some(&self[self.active_index(port)?])
    }

    pub(super) fn pins(&self, index: usize) -> &PinSet {
        &self.profiles.entries[index].pins
    }

    pub(super) fn info_owner(&self, index: usize) -> Option<Cow<'_, [u8]>> {
        let entry = &self.profiles.entries[index];
        if let Some(owner) = &entry.profile.details.owner {
            return Some(Cow::Borrowed(owner));
        }
        if let Some(image) = entry.profile.image.resident() {
            super::policy::public_profile_owner(image).map(Cow::Owned)
        } else {
            entry.dormant_owner.as_deref().map(Cow::Borrowed)
        }
    }

    pub(super) fn pins_mut(&mut self, index: usize) -> &mut PinSet {
        self.touch(index);
        &mut self.profiles.entries[index].pins
    }

    pub(super) fn for_pin_command(&mut self, index: usize) -> (&CardProfile, &mut PinSet) {
        self.touch(index);
        let entry = &mut self.profiles.entries[index];
        (&entry.profile, &mut entry.pins)
    }

    pub(super) fn active_pins(&self, port: u8) -> Option<&PinSet> {
        Some(self.pins(self.active_index(port)?))
    }

    pub(super) fn with_pins(&mut self, index: usize) -> (&mut CardProfile, &PinSet) {
        self.touch(index);
        let entry = &mut self.profiles.entries[index];
        (&mut entry.profile, &entry.pins)
    }

    pub(super) fn active_with_pins(&mut self, port: u8) -> Option<(&mut CardProfile, &PinSet)> {
        let index = self.active_index(port)?;
        Some(self.with_pins(index))
    }

    pub(super) fn active_mut(&mut self, port: u8) -> Option<&mut CardProfile> {
        let index = self.active_index(port)?;
        Some(&mut self[index])
    }

    pub(super) fn set_active(&mut self, port: u8, next: Option<usize>) {
        if let Some(i) = next {
            self.touch(i);
        }
        let current = &mut self.index.active[usize::from(port)];
        if let Some(old) = *current {
            self.profiles.entries[old].profile.enabled = false;
        }
        if let Some(index) = next {
            let profile = &mut self.profiles.entries[index].profile;
            debug_assert!(!profile.enabled);
            profile.details.esim_port = port;
            profile.image.materialize();
            profile.enabled = true;
        }
        *current = next;
    }

    pub(super) fn push(&mut self, mut profile: CardProfile, pins: PinSet, source: Registration) {
        debug_assert_eq!(pins.iccid, profile.wire_iccid());
        let i = self.profiles.len();
        let mut dormant_owner = None;
        match source {
            Registration::Restored(reload) if !profile.enabled => {
                if let Some(reload) = reload {
                    dormant_owner = super::policy::public_profile_owner(&profile.image)
                        .map(Vec::into_boxed_slice);
                    profile.image.park(reload);
                }
            }
            _ => self.touched.push(i),
        }
        self.index.insert(i, &profile);
        self.profiles.entries.push(ProfileEntry {
            profile,
            pins,
            dormant_owner,
        });
    }

    pub(super) fn remove(&mut self, index: usize) -> CardProfile {
        let touched = self.touched_ids();
        let removed = self.profiles.entries.remove(index);
        self.removed.push(removed.pins.iccid);
        self.reindex(touched);
        removed.profile
    }

    pub(super) fn retain(&mut self, mut keep: impl FnMut(&CardProfile) -> bool) {
        let touched = self.touched_ids();
        let old_len = self.profiles.len();
        self.profiles.entries.retain(|entry| {
            if keep(&entry.profile) {
                return true;
            }
            self.removed.push(entry.pins.iccid);
            false
        });
        if self.profiles.len() != old_len {
            self.reindex(touched);
        }
    }

    fn touched_ids(&self) -> Vec<ProfileId> {
        self.touched
            .iter()
            .map(|&i| self.profiles.entries[i].pins.iccid)
            .collect()
    }

    fn reindex(&mut self, touched: Vec<ProfileId>) {
        self.index = Indexes::default();
        for (i, entry) in self.profiles.entries.iter().enumerate() {
            self.index.insert(i, &entry.profile);
        }
        // Stable compaction preserves relative order. Moving in memory alone
        // does not change any database record.
        self.touched.clear();
        self.touched
            .extend(touched.iter().filter_map(|id| self.index.iccids.get(id)));
    }

    pub(super) fn reset_transient_memory(&mut self) {
        // Compacting clean tombstones on power-off does not change the
        // persistent image. Keep already touched entries and any VM changes.
        for index in 0..self.profiles.len() {
            self.profiles.entries[index].pins.reset();
            let profile = &mut self.profiles.entries[index].profile;
            if !profile.image.is_resident() {
                continue;
            }
            if !profile.enabled {
                profile.image.reclaim_deleted_files_on_reset();
            }
            for app in &profile.image.applets {
                app.reset_transient_memory();
            }
            if profile.image.has_modified_vm_state() {
                self.touch(index);
            }
        }
    }

    pub(super) fn for_file_admin(
        &mut self,
        index: usize,
    ) -> (
        &mut CardProfile,
        &PinSet,
        impl Fn(&[u8]) -> bool + Copy + '_,
    ) {
        self.touch(index);
        let slots = &self.index.slots;
        let entry = &mut self.profiles.entries[index];
        (&mut entry.profile, &entry.pins, move |aid| {
            isdp_aid_slot(aid).is_some_and(|slot| slots.contains_key(&slot))
        })
    }

    pub(super) fn with_peers(
        &mut self,
        index: usize,
    ) -> (&mut CardProfile, &PinSet, impl Fn() -> Vec<u16> + Copy + '_) {
        self.touch(index);
        let (before, rest) = self.profiles.entries.split_at_mut(index);
        let (entry, after) = rest.split_first_mut().expect("profile index");
        let (before, after) = (&*before, &*after);
        let other_rmi_ids = move || {
            let mut ids = Vec::new();
            for peer in before.iter().chain(after) {
                peer.profile.image.append_remote_ids(&mut ids);
            }
            ids
        };
        (&mut entry.profile, &entry.pins, other_rmi_ids)
    }
}

impl Deref for Directory {
    type Target = Profiles;

    fn deref(&self) -> &Self::Target {
        &self.profiles
    }
}

impl Index<usize> for Directory {
    type Output = CardProfile;

    fn index(&self, index: usize) -> &Self::Output {
        &self.profiles.entries[index].profile
    }
}

impl IndexMut<usize> for Directory {
    fn index_mut(&mut self, index: usize) -> &mut Self::Output {
        self.touch(index);
        &mut self.profiles.entries[index].profile
    }
}

impl super::Card {
    /// Profiles requiring persistence checks since the last successful commit.
    pub fn touched_profiles(&self) -> impl Iterator<Item = &CardProfile> {
        self.profiles.pending()
    }

    /// Removed ICCIDs in deletion order, retained until clear_modified_files.
    pub fn removed_profiles(&self) -> &[[u8; 10]] {
        &self.profiles.removed
    }
}
