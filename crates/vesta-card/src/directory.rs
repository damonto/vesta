//! Keep installation order for enumeration and align each entry with its PIN set.
//! Only deletion shifts indices. Profile activation changes at most one port.
use super::{isdp_aid_slot, pin::PinSet, CardProfile, EnterpriseConfiguration, EnterpriseRules};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use core::cell::Cell;
use core::ops::{Deref, Index, IndexMut};

#[derive(Default)]
pub(super) struct Directory {
    // Keep the public Profile slice contiguous. Only Directory changes the
    // length or order of either vector, so one index addresses both.
    entries: Vec<CardProfile>,
    pins: Vec<PinSet>,
    index: Indexes,
    // Sorted by installation order. Include active entries even on shared
    // access because an applet can change VM state through &self.
    touched: Vec<usize>,
    removed: Vec<[u8; 10]>,
    // External callers may run applets through a shared Profile reference.
    // Only such views require checking disabled VMs outside the active set.
    shared_views: Cell<bool>,
}

#[derive(Default)]
struct Indexes {
    iccids: BTreeMap<[u8; 10], usize>,
    slots: BTreeMap<u16, usize>,
    active: [Option<usize>; 32],
    has_operational: bool,
    enterprise_members: BTreeSet<usize>,
    enterprise_reference: Option<usize>,
}

impl Indexes {
    fn insert(&mut self, index: usize, profile: &CardProfile) {
        let slot = isdp_aid_slot(&profile.isdp_aid).expect("validated ISD-P");
        self.iccids.insert(profile.wire_iccid(), index);
        self.slots.insert(slot, index);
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
        self.entries[i]
            .details
            .enterprise
            .as_ref()
            .map(EnterpriseConfiguration::oid)
    }

    pub(super) fn enterprise_reference(&self) -> Option<&CardProfile> {
        Some(&self.entries[self.index.enterprise_reference?])
    }

    // Call only after metadata persistence succeeds. Promotion also changes
    // the old reference, which can be disabled and must be marked touched.
    pub(super) fn update_enterprise(&mut self, index: usize) {
        let old = self.index.enterprise_reference;
        self.index.record_enterprise(index, &self.entries[index]);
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

    pub(super) fn shared_entries(&self) -> &[CardProfile] {
        self.shared_views.set(true);
        &self.entries
    }

    fn pending(&self) -> impl Iterator<Item = &CardProfile> {
        let exposed = if self.shared_views.get() {
            self.entries.len()
        } else {
            0
        };
        self.touched.iter().map(|&i| &self.entries[i]).chain(
            self.entries[..exposed]
                .iter()
                .enumerate()
                .filter_map(|(i, profile)| {
                    (profile.image.has_modified_vm_state()
                        && self.touched.binary_search(&i).is_err())
                    .then_some(profile)
                }),
        )
    }

    fn touch(&mut self, index: usize) {
        if let Err(pos) = self.touched.binary_search(&index) {
            self.touched.insert(pos, index);
        }
    }

    pub(super) fn acknowledge(&mut self, mut clear: impl FnMut(&mut CardProfile)) {
        for index in self.touched.drain(..) {
            clear(&mut self.entries[index]);
        }
        if self.shared_views.take() {
            for profile in &mut self.entries {
                if profile.image.has_modified_vm_state() {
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
        self.index.slots.get(&isdp_aid_slot(aid)?).copied()
    }

    pub(super) fn active_index(&self, port: u8) -> Option<usize> {
        *self.index.active.get(usize::from(port))?
    }

    pub(super) fn active(&self, port: u8) -> Option<&CardProfile> {
        Some(&self.entries[self.active_index(port)?])
    }

    pub(super) fn pins(&self, index: usize) -> &PinSet {
        &self.pins[index]
    }

    pub(super) fn pins_mut(&mut self, index: usize) -> &mut PinSet {
        self.touch(index);
        &mut self.pins[index]
    }

    pub(super) fn for_pin_command(&mut self, index: usize) -> (&CardProfile, &mut PinSet) {
        self.touch(index);
        (&self.entries[index], &mut self.pins[index])
    }

    pub(super) fn active_pins(&self, port: u8) -> Option<&PinSet> {
        Some(self.pins(self.active_index(port)?))
    }

    pub(super) fn with_pins(&mut self, index: usize) -> (&mut CardProfile, &PinSet) {
        self.touch(index);
        (&mut self.entries[index], &self.pins[index])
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
            self.entries[old].enabled = false;
        }
        if let Some(index) = next {
            let profile = &mut self.entries[index];
            debug_assert!(!profile.enabled);
            profile.details.esim_port = port;
            profile.enabled = true;
        }
        *current = next;
    }

    pub(super) fn push(&mut self, profile: CardProfile, pins: PinSet) {
        debug_assert_eq!(pins.iccid, profile.wire_iccid());
        self.pins.push(pins);
        self.touched.push(self.entries.len());
        self.index.insert(self.entries.len(), &profile);
        self.entries.push(profile);
    }

    pub(super) fn remove(&mut self, index: usize) -> CardProfile {
        let touched = self.touched_ids();
        self.pins.remove(index);
        let removed = self.entries.remove(index);
        self.removed.push(removed.wire_iccid());
        self.reindex(touched);
        removed
    }

    pub(super) fn retain(&mut self, mut keep: impl FnMut(&CardProfile) -> bool) {
        let touched = self.touched_ids();
        let old_len = self.entries.len();
        self.entries.retain(|profile| {
            if keep(profile) {
                return true;
            }
            self.removed.push(profile.wire_iccid());
            false
        });
        if self.entries.len() != old_len {
            self.reindex(touched);
            self.pins
                .retain(|set| self.index.iccids.contains_key(&set.iccid));
        }
    }

    fn touched_ids(&self) -> Vec<[u8; 10]> {
        self.touched
            .iter()
            .map(|&i| self.entries[i].wire_iccid())
            .collect()
    }

    fn reindex(&mut self, touched: Vec<[u8; 10]>) {
        self.index = Indexes::default();
        for (i, profile) in self.entries.iter().enumerate() {
            self.index.insert(i, profile);
        }
        // Stable compaction preserves relative order. Moving in memory alone
        // does not change any database record.
        self.touched.clear();
        self.touched
            .extend(touched.iter().filter_map(|id| self.index.iccids.get(id)));
    }

    pub(super) fn reset_transient_memory(&mut self) {
        self.pins.iter_mut().for_each(PinSet::reset);
        // Compacting clean tombstones on power-off does not change the
        // persistent image. Keep already touched entries and any VM changes.
        for index in 0..self.entries.len() {
            let profile = &mut self.entries[index];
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
        (&mut self.entries[index], &self.pins[index], move |aid| {
            isdp_aid_slot(aid).is_some_and(|slot| slots.contains_key(&slot))
        })
    }

    pub(super) fn with_peers(
        &mut self,
        index: usize,
    ) -> (&mut CardProfile, &PinSet, &[CardProfile], &[CardProfile]) {
        self.touch(index);
        let (before, rest) = self.entries.split_at_mut(index);
        let (profile, after) = rest.split_first_mut().expect("profile index");
        (profile, &self.pins[index], before, after)
    }
}

impl Deref for Directory {
    type Target = [CardProfile];

    fn deref(&self) -> &Self::Target {
        &self.entries
    }
}

impl Index<usize> for Directory {
    type Output = CardProfile;

    fn index(&self, index: usize) -> &Self::Output {
        &self.entries[index]
    }
}

impl IndexMut<usize> for Directory {
    fn index_mut(&mut self, index: usize) -> &mut Self::Output {
        self.touch(index);
        &mut self.entries[index]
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
