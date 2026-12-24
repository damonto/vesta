//! A suspended send exposes only the committed heap to host snapshots and reset.
//! Keep the speculative view with the Java stack, and use ordinary transaction
//! abort to materialize the same committed view a power loss would produce.
use super::*;
use crate::tree::FileCheckpoint;
use alloc::collections::BTreeMap;
use core::cell::{Cell, RefCell};

struct Heap {
    fields: Vec<i16>,
    arrays: Vec<HeapArray>,
    objects: Vec<HeapObject>,
    pins: Vec<OwnerPin>,
    dirty: bool,
}

fn values(fields: &[Cell<i16>]) -> Vec<i16> {
    fields.iter().map(Cell::get).collect()
}

fn write(fields: &[Cell<i16>], words: &[i16]) {
    for (slot, word) in fields.iter().zip(words) {
        slot.set(*word);
    }
}

impl Heap {
    fn capture(
        fields: &[Cell<i16>],
        arrays: &[HeapArray],
        objects: &mut Vec<HeapObject>,
        pins: &[OwnerPin],
        dirty: &Cell<bool>,
    ) -> Self {
        // The MAC context cannot be duplicated. It is session state and the
        // parked Java frame owns it until execution resumes or power is lost.
        let committed = objects
            .iter()
            .map(|o| HeapObject {
                fields: o.fields.clone(),
                package_id: o.package_id.clone(),
                class: o.class,
                mac: None,
            })
            .collect();
        Self {
            fields: values(fields),
            arrays: arrays.to_vec(),
            objects: core::mem::replace(objects, committed),
            pins: pins.to_vec(),
            dirty: dirty.get(),
        }
    }

    fn restore(
        self,
        fields: &[Cell<i16>],
        arrays: &mut Vec<HeapArray>,
        objects: &mut Vec<HeapObject>,
        pins: &mut Vec<OwnerPin>,
        dirty: &Cell<bool>,
    ) {
        write(fields, &self.fields);
        *arrays = self.arrays;
        *objects = self.objects;
        *pins = self.pins;
        dirty.set(self.dirty);
    }
}

struct Package {
    words: Vec<i16>,
    arrays: Option<package_arrays::PackageArrays>,
    dirty: bool,
}

impl Package {
    fn capture(
        words: &[Cell<i16>],
        arrays: Option<&RefCell<package_arrays::PackageArrays>>,
        dirty: Option<&Cell<bool>>,
    ) -> Self {
        Self {
            words: values(words),
            arrays: arrays.map(|a| a.borrow().clone()),
            dirty: dirty.is_some_and(Cell::get),
        }
    }

    fn restore(
        self,
        words: &[Cell<i16>],
        arrays: Option<&RefCell<package_arrays::PackageArrays>>,
        dirty: Option<&Cell<bool>>,
    ) {
        write(words, &self.words);
        if let (Some(heap), Some(array)) = (self.arrays, arrays) {
            array.replace(heap);
        }
        if let Some(flag) = dirty {
            flag.set(self.dirty);
        }
    }
}

struct ForeignPackage {
    speculative: Package,
    undo_words: BTreeMap<usize, i16>,
    undo_dirty: bool,
}

struct Peer {
    heap: Heap,
    state: ContentState,
    _pin: Shared<()>,
}

pub(super) struct Parked {
    _reservation: Shared<()>,
    tx: Transaction,
    heap: Heap,
    package: Package,
    peers: BTreeMap<usize, Peer>,
    foreign: BTreeMap<usize, ForeignPackage>,
    files: Option<FileCheckpoint>,
    history: Option<Vec<u8>>,
    state: Option<ContentState>,
    global_services: Vec<(usize, u16, bool, bool)>,
    watches: Option<Vec<crate::toolkit_files::Watch>>,
    menu: Option<Vec<crate::MenuEntry>>,
    poll: Option<i16>,
    events: u8,
    timers: u8,
    services: u8,
    session: crate::toolkit_identifiers::ServiceSession,
}

impl Parked {
    fn backup_references(&self) -> BackupReferences {
        let mut backup = BackupReferences::default();
        if !self.tx.peer_changes.iter().any(|change| {
            matches!(
                change,
                shareable::PeerUndo::Promotion { .. } | shareable::PeerUndo::ObjectPromotion { .. }
            )
        }) {
            return backup;
        }
        for heap in core::iter::once(&self.heap).chain(self.peers.values().map(|peer| &peer.heap)) {
            for id in heap
                .arrays
                .iter()
                .filter_map(|array| array.package_id.as_ref())
            {
                backup.retain(id);
            }
            for id in heap
                .objects
                .iter()
                .filter_map(|object| object.package_id.as_ref())
            {
                backup.retain(id);
            }
        }
        for heap in core::iter::once(&self.package)
            .chain(self.foreign.values().map(|foreign| &foreign.speculative))
            .filter_map(|package| package.arrays.as_ref())
        {
            for id in heap
                .arrays
                .values()
                .filter_map(|array| array.package_id.as_ref())
            {
                backup.retain(id);
            }
            for object in heap.objects.0.values() {
                backup.retain(&object.id);
            }
        }
        // A real abort releases pending library writes before undoing peers.
        self.tx
            .library_fields
            .collect_backup_references(&mut backup);
        backup
    }

    pub(super) fn capture(cx: &mut Execution<'_>) -> Exec<Option<Box<Self>>> {
        let Some(tx) = cx.transaction.take() else {
            return Ok(None);
        };
        let env = &cx.environment;
        let mut peers = BTreeMap::new();
        for owner in tx.peer_changes.iter().map(shareable::PeerUndo::owner) {
            if let alloc::collections::btree_map::Entry::Vacant(entry) = peers.entry(owner) {
                let app = env.peer_applets.get(owner).ok_or(FAULT)?;
                let heap = app
                    .transaction_heap(|f, a, o, p, d| Heap::capture(f, a, o, p, d))
                    .ok_or(FAULT)?;
                entry.insert(Peer {
                    heap,
                    state: app.content_state.get(),
                    _pin: app.pin_heap(),
                });
            }
        }
        let foreign = cx
            .foreign_statics
            .iter()
            .map(|(&key, f)| {
                let image = &f.image;
                (
                    key,
                    ForeignPackage {
                        speculative: Package::capture(
                            &image.values,
                            Some(&image.arrays),
                            Some(&image.dirty),
                        ),
                        undo_words: f.words.clone(),
                        undo_dirty: f.dirty,
                    },
                )
            })
            .collect();
        let files = if tx.files.is_empty() {
            None
        } else {
            Some(
                env.writable_files
                    .ok_or(FAULT)?
                    .borrow_files()
                    .checkpoint(&tx.files),
            )
        };
        let watches = tx
            .watches
            .as_ref()
            .and(env.watches)
            .map(|w| w.borrow().clone());
        let menu = env
            .menu
            .filter(|_| !tx.menu.is_empty())
            .map(|m| m.entries.borrow().clone());
        cx.transaction = Some(Transaction {
            undo: tx.undo.clone(),
            library_fields: Default::default(),
        });
        // The package mutex is released between calls. Reserve every image
        // whose speculative values will be restored before Java runs again.
        let reservation = Shared::new(());
        if let Some(owner) = env.t0_owner {
            owner.replace(Shared::downgrade(&reservation));
        }
        for foreign in cx.foreign_statics.values() {
            foreign
                .image
                .t0_owner
                .replace(Shared::downgrade(&reservation));
        }
        let history = env.cold_atr_history.and_then(|h| {
            let current = h.borrow();
            (Some(&*current) != tx.cold_atr_history.as_ref()).then(|| current.clone())
        });
        let mut global_services = Vec::new();
        for (owner, name, before) in tx
            .service_names
            .iter()
            .map(|(&name, &prior)| (env.current, name, prior))
            .chain(tx.peer_changes.iter().filter_map(|change| match change {
                shareable::PeerUndo::ServiceName {
                    owner,
                    name,
                    present,
                    ..
                } => Some((*owner, *name, *present)),
                _ => None,
            }))
        {
            let entry = env
                .service_directory
                .get(owner)
                .and_then(Option::as_ref)
                .ok_or(FAULT)?;
            let present = entry.registered().binary_search(&name).is_ok();
            global_services.push((owner, name, before, present));
        }
        let parked = Box::new(Self {
            _reservation: reservation,
            tx,
            heap: Heap::capture(cx.fields, cx.arrays, cx.objects, cx.pins, cx.dirty),
            package: Package::capture(env.statics, env.package_arrays, env.static_dirty),
            peers,
            foreign,
            files,
            menu,
            watches,
            history,
            poll: env.poll_request.map(Cell::get),
            state: env.content_state.map(Cell::get),
            global_services,
            events: env.exclusive_events.map_or(0, |e| e.mask()),
            timers: env.timers.map_or(0, |e| e.mask()),
            services: env.services.map_or(0, |s| s.ids.mask()),
            session: env.services.map(|s| s.session()).unwrap_or_default(),
        });
        let deleted = core::mem::take(&mut cx.deleted);
        cx.abort_with_backup(&parked.backup_references())?;
        cx.deleted = deleted;
        Ok(Some(parked))
    }

    pub(super) fn resume(mut self, cx: &mut Execution<'_>) -> Exec<()> {
        let env = &cx.environment;
        // A different package may have registered a conflicting name while this
        // transaction was parked. Validate the complete set before restoring it.
        for &(owner, name, before, present) in &self.global_services {
            let entry = env
                .service_directory
                .get(owner)
                .and_then(Option::as_ref)
                .ok_or(FAULT)?;
            if entry.registered().binary_search(&name).is_ok() != before {
                return Err(FAULT);
            }
            if present {
                let conflict = env
                    .service_directory
                    .iter()
                    .enumerate()
                    .any(|(other, entry)| {
                        entry.as_ref().is_some_and(|e| {
                            e.registered().iter().any(|&other_name| {
                                (other, other_name) != (owner, name)
                                    && crate::application::GlobalServices::matches(other_name, name)
                                    && !self.global_services.iter().any(|&(i, n, _, keep)| {
                                        i == other && n == other_name && !keep
                                    })
                            })
                        })
                    });
                if conflict {
                    return Err(FAULT);
                }
            }
        }
        // Acquire every foreign package before publishing any speculative value.
        for (&owner, f) in &self.foreign {
            let image = env
                .peer_applets
                .get(owner)
                .and_then(crate::Applet::peer_statics)
                .ok_or(FAULT)?;
            cx.foreign_statics.insert(
                owner,
                shareable::TransactionStatics {
                    image,
                    words: f.undo_words.clone(),
                    dirty: f.undo_dirty,
                },
            );
        }
        for (owner, f) in self.foreign {
            let image = &cx.foreign_statics[&owner].image;
            f.speculative
                .restore(&image.values, Some(&image.arrays), Some(&image.dirty));
        }
        for (owner, peer) in self.peers {
            let app = env.peer_applets.get(owner).ok_or(FAULT)?;
            app.transaction_heap(|f, a, o, p, d| peer.heap.restore(f, a, o, p, d))
                .ok_or(FAULT)?;
            app.content_state.set(peer.state);
        }
        self.heap
            .restore(cx.fields, cx.arrays, cx.objects, cx.pins, cx.dirty);
        self.package
            .restore(env.statics, env.package_arrays, env.static_dirty);
        if let Some(files) = self.files {
            env.writable_files
                .ok_or(FAULT)?
                .borrow_files()
                .restore_checkpoint(files);
        }
        // Cold ATR history is shared by independent logical ports. Preserve
        // the latest committed value as the base of the resumed transaction.
        if let Some(history) = env.cold_atr_history {
            self.tx.cold_atr_history = Some(match self.history {
                Some(pending) => history.replace(pending),
                None => history.borrow().clone(),
            });
        }
        for (owner, name, _, present) in self.global_services {
            let entry = env.service_directory[owner].as_ref().ok_or(FAULT)?;
            entry.restore_name(name, present);
        }
        if let (Some(c), Some(v)) = (env.content_state, self.state) {
            c.set(v);
        }
        if let (Some(c), Some(v)) = (env.watches, self.watches) {
            c.replace(v);
        }
        if let (Some(c), Some(v)) = (env.menu, self.menu) {
            c.entries.replace(v);
        }
        if let (Some(c), Some(v)) = (env.poll_request, self.poll) {
            c.set(v);
        }
        if env
            .exclusive_events
            .is_some_and(|e| !e.restore(self.events))
            || env.timers.is_some_and(|e| !e.restore(self.timers))
        {
            return Err(FAULT);
        }
        if let Some(s) = env.services {
            if !s.ids.restore(self.services) {
                return Err(FAULT);
            }
            s.set_session(self.session);
        }
        cx.transaction = Some(self.tx);
        Ok(())
    }
}
