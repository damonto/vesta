//! Journal VM state for Java Card transactions and restore it on abort.
use super::{
    file_view, library_fields, package_graph, pin, shareable, signature, util, Allocation,
    ArrayKind, ContentState, ExceptionClass, Exec, Execution, HeapArray, HeapObject, Lifetime,
    OwnerPin, Value, FAULT, MAX_ARRAYS, MAX_HEAP_BYTES,
};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use core::cell::Cell;

// One active card context is journaled at a time. The undo buffer can hold
// the largest compact-CAP static image (one VM slot per byte), all instance
// slots, the indexed array snapshots, and their persistent payloads.
const COMMIT_BUFFER_BYTES: usize = size_of::<Transaction>()
    + (u16::MAX as usize + u8::MAX as usize) * size_of::<i16>()
    + MAX_ARRAYS * size_of::<Option<Vec<u8>>>()
    + MAX_HEAP_BYTES;

// Only Java aliases constrain a promotion rollback. Host-side copies made to
// park an active T=0 invocation may retain the very same Rc/Arc identities.
#[derive(Default)]
pub(crate) struct BackupReferences(BTreeMap<*const (), usize>);

impl BackupReferences {
    pub(super) fn retain<T>(&mut self, id: &crate::Shared<T>) {
        *self.0.entry(crate::Shared::as_ptr(id).cast()).or_default() += 1;
    }

    pub(crate) fn live<T>(&self, id: &crate::Shared<T>) -> usize {
        crate::Shared::strong_count(id)
            - self
                .0
                .get(&crate::Shared::as_ptr(id).cast())
                .copied()
                .unwrap_or(0)
    }
}

pub(crate) struct Transaction {
    pub(super) library_fields: library_fields::Pending,
    pub(super) undo: Undo,
}

impl core::ops::Deref for Transaction {
    type Target = Undo;
    fn deref(&self) -> &Undo {
        &self.undo
    }
}
impl core::ops::DerefMut for Transaction {
    fn deref_mut(&mut self) -> &mut Undo {
        &mut self.undo
    }
}

#[derive(Clone)]
pub(crate) struct Undo {
    pub(crate) files: Vec<file_view::FileUndo>,
    pub(super) peer_changes: Vec<shareable::PeerUndo>,
    pub(super) object_words: shareable::ObjectWords,
    pub(super) package_bytes: shareable::PackageBytes,
    pub(super) cold_atr_history: Option<Vec<u8>>,
    pub(super) service_names: BTreeMap<u16, bool>,
    content_state: Option<ContentState>,
    poll_request: i16,
    pub(super) watches: Option<Vec<crate::toolkit_files::Watch>>,
    exclusive_events: u8,
    timer_mask: u8,
    service_mask: u8,
    service_session: crate::toolkit_identifiers::ServiceSession,
    pub(super) menu: Vec<(usize, Option<crate::MenuEntry>)>,
    pub(crate) unused_capacity: i16,
    engine_count: usize,
    pub(super) object_count: usize,
    pub(super) object_fields: Vec<i16>,
    pub(super) pins: Vec<Option<pin::Undo>>,
    pub(super) statics: Vec<i16>,
    static_dirty: bool,
    pub(super) fields: Vec<i16>,
    // Preserve heap indices without copying transient contents.
    pub(super) arrays: Vec<Option<Vec<u8>>>,
    pub(super) package_objects: package_graph::ObjectUndo,
    pub(super) imported_arrays: BTreeMap<usize, Vec<u8>>,
    pub(super) published_arrays: Vec<(usize, i16)>,
    pub(super) dirty: bool,
}

impl Transaction {
    // beginTransaction reserves the whole pre-transaction image. Subsequent
    // writes reuse those slots. Newly allocated objects roll back by index.
    fn remaining_capacity(cx: &Execution<'_>) -> i16 {
        let bytes = cx
            .arrays
            .iter()
            .filter(|array| array.lifetime == Lifetime::Persistent)
            .map(|array| array.bytes.len())
            .sum::<usize>();
        let used = size_of::<Self>()
            + (cx.fields.len() + cx.environment.statics.len()) * size_of::<i16>()
            + cx.pins.iter().map(OwnerPin::journal_size).sum::<usize>()
            + cx.arrays.len() * size_of::<Option<Vec<u8>>>()
            + cx.objects
                .iter()
                .map(|obj| obj.fields.len() * size_of::<i16>())
                .sum::<usize>()
            + bytes;
        COMMIT_BUFFER_BYTES
            .saturating_sub(used)
            .min(i16::MAX as usize) as i16
    }
}

impl Execution<'_> {
    pub(super) fn begin_transaction(&mut self) {
        if self.transaction.is_some() {
            self.raise_with_reason(ExceptionClass::Transaction, 1);
            return;
        }
        self.transaction = Some(Transaction {
            library_fields: Default::default(),
            undo: Undo {
                files: Vec::new(),
                peer_changes: Vec::new(),
                object_words: Default::default(),
                package_bytes: Default::default(),
                menu: Vec::new(),
                watches: None,
                exclusive_events: self
                    .environment
                    .exclusive_events
                    .map_or(0, |slot| slot.mask()),
                timer_mask: self.environment.timers.map_or(0, |t| t.mask()),
                service_mask: self.environment.services.map_or(0, |s| s.ids.mask()),
                service_session: self
                    .environment
                    .services
                    .map(|s| s.session())
                    .unwrap_or_default(),
                poll_request: self.environment.poll_request.map_or(0, Cell::get),
                cold_atr_history: self
                    .environment
                    .cold_atr_history
                    .map(|bytes| bytes.borrow().clone()),
                service_names: Default::default(),
                content_state: self.environment.content_state.map(Cell::get),
                unused_capacity: Transaction::remaining_capacity(self),
                statics: self.environment.statics.iter().map(Cell::get).collect(),
                static_dirty: self.environment.static_dirty.is_some_and(Cell::get),
                engine_count: self.engines.len(),
                object_count: self.objects.len(),
                object_fields: self
                    .objects
                    .iter()
                    .flat_map(|o| o.fields.iter().map(Cell::get))
                    .collect(),
                pins: (0..self.pins.len()).map(|_| None).collect(),
                fields: self.fields.iter().map(Cell::get).collect(),
                package_objects: Default::default(),
                imported_arrays: BTreeMap::new(),
                published_arrays: Vec::new(),
                arrays: self
                    .arrays
                    .iter()
                    .map(|a| (a.lifetime == Lifetime::Persistent).then(|| a.bytes.clone()))
                    .collect(),
                dirty: self.dirty.get(),
            },
        });
    }

    pub(super) fn commit_transaction(&mut self) -> Exec<()> {
        self.transaction
            .take()
            .ok_or(FAULT)?
            .library_fields
            .commit();
        self.foreign_statics.clear();
        Ok(())
    }

    pub(super) fn record_mutation(&mut self, mutation: Option<util::Mutation>) {
        if let Some((id, range, non_atomic)) =
            mutation.filter(|(id, _, _)| self.arrays[*id].lifetime == Lifetime::Persistent)
        {
            self.dirty.set(true);
            if let Some(tx) = self.transaction.as_mut().filter(|_| non_atomic) {
                if let Some(old) = tx
                    .undo
                    .arrays
                    .get_mut(id)
                    .and_then(Option::as_mut)
                    .or_else(|| tx.undo.imported_arrays.get_mut(&id))
                {
                    old[range.clone()].copy_from_slice(&self.arrays[id].bytes[range]);
                    tx.dirty = true;
                }
            }
        }
    }

    pub(super) fn record_static_write(&mut self, words: &[(usize, i16)]) -> bool {
        let dirty = self.environment.static_dirty;
        if self
            .delegated
            .as_mut()
            .is_some_and(|c| !c.record_statics(words, dirty.is_some_and(Cell::get)))
        {
            self.raise_with_reason(ExceptionClass::Transaction, 3);
            return false;
        }
        if let Some(flag) = dirty {
            flag.set(true);
        }
        true
    }

    pub(super) fn abort_transaction(&mut self) -> Exec<()> {
        self.abort_with_backup(&BackupReferences::default())
    }

    pub(super) fn abort_with_backup(&mut self, backup: &BackupReferences) -> Exec<()> {
        let Transaction {
            undo: mut before,
            library_fields,
        } = self.transaction.take().ok_or(FAULT)?;
        let mut demoted: BTreeMap<_, _> = before.package_objects.publications().collect();
        let mut retained_transient = false;
        if let Some(heap) = self.environment.package_arrays {
            before
                .package_objects
                .restore(self.objects, &mut heap.borrow_mut());
            for (index, id) in before.published_arrays {
                let a = &self.arrays[index];
                // A pre-existing transient reference array keeps its live edges.
                // They are already in package encoding, including possible cycles.
                if a.kind == ArrayKind::Reference
                    && a.lifetime != Lifetime::Persistent
                    && index < before.arrays.len()
                {
                    retained_transient = true;
                    continue;
                }
                demoted.insert(id, Allocation::Array(index));
                heap.borrow_mut().discard(id);
                self.arrays[index].package_id = None;
            }
        }
        self.restore_package_bytes(before.package_bytes)?;
        self.restore_object_words(before.object_words)?;
        drop(library_fields);
        // A delegated store to an active caller view is merged into that
        // view during the call. Make its unconditional edges visible to the
        // promotion journals before releasing identities.
        if !before.peer_changes.is_empty() {
            if let Some(heap) = self.environment.package_arrays {
                let mut heap = heap.borrow_mut();
                for array in self.arrays.iter().filter(|a| {
                    a.kind == ArrayKind::Reference
                        && a.lifetime != Lifetime::Persistent
                        && a.package_id.is_some()
                }) {
                    heap.save(array);
                }
            }
        }
        let created: BTreeSet<_> = before
            .peer_changes
            .iter()
            .filter_map(shareable::PeerUndo::new_publication)
            .collect();
        for &(package, id) in &created {
            let heap = match package {
                Some(index) => &self.foreign_statics.get(&index).ok_or(FAULT)?.image.arrays,
                None => self.environment.package_arrays.ok_or(FAULT)?,
            };
            let handle = package_graph::handle(id);
            let clear = |array: &mut HeapArray| {
                if array.package_id.is_some()
                    && array.lifetime != Lifetime::Persistent
                    && array.kind == ArrayKind::Reference
                {
                    for word in array.bytes.as_chunks_mut::<2>().0 {
                        if i16::from_be_bytes(*word) == handle {
                            *word = [0; 2];
                        }
                    }
                }
            };
            heap.borrow_mut().arrays.values_mut().for_each(clear);
            if package.is_none() {
                self.arrays.iter_mut().for_each(clear);
            }
        }
        let mut promotions = BTreeSet::new();
        for undo in before.peer_changes.into_iter().rev() {
            match &undo {
                shareable::PeerUndo::NewPeerObject { owner, slot, .. } => {
                    self.deleted.insert(Allocation::PeerObject(*owner, *slot));
                }
                shareable::PeerUndo::ArrayGraph { owner, package, .. }
                | shareable::PeerUndo::ObjectPromotion { owner, package, .. }
                | shareable::PeerUndo::Promotion { owner, package, .. } => {
                    promotions.insert((*owner, *package));
                }
                _ => {}
            }
            self.undo_peer_change(undo, backup)?;
        }
        for (package, id) in created {
            let heap = match package {
                Some(index) => &self.foreign_statics.get(&index).ok_or(FAULT)?.image.arrays,
                None => self.environment.package_arrays.ok_or(FAULT)?,
            };
            heap.borrow_mut().objects.0.remove(&id);
        }
        // A surviving edge can keep an allocation in package storage even
        // when all transactional fields have rolled back. Persist its owner's
        // new view and its canonical identity in the same APDU commit.
        for (owner, package) in promotions {
            let (heap, dirty) = match package {
                Some(index) => {
                    let held = self.foreign_statics.get_mut(&index).ok_or(FAULT)?;
                    (&held.image.arrays, &mut held.dirty)
                }
                None => (
                    self.environment.package_arrays.ok_or(FAULT)?,
                    &mut before.static_dirty,
                ),
            };
            if heap
                .borrow()
                .arrays
                .values()
                .filter(|a| a.lifetime != Lifetime::Persistent)
                .any(|a| a.nested_ids().next().is_some())
            {
                self.environment.peer_applets[owner].dirty.set(true);
                *dirty = true;
            }
        }
        for image in core::mem::take(&mut self.foreign_statics).into_values() {
            image.restore();
        }
        if let Some(storage) = self.environment.writable_files {
            let mut files = storage.borrow_files();
            for undo in before.files.into_iter().rev() {
                undo.restore(&mut files);
            }
        }
        for index in before.arrays.len()..self.arrays.len() {
            if let Some(bytes) = before.imported_arrays.remove(&index) {
                if self.arrays[index].lifetime == Lifetime::Persistent {
                    self.arrays[index].bytes = bytes;
                }
                continue;
            }
            if self.volatile_array == Some(index) {
                continue; // The UICC scratch array already existed before its first access.
            }
            self.deleted.insert(Allocation::Array(index));
            self.arrays[index] = HeapArray::default();
        }
        self.deleted
            .extend((before.engine_count..self.engines.len()).map(Allocation::Engine));
        self.deleted
            .extend((before.pins.len()..self.pins.len()).map(Allocation::Pin));
        for (id, object) in self
            .objects
            .iter_mut()
            .enumerate()
            .skip(before.object_count)
        {
            // A local view of an existing package AID can first be read during
            // this transaction and remain reachable from a stack or transient array.
            if self.environment.interfaces.is_some_and(|table| {
                table
                    .static_aids
                    .existed_before(object, table.aid_class, &before.statics)
            }) {
                continue;
            }
            if before.package_objects.imported(id) {
                continue;
            }
            self.deleted.insert(Allocation::Object(id));
            *object = HeapObject::default();
        }
        // Allocation and collection never move existing slots while a method runs.
        let mut saved = before.object_fields.as_slice();
        for id in 0..before.object_count {
            let obj = &self.objects[id];
            let (words, rest) = saved.split_at_checked(obj.fields.len()).ok_or(FAULT)?;
            saved = rest;
            // The inherited reason bypasses transactions. Fields declared by
            // the applet on the same exception object still roll back.
            let first_transactional = usize::from(self.object_exception_reason(id).is_some());
            // Intermediate MAC updates survive an abort when their original
            // configuration and key are still valid after rollback.
            let discard_mac = obj.mac.is_some()
                && (obj
                    .fields
                    .iter()
                    .zip(words)
                    .any(|(slot, old)| slot.get() != *old)
                    || signature::key_array(obj, self.objects).is_some_and(|i| {
                        before
                            .arrays
                            .get(i)
                            .and_then(Option::as_ref)
                            .is_some_and(|old| *old != self.arrays[i].bytes)
                    }));
            for (field, &word) in obj.fields.iter().zip(words).skip(first_transactional) {
                field.set(word);
            }
            if discard_mac {
                self.objects[id].mac = None;
            }
        }
        for (pin, undo) in self.pins.iter_mut().zip(before.pins) {
            if let Some(old) = undo {
                pin.restore(old);
            }
        }
        for (array, old) in self.arrays.iter_mut().zip(before.arrays) {
            if let Some(bytes) = old {
                array.bytes = bytes;
            } else if array.kind == ArrayKind::Reference && array.package_id.is_none() {
                // Transient writes survive abort, but references to an aborted
                // allocation are invalid in every live array and stack frame.
                array
                    .global_elements
                    .clear_deleted(self.environment.current, &self.deleted);
                for word in array.bytes.as_chunks_mut::<2>().0 {
                    let value = Value::unpack_reference(i16::from_be_bytes(*word)).ok_or(FAULT)?;
                    if value
                        .allocation_in(self.environment.current)
                        .is_some_and(|id| self.deleted.contains(&id))
                    {
                        *word = [0; 2];
                    }
                }
            }
        }
        for (field, value) in self.fields.iter().zip(before.fields) {
            field.set(value);
        }
        for (field, value) in self.environment.statics.iter().zip(before.statics) {
            field.set(value);
        }
        if let Some(dirty) = self.environment.static_dirty {
            dirty.set(before.static_dirty);
        }
        if let (Some(cell), Some(history)) =
            (self.environment.cold_atr_history, before.cold_atr_history)
        {
            cell.replace(history);
        }
        if let Some(entry) = self
            .environment
            .service_directory
            .get(self.environment.current)
            .and_then(Option::as_ref)
        {
            for (&name, &present) in &before.service_names {
                entry.restore_name(name, present);
            }
        }
        if let (Some(cell), Some(state)) = (self.environment.content_state, before.content_state) {
            cell.set(state);
        }
        if let (Some(watches), Some(previous)) = (self.environment.watches, before.watches) {
            watches.replace(previous);
        }
        if let Some(menu) = self.environment.menu {
            let mut entries = menu.entries.borrow_mut();
            for (index, previous) in before.menu.into_iter().rev() {
                if let Some(entry) = previous {
                    entries[index] = entry;
                } else {
                    entries.truncate(index);
                }
            }
        }
        if self
            .environment
            .exclusive_events
            .is_some_and(|slot| !slot.restore(before.exclusive_events))
        {
            return Err(FAULT);
        }
        if let Some(timers) = self.environment.timers {
            if !timers.restore(before.timer_mask) {
                return Err(FAULT);
            }
        }
        if let Some(services) = self.environment.services {
            if !services.ids.restore(before.service_mask) {
                return Err(FAULT);
            }
            services.set_session(before.service_session);
        }
        if let Some(request) = self.environment.poll_request {
            request.set(before.poll_request);
        }
        self.dirty.set(before.dirty || retained_transient);
        if retained_transient {
            if let Some(dirty) = self.environment.static_dirty {
                dirty.set(true);
            }
        }
        self.rebind_transient_edges(&demoted)
    }

    // A transient array update is unconditional (RE 7.7), even if the
    // assigned object's first publication happened during the transaction.
    // Republish surviving targets from their restored fields and clear targets
    // allocated inside the transaction (RE 7.6.3).
    fn rebind_transient_edges(&mut self, demoted: &BTreeMap<i16, Allocation>) -> Exec<()> {
        if demoted.is_empty() {
            return Ok(());
        }
        let heap = self.environment.package_arrays.ok_or(FAULT)?;
        let shared_transient = |a: &HeapArray| {
            a.kind == ArrayKind::Reference
                && a.lifetime != Lifetime::Persistent
                && a.package_id.is_some()
        };
        let mut used = BTreeSet::new();
        for a in self
            .arrays
            .iter()
            .chain(heap.borrow().arrays.values())
            .filter(|a| shared_transient(a))
        {
            used.extend(a.nested_ids().filter(|w| demoted.contains_key(w)));
        }
        let mut replacements = BTreeMap::new();
        for word in used {
            let target = demoted[&word];
            let new_word = if self.deleted.contains(&target) {
                0
            } else {
                match target {
                    Allocation::Array(slot) => self.publish_array(slot)?.ok_or(FAULT)?,
                    Allocation::Object(slot) => {
                        package_graph::handle(self.publish_object_graph(slot)?.ok_or(FAULT)?)
                    }
                    _ => return Err(FAULT),
                }
            };
            replacements.insert(word, new_word);
        }
        if !replacements.is_empty() {
            for a in self
                .arrays
                .iter_mut()
                .chain(heap.borrow_mut().arrays.values_mut())
                .filter(|a| shared_transient(a))
            {
                for word in a.bytes.as_chunks_mut::<2>().0 {
                    if let Some(new_word) = replacements.get(&i16::from_be_bytes(*word)) {
                        *word = new_word.to_be_bytes();
                    }
                }
            }
            if let Some(dirty) = self.environment.static_dirty {
                dirty.set(true);
            }
        }
        Ok(())
    }

    // Only the JCRE entry point releases the transaction. Constructor and
    // framework calls run in the caller's transaction.
    pub(super) fn finish<T>(&mut self, result: Exec<T>) -> Exec<T> {
        self.publish_uicc_array();
        if self.transaction.is_some() {
            self.abort_transaction()?;
            return result.and(Err(FAULT));
        }
        result
    }
}
