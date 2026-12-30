//! Translate between local VM references and package-owned ordinary objects.
use super::{
    package_arrays::PackageArrays,
    package_objects::{PackageObject, PackageObjects},
    *,
};
use alloc::collections::{BTreeMap, BTreeSet};

pub(super) fn handle(id: u16) -> i16 {
    i16::MIN + id as i16
}

pub(super) fn object_id(word: i16) -> Option<u16> {
    let id = i32::from(word) - i32::from(i16::MIN);
    (1..=MAX_OBJECTS as i32).contains(&id).then_some(id as u16)
}

#[derive(Clone, Default)]
pub(super) struct ObjectUndo {
    published: Vec<(usize, u16)>,
    imported: BTreeSet<usize>,
}

// One publication can introduce several mutually referring objects. Either
// release all their new identities or preserve all the nodes behind a live alias.
#[derive(Clone)]
pub struct Promotion {
    nodes: Vec<(usize, crate::Weak<u16>, Vec<i16>)>,
}

impl Promotion {
    pub(crate) fn undo(
        self,
        objects: &mut [HeapObject],
        heap: &mut PackageArrays,
        schemas: &BTreeMap<u16, Vec<FieldType>>,
        backup: &super::BackupReferences,
    ) {
        let mut ids = BTreeSet::new();
        for (slot, key, _) in &self.nodes {
            let Some(id) = objects.get(*slot).and_then(|o| o.package_id.as_ref()) else {
                return;
            };
            if !crate::Weak::ptr_eq(key, &Shared::downgrade(id)) || backup.live(id) > 2 {
                return;
            }
            ids.insert(**id);
        }
        // A canonical edge need not have a corresponding live instance proxy.
        if heap
            .arrays
            .values()
            .flat_map(HeapArray::nested_ids)
            .filter_map(object_id)
            .any(|id| ids.contains(&id))
            || heap
                .objects
                .0
                .iter()
                .filter(|(id, _)| !ids.contains(id))
                .any(|(_, obj)| {
                    schemas.get(&obj.class).is_none_or(|schema| {
                        schema
                            .iter()
                            .zip(&obj.fields)
                            .any(|(ty, word)| ty.reference() && ids.contains(&(*word as u16)))
                    })
                })
        {
            return;
        }
        for (slot, _, fields) in self.nodes {
            let obj = &mut objects[slot];
            if let Some(id) = obj.package_id.take() {
                heap.objects.0.remove(&id);
                for (dest, word) in obj.fields.iter().zip(fields) {
                    dest.set(word)
                }
            }
        }
    }
}

fn local_child(ty: FieldType, word: i16) -> Exec<usize> {
    match ty {
        FieldType::Helper(_) => usize::try_from(word)
            .ok()
            .and_then(|v| v.checked_sub(1))
            .ok_or(FAULT),
        FieldType::Object | FieldType::Interface(_) => match Value::unpack_reference(word) {
            Some(Value::Object(child)) => Ok(child),
            _ => Err(FAULT),
        },
        _ => Err(FAULT),
    }
}
impl ObjectUndo {
    pub(super) fn new_publications(&self, object_count: usize) -> BTreeSet<u16> {
        self.published
            .iter()
            .filter_map(|&(local, id)| {
                (local >= object_count && !self.imported(local)).then_some(id)
            })
            .collect()
    }

    pub(super) fn publications(&self) -> impl Iterator<Item = (i16, Allocation)> + '_ {
        self.published
            .iter()
            .map(|&(slot, id)| (handle(id), Allocation::Object(slot)))
    }

    pub(super) fn restore(&self, objects: &mut [HeapObject], heap: &mut PackageArrays) {
        for &(local, id) in &self.published {
            objects[local].package_id = None;
            heap.objects.0.remove(&id);
        }
    }
    pub(super) fn imported(&self, local: usize) -> bool {
        self.imported.contains(&local)
    }
}

impl PackageArrays {
    pub(crate) fn restore_object_word(&mut self, id: u16, slot: usize, value: i16) {
        if let Some(object) = self.objects.0.get_mut(&id) {
            object.fields[slot] = value;
        }
    }
    pub(super) fn payload_bytes(&self) -> usize {
        self.arrays.values().map(|a| a.bytes.len()).sum::<usize>()
            + self
                .objects
                .0
                .values()
                .map(|o| o.fields.len() * 2)
                .sum::<usize>()
    }

    pub(crate) fn valid_object_root(
        &self,
        word: i16,
        ty: FieldType,
        table: &InterfaceTable,
    ) -> bool {
        if !matches!(ty, FieldType::Helper(_) | FieldType::Interface(_)) {
            return false;
        }
        word == 0
            || object_id(word)
                .and_then(|id| self.objects.0.get(&id))
                .is_some_and(|obj| obj.matches_field(ty, table))
    }

    fn collect_objects(
        &mut self,
        schemas: &BTreeMap<u16, Vec<FieldType>>,
        views: &[HeapArray],
        statics: impl Iterator<Item = u16>,
        native: &BTreeSet<u16>,
    ) {
        // Ignore the owning instance's own view of a native handle.
        // Package statics, object graphs and other holders (including a
        // library or a suspended caller) independently keep it alive.
        let mut roots: Vec<_> = self
            .objects
            .0
            .values()
            .filter(|o| Shared::strong_count(&o.id) > 1 + usize::from(native.contains(&o.id)))
            .map(|o| *o.id)
            .collect();
        roots.extend(
            self.arrays
                .values()
                .chain(views)
                .flat_map(HeapArray::nested_ids)
                .filter_map(object_id),
        );
        roots.extend(statics);
        let mut live = BTreeSet::new();
        while let Some(id) = roots.pop() {
            if !live.insert(id) {
                continue;
            }
            if let Some(object) = self.objects.0.get(&id) {
                if object.class == u16::MAX {
                    continue;
                }
                let Some(schema) = schemas.get(&object.class) else {
                    // Another applet module may own classes absent from this view.
                    return;
                };
                roots.extend(
                    schema
                        .iter()
                        .zip(&object.fields)
                        .filter_map(|(ty, w)| (ty.reference() && *w > 0).then_some(*w as u16)),
                );
            }
        }
        self.objects.0.retain(|id, _| live.contains(id));
    }

    pub(crate) fn native_owners<'a>(
        &'a self,
        table: &'a InterfaceTable,
    ) -> impl Iterator<Item = &'a [u8]> {
        // Both publication and PackageObjects::validate require a native owner.
        self.objects
            .0
            .values()
            .filter(|obj| table.opaque_native(Some(obj.class)))
            .filter_map(|obj| obj.owner.as_deref())
    }

    /// Count native payloads after checking that each has its own package ID
    /// and that the package record names the applet holding the payload.
    pub(crate) fn validate_object_views(
        &self,
        objects: &[HeapObject],
        owner: &[u8],
        table: &InterfaceTable,
    ) -> Result<usize> {
        let mut seen = BTreeSet::new();
        let mut native = 0;
        for object in objects {
            let Some(id) = object.package_id.as_deref() else {
                continue;
            };
            let root = self.objects.0.get(id).ok_or(Error::Encoding)?;
            if object.class.unwrap_or(u16::MAX) != root.class || !seen.insert(*id) {
                return Err(Error::Encoding);
            }
            if table.opaque_native(object.class) {
                if root.owner.as_deref() != Some(owner) {
                    return Err(Error::Encoding);
                }
                native += 1;
            } else if object.fields.iter().any(|w| w.get() != 0) {
                return Err(Error::Encoding);
            }
        }
        Ok(native)
    }

    pub(crate) fn bind_object_views(&self, objects: &mut [HeapObject]) {
        for object in objects {
            if let Some(id) = object.package_id.as_deref() {
                object.package_id = Some(self.objects.0[id].id.clone());
            }
        }
    }
}

impl Execution<'_> {
    pub(super) fn collect_package(&mut self, heap: &mut PackageArrays) {
        // The current graph may be missing edges restored by an abort or
        // failed installation. Avoid recycling their identities prematurely.
        if self.transaction.is_some() || self.delegated.is_some() || self.installing {
            return;
        }
        let env = self.environment;
        let statics = env
            .interfaces
            .into_iter()
            .flat_map(|table| &table.array_fields)
            .filter_map(|&slot| env.statics.get(slot).map(core::cell::Cell::get));
        // Reference arrays may lead to objects and objects to primitive arrays.
        heap.collect_arrays(env.object_schemas, self.arrays, statics.clone());
        if let (Some(schemas), Some(table)) = (env.object_schemas, env.interfaces) {
            let before = heap.objects.0.len();
            let native = self
                .objects
                .iter()
                .filter(|o| table.opaque_native(o.class))
                .filter_map(|o| o.package_id.as_deref().copied())
                .collect();
            heap.collect_objects(
                schemas,
                self.arrays,
                table
                    .object_fields
                    .iter()
                    .filter_map(|&slot| object_id(env.statics.get(slot)?.get())),
                &native,
            );
            if before != heap.objects.0.len() {
                for obj in self
                    .objects
                    .iter_mut()
                    .filter(|o| table.opaque_native(o.class))
                {
                    if obj
                        .package_id
                        .as_deref()
                        .is_some_and(|id| !heap.objects.0.contains_key(id))
                    {
                        obj.package_id = None;
                        self.dirty.set(true);
                    }
                }
                if let Some(dirty) = env.static_dirty {
                    dirty.set(true);
                }
                heap.collect_arrays(env.object_schemas, self.arrays, statics);
            }
        }
    }

    fn stage_member(
        &self,
        ty: FieldType,
        word: i16,
        table: &InterfaceTable,
        members: &mut BTreeSet<usize>,
        pending: &mut Vec<usize>,
    ) -> Exec<i16> {
        if word == 0 || !ty.reference() {
            return Ok(word);
        }
        if ty.array_kind().is_some() {
            let index = usize::try_from(word)
                .ok()
                .and_then(|v| v.checked_sub(1))
                .ok_or(FAULT)?;
            let array = self.arrays.get(index).ok_or(FAULT)?;
            if index < table.static_arrays.len()
                || array.kind == ArrayKind::Reference
                || array.global
                || array.read_only
                || !array.matches_package_field(ty, table)
            {
                return Err(FAULT);
            }
            if array.package_id.is_none() {
                members.insert(index);
            }
            return Ok(word);
        }
        let child = local_child(ty, word)?;
        pending.push(child);
        Ok(child as i16 + 1)
    }

    fn published_word(
        arrays: &[HeapArray],
        ty: FieldType,
        word: i16,
        assigned: &BTreeMap<usize, u16>,
    ) -> Exec<i16> {
        if word == 0 || !ty.reference() {
            return Ok(word);
        }
        let slot = word as usize - 1;
        if ty.array_kind().is_some() {
            return arrays[slot].package_id.as_deref().copied().ok_or(FAULT);
        }
        Ok(assigned[&slot] as i16)
    }

    pub(super) fn publish_object_graph(&mut self, root: usize) -> Exec<Option<u16>> {
        if let Some(id) = self.objects.get(root).ok_or(FAULT)?.package_id.as_deref() {
            return Ok(Some(*id));
        }
        let Some(ids) = self.publish_objects(vec![root], &BTreeSet::new())? else {
            return Ok(None);
        };
        Ok(ids.get(&root).copied())
    }

    pub(super) fn publish_objects(
        &mut self,
        mut pending: Vec<usize>,
        reserved_arrays: &BTreeSet<usize>,
    ) -> Exec<Option<BTreeMap<usize, u16>>> {
        if self.environment.quota.specified() {
            self.raise_with_reason(ExceptionClass::System, 5);
            return Ok(None);
        }
        let schemas = self.environment.object_schemas.ok_or(FAULT)?;
        let table = self.environment.interfaces.ok_or(FAULT)?;
        let mut heap = self.environment.package_arrays.ok_or(FAULT)?.borrow_mut();
        self.collect_package(&mut heap);
        let mut free = (1..=MAX_OBJECTS as u16).filter(|id| !heap.objects.0.contains_key(id));
        let mut assigned = BTreeMap::new();
        let mut staged = Vec::new();
        let mut size = heap.payload_bytes();
        let mut arrays = BTreeSet::new();
        let mut previous = Vec::new();
        let mut cost = 0usize;
        while let Some(local) = pending.pop() {
            if assigned.contains_key(&local) {
                continue;
            }
            let obj = self.objects.get(local).ok_or(FAULT)?;
            if let Some(id) = obj.package_id.as_deref() {
                assigned.insert(local, *id);
                continue;
            }
            let class = obj.class.unwrap_or(u16::MAX);
            let schema = PackageObjects::class_schema(class, schemas, table).map_err(|_| FAULT)?;
            let native = table.opaque_native(obj.class);
            if native
                && self
                    .environment
                    .aids
                    .get(self.environment.current)
                    .is_none()
                || !native && schema.len() != obj.fields.len()
            {
                return Err(FAULT);
            }
            let Some(id) = free.next() else {
                drop(heap);
                self.raise_with_reason(ExceptionClass::System, 5);
                return Ok(None);
            };
            size += 2 * schema.len();
            if size > MAX_HEAP_BYTES {
                drop(heap);
                self.raise_with_reason(ExceptionClass::System, 5);
                return Ok(None);
            }
            assigned.insert(local, id);
            let mut fields = Vec::with_capacity(schema.len());
            for (&ty, slot) in schema.iter().zip(&obj.fields) {
                fields.push(self.stage_member(ty, slot.get(), table, &mut arrays, &mut pending)?);
            }
            if let Some(call) = &self.delegated {
                cost += size_of::<(usize, crate::Weak<u16>, Vec<i16>)>()
                    + obj.fields.len() * size_of::<i16>();
                if native {
                    staged.push((local, id, class, fields));
                    continue;
                }
                let mut old = call.original_object_fields(self.environment.current, local);
                if let Some(storage) = call.install_storage {
                    for (slot, word) in
                        storage.original_peer_fields(self.environment.current, local)
                    {
                        old.push((slot, word, true));
                    }
                }
                for (slot, word, installation) in old {
                    let ty = schema[slot];
                    let staged = self.stage_member(ty, word, table, &mut arrays, &mut pending)?;
                    previous.push((id, slot, staged, ty, installation));
                }
            }
            staged.push((local, id, class, fields));
        }
        // Reserve both parts of the graph before assigning any identities.
        size += arrays
            .union(reserved_arrays)
            .map(|&i| self.arrays[i].bytes.len())
            .sum::<usize>();
        if size > MAX_HEAP_BYTES
            || heap.arrays.len() + arrays.union(reserved_arrays).count() > MAX_ARRAYS
        {
            drop(heap);
            self.raise_with_reason(ExceptionClass::System, 5);
            return Ok(None);
        }
        let mut publication = Promotion { nodes: Vec::new() };
        if let Some(budget) = self
            .delegated
            .as_mut()
            .and_then(|call| call.budget.as_mut())
        {
            let charge = cost
                + usize::from(!staged.is_empty()) * size_of::<shareable::PeerUndo>()
                + previous.len() * size_of::<i16>()
                + Self::member_undo_cost(&arrays, reserved_arrays);
            if charge > *budget as usize {
                drop(heap);
                self.raise_with_reason(ExceptionClass::Transaction, 3);
                return Ok(None);
            }
            *budget -= charge as i16;
        }
        if !arrays.is_empty() {
            self.publish_member_arrays(&mut heap, &arrays, staged.first().ok_or(FAULT)?.1)?;
        }
        for (local, id, class, mut fields) in staged {
            for (&ty, w) in PackageObjects::class_schema(class, schemas, table)
                .map_err(|_| FAULT)?
                .iter()
                .zip(&mut fields)
            {
                *w = Self::published_word(self.arrays, ty, *w, &assigned)?;
            }
            let key = Shared::new(id);
            heap.objects.0.insert(
                id,
                PackageObject {
                    owner: self
                        .environment
                        .aids
                        .get(self.environment.current)
                        .map(|aid| aid.as_slice().into()),
                    id: key.clone(),
                    class,
                    fields,
                },
            );
            if self
                .delegated
                .as_ref()
                .is_some_and(|call| call.budget.is_some() || call.install_storage.is_some())
            {
                publication.nodes.push((
                    local,
                    Shared::downgrade(&key),
                    self.objects[local]
                        .fields
                        .iter()
                        .map(core::cell::Cell::get)
                        .collect(),
                ));
            }
            self.objects[local].package_id = Some(key);
            if !table.opaque_native(Some(class)) {
                for slot in &self.objects[local].fields {
                    slot.set(0);
                }
            }
            if let Some(tx) = &mut self.transaction {
                tx.package_objects.published.push((local, id));
            } else if let Some(call) = &mut self.delegated {
                call.record_new_publication(self.environment.current, local, id);
            }
        }
        if !publication.nodes.is_empty() {
            let call = self.delegated.as_mut().ok_or(FAULT)?;
            let owner = self.environment.current;
            for (id, slot, old, ty, installation) in previous {
                let word = Self::published_word(self.arrays, ty, old, &assigned)?;
                if installation {
                    if let Some(storage) = call.install_storage {
                        storage.before_peer_object_word(
                            call.foreign_package.unwrap_or(owner),
                            id,
                            slot,
                            word,
                            self.environment
                                .static_dirty
                                .is_some_and(core::cell::Cell::get),
                        );
                    }
                } else {
                    call.object_words
                        .entry((call.foreign_package, id, slot))
                        .or_insert(word);
                }
            }
            call.record_object_promotion(owner, publication, self.dirty.get());
        }
        if let Some(dirty) = self.environment.static_dirty {
            dirty.set(true);
        }
        self.dirty.set(true);
        Ok(Some(assigned))
    }

    pub(super) fn import_object(&mut self, id: u16) -> Exec<Option<Value>> {
        if let Some(local) = self
            .objects
            .iter()
            .position(|o| o.package_id.as_deref() == Some(&id))
        {
            return Ok(Some(Value::Object(local)));
        }
        let heap = self.environment.package_arrays.ok_or(FAULT)?.borrow();
        let root = heap.objects.0.get(&id).ok_or(FAULT)?;
        // Never fabricate an empty native instance in a sibling's heap.
        // The reference can be compared or forwarded but the receiver
        // firewall prevents access to the owner's private state.
        if self
            .environment
            .interfaces
            .is_some_and(|t| t.opaque_native(Some(root.class)))
        {
            let reference = library_fields::ReferenceRoot::object(root)?;
            drop(heap);
            return Ok(Some(library_fields::foreign_object(self, reference)));
        }
        if self.objects.len() >= MAX_OBJECTS || root.fields.len() * 2 > self.remaining_heap_bytes()
        {
            drop(heap);
            self.raise_with_reason(ExceptionClass::System, 5);
            return Ok(None);
        }
        let local = self.objects.len();
        self.objects.push(HeapObject {
            class: (root.class != u16::MAX).then_some(root.class),
            package_id: Some(root.id.clone()),
            fields: vec![core::cell::Cell::new(0); root.fields.len()],
            ..Default::default()
        });
        if let Some(tx) = &mut self.transaction {
            if !tx
                .peer_changes
                .iter()
                .filter_map(shareable::PeerUndo::new_publication)
                .any(|key| key == (None, id))
            {
                tx.package_objects.imported.insert(local);
            }
        } else if let Some(call) = &mut self.delegated {
            call.record_import(self.environment.current, local, id);
        }
        Ok(Some(Value::Object(local)))
    }

    pub(super) fn package_object_field(
        &mut self,
        id: u16,
        slot: usize,
        ty: FieldType,
        value: Option<Value>,
    ) -> Exec<Option<Value>> {
        let roots = self.environment.package_arrays.ok_or(FAULT)?;
        let Some(value) = value else {
            let heap = roots.borrow();
            let fields = &heap.objects.0.get(&id).ok_or(FAULT)?.fields;
            let w = *fields.get(slot).ok_or(FAULT)?;
            if ty.reference() && w != 0 {
                drop(heap);
                if let Some(kind) = ty.array_kind() {
                    return self.import_array(w, kind);
                }
                return self.import_object(w as u16);
            }
            return Ok(Some(if ty.reference() {
                Value::Null
            } else if ty == FieldType::Int {
                let [a, b] = w.to_be_bytes();
                let [c, d] = fields.get(slot + 1).ok_or(FAULT)?.to_be_bytes();
                Value::Int(i32::from_be_bytes([a, b, c, d]))
            } else {
                Value::Short(w)
            }));
        };
        if ty.reference() && self.restricted_reference(value) {
            self.raised = Some(ExceptionClass::Security);
            return Ok(None);
        }
        // Reject a full undo buffer before promoting a local object. A caller
        // may catch BUFFER_FULL and commit the rest of the transaction.
        let width = if ty == FieldType::Int { 2 } else { 1 };
        let field_range = slot..slot + width;
        roots
            .borrow()
            .objects
            .0
            .get(&id)
            .and_then(|object| object.fields.get(field_range.clone()))
            .ok_or(FAULT)?;
        let mut cost = 0;
        let owner = self
            .delegated
            .as_ref()
            .and_then(|call| call.foreign_package);
        let journal = self
            .transaction
            .as_ref()
            .map(|tx| (&tx.object_words, tx.unused_capacity))
            .or_else(|| {
                self.delegated
                    .as_ref()
                    .and_then(|call| Some((&call.object_words, call.budget?)))
            });
        if let Some((words, budget)) = journal {
            let unsaved = field_range
                .filter(|i| !words.contains_key(&(owner, id, *i)))
                .count();
            cost = (unsaved * size_of::<i16>()) as i16;
            if cost > budget {
                self.raise_with_reason(ExceptionClass::Transaction, 3);
                return Ok(None);
            }
        }
        let (word, low) = if ty.reference() {
            let w = match value {
                Value::Null => 0,
                Value::Array(index, kind)
                    if kind != ArrayKind::Reference
                        && ty.array_kind() == Some(kind)
                        && index >= self.processor.interfaces.static_arrays.len() =>
                {
                    let Some(word) = self.publish_array(index)? else {
                        return Ok(None);
                    };
                    word
                }
                Value::Object(local)
                    if matches!(ty, FieldType::Object)
                        || matches!(ty,FieldType::Helper(c) if self.accepts(MethodType::Helper(c),value))
                        || matches!(ty,FieldType::Interface(c) if self.accepts(MethodType::Interface(c),value)) =>
                {
                    let published =
                        self.publish_with_reservation(cost, |cx| cx.publish_object_graph(local));
                    let Some(key) = published? else {
                        return Ok(None);
                    };
                    key as i16
                }
                _ => return Err(FAULT),
            };
            (w, None)
        } else if ty == FieldType::Int {
            let [a, b, c, d] = value.integer()?.to_be_bytes();
            (i16::from_be_bytes([a, b]), Some(i16::from_be_bytes([c, d])))
        } else {
            let word = value.short()?;
            (
                if ty.byte() {
                    i16::from(word as i8)
                } else {
                    word
                },
                None,
            )
        };
        let mut heap = roots.borrow_mut();
        let fields = &mut heap.objects.0.get_mut(&id).ok_or(FAULT)?.fields;
        if let Some(tx) = &mut self.transaction {
            tx.unused_capacity -= cost;
        }
        if let Some(budget) = self
            .delegated
            .as_mut()
            .and_then(|call| call.budget.as_mut())
        {
            *budget -= cost;
        }
        for (dest_slot, new_word) in (slot..).zip(core::iter::once(word).chain(low)) {
            let dest = &mut fields[dest_slot];
            if let Some(tx) = &mut self.transaction {
                tx.object_words
                    .entry((owner, id, dest_slot))
                    .or_insert(*dest);
            }
            if let Some(call) = &mut self.delegated {
                if call.budget.is_some() {
                    call.object_words
                        .entry((owner, id, dest_slot))
                        .or_insert(*dest);
                }
                if let Some(storage) = call.install_storage {
                    storage.before_peer_object_word(
                        owner.unwrap_or(self.environment.current),
                        id,
                        dest_slot,
                        *dest,
                        self.environment
                            .static_dirty
                            .is_some_and(core::cell::Cell::get),
                    );
                }
            }
            *dest = new_word;
        }
        if let Some(dirty) = self.environment.static_dirty {
            dirty.set(true);
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixed_publication_counts_shared_arrays_once_and_aborts_atomically() {
        let program = Program::link(Entry::Process, &[0, 0x20, 0x7a], &[], 0x80, 0, 0).unwrap();
        let table = InterfaceTable::default();
        let schema = [(7, vec![FieldType::IntArray; 2])].into();
        let members = [
            pack_object(FieldType::IntArray, 2).unwrap(),
            pack_object(FieldType::Object, 1).unwrap(),
        ];
        let bytes: Vec<_> = members.into_iter().flat_map(i16::to_be_bytes).collect();
        for extra in [0, 4] {
            let package = core::cell::RefCell::new(PackageArrays::default());
            let fields = InstanceFields {
                slots: &[],
                pins: &mut vec![],
                engines: &mut vec![],
                objects: &mut vec![HeapObject {
                    class: Some(7),
                    fields: vec![2.into(), 2.into()],
                    ..Default::default()
                }],
                arrays: &mut vec![
                    HeapArray {
                        kind: ArrayKind::Reference,
                        bytes: bytes.clone(),
                        ..Default::default()
                    },
                    HeapArray {
                        kind: ArrayKind::Int,
                        bytes: vec![0; MAX_HEAP_BYTES - 8 + extra],
                        ..Default::default()
                    },
                ],
            };
            let dirty = false.into();
            let mut cx = program.instance_execution(
                fields,
                &dirty,
                AppletEnvironment {
                    package_arrays: Some(&package),
                    interfaces: Some(&table),
                    object_schemas: Some(&schema),
                    ..Default::default()
                },
                &mut [],
                0,
            );
            cx.begin_transaction();
            let result = cx.publish_array(0).unwrap();
            if extra == 0 {
                let root = result.unwrap();
                let heap = package.borrow();
                assert_eq!(heap.payload_bytes(), MAX_HEAP_BYTES);
                assert_eq!(heap.arrays.len(), 2);
                let child = *cx.arrays[1].package_id.as_deref().unwrap();
                assert_eq!(heap.objects.0[&1].fields, [child, child]);
                assert_eq!(&heap.arrays[&root].bytes[..2], &child.to_be_bytes());
                assert_eq!(&heap.arrays[&root].bytes[2..], &handle(1).to_be_bytes());
                drop(heap);
                assert!(matches!(
                    cx.package_object_field(1, 0, FieldType::IntArray, None),
                    Ok(Some(Value::Array(1, ArrayKind::Int)))
                ));
                cx.abort_transaction().unwrap();
            } else {
                assert_eq!(result, None);
                assert_eq!(cx.raised, Some(ExceptionClass::System));
            }
            assert!(!package.borrow().has_roots());
            assert!(cx.arrays.iter().all(|a| a.package_id.is_none()));
            assert_eq!(cx.arrays[0].bytes, bytes);
            assert!(cx.objects[0].package_id.is_none());
            assert!(cx.objects[0].fields.iter().all(|w| w.get() == 2));
        }
    }

    #[test]
    fn package_collection_preserves_rooted_cycles_and_reclaims_detached_cycles() {
        let class = 7;
        let schema = [(class, vec![FieldType::Helper(class)])].into();
        let mut heap = PackageArrays::default();
        for (id, next) in [(1, 2), (2, 1), (3, 4), (4, 3)] {
            heap.objects.0.insert(
                id,
                PackageObject {
                    owner: None,
                    id: Shared::new(id),
                    class,
                    fields: vec![next],
                },
            );
        }
        let local_proxy = heap.objects.0[&1].id.clone();
        heap.collect_objects(&schema, &[], core::iter::empty(), &BTreeSet::new());
        assert_eq!(heap.objects.0.keys().copied().collect::<Vec<_>>(), [1, 2]);
        drop(local_proxy);
        let array = HeapArray {
            package_id: Some(Shared::new(-1)),
            kind: ArrayKind::Reference,
            bytes: handle(2).to_be_bytes().into(),
            ..Default::default()
        };
        heap.collect_objects(&schema, &[array], core::iter::empty(), &BTreeSet::new());
        assert_eq!(heap.objects.0.len(), 2);
        let table = InterfaceTable::default();
        let ty = FieldType::Helper(class);
        assert!(heap.valid_object_root(0, ty, &table));
        assert!(heap.valid_object_root(handle(1), ty, &table));
        assert!(!heap.valid_object_root(handle(1), FieldType::Helper(class + 1), &table));
        assert!(!heap.valid_object_root(-1, ty, &table));
        assert!(!heap.valid_object_root(handle(3), ty, &table));
        heap.collect_objects(
            &schema,
            &[],
            object_id(handle(1)).into_iter(),
            &BTreeSet::new(),
        );
        assert_eq!(heap.objects.0.len(), 2);
        heap.collect_objects(&schema, &[], core::iter::empty(), &BTreeSet::new());
        assert!(heap.objects.0.is_empty());
    }
}
