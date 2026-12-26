//! Package identities for persistent arrays. Shared reference elements may name
//! fixed CAP roots by slot or dynamically allocated primitive arrays by package ID.
use super::{
    ArrayKind, Exec, Execution, FieldType, HeapArray, InterfaceTable, Lifetime, Value, FAULT,
    MAX_ARRAYS, MAX_HEAP_BYTES,
};
use crate::{Error, Result, Shared};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec,
    vec::Vec,
};
use core::cell::Cell;

#[derive(Default, Clone)]
pub(crate) struct PackageArrays {
    pub(super) arrays: BTreeMap<i16, HeapArray>,
    owners: BTreeMap<i16, Shared<[u8]>>,
    pub(super) objects: super::package_objects::PackageObjects,
}

#[derive(Clone, Copy)]
pub struct ElementUndo {
    pub(crate) bytes: [u8; 4],
    pub(crate) private_reference: bool,
}

#[derive(Clone)]
struct ArrayView {
    slot: usize,
    identity: crate::Weak<i16>,
    local_bytes: Option<Vec<u8>>,
}

#[derive(Clone)]
pub struct ArrayPromotion {
    views: Vec<ArrayView>,
    // Object promotions are undone as a group. If the group survives
    // through an alias, its primitive members must keep their identities.
    object_group: Option<u16>,
}
impl ArrayPromotion {
    pub(crate) fn undo(
        self,
        arrays: &mut [HeapArray],
        heap: &mut PackageArrays,
        backup: &super::BackupReferences,
    ) {
        let mut ids = BTreeSet::new();
        let mut aliased = self
            .object_group
            .is_some_and(|id| heap.objects.0.contains_key(&id));
        for item in &self.views {
            let Some(id) = arrays.get(item.slot).and_then(|v| v.package_id.as_ref()) else {
                return;
            };
            aliased |= backup.live(id) > 2;
            if !crate::Weak::ptr_eq(&item.identity, &Shared::downgrade(id)) {
                return;
            }
            ids.insert(**id);
        }
        if aliased
            || heap
                .arrays
                .iter()
                .filter(|(id, _)| !ids.contains(id))
                .flat_map(|(_, a)| a.nested_ids())
                .any(|id| ids.contains(&id))
        {
            for item in self.views {
                heap.load(&mut arrays[item.slot]);
            }
            return;
        }
        for item in self.views {
            let array = &mut arrays[item.slot];
            if let Some(id) = array.package_id.take() {
                heap.discard(*id);
            }
            if let Some(bytes) = item.local_bytes {
                array.bytes = bytes;
            }
        }
    }
}

impl PackageArrays {
    pub(super) fn collect_arrays(
        &mut self,
        schemas: Option<&BTreeMap<u16, Vec<FieldType>>>,
        views: &[HeapArray],
        statics: impl Iterator<Item = i16>,
    ) {
        let mut reachable = BTreeSet::new();
        let mut scan = Vec::new();
        for (&id, root) in &self.arrays {
            if root
                .package_id
                .as_ref()
                .is_some_and(|key| Shared::strong_count(key) > 1)
            {
                scan.push(id);
            }
        }
        for view in views {
            scan.extend(view.nested_ids());
        }
        scan.extend(statics);
        // Object fields hold IDs, not strong references. Include these
        // edges before recycling IDs, even if there is no instance view.
        for obj in self.objects.0.values() {
            if obj.class == u16::MAX {
                continue;
            }
            let Some(schema) = schemas.and_then(|s| s.get(&obj.class)) else {
                // A sibling module's classes may not be visible here.
                return;
            };
            scan.extend(
                schema.iter().zip(&obj.fields).filter_map(|(ty, &word)| {
                    (ty.array_kind().is_some() && word < 0).then_some(word)
                }),
            );
        }
        while let Some(id) = scan.pop() {
            if reachable.insert(id) {
                if let Some(root) = self.arrays.get(&id) {
                    scan.extend(root.nested_ids());
                }
            }
        }
        self.arrays.retain(|id, _| reachable.contains(id));
        self.owners.retain(|id, _| self.arrays.contains_key(id));
    }

    pub(super) fn discard(&mut self, id: i16) {
        self.arrays.remove(&id);
        self.owners.remove(&id);
    }

    pub(crate) fn discard_view(&mut self, view: &HeapArray) {
        if let Some(id) = view.package_id.as_deref() {
            if self
                .arrays
                .get(id)
                .is_some_and(|root| root.same_package_object(view))
            {
                self.discard(*id);
            }
        }
    }

    pub(crate) fn restore_byte(&mut self, id: i16, offset: usize, byte: u8) {
        // The failed installer may already have restored its package snapshot,
        // removing roots created by the installing callback.
        if let Some(root) = self.arrays.get_mut(&id) {
            root.bytes[offset] = byte;
        }
    }

    pub(crate) fn load(&self, view: &mut HeapArray) {
        if let Some(root) = view
            .package_id
            .as_deref()
            .and_then(|id| self.arrays.get(id))
            .filter(|root| view.same_package_object(root))
        {
            view.bytes.clone_from(&root.bytes);
        }
    }

    pub(crate) fn load_views(&self, views: &mut [HeapArray]) {
        for view in views {
            self.load(view);
        }
    }

    pub(crate) fn save(&mut self, view: &HeapArray) -> bool {
        let Some(root) = view
            .package_id
            .as_deref()
            .and_then(|id| self.arrays.get_mut(id))
        else {
            return false;
        };
        if !view.same_package_object(root) || view.bytes == root.bytes {
            return false;
        }
        root.bytes.clone_from(&view.bytes);
        true
    }

    pub(crate) fn accepts(&self, word: i16, ty: FieldType, interfaces: &InterfaceTable) -> bool {
        self.arrays
            .get(&word)
            .is_some_and(|a| a.matches_package_field(ty, interfaces))
    }

    pub(crate) fn has_roots(&self) -> bool {
        !self.arrays.is_empty() || !self.objects.0.is_empty()
    }

    pub(crate) fn preserve_live_identities(&mut self, old: &Self) -> Result<()> {
        for (id, object) in &old.objects.0 {
            if Shared::strong_count(&object.id) > 1 {
                let restored = self.objects.0.get_mut(id).ok_or(Error::Encoding)?;
                if restored.class != object.class || restored.owner != object.owner {
                    return Err(Error::Encoding);
                }
                restored.id = object.id.clone();
            }
        }
        for (&id, old_array) in &old.arrays {
            let Some(identity) = old_array.package_id.as_ref() else {
                return Err(Error::Encoding);
            };
            if Shared::strong_count(identity) > 1 {
                // A view or a library field already points to this allocation.
                // Restoring a package must preserve its identity and array length.
                let new_array = self.arrays.get_mut(&id).ok_or(Error::Encoding)?;
                if self.owners.get(&id) != old.owners.get(&id)
                    || new_array.lifetime != old_array.lifetime
                    || new_array.kind != old_array.kind
                    || new_array.component != old_array.component
                    || new_array.bytes.len() != old_array.bytes.len()
                {
                    return Err(Error::Encoding);
                }
                new_array.package_id = Some(identity.clone());
            }
        }
        Ok(())
    }

    pub(crate) fn clear_transients(&mut self, clear: impl Fn(Lifetime) -> bool) {
        for root in self.arrays.values_mut().filter(|a| clear(a.lifetime)) {
            root.bytes.fill(0);
        }
    }

    pub(crate) fn resume_array(&mut self, id: i16, bytes: &[u8]) {
        self.arrays
            .get_mut(&id)
            .expect("validated suspension record")
            .bytes
            .copy_from_slice(bytes);
    }

    pub(crate) fn valid_suspended_elements(
        &self,
        array: &HeapArray,
        bytes: &[u8],
        interfaces: &InterfaceTable,
    ) -> bool {
        if array.kind != ArrayKind::Reference {
            return true;
        }
        bytes.as_chunks::<2>().0.iter().all(|b| {
            let word = i16::from_be_bytes(*b);
            if word >= 0 {
                interfaces.stable_array_element(None, word)
            } else if let Some(id) = super::package_graph::object_id(word) {
                self.objects.0.contains_key(&id)
            } else {
                self.arrays.contains_key(&word)
            }
        })
    }

    pub(crate) fn owned_transient_arrays<'a>(
        &'a self,
        owner: &'a [u8],
    ) -> impl Iterator<Item = (i16, &'a HeapArray)> {
        self.arrays.iter().filter_map(move |(&id, a)| {
            (a.lifetime != Lifetime::Persistent
                && self.owner(id).map(|a| a.as_ref()) == Some(owner))
            .then_some((id, a))
        })
    }

    pub(super) fn owner(&self, id: i16) -> Option<&Shared<[u8]>> {
        self.owners.get(&id)
    }

    pub(crate) fn root_identity(
        &self,
        owner: &[u8],
        id: i16,
        ty: FieldType,
        table: &InterfaceTable,
    ) -> Result<super::library_fields::RootIdentity> {
        use super::library_fields::RootIdentity;
        if let Some(id) = super::package_graph::object_id(id) {
            let obj = self.objects.0.get(&id).ok_or(Error::Encoding)?;
            let assignable = match ty {
                FieldType::Object => true,
                FieldType::Helper(class) => table.is_subclass(obj.class, class),
                FieldType::Interface(interface) => table
                    .implementations
                    .contains_key(&(Some(obj.class), interface)),
                _ => false,
            };
            if !assignable || obj.owner.as_deref() != Some(owner) {
                return Err(Error::Encoding);
            }
            return Ok(RootIdentity::Object(obj.id.clone()));
        }
        if self.owner(id).map(|a| a.as_ref()) != Some(owner) {
            return Err(Error::Encoding);
        }
        self.arrays
            .get(&id)
            .filter(|a| ty == FieldType::Object || a.matches_package_field(ty, table))
            .and_then(|a| {
                Some(RootIdentity::Array(
                    a.package_id.clone()?,
                    a.kind,
                    a.lifetime,
                ))
            })
            .ok_or(Error::Encoding)
    }

    pub(crate) fn encode(&self, output: &mut Vec<u8>) {
        if self.arrays.is_empty() {
            self.objects.encode(output);
            return;
        }
        output.extend(b"JCP1");
        output.extend((self.arrays.len() as u16).to_be_bytes());
        for (id, array) in &self.arrays {
            output.extend(id.to_be_bytes());
            let owner = self.owner(*id);
            let mut tag = array.kind as u8 | array.lifetime as u8;
            if array.component.is_some() {
                tag |= 8;
            }
            if owner.is_some() {
                tag |= 4;
            }
            output.push(tag);
            if let Some(owner) = owner {
                output.push(owner.len() as u8);
                output.extend_from_slice(owner);
            }
            if let Some(component) = array.component {
                output.extend(component.to_be_bytes());
            }
            array.write_snapshot_length(output);
            if array.lifetime == Lifetime::Persistent {
                output.extend(&array.bytes);
            }
        }
        self.objects.encode(output);
    }

    pub(crate) fn decode(
        input: &[u8],
        schemas: &BTreeMap<u16, Vec<FieldType>>,
        fields: &[(usize, FieldType)],
        library_array_types: &[FieldType],
        interfaces: &InterfaceTable,
    ) -> Result<Self> {
        if input.is_empty() || input.starts_with(b"JCO1") {
            return Ok(Self {
                arrays: BTreeMap::new(),
                owners: BTreeMap::new(),
                objects: super::package_objects::PackageObjects::decode(
                    input,
                    schemas,
                    interfaces,
                    MAX_HEAP_BYTES,
                    &BTreeMap::new(),
                )?,
            });
        }
        let (count, mut input) = input
            .strip_prefix(b"JCP1")
            .and_then(|s| s.split_first_chunk::<2>())
            .ok_or(Error::Encoding)?;
        let count = usize::from(u16::from_be_bytes(*count));
        if !(1..=MAX_ARRAYS).contains(&count) {
            return Err(Error::Encoding);
        }
        // An instance may retain an array view after the package object
        // field changes. Check possible field types even for those old views.
        let mut member_arrays = BTreeSet::new();
        if fields
            .iter()
            .map(|f| &f.1)
            .chain(library_array_types)
            .any(|ty| ty.ordinary_object() || matches!(ty, FieldType::TypedArray(_)))
        {
            member_arrays.extend(schemas.values().flatten().filter_map(|ty| {
                let kind = ty.array_kind()?;
                (kind != ArrayKind::Reference).then_some(kind as u8)
            }));
        }
        let mut heap = BTreeMap::new();
        let mut owners = BTreeMap::new();
        let mut total = 0;
        for _ in 0..count {
            let ([hi, lo, tag], tail) = input.split_first_chunk::<3>().ok_or(Error::Encoding)?;
            let id = i16::from_be_bytes([*hi, *lo]);
            let tail = if tag & 4 != 0 {
                let (n, tail) = tail.split_first().ok_or(Error::Encoding)?;
                if !(5..=16).contains(n) {
                    return Err(Error::Encoding);
                }
                let (aid, rest) = tail
                    .split_at_checked(usize::from(*n))
                    .ok_or(Error::Encoding)?;
                owners.insert(id, Shared::from(aid));
                rest
            } else {
                tail
            };
            let lifetime = Lifetime::from_tag(tag & 3).ok_or(Error::Encoding)?;
            let tag = tag & !7;
            let kind = match tag {
                0 => ArrayKind::Byte,
                0x40 => ArrayKind::Boolean,
                0x80 => ArrayKind::Short,
                0x10 => ArrayKind::Int,
                0xc0 | 0xc8 => ArrayKind::Reference,
                _ => return Err(Error::Encoding),
            };
            let (component, tail) = if tag == 0xc8 {
                let (encoded, tail) = tail.split_first_chunk::<2>().ok_or(Error::Encoding)?;
                let id = u16::from_be_bytes(*encoded);
                if !interfaces.array_components.contains_key(&id) {
                    return Err(Error::Encoding);
                }
                (Some(id), tail)
            } else {
                (None, tail)
            };
            let mut tail = tail;
            let len = kind.read_snapshot_length(&mut tail)?;
            total += len;
            if !(-(MAX_ARRAYS as i16)..=-1).contains(&id)
                || total > MAX_HEAP_BYTES
                || len % kind.width() != 0
                || len / kind.width() > i16::MAX as usize
                || heap.contains_key(&id)
            {
                return Err(Error::Encoding);
            }
            if lifetime != Lifetime::Persistent
                && (component.is_some() || !owners.contains_key(&id))
            {
                return Err(Error::Encoding);
            }
            let (bytes, tail) = if lifetime == Lifetime::Persistent {
                let (bytes, tail) = tail.split_at_checked(len).ok_or(Error::Encoding)?;
                (bytes.to_vec(), tail)
            } else {
                (vec![0; len], tail)
            };
            if !interfaces.stable_array_elements(kind, component, &bytes) {
                return Err(Error::Encoding);
            }
            let root = HeapArray {
                component,
                package_id: Some(Shared::new(id)),
                kind,
                bytes,
                lifetime,
                ..Default::default()
            };
            if !member_arrays.contains(&(kind as u8))
                && !fields
                    .iter()
                    .map(|(_, ty)| ty)
                    .chain(library_array_types)
                    .any(|ty| {
                        *ty == FieldType::Object
                            || root.matches_package_field(*ty, interfaces)
                            || (*ty == FieldType::ObjectArray && root.kind != ArrayKind::Reference)
                    })
            {
                return Err(Error::Encoding);
            }
            heap.insert(id, root);
            input = tail;
        }
        let objects = super::package_objects::PackageObjects::decode(
            input,
            schemas,
            interfaces,
            MAX_HEAP_BYTES - total,
            &heap,
        )?;
        for root in heap.values() {
            for child in root.nested_ids() {
                if let Some(id) = super::package_graph::object_id(child) {
                    let target = objects.0.get(&id).ok_or(Error::Encoding)?;
                    if root.component.is_some_and(|c| {
                        interfaces.array_components.get(&c).is_none_or(|t| {
                            !interfaces
                                .reference_assignable(super::MethodType::Helper(target.class), *t)
                        })
                    }) {
                        return Err(Error::Encoding);
                    }
                } else if root.component.is_some() || !heap.contains_key(&child) {
                    return Err(Error::Encoding);
                }
            }
        }
        Ok(Self {
            arrays: heap,
            owners,
            objects,
        })
    }

    pub(crate) fn validate_views(&self, views: &[HeapArray]) -> Result<()> {
        let mut seen = alloc::collections::BTreeSet::new();
        for view in views {
            if let Some(id) = self.bind(view)? {
                if !seen.insert(*id) {
                    return Err(Error::Encoding);
                }
            }
        }
        Ok(())
    }

    pub(crate) fn bind_views(&self, views: &mut [HeapArray]) -> Result<()> {
        for view in views {
            view.package_id = self.bind(view)?;
            self.load(view);
        }
        Ok(())
    }

    fn bind(&self, view: &HeapArray) -> Result<Option<Shared<i16>>> {
        let Some(id) = view.package_id.as_deref() else {
            return Ok(None);
        };
        let root = self.arrays.get(id).ok_or(Error::Encoding)?;
        if root.lifetime != view.lifetime
            || root.kind != view.kind
            || root.component != view.component
            || root.bytes.len() != view.bytes.len()
        {
            return Err(Error::Encoding);
        }
        Ok(root.package_id.clone())
    }
}

impl Execution<'_> {
    fn assign_array_ids(
        &mut self,
        heap: &PackageArrays,
        pending: &BTreeSet<usize>,
        grouped: bool,
    ) -> Vec<ArrayView> {
        let mut original_views = Vec::new();
        let ids: Vec<_> = (-(MAX_ARRAYS as i16)..=-1)
            .rev()
            .filter(|id| !heap.arrays.contains_key(id))
            .take(pending.len())
            .collect();
        for (&slot, id) in pending.iter().zip(ids) {
            let identity = Shared::new(id);
            if grouped {
                let array = &self.arrays[slot];
                original_views.push(ArrayView {
                    slot,
                    identity: Shared::downgrade(&identity),
                    local_bytes: (array.kind == ArrayKind::Reference).then(|| array.bytes.clone()),
                });
            } else {
                self.journal_array_promotion(slot, &identity);
            }
            self.arrays[slot].package_id = Some(identity);
            if let Some(tx) = self.transaction.as_mut() {
                tx.published_arrays.push((slot, id));
            }
        }
        original_views
    }

    fn save_array_roots(&self, heap: &mut PackageArrays, pending: &BTreeSet<usize>) -> Exec<()> {
        let env = self.environment;
        for &slot in pending {
            let a = &self.arrays[slot];
            // A package view may next be published by a different instance of
            // this package. Its allocating applet continues to own the array.
            if let Some(aid) = env.aids.get(env.current) {
                heap.owners.insert(
                    *a.package_id.as_deref().ok_or(FAULT)?,
                    aid.as_slice().into(),
                );
            }
            heap.arrays
                .insert(*a.package_id.as_deref().ok_or(FAULT)?, a.clone());
        }
        Ok(())
    }

    pub(super) fn member_undo_cost(members: &BTreeSet<usize>, reserved: &BTreeSet<usize>) -> usize {
        if members.is_empty() {
            return 0;
        }
        size_of::<super::shareable::PeerUndo>()
            + members.difference(reserved).count() * size_of::<ArrayView>()
    }

    pub(super) fn publish_member_arrays(
        &mut self,
        heap: &mut PackageArrays,
        members: &BTreeSet<usize>,
        object: u16,
    ) -> Exec<()> {
        let grouped = self
            .delegated
            .as_ref()
            .is_some_and(|c| c.budget.is_some() || c.install_storage.is_some());
        let views = self.assign_array_ids(heap, members, grouped);
        if let Some(call) = self.delegated.as_mut().filter(|_| grouped) {
            call.record_array_graph(
                self.environment.current,
                ArrayPromotion {
                    views,
                    object_group: Some(object),
                },
                self.dirty.get(),
            );
        }
        self.save_array_roots(heap, members)
    }

    pub(super) fn publish_array(&mut self, index: usize) -> Exec<Option<i16>> {
        let array = self.arrays.get(index).ok_or(FAULT)?;
        if let Some(id) = &array.package_id {
            return Ok(Some(**id));
        }
        if !array.publishable() {
            return Err(FAULT);
        }
        let table = &self.processor.interfaces;
        let mut pending = BTreeSet::from([index]);
        let mut replacements = Vec::new();
        let mut object_refs = Vec::new();
        let mut scan = vec![index];
        let mut before = Vec::new();
        while let Some(local) = scan.pop() {
            let array = &self.arrays[local];
            if array.kind != ArrayKind::Reference {
                continue;
            }
            let mut slots: Vec<_> = array
                .bytes
                .as_chunks::<2>()
                .0
                .iter()
                .enumerate()
                .map(|(pos, bytes)| (pos, i16::from_be_bytes(*bytes), None))
                .collect();
            if let Some(call) = &self.delegated {
                for (pos, word, install) in
                    call.reference_array_originals(self.environment.current, local)
                {
                    slots.push((pos, word, Some(install)));
                }
            }
            for (position, word, original) in slots {
                if word >= 0 && table.stable_array_element(array.component, word) {
                    if let Some(install) = original {
                        before.push((local, position, word, install));
                    }
                    continue;
                }
                if let Some(Value::Object(obj)) = Value::unpack_reference(word) {
                    object_refs.push((local, position, obj, original));
                    continue;
                }
                let Some(Value::Array(child, _)) = Value::unpack_reference(word) else {
                    return Err(FAULT);
                };
                let nested = self.arrays.get(child).ok_or(FAULT)?;
                if array.component.is_some() || !nested.publishable() {
                    return Err(FAULT);
                }
                if nested.package_id.is_none() && pending.insert(child) {
                    scan.push(child);
                }
                replacements.push((local, position, child, original));
            }
        }
        let env = self.environment;
        // GP instance quotas account for instance-owned storage. Transferring
        // ownership to the package would drop that charge when the local view
        // becomes unreachable.
        if env.quota.specified() {
            self.raise_with_reason(super::ExceptionClass::System, 5);
            return Ok(None);
        }
        let heap = env.package_arrays.ok_or(FAULT)?;
        // For mixed graphs publish_objects checks the union once.
        if object_refs.is_empty() {
            let added = pending
                .iter()
                .map(|&i| self.arrays[i].bytes.len())
                .sum::<usize>();
            let mut heap = heap.borrow_mut();
            self.collect_package(&mut heap);
            if heap.arrays.len() + pending.len() > MAX_ARRAYS
                || heap.payload_bytes() + added > MAX_HEAP_BYTES
            {
                drop(heap);
                self.raise_with_reason(super::ExceptionClass::System, 5);
                return Ok(None);
            }
        }
        let grouped = self.arrays[index].kind == ArrayKind::Reference
            && self
                .delegated
                .as_ref()
                .is_some_and(|c| c.budget.is_some() || c.install_storage.is_some());
        let mut reserve = 0;
        if grouped {
            reserve = size_of::<super::shareable::PeerUndo>()
                + pending
                    .iter()
                    .map(|&slot| {
                        size_of::<ArrayView>()
                            + if self.arrays[slot].kind == ArrayKind::Reference {
                                self.arrays[slot].bytes.len()
                            } else {
                                0
                            }
                    })
                    .sum::<usize>();
            let budget = self
                .delegated
                .as_mut()
                .and_then(|call| call.budget.as_mut());
            if let Some(budget) = budget {
                if reserve > *budget as usize {
                    self.raise_with_reason(super::ExceptionClass::Transaction, 3);
                    return Ok(None);
                }
                *budget -= reserve as i16;
            }
        }
        let mut object_words = Vec::with_capacity(object_refs.len());
        if !object_refs.is_empty() {
            let result = self.publish_objects(
                object_refs.iter().map(|&(_, _, obj, _)| obj).collect(),
                &pending,
            );
            if !matches!(result, Ok(Some(_))) {
                if let Some(budget) = self.delegated.as_mut().and_then(|c| c.budget.as_mut()) {
                    *budget += reserve as i16;
                }
            }
            let Some(keys) = result? else { return Ok(None) };
            // A primitive array may be reached both through a newly
            // published object and as a direct element of this array.
            pending.retain(|&slot| self.arrays[slot].package_id.is_none());
            object_words.extend(object_refs.into_iter().map(|(local, pos, obj, old)| {
                (local, pos, super::package_graph::handle(keys[&obj]), old)
            }));
        }
        let mut heap = heap.borrow_mut();
        let original_views = self.assign_array_ids(&heap, &pending, grouped);
        object_words.extend(replacements.into_iter().map(|(local, pos, child, old)| {
            (
                local,
                pos,
                **self.arrays[child]
                    .package_id
                    .as_ref()
                    .expect("published child"),
                old,
            )
        }));
        for (local, pos, word, old) in object_words {
            if let Some(install) = old {
                before.push((local, pos, word, install));
            } else {
                self.arrays[local].bytes.as_chunks_mut::<2>().0[pos] = word.to_be_bytes();
            }
        }
        if grouped {
            let call = self.delegated.as_mut().ok_or(FAULT)?;
            for (local, pos, word, install) in before {
                let id = **self.arrays[local].package_id.as_ref().ok_or(FAULT)?;
                for (byte_index, byte) in word.to_be_bytes().into_iter().enumerate() {
                    let offset = pos * 2 + byte_index;
                    if install {
                        if let Some(store) = call.install_storage {
                            store.before_peer_package_byte(
                                call.foreign_package.unwrap_or(env.current),
                                id,
                                offset,
                                byte,
                                env.static_dirty.is_some_and(Cell::get),
                            );
                        }
                    } else {
                        call.package_bytes
                            .entry((call.foreign_package, id, offset))
                            .or_insert(byte);
                    }
                }
            }
            call.record_array_graph(
                env.current,
                ArrayPromotion {
                    views: original_views,
                    object_group: None,
                },
                self.dirty.get(),
            );
        }
        self.save_array_roots(&mut heap, &pending)?;
        let id = *self.arrays[index].package_id.as_deref().ok_or(FAULT)?;
        self.dirty.set(true);
        Ok(Some(id))
    }

    pub(super) fn import_array_element(&mut self, word: i16) -> Exec<Option<Value>> {
        if let Some(id) = super::package_graph::object_id(word) {
            return self.import_object(id);
        }
        let kind = self
            .environment
            .package_arrays
            .ok_or(FAULT)?
            .borrow()
            .arrays
            .get(&word)
            .ok_or(FAULT)?
            .kind;
        self.import_array(word, kind)
    }

    pub(super) fn import_array(&mut self, word: i16, kind: ArrayKind) -> Exec<Option<Value>> {
        let heap = self.environment.package_arrays.ok_or(FAULT)?.borrow();
        let root = heap
            .arrays
            .get(&word)
            .filter(|a| a.kind == kind)
            .ok_or(FAULT)?;
        if let Some(index) = self.arrays.iter().position(|a| a.same_package_object(root)) {
            return Ok(Some(Value::Array(index, kind)));
        }
        let root = self
            .environment
            .pending_package_arrays
            .iter()
            .find(|a| a.same_package_object(root))
            .unwrap_or(root);
        if self.application_array_count() >= MAX_ARRAYS
            || root.bytes.len() > self.remaining_heap_bytes()
        {
            drop(heap);
            self.raise_with_reason(super::ExceptionClass::System, 5);
            return Ok(None);
        }
        let index = self.arrays.len();
        // A local view first encountered after beginTransaction represents an
        // already existing object. Its bytes and identity survive an abort.
        if let Some(tx) = self.transaction.as_mut() {
            // Reading a reference is not a conditional update (JCRE §7.8).
            // Rollback images of imported views are bounded by the per-instance
            // heap and slot limits above, even for imports after beginTransaction.
            let mut original = root.bytes.clone();
            for (&(_, _, offset), &byte) in tx
                .package_bytes
                .range((None, word, 0)..=(None, word, usize::MAX))
            {
                original[offset] = byte;
            }
            tx.imported_arrays.insert(index, original);
        }
        self.arrays.push(root.clone());
        Ok(Some(Value::Array(index, kind)))
    }
}

impl InterfaceTable {
    pub(crate) fn stable_array_elements(
        &self,
        kind: ArrayKind,
        component: Option<u16>,
        bytes: &[u8],
    ) -> bool {
        kind != ArrayKind::Reference
            || bytes
                .as_chunks::<2>()
                .0
                .iter()
                .all(|word| self.stable_array_element(component, i16::from_be_bytes(*word)))
    }

    pub(super) fn stable_array_element(&self, component: Option<u16>, word: i16) -> bool {
        if word < 0 {
            return component.is_none() || super::package_graph::object_id(word).is_some();
        }
        if word == 0 {
            return true;
        }
        let Some(Value::Array(id, kind)) = Value::unpack_reference(word) else {
            return false;
        };
        component.is_none()
            && self
                .static_arrays
                .get(id)
                .is_some_and(|root| root.ty.array_kind() == Some(kind))
    }
}

impl HeapArray {
    fn publishable(&self) -> bool {
        !self.read_only && !self.global
    }

    pub(super) fn nested_ids(&self) -> impl Iterator<Item = i16> + '_ {
        let bytes = if self.package_id.is_some() && self.kind == ArrayKind::Reference {
            &self.bytes[..]
        } else {
            &[]
        };
        bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|w| i16::from_be_bytes(*w))
            .filter(|w| *w < 0)
    }

    pub(super) fn matches_package_field(&self, ty: FieldType, interfaces: &InterfaceTable) -> bool {
        ty.array_kind() == Some(self.kind)
            && match ty {
                FieldType::TypedArray(bound) => self
                    .component
                    .is_some_and(|c| interfaces.component_assignable(c, bound)),
                _ => true,
            }
    }
    pub(super) fn same_package_object(&self, other: &Self) -> bool {
        self.package_id
            .as_ref()
            .zip(other.package_id.as_ref())
            .is_some_and(|(a, b)| Shared::ptr_eq(a, b))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn member_undo_preserves_arrays_only_while_promoted_objects_survive() {
        let mut heap = PackageArrays::default();
        let mut views = [HeapArray {
            package_id: Some(Shared::new(-1)),
            bytes: vec![7],
            ..Default::default()
        }];
        heap.arrays.insert(-1, views[0].clone());
        heap.objects.0.insert(
            1,
            super::super::package_objects::PackageObject {
                owner: None,
                id: Shared::new(1),
                class: 17,
                fields: vec![-1],
            },
        );
        let undo = ArrayPromotion {
            views: vec![ArrayView {
                slot: 0,
                identity: Shared::downgrade(views[0].package_id.as_ref().unwrap()),
                local_bytes: None,
            }],
            object_group: Some(1),
        };
        undo.clone()
            .undo(&mut views, &mut heap, &Default::default());
        assert!(views[0].same_package_object(&heap.arrays[&-1]));
        heap.objects.0.clear();
        undo.undo(&mut views, &mut heap, &Default::default());
        assert!(heap.arrays.is_empty());
        assert!(views[0].package_id.is_none());
        assert_eq!(views[0].bytes, [7]);
    }

    #[test]
    fn primitive_arrays_survive_object_field_round_trip_and_collection() {
        for ty in [
            FieldType::BooleanArray,
            FieldType::ByteArray,
            FieldType::ShortArray,
            FieldType::IntArray,
        ] {
            let kind = ty.array_kind().unwrap();
            let schemas = BTreeMap::from([(17, vec![ty, FieldType::Short])]);
            let fields = [(0, FieldType::Helper(17))];
            let table = InterfaceTable::default();
            let mut encoded = b"JCP1".to_vec();
            encoded.extend([0, 2]);
            for id in [-2i16, -1] {
                encoded.extend(id.to_be_bytes());
                encoded.extend([kind as u8, 0, 1]);
                encoded.resize(encoded.len() + kind.width(), 0);
            }
            // The short has the same bits as a package ID, but is not an edge.
            encoded.extend(b"JCO1");
            encoded.extend([0, 1, 0, 1, 0, 17, 0xff, 0xff, 0xff, 0xfe]);
            let mut heap = PackageArrays::decode(&encoded, &schemas, &fields, &[], &table).unwrap();
            let mut snapshot = Vec::new();
            heap.encode(&mut snapshot);
            assert_eq!(snapshot, encoded);
            heap.collect_arrays(Some(&schemas), &[], core::iter::empty());
            assert_eq!(heap.arrays.keys().copied().collect::<Vec<_>>(), [-1]);
            heap.objects.0.get_mut(&1).unwrap().fields[0] = 0;
            heap.collect_arrays(Some(&schemas), &[], core::iter::empty());
            assert!(heap.arrays.is_empty());
        }
    }

    #[test]
    fn package_object_array_edges_must_target_matching_primitive_arrays() {
        let table = InterfaceTable::default();
        // Allow any package root so only the object's edge is under test.
        let fields = [(0, FieldType::Object)];
        let decode = |ty, id: i16, kind: Option<ArrayKind>| {
            let schemas = BTreeMap::from([(17, vec![ty])]);
            let mut input = Vec::new();
            if let Some(kind) = kind {
                input.extend(b"JCP1");
                input.extend([0, 1, 0xff, 0xff, kind as u8, 0, 0]);
            }
            input.extend(b"JCO1");
            input.extend([0, 1, 0, 1, 0, 17]);
            input.extend(id.to_be_bytes());
            PackageArrays::decode(&input, &schemas, &fields, &[], &table).map(|_| ())
        };
        assert_eq!(decode(FieldType::ByteArray, 0, None), Ok(()));
        for (ty, word, kind) in [
            (FieldType::ByteArray, -1, None),
            (FieldType::ByteArray, 1, Some(ArrayKind::Byte)),
            (FieldType::ByteArray, -2, Some(ArrayKind::Byte)),
            (FieldType::ByteArray, -1, Some(ArrayKind::Boolean)),
            (FieldType::ObjectArray, -1, Some(ArrayKind::Reference)),
            (FieldType::Object, -1, Some(ArrayKind::Byte)),
            (FieldType::Helper(17), -1, Some(ArrayKind::Byte)),
        ] {
            assert_eq!(decode(ty, word, kind), Err(Error::Encoding));
        }
    }

    #[test]
    fn restored_arrays_and_objects_share_the_package_heap_limit() {
        let mut encoded = b"JCP1".to_vec();
        encoded.extend([0, 1, 0xff, 0xff, ArrayKind::Int as u8]);
        encoded.extend(i16::MAX.to_be_bytes());
        encoded.resize(encoded.len() + i16::MAX as usize * 4, 0);
        encoded.extend(b"JCO1");
        encoded.extend([0, 1, 0, 1, 0, 17, 0, 3, 0, 4]);
        let mut schemas = BTreeMap::from([(17, alloc::vec![FieldType::Short; 2])]);
        let fields = [(0, FieldType::IntArray)];
        let table = InterfaceTable::default();
        let restored = PackageArrays::decode(&encoded, &schemas, &fields, &[], &table).unwrap();
        assert_eq!(restored.payload_bytes(), MAX_HEAP_BYTES);

        schemas.get_mut(&17).unwrap().push(FieldType::Short);
        encoded.extend([0, 5]);
        assert!(matches!(
            PackageArrays::decode(&encoded, &schemas, &fields, &[], &table),
            Err(Error::Encoding)
        ));
    }
}
