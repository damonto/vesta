//! The exporting CAP owns its static field image before its first client is installed.
use super::{ArrayKind, Exec, Execution, FieldType, Lifetime, Shared, Value};
use crate::application::{SharedStatics, StaticFields};
use crate::{Error, Result};
use alloc::{collections::BTreeMap, vec::Vec};

/// The slot is owned by the exporting package. The verifier uses the type in
/// the namespace of the package that contains the field access.
#[derive(Clone)]
pub(crate) struct Field {
    pub(crate) image: Shared<LibraryFields>,
    pub(crate) index: usize,
    pub(crate) ty: FieldType,
}

impl Field {
    pub(crate) fn local(image: &Shared<LibraryFields>, index: usize) -> Self {
        Self {
            image: image.clone(),
            index,
            ty: image.fields[index].1,
        }
    }

    pub(crate) fn imported(
        image: &Shared<LibraryFields>,
        index: usize,
        refs: &super::LibraryClassRefs,
    ) -> Option<Self> {
        let mut field = Self::local(image, index);
        field.ty = match field.ty {
            FieldType::TypedArray(id) => FieldType::TypedArray(refs.reference(id)?),
            FieldType::Interface(id) => FieldType::Interface(refs.reference(id)?),
            FieldType::Helper(id) => FieldType::Helper(refs.reference(id)?),
            ty => ty,
        };
        Some(field)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ReferenceRoot {
    owner: Shared<[u8]>,
    identity: RootIdentity,
}

impl ReferenceRoot {
    pub(super) fn object(object: &super::package_objects::PackageObject) -> Exec<Self> {
        Ok(Self {
            owner: object.owner.clone().ok_or(super::FAULT)?,
            identity: RootIdentity::Object(object.id.clone()),
        })
    }

    pub(super) fn lifetime(&self) -> Lifetime {
        match self.identity {
            RootIdentity::Array(_, _, lifetime) => lifetime,
            RootIdentity::Object(_) => Lifetime::Persistent,
        }
    }
}

#[derive(Clone)]
pub(crate) enum RootIdentity {
    Array(Shared<i16>, ArrayKind, Lifetime),
    Object(Shared<u16>),
}

impl RootIdentity {
    fn word(&self) -> i16 {
        match self {
            Self::Array(id, ..) => **id,
            Self::Object(id) => super::package_graph::handle(**id),
        }
    }
}
impl Eq for RootIdentity {}
impl PartialEq for RootIdentity {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Array(a, ..), Self::Array(b, ..)) => Shared::ptr_eq(a, b),
            (Self::Object(a), Self::Object(b)) => Shared::ptr_eq(a, b),
            _ => false,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum Stored {
    Word(i32),
    Reference(ReferenceRoot),
}

pub struct LibraryFields {
    aid: Shared<[u8]>,
    pub(crate) fields: Vec<(usize, FieldType)>,
    pub(crate) statics: SharedStatics,
    // An int uses the high word in its ordinary field slot and a trailing low word.
    low_words: Vec<Option<usize>>,
}

impl LibraryFields {
    pub(crate) fn new(
        aid: &[u8],
        fields: Vec<(usize, FieldType)>,
        words: Vec<i16>,
    ) -> Shared<Self> {
        let mut low = fields.len();
        let low_words = fields
            .iter()
            .map(|(_, ty)| {
                (*ty == FieldType::Int).then(|| {
                    let index = low;
                    low += 1;
                    index
                })
            })
            .collect();
        Shared::new(Self {
            aid: aid.into(),
            fields,
            statics: SharedStatics::new(&words),
            low_words,
        })
    }

    fn value(&self, state: &StaticFields, index: usize) -> Stored {
        if let Some(root) = state.library_roots.borrow().get(&index) {
            return Stored::Reference(root.clone());
        }
        let high = state.values[index].get();
        Stored::Word(self.low_words[index].map_or(i32::from(high), |low| {
            (i32::from(high) << 16) | i32::from(state.values[low].get() as u16)
        }))
    }

    fn store(&self, state: &StaticFields, index: usize, value: Stored) {
        let value = match value {
            Stored::Reference(root) => {
                state.values[index].set(root.identity.word());
                state.library_roots.borrow_mut().insert(index, root);
                return;
            }
            Stored::Word(v) => v,
        };
        state.library_roots.borrow_mut().remove(&index);
        if let Some(low) = self.low_words[index] {
            state.values[index].set((value >> 16) as i16);
            state.values[low].set(value as i16);
        } else {
            state.values[index].set(value as i16);
        }
    }

    pub(crate) fn modified_fields(&self) -> Option<Vec<u8>> {
        let state = self.statics.access();
        if !state.dirty.get() {
            return None;
        }
        let mut bytes: Vec<_> = state
            .values
            .iter()
            .flat_map(|s| s.get().to_be_bytes())
            .collect();
        for root in state.library_roots.borrow().values() {
            bytes.push(root.owner.len() as u8);
            bytes.extend_from_slice(&root.owner);
        }
        Some(bytes)
    }

    pub(crate) fn clear_owner(&self, aid: &[u8]) {
        let state = self.statics.access();
        state.library_roots.borrow_mut().retain(|&slot, r| {
            if r.owner.as_ref() == aid {
                state.values[slot].set(0);
                state.dirty.set(true);
                false
            } else {
                true
            }
        });
    }

    pub(crate) fn references_owner(&self, aid: &[u8]) -> bool {
        self.statics
            .access()
            .library_roots
            .borrow()
            .values()
            .any(|r| r.owner.as_ref() == aid)
    }

    pub(crate) fn restore(
        &self,
        bytes: &[u8],
        resolve: impl Fn(&[u8], i16, FieldType) -> Result<RootIdentity>,
    ) -> Result<()> {
        // Resolve owner heaps without holding the library lock. During APDU
        // execution the caller already holds its package lock on library entry.
        let size = self.statics.access().values.len();
        let (words, mut tail) = bytes.split_at_checked(size * 2).ok_or(Error::Encoding)?;
        let words = words.as_chunks::<2>().0;
        let mut roots = BTreeMap::new();
        for (index, ((_, ty), w)) in self.fields.iter().zip(words).enumerate() {
            let word = i16::from_be_bytes(*w);
            if ty.reference() && word != 0 {
                let (&n, remaining) = tail.split_first().ok_or(Error::Encoding)?;
                if !(5..=16).contains(&n) {
                    return Err(Error::Encoding);
                }
                let (aid, rest) = remaining
                    .split_at_checked(usize::from(n))
                    .ok_or(Error::Encoding)?;
                roots.insert(
                    index,
                    ReferenceRoot {
                        owner: aid.into(),
                        identity: resolve(aid, word, *ty)?,
                    },
                );
                tail = rest;
            } else if ty.byte() && i8::try_from(word).is_err() {
                return Err(Error::Encoding);
            }
        }
        if !tail.is_empty() {
            return Err(Error::Encoding);
        }
        let state = self.statics.access();
        if state.library_reserved.get() {
            return Err(Error::Conflict);
        }
        for (slot, word) in state.values.iter().zip(words) {
            slot.set(i16::from_be_bytes(*word));
        }
        *state.library_roots.borrow_mut() = roots;
        state.dirty.set(false);
        Ok(())
    }
}

#[derive(Default)]
pub(crate) struct Journal(BTreeMap<Shared<[u8]>, Undo>);

struct Undo {
    image: Shared<LibraryFields>,
    dirty: bool,
    fields: BTreeMap<usize, Stored>,
}

impl Journal {
    pub(crate) fn record(
        &mut self,
        image: &Shared<LibraryFields>,
        index: usize,
        old: Stored,
        dirty: bool,
    ) {
        self.0
            .entry(image.aid.clone())
            .or_insert_with(|| Undo {
                image: image.clone(),
                dirty,
                fields: BTreeMap::new(),
            })
            .fields
            .entry(index)
            .or_insert(old);
    }

    pub(crate) fn restore(self) {
        for undo in self.0.into_values() {
            let state = undo.image.statics.access();
            for (index, value) in undo.fields {
                undo.image.store(&state, index, value);
            }
            state.dirty.set(undo.dirty);
        }
    }
}

/// A transaction sees its own writes. Reserve images on first access so two
/// client packages cannot observe partial values or overwrite an intervening
/// commit. Conflicting concurrent entries get TransactionException.IN_PROGRESS.
#[derive(Default)]
pub(super) struct Pending(BTreeMap<Shared<[u8]>, Writes>);

struct Writes {
    image: Shared<LibraryFields>,
    changes: BTreeMap<usize, Stored>,
}

impl Drop for Writes {
    fn drop(&mut self) {
        self.image.statics.access().library_reserved.set(false);
    }
}

impl Pending {
    pub(super) fn collect_backup_references(&self, backup: &mut super::BackupReferences) {
        for value in self.0.values().flat_map(|writes| writes.changes.values()) {
            if let Stored::Reference(root) = value {
                match &root.identity {
                    RootIdentity::Array(id, ..) => backup.retain(id),
                    RootIdentity::Object(id) => backup.retain(id),
                }
            }
        }
    }

    pub(super) fn commit(self) {
        for writes in self.0.values() {
            let state = writes.image.statics.access();
            for (&index, value) in &writes.changes {
                writes.image.store(&state, index, value.clone());
            }
            if !writes.changes.is_empty() {
                state.dirty.set(true);
            }
        }
    }
}

impl Execution<'_> {
    fn library_transaction(&mut self) -> Option<(&mut Pending, &mut i16)> {
        if let Some(call) = &mut self.delegated {
            call.budget
                .as_mut()
                .map(|budget| (&mut call.library_fields, budget))
        } else {
            self.transaction
                .as_mut()
                .map(|tx| (&mut tx.library_fields, &mut tx.undo.unused_capacity))
        }
    }
}

pub(super) fn access(
    cx: &mut Execution<'_>,
    image: &Shared<LibraryFields>,
    index: usize,
    write: Option<Value>,
) -> Exec<Option<Value>> {
    let state = image.statics.access();
    let old = image.value(&state, index);
    let ty = image.fields[index].1;
    if state.library_reserved.get() {
        let owns = cx
            .library_transaction()
            .is_some_and(|(pending, _)| pending.0.contains_key(&image.aid));
        if !owns {
            cx.raise_with_reason(super::ExceptionClass::Transaction, 1);
            return Ok(None);
        }
    }
    if write.is_some_and(|v| ty.reference() && cx.restricted_reference(v)) {
        cx.raised = Some(super::ExceptionClass::Security);
        return Ok(None);
    }
    // Publishing a new allocation changes the package heap. Check the field's
    // transaction charge first so BUFFER_FULL leaves the identity unchanged.
    let promote = match write {
        Some(Value::Array(local, _)) => cx.arrays[local].package_id.is_none(),
        Some(Value::Object(local)) => cx.objects[local].package_id.is_none(),
        _ => false,
    };
    if promote
        && cx.library_transaction().is_some_and(|(pending, budget)| {
            *budget < ty.static_width() as i16
                && !pending
                    .0
                    .get(&image.aid)
                    .is_some_and(|w| w.changes.contains_key(&index))
        })
    {
        cx.raise_with_reason(super::ExceptionClass::Transaction, 3);
        return Ok(None);
    }
    let write = match write {
        None => None,
        Some(Value::Null) if ty.reference() => Some(Stored::Word(0)),
        Some(Value::ForeignObject(index)) if ty.ordinary_object() => Some(Stored::Reference(
            cx.library_references
                .get(index)
                .ok_or(super::FAULT)?
                .clone(),
        )),
        Some(Value::ForeignArray(index, kind))
            if ty == FieldType::Object || ty.array_kind() == Some(kind) =>
        {
            Some(Stored::Reference(
                cx.library_references
                    .get(index)
                    .ok_or(super::FAULT)?
                    .clone(),
            ))
        }
        Some(Value::Array(local, kind))
            if ty == FieldType::Object || ty.array_kind() == Some(kind) =>
        {
            let Some(_) = cx.publish_array(local)? else {
                return Ok(None);
            };
            let id = cx.arrays[local].package_id.clone().ok_or(super::FAULT)?;
            if let Some(dirty) = cx.environment.static_dirty {
                dirty.set(true);
            }
            let owner = cx
                .environment
                .package_arrays
                .ok_or(super::FAULT)?
                .borrow()
                .owner(*id)
                .cloned()
                .ok_or(super::FAULT)?;
            let root = ReferenceRoot {
                owner,
                identity: RootIdentity::Array(id, kind, cx.arrays[local].lifetime),
            };
            Some(Stored::Reference(root))
        }
        Some(Value::Object(local)) if ty.ordinary_object() => {
            let Some(id) = cx.publish_object_graph(local)? else {
                return Ok(None);
            };
            let heap = cx.environment.package_arrays.ok_or(super::FAULT)?.borrow();
            let object = heap.objects.0.get(&id).ok_or(super::FAULT)?;
            Some(Stored::Reference(ReferenceRoot::object(object)?))
        }
        Some(value) => Some(Stored::Word(if ty == FieldType::Int {
            value.integer()?
        } else if ty.byte() {
            i32::from(value.short()? as i8)
        } else {
            i32::from(value.short()?)
        })),
    };
    let transaction = cx.library_transaction();
    let transactional = transaction.is_some();
    let visible = if let Some((pending, budget)) = transaction {
        let writes = pending.0.entry(image.aid.clone()).or_insert_with(|| {
            state.library_reserved.set(true);
            Writes {
                image: image.clone(),
                changes: BTreeMap::new(),
            }
        });
        let previous = writes
            .changes
            .get(&index)
            .cloned()
            .unwrap_or_else(|| old.clone());
        if let Some(value) = write.as_ref().filter(|v| **v != previous) {
            if !writes.changes.contains_key(&index) {
                let cost = ty.static_width() as i16;
                if *budget < cost {
                    cx.raise_with_reason(super::ExceptionClass::Transaction, 3);
                    return Ok(None);
                }
                *budget -= cost;
            }
            writes.changes.insert(index, value.clone());
        }
        previous
    } else {
        if let Some(value) = write.as_ref().filter(|v| **v != old) {
            image.store(&state, index, value.clone());
        }
        old.clone()
    };
    if write.as_ref().is_some_and(|v| *v != visible) {
        if let Some(storage) = cx
            .environment
            .writable_files
            .or_else(|| cx.delegated.as_ref().and_then(|call| call.install_storage))
        {
            storage.before_library_field(image, index, old, state.dirty.get());
        }
        if !transactional {
            state.dirty.set(true);
        }
    }
    if write.is_some() {
        return Ok(None);
    }
    match visible {
        Stored::Word(0) if ty.reference() => Ok(Some(Value::Null)),
        Stored::Word(n) if ty == FieldType::Int => Ok(Some(Value::Int(n))),
        Stored::Word(n) => Ok(Some(Value::Short(n as i16))),
        Stored::Reference(root) => load_reference(cx, root),
    }
}

pub(super) fn foreign_object(cx: &mut Execution<'_>, root: ReferenceRoot) -> Value {
    Value::ForeignObject(reference_index(cx, &root))
}

fn reference_index(cx: &mut Execution<'_>, root: &ReferenceRoot) -> usize {
    cx.library_references
        .iter()
        .position(|r| r.identity == root.identity)
        .unwrap_or_else(|| {
            cx.library_references.push(root.clone());
            cx.library_references.len() - 1
        })
}

pub(super) fn load_reference(cx: &mut Execution<'_>, root: ReferenceRoot) -> Exec<Option<Value>> {
    let index = reference_index(cx, &root);
    let heap = cx.environment.package_arrays.ok_or(super::FAULT)?.borrow();
    match root.identity {
        RootIdentity::Array(id, kind, _) => {
            let local = heap
                .arrays
                .get(&*id)
                .and_then(|a| a.package_id.as_ref())
                .is_some_and(|r| Shared::ptr_eq(r, &id));
            drop(heap);
            if local {
                cx.import_array(*id, kind)
            } else {
                Ok(Some(Value::ForeignArray(index, kind)))
            }
        }
        RootIdentity::Object(id) => {
            let local = heap
                .objects
                .0
                .get(&*id)
                .is_some_and(|r| Shared::ptr_eq(&r.id, &id));
            drop(heap);
            if local {
                cx.import_object(*id)
            } else {
                Ok(Some(Value::ForeignObject(index)))
            }
        }
    }
}
