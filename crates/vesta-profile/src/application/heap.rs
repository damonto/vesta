//! Trace instance fields and reference arrays without recursing on the VM stack.
use super::{
    effective_field, pack_object, ArrayKind, Engine, Error, FieldType, HeapArray, Lifetime, Result,
};
use crate::jcvm::{HeapObject, InterfaceTable, MethodType};
use alloc::{collections::BTreeMap, vec::Vec};

pub(super) struct Slots(Vec<i16>);

impl Slots {
    fn new(len: usize) -> Self {
        Self(alloc::vec![0; len])
    }

    fn mark(&mut self, index: usize) -> Result<bool> {
        let slot = self.0.get_mut(index).ok_or(Error::Encoding)?;
        Ok(core::mem::replace(slot, 1) == 0)
    }

    fn number(&mut self) {
        let mut n = 0;
        for slot in self.0.iter_mut().filter(|s| **s != 0) {
            n += 1;
            *slot = n;
        }
    }

    pub(super) fn count(&self) -> usize {
        self.0.iter().filter(|s| **s != 0).count()
    }

    pub(super) fn live<'a, T>(&'a self, heap: &'a [T]) -> impl Iterator<Item = &'a T> {
        heap.iter()
            .zip(&self.0)
            .filter_map(|(item, slot)| (*slot != 0).then_some(item))
    }

    pub(super) fn compact<T>(&self, heap: &mut Vec<T>) {
        let mut slots = self.0.iter();
        heap.retain(|_| *slots.next().expect("one slot per heap entry") != 0);
    }
}

pub(super) struct HeapMap {
    pub(super) shared_owners: u64,
    pub(super) registered_aids: u64,
    pub(super) arrays: Slots,
    pub(super) engines: Slots,
    pub(super) pins: Slots,
    pub(super) objects: Slots,
}

pub(super) struct Heap<'a> {
    pub(super) shared_owner: &'a dyn Fn(usize, Option<u16>) -> bool,
    pub(super) arrays: &'a [HeapArray],
    pub(super) engines: &'a [Engine],
    pub(super) pins: &'a [crate::jcvm::pin::OwnerPin],
    pub(super) aid_count: usize,
    pub(super) objects: &'a [HeapObject],
    pub(super) classes: &'a BTreeMap<u16, Vec<FieldType>>,
    pub(super) interfaces: &'a InterfaceTable,
}

enum Node {
    Array(usize),
    Object(usize),
}

impl Heap<'_> {
    fn check_array_element(&self, component: u16, word: i16) -> Result<()> {
        let &target = self
            .interfaces
            .array_components
            .get(&component)
            .ok_or(Error::Encoding)?;
        let (ty, value) = effective_field(FieldType::Object, word).ok_or(Error::Encoding)?;
        if value == 0 {
            return Ok(());
        }
        let index = usize::try_from(value - 1).map_err(|_| Error::Encoding)?;
        let actual = match ty {
            FieldType::GpRegistryEntry | FieldType::GpSecureChannel => {
                return match target {
                    MethodType::Interface(id) if self.interfaces.gp_interface(ty, id) => Ok(()),
                    _ => Err(Error::Encoding),
                }
            }
            FieldType::SharedApplet => {
                return match target {
                    MethodType::Interface(id) if (self.shared_owner)(index, Some(id)) => Ok(()),
                    _ => Err(Error::Encoding),
                }
            }
            FieldType::Object => {
                let class = self.objects.get(index).and_then(|o| o.class);
                if class.is_some() && class == self.interfaces.aid_class {
                    MethodType::Aid
                } else if let Some(class) = class {
                    MethodType::Helper(class)
                } else {
                    MethodType::Object
                }
            }
            FieldType::Applet => MethodType::This,
            FieldType::Aid => MethodType::Aid,
            FieldType::Pin => MethodType::Pin,
            FieldType::OwnerPin => MethodType::OwnerPin,
            FieldType::ExtendedPin => MethodType::ExtendedPin,
            FieldType::PredecrementPin => MethodType::PredecrementPin,
            FieldType::Resources => MethodType::Resources,
            FieldType::Checksum => MethodType::Checksum,
            FieldType::Digest if self.engines.get(index).is_some_and(Engine::initializable) => {
                MethodType::Helper(
                    self.interfaces
                        .initialized_digest_class()
                        .ok_or(Error::Encoding)?,
                )
            }
            FieldType::Digest => MethodType::Digest,
            FieldType::RandomData => MethodType::RandomData,
            _ => return Err(Error::Encoding),
        };
        self.interfaces
            .reference_assignable(actual, target)
            .then_some(())
            .ok_or(Error::Encoding)
    }

    pub(super) fn trace(
        &self,
        fields: impl Iterator<Item = (FieldType, i16)>,
        follow_transient: bool,
    ) -> Result<HeapMap> {
        let mut map = HeapMap {
            shared_owners: 0,
            registered_aids: 0,
            arrays: Slots::new(self.arrays.len()),
            engines: Slots::new(self.engines.len()),
            pins: Slots::new(self.pins.len()),
            objects: Slots::new(self.objects.len()),
        };
        let mut pending = Vec::new();
        let mut mark = |declared,
                        word,
                        private_storage: bool,
                        pending: &mut Vec<Node>|
         -> Result<()> {
            let (ty, value) = effective_field(declared, word).ok_or(Error::Encoding)?;
            if value == 0 {
                return Ok(());
            }
            if ty.byte() && i8::try_from(value).is_err() {
                return Err(Error::Encoding);
            }
            if !ty.reference() {
                return Ok(());
            }
            let index = usize::try_from(value).map_err(|_| Error::Encoding)? - 1;
            if matches!(ty, FieldType::GpRegistryEntry | FieldType::GpSecureChannel) {
                if index >= self.aid_count
                    || !(declared == FieldType::Object
                        || matches!(declared, FieldType::Interface(id) if self.interfaces.gp_interface(ty, id)))
                {
                    return Err(Error::Encoding);
                }
                map.shared_owners |= 1_u64 << index;
                return Ok(());
            }
            if ty == FieldType::SharedApplet {
                let interface = match declared {
                    FieldType::Interface(id) => Some(id),
                    FieldType::Object => None,
                    _ => return Err(Error::Encoding),
                };
                if !(self.shared_owner)(index, interface) {
                    return Err(Error::Encoding);
                }
                map.shared_owners |= 1_u64 << index;
                return Ok(());
            }
            if let FieldType::Interface(interface) = declared {
                let class = match ty {
                    FieldType::Applet => None,
                    FieldType::Object => Some(
                        self.objects
                            .get(index)
                            .and_then(|object| object.class)
                            .ok_or(Error::Encoding)?,
                    ),
                    _ => return Err(Error::Encoding),
                };
                if !self
                    .interfaces
                    .implementations
                    .contains_key(&(class, interface))
                {
                    return Err(Error::Encoding);
                }
            }
            if let Some(kind) = ty.array_kind() {
                let array = self.arrays.get(index).ok_or(Error::Encoding)?;
                if array.kind != kind
                    || matches!(declared, FieldType::TypedArray(id) if !array.component.is_some_and(|c| self.interfaces.component_assignable(c, id)))
                {
                    return Err(Error::Encoding);
                }
                // A native object's private backing array is reachable only through its owner.
                // Preserve ordinary applet array aliasing while rejecting forged snapshots.
                let slot = map.arrays.0.get_mut(index).ok_or(Error::Encoding)?;
                if *slot < 0 || (private_storage && (*slot != 0 || array.package_id.is_some())) {
                    return Err(Error::Encoding);
                }
                let first = *slot == 0;
                *slot = if private_storage { -1 } else { 1 };
                if first && kind == ArrayKind::Reference {
                    pending.push(Node::Array(index));
                }
            } else if ty.is_engine() {
                let engine = self.engines.get(index).ok_or(Error::Encoding)?;
                if engine.field_type() != ty {
                    return Err(Error::Encoding);
                }
                if let FieldType::Helper(class) = declared {
                    if Some(class) != self.interfaces.initialized_digest_class()
                        || !engine.initializable()
                    {
                        return Err(Error::Encoding);
                    }
                }
                map.engines.mark(index)?;
            } else if ty.is_pin() {
                let actual = self
                    .pins
                    .get(index)
                    .ok_or(Error::Encoding)?
                    .kind
                    .field_type();
                if ty != FieldType::Pin
                    && ty != actual
                    && !(ty == FieldType::ExtendedPin && actual == FieldType::PredecrementPin)
                {
                    return Err(Error::Encoding);
                }
                let slot = map.pins.0.get_mut(index).ok_or(Error::Encoding)?;
                if *slot < 0 || (private_storage && *slot != 0) {
                    return Err(Error::Encoding);
                }
                *slot = if private_storage { -1 } else { 1 };
            } else {
                match ty {
                    FieldType::Object | FieldType::Helper(_) => {
                        let object = self.objects.get(index).ok_or(Error::Encoding)?;
                        if matches!(declared, FieldType::Pin | FieldType::OwnerPin)
                            && !object
                                .class
                                .is_some_and(|c| self.interfaces.owner_pin_slots.contains_key(&c))
                        {
                            return Err(Error::Encoding);
                        }
                        if let Some(engine) = declared.engine_type() {
                            if !object.class.is_some_and(|c| {
                                self.interfaces
                                    .reference_assignable(MethodType::Helper(c), engine)
                            }) {
                                return Err(Error::Encoding);
                            }
                        }
                        if declared == FieldType::Aid
                            && (object.class.is_none() || object.class != self.interfaces.aid_class)
                        {
                            return Err(Error::Encoding);
                        }
                        if let FieldType::Helper(declared) = ty {
                            let actual = object.class.ok_or(Error::Encoding)?;
                            // A Cipher retains an untagged Key reference.
                            let key_reference = declared.to_be_bytes()[1] == 0
                                && Some(declared.to_be_bytes()[0])
                                    == self.interfaces.security_package
                                && self.interfaces.is_secret_key(Some(actual));
                            if !key_reference && !self.interfaces.is_subclass(actual, declared) {
                                return Err(Error::Encoding);
                            }
                        }
                        if map.objects.mark(index)? && object.class.is_some() {
                            pending.push(Node::Object(index));
                        }
                    }
                    FieldType::Aid if index < self.aid_count => {
                        map.registered_aids |= 1_u64 << index
                    }
                    FieldType::This | FieldType::Resources | FieldType::Applet if index == 0 => (),
                    _ => return Err(Error::Encoding),
                }
            }
            Ok(())
        };
        // Fixed leading slots are package objects even without instance field roots.
        for (index, root) in self.interfaces.static_arrays.iter().enumerate() {
            let array = self.arrays.get(index).ok_or(Error::Encoding)?;
            if array.bytes.len() != root.len
                || array.read_only
                || array.global
                || array.lifetime != Lifetime::Persistent
            {
                return Err(Error::Encoding);
            }
            mark(root.ty, (index + 1) as i16, false, &mut pending)?;
        }
        for (ty, word) in fields {
            mark(ty, word, false, &mut pending)?;
        }
        // A package or library can be the only holder of a native handle.
        for (id, object) in self.objects.iter().enumerate() {
            if object.package_id.is_some() && self.interfaces.opaque_native(object.class) {
                mark(
                    FieldType::Object,
                    pack_object(FieldType::Object, (id + 1) as i16).ok_or(Error::Encoding)?,
                    false,
                    &mut pending,
                )?;
            }
        }
        // Runtime singletons keep their identities even without applet field references.
        let objects = self.objects;
        if let Some(p) = self.interfaces.suci_package {
            let class = crate::jcvm::suci::record_class(p);
            for (id, obj) in objects
                .iter()
                .enumerate()
                .filter(|(_, o)| o.class == Some(class))
            {
                if crate::jcvm::suci::active(obj, objects, self.interfaces)? {
                    mark(
                        FieldType::Helper(class),
                        (id + 1) as i16,
                        false,
                        &mut pending,
                    )?;
                }
            }
        }
        for class in [
            self.interfaces.registry_class,
            self.interfaces.sim_view_class,
            self.interfaces
                .sim_view_class
                .map(crate::jcvm::file_view::toolkit_context_class),
        ]
        .into_iter()
        .flatten()
        {
            let mut entries = objects
                .iter()
                .enumerate()
                .filter(|(_, o)| o.class == Some(class));
            if let Some((id, _)) = entries.next() {
                if entries.next().is_some() {
                    return Err(Error::Encoding);
                }
                mark(
                    FieldType::Helper(class),
                    (id + 1) as i16,
                    false,
                    &mut pending,
                )?;
            }
        }
        while let Some(node) = pending.pop() {
            let id = match node {
                Node::Array(id) => id,
                Node::Object(id) => {
                    let object = &self.objects[id];
                    let schema = self
                        .classes
                        .get(&object.class.ok_or(Error::Encoding)?)
                        .ok_or(Error::Encoding)?;
                    if schema.len() != object.fields.len() {
                        return Err(Error::Encoding);
                    }
                    let native = self.interfaces.rmi_service_offset(object.class);
                    for (slot, (&ty, field)) in schema.iter().zip(&object.fields).enumerate() {
                        let pin_storage = object
                            .class
                            .and_then(|c| self.interfaces.owner_pin_slots.get(&c))
                            == Some(&slot);
                        if pin_storage && field.get() <= 0 {
                            return Err(Error::Encoding);
                        }
                        mark(
                            ty,
                            field.get(),
                            pin_storage
                                || self.interfaces.owns_private_bytes(object.class)
                                || native.is_some_and(|n| (n + 2..n + 4).contains(&slot)),
                            &mut pending,
                        )?;
                    }
                    continue;
                }
            };
            let array = &self.arrays[id];
            if follow_transient || array.lifetime == Lifetime::Persistent {
                for word in array.bytes.as_chunks::<2>().0 {
                    let value = i16::from_be_bytes(*word);
                    if array.package_id.is_some() && value < 0 {
                        continue; // Negative handles are traced in the package heap.
                    }
                    if let Some(component) = array.component {
                        self.check_array_element(component, value)?;
                    }
                    mark(FieldType::Object, value, false, &mut pending)?;
                }
            }
        }
        for slots in [
            &mut map.arrays,
            &mut map.engines,
            &mut map.pins,
            &mut map.objects,
        ] {
            slots.number();
        }
        Ok(map)
    }
}

impl HeapMap {
    pub(super) fn complete(&self) -> bool {
        [&self.arrays, &self.engines, &self.pins, &self.objects]
            .iter()
            .all(|s| !s.0.contains(&0))
    }

    pub(super) fn rewrite(&self, declared: FieldType, word: i16) -> i16 {
        if word == 0 || !declared.reference() {
            return word;
        }
        let (ty, old) = effective_field(declared, word).expect("validated during trace");
        let slots = if ty.array_kind().is_some() {
            &self.arrays
        } else if ty.is_engine() {
            &self.engines
        } else if ty.is_pin() {
            &self.pins
        } else if matches!(ty, FieldType::Object | FieldType::Helper(_)) {
            &self.objects
        } else {
            return word;
        };
        let new = slots.0[old as usize - 1];
        if matches!(declared, FieldType::Object | FieldType::Interface(_)) {
            pack_object(ty, new).expect("compaction only decreases indices")
        } else if word < 0 {
            -new
        } else {
            new
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_field_accepts_descendants_and_rejects_unrelated_snapshot_objects() {
        let (base, child, grandchild, sibling) = (2, 12, 22, 32);
        let table = InterfaceTable {
            java_lang: Some(0x81),
            helper_parents: [
                (base, 0x8103),
                (child, base),
                (grandchild, child),
                (sibling, base),
            ]
            .into(),
            ..Default::default()
        };
        let classes = [base, child, grandchild, sibling]
            .map(|class| (class, Vec::new()))
            .into_iter()
            .collect();
        let objects = [HeapObject {
            class: Some(grandchild),
            fields: Vec::new(),
            ..Default::default()
        }];
        let heap = Heap {
            arrays: &[],
            engines: &[],
            pins: &[],
            aid_count: 0,
            shared_owner: &|_, _| false,
            objects: &objects,
            classes: &classes,
            interfaces: &table,
        };
        for valid in [base, child, grandchild, 0x8101, 0x8102, 0x8103] {
            assert!(heap
                .trace([(FieldType::Helper(valid), 1)].into_iter(), false)
                .unwrap()
                .complete());
        }
        assert!(matches!(
            heap.trace([(FieldType::Helper(sibling), 1)].into_iter(), false),
            Err(Error::Encoding)
        ));
    }

    #[test]
    fn snapshot_cannot_expose_a_keys_private_storage_through_an_array_reference() {
        let class = 0x8114;
        let table = InterfaceTable {
            security_package: Some(0x81),
            ..Default::default()
        };
        let classes = [(class, alloc::vec![FieldType::ByteArray])]
            .into_iter()
            .collect();
        let objects = [HeapObject {
            class: Some(class),
            fields: alloc::vec![core::cell::Cell::new(1)],
            ..Default::default()
        }];
        let arrays = [HeapArray {
            bytes: alloc::vec![0; 17],
            ..Default::default()
        }];
        let heap = Heap {
            arrays: &arrays,
            engines: &[],
            pins: &[],
            aid_count: 0,
            shared_owner: &|_, _| false,
            objects: &objects,
            classes: &classes,
            interfaces: &table,
        };
        let key = (FieldType::Helper(class), 1);
        let alias = (FieldType::ByteArray, 1);
        assert!(heap
            .trace([key, key].into_iter(), false)
            .unwrap()
            .complete());
        assert!(matches!(
            heap.trace([key, alias].into_iter(), false),
            Err(Error::Encoding)
        ));
    }

    #[test]
    fn trace_checks_nested_edges_and_detects_detached_cycles() {
        let reference = |ty, index| HeapArray {
            kind: ArrayKind::Reference,
            bytes: pack_object(ty, index).unwrap().to_be_bytes().to_vec(),
            ..HeapArray::default()
        };
        let mut arrays = [
            reference(FieldType::ObjectArray, 2),
            reference(FieldType::ObjectArray, 1),
            reference(FieldType::ObjectArray, 3),
        ];
        let trace = |arrays: &[HeapArray]| {
            Heap {
                arrays,
                engines: &[],
                pins: &[],
                aid_count: 0,
                shared_owner: &|_, _| false,
                objects: &[],
                classes: &BTreeMap::new(),
                interfaces: &InterfaceTable::default(),
            }
            .trace([(FieldType::ObjectArray, 1)].into_iter(), false)
        };
        let map = trace(&arrays).unwrap();
        assert_eq!(map.arrays.count(), 2);
        assert!(!map.complete());
        arrays[1] = reference(FieldType::ByteArray, 1);
        assert!(matches!(trace(&arrays), Err(Error::Encoding)));
        arrays[1] = reference(FieldType::ObjectArray, 4);
        assert!(matches!(trace(&arrays), Err(Error::Encoding)));
    }
}
