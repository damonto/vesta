//! Java Card heap records for persistent storage and UICC suspension.
use super::{
    Applet, ArrayKind, Cell, ContentState, Engine, Error, FieldType, Heap, HeapArray, HeapObject,
    InstalledProfile, Lifetime, OwnerPin, Result, Shared, ToolkitEvent, Vec,
};
use crate::jcvm::{pin::MAX_PINS, security::MAX_ENGINES, MAX_ARRAYS, MAX_HEAP_BYTES};

#[derive(Default)]
struct HeapLayout {
    objects: bool,
    arrays: bool,
    engines: bool,
    pins: bool,
}

const HEAP_MAGIC: &[u8; 4] = b"JCH1";

#[derive(Clone, Copy, PartialEq, Eq)]
enum SnapshotKind {
    Persistent,
    Suspension,
}

struct SnapshotHeap<'a> {
    arrays: &'a [HeapArray],
    objects: &'a [HeapObject],
    engines: &'a [Engine],
    pins: &'a [OwnerPin],
}

struct DecodedFields<'a> {
    words: &'a [[u8; 2]],
    objects: Vec<HeapObject>,
    arrays: Vec<HeapArray>,
    engines: Vec<Engine>,
    pins: Vec<OwnerPin>,
    menu: Vec<crate::MenuEntry>,
    unused_menu_ids: &'a [u8],
    watches: Vec<crate::toolkit_files::Watch>,
    poll_request: i16,
    state: ContentState,
    global_services: Vec<u16>,
    timers: u8,
    services: u8,
    exclusive_events: u8,
    declared_services: u8,
    package_transients: Vec<(i16, &'a [u8])>,
}

impl DecodedFields<'_> {
    fn memory_charge(&self, app: &Applet) -> crate::security_domain::LoadMemory {
        let table = &app.package.interfaces;
        let payload =
            crate::jcvm::instance_payload(&self.objects, &self.arrays, table.registry_class, None);
        let usage = crate::jcvm::instance_usage(
            payload,
            self.words.len(),
            self.engines.len(),
            &self.pins,
            Some(table),
        );
        app.quota.charge(usage)
    }
}

impl Applet {
    fn heap_layout(&self) -> HeapLayout {
        let mut layout = HeapLayout {
            arrays: !self.package.interfaces.static_arrays.is_empty(),
            ..HeapLayout::default()
        };
        // An engine-typed field can hold an application subclass with arbitrary
        // reachable fields. Factory-only packages retain their compact engine layout.
        let table = &self.package.interfaces;
        let heap_engine = table.helper_parents.iter().any(|(&class, &parent)| {
            let [package, token] = parent.to_be_bytes();
            class < 0x8000
                && Some(package) == table.security_package
                && matches!(token, 11 | 14 | 21 | 26)
        });
        // A native object can be rooted solely by a package or library static.
        if heap_engine
            || !table.package_natives.is_empty()
            || !self.package.interfaces.owner_pin_slots.is_empty()
            || self.package.interfaces.registry_class.is_some()
            || self.package.interfaces.suci_package.is_some()
            || self.package.interfaces.aid_class.is_some()
        {
            return HeapLayout {
                objects: true,
                arrays: true,
                pins: true,
                engines: true,
            };
        }
        for &ty in self.package.field_types.iter().flatten() {
            if matches!(
                ty,
                FieldType::Object
                    | FieldType::TypedArray(_)
                    | FieldType::ObjectArray
                    | FieldType::Helper(_)
                    | FieldType::Interface(_)
            ) {
                // Object fields can change their referent's concrete class at runtime.
                return HeapLayout {
                    objects: true,
                    arrays: true,
                    engines: true,
                    pins: true,
                };
            }
            layout.arrays |= ty.array_kind().is_some();
            layout.engines |= ty.is_engine();
            layout.pins |= ty.is_pin();
        }
        layout
    }

    pub fn modified_fields(&self) -> Option<Vec<u8>> {
        self.dirty
            .get()
            .then(|| self.encode_fields(SnapshotKind::Persistent))
    }

    fn suspension_declarations(&self) -> Result<u8> {
        if self.t0.borrow().is_some()
            || self.suspended.borrow().is_some()
            || Shared::strong_count(&self.heap_pin) > 1
            || !self.bip.is_empty()
            || self.engines.borrow().iter().any(|e| !e.can_suspend())
            || self
                .objects
                .borrow()
                .iter()
                .any(|object| object.mac.is_some())
        {
            return Err(Error::Conflict);
        }
        self.services
            .session()
            .suspended_declarations()
            .ok_or(Error::Conflict)
    }

    /// Check for pending work before the first SuspendMechanism callback.
    pub fn can_suspend(&self) -> bool {
        self.suspension_declarations().is_ok()
    }

    /// Capture one quiescent instance for a TS 102 221 suspension, including
    /// objects reachable only through transient reference arrays.
    pub fn suspension_checkpoint(&self) -> Result<Vec<u8>> {
        let declared = self.suspension_declarations()?;
        let mut out = Vec::from(*b"JCS1");
        out.push(declared);
        // The library field can be the only reference to the array. Store its
        // live elements once, in the allocating applet's suspension record.
        {
            let statics = self.statics.access();
            for (id, array) in statics.arrays.borrow().owned_transient_arrays(self.aid()) {
                out.extend(id.to_be_bytes());
                out.extend_from_slice(&array.bytes);
            }
        }
        out.extend(self.encode_fields(SnapshotKind::Suspension));
        Ok(out)
    }

    fn current_heap_snapshot(&self, kind: SnapshotKind) -> Vec<u8> {
        self.encode_heap(
            SnapshotHeap {
                arrays: &self.arrays.borrow(),
                objects: &self.objects.borrow(),
                engines: &self.engines.borrow(),
                pins: &self.pins.borrow(),
            },
            self.fields.iter().map(Cell::get),
            kind,
        )
        .expect("the current heap has been checked during execution or restore")
    }

    fn encode_heap(
        &self,
        heap: SnapshotHeap<'_>,
        words: impl Iterator<Item = i16> + Clone,
        kind: SnapshotKind,
    ) -> Result<Vec<u8>> {
        let SnapshotHeap {
            arrays,
            objects,
            engines,
            pins,
        } = heap;
        let layout = self.heap_layout();
        let map = Heap {
            arrays,
            engines,
            pins,
            aid_count: self.aids.len(),
            shared_owner: &|index, iface| self.valid_shared_owner(index, iface),
            objects,
            classes: &self.package.helper_fields,
            interfaces: &self.package.interfaces,
        }
        .trace(
            self.package
                .field_types
                .iter()
                .flatten()
                .copied()
                .zip(words.clone()),
            kind == SnapshotKind::Suspension,
        )?;
        let mut record = HEAP_MAGIC.to_vec();
        if layout.objects {
            record.extend(map.shared_owners.to_be_bytes());
            for (i, aid) in self.aids.iter().enumerate() {
                if map.shared_owners & (1 << i) != 0 {
                    record.push(aid.len() as u8);
                    record.extend(aid);
                }
            }
        }
        // Fixed leading slots are package roots. Their payload is saved once
        // in the package image. Only instance-owned arrays are encoded here.
        let roots = self.package.interfaces.static_arrays.len();
        let instance_arrays = || map.arrays.live(arrays).skip(roots);
        for (index, value) in words.enumerate() {
            let word = self
                .package
                .field_types
                .as_ref()
                .map_or(value, |types| map.rewrite(types[index], value));
            record.extend(word.to_be_bytes());
        }
        if layout.objects {
            record.extend((map.objects.count() as u16).to_be_bytes());
            for object in map.objects.live(objects) {
                record.extend(object.class.unwrap_or(u16::MAX).to_be_bytes());
                record.extend(
                    object
                        .package_id
                        .as_deref()
                        .copied()
                        .unwrap_or(0)
                        .to_be_bytes(),
                );
                if object.package_id.is_some()
                    && !self.package.interfaces.opaque_native(object.class)
                {
                    // Ordinary object fields and cycles live in the package image.
                    continue;
                }
                if let Some(class) = object.class {
                    for (&ty, slot) in self.package.helper_fields[&class]
                        .iter()
                        .zip(&object.fields)
                    {
                        record.extend(map.rewrite(ty, slot.get()).to_be_bytes());
                    }
                }
            }
        }
        if layout.engines {
            record.push(map.engines.count() as u8);
            record.extend(map.engines.live(engines).map(Engine::snapshot_tag));
            if kind == SnapshotKind::Suspension {
                for engine in map.engines.live(engines) {
                    engine.encode_session(&mut record);
                }
            }
        }
        if layout.pins {
            record.push(map.pins.count() as u8);
            for pin in map.pins.live(pins) {
                pin.encode(&mut record);
                if kind == SnapshotKind::Suspension {
                    record.push(pin.session_state());
                }
            }
        }
        if layout.arrays {
            record.extend(((map.arrays.count() - roots) as u16).to_be_bytes());
            for array in instance_arrays() {
                // Reference arrays use a separate identity bit so their
                // component and package handle can both be present.
                let shared_reference =
                    array.kind == ArrayKind::Reference && array.package_id.is_some();
                let access = if array.read_only || shared_reference {
                    0x20
                } else {
                    0
                };
                let component_tag = if array.component.is_some()
                    || array.package_id.is_some() && !shared_reference
                {
                    0x08
                } else {
                    0
                };
                record.push(access | component_tag | array.lifetime as u8 | array.kind as u8);
                if let Some(id) = array.package_id.as_deref() {
                    record.extend(id.to_be_bytes());
                }
                if let Some(id) = array.component {
                    record.extend(id.to_be_bytes());
                }
                array.write_snapshot_length(&mut record);
                if kind == SnapshotKind::Suspension || array.lifetime == Lifetime::Persistent {
                    if array.kind == ArrayKind::Reference && array.package_id.is_none() {
                        for word in array.bytes.as_chunks::<2>().0 {
                            record.extend(
                                map.rewrite(FieldType::Object, i16::from_be_bytes(*word))
                                    .to_be_bytes(),
                            );
                        }
                    } else {
                        record.extend(&array.bytes);
                    }
                }
            }
        }
        Ok(record)
    }

    fn encode_fields(&self, kind: SnapshotKind) -> Vec<u8> {
        let mut record = self.current_heap_snapshot(kind);
        self.menu.encode(&mut record);
        crate::toolkit_files::encode(&self.watches.borrow(), &mut record);
        if self.timers.mask() != 0 {
            record.extend([b'T', b'M', self.timers.mask()]);
        }
        if self.services.ids.mask() != 0 {
            record.extend([b'S', b'I', self.services.ids.mask()]);
        }
        if self.poll_request.get() != 0 {
            record.extend(b"PI");
            record.extend(self.poll_request.get().to_be_bytes());
        }
        if let Some(services) = self.global_services() {
            let names = services.registered();
            if !names.is_empty() {
                record.extend(b"GS");
                record.extend((names.len() as u16).to_be_bytes());
                for &name in names.iter() {
                    record.extend(name.to_be_bytes());
                }
            }
        }
        if self.content_state.get() != self.initial_state {
            record.extend([b'G', b'P', self.content_state.get().0]);
        }
        record
    }

    pub fn restore_fields(&self, data: &[u8]) -> Result<()> {
        self.restore_fields_with_menu_allocations(data, false, true)
            .map(|_| ())
    }

    fn restore_fields_with_menu_allocations<'a>(
        &self,
        data: &'a [u8],
        restore_allocations: bool,
        bind_views: bool,
    ) -> Result<&'a [u8]> {
        let mut decoded =
            self.decode_fields(data, SnapshotKind::Persistent, restore_allocations)?;
        if bind_views {
            self.bind_package_views(&mut decoded)?;
        }
        if self.grant.limit() != Default::default() {
            let charge = decoded.memory_charge(self);
            let limit = self.grant.limit();
            if limit.nonvolatile.is_some_and(|n| charge.nonvolatile > n)
                || limit.volatile.is_some_and(|n| charge.volatile > n)
            {
                return Err(Error::InsufficientMemory);
            }
        }
        let previous_services = self.services.ids.mask();
        let previous_timers = self.timers.mask();
        if !self.timers.restore(decoded.timers) {
            return Err(Error::Encoding);
        }
        if !self.services.ids.restore(decoded.services) {
            self.timers.restore(previous_timers);
            return Err(Error::Encoding);
        }
        if !self.exclusive_events.restore(decoded.exclusive_events) {
            self.services.ids.restore(previous_services);
            self.timers.restore(previous_timers);
            return Err(Error::Encoding);
        }
        if self.grant.limit() != Default::default() {
            self.grant.settle(decoded.memory_charge(self))?;
        }
        let unused = decoded.unused_menu_ids;
        self.apply_fields(decoded);
        Ok(unused)
    }

    fn decode_fields<'a>(
        &self,
        mut data: &'a [u8],
        kind: SnapshotKind,
        restore_allocations: bool,
    ) -> Result<DecodedFields<'a>> {
        if Shared::strong_count(&self.heap_pin) > 1 {
            return Err(Error::Conflict);
        }
        data = data.strip_prefix(HEAP_MAGIC).ok_or(Error::Encoding)?;
        let layout = self.heap_layout();
        let mut owners = 0;
        if layout.objects {
            let (mask, rest) = data.split_first_chunk::<8>().ok_or(Error::Encoding)?;
            owners = u64::from_be_bytes(*mask);
            if self.aids.len() < 64 && owners >> self.aids.len() != 0 {
                return Err(Error::Encoding);
            }
            data = rest;
            for (i, aid) in self.aids.iter().enumerate() {
                if owners & (1 << i) != 0 {
                    let (len, rest) = data.split_first().ok_or(Error::Encoding)?;
                    if usize::from(*len) != aid.len() {
                        return Err(Error::Encoding);
                    }
                    data = rest.strip_prefix(aid.as_slice()).ok_or(Error::Encoding)?;
                }
            }
        }
        let live = kind == SnapshotKind::Suspension;
        use crate::jcvm::registry;
        let (words, mut tail) = data
            .split_at_checked(self.fields.len() * 2)
            .ok_or(Error::Encoding)?;
        let words = words.as_chunks::<2>().0;
        let mut objects = Vec::new();
        let mut heap_bytes = 0;
        if layout.objects {
            fn read_word(input: &mut &[u8]) -> Result<u16> {
                let (word, rest) = input.split_first_chunk::<2>().ok_or(Error::Encoding)?;
                *input = rest;
                Ok(u16::from_be_bytes(*word))
            }
            let count = usize::from(read_word(&mut tail)?);
            if count > crate::jcvm::MAX_OBJECTS {
                return Err(Error::Encoding);
            }
            let mut package_ids = alloc::collections::BTreeSet::new();
            for _ in 0..count {
                let class = read_word(&mut tail)?;
                let uid = read_word(&mut tail)?;
                let mut object = HeapObject::default();
                if uid != 0 {
                    if usize::from(uid) > crate::jcvm::MAX_OBJECTS
                        || (class >= 0x8000
                            && class != u16::MAX
                            && !self.package.interfaces.class_imports.contains_key(&class)
                            && !self.package.interfaces.opaque_native(Some(class)))
                        || !package_ids.insert(uid)
                    {
                        return Err(Error::Encoding);
                    }
                    object.package_id = Some(Shared::new(uid));
                }
                if class != u16::MAX {
                    if self.package.interfaces.abstract_helpers.contains(&class) {
                        return Err(Error::Encoding);
                    }
                    object.class = Some(class);
                    let schema = self
                        .package
                        .helper_fields
                        .get(&class)
                        .ok_or(Error::Encoding)?;
                    let is_registry = Some(class) == self.package.interfaces.registry_class;
                    let stored = if object.package_id.is_some()
                        && !self.package.interfaces.opaque_native(object.class)
                    {
                        0
                    } else {
                        schema.len()
                    };
                    let charged = if is_registry {
                        registry::BASE_FIELDS
                    } else {
                        schema.len()
                    };
                    let len = stored * size_of::<i16>();
                    heap_bytes += charged * size_of::<i16>();
                    if heap_bytes > MAX_HEAP_BYTES {
                        return Err(Error::Encoding);
                    }
                    let (fields, rest) = tail.split_at_checked(len).ok_or(Error::Encoding)?;
                    tail = rest;
                    object.fields = fields
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|word| Cell::new(i16::from_be_bytes(*word)))
                        .collect();
                    object.fields.resize_with(schema.len(), || Cell::new(0));
                }
                objects.push(object);
            }
        }
        let mut engines = Vec::new();
        if layout.engines {
            let (&count, rest) = tail.split_first().ok_or(Error::Encoding)?;
            if usize::from(count) > MAX_ENGINES {
                return Err(Error::Encoding);
            }
            let (algorithms, rest) = rest
                .split_at_checked(usize::from(count))
                .ok_or(Error::Encoding)?;
            for &algorithm in algorithms {
                engines.push(Engine::restore(algorithm).ok_or(Error::Encoding)?);
            }
            tail = rest;
            if live {
                for engine in &mut engines {
                    engine.restore_session(&mut tail)?;
                }
            }
        }
        let mut pins = Vec::new();
        if layout.pins {
            let (&count, rest) = tail.split_first().ok_or(Error::Encoding)?;
            if usize::from(count) > MAX_PINS {
                return Err(Error::Encoding);
            }
            tail = rest;
            for id in 0..count {
                let mut pin = OwnerPin::decode(&mut tail)?;
                if kind == SnapshotKind::Suspension {
                    let (&state, rest) = tail.split_first().ok_or(Error::Encoding)?;
                    let subclass = objects.iter().any(|object| {
                        object
                            .class
                            .and_then(|class| self.package.interfaces.owner_pin_slots.get(&class))
                            .and_then(|slot| object.fields.get(*slot))
                            .is_some_and(|field| field.get() == i16::from(id) + 1)
                    });
                    pin.restore_session_state(state, subclass)?;
                    tail = rest;
                }
                pins.push(pin);
            }
        }
        let roots = &self.package.interfaces.static_arrays;
        heap_bytes += roots.iter().map(|r| r.len).sum::<usize>();
        if heap_bytes > MAX_HEAP_BYTES {
            return Err(Error::Encoding);
        }
        let mut arrays: Vec<_> = roots
            .iter()
            .map(crate::jcvm::StaticArray::heap_view)
            .collect();
        if layout.arrays {
            fn size(input: &mut &[u8]) -> Result<usize> {
                let (word, rest) = input.split_first_chunk::<2>().ok_or(Error::Encoding)?;
                *input = rest;
                Ok(u16::from_be_bytes(*word) as usize)
            }
            let count = size(&mut tail)?;
            if count + roots.len() > MAX_ARRAYS {
                return Err(Error::Encoding);
            }
            for _ in 0..count {
                let (kind, lifetime, read_only, component, package_id) = {
                    let (tag, rest) = tail.split_first().ok_or(Error::Encoding)?;
                    tail = rest;
                    let kind = match tag & 0xd0 {
                        0 => ArrayKind::Byte,
                        0x10 if self.package.scalar_int => ArrayKind::Int,
                        0x40 => ArrayKind::Boolean,
                        0x80 => ArrayKind::Short,
                        0xc0 if layout.objects => ArrayKind::Reference,
                        _ => return Err(Error::Encoding),
                    };
                    let shared_reference = tag & 0x20 != 0 && kind == ArrayKind::Reference;
                    let read_only = tag & 0x20 != 0 && !shared_reference;
                    let lifetime = Lifetime::from_tag(tag & 0x07).ok_or(Error::Encoding)?;
                    if read_only {
                        return Err(Error::Encoding);
                    }
                    let package_id =
                        if shared_reference || tag & 8 != 0 && kind != ArrayKind::Reference {
                            let id = size(&mut tail)? as i16;
                            // Binding checks this identity against the canonical package heap,
                            // including arrays shared through a sibling SIO call.
                            if id >= 0 || id < -(MAX_ARRAYS as i16) {
                                return Err(Error::Encoding);
                            }
                            Some(Shared::new(id))
                        } else {
                            None
                        };
                    let component = if tag & 8 != 0 && kind == ArrayKind::Reference {
                        let id = size(&mut tail)? as u16;
                        if lifetime != Lifetime::Persistent
                            || !self.package.interfaces.array_components.contains_key(&id)
                        {
                            return Err(Error::Encoding);
                        }
                        Some(id)
                    } else {
                        None
                    };
                    (kind, lifetime, read_only, component, package_id)
                };
                let len = kind.read_snapshot_length(&mut tail)?;
                heap_bytes += len;
                if heap_bytes > MAX_HEAP_BYTES
                    || len % kind.width() != 0
                    || len / kind.width() > i16::MAX as usize
                {
                    return Err(Error::Encoding);
                }
                let bytes = if live || lifetime == Lifetime::Persistent {
                    let (bytes, rest) = tail.split_at_checked(len).ok_or(Error::Encoding)?;
                    tail = rest;
                    bytes.to_vec()
                } else {
                    alloc::vec![0; len]
                };
                if package_id.is_some()
                    && !self
                        .package
                        .interfaces
                        .stable_array_elements(kind, component, &bytes)
                {
                    return Err(Error::Encoding);
                }
                arrays.push(HeapArray {
                    package_id,
                    component,
                    global: false,
                    peer_global: None,
                    global_elements: Default::default(),
                    read_only,
                    kind,
                    bytes,
                    lifetime,
                });
            }
        }
        let applet_word = words.last().copied().map(i16::from_be_bytes);
        let mut remote_ids = alloc::collections::BTreeSet::new();
        if !crate::jcvm::rmi::assigned_ids(applet_word, &objects, &self.package.interfaces)
            .all(|id| remote_ids.insert(id))
        {
            return Err(Error::Conflict);
        }
        crate::jcvm::validate_tlv_graph(&objects, &arrays, &self.package.interfaces)?;
        for object in &objects {
            object.validate_native_state(
                &self.package.interfaces,
                &arrays,
                &objects,
                applet_word,
            )?;
        }
        let (menu, unused_menu_ids) = self.menu.decode(&mut tail, restore_allocations)?;
        let watches = crate::toolkit_files::decode(&mut tail)?;
        let registry_exists = objects
            .iter()
            .any(|o| o.class.is_some() && o.class == self.package.interfaces.registry_class);
        let mut read_mask = |tag: &[u8]| -> Result<u8> {
            let Some(rest) = tail.strip_prefix(tag) else {
                return Ok(0);
            };
            let (&mask, rest) = rest.split_first().ok_or(Error::Encoding)?;
            if mask == 0 {
                return Err(Error::Encoding);
            }
            tail = rest;
            Ok(mask)
        };
        let timer_mask = read_mask(b"TM")?;
        let service_mask = read_mask(b"SI")?;
        let mut poll_request = 0;
        if let [b'P', b'I', hi, lo, rest @ ..] = tail {
            poll_request = i16::from_be_bytes([*hi, *lo]);
            if crate::jcvm::registry::poll_seconds(poll_request).is_none() {
                return Err(Error::Encoding);
            }
            tail = rest;
        }
        if !registry_exists
            && (!menu.is_empty()
                || !watches.is_empty()
                || timer_mask != 0
                || service_mask != 0
                || poll_request != 0)
        {
            return Err(Error::Encoding);
        }
        let mut global_services = Vec::new();
        if let [b'G', b'S', hi, lo, rest @ ..] = tail {
            let entry = self.global_services().ok_or(Error::Encoding)?;
            let len = usize::from(u16::from_be_bytes([*hi, *lo]));
            let (names, remainder) = rest
                .split_at_checked(2 * len)
                .filter(|_| len != 0)
                .ok_or(Error::Encoding)?;
            for pair in names.as_chunks::<2>().0 {
                let name = u16::from_be_bytes(*pair);
                if !entry.permits(name)
                    || global_services.last().is_some_and(|&previous| {
                        previous >= name
                            || crate::application::GlobalServices::matches(previous, name)
                    })
                    || self.service_directory.iter().enumerate().any(|(i, other)| {
                        i != self.current && other.as_ref().is_some_and(|peer| peer.provides(name))
                    })
                {
                    return Err(Error::Conflict);
                }
                global_services.push(name);
            }
            tail = remainder;
        }
        let state = match tail {
            [] => self.initial_state,
            [b'G', b'P', state]
                if (*state & 0x7f == self.initial_state.0 & 0x7f)
                    || (self.initial_state.0 & 0x7f == 3 && *state & 0x7f == 7)
                    || (self.package.gp_api
                        && (self.initial_state.0 & 0x7f == 3
                            || ContentState(self.initial_state.0 & 0x7f).selectable())
                        && ContentState(*state & 0x7f).selectable()) =>
            {
                ContentState(*state)
            }
            _ => return Err(Error::Encoding),
        };
        let map = Heap {
            arrays: &arrays,
            engines: &engines,
            pins: &pins,
            aid_count: self.aids.len(),
            shared_owner: &|index, iface| self.valid_shared_owner(index, iface),
            objects: &objects,
            classes: &self.package.helper_fields,
            interfaces: &self.package.interfaces,
        }
        .trace(
            self.package
                .field_types
                .iter()
                .flatten()
                .copied()
                .zip(words.iter().map(|w| i16::from_be_bytes(*w))),
            live,
        )?;
        let masks = objects
            .iter()
            .filter(|obj| {
                obj.class.is_some() && obj.class == self.package.interfaces.registry_class
            })
            .map(crate::jcvm::registry::subscriptions)
            .fold(0, |a, b| a | b);
        let slots = crate::jcvm::registry::exclusive_event_slots(masks);
        if masks
            & (ToolkitEvent::FormattedSmsCb.mask()
                | ToolkitEvent::FormattedSmsPpEnv.mask()
                | ToolkitEvent::FormattedSmsPpUpdate.mask()
                | ToolkitEvent::FormattedUssd.mask())
            != 0
            && self.toolkit_addresses().is_empty()
        {
            return Err(Error::Encoding);
        }
        if owners != map.shared_owners || !map.complete() {
            return Err(Error::Encoding);
        }
        if self.quota.specified() {
            let table = &self.package.interfaces;
            let payload =
                crate::jcvm::instance_payload(&objects, &arrays, table.registry_class, None);
            let used = crate::jcvm::instance_usage(
                payload,
                self.fields.len(),
                engines.len(),
                &pins,
                Some(table),
            );
            if self.quota.nonvolatile.is_some_and(|n| n < used.nonvolatile)
                || self.quota.volatile.is_some_and(|n| n < used.volatile)
            {
                return Err(Error::InsufficientMemory);
            }
        }
        Ok(DecodedFields {
            words,
            objects,
            arrays,
            engines,
            pins,
            menu,
            unused_menu_ids,
            watches,
            poll_request,
            state,
            global_services,
            timers: timer_mask,
            services: service_mask,
            exclusive_events: slots,
            declared_services: 0,
            package_transients: Vec::new(),
        })
    }

    fn apply_fields(&self, decoded: DecodedFields<'_>) {
        self.services
            .set_session(crate::toolkit_identifiers::ServiceSession::resumed(
                decoded.declared_services,
            ));
        self.bip.clear();
        for (field, value) in self.fields.iter().zip(decoded.words) {
            field.set(i16::from_be_bytes(*value));
        }
        // Restoring the heap gives its members new indices.
        self.t0.take();
        self.suspended.take();
        self.objects.replace(decoded.objects);
        self.arrays.replace(decoded.arrays);
        self.engines.replace(decoded.engines);
        self.pins.replace(decoded.pins);
        self.menu.entries.replace(decoded.menu);
        self.watches.replace(decoded.watches);
        self.poll_request.set(decoded.poll_request);
        if let Some(entry) = self.global_services() {
            *entry.registered() = decoded.global_services;
        }
        self.content_state.set(decoded.state);
        self.clear_modified();
    }

    fn bind_package_views(&self, decoded: &mut DecodedFields<'_>) -> Result<()> {
        if !self.package.interfaces.package_natives.is_empty()
            || decoded.arrays.iter().any(|a| a.package_id.is_some())
            || decoded.objects.iter().any(|o| o.package_id.is_some())
        {
            let statics = self.statics.access();
            let roots = statics.arrays.borrow();
            roots.validate_views(&decoded.arrays)?;
            let table = &self.package.interfaces;
            let native = roots.validate_object_views(&decoded.objects, self.aid(), table)?;
            if native
                != roots
                    .native_owners(table)
                    .filter(|&aid| aid == self.aid())
                    .count()
            {
                return Err(Error::Encoding);
            }
            roots.bind_views(&mut decoded.arrays)?;
            roots.bind_object_views(&mut decoded.objects);
        }
        Ok(())
    }

    fn decode_suspension<'a>(&self, data: &'a [u8]) -> Result<DecodedFields<'a>> {
        let (&declared, body) = data
            .strip_prefix(b"JCS1")
            .and_then(|s| s.split_first())
            .ok_or(Error::Encoding)?;
        let mut body = body;
        let mut package_transients = Vec::new();
        {
            let statics = self.statics.access();
            let roots = statics.arrays.borrow();
            for (expected, a) in roots.owned_transient_arrays(self.aid()) {
                let (id, rest) = body.split_first_chunk::<2>().ok_or(Error::Encoding)?;
                if i16::from_be_bytes(*id) != expected {
                    return Err(Error::Conflict);
                }
                let (bytes, rest) = rest
                    .split_at_checked(a.bytes.len())
                    .ok_or(Error::Encoding)?;
                if !roots.valid_suspended_elements(a, bytes, &self.package.interfaces) {
                    return Err(Error::Encoding);
                }
                package_transients.push((expected, bytes));
                body = rest;
            }
        }
        let mut decoded = self.decode_fields(body, SnapshotKind::Suspension, false)?;
        decoded.package_transients = package_transients;
        // Identifiers, registrations and life cycle were loaded from the
        // Profile. A suspended heap must refer to these same allocations.
        if declared & !decoded.services != 0
            || decoded.timers != self.timers.mask()
            || decoded.services != self.services.ids.mask()
            || decoded.exclusive_events != self.exclusive_events.mask()
            || self
                .global_services()
                .is_some_and(|entry| *entry.registered() != decoded.global_services)
            || decoded.state != self.content_state.get()
            || decoded.menu != *self.menu.entries.borrow()
            || decoded.watches != *self.watches.borrow()
            || decoded.poll_request != self.poll_request.get()
        {
            return Err(Error::Conflict);
        }
        // Package records own shared array contents. Either cached view can
        // predate a sibling's last write.
        // Compare the instance references using the current package contents.
        self.bind_package_views(&mut decoded)?;
        if decoded.arrays.iter().any(|view| view.package_id.is_some()) {
            let statics = self.statics.access();
            let roots = statics.arrays.borrow();
            roots.load_views(&mut self.arrays.borrow_mut());
        }
        // A checkpoint can change reachability through transient arrays, which
        // changes heap indices. Compare the canonical persistent graph before
        // applying it so stale snapshots cannot roll back fields or PIN tries.
        let persistent = self.encode_heap(
            SnapshotHeap {
                arrays: &decoded.arrays,
                objects: &decoded.objects,
                engines: &decoded.engines,
                pins: &decoded.pins,
            },
            decoded.words.iter().map(|w| i16::from_be_bytes(*w)),
            SnapshotKind::Persistent,
        )?;
        if persistent != self.current_heap_snapshot(SnapshotKind::Persistent) {
            return Err(Error::Conflict);
        }
        decoded.declared_services = declared;
        Ok(decoded)
    }

    // Replay can reserve different automatic IDs after an earlier instance was deleted.
    pub(crate) fn restore_registry_fields(
        &mut self,
        data: &[u8],
        restore_allocations: bool,
        occupied: &mut [bool; 256],
    ) -> Result<()> {
        let unused = self.restore_fields_with_menu_allocations(data, restore_allocations, false)?;
        for (reservation, id) in self.menu.reservations.iter_mut().zip(
            self.menu
                .entries
                .get_mut()
                .iter()
                .map(|entry| entry.id)
                .chain(unused.iter().copied()),
        ) {
            if core::mem::replace(&mut occupied[usize::from(id)], true) {
                return Err(Error::Conflict);
            }
            reservation[1] = id;
        }
        Ok(())
    }
}

impl InstalledProfile {
    /// Restore the quiescent VM instances and terminal file reservations as one
    /// operation, after checking every instance against its installed AID.
    pub fn resume_uicc_session(
        &mut self,
        sessions: &[(&[u8], &[u8])],
        reservations: &[(usize, usize)],
        limit: u32,
    ) -> Result<()> {
        self.resume_uicc_session_with_ids(sessions, reservations, limit, &[])
    }

    /// Include the identities of objects owned by other installed Profiles.
    pub fn resume_uicc_session_with_ids(
        &mut self,
        sessions: &[(&[u8], &[u8])],
        reservations: &[(usize, usize)],
        limit: u32,
        other_ids: &[u16],
    ) -> Result<()> {
        self.resume_uicc_session_with_memory(sessions, reservations, limit, other_ids, None)
    }

    /// Check the complete suspended heap before restoring any application.
    pub fn resume_uicc_session_with_memory(
        &mut self,
        sessions: &[(&[u8], &[u8])],
        reservations: &[(usize, usize)],
        limit: u32,
        other_ids: &[u16],
        memory: Option<crate::security_domain::LoadMemory>,
    ) -> Result<()> {
        let mut memory = memory;
        if sessions.len() != self.applets.len() {
            return Err(Error::Conflict);
        }
        let mut heaps = Vec::with_capacity(sessions.len());
        let mut ids: alloc::collections::BTreeSet<_> = other_ids.iter().copied().collect();
        for (app, &(aid, bytes)) in self.applets.iter().zip(sessions) {
            if aid != app.aid() {
                return Err(Error::Conflict);
            }
            let heap = app.decode_suspension(bytes)?;
            if !crate::jcvm::rmi::assigned_ids(
                heap.words.last().copied().map(i16::from_be_bytes),
                &heap.objects,
                &app.package.interfaces,
            )
            .all(|id| ids.insert(id))
            {
                return Err(Error::Conflict);
            }
            if app.quota.specified() {
                if let Some(budget) = &mut memory {
                    let table = &app.package.interfaces;
                    let payload = crate::jcvm::instance_payload(
                        &heap.objects,
                        &heap.arrays,
                        table.registry_class,
                        None,
                    );
                    let usage = crate::jcvm::instance_usage(
                        payload,
                        heap.words.len(),
                        heap.engines.len(),
                        &heap.pins,
                        Some(table),
                    );
                    *budget = budget.checked_sub(app.quota.charge(usage))?;
                }
            }
            heaps.push(heap);
        }
        let file_limit = memory.map_or(limit, |m| m.nonvolatile);
        if self.file_tree().file_growth() > file_limit {
            return Err(Error::InsufficientMemory);
        }
        // Charge the complete replacement before publishing any restored heap.
        let old: Vec<_> = self
            .applets
            .iter()
            .map(|app| app.grant.charged.get())
            .collect();
        for app in &self.applets {
            app.grant.settle(crate::security_domain::LoadMemory::ZERO)?;
        }
        let admit = self
            .applets
            .iter()
            .zip(&heaps)
            .try_for_each(|(app, heap)| {
                if app.grant.limit() != Default::default() {
                    app.grant.settle(heap.memory_charge(app))?;
                }
                Ok(())
            })
            .and_then(|()| self.restore_ber_reservations(reservations, file_limit));
        if let Err(error) = admit {
            for app in &self.applets {
                app.grant.settle(crate::security_domain::LoadMemory::ZERO)?;
            }
            for (app, previous) in self.applets.iter().zip(old) {
                app.grant.settle(previous)?;
            }
            return Err(error);
        }
        for (app, heap) in self.applets.iter().zip(heaps) {
            {
                let statics = app.statics.access();
                let mut roots = statics.arrays.borrow_mut();
                for (id, bytes) in &heap.package_transients {
                    roots.resume_array(*id, bytes);
                }
            }
            app.apply_fields(heap);
        }
        Ok(())
    }
}
