//! Execution state, frame calls, memory limits and exception handling.
use super::*;

impl Execution<'_> {
    pub(super) fn pin_suspended_peer_heaps(&self) -> Exec<Vec<Shared<()>>> {
        let mut owners = 0u64;
        for value in self
            .suspended_frames
            .iter()
            .flat_map(|frame| frame.locals.iter().flatten().chain(&frame.stack))
            .chain(self.sensitive_result.as_ref().map(|(_, value)| value))
        {
            let owner = match value {
                Value::Shared(reference) => reference.helper_owner(),
                Value::PrivateReference { owner, .. } => Some(*owner),
                _ => None,
            };
            if let Some(owner) = owner {
                owners |= 1u64 << owner;
            }
        }
        let mut pins = Vec::with_capacity(owners.count_ones() as usize);
        while owners != 0 {
            let owner = owners.trailing_zeros() as usize;
            pins.push(
                self.environment
                    .peer_applets
                    .get(owner)
                    .ok_or(FAULT)?
                    .pin_heap(),
            );
            owners &= owners - 1;
        }
        Ok(pins)
    }

    pub(super) fn resume_frames(
        &mut self,
        frames: Vec<SuspendedFrame>,
        mut result: Exec<Option<Value>>,
        base_depth: u8,
    ) -> Exec<Option<Value>> {
        let mut frames = frames.into_iter();
        while let Some(mut frame) = frames.next() {
            let (method, methods) = match &frame.method {
                FrameMethod::Library {
                    programs,
                    refs,
                    index,
                } => {
                    self.library_programs = Some(programs.clone());
                    self.library_class_refs = refs.clone();
                    (programs.get(*index), programs.as_ref())
                }
                entry => {
                    self.library_programs = None;
                    self.library_class_refs = None;
                    let method = match entry {
                        FrameMethod::Internal(index) => self.internal_methods.get(*index),
                        FrameMethod::Process => Some(self.processor),
                        FrameMethod::Select => self.environment.select,
                        FrameMethod::Deselect => self.environment.deselect,
                        FrameMethod::Library { .. } => unreachable!(),
                    };
                    (method, self.internal_methods)
                }
            };
            let method = method.ok_or(FAULT)?;
            self.call_depth = base_depth + frames.len() as u8;
            log::trace!(
                "JCVM resume method={:p} next={} channel={} depth={} result={result:?}",
                method.ops.as_ptr(),
                frame.next,
                self.channel,
                self.call_depth
            );
            if let Some(kind) = frame.sensitive {
                self.sensitive_result = result.as_ref().ok().and_then(|v| v.map(|v| (kind, v)));
            }
            if let Op::Native(Native::GetShareable(_)) = method.ops[frame.next - 1] {
                // RE 6.2.7.2 also maps exceptions from a resumed getter to null.
                if self.raised.take().is_some() {
                    self.raised_object = None;
                    result = Ok(Some(Value::Null));
                }
            }
            if let Some(class) = self.raised {
                let Some(target) = method.catch_target(frame.next - 1, self, class) else {
                    continue;
                };
                frame.next = target;
                frame.stack.clear();
                frame.stack.push(self.take_exception(class));
            } else {
                frame.stack.extend(result?);
            }
            result = method
                .execute_frame(
                    self,
                    frame.locals,
                    frame.stack,
                    frame.next,
                    methods,
                    frame.entry_receiver,
                )
                .inspect_err(|status| {
                    log::debug!(
                    "JCVM resumed frame failed method={:p} channel={} depth={} status={status:04X}",
                    method.ops.as_ptr(),
                    self.channel,
                    self.call_depth
                );
                });
            if self.proactive.command.is_some()
                || self.peer_transaction.is_some()
                || self.waiting_for_t0()
            {
                self.suspended_frames.extend(frames);
                break;
            }
        }
        result
    }

    pub(super) fn uicc_volatile_array(&mut self) -> Option<Value> {
        let env = &self.environment;
        if !env.can_use_volatile_array(env.current) {
            self.raised = Some(ExceptionClass::Security);
            return None;
        }
        let id = *self.volatile_array.get_or_insert_with(|| {
            let id = self.arrays.len();
            self.arrays.push(HeapArray {
                package_id: None,
                component: None,
                kind: ArrayKind::Byte,
                lifetime: Lifetime::Reset,
                global: true,
                peer_global: None,
                global_elements: Default::default(),
                read_only: false,
                bytes: env.uicc_command_array.map_or_else(
                    || vec![0; UICC_VOLATILE_BYTES],
                    |array| array.get().to_vec(),
                ),
            });
            id
        });
        Some(Value::Array(id, ArrayKind::Byte))
    }

    pub(super) fn publish_uicc_array(&self) {
        if let (Some(id), Some(target)) = (self.volatile_array, self.environment.uicc_command_array)
        {
            let bytes = self.arrays[id]
                .bytes
                .as_slice()
                .try_into()
                .expect("UICC array length");
            target.set(bytes);
        }
    }

    pub(super) fn toolkit_outcome(mut self, result: Exec<Option<Value>>) -> Exec<ToolkitOutcome> {
        if let Some(command) = self.proactive.command.take() {
            self.publish_uicc_array();
            result?;
            let heap_pins = self.pin_suspended_peer_heaps()?;
            let continuation = alloc::boxed::Box::new(ToolkitContinuation {
                geo_info: self.geo_info.as_ref().map(|info| info.save()),
                heap_pins,
                frames: self.suspended_frames,
                envelope: self.envelope.map(|e| SavedEnvelope {
                    formatted: e.formatted,
                    tag: e.tag,
                    list: e.list.to_vec(),
                    selected: e.selected.get(),
                    usat_selected: e.usat_selected.get(),
                }),
                capability_cursor: self.capability_cursor.get(),
                proactive: self.proactive,
                reasons: self.reasons,
                remaining: self.remaining,
                volatile_array: self.volatile_array,
                deleted: self.deleted,
                one_shot: self.one_shot,
                crypto_slots: self.crypto_slots,
                one_shot_generation: self.one_shot_generation,
                library_references: self.library_references,
                sensitive_result: self.sensitive_result,
            });
            return Ok(Some((command, continuation)));
        }
        let result = self.finish(result);
        file_view::clear_toolkit_context(&mut self);
        result.map(|_| None)
    }

    pub(super) fn restricted_reference(&self, value: Value) -> bool {
        match value {
            Value::Array(id, _) => self.arrays[id].global || self.arrays[id].read_only,
            Value::GeoInfo
            | Value::TerminalCapabilityHandler
            | Value::EnvelopeHandler
            | Value::UsatEnvelopeHandler
            | Value::ProactiveHandler
            | Value::ProactiveResponseHandler
            | Value::EnvelopeResponseHandler
            | Value::OneShot(..)
            | Value::OneShotCrypto(_)
            | Value::Apdu
            | Value::Buffer
            | Value::Exception(_) => true,
            _ => false,
        }
    }

    pub(super) fn new_byte_object(
        &mut self,
        class: u16,
        length: i16,
        lifetime: Lifetime,
    ) -> Option<Value> {
        self.new_byte_object_with_fields(class, length, lifetime, &[])
    }

    pub(super) fn new_byte_object_with_fields(
        &mut self,
        class: u16,
        length: i16,
        lifetime: Lifetime,
        extra: &[i16],
    ) -> Option<Value> {
        let field_bytes = (1 + extra.len()) * size_of::<i16>();
        if self.objects.len() >= MAX_OBJECTS || self.remaining_heap_bytes() < field_bytes {
            self.raise_with_reason(ExceptionClass::System, 5);
            return None;
        }
        let array_space = self.available_data(lifetime);
        let field_charge = if lifetime == Lifetime::Persistent {
            field_bytes
        } else {
            0
        };
        if length as usize > array_space.saturating_sub(field_charge)
            || length as usize + field_bytes > self.heap_headroom()
        {
            self.raise_with_reason(
                ExceptionClass::System,
                if lifetime == Lifetime::Persistent {
                    5
                } else {
                    2
                },
            );
            return None;
        }
        let Value::Array(id, _) = self.allocate_array(ArrayKind::Byte, length, lifetime, false)?
        else {
            unreachable!()
        };
        let index = self.objects.len();
        self.objects.push(HeapObject {
            class: Some(class),
            fields: core::iter::once((id + 1) as i16)
                .chain(extra.iter().copied())
                .map(core::cell::Cell::new)
                .collect(),
            ..Default::default()
        });
        Some(Value::Object(index))
    }

    pub(super) fn allocate_array(
        &mut self,
        kind: ArrayKind,
        length: i16,
        lifetime: Lifetime,
        global: bool,
    ) -> Option<Value> {
        let Ok(length) = usize::try_from(length) else {
            self.raised = Some(ExceptionClass::NegativeArraySize);
            return None;
        };
        let bytes = length * kind.width();
        let entry_full = global
            && self
                .peer_global_capacity
                .is_some_and(|(slots, space)| slots == 0 || space < bytes);
        if entry_full
            || self.application_array_count() >= MAX_ARRAYS
            || bytes > self.available_data(lifetime)
        {
            let reason = if lifetime == Lifetime::Persistent {
                5
            } else {
                2
            };
            self.raise_with_reason(ExceptionClass::System, reason);
            return None;
        }
        if global {
            if let Some((slots, space)) = &mut self.peer_global_capacity {
                *slots -= 1;
                *space -= bytes;
            }
        }
        let id = self.arrays.len();
        self.arrays.push(HeapArray {
            package_id: None,
            component: None,
            kind,
            lifetime,
            global,
            peer_global: None,
            global_elements: Default::default(),
            bytes: vec![0; bytes],
            read_only: false,
        });
        Some(Value::Array(id, kind))
    }

    pub(super) fn access_word_array(
        &mut self,
        source: Value,
        index: usize,
        value: Option<Value>,
        expected: ArrayKind,
    ) -> Exec<Option<Value>> {
        let reference = expected == ArrayKind::Reference;
        // JCRE §6.2.8.2 applies the reference firewall before aastore's
        // index and component checks on the referenced array.
        if reference
            && matches!(source, Value::Array(_, ArrayKind::Reference))
            && value.is_some_and(|v| self.restricted_reference(v))
        {
            self.raised = Some(ExceptionClass::Security);
            return Ok(None);
        }
        let wrong_component = match (source, value) {
            (Value::Array(id, ArrayKind::Reference), Some(value)) => self
                .arrays
                .get(id)
                .and_then(|a| a.component)
                .is_some_and(|component| {
                    self.processor
                        .interfaces
                        .array_components
                        .get(&component)
                        .is_none_or(|ty| !self.accepts(*ty, value))
                }),
            _ => false,
        };
        let id = match source {
            Value::Null => {
                self.raised = Some(ExceptionClass::NullPointer);
                return Ok(None);
            }
            Value::Array(id, kind) if kind == expected => id,
            _ => return Err(FAULT),
        };
        let array = self.arrays.get(id).ok_or(FAULT)?;
        if index >= array.bytes.len() / expected.width() {
            self.raised = Some(ExceptionClass::ArrayBounds);
            return Ok(None);
        }
        if reference && array.global {
            return self.global_array_element(id, index, value);
        }
        if let Some(value) = value {
            if array.read_only {
                self.raised = Some(ExceptionClass::Security);
                return Ok(None);
            }
            if wrong_component {
                self.raised = Some(ExceptionClass::ArrayStore);
                return Ok(None);
            }
            if !self.prepare_peer_store(source, index, value)? {
                return Ok(None);
            }
        }
        let array = &mut self.arrays[id];
        if expected == ArrayKind::Int {
            let slot = &mut array.bytes.as_chunks_mut::<4>().0[index];
            let Some(value) = value else {
                return Ok(Some(Value::Int(i32::from_be_bytes(*slot))));
            };
            *slot = value.integer()?.to_be_bytes();
            if array.lifetime == Lifetime::Persistent {
                self.dirty.set(true);
            }
            return Ok(None);
        }
        let slot = &mut array.bytes.as_chunks_mut::<2>().0[index];
        let Some(value) = value else {
            let word = i16::from_be_bytes(*slot);
            if reference && array.package_id.is_some() && word < 0 {
                return self.import_array_element(word);
            }
            return Ok(Some(if reference {
                Value::unpack_reference(word).ok_or(FAULT)?
            } else {
                Value::Short(word)
            }));
        };
        if reference && array.package_id.is_some() {
            if let Value::Object(object) = value {
                let Value::Array(parent, _) = source else {
                    return Err(FAULT);
                };
                if let Some(id) = self.publish_object_graph(object)? {
                    self.arrays[parent].bytes.as_chunks_mut::<2>().0[index] =
                        package_graph::handle(id).to_be_bytes();
                    self.dirty.set(true);
                }
                return Ok(None);
            }
            if let Value::Array(child, _) = value {
                if child >= self.processor.interfaces.static_arrays.len() {
                    let Value::Array(parent, _) = source else {
                        return Err(FAULT);
                    };
                    if let Some(id) = self.publish_array(child)? {
                        self.arrays[parent].bytes.as_chunks_mut::<2>().0[index] = id.to_be_bytes();
                        self.dirty.set(true);
                    }
                    return Ok(None);
                }
            }
        }
        let word = if reference {
            let (ty, index) = value.persistent_reference(self.pins).ok_or(FAULT)?;
            let word = pack_object(ty, index).ok_or(FAULT)?;
            if array.package_id.is_some()
                && !self
                    .processor
                    .interfaces
                    .stable_array_element(array.component, word)
            {
                return Err(FAULT);
            }
            word
        } else {
            value.short()?
        };
        *slot = word.to_be_bytes();
        if array.lifetime == Lifetime::Persistent {
            self.dirty.set(true);
        }
        Ok(None)
    }

    pub(super) fn interface_targets(&self, value: Value, interface: u16) -> Option<&[usize]> {
        let class = match value {
            Value::This => None,
            Value::Object(id) => Some(self.objects.get(id)?.class?),
            _ => return None,
        };
        self.environment
            .interfaces?
            .implementations
            .get(&(class, interface))
            .map(Vec::as_slice)
    }

    pub(super) fn get_shareable(&mut self, server: Value, parameter: i8) -> Exec<Option<Value>> {
        if server == Value::Null || self.pending_instance_aid.is_some() {
            return Ok(Some(Value::Null));
        }
        let name = aid::Name::resolve(self, server).map_err(|_| FAULT)?;
        let env = &self.environment;
        let Some(index) = env.aids.iter().position(|aid| aid == name.as_slice()) else {
            return Ok(Some(Value::Null));
        };
        let bit = 1_u64 << index;
        if env.shareable_servers.multiselectable & bit == 0
            && env.other_channels.contains(&Some(index))
        {
            self.raised = Some(ExceptionClass::Security);
            return Ok(Some(Value::Null));
        }
        if env.shareable_servers.custom_getters & bit == 0 {
            return Ok(Some(Value::Null));
        }
        if index != env.current {
            return self.peer_call(index, shareable::Method::Getter(parameter), &[]);
        }
        let method = self
            .internal_methods
            .get(env.shareable_getter.ok_or(FAULT)?)
            .ok_or(FAULT)?;
        let args = [
            Value::This,
            Value::Aid(index),
            Value::Short(i16::from(parameter)),
        ];
        self.sensitive_result = None; // The getter starts an applet entry even in this context.
        let outcome = self.invoke(method, &args)?;
        // RE §6.2.7.2 converts an uncaught Java exception from the getter to null.
        if self.raised.take().is_some() {
            self.raised_object = None;
            return Ok(Some(Value::Null));
        }
        if self.waiting_for_t0() {
            return Ok(None);
        }
        let value = outcome.ok_or(FAULT)?;
        self.accepts(
            MethodType::Interface(self.processor.interfaces.shareable),
            value,
        )
        .then_some(Some(value))
        .ok_or(FAULT)
    }

    pub(super) fn object_exception_reason(&self, id: usize) -> Option<&core::cell::Cell<i16>> {
        let class = self.object_exception(id)?;
        if class as usize >= ExceptionClass::REASON_SLOTS {
            return None;
        }
        self.objects[id].fields.first()
    }

    pub(super) fn object_exception(&self, id: usize) -> Option<ExceptionClass> {
        self.environment
            .interfaces?
            .exception_class(self.objects.get(id)?.class?)
    }

    pub(super) fn access_exception_reason(
        &mut self,
        receiver: Value,
        write: Option<i16>,
    ) -> Exec<Option<Value>> {
        match receiver {
            Value::Exception(class) => {
                let slot = self.reasons.get_mut(class as usize).ok_or(FAULT)?;
                if let Some(reason) = write {
                    *slot = reason as u16;
                } else {
                    return Ok(Some(Value::Short(*slot as i16)));
                }
            }
            Value::Object(id) => {
                let slot = self.object_exception_reason(id).ok_or(FAULT)?;
                if let Some(reason) = write {
                    slot.set(reason);
                    self.dirty.set(true);
                    if let Some(before) = &mut self.transaction {
                        if id < before.object_count {
                            before.dirty = true;
                        }
                    }
                } else {
                    return Ok(Some(Value::Short(slot.get())));
                }
            }
            _ => return Err(FAULT),
        }
        Ok(None)
    }

    pub(super) fn take_exception(&mut self, class: ExceptionClass) -> Value {
        self.raised = None;
        self.exception_from_applet = false;
        self.raised_object
            .take()
            .map_or(Value::Exception(class), Value::Object)
    }

    pub(super) fn accepts(&self, ty: MethodType, value: Value) -> bool {
        if let Value::PrivateReference { word, .. } = value {
            return Value::unpack_reference(word).is_some_and(|local| ty.accepts(local));
        }
        if let MethodType::TypedArray(expected) = ty {
            return match value {
                Value::Null => true,
                Value::Array(id, ArrayKind::Reference) => self
                    .arrays
                    .get(id)
                    .and_then(|a| a.component)
                    .is_some_and(|actual| {
                        self.processor
                            .interfaces
                            .component_assignable(actual, expected)
                    }),
                _ => false,
            };
        }
        if let Value::Object(id) = value {
            if matches!(
                ty,
                MethodType::Checksum | MethodType::Digest | MethodType::RandomData
            ) {
                return self
                    .objects
                    .get(id)
                    .and_then(|o| o.class)
                    .is_some_and(|class| {
                        self.processor
                            .interfaces
                            .reference_assignable(MethodType::Helper(class), ty)
                    });
            }
            if self.object_exception(id).is_some_and(|class| {
                class
                    .method_type()
                    .exception_ancestors()
                    .any(|ancestor| ancestor == ty)
            }) {
                return true;
            }
        }
        if let (MethodType::Aid, Value::Object(id)) = (ty, value) {
            return self
                .objects
                .get(id)
                .and_then(|o| o.class)
                .is_some_and(|c| Some(c) == self.environment.interfaces.and_then(|t| t.aid_class));
        }
        if let MethodType::Interface(interface) = ty {
            if matches!(value, Value::GpRegistryEntry(_)) {
                return self
                    .processor
                    .interfaces
                    .gp_interface(FieldType::GpRegistryEntry, interface);
            }
            if matches!(value, Value::GpSecureChannel(_)) {
                return self
                    .processor
                    .interfaces
                    .gp_interface(FieldType::GpSecureChannel, interface);
            }
            if let Value::Shared(reference) = value {
                return self.peer_interface(reference, interface).is_some();
            }
            if value == Value::GeoInfo {
                return self.geo_info.is_some()
                    && self
                        .environment
                        .interfaces
                        .and_then(|i| i.geo_package)
                        .is_some_and(|p| interface == u16::from_be_bytes([p, 2]));
            }
            if matches!(
                value,
                Value::TerminalCapabilityHandler
                    | Value::EnvelopeHandler
                    | Value::UsatEnvelopeHandler
                    | Value::ProactiveHandler
                    | Value::ProactiveResponseHandler
                    | Value::EnvelopeResponseHandler
            ) {
                let [package, class] = interface.to_be_bytes();
                if self
                    .environment
                    .interfaces
                    .and_then(|i| i.sim_toolkit_package)
                    == Some(package)
                {
                    return matches!(
                        (value, class),
                        (Value::EnvelopeHandler, 2 | 8)
                            | (Value::ProactiveResponseHandler, 2 | 5)
                            | (Value::EnvelopeResponseHandler, 2 | 4 | 6)
                            | (Value::ProactiveHandler, 2 | 4 | 10)
                    );
                }
                if self.environment.interfaces.and_then(|i| i.usat_package) == Some(package) {
                    return value == Value::UsatEnvelopeHandler && class == 1;
                }
                return matches!(
                    (value, class),
                    (
                        Value::EnvelopeHandler | Value::UsatEnvelopeHandler,
                        0 | 1 | 3
                    ) | (Value::TerminalCapabilityHandler, 0 | 1)
                        | (Value::EnvelopeResponseHandler, 0 | 2 | 4)
                        | (Value::ProactiveHandler, 0 | 2 | 5)
                        | (Value::ProactiveResponseHandler, 0 | 6)
                ) && self.environment.interfaces.and_then(|i| i.toolkit_package)
                    == Some(package);
            }
            return value == Value::Null || self.interface_targets(value, interface).is_some();
        }
        if let MethodType::Helper(class) = ty {
            if Some(class) == self.processor.interfaces.initialized_digest_class() {
                match value {
                    Value::Digest(index) => {
                        return self.engines.get(index).is_some_and(Engine::initializable)
                    }
                    Value::OneShot(OneShotKind::InitializedDigest, ..) => return true,
                    _ => (),
                }
            }
        }
        if let (MethodType::Helper(class), Value::OneShotCrypto(handle)) = (ty, value) {
            let table = &self.processor.interfaces;
            return handle
                .class(table)
                .is_some_and(|actual| table.is_subclass(actual, class));
        }
        if let (MethodType::Helper(class), Value::Exception(actual)) = (ty, value) {
            return self
                .environment
                .interfaces
                .and_then(|table| table.platform_exception_class(class))
                .is_some_and(|bound| bound.method_type().accepts(Value::Exception(actual)));
        }
        if let (MethodType::Helper(class), Value::Object(id)) = (ty, value) {
            return self
                .objects
                .get(id)
                .and_then(|o| o.class)
                .is_some_and(|actual| {
                    actual == class
                        || self
                            .environment
                            .interfaces
                            .is_some_and(|table| table.is_subclass(actual, class))
                });
        }
        if let Value::Object(id) = value {
            if matches!(ty, MethodType::Pin | MethodType::OwnerPin) {
                return self
                    .objects
                    .get(id)
                    .and_then(|obj| obj.class)
                    .is_some_and(|c| self.processor.interfaces.owner_pin_slots.contains_key(&c));
            }
        }
        if let Value::Pin(id) = value {
            let kind = self.pins[id].kind;
            match ty {
                MethodType::OwnerPin => return kind == pin::PinType::Legacy,
                MethodType::ExtendedPin => return kind != pin::PinType::Legacy,
                MethodType::PredecrementPin => return kind == pin::PinType::Predecrement,
                _ => (),
            }
        }
        ty.accepts(value)
    }

    pub(super) fn application_array_count(&self) -> usize {
        self.arrays
            .iter()
            .enumerate()
            .filter(|(id, a)| Some(*id) != self.volatile_array && a.peer_global.is_none())
            .count()
    }

    pub(super) fn remaining_heap_bytes(&self) -> usize {
        self.available_data(Lifetime::Persistent)
    }

    pub(super) fn heap_headroom(&self) -> usize {
        let (persistent, volatile) = self.heap_payload();
        MAX_HEAP_BYTES.saturating_sub(persistent + volatile)
    }

    pub(super) fn heap_payload(&self) -> (usize, usize) {
        instance_payload(
            self.objects,
            self.arrays,
            self.environment.interfaces.and_then(|i| i.registry_class),
            self.volatile_array,
        )
    }

    pub(super) fn usage(&self, payload: (usize, usize)) -> crate::security_domain::LoadMemory {
        instance_usage(
            payload,
            self.fields.len(),
            self.engines.len(),
            self.pins,
            self.environment.interfaces,
        )
    }

    pub(super) fn file_growth_limit(&self) -> Option<u32> {
        let limit = self.environment.file_growth_limit?;
        let quota = self.environment.quota;
        if self.environment.available_memory.is_some() && quota.specified() {
            Some(limit.saturating_sub(quota.charge(self.usage(self.heap_payload())).nonvolatile))
        } else {
            Some(limit)
        }
    }

    pub(super) fn available_data(&self, lifetime: Lifetime) -> usize {
        let payload = self.heap_payload();
        let heap = MAX_HEAP_BYTES.saturating_sub(payload.0 + payload.1);
        let quota = self.environment.quota;
        let limits = self
            .environment
            .grant
            .map(|grant| grant.limit())
            .unwrap_or_default();
        if !quota.specified() && limits == crate::domain_memory::DomainGrant::default() {
            return heap;
        }
        let usage = self.usage(payload);
        let budget = self.environment.available_memory;
        let available = if lifetime == Lifetime::Persistent {
            let growth = self
                .environment
                .writable_files
                .and_then(|f| f.file_growth())
                .unwrap_or(self.environment.file_growth);
            let pool = budget.map_or(u32::MAX, |m| m.nonvolatile.saturating_sub(growth));
            limits
                .nonvolatile
                .unwrap_or(pool)
                .min(quota.nonvolatile.unwrap_or(u32::MAX))
                .saturating_sub(usage.nonvolatile)
        } else {
            let pool = budget.map_or(u32::MAX, |m| m.volatile);
            limits
                .volatile
                .unwrap_or(pool)
                .min(quota.volatile.unwrap_or(u32::MAX))
                .saturating_sub(usage.volatile)
        };
        heap.min(available as usize)
    }

    pub(super) fn lifecycle_callback(&mut self, selecting: bool) -> Exec<Option<Value>> {
        self.selecting = selecting;
        let result = if let Some(callbacks) = self
            .environment
            .multi_callbacks
            .filter(|_| self.environment.context_active)
        {
            let method = self
                .internal_methods
                .get(callbacks[usize::from(!selecting)])
                .ok_or(FAULT)?;
            let active = self
                .environment
                .other_channels
                .contains(&Some(self.environment.current));
            method.execute(self, &[Value::This, Value::Short(i16::from(active))])
        } else if selecting {
            match self.environment.select {
                Some(method) => method.execute(self, &[Value::This]),
                None => Ok(Some(Value::Short(1))),
            }
        } else {
            match self.environment.deselect {
                Some(method) => method.execute(self, &[Value::This]),
                None => Ok(None),
            }
        };
        self.finish(result)
    }

    pub(super) fn accept_selection(&mut self) -> Exec<()> {
        match self.lifecycle_callback(true) {
            Ok(Some(Value::Short(1))) => Ok(()),
            _ => Err(0x6999),
        }
    }

    pub(super) fn receive(&mut self, offset: usize) -> i16 {
        let start = self.received.unwrap_or(0);
        let count = (self.incoming.len() - start).min(self.buffer.len() - offset);
        self.buffer[offset..offset + count].copy_from_slice(&self.incoming[start..start + count]);
        self.received = Some(start + count);
        count as i16
    }

    pub(super) fn register(&mut self, args: &[Value]) -> Exec<()> {
        let Some((Value::This, args)) = args.split_first() else {
            return Err(FAULT);
        };
        if !self.initialized {
            return Err(FAULT);
        }
        let Some(expected) = self.pending_instance_aid else {
            self.raise_with_reason(ExceptionClass::System, 4); // ILLEGAL_AID
            return Ok(());
        };
        if let [source, Value::Short(offset), Value::Short(len)] = args {
            if !(5..=16).contains(len) {
                self.raise_with_reason(ExceptionClass::System, 1); // ILLEGAL_VALUE
                return Ok(());
            }
            let supplied = util::read(*source, self.buffer, self.arrays).and_then(|bytes| {
                let range = util::range(*offset, *len, bytes.len())?;
                Ok(&bytes[range])
            });
            match supplied {
                Ok(aid) if aid == expected => (),
                Ok(_) => self.raise_with_reason(ExceptionClass::System, 4),
                Err(error) => error.raise(self)?,
            }
        } else if !args.is_empty() {
            return Err(FAULT);
        } else if self
            .environment
            .installing_package
            .is_some_and(|(_, package)| {
                self.environment
                    .peer_applets
                    .iter()
                    .any(|app| app.aid() == package.class)
            })
        {
            self.raise_with_reason(ExceptionClass::System, 4); // ILLEGAL_AID
        }
        if self.raised.is_none() {
            if args.is_empty() {
                if let Some(registry) = self.module_registry {
                    self.environment.aids = registry;
                }
            }
            self.pending_instance_aid = None;
        }
        Ok(())
    }

    pub(super) fn invoke_library(
        &mut self,
        method: &ScalarMethod,
        args: &[Value],
    ) -> Exec<Option<Value>> {
        let program = method.programs.get(method.entry).ok_or(FAULT)?;
        let outer = core::mem::replace(&mut self.library_class_refs, method.class_refs.clone());
        let outer_programs = self.library_programs.replace(method.programs.clone());
        let result = self.invoke_in(program, args, &method.programs);
        self.library_programs = outer_programs;
        self.library_class_refs = outer;
        result
    }

    pub(super) fn frame_type(&self, ty: MethodType) -> MethodType {
        self.library_class_refs
            .as_ref()
            .map_or(ty, |refs| refs.relocate(ty))
    }

    pub(super) fn accepts_frame_type(&self, ty: MethodType, value: Value) -> bool {
        self.accepts(self.frame_type(ty), value)
    }

    pub(super) fn invoke(&mut self, method: &Program, args: &[Value]) -> Exec<Option<Value>> {
        // A native callback dispatches in the applet's CAP, even when invoked by a library.
        let refs = self.library_class_refs.take();
        let programs = self.library_programs.take();
        let result = self.invoke_in(method, args, self.internal_methods);
        self.library_programs = programs;
        self.library_class_refs = refs;
        result
    }

    pub(super) fn invoke_in(
        &mut self,
        method: &Program,
        args: &[Value],
        methods: &[Program],
    ) -> Exec<Option<Value>> {
        if self.call_depth == 16 || (self.delegated.is_some() && !method.peer_callable) {
            log::debug!(
                "JCVM invocation rejected method={:p} depth={} limit=16 delegated={} peer_callable={}",
                method.ops.as_ptr(), self.call_depth, self.delegated.is_some(), method.peer_callable
            );
            return Err(FAULT);
        }
        self.call_depth += 1;
        let result = method.execute_in(self, args, methods);
        self.call_depth -= 1;
        if self.raised.is_some() {
            Ok(None)
        } else {
            result
        }
    }

    pub(super) fn apdu_error(&mut self, reason: ApduError) {
        self.raise_with_reason(ExceptionClass::ApduError, reason as u16);
    }

    pub(super) fn raise_with_reason(&mut self, class: ExceptionClass, reason: u16) {
        self.reasons[class as usize] = reason;
        self.raised = Some(class);
    }
}
