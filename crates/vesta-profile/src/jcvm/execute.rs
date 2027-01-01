//! Execute linked methods and dispatch exceptions within their frames.
use super::*;

impl Program {
    pub(super) fn execute(&self, cx: &mut Execution<'_>, args: &[Value]) -> Exec<Option<Value>> {
        self.execute_in(cx, args, cx.internal_methods)
    }

    pub(super) fn execute_in(
        &self,
        cx: &mut Execution<'_>,
        args: &[Value],
        methods: &[Program],
    ) -> Exec<Option<Value>> {
        log::trace!(
            "JCVM enter method={:p} channel={} depth={} args={args:?} locals={} max_stack_words={}",
            self.ops.as_ptr(),
            cx.channel,
            cx.call_depth,
            self.locals,
            self.stack
        );
        if words(args) != self.arguments {
            log::debug!(
                "JCVM argument word count mismatch expected={} actual={}",
                self.arguments,
                words(args)
            );
            return Err(FAULT);
        }
        let mut locals = vec![None; self.locals];
        let mut index = 0;
        for &arg in args {
            arg.store(&mut locals, index);
            index += arg.words();
        }
        self.execute_frame(
            cx,
            locals,
            Vec::with_capacity(self.stack),
            0,
            methods,
            args.first().copied(),
        )
        .inspect_err(|status| {
            log::debug!(
                "JCVM frame failed method={:p} channel={} depth={} status={status:04X}",
                self.ops.as_ptr(),
                cx.channel,
                cx.call_depth
            );
        })
    }

    pub(super) fn catch_target(
        &self,
        instruction: usize,
        cx: &Execution<'_>,
        class: ExceptionClass,
    ) -> Option<usize> {
        let target = self
            .handlers
            .iter()
            .find(|handler| {
                handler.range.contains(&instruction)
                    && cx.accepts_frame_type(
                        handler.exception,
                        cx.raised_object
                            .map_or(Value::Exception(class), Value::Object),
                    )
            })
            .map(|handler| handler.target);
        log::trace!(
            "JCVM exception class={class:?} method={:p} instruction={instruction} reason={:04X?} object={:?} handler={target:?}",
            self.ops.as_ptr(),
            match cx.raised_object {
                Some(id) => cx.object_exception_reason(id).map(|slot| slot.get() as u16),
                None => cx.reasons.get(class as usize).copied(),
            },
            cx.raised_object
        );
        target
    }

    pub(super) fn execute_frame(
        &self,
        cx: &mut Execution<'_>,
        mut locals: Vec<Option<Value>>,
        mut stack: Vec<Value>,
        mut pc: usize,
        methods: &[Program],
        mut entry_receiver: Option<Value>,
    ) -> Exec<Option<Value>> {
        if cx
            .environment
            .t0_owner
            .is_some_and(|owner| owner.borrow().strong_count() != 0)
        {
            log::debug!(
                "JCVM frame blocked by pending T=0 transfer method={:p} instruction={pc}",
                self.ops.as_ptr()
            );
            return Err(FAULT);
        }
        let mut seen_deletions = 0;
        while cx.remaining > 0 {
            cx.remaining -= 1;
            let instruction = pc;
            let op = self.ops.get(pc).ok_or_else(|| {
                log::debug!(
                    "JCVM instruction out of bounds method={:p} instruction={pc} length={}",
                    self.ops.as_ptr(),
                    self.ops.len()
                );
                FAULT
            })?;
            pc += 1;
            if seen_deletions != cx.deleted.len() {
                for value in locals
                    .iter_mut()
                    .flatten()
                    .chain(&mut stack)
                    .chain(&mut entry_receiver)
                {
                    if value
                        .allocation_in(cx.environment.current)
                        .is_some_and(|id| cx.deleted.contains(&id))
                    {
                        *value = Value::Null;
                    }
                }
                seen_deletions = cx.deleted.len();
            }
            log::trace!(
                "JCVM execute method={:p} instruction={instruction} channel={} depth={} remaining={} stack={stack:?} locals={locals:?}",
                self.ops.as_ptr(),
                cx.channel,
                cx.call_depth,
                cx.remaining
            );
            let mut sensitive_kind = sensitive::Kind::returned_by(op);
            let receiver = op.receiver(&stack, &locals);
            let denied_array = cx.array_access_denied(op, &stack);
            let mut pop = || stack.pop().ok_or(FAULT);
            match *op {
                _ if matches!(
                    receiver,
                    Some(Value::ForeignObject(_) | Value::PrivateReference { .. })
                ) =>
                {
                    cx.raised = Some(ExceptionClass::Security)
                }
                _ if receiver == Some(Value::Null) => cx.raised = Some(ExceptionClass::NullPointer),
                _ if denied_array => {
                    cx.raised = Some(ExceptionClass::Security);
                }
                Op::New => {
                    if cx.allocated {
                        return Err(FAULT);
                    }
                    cx.allocated = true;
                    stack.push(Value::This);
                }
                Op::NewObject | Op::NewHelper { .. } => {
                    let slots = match *op {
                        Op::NewHelper { slots, .. } => slots,
                        _ => 0,
                    };
                    if cx.objects.len() >= MAX_OBJECTS
                        || slots * size_of::<i16>() > cx.remaining_heap_bytes()
                    {
                        cx.raise_with_reason(ExceptionClass::System, 5);
                    } else {
                        let slot = cx.objects.len();
                        if let Some(call) = &mut cx.delegated {
                            call.record_allocation(cx.environment.current, slot, cx.dirty.get());
                        }
                        stack.push(Value::Object(slot));
                        cx.objects.push(match *op {
                            Op::NewHelper { class, slots } => HeapObject {
                                class: Some(match &cx.library_class_refs {
                                    Some(refs) => refs.reference(class).ok_or(FAULT)?,
                                    None => class,
                                }),
                                fields: vec![core::cell::Cell::new(0); slots],
                                ..Default::default()
                            },
                            _ => HeapObject::default(),
                        });
                    }
                }
                Op::ConstructObject
                | Op::ConstructEmptyHelper(_)
                | Op::ConstructLibrary { method: None, .. } => {
                    if !matches!(pop()?, Value::Object(_)) {
                        return Err(FAULT);
                    }
                }
                Op::Native(call) => self.invoke_native(cx, &mut stack, call, receiver)?,
                Op::Stack(operation) => operation.apply(&mut stack).map_err(|_| FAULT)?,
                Op::InvokeConstructor {
                    method: index,
                    signature: ref sig,
                    ..
                }
                | Op::InvokeInternal(index, ref sig) => {
                    let target = methods.get(index).ok_or(FAULT)?;
                    let start = stack.len().checked_sub(sig.arguments.len()).ok_or(FAULT)?;
                    if !sig
                        .arguments
                        .iter()
                        .zip(&stack[start..])
                        .all(|(ty, value)| cx.accepts_frame_type(*ty, *value))
                    {
                        return Err(FAULT);
                    }
                    if let Op::InvokeConstructor { delegating, .. } = op {
                        if !cx.allocated || cx.initialized || cx.constructed != *delegating {
                            return Err(FAULT);
                        }
                        cx.constructed = true;
                    }
                    let result = cx.invoke_in(target, &stack[start..], methods);
                    stack.truncate(start);
                    if let Some(value) = result? {
                        stack.push(value);
                    }
                }
                Op::ConstructDependency(owner, token, ref signature, _) => {
                    let start = stack
                        .len()
                        .checked_sub(signature.arguments.len())
                        .ok_or(FAULT)?;
                    let class = cx
                        .library_class_refs
                        .as_ref()
                        .and_then(|r| r.reference(owner))
                        .ok_or(FAULT)?;
                    let method = cx
                        .environment
                        .interfaces
                        .and_then(|t| t.class_imports.get(&class))
                        .and_then(|c| c.constructors.get(&token))
                        .ok_or(FAULT)?;
                    if !cx.accepts(MethodType::Helper(class), stack[start]) {
                        return Err(FAULT);
                    }
                    if let Some(method) = method {
                        cx.invoke_library(method, &stack[start..])?;
                    }
                    stack.truncate(start);
                }
                Op::InvokeDependencyStatic(owner, token, ref signature)
                | Op::InvokeDependencySuper(owner, token, ref signature) => {
                    let start = stack
                        .len()
                        .checked_sub(signature.arguments.len())
                        .ok_or(FAULT)?;
                    let table = cx.environment.interfaces.ok_or(FAULT)?;
                    let owner = cx
                        .library_class_refs
                        .as_ref()
                        .and_then(|refs| refs.reference(owner))
                        .ok_or(FAULT)?;
                    let method = if matches!(op, Op::InvokeDependencyStatic(..)) {
                        table.dependency_static_targets.get(&(owner, token))
                    } else {
                        table
                            .library_virtual(owner, token)
                            .map(|(_, _, _, m)| m)
                            .or_else(|| table.dependency_virtual_targets.get(&(owner, token)))
                    }
                    .ok_or(FAULT)?;
                    let result = cx.invoke_library(method, &stack[start..])?;
                    stack.truncate(start);
                    stack.extend(result);
                }
                Op::InvokeDependencyVirtual(owner, token, ref signature) => {
                    let start = stack
                        .len()
                        .checked_sub(signature.arguments.len())
                        .ok_or(FAULT)?;
                    let Value::Object(id) = stack[start] else {
                        return Err(FAULT);
                    };
                    let actual = cx.objects.get(id).and_then(|o| o.class).ok_or(FAULT)?;
                    let table = cx.environment.interfaces.ok_or(FAULT)?;
                    let binding = cx.library_class_refs.as_ref().ok_or(FAULT)?;
                    let owner = binding.reference(owner).ok_or(FAULT)?;
                    let (actual, actual_token) =
                        table.dispatch_slot(actual, owner, token).ok_or(FAULT)?;
                    let result = if token & 0x80 != 0 {
                        let targets = self
                            .interfaces
                            .local_virtual_methods
                            .as_deref()
                            .ok_or(FAULT)?;
                        let mut method = None;
                        let mut class = actual;
                        loop {
                            let [package, number] = class.to_be_bytes();
                            if package != binding.package {
                                // Package-visible methods do not override across package boundaries.
                                method = None;
                            } else if method.is_none() {
                                method = targets.get(&(number, actual_token));
                            }
                            if class == owner {
                                break;
                            }
                            class = table.helper_parent(class).ok_or(FAULT)?;
                        }
                        cx.invoke_in(
                            methods.get(*method.ok_or(FAULT)?).ok_or(FAULT)?,
                            &stack[start..],
                            methods,
                        )?
                    } else if let Some(&index) = table.helper_virtuals.get(&(actual, actual_token))
                    {
                        let target = cx.internal_methods.get(index).ok_or(FAULT)?;
                        cx.invoke(target, &stack[start..])?
                    } else {
                        let method = table
                            .library_virtual(actual, actual_token)
                            .map(|(_, _, _, m)| m)
                            .or_else(|| table.dependency_virtual_targets.get(&(owner, token)))
                            .ok_or(FAULT)?;
                        cx.invoke_library(method, &stack[start..])?
                    };
                    stack.truncate(start);
                    stack.extend(result);
                }
                Op::InvokeLibraryVirtual(ref method, ref signature, virtual_token) => {
                    let start = stack
                        .len()
                        .checked_sub(signature.arguments.len())
                        .ok_or(FAULT)?;
                    let actual = match stack[start] {
                        Value::Object(id) => {
                            cx.objects.get(id).and_then(|o| o.class).ok_or(FAULT)?
                        }
                        _ => return Err(FAULT),
                    };
                    let dispatch = virtual_token.and_then(|(owner, token)| {
                        self.interfaces.dispatch_slot(actual, owner, token)
                    });
                    let target = dispatch.and_then(|key| self.interfaces.helper_virtuals.get(&key));
                    let result = if let Some(&index) = target {
                        cx.invoke(
                            cx.internal_methods.get(index).ok_or(FAULT)?,
                            &stack[start..],
                        )?
                    } else {
                        let target = dispatch
                            .and_then(|(class, token)| {
                                self.interfaces.library_virtual(class, token)
                            })
                            .map_or(method, |(_, _, _, target)| target);
                        cx.invoke_library(target, &stack[start..])?
                    };
                    stack.truncate(start);
                    stack.extend(result);
                }
                Op::ConstructLibrary {
                    method: Some(ref method),
                    ..
                }
                | Op::InvokeLibrary(ref method) => {
                    let start = stack
                        .len()
                        .checked_sub(method.signature.arguments.len())
                        .ok_or(FAULT)?;
                    if let Op::ConstructLibrary { owner, .. } = op {
                        if !cx.accepts(MethodType::Helper(*owner), stack[start]) {
                            return Err(FAULT);
                        }
                    }
                    let result = cx.invoke_library(method, &stack[start..])?;
                    stack.truncate(start);
                    stack.extend(result);
                }
                Op::Equals { dispatch, .. } => {
                    let other = pop()?;
                    let receiver = pop()?;
                    let method = match (dispatch, receiver) {
                        (EqualsDispatch::Virtual { applet }, Value::This) => applet,
                        (EqualsDispatch::Virtual { .. }, Value::Object(id)) => cx
                            .objects
                            .get(id)
                            .and_then(|o| o.class)
                            .and_then(|class| self.interfaces.helper_equals(class).copied()),
                        _ => None,
                    };
                    if let (EqualsDispatch::Virtual { .. }, Value::Shared(reference)) =
                        (dispatch, receiver)
                    {
                        stack.extend(cx.peer_call(
                            usize::from(reference.owner),
                            shareable::Method::Equals(reference),
                            &[other],
                        )?);
                    } else if let Some(index) = method {
                        let method = cx.internal_methods.get(index).ok_or(FAULT)?;
                        if let Some(result) = cx.invoke(method, &[receiver, other])? {
                            stack.push(result);
                        }
                    } else {
                        let equal = if !matches!(dispatch, EqualsDispatch::Super)
                            && cx.accepts(MethodType::Aid, receiver)
                        {
                            sensitive_kind = Some(sensitive::Kind::Boolean);
                            let left = aid::Name::resolve(cx, receiver).map_err(|_| FAULT)?;
                            aid::Name::resolve(cx, other)
                                .is_ok_and(|right| left.as_slice() == right.as_slice())
                        } else {
                            receiver == other
                        };
                        stack.push(Value::Short(i16::from(equal)));
                    }
                }
                Op::InvokeHelperVirtual(token, ref sig) => {
                    let start = stack.len().checked_sub(sig.arguments.len()).ok_or(FAULT)?;
                    let Some(Value::Object(id)) = stack.get(start) else {
                        return Err(FAULT);
                    };
                    let class = cx.objects.get(*id).and_then(|o| o.class).ok_or(FAULT)?;
                    let Some(MethodType::Helper(owner)) = sig.arguments.first() else {
                        return Err(FAULT);
                    };
                    let key = self
                        .interfaces
                        .dispatch_slot(class, *owner, token)
                        .ok_or(FAULT)?;
                    let index = self.interfaces.helper_virtuals.get(&key).ok_or(FAULT)?;
                    let target = cx.internal_methods.get(*index).ok_or(FAULT)?;
                    let result = cx.invoke(target, &stack[start..]);
                    stack.truncate(start);
                    stack.extend(result?);
                }
                Op::InvokeInterface(iface, token, ref sig) => {
                    let start = stack.len().checked_sub(sig.arguments.len()).ok_or(FAULT)?;
                    let result = cx.invoke_java_interface(iface, token, &stack[start..])?;
                    stack.truncate(start);
                    stack.extend(result);
                }
                Op::Construct => {
                    let ctor = cx.constructor.ok_or(FAULT)?;
                    if cx.constructed {
                        return Err(FAULT);
                    }
                    let args =
                        stack.split_off(word_boundary(&stack, ctor.arguments).map_err(|_| FAULT)?);
                    if !matches!(args.first(), Some(Value::This)) {
                        return Err(FAULT);
                    }
                    cx.constructed = true;
                    cx.invoke(ctor, &args)?;
                }
                Op::Null => stack.push(Value::Null),
                Op::Push(s) => stack.push(Value::Short(s)),
                Op::Load(i, reference) => {
                    let value = locals[i].ok_or(FAULT)?;
                    if matches!(value, Value::ReturnAddress(_) | Value::Int(_))
                        || reference == matches!(value, Value::Short(_))
                    {
                        return Err(FAULT);
                    }
                    stack.push(value);
                }
                Op::Store(i, reference) => {
                    let value = pop()?;
                    if matches!(value, Value::Int(_))
                        || reference == matches!(value, Value::Short(_))
                    {
                        return Err(FAULT);
                    }
                    value.store(&mut locals, i);
                }
                Op::LibraryField { ref field, write } => {
                    let value = if write { Some(pop()?) } else { None };
                    if let Some(result) =
                        library_fields::access(cx, &field.image, field.index, value)?
                    {
                        stack.push(result);
                    }
                }
                Op::StaticInt {
                    high: high_slot,
                    low: low_slot,
                    write,
                } => {
                    let high = cx.environment.statics.get(high_slot).ok_or(FAULT)?;
                    let low = cx.environment.statics.get(low_slot).ok_or(FAULT)?;
                    if write {
                        let [a, b, c, d] = pop()?.integer()?.to_be_bytes();
                        let hi = i16::from_be_bytes([a, b]);
                        let lo = i16::from_be_bytes([c, d]);
                        let previous = [(high_slot, high.get()), (low_slot, low.get())];
                        if (high.get() != hi || low.get() != lo)
                            && cx.record_static_write(&previous)
                        {
                            high.set(hi);
                            low.set(lo);
                        }
                    } else {
                        let [a, b] = high.get().to_be_bytes();
                        let [c, d] = low.get().to_be_bytes();
                        stack.push(Value::Int(i32::from_be_bytes([a, b, c, d])));
                    }
                }
                Op::StaticField { index, ty, write } => {
                    let value = if write { Some(pop()?) } else { None };
                    stack.extend(cx.static_field(&self.interfaces, index, ty, value)?);
                }
                Op::Field {
                    declared_here: _,
                    owner,
                    index,
                    implicit,
                    write,
                    ty,
                } => {
                    let ty = cx
                        .library_class_refs
                        .as_ref()
                        .map_or(ty, |refs| refs.relocate_field(ty));
                    let value = if write { Some(pop()?) } else { None };
                    let receiver = if implicit {
                        let receiver = locals[0].ok_or(FAULT)?;
                        // JCVM §§7.5.21 and 7.5.76 require the original this.
                        if Some(receiver) != entry_receiver {
                            return Err(FAULT);
                        }
                        receiver
                    } else {
                        pop()?
                    };
                    let valid = match (owner, receiver) {
                        (MethodType::This, Value::This) => true,
                        // Provider field slots use the original client's receiver.
                        (MethodType::Object, Value::Object(_)) => Some(receiver) == entry_receiver,
                        (MethodType::Helper(_), Value::Object(_))
                            if cx.library_class_refs.is_some() =>
                        {
                            cx.accepts_frame_type(owner, receiver)
                        }
                        (MethodType::Helper(class), Value::Object(id)) => cx
                            .objects
                            .get(id)
                            .and_then(|o| o.class)
                            .is_some_and(|actual| self.interfaces.is_subclass(actual, class)),
                        _ => false,
                    };
                    if !valid {
                        return Err(FAULT);
                    }
                    stack.extend(cx.instance_field(receiver, index, ty, value)?);
                }
                Op::TypeCheck {
                    target,
                    cast,
                    applet_class,
                } => {
                    let value = pop()?;
                    let target = cx.frame_type(target);
                    let compatible = match value {
                        Value::Shared(reference) => {
                            cx.peer_type_check(reference, target, applet_class)?
                        }
                        Value::Short(_) | Value::Int(_) => return Err(FAULT),
                        _ => Some(cx.accepts(target, value)),
                    };
                    match compatible {
                        None => cx.raised = Some(ExceptionClass::Security),
                        Some(false) if cast => cx.raised = Some(ExceptionClass::ClassCast),
                        Some(_) if cast => stack.push(value),
                        Some(matches) => {
                            stack.push(Value::Short(i16::from(value != Value::Null && matches)))
                        }
                    }
                }
                Op::NewReferenceArray(component) => {
                    let len = pop()?.short()?;
                    if let Some(Value::Array(id, kind)) =
                        cx.allocate_array(ArrayKind::Reference, len, Lifetime::Persistent, false)
                    {
                        let component = match &cx.library_class_refs {
                            Some(refs) => refs.reference(component).ok_or(FAULT)?,
                            None => component,
                        };
                        cx.arrays[id].component = Some(component);
                        stack.push(Value::Array(id, kind));
                    }
                }
                Op::NewArray { kind, transient } => {
                    let lifetime = if !transient {
                        Some(Lifetime::Persistent)
                    } else {
                        match pop()?.short()? {
                            1 => Some(Lifetime::Reset),
                            2 => Some(Lifetime::Deselect),
                            _ => None,
                        }
                    };
                    let len = pop()?.short()?;
                    if len < 0 {
                        cx.raised = Some(ExceptionClass::NegativeArraySize);
                    } else if lifetime == Some(Lifetime::Deselect) && cx.outside_selected_context()
                    {
                        cx.raise_with_reason(ExceptionClass::System, 3); // ILLEGAL_TRANSIENT
                    } else if let Some(lifetime) = lifetime {
                        stack.extend(cx.allocate_array(kind, len, lifetime, false));
                    } else {
                        cx.raise_with_reason(ExceptionClass::System, 1); // ILLEGAL_VALUE
                    }
                }
                Op::ArrayWord { kind, write } => {
                    let value = if write { Some(pop()?) } else { None };
                    let index = pop()?.short()? as usize;
                    let array = pop()?;
                    stack.extend(cx.access_word_array(array, index, value, kind)?);
                }
                Op::ArrayLength => match pop()? {
                    Value::Array(id, kind) => stack.push(Value::Short(
                        (cx.arrays.get(id).ok_or(FAULT)?.bytes.len() / kind.width()) as i16,
                    )),
                    Value::Null => cx.raised = Some(ExceptionClass::NullPointer),
                    Value::Buffer => stack.push(Value::Short(
                        i16::try_from(cx.buffer.len()).map_err(|_| FAULT)?,
                    )),
                    _ => return Err(FAULT),
                },
                Op::ByteLoad | Op::ByteStore => {
                    let write = if matches!(op, Op::ByteStore) {
                        Some(pop()?.short()? as u8)
                    } else {
                        None
                    };
                    let index = pop()?.short()? as usize;
                    let source = pop()?;
                    match source {
                        _ if write.is_some()
                            && !cx.prepare_peer_store(source, index, Value::Null)? => {}
                        Value::Null => cx.raised = Some(ExceptionClass::NullPointer),
                        source @ (Value::Buffer
                        | Value::Array(_, ArrayKind::Byte | ArrayKind::Boolean)) => {
                            let (bytes, read_only, persistent) = match source {
                                Value::Array(id, _) => {
                                    let array = cx.arrays.get_mut(id).ok_or(FAULT)?;
                                    (
                                        array.bytes.as_mut_slice(),
                                        array.read_only,
                                        array.lifetime == Lifetime::Persistent,
                                    )
                                }
                                _ => (&mut *cx.buffer, false, false),
                            };
                            match bytes.get_mut(index) {
                                Some(slot) => match write {
                                    Some(_) if read_only => {
                                        cx.raised = Some(ExceptionClass::Security)
                                    }
                                    Some(byte) => {
                                        *slot = byte;
                                        if persistent {
                                            cx.dirty.set(true);
                                        }
                                    }
                                    None => stack.push(Value::Short(*slot as i8 as i16)),
                                },
                                None => cx.raised = Some(ExceptionClass::ArrayBounds),
                            }
                        }
                        _ => return Err(FAULT),
                    }
                }
                Op::Narrow => {
                    let x = pop()?.short()? as i8;
                    stack.push(Value::Short(x.into()));
                }
                Op::Integer(op) => op.execute(&mut stack, &mut locals, &mut cx.raised)?,
                Op::Binary(operator) => {
                    let y = pop()?.short()?;
                    let x = pop()?.short()?;
                    match operator.apply(x, y) {
                        Ok(value) => stack.push(Value::Short(value)),
                        Err(class) => cx.raised = Some(class),
                    }
                }
                Op::Negate => {
                    let x = pop()?.short()?;
                    stack.push(Value::Short(x.wrapping_neg()));
                }
                Op::Increment(index, delta) => {
                    let value = locals[index].ok_or(FAULT)?.short()?;
                    locals[index] = Some(Value::Short(value.wrapping_add(delta)));
                }
                Op::Switch(index) => {
                    let switch = &self.switches[index];
                    let value = pop()?;
                    let key = if switch.int_key {
                        value.integer()?
                    } else {
                        i32::from(value.short()?)
                    };
                    pc = switch.target(key);
                }
                Op::Jump(target) => pc = target,
                Op::Jsr(target) => {
                    stack.push(Value::ReturnAddress(pc));
                    pc = target;
                }
                Op::Ret(index) => {
                    let Some(Value::ReturnAddress(target)) = locals[index] else {
                        return Err(FAULT);
                    };
                    pc = target;
                }
                Op::Test(condition @ 0x66..=0x69, target) => {
                    let rhs = if condition >= 0x68 {
                        pop()?
                    } else {
                        Value::Null
                    };
                    let lhs = pop()?;
                    if matches!(lhs, Value::Short(_)) || matches!(rhs, Value::Short(_)) {
                        return Err(FAULT);
                    }
                    if (lhs == rhs) == matches!(condition, 0x66 | 0x68) {
                        pc = target;
                    }
                }
                Op::Test(condition, target) => {
                    let (x, y) = if condition >= 0x6a {
                        let y = pop()?.short()?;
                        (pop()?.short()?, y)
                    } else {
                        (pop()?.short()?, 0)
                    };
                    let take = match condition {
                        0x60 | 0x6a => x == y,
                        0x61 | 0x6b => x != y,
                        0x62 | 0x6c => x < y,
                        0x63 | 0x6d => x >= y,
                        0x64 | 0x6e => x > y,
                        0x65 | 0x6f => x <= y,
                        _ => return Err(FAULT),
                    };
                    if take {
                        pc = target;
                    }
                }
                Op::Throw => {
                    cx.exception_from_applet = true;
                    cx.raised = Some(match pop()? {
                        Value::Exception(class) => class,
                        Value::Object(id) => {
                            let class = cx.object_exception(id).ok_or(FAULT)?;
                            cx.raised_object = Some(id);
                            class
                        }
                        Value::Null => ExceptionClass::NullPointer,
                        _ => return Err(FAULT),
                    });
                }
                Op::Return(result) => {
                    let value = if let Some(ty) = result {
                        let value = pop()?;
                        if !cx.accepts_frame_type(ty, value) {
                            return Err(FAULT);
                        }
                        Some(value)
                    } else {
                        None
                    };
                    log::trace!("JCVM return value={value:?}");
                    return Ok(value);
                }
            }
            if cx.proactive.command.is_some()
                || cx.peer_transaction.is_some()
                || cx.waiting_for_t0()
            {
                let method = if core::ptr::eq(cx.processor, self) {
                    FrameMethod::Process
                } else if cx
                    .environment
                    .select
                    .is_some_and(|p| core::ptr::eq(p, self))
                {
                    FrameMethod::Select
                } else if cx
                    .environment
                    .deselect
                    .is_some_and(|p| core::ptr::eq(p, self))
                {
                    FrameMethod::Deselect
                } else if let Some((programs, index)) =
                    cx.library_programs.as_ref().and_then(|programs| {
                        programs
                            .iter()
                            .position(|p| core::ptr::eq(p, self))
                            .map(|i| (programs, i))
                    })
                {
                    FrameMethod::Library {
                        programs: programs.clone(),
                        refs: cx.library_class_refs.clone(),
                        index,
                    }
                } else {
                    FrameMethod::Internal(
                        cx.internal_methods
                            .iter()
                            .position(|p| core::ptr::eq(p, self))
                            .ok_or(FAULT)?,
                    )
                };
                log::trace!(
                    "JCVM suspend method={:p} next={pc} channel={} depth={} proactive_command={} peer_transaction={} waiting_for_t0={}",
                    self.ops.as_ptr(), cx.channel, cx.call_depth, cx.proactive.command.is_some(),
                    cx.peer_transaction.is_some(), cx.waiting_for_t0()
                );
                cx.suspended_frames.push(SuspendedFrame {
                    entry_receiver,
                    method,
                    locals,
                    stack,
                    next: pc,
                    sensitive: sensitive_kind,
                });
                return Ok(None);
            }
            if let Some(kind) = sensitive_kind {
                cx.sensitive_result = if cx.raised.is_some() {
                    None
                } else {
                    Some((kind, *stack.last().ok_or(FAULT)?))
                };
            }
            if let Some(class) = cx.raised {
                let Some(target) = self.catch_target(instruction, cx, class) else {
                    return Err(if class == ExceptionClass::Iso {
                        cx.reasons[class as usize]
                    } else {
                        FAULT
                    });
                };
                stack.clear();
                stack.push(cx.take_exception(class));
                pc = target;
            }
            if words(&stack) > self.stack {
                log::debug!(
                    "JCVM stack limit exceeded method={:p} instruction={instruction} words={} limit={}",
                    self.ops.as_ptr(),
                    words(&stack),
                    self.stack
                );
                return Err(FAULT);
            }
        }
        log::debug!(
            "JCVM instruction budget exhausted method={:p} next={pc} channel={} depth={}",
            self.ops.as_ptr(),
            cx.channel,
            cx.call_depth
        );
        Err(FAULT)
    }
}

impl Execution<'_> {
    pub(super) fn invoke_java_interface(
        &mut self,
        iface: u16,
        token: u8,
        args: &[Value],
    ) -> Exec<Option<Value>> {
        let (&receiver, parameters) = args.split_first().ok_or(FAULT)?;
        if let Value::Shared(reference) = receiver {
            return self.invoke_peer_interface(reference, iface, token, parameters);
        }
        if let Some(&index) = self
            .interface_targets(receiver, iface)
            .and_then(|methods| methods.get(usize::from(token)))
        {
            return self.invoke(self.internal_methods.get(index).ok_or(FAULT)?, args);
        }
        let Value::Object(id) = receiver else {
            return Err(FAULT);
        };
        let class = self.objects.get(id).and_then(|o| o.class).ok_or(FAULT)?;
        let table = self.environment.interfaces.ok_or(FAULT)?;
        let (owner, slots) = table.library_interface_slots(class, iface).ok_or(FAULT)?;
        let token = *slots.get(usize::from(token)).ok_or(FAULT)?;
        let (class, slot) = table.dispatch_slot(class, owner, token).ok_or(FAULT)?;
        if let Some(&index) = table.helper_virtuals.get(&(class, slot)) {
            self.invoke(self.internal_methods.get(index).ok_or(FAULT)?, args)
        } else {
            let (_, _, _, method) = table.library_virtual(class, slot).ok_or(FAULT)?;
            self.invoke_library(method, args)
        }
    }
}
