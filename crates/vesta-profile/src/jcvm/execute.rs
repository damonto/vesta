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

    fn invoke_platform<E>(
        &self,
        cx: &mut Execution<'_>,
        stack: &mut Vec<Value>,
        arity: usize,
        target: (u16, Option<u8>),
        native: impl FnOnce(&mut Execution<'_>, &[Value]) -> core::result::Result<Option<Value>, E>,
        raise: fn(E, &mut Execution) -> Exec<()>,
    ) -> Exec<()> {
        let start = stack.len().checked_sub(arity).ok_or(FAULT)?;
        let args = &stack[start..];
        let (owner, token) = target;
        let target = token.and_then(|token| {
            let Value::Object(id) = args[0] else {
                return None;
            };
            let class = cx.objects.get(id)?.class?;
            let slot = self.interfaces.dispatch_slot(class, owner, token)?;
            self.interfaces.helper_virtuals.get(&slot)
        });
        let result = if let Some(&index) = target {
            Ok(cx.invoke(cx.internal_methods.get(index).ok_or(FAULT)?, args)?)
        } else {
            native(cx, args)
        };
        stack.truncate(start);
        match result {
            Ok(value) => stack.extend(value),
            Err(error) => raise(error, cx)?,
        }
        Ok(())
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
                Op::CurrentBuffer | Op::CurrentApdu if cx.in_remote_method => {
                    cx.raised = Some(ExceptionClass::Security)
                }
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
                Op::BuildOwnerPin => {
                    let kind = pop()?.short()? as i8;
                    let maximum = pop()?.short()? as i8;
                    let limit = pop()?.short()? as i8;
                    if let Some(pin) = pin::build(cx, limit, maximum, kind) {
                        stack.push(pin);
                    }
                }
                Op::NewPin => {
                    if cx.pins.len() >= MAX_PINS || cx.remaining_heap_bytes() < 4 {
                        cx.raise_with_reason(ExceptionClass::System, 5);
                    } else {
                        stack.push(Value::Pin(cx.pins.len()));
                        cx.pins.push(OwnerPin::default());
                    }
                }
                Op::ConstructAid(_) => {
                    let start = stack.len().checked_sub(4).ok_or(FAULT)?;
                    let result = aid::construct(cx, &stack[start..]);
                    stack.truncate(start);
                    if let Err(error) = result {
                        error.raise(cx)?;
                    }
                }
                Op::ConstructPin => {
                    let maximum = pop()?.short()? as i8;
                    let limit = pop()?.short()? as i8;
                    match pop()? {
                        Value::Null => cx.raised = Some(ExceptionClass::NullPointer),
                        Value::Object(id) => {
                            let obj = cx.objects.get(id).ok_or(FAULT)?;
                            let slot = *self
                                .interfaces
                                .owner_pin_slots
                                .get(&obj.class.ok_or(FAULT)?)
                                .ok_or(FAULT)?;
                            if let Some(Value::Pin(pin)) = pin::build(cx, limit, maximum, 1) {
                                cx.objects[id].fields[slot].set((pin + 1) as i16);
                            }
                        }
                        Value::Pin(id) => {
                            if maximum > 0
                                && cx.pins.get(id).ok_or(FAULT)?.capacity()
                                    + cx.remaining_heap_bytes()
                                    < maximum as usize
                            {
                                cx.raise_with_reason(ExceptionClass::System, 5);
                            } else if !cx.pins.get_mut(id).ok_or(FAULT)?.initialize(limit, maximum)
                            {
                                cx.raise_with_reason(ExceptionClass::Pin, 1);
                            }
                        }
                        _ => return Err(FAULT),
                    }
                }
                Op::Pin(method, _) | Op::PinSuper(method, _) => {
                    let start = stack
                        .len()
                        .checked_sub(1 + method.arguments().len())
                        .ok_or(FAULT)?;
                    let result = method.dispatch(cx, &stack[start..], matches!(op, Op::Pin(..)))?;
                    stack.truncate(start);
                    stack.extend(result);
                }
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
                Op::InvokeMulti { token, .. } => {
                    let flag = pop()?;
                    let receiver = pop()?;
                    if receiver != Value::This {
                        return Err(FAULT);
                    }
                    let callbacks = cx.environment.multi_callbacks.ok_or(FAULT)?;
                    let target = cx
                        .internal_methods
                        .get(callbacks[usize::from(token)])
                        .ok_or(FAULT)?;
                    if let Some(value) = cx.invoke(target, &[receiver, flag])? {
                        stack.push(value);
                    }
                }
                Op::AppletInstall => {
                    // The Applet base implementation always throws SW_FUNC_NOT_SUPPORTED.
                    cx.exception_from_applet = true;
                    cx.raise_with_reason(ExceptionClass::Iso, 0x6a81);
                }
                Op::AppletShareable { virtual_call, .. } => {
                    let parameter = pop()?;
                    let aid = pop()?;
                    if pop()? != Value::This {
                        return Err(FAULT);
                    }
                    if let Some(index) = cx.environment.shareable_getter.filter(|_| virtual_call) {
                        let method = cx.internal_methods.get(index).ok_or(FAULT)?;
                        stack.extend(cx.invoke(method, &[Value::This, aid, parameter])?);
                    } else {
                        stack.push(Value::Null);
                    }
                }
                Op::VirtualApplet { token, .. } => {
                    let apdu = if token == 7 { Some(pop()?) } else { None };
                    if pop()? != Value::This {
                        return Err(FAULT);
                    }
                    if let Some(apdu) = apdu {
                        cx.invoke(cx.processor, &[Value::This, apdu])?;
                    } else if token == 4 {
                        if let Some(method) = cx.environment.deselect {
                            cx.invoke(method, &[Value::This])?;
                        }
                    } else if let Some(selector) = cx.environment.select {
                        if let Some(value) = cx.invoke(selector, &[Value::This])? {
                            stack.push(value);
                        }
                    } else {
                        stack.push(Value::Short(1));
                    }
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
                Op::Call([3, 0]) => {
                    if !matches!(pop()?, Value::This) || cx.initialized {
                        return Err(FAULT);
                    }
                    cx.initialized = true;
                }
                Op::Call([3, token @ (1 | 2)]) => {
                    let count = if token == 1 { 1 } else { 4 };
                    let start = stack.len().checked_sub(count).ok_or(FAULT)?;
                    cx.register(&stack[start..])?;
                    stack.truncate(start);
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
                    let field = cx.environment.statics.get(index).ok_or(FAULT)?;
                    let value = if write { Some(pop()?) } else { None };
                    if ty == FieldType::Aid && self.interfaces.static_aids.contains(index) {
                        if let Some(result) =
                            aid::access_static(cx, &self.interfaces, index, value)?
                        {
                            stack.push(result);
                        }
                    } else if ty.reference() && value.is_some_and(|v| cx.restricted_reference(v)) {
                        cx.raised = Some(ExceptionClass::Security);
                    } else if let (Some(kind), Some(Value::Array(local, actual))) =
                        (ty.array_kind(), value)
                    {
                        if kind != actual
                            || !cx
                                .arrays
                                .get(local)
                                .ok_or(FAULT)?
                                .matches_package_field(ty, &self.interfaces)
                        {
                            return Err(FAULT);
                        }
                        let word = if local < self.interfaces.static_arrays.len() {
                            Some(i16::try_from(local + 1).map_err(|_| FAULT)?)
                        } else {
                            cx.publish_array(local)?
                        };
                        if let Some(word) = word {
                            if field.get() != word
                                && cx.record_static_write(&[(index, field.get())])
                            {
                                field.set(word);
                            }
                        }
                    } else if !write && ty.array_kind().is_some() && field.get() < 0 {
                        stack.extend(cx.import_array(field.get(), ty.array_kind().ok_or(FAULT)?)?);
                    } else if let Some(value) = value {
                        let value = if ty.reference() {
                            let (actual, word) =
                                value.persistent_reference(cx.pins).ok_or(FAULT)?;
                            if word != 0 && actual != ty
                                || ty.array_kind().is_some()
                                    && !self.interfaces.valid_static_array(ty, word)
                            {
                                return Err(FAULT);
                            }
                            word
                        } else if ty.byte() {
                            i16::from(value.short()? as i8)
                        } else {
                            value.short()?
                        };
                        if field.get() != value && cx.record_static_write(&[(index, field.get())]) {
                            field.set(value);
                        }
                    } else if ty.reference() {
                        stack.push(Value::from_reference(ty, field.get()).ok_or(FAULT)?);
                    } else {
                        stack.push(Value::Short(field.get()));
                    }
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
                    let fields = match (owner, receiver) {
                        (MethodType::This, Value::This) => Some(cx.fields),
                        // Provider field slots use the original client's receiver.
                        (MethodType::Object, Value::Object(id))
                            if Some(receiver) == entry_receiver =>
                        {
                            cx.objects.get(id).map(|o| o.fields.as_slice())
                        }
                        (MethodType::Helper(class), Value::Object(id))
                            if cx.library_class_refs.is_some() =>
                        {
                            cx.objects
                                .get(id)
                                .filter(|_| {
                                    cx.accepts_frame_type(MethodType::Helper(class), receiver)
                                })
                                .map(|o| o.fields.as_slice())
                        }
                        (MethodType::Helper(class), Value::Object(id)) => cx
                            .objects
                            .get(id)
                            .filter(|o| {
                                o.class.is_some_and(|actual| {
                                    self.interfaces.is_subclass(actual, class)
                                })
                            })
                            .map(|o| o.fields.as_slice()),
                        _ => None,
                    }
                    .ok_or(FAULT)?;
                    let shared = match receiver {
                        Value::Object(local) => cx.objects[local].package_id.as_deref().copied(),
                        _ => None,
                    };
                    if let Some(id) = shared {
                        stack.extend(cx.package_object_field(id, index, ty, value)?);
                    } else {
                        let slot = fields.get(index).ok_or(FAULT)?;
                        match value {
                            Some(value) if ty.reference() && cx.restricted_reference(value) => {
                                cx.raised = Some(ExceptionClass::Security)
                            }
                            Some(v) => {
                                let mut low = None;
                                let word = if ty == FieldType::Int {
                                    let [a, b, c, d] = v.integer()?.to_be_bytes();
                                    low = Some((
                                        fields.get(index + 1).ok_or(FAULT)?,
                                        i16::from_be_bytes([c, d]),
                                    ));
                                    i16::from_be_bytes([a, b])
                                } else if ty.reference() {
                                    let (actual, index) =
                                        v.persistent_reference(cx.pins).ok_or(FAULT)?;
                                    if let FieldType::Interface(iface) = ty {
                                        if !cx.accepts(MethodType::Interface(iface), v) {
                                            return Err(FAULT);
                                        }
                                    }
                                    if matches!(ty, FieldType::Object | FieldType::Interface(_)) {
                                        pack_object(actual, index).ok_or(FAULT)?
                                    } else if actual == FieldType::Object
                                        && (ty.engine_type().is_some_and(|t| cx.accepts(t, v))
                                            || (ty == FieldType::Aid
                                                && cx.accepts(MethodType::Aid, v))
                                            || (matches!(ty, FieldType::Pin | FieldType::OwnerPin)
                                                && cx.accepts(MethodType::OwnerPin, v)))
                                    {
                                        -index
                                    } else if let FieldType::Helper(class) = ty {
                                        if !cx.accepts(MethodType::Helper(class), v) {
                                            return Err(FAULT);
                                        }
                                        if actual == FieldType::Digest {
                                            -index
                                        } else {
                                            index
                                        }
                                    } else if index == 0
                                        || matches!(ty, FieldType::TypedArray(id) if cx.accepts(MethodType::TypedArray(id), v))
                                        || ty == actual
                                        || (ty == FieldType::This && v == Value::This)
                                        || (ty == FieldType::Pin && actual.is_pin())
                                        || (ty == FieldType::ExtendedPin
                                            && actual == FieldType::PredecrementPin)
                                    {
                                        index
                                    } else {
                                        return Err(FAULT);
                                    }
                                } else if ty.byte() {
                                    v.short()? as i8 as i16
                                } else {
                                    v.short()?
                                };
                                let journaled = match &mut cx.delegated {
                                    Some(call) => call.record(
                                        cx.environment.current,
                                        receiver,
                                        index,
                                        slot.get(),
                                        low.map(|(slot, _)| slot.get()),
                                        cx.dirty.get(),
                                    )?,
                                    None => true,
                                };
                                if journaled {
                                    slot.set(word);
                                    if let Some((slot, word)) = low {
                                        slot.set(word);
                                    }
                                    cx.dirty.set(true);
                                } else {
                                    cx.raise_with_reason(ExceptionClass::Transaction, 3);
                                }
                            }
                            None if ty == FieldType::Int => {
                                let [a, b] = slot.get().to_be_bytes();
                                let [c, d] =
                                    fields.get(index + 1).ok_or(FAULT)?.get().to_be_bytes();
                                stack.push(Value::Int(i32::from_be_bytes([a, b, c, d])));
                            }
                            None if ty.reference() => {
                                let (actual, word) =
                                    effective_field(ty, slot.get()).ok_or(FAULT)?;
                                stack.push(Value::from_reference(actual, word).ok_or(FAULT)?);
                            }
                            None => {
                                let v = slot.get();
                                stack.push(Value::Short(if ty.byte() {
                                    v as i8 as i16
                                } else {
                                    v
                                }));
                            }
                        }
                    }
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
                Op::GetShareable(_) => {
                    let parameter = pop()?.short()? as i8;
                    let server = pop()?;
                    stack.extend(cx.get_shareable(server, parameter)?);
                }
                Op::Call([8, 3]) => stack.push(if cx.pending_instance_aid.is_some() {
                    Value::Null
                } else {
                    Value::Aid(cx.environment.current)
                }),
                // Entry from the RE has no previous applet AID.
                Op::Call([8, 6]) => stack.push(
                    cx.delegated
                        .as_ref()
                        .and_then(|c| c.previous)
                        .map_or(Value::Null, Value::Aid),
                ),
                Op::Call([8, 20]) => {
                    let id = match pop()? {
                        Value::Aid(id) => Some(id),
                        v @ Value::Object(_) => {
                            let name = aid::Name::resolve(cx, v).map_err(|_| FAULT)?;
                            cx.environment
                                .aids
                                .iter()
                                .position(|a| a == name.as_slice())
                        }
                        Value::Null => {
                            cx.raised = Some(ExceptionClass::NullPointer);
                            None
                        }
                        _ => return Err(FAULT),
                    };
                    let active = id.is_some_and(|id| {
                        cx.environment.selected_applet == Some(id)
                            || cx.environment.other_channels.contains(&Some(id))
                            || (cx.pending_instance_aid.is_none()
                                && cx
                                    .environment
                                    .installing_package
                                    .is_some_and(|(index, _)| id == index))
                    });
                    stack.push(Value::Short(i16::from(active)));
                }
                Op::Call([8, 11]) => {
                    let len = pop()?.short()?;
                    let off = pop()?.short()?;
                    let source = pop()?;
                    let input = util::read(source, cx.buffer, cx.arrays).and_then(|bytes| {
                        let span = util::range(off, len, bytes.len())?;
                        Ok(&bytes[span])
                    });
                    match input {
                        Ok(name) => {
                            let id = cx
                                .environment
                                .aids
                                .iter()
                                .position(|aid| aid == name)
                                .filter(|&i| {
                                    i != cx.environment.current || cx.pending_instance_aid.is_none()
                                });
                            stack.push(id.map_or(Value::Null, Value::Aid));
                        }
                        Err(error) => error.raise(cx)?,
                    }
                }
                Op::Resource(method) => {
                    let start = stack
                        .len()
                        .checked_sub(method.arguments().len())
                        .ok_or(FAULT)?;
                    // Resource IDs belong to the CAP defining this instruction, including
                    // applet callbacks entered from an executable library.
                    let resources = self
                        .interfaces
                        .library_resources
                        .as_deref()
                        .or(cx.environment.resources);
                    let value = method.invoke(cx, &stack[start..], resources)?;
                    stack.truncate(start);
                    if let Some(value) = value {
                        stack.push(value);
                    }
                }
                Op::TlvObject(owner, method, token) => {
                    let arity = method.arguments(owner).len()
                        + usize::from(method != ber_tag::primitive::Method::Factory);
                    self.invoke_platform(
                        cx,
                        &mut stack,
                        arity,
                        (owner, token),
                        |cx, args| method.invoke(cx, owner, args),
                        ber_tag::Failure::raise,
                    )?;
                }
                Op::TagObject(call) => {
                    let arity = call.arguments().len() + usize::from(!call.is_factory());
                    self.invoke_platform(
                        cx,
                        &mut stack,
                        arity,
                        (call.owner, call.virtual_token),
                        |cx, args| call.invoke(cx, args),
                        ber_tag::Failure::raise,
                    )?;
                }
                Op::BerTag(method) => {
                    let start = stack
                        .len()
                        .checked_sub(method.arguments().len())
                        .ok_or(FAULT)?;
                    let result = method.invoke(&stack[start..], cx.buffer, cx.arrays);
                    stack.truncate(start);
                    match result {
                        Ok((value, mutation)) => {
                            cx.record_mutation(mutation);
                            stack.push(Value::Short(value));
                        }
                        Err(error) => error.raise(cx)?,
                    }
                }
                Op::String(method) => {
                    let start = stack
                        .len()
                        .checked_sub(method.signature().len() - 1)
                        .ok_or(FAULT)?;
                    let result = method.execute(&stack[start..], cx);
                    stack.truncate(start);
                    match result {
                        Ok(Some(value)) => stack.push(Value::Short(value)),
                        Ok(None) => (),
                        Err(error) => error.raise(cx)?,
                    }
                }
                Op::Intx(method) => {
                    let start = stack
                        .len()
                        .checked_sub(method.arguments().len())
                        .ok_or(FAULT)?;
                    let result = method.invoke(&stack[start..], cx);
                    stack.truncate(start);
                    match result {
                        Ok(value) => stack.push(value),
                        Err(error) => error.raise(cx)?,
                    }
                }
                Op::ArrayLogic(method) => {
                    let start = stack
                        .len()
                        .checked_sub(method.arguments().len())
                        .ok_or(FAULT)?;
                    let result = method.invoke(&stack[start..], cx.buffer, cx.arrays);
                    stack.truncate(start);
                    match result {
                        Ok((value, mutation)) => {
                            cx.record_mutation(mutation);
                            stack.push(Value::Short(value));
                        }
                        Err(failure) => {
                            let (class, reason) = failure.exception();
                            if class == ExceptionClass::Util {
                                cx.raise_with_reason(class, reason);
                            } else {
                                cx.raised = Some(class);
                            }
                        }
                    }
                }
                Op::Rmi(_, method, token) => {
                    let start = stack.len().checked_sub(method.arity()).ok_or(FAULT)?;
                    let target = token.and_then(|t| match stack[start] {
                        Value::Object(i) => self.interfaces.helper_virtuals.get(
                            &self
                                .interfaces
                                .platform_dispatch_slot(cx.objects.get(i)?.class?, t)?,
                        ),
                        _ => None,
                    });
                    let result = if let Some(&index) = target {
                        cx.invoke(
                            cx.internal_methods.get(index).ok_or(FAULT)?,
                            &stack[start..],
                        )?
                    } else {
                        method.invoke(cx, &stack[start..])?
                    };
                    stack.truncate(start);
                    stack.extend(result);
                }
                Op::BasicService(_, method, virtual_token) => {
                    let start = stack.len().checked_sub(1 + method.arity()).ok_or(FAULT)?;
                    let actual = match stack[start] {
                        Value::Object(id) => {
                            cx.objects.get(id).and_then(|o| o.class).ok_or(FAULT)?
                        }
                        _ => return Err(FAULT),
                    };
                    let target = virtual_token
                        .and_then(|t| self.interfaces.platform_dispatch_slot(actual, t))
                        .and_then(|key| self.interfaces.helper_virtuals.get(&key));
                    let result = if let Some(&index) = target {
                        cx.invoke(
                            cx.internal_methods.get(index).ok_or(FAULT)?,
                            &stack[start..],
                        )?
                    } else {
                        method.invoke(cx, &stack[start + 1..])?.map(Value::Short)
                    };
                    stack.truncate(start);
                    stack.extend(result);
                }
                Op::Dispatcher(owner, method) => {
                    let start = stack.len().checked_sub(1 + method.arity()).ok_or(FAULT)?;
                    let result = method.invoke(owner, &stack[start..], cx)?;
                    stack.truncate(start);
                    stack.extend(result);
                }
                Op::BigNumber(owner, method) => {
                    let start = stack
                        .len()
                        .checked_sub(1 + method.arguments(owner).len())
                        .ok_or(FAULT)?;
                    let result = method.invoke(&stack[start..], cx);
                    stack.truncate(start);
                    match result {
                        Ok(value) => stack.extend(value.map(Value::Short)),
                        Err(error) => error.raise(cx)?,
                    }
                }
                Op::AssertResult(method) => {
                    let arg = method.argument().map(|_| pop()).transpose()?;
                    if !method.apply(&mut cx.sensitive_result, arg) {
                        cx.raised = Some(ExceptionClass::Security);
                    }
                }
                Op::Math(method) => {
                    let start = stack
                        .len()
                        .checked_sub(method.arguments().len())
                        .ok_or(FAULT)?;
                    let result = method.invoke(&stack[start..], cx.buffer, cx.arrays);
                    stack.truncate(start);
                    match result {
                        Ok((value, changed)) => {
                            if changed
                                .is_some_and(|id| cx.arrays[id].lifetime == Lifetime::Persistent)
                            {
                                cx.dirty.set(true);
                            }
                            if let Some(value) = value {
                                stack.push(Value::Short(value));
                            }
                        }
                        Err(error) => error.raise(cx)?,
                    }
                }
                Op::SuciRegistry {
                    package,
                    explicit,
                    register,
                } => {
                    let calculator = stack.pop().ok_or(FAULT)?;
                    let aid = if explicit {
                        Some(stack.pop().ok_or(FAULT)?)
                    } else {
                        None
                    };
                    suci::update(cx, package, aid, calculator, register)?;
                }
                Op::Geo(call) => {
                    let count = usize::from(!call.factory()) + call.arity();
                    let start = stack.len().checked_sub(count).ok_or(FAULT)?;
                    let result = call.invoke(cx, &stack[start..])?;
                    stack.truncate(start);
                    stack.extend(result);
                }
                Op::FileView(class, method) => {
                    let count = usize::from(!method.factory()) + method.args().len();
                    let start = stack.len().checked_sub(count).ok_or(FAULT)?;
                    let result = method.invoke(class, cx, &stack[start..]);
                    stack.truncate(start);
                    match result {
                        Ok(value) => stack.extend(value),
                        Err(error) => error.raise(cx)?,
                    }
                }
                Op::Registry(class, method) => {
                    let count =
                        usize::from(method != registry::Method::Entry) + method.args().len();
                    let start = stack.len().checked_sub(count).ok_or(FAULT)?;
                    let result = method.invoke(class, cx, &stack[start..]);
                    stack.truncate(start);
                    match result {
                        Ok(value) => stack.extend(value),
                        Err(error) => error.raise(cx)?,
                    }
                }
                Op::Handler(call) => {
                    let count = usize::from(!call.factory()) + call.args().len();
                    let start = stack.len().checked_sub(count).ok_or(FAULT)?;
                    let result = call.invoke(cx, &stack[start..]);
                    stack.truncate(start);
                    match result {
                        Ok(value) => stack.extend(value),
                        Err(error) => error.raise(cx)?,
                    }
                }
                Op::TerminalProfile(method) => {
                    let start = stack
                        .len()
                        .checked_sub(method.arguments().len())
                        .ok_or(FAULT)?;
                    let result = method.invoke(cx, &stack[start..]);
                    stack.truncate(start);
                    match result {
                        Ok(value) => stack.extend(value.map(Value::Short)),
                        Err(error) => error.raise(cx)?,
                    }
                }
                Op::Uptime(owner) => {
                    let output = stack.pop().ok_or(FAULT)?;
                    if let Err(error) = duration::uptime(owner, cx, output) {
                        error.raise(cx)?;
                    }
                }
                Op::Duration(owner, method) => {
                    let start = stack
                        .len()
                        .checked_sub(method.arguments(owner).len())
                        .ok_or(FAULT)?;
                    let result = method.invoke(owner, cx, &stack[start..]);
                    stack.truncate(start);
                    match result {
                        Ok(value) => stack.extend(value),
                        Err(error) => error.raise(cx)?,
                    }
                }
                Op::Counter(owner, method) => {
                    let start = stack
                        .len()
                        .checked_sub(method.arguments(owner).len())
                        .ok_or(FAULT)?;
                    let result = method.invoke(owner, cx, &stack[start..]);
                    stack.truncate(start);
                    match result {
                        Ok(value) => stack.extend(value),
                        Err(error) => error.raise(cx)?,
                    }
                }
                Op::Signature(owner, method, token) => {
                    self.invoke_platform(
                        cx,
                        &mut stack,
                        method.arguments(owner).len(),
                        (owner, (!method.factory()).then_some(token)),
                        |cx, args| method.invoke(owner, cx, args),
                        util::UtilError::raise,
                    )?;
                }
                Op::Cipher(call) => {
                    self.invoke_platform(
                        cx,
                        &mut stack,
                        call.arity() + usize::from(!call.factory()),
                        (call.class, (!call.factory()).then_some(call.token)),
                        |cx, args| call.invoke(cx, args),
                        util::UtilError::raise,
                    )?;
                }
                Op::SecretKey(owner, method, token)
                    if !method.builds()
                        && !matches!(receiver, Some(Value::Object(id))
                        if self.interfaces.is_secret_key(cx.objects.get(id).and_then(|obj| obj.class))) =>
                {
                    let start = stack
                        .len()
                        .checked_sub(1 + method.args().len())
                        .ok_or(FAULT)?;
                    let result = cx.invoke_java_interface(owner, token, &stack[start..])?;
                    stack.truncate(start);
                    stack.extend(result);
                }
                Op::SecretKey(owner, method, _) => {
                    let count = method.args().len() + usize::from(!method.builds());
                    let start = stack.len().checked_sub(count).ok_or(FAULT)?;
                    let result = method.invoke(owner, cx, &stack[start..]);
                    stack.truncate(start);
                    match result {
                        Ok(value) => stack.extend(value),
                        Err(error) => error.raise(cx)?,
                    }
                }
                Op::Security(method, _, (owner, token)) => {
                    self.invoke_platform(
                        cx,
                        &mut stack,
                        method.arguments().len(),
                        (owner, (!method.is_static()).then_some(token)),
                        |cx, args| method.invoke(cx, args),
                        util::UtilError::raise,
                    )?;
                }
                Op::Call([6, token]) => {
                    let nargs = match token {
                        1 => 2,
                        2 | 4 => 4,
                        3 => 3,
                        5 => 5,
                        _ => return Err(FAULT),
                    };
                    let start = stack.len().checked_sub(nargs).ok_or(FAULT)?;
                    let result = util::aid_method(token, &stack[start..], cx);
                    stack.truncate(start);
                    match result {
                        Ok(value) => stack.extend(value.map(Value::Short)),
                        Err(error) => error.raise(cx)?,
                    }
                }
                Op::Call([8, token @ (24 | 25)]) => {
                    let view = matches!(pop()?, Value::Array(id, _) if cx.arrays.get(id).ok_or(FAULT)?.read_only);
                    if token == 25 && !view {
                        cx.raise_with_reason(ExceptionClass::System, 1); // ILLEGAL_VALUE
                    } else {
                        // Resource views have the single ATTR_READABLE_VIEW bit.
                        stack.push(Value::Short(i16::from(view)));
                    }
                }
                Op::Call([8, 10]) => {
                    let lifetime = match pop()? {
                        Value::Array(id, _) => cx.arrays.get(id).ok_or(FAULT)?.lifetime,
                        Value::ForeignArray(id, _) => {
                            cx.library_references.get(id).ok_or(FAULT)?.lifetime()
                        }
                        Value::PrivateReference { lifetime, .. } => lifetime,
                        Value::Buffer => Lifetime::Reset,
                        Value::Short(_) | Value::Int(_) | Value::ReturnAddress(_) => {
                            return Err(FAULT);
                        }
                        // All other references, including a peer's Shareable, are objects or null.
                        _ => Lifetime::Persistent,
                    };
                    stack.push(Value::Short(lifetime as i16));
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
                // SensitiveArrays on a platform without integrity-sensitive memory.
                Op::Call([22, 2]) => stack.push(Value::Short(0)),
                Op::Call([22, method @ (0 | 1 | 4)]) => {
                    if pop()? == Value::Null {
                        cx.raised = Some(ExceptionClass::NullPointer);
                    } else if method == 1 {
                        stack.push(Value::Short(0));
                    } else {
                        cx.raise_with_reason(ExceptionClass::System, 1); // ILLEGAL_VALUE
                    }
                }
                Op::Call([22, 3]) => {
                    let length = pop()?.short()?;
                    let memory = pop()?.short()?;
                    let array_type = pop()?.short()? as i8;
                    if length < 0 {
                        cx.raised = Some(ExceptionClass::NegativeArraySize);
                    } else if !(0..=2).contains(&memory)
                        || ArrayKind::from_framework_type(array_type).is_none()
                    {
                        cx.raise_with_reason(ExceptionClass::System, 1); // ILLEGAL_VALUE
                    } else {
                        cx.raise_with_reason(ExceptionClass::System, 6); // ILLEGAL_USE
                    }
                }
                Op::Call([8, 21]) => {
                    let length = pop()?.short()?;
                    let ty = pop()?.short()? as i8;
                    if let Some(kind) = ArrayKind::from_framework_type(ty) {
                        stack.extend(cx.allocate_array(kind, length, Lifetime::Reset, true));
                    } else {
                        cx.raise_with_reason(ExceptionClass::System, 1);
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
                Op::Call([3, 4]) => {
                    if pop()? != Value::This {
                        return Err(FAULT);
                    }
                }
                Op::Call([3, token @ (3 | 6)]) => {
                    if !matches!(pop()?, Value::This) {
                        return Err(FAULT);
                    }
                    stack.push(Value::Short(i16::from(token == 6 || cx.selecting)));
                }
                Op::WaitExtension => {
                    // APDU-level exchange has no block timer. Non-chained output
                    // still forbids requesting a wait-time extension.
                    if cx.no_chaining {
                        cx.apdu_error(ApduError::IllegalUse);
                    } else if matches!(cx.output, Outgoing::Interrupted(_)) {
                        cx.apdu_error(ApduError::IoError);
                    }
                }
                Op::InBlockSize => {
                    stack.push(Value::Short(cx.environment.transport.in_block_size()))
                }
                Op::OutBlockSize => {
                    stack.push(Value::Short(cx.environment.transport.out_block_size()))
                }
                Op::Protocol => stack.push(Value::Short(i16::from(matches!(
                    cx.environment.transport,
                    ApduTransport::T1 { .. }
                )))),
                Op::Call([10, 2]) => {
                    if pop()? != Value::Apdu {
                        return Err(FAULT);
                    }
                    stack.push(Value::Short(match cx.environment.transport {
                        ApduTransport::T0 => 0,
                        ApduTransport::T1 { nad, .. } => i16::from(nad as i8),
                    }));
                }
                // Vesta exposes a post-issuance eUICC in the GP SECURED state.
                // No Global Service provider is registered in this configuration.
                Op::GpSecureChannel(_) => {
                    stack.push(Value::GpSecureChannel(cx.environment.current))
                }
                Op::GpSecure(method, iface)
                    if !matches!(receiver, Some(Value::GpSecureChannel(_))) =>
                {
                    let start = stack
                        .len()
                        .checked_sub(1 + method.args().len())
                        .ok_or(FAULT)?;
                    let result = cx.invoke_java_interface(iface, method as u8, &stack[start..])?;
                    stack.truncate(start);
                    stack.extend(result);
                }
                Op::GpSecure(method, _) => {
                    let start = stack
                        .len()
                        .checked_sub(1 + method.args().len())
                        .ok_or(FAULT)?;
                    let result = method.invoke(cx, &stack[start..]);
                    stack.truncate(start);
                    match result {
                        Ok(value) => stack.extend(value.map(Value::Short)),
                        Err(error) => error.raise(cx)?,
                    }
                }
                Op::LookupGpEntry(_) => {
                    let aid = pop()?;
                    let current = cx.environment.current;
                    let matches = aid == Value::Null
                        || cx.environment.aids.get(current).is_some_and(|expected| {
                            aid::Name::resolve(cx, aid)
                                .is_ok_and(|name| name.as_slice() == expected)
                        });
                    stack.push(if matches && cx.environment.content_state.is_some() {
                        Value::GpRegistryEntry(current)
                    } else {
                        Value::Null
                    });
                }
                Op::GpRegistry(iface, method)
                    if !matches!(receiver, Some(Value::GpRegistryEntry(_))) =>
                {
                    let start = stack
                        .len()
                        .checked_sub(1 + method.args().len())
                        .ok_or(FAULT)?;
                    let result = cx.invoke_java_interface(iface, method as u8, &stack[start..])?;
                    stack.truncate(start);
                    stack.extend(result);
                }
                Op::GpRegistry(_, method) => {
                    let start = stack
                        .len()
                        .checked_sub(1 + method.args().len())
                        .ok_or(FAULT)?;
                    let result = method.invoke(cx, &stack[start..]);
                    stack.truncate(start);
                    match result {
                        Ok(result) => stack.extend(result),
                        Err(e) => e.raise(cx)?,
                    }
                }
                Op::LookupCvm(_) => {
                    pop()?;
                    stack.push(Value::Null);
                }
                Op::LookupGlobalService(interface) => {
                    let name = pop()?.short()? as u16;
                    let aid = pop()?;
                    stack.extend(cx.lookup_global_service(aid, name, interface)?);
                }
                Op::SetAtrHistBytes => {
                    let length = pop()?.short()?;
                    let offset = pop()?.short()?;
                    let source = pop()?;
                    let mut changed = false;
                    if let Some(history) = cx.environment.cold_atr_history.filter(|_| {
                        cx.environment.card_reset_privilege && (1..=15).contains(&length)
                    }) {
                        let bytes = util::read(source, cx.buffer, cx.arrays).and_then(|bytes| {
                            Ok(&bytes[util::range(offset, length, bytes.len())?])
                        });
                        match bytes {
                            Ok(bytes) => {
                                history.replace(bytes.to_vec());
                                changed = true;
                            }
                            Err(error) => error.raise(cx)?,
                        }
                    }
                    stack.push(Value::Short(i16::from(changed)));
                }
                Op::DenyCardLifecycleChange => stack.push(Value::Short(0)),
                Op::CardState => stack.push(Value::Short(0x0f)),
                Op::CardContentState | Op::SetCardContentState
                    if cx.environment.content_state.is_none() =>
                {
                    // Installation runs before the OPEN publishes this instance.
                    cx.raised = Some(ExceptionClass::Security);
                }
                Op::CardContentState => {
                    let state = cx.environment.content_state.ok_or(FAULT)?.get();
                    stack.push(Value::Short(i16::from(state.0 as i8)));
                }
                Op::SetCardContentState => {
                    let requested = pop()?.short()? as u8;
                    let state = cx.environment.content_state.ok_or(FAULT)?;
                    let next = state.get().transition(requested);
                    if let Some(next) = next {
                        state.set(next);
                        cx.dirty.set(true);
                    }
                    stack.push(Value::Short(i16::from(next.is_some())));
                }
                Op::ReselectingApplet => {
                    stack.push(Value::Short(i16::from(cx.environment.reselecting)))
                }
                Op::ClaChannel => stack.push(Value::Short(i16::from(cx.channel))),
                Op::PrioritizedHandlerAvailable => {
                    let env = &cx.environment;
                    let registered = env.peer_applets.iter().enumerate().any(|(index, peer)| {
                        index != env.current
                            && peer.toolkit_priority() <= env.toolkit_priority
                            && peer.registered_for_available_handler()
                    });
                    stack.push(Value::Short(i16::from(registered)));
                }
                Op::UiccVolatileArray
                    if cx.installing
                        || cx.environment.volatile_array_contexts
                            & (1_u64 << cx.environment.current)
                            == 0 =>
                {
                    cx.raised = Some(ExceptionClass::Security);
                }
                Op::UiccVolatileArray => {
                    let id = *cx.volatile_array.get_or_insert_with(|| {
                        let id = cx.arrays.len();
                        cx.arrays.push(HeapArray {
                            package_id: None,
                            component: None,
                            kind: ArrayKind::Byte,
                            lifetime: Lifetime::Reset,
                            global: true,
                            peer_global: None,
                            global_elements: Default::default(),
                            read_only: false,
                            bytes: cx.environment.uicc_command_array.map_or_else(
                                || vec![0; UICC_VOLATILE_BYTES],
                                |array| array.get().to_vec(),
                            ),
                        });
                        id
                    });
                    stack.push(Value::Array(id, ArrayKind::Byte));
                }
                Op::CurrentApdu | Op::CurrentBuffer if !cx.processing => {
                    cx.raised = Some(ExceptionClass::Security);
                }
                Op::CurrentApdu | Op::CurrentBuffer => {
                    stack.push(if matches!(op, Op::CurrentApdu) {
                        Value::Apdu
                    } else {
                        Value::Buffer
                    });
                }
                Op::Call([10, 1]) => {
                    if !matches!(pop()?, Value::Apdu) {
                        return Err(FAULT);
                    }
                    stack.push(Value::Buffer);
                }
                // After an interrupted T=0 transfer the APDU is in an error state.
                // RE 9.4.1.3 gives sendBytes and sendBytesLong their own reason.
                Op::Call([10, token @ 3..=10]) if matches!(cx.output, Outgoing::Interrupted(_)) => {
                    cx.apdu_error(if matches!(token, 4 | 5) {
                        ApduError::IllegalUse
                    } else {
                        ApduError::IoError
                    });
                }
                Op::Call([10, 3]) => {
                    let offset = pop()?.short()?;
                    if pop()? != Value::Apdu {
                        return Err(FAULT);
                    }
                    if cx.received.is_none() || !matches!(cx.output, Outgoing::Idle) {
                        cx.apdu_error(ApduError::IllegalUse);
                    } else if !(0..=cx.buffer.len() as i16
                        - cx.environment.transport.in_block_size())
                        .contains(&offset)
                    {
                        cx.apdu_error(ApduError::BufferBounds);
                    } else {
                        stack.push(Value::Short(cx.receive(offset as usize)));
                    }
                }
                Op::Call([10, 11]) => {
                    if !matches!(pop()?, Value::Apdu) {
                        return Err(FAULT);
                    }
                    let state = match &cx.output {
                        Outgoing::Idle if cx.received.is_some_and(|n| n < cx.incoming.len()) => 1,
                        Outgoing::Idle if cx.received.is_some() => 2,
                        Outgoing::Idle => 0,
                        Outgoing::Interrupted(state) => *state,
                        Outgoing::Started => 3,
                        Outgoing::Sending {
                            send_called: false, ..
                        } => 4,
                        Outgoing::Sending { .. } => 5,
                        Outgoing::Complete(_) | Outgoing::CombinedSend(_) => 6,
                    };
                    stack.push(Value::Short(state));
                }
                Op::Call([10, 6]) => {
                    if pop()? != Value::Apdu {
                        return Err(FAULT);
                    }
                    if !matches!(cx.output, Outgoing::Idle) || cx.received.is_some() {
                        cx.apdu_error(ApduError::IllegalUse);
                    } else {
                        stack.push(Value::Short(cx.receive(cx.cdata_offset)));
                    }
                }
                Op::Call([10, token @ (12..=14 | 17)]) => {
                    if !matches!(pop()?, Value::Apdu) {
                        return Err(FAULT);
                    }
                    let method = match token {
                        12 => util::ClaMethod::Chaining,
                        13 => util::ClaMethod::SecureMessaging,
                        14 => util::ClaMethod::Interindustry,
                        17 => util::ClaMethod::Valid,
                        _ => unreachable!(),
                    };
                    stack.push(Value::Short(i16::from(method.inspect(cx.command_cla))));
                }
                Op::InspectCla(method) => {
                    let cla = pop()?.short()? as u8;
                    stack.push(Value::Short(i16::from(method.inspect(cla))));
                }
                Op::Call([10, token @ (15 | 16)]) => {
                    if pop()? != Value::Apdu {
                        return Err(FAULT);
                    }
                    if cx.received.is_some() && matches!(cx.output, Outgoing::Idle) {
                        stack.push(Value::Short(if token == 15 {
                            cx.incoming.len() as i16
                        } else {
                            cx.cdata_offset as i16
                        }));
                    } else {
                        cx.apdu_error(ApduError::IllegalUse);
                    }
                }
                Op::Call([10, token @ (7 | 10)]) => {
                    if pop()? != Value::Apdu {
                        return Err(FAULT);
                    }
                    match cx.output.start() {
                        Ok(()) => {
                            cx.no_chaining = token == 10;
                            let ne = if cx.no_chaining
                                && cx.environment.transport == ApduTransport::T0
                            {
                                cx.expected.min(256)
                            } else {
                                cx.expected
                            };
                            stack.push(Value::Short(ne));
                        }
                        Err(reason) => cx.apdu_error(reason),
                    }
                }
                Op::Call([10, 9]) => {
                    let len = pop()?.short()?;
                    if pop()? != Value::Apdu {
                        return Err(FAULT);
                    }
                    let maximum = if cx.no_chaining {
                        cx.environment.transport.out_block_size() - 2
                    } else if cx.environment.extended_length {
                        i16::MAX
                    } else {
                        256
                    };
                    if let Err(reason) = cx.output.length(len, maximum) {
                        cx.apdu_error(reason);
                    }
                }
                Op::Call([10, token @ (4 | 5 | 8)]) => {
                    let count = pop()?.short()?;
                    let off = pop()?.short()?;
                    let source = if token == 5 { pop()? } else { Value::Buffer };
                    if pop()? != Value::Apdu {
                        return Err(FAULT);
                    }
                    match source {
                        Value::Null => cx.raised = Some(ExceptionClass::NullPointer),
                        Value::Buffer | Value::Array(_, ArrayKind::Byte) => {
                            let bytes = match source {
                                Value::Array(id, ArrayKind::Byte) => {
                                    cx.arrays.get(id).ok_or(FAULT)?.bytes.as_slice()
                                }
                                _ => &*cx.buffer,
                            };
                            let result = if token == 8 {
                                cx.output.send_all(
                                    bytes,
                                    off,
                                    count,
                                    if cx.environment.extended_length {
                                        i16::MAX
                                    } else {
                                        256
                                    },
                                )
                            } else {
                                cx.output.send(bytes, off, count)
                            };
                            match result {
                                Err(ApduError::BufferBounds) if token == 5 => {
                                    cx.raised = Some(ExceptionClass::ArrayBounds)
                                }
                                Err(reason) => cx.apdu_error(reason),
                                Ok(()) => cx.check_t0_send(),
                            }
                        }
                        _ => return Err(FAULT),
                    }
                }
                Op::Call([16, token]) => {
                    let start = stack.len().checked_sub(util::arity(token)).ok_or(FAULT)?;
                    let result = util::invoke(token, &stack[start..], cx.buffer, cx.arrays);
                    stack.truncate(start);
                    match result {
                        Ok((value, mutation)) => {
                            cx.record_mutation(mutation);
                            stack.push(Value::Short(value));
                        }
                        Err(error) => error.raise(cx)?,
                    }
                }
                Op::Call([8, token @ 0..=2]) if cx.delegated.is_some() => {
                    let active = cx
                        .delegated
                        .as_ref()
                        .is_some_and(|call| call.budget.is_some());
                    match (token, active) {
                        (1, true) => cx.raise_with_reason(ExceptionClass::Transaction, 1),
                        (0 | 2, false) => cx.raise_with_reason(ExceptionClass::Transaction, 2),
                        (0, true) => {
                            cx.peer_transaction = Some(shareable::TransactionAction::Abort)
                        }
                        (1, false) => {
                            cx.peer_transaction = Some(shareable::TransactionAction::Begin)
                        }
                        (2, true) => {
                            cx.peer_transaction = Some(shareable::TransactionAction::Commit)
                        }
                        _ => unreachable!(),
                    }
                }
                Op::Call([8, 0 | 2]) if cx.transaction.is_none() => {
                    cx.raise_with_reason(ExceptionClass::Transaction, 2);
                }
                Op::Call([8, 0]) => cx.abort_transaction()?,
                Op::Call([8, 1]) => cx.begin_transaction(),
                Op::Call([8, 2]) => cx.commit_transaction()?,
                Op::Call([8, token @ (16 | 22)]) => {
                    let memory_type = pop()?.short()?;
                    // Persistent helper objects share the byte budget but have
                    // their own slots. Transient storage requires an array slot.
                    let available =
                        if memory_type != 0 && cx.application_array_count() >= MAX_ARRAYS {
                            0
                        } else {
                            cx.available_data(if memory_type == 0 {
                                Lifetime::Persistent
                            } else {
                                Lifetime::Reset
                            })
                        };
                    if !(0..=2).contains(&memory_type) {
                        cx.raise_with_reason(ExceptionClass::System, 1);
                    } else if token == 16 {
                        stack.push(Value::Short(available.min(i16::MAX as usize) as i16));
                    } else {
                        let offset = pop()?.short()?;
                        match pop()? {
                            Value::Null => cx.raised = Some(ExceptionClass::NullPointer),
                            dest @ Value::Array(id, ArrayKind::Short) => {
                                let array = cx.arrays.get(id).ok_or(FAULT)?;
                                let start = usize::from(offset as u16);
                                let end = start + 2;
                                if array.read_only {
                                    cx.raised = Some(ExceptionClass::Security);
                                } else if end > array.bytes.len() / 2 {
                                    cx.raised = Some(ExceptionClass::ArrayBounds);
                                } else if cx.reserve_peer_elements(dest, start..end)? {
                                    let array = &mut cx.arrays[id];
                                    array.bytes[start * 2..end * 2]
                                        .copy_from_slice(&(available as u32).to_be_bytes());
                                    if array.lifetime == Lifetime::Persistent {
                                        cx.dirty.set(true);
                                    }
                                }
                            }
                            _ => return Err(FAULT),
                        }
                    }
                }
                // JCRE 3.0.5 §9.6 specifies the major/minor pair, without the patch number.
                Op::Call([8, 9]) => stack.push(Value::Short(0x0300)),
                Op::Call([8, 17]) => stack.push(Value::Short(1)),
                // Unreachable arrays are already collected on every applet exit.
                Op::Call([8, 18]) => (),
                Op::Call([8, 19]) => stack.push(Value::Short(i16::from(cx.assigned_channel))),
                // The API saturates both counts at Short.MAX_VALUE.
                Op::Call([8, 5]) => stack.push(Value::Short(i16::MAX)),
                Op::Call([8, 8]) => {
                    let unused = cx
                        .transaction
                        .as_ref()
                        .map(|tx| tx.unused_capacity)
                        .or_else(|| cx.delegated.as_ref()?.budget)
                        .unwrap_or(i16::MAX);
                    stack.push(Value::Short(unused));
                }
                Op::Call([8, 7]) => stack.push(Value::Short(i16::from(
                    cx.transaction.is_some()
                        || cx.delegated.as_ref().is_some_and(|c| c.budget.is_some()),
                ))),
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
                Op::FrameworkReason {
                    write,
                    virtual_call,
                    ..
                } => {
                    let token = if write { 2 } else { 1 };
                    let start = stack.len().checked_sub(usize::from(token)).ok_or(FAULT)?;
                    let receiver = stack[start];
                    let target = match receiver {
                        Value::Object(id) if virtual_call => {
                            cx.objects.get(id).and_then(|o| o.class).and_then(|class| {
                                let table = &cx.processor.interfaces;
                                table
                                    .helper_virtuals
                                    .get(&table.platform_dispatch_slot(class, token)?)
                            })
                        }
                        _ => None,
                    };
                    let result = if let Some(&index) = target {
                        cx.invoke(
                            cx.internal_methods.get(index).ok_or(FAULT)?,
                            &stack[start..],
                        )?
                    } else {
                        let value = if write {
                            Some(stack[start + 1].short()?)
                        } else {
                            None
                        };
                        cx.access_exception_reason(receiver, value)?
                    };
                    stack.truncate(start);
                    stack.extend(result);
                }
                Op::ConstructReasonException(_) => {
                    let reason = pop()?.short()?;
                    cx.access_exception_reason(pop()?, Some(reason))?;
                }
                Op::UnavailableKeyPairConstructor {
                    from_keys: true, ..
                } => {
                    let private = pop()?;
                    let public = pop()?;
                    if private == Value::Null || public == Value::Null {
                        cx.raised = Some(ExceptionClass::NullPointer);
                    } else {
                        cx.raise_with_reason(ExceptionClass::Crypto, 3);
                    }
                }
                Op::UnavailableSharedDomainKey(_) => {
                    pop()?.short()?;
                    if pop()? == Value::Null {
                        cx.raised = Some(ExceptionClass::NullPointer);
                    } else {
                        cx.raise_with_reason(ExceptionClass::Crypto, 3);
                    }
                }
                Op::UnavailableCryptoFactory { .. } | Op::UnavailableKeyPairConstructor { .. } => {
                    // No KeyPair or KeyAgreement algorithms.
                    // The exception dispatcher clears the operands on entering a handler.
                    cx.raise_with_reason(ExceptionClass::Crypto, 3);
                }
                Op::Raise(class) => {
                    cx.exception_from_applet = true;
                    cx.raise_with_reason(class, pop()?.short()? as u16);
                }
                Op::Call(_) => return Err(FAULT),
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
    fn invoke_java_interface(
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
