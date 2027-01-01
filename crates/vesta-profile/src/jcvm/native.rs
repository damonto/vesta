//! Native Java Card, GlobalPlatform and UICC calls. The interpreter checks
//! receiver access and handles exceptions and suspension around each call.
use super::*;

mod apdu;
mod system;

#[derive(Clone, Copy)]
pub(super) enum Native {
    Raise(ExceptionClass),
    UnavailableSharedDomainKey(u16),
    UnavailableCryptoFactory {
        result: u16,
    },
    UnavailableKeyPairConstructor {
        class: u16,
        from_keys: bool,
    },
    ConstructReasonException(u16),
    FrameworkReason {
        owner: MethodType,
        write: bool,
        virtual_call: bool,
    },
    Intx(integer::Intx),
    NewPin,
    TagObject(ber_tag::object_api::Call),
    TlvObject(u16, ber_tag::primitive::Method, Option<u8>),
    ConstructPin,
    ConstructAid(u16),
    BuildOwnerPin,
    Pin(PinMethod, MethodType),
    PinSuper(PinMethod, MethodType),
    InvokeMulti {
        token: u8,
        receiver: MethodType,
    },
    AppletInstall,
    AppletShareable {
        receiver: MethodType,
        virtual_call: bool,
    },
    VirtualApplet {
        token: u8,
        local: bool,
    },
    Security(SecurityMethod, Option<MethodType>, (u16, u8)),
    Math(MathMethod),
    AssertResult(sensitive::Method),
    GetShareable(u16),
    Counter(u16, counter::Method),
    Duration(u16, duration::Method),
    Uptime(u16),
    SecretKey(u16, secret_key::Method, u8),
    Cipher(cipher::Call),
    Signature(u16, signature::Method, u8),
    Rmi(u16, rmi::Method, Option<u8>),
    BasicService(u16, basic_service::Method, Option<u8>),
    Dispatcher(u16, dispatcher::Method),
    BigNumber(u16, big_number::Method),
    Resource(ResourceMethod),
    String(string::Method),
    ArrayLogic(array_logic::Method),
    BerTag(ber_tag::Method),
    CurrentApdu,
    CurrentBuffer,
    UiccVolatileArray,
    PrioritizedHandlerAvailable,
    TerminalProfile(terminal_profile::Method),
    SuspendUtil(suspend::Method),
    Handler(handler::Call),
    Registry(u16, registry::Method),
    SuciRegistry {
        package: u8,
        explicit: bool,
        register: bool,
    },
    Geo(geo::Call),
    FileView(u16, file_view::Method),
    ReselectingApplet,
    CardState,
    DenyCardLifecycleChange,
    GpSecureChannel(u16),
    GpSecure(gp_secure::Method, u16),
    LookupGpEntry(u16),
    GpRegistry(u16, gp_registry::Method),
    LookupCvm(u16),
    LookupGlobalService(u16),
    SetAtrHistBytes,
    CardContentState,
    SetCardContentState,
    ClaChannel,
    InspectCla(util::ClaMethod),
    Protocol,
    InBlockSize,
    OutBlockSize,
    WaitExtension,
    Applet(u8),
    Aid(u8),
    System(u8),
    Apdu(u8),
    Util(u8),
    SensitiveArrays(u8),
}

impl Native {
    // Framework classes with token-based calls. Linkage checks the invocation
    // kind, import and token before handing them to the runtime.
    pub(super) fn framework(class: u8, token: u8) -> Result<Self> {
        Ok(match class {
            3 => Self::Applet(token),
            6 => Self::Aid(token),
            8 => Self::System(token),
            10 => Self::Apdu(token),
            16 => Self::Util(token),
            22 => Self::SensitiveArrays(token),
            _ => return Err(Error::Unsupported),
        })
    }

    pub(super) fn receiver_arity(&self) -> Option<usize> {
        Some(match self {
            Self::TlvObject(owner, method, _) if *method != ber_tag::primitive::Method::Factory => {
                1 + method.arguments(*owner).len()
            }
            Self::TagObject(call) if !call.is_factory() => 1 + call.arguments().len(),
            Self::AppletShareable { .. } => 3,
            Self::VirtualApplet { token, .. } => 1 + usize::from(*token == 7),
            Self::Resource(method) if !matches!(method, ResourceMethod::Instance) => {
                method.arguments().len()
            }
            Self::Counter(owner, method) if *method != counter::Method::Instance => {
                method.arguments(*owner).len()
            }
            Self::Duration(owner, method) if !method.factory() => method.arguments(*owner).len(),
            Self::GpSecure(m, _) => 1 + m.args().len(),
            Self::GpRegistry(_, m) => 1 + m.args().len(),
            Self::Registry(_, m) if *m != registry::Method::Entry => 1 + m.args().len(),
            Self::Geo(call) if !call.factory() => 1 + call.arity(),
            Self::FileView(_, method) if !method.factory() => 1 + method.args().len(),
            Self::Handler(call) if !call.factory() => 1 + call.args().len(),
            Self::Signature(owner, m, _) if !m.factory() => m.arguments(*owner).len(),
            Self::Cipher(call) if !call.factory() => 1 + call.arity(),
            Self::SecretKey(_, method, _) if !method.builds() => 1 + method.args().len(),
            Self::Rmi(_, method, _) if method.has_receiver() => method.arity(),
            Self::BasicService(_, method, _) => 1 + method.arity(),
            Self::Dispatcher(_, method) => 1 + method.arity(),
            Self::BigNumber(owner, method) => 1 + method.arguments(*owner).len(),
            Self::Pin(method, _) => 1 + method.arguments().len(),
            Self::Security(method, _, _) if !method.is_static() => method.arguments().len(),
            Self::FrameworkReason { write, .. } => 1 + usize::from(*write),
            Self::InvokeMulti { .. } => 2,
            Self::Applet(2) => 4, // register(byte[], short, byte)
            Self::Applet(0 | 1 | 3 | 4 | 6) => 1,
            Self::Apdu(1 | 2 | 6 | 7 | 10..=17) => 1,
            Self::Apdu(3 | 9) => 2,
            Self::Apdu(4 | 8) => 3,
            Self::Apdu(5) => 4,
            Self::Aid(1) => 2,
            Self::Aid(2 | 4) => 4,
            Self::Aid(3) => 3,
            Self::Aid(5) => 5,
            _ => return None,
        })
    }
}

// Native APIs consume logical values (an int occupies one Vec slot). A
// catchable exception consumes the same operands as a successful call.
fn invoke(
    cx: &mut Execution<'_>,
    stack: &mut Vec<Value>,
    arity: usize,
    call: impl FnOnce(
        &mut Execution<'_>,
        &[Value],
    ) -> core::result::Result<Option<Value>, util::UtilError>,
) -> Exec<()> {
    let start = stack.len().checked_sub(arity).ok_or(FAULT)?;
    let result = call(cx, &stack[start..]);
    stack.truncate(start);
    match result {
        Ok(value) => stack.extend(value),
        Err(error) => error.raise(cx)?,
    }
    Ok(())
}

fn invoke_interface(
    cx: &mut Execution<'_>,
    stack: &mut Vec<Value>,
    parameters: usize,
    owner: u16,
    token: u8,
) -> Exec<()> {
    let start = stack.len().checked_sub(1 + parameters).ok_or(FAULT)?;
    let result = cx.invoke_java_interface(owner, token, &stack[start..])?;
    stack.truncate(start);
    stack.extend(result);
    Ok(())
}

impl Program {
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

    pub(super) fn invoke_native(
        &self,
        cx: &mut Execution<'_>,
        stack: &mut Vec<Value>,
        op: Native,
        receiver: Option<Value>,
    ) -> Exec<()> {
        let mut pop = || stack.pop().ok_or(FAULT);
        match op {
            Native::Apdu(token) => apdu::invoke(token, cx, stack)?,
            Native::System(token) => system::invoke(token, cx, stack)?,
            Native::BuildOwnerPin => {
                let kind = pop()?.short()? as i8;
                let maximum = pop()?.short()? as i8;
                let limit = pop()?.short()? as i8;
                if let Some(pin) = pin::build(cx, limit, maximum, kind) {
                    stack.push(pin);
                }
            }
            Native::NewPin => {
                if cx.pins.len() >= MAX_PINS || cx.remaining_heap_bytes() < 4 {
                    cx.raise_with_reason(ExceptionClass::System, 5);
                } else {
                    stack.push(Value::Pin(cx.pins.len()));
                    cx.pins.push(OwnerPin::default());
                }
            }
            Native::ConstructAid(_) => {
                let start = stack.len().checked_sub(4).ok_or(FAULT)?;
                let result = aid::construct(cx, &stack[start..]);
                stack.truncate(start);
                if let Err(error) = result {
                    error.raise(cx)?;
                }
            }
            Native::ConstructPin => {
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
                            && cx.pins.get(id).ok_or(FAULT)?.capacity() + cx.remaining_heap_bytes()
                                < maximum as usize
                        {
                            cx.raise_with_reason(ExceptionClass::System, 5);
                        } else if !cx.pins.get_mut(id).ok_or(FAULT)?.initialize(limit, maximum) {
                            cx.raise_with_reason(ExceptionClass::Pin, 1);
                        }
                    }
                    _ => return Err(FAULT),
                }
            }
            Native::Pin(method, _) | Native::PinSuper(method, _) => {
                let start = stack
                    .len()
                    .checked_sub(1 + method.arguments().len())
                    .ok_or(FAULT)?;
                let result = method.dispatch(cx, &stack[start..], matches!(op, Native::Pin(..)))?;
                stack.truncate(start);
                stack.extend(result);
            }
            Native::InvokeMulti { token, .. } => {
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
            Native::AppletInstall => {
                // The Applet base implementation always throws SW_FUNC_NOT_SUPPORTED.
                cx.exception_from_applet = true;
                cx.raise_with_reason(ExceptionClass::Iso, 0x6a81);
            }
            Native::AppletShareable { virtual_call, .. } => {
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
            Native::VirtualApplet { token, .. } => {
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
            Native::Applet(0) => {
                if !matches!(pop()?, Value::This) || cx.initialized {
                    return Err(FAULT);
                }
                cx.initialized = true;
            }
            Native::Applet(token @ (1 | 2)) => {
                let count = if token == 1 { 1 } else { 4 };
                let start = stack.len().checked_sub(count).ok_or(FAULT)?;
                cx.register(&stack[start..])?;
                stack.truncate(start);
            }
            Native::GetShareable(_) => {
                let parameter = pop()?.short()? as i8;
                let server = pop()?;
                stack.extend(cx.get_shareable(server, parameter)?);
            }
            Native::Resource(method) => {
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
            Native::TlvObject(owner, method, token) => {
                let arity = method.arguments(owner).len()
                    + usize::from(method != ber_tag::primitive::Method::Factory);
                self.invoke_platform(
                    cx,
                    stack,
                    arity,
                    (owner, token),
                    |cx, args| method.invoke(cx, owner, args),
                    ber_tag::Failure::raise,
                )?;
            }
            Native::TagObject(call) => {
                let arity = call.arguments().len() + usize::from(!call.is_factory());
                self.invoke_platform(
                    cx,
                    stack,
                    arity,
                    (call.owner, call.virtual_token),
                    |cx, args| call.invoke(cx, args),
                    ber_tag::Failure::raise,
                )?;
            }
            Native::BerTag(method) => {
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
            Native::String(method) => {
                invoke(cx, stack, method.signature().len() - 1, |cx, args| {
                    Ok(method.execute(args, cx)?.map(Value::Short))
                })?;
            }
            Native::Intx(method) => {
                invoke(cx, stack, method.arguments().len(), |cx, args| {
                    Ok(Some(method.invoke(args, cx)?))
                })?;
            }
            Native::ArrayLogic(method) => {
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
            Native::Rmi(_, method, token) => {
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
            Native::BasicService(_, method, virtual_token) => {
                let start = stack.len().checked_sub(1 + method.arity()).ok_or(FAULT)?;
                let actual = match stack[start] {
                    Value::Object(id) => cx.objects.get(id).and_then(|o| o.class).ok_or(FAULT)?,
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
            Native::Dispatcher(owner, method) => {
                let start = stack.len().checked_sub(1 + method.arity()).ok_or(FAULT)?;
                let result = method.invoke(owner, &stack[start..], cx)?;
                stack.truncate(start);
                stack.extend(result);
            }
            Native::BigNumber(owner, method) => {
                invoke(cx, stack, 1 + method.arguments(owner).len(), |cx, args| {
                    Ok(method.invoke(args, cx)?.map(Value::Short))
                })?;
            }
            Native::AssertResult(method) => {
                let arg = method.argument().map(|_| pop()).transpose()?;
                if !method.apply(&mut cx.sensitive_result, arg) {
                    cx.raised = Some(ExceptionClass::Security);
                }
            }
            Native::Math(method) => {
                invoke(cx, stack, method.arguments().len(), |cx, args| {
                    let (value, changed) = method.invoke(args, cx.buffer, cx.arrays)?;
                    if changed.is_some_and(|id| cx.arrays[id].lifetime == Lifetime::Persistent) {
                        cx.dirty.set(true);
                    }
                    Ok(value.map(Value::Short))
                })?;
            }
            Native::SuciRegistry {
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
            Native::Geo(call) => {
                let count = usize::from(!call.factory()) + call.arity();
                let start = stack.len().checked_sub(count).ok_or(FAULT)?;
                let result = call.invoke(cx, &stack[start..])?;
                stack.truncate(start);
                stack.extend(result);
            }
            Native::FileView(class, method) => {
                let class = match &cx.library_class_refs {
                    Some(refs) => refs.reference(class).ok_or(FAULT)?,
                    None => class,
                };
                invoke(
                    cx,
                    stack,
                    usize::from(!method.factory()) + method.args().len(),
                    |cx, args| method.invoke(class, cx, args),
                )?;
            }
            Native::Registry(class, method) => {
                invoke(
                    cx,
                    stack,
                    usize::from(method != registry::Method::Entry) + method.args().len(),
                    |cx, args| method.invoke(class, cx, args),
                )?;
            }
            Native::Handler(call) => {
                invoke(
                    cx,
                    stack,
                    usize::from(!call.factory()) + call.args().len(),
                    |cx, args| call.invoke(cx, args),
                )?;
            }
            Native::SuspendUtil(method) => {
                invoke(cx, stack, method.arguments().len(), |cx, args| {
                    Ok(method.invoke(cx, args)?.map(Value::Short))
                })?;
            }
            Native::TerminalProfile(method) => {
                invoke(cx, stack, method.arguments().len(), |cx, args| {
                    Ok(method.invoke(cx, args)?.map(Value::Short))
                })?;
            }
            Native::Uptime(owner) => {
                let output = stack.pop().ok_or(FAULT)?;
                if let Err(error) = duration::uptime(owner, cx, output) {
                    error.raise(cx)?;
                }
            }
            Native::Duration(owner, method) => {
                invoke(cx, stack, method.arguments(owner).len(), |cx, args| {
                    method.invoke(owner, cx, args)
                })?;
            }
            Native::Counter(owner, method) => {
                invoke(cx, stack, method.arguments(owner).len(), |cx, args| {
                    method.invoke(owner, cx, args)
                })?;
            }
            Native::Signature(owner, method, token) => {
                self.invoke_platform(
                    cx,
                    stack,
                    method.arguments(owner).len(),
                    (owner, (!method.factory()).then_some(token)),
                    |cx, args| method.invoke(owner, cx, args),
                    util::UtilError::raise,
                )?;
            }
            Native::Cipher(call) => {
                self.invoke_platform(
                    cx,
                    stack,
                    call.arity() + usize::from(!call.factory()),
                    (call.class, (!call.factory()).then_some(call.token)),
                    |cx, args| call.invoke(cx, args),
                    util::UtilError::raise,
                )?;
            }
            Native::SecretKey(owner, method, token)
                if !method.builds()
                    && !matches!(receiver, Some(Value::Object(id))
                        if self.interfaces.is_secret_key(cx.objects.get(id).and_then(|obj| obj.class))) =>
            {
                invoke_interface(cx, stack, method.args().len(), owner, token)?;
            }
            Native::SecretKey(owner, method, _) => {
                invoke(
                    cx,
                    stack,
                    method.args().len() + usize::from(!method.builds()),
                    |cx, args| method.invoke(owner, cx, args),
                )?;
            }
            Native::Security(method, _, (owner, token)) => {
                self.invoke_platform(
                    cx,
                    stack,
                    method.arguments().len(),
                    (owner, (!method.is_static()).then_some(token)),
                    |cx, args| method.invoke(cx, args),
                    util::UtilError::raise,
                )?;
            }
            Native::Aid(token) => {
                invoke(cx, stack, op.receiver_arity().ok_or(FAULT)?, |cx, args| {
                    Ok(util::aid_method(token, args, cx)?.map(Value::Short))
                })?;
            }
            // SensitiveArrays on a platform without integrity-sensitive memory.
            Native::SensitiveArrays(2) => stack.push(Value::Short(0)),
            Native::SensitiveArrays(method @ (0 | 1 | 4)) => {
                if pop()? == Value::Null {
                    cx.raised = Some(ExceptionClass::NullPointer);
                } else if method == 1 {
                    stack.push(Value::Short(0));
                } else {
                    cx.raise_with_reason(ExceptionClass::System, 1); // ILLEGAL_VALUE
                }
            }
            Native::SensitiveArrays(3) => {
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
            Native::Applet(4) => {
                if pop()? != Value::This {
                    return Err(FAULT);
                }
            }
            Native::Applet(token @ (3 | 6)) => {
                if !matches!(pop()?, Value::This) {
                    return Err(FAULT);
                }
                stack.push(Value::Short(i16::from(token == 6 || cx.selecting)));
            }
            Native::WaitExtension => {
                // APDU-level exchange has no block timer. Non-chained output
                // still forbids requesting a wait-time extension.
                if cx.no_chaining {
                    cx.apdu_error(ApduError::IllegalUse);
                } else if matches!(cx.output, Outgoing::Interrupted(_)) {
                    cx.apdu_error(ApduError::IoError);
                }
            }
            Native::InBlockSize => {
                stack.push(Value::Short(cx.environment.transport.in_block_size()))
            }
            Native::OutBlockSize => {
                stack.push(Value::Short(cx.environment.transport.out_block_size()))
            }
            Native::Protocol => stack.push(Value::Short(i16::from(matches!(
                cx.environment.transport,
                ApduTransport::T1 { .. }
            )))),
            // Vesta exposes a post-issuance eUICC in the GP SECURED state.
            // No Global Service provider is registered in this configuration.
            Native::GpSecureChannel(_) => {
                stack.push(Value::GpSecureChannel(cx.environment.current))
            }
            Native::GpSecure(method, iface)
                if !matches!(receiver, Some(Value::GpSecureChannel(_))) =>
            {
                invoke_interface(cx, stack, method.args().len(), iface, method as u8)?;
            }
            Native::GpSecure(method, _) => {
                invoke(cx, stack, 1 + method.args().len(), |cx, args| {
                    Ok(method.invoke(cx, args)?.map(Value::Short))
                })?;
            }
            Native::LookupGpEntry(_) => {
                let aid = pop()?;
                let current = cx.environment.current;
                let matches = aid == Value::Null
                    || cx.environment.aids.get(current).is_some_and(|expected| {
                        aid::Name::resolve(cx, aid).is_ok_and(|name| name.as_slice() == expected)
                    });
                stack.push(if matches && cx.environment.content_state.is_some() {
                    Value::GpRegistryEntry(current)
                } else {
                    Value::Null
                });
            }
            Native::GpRegistry(iface, method)
                if !matches!(receiver, Some(Value::GpRegistryEntry(_))) =>
            {
                invoke_interface(cx, stack, method.args().len(), iface, method as u8)?;
            }
            Native::GpRegistry(_, method) => {
                invoke(cx, stack, 1 + method.args().len(), |cx, args| {
                    method.invoke(cx, args)
                })?;
            }
            Native::LookupCvm(_) => {
                pop()?;
                stack.push(Value::Null);
            }
            Native::LookupGlobalService(interface) => {
                let name = pop()?.short()? as u16;
                let aid = pop()?;
                stack.extend(cx.lookup_global_service(aid, name, interface)?);
            }
            Native::SetAtrHistBytes => {
                let length = pop()?.short()?;
                let offset = pop()?.short()?;
                let source = pop()?;
                let mut changed = false;
                if let Some(history) = cx
                    .environment
                    .cold_atr_history
                    .filter(|_| cx.environment.card_reset_privilege && (1..=15).contains(&length))
                {
                    let bytes = util::read(source, cx.buffer, cx.arrays)
                        .and_then(|bytes| Ok(&bytes[util::range(offset, length, bytes.len())?]));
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
            Native::DenyCardLifecycleChange => stack.push(Value::Short(0)),
            Native::CardState => stack.push(Value::Short(0x0f)),
            Native::CardContentState | Native::SetCardContentState
                if cx.environment.content_state.is_none() =>
            {
                // Installation runs before the OPEN publishes this instance.
                cx.raised = Some(ExceptionClass::Security);
            }
            Native::CardContentState => {
                let state = cx.environment.content_state.ok_or(FAULT)?.get();
                stack.push(Value::Short(i16::from(state.0 as i8)));
            }
            Native::SetCardContentState => {
                let requested = pop()?.short()? as u8;
                let state = cx.environment.content_state.ok_or(FAULT)?;
                let next = state.get().transition(requested);
                if let Some(next) = next {
                    state.set(next);
                    cx.dirty.set(true);
                }
                stack.push(Value::Short(i16::from(next.is_some())));
            }
            Native::ReselectingApplet => {
                stack.push(Value::Short(i16::from(cx.environment.reselecting)))
            }
            Native::ClaChannel => stack.push(Value::Short(i16::from(cx.channel))),
            Native::PrioritizedHandlerAvailable => {
                let env = &cx.environment;
                let registered = env.peer_applets.iter().enumerate().any(|(index, peer)| {
                    index != env.current
                        && peer.toolkit_priority() <= env.toolkit_priority
                        && peer.registered_for_available_handler()
                });
                stack.push(Value::Short(i16::from(registered)));
            }
            Native::UiccVolatileArray => stack.extend(cx.uicc_volatile_array()),
            Native::CurrentApdu | Native::CurrentBuffer
                if !cx.processing || cx.in_remote_method =>
            {
                cx.raised = Some(ExceptionClass::Security);
            }
            Native::CurrentApdu | Native::CurrentBuffer => {
                stack.push(if matches!(op, Native::CurrentApdu) {
                    Value::Apdu
                } else {
                    Value::Buffer
                });
            }
            Native::InspectCla(method) => {
                let cla = pop()?.short()? as u8;
                stack.push(Value::Short(i16::from(method.inspect(cla))));
            }
            Native::Util(token) => {
                invoke(cx, stack, util::arity(token), |cx, args| {
                    let (value, mutation) = util::invoke(token, args, cx.buffer, cx.arrays)?;
                    cx.record_mutation(mutation);
                    Ok(Some(Value::Short(value)))
                })?;
            }
            Native::FrameworkReason {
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
            Native::ConstructReasonException(_) => {
                let reason = pop()?.short()?;
                cx.access_exception_reason(pop()?, Some(reason))?;
            }
            Native::UnavailableKeyPairConstructor {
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
            Native::UnavailableSharedDomainKey(_) => {
                pop()?.short()?;
                if pop()? == Value::Null {
                    cx.raised = Some(ExceptionClass::NullPointer);
                } else {
                    cx.raise_with_reason(ExceptionClass::Crypto, 3);
                }
            }
            Native::UnavailableCryptoFactory { .. }
            | Native::UnavailableKeyPairConstructor { .. } => {
                // No KeyPair or KeyAgreement algorithms.
                // The exception dispatcher clears the operands on entering a handler.
                cx.raise_with_reason(ExceptionClass::Crypto, 3);
            }
            Native::Raise(class) => {
                cx.exception_from_applet = true;
                cx.raise_with_reason(class, pop()?.short()? as u16);
            }

            Native::Applet(_) | Native::SensitiveArrays(_) => return Err(FAULT),
        }
        Ok(())
    }
}
