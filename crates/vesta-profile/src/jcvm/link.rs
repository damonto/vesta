//! Decode and link bytecode instructions against the CAP constant pool.
use super::*;

impl Program {
    #[cfg(test)]
    pub(super) fn link(
        entry: Entry,
        method: &[u8],
        pool: &[[u8; 4]],
        framework: u8,
        class_offset: u16,
        field_count: u8,
    ) -> Result<Self> {
        Self::link_with_locations(
            entry,
            method,
            &Linkage {
                declaring_class: None,
                pool,
                imports: Imports {
                    framework,
                    scalar_int: true,
                    ..Imports::default()
                },
                class_offset,
                field_count,
                interfaces: &Shared::default(),
                helper_fields: &BTreeMap::new(),
                field_types: None,
                static_fields: &[],
                internal_methods: &[],
                constructor_offset: pool.iter().find_map(|entry| match *entry {
                    [6, 0, hi, lo] => Some(usize::from(u16::from_be_bytes([hi, lo]))),
                    _ => None,
                }),
            },
            0,
            &[],
            |_, _| Ok(()),
        )
    }

    pub(crate) fn link_with_locations(
        entry: Entry,
        method: &[u8],
        linkage: &Linkage,
        method_offset: usize,
        handlers: &[[u8; 8]],
        mut reference: impl FnMut(usize, usize) -> Result<()>,
    ) -> Result<Self> {
        let Linkage {
            declaring_class,
            interfaces,
            helper_fields,
            pool,
            imports,
            class_offset,
            field_count,
            field_types,
            static_fields,
            internal_methods,
            constructor_offset,
        } = *linkage;
        let framework = imports.framework;
        let abstract_method = method.first().is_some_and(|flags| flags & 0x40 != 0);
        let (stack, arguments, additional_locals, code) = match method {
            [flags, frame, code @ ..] if flags & !0x4f == 0 => {
                (flags & 15, frame >> 4, frame & 15, code)
            }
            [0x80 | 0xc0, stack, arguments, locals, code @ ..] => {
                (*stack, *arguments, *locals, code)
            }
            _ => return Err(Error::Encoding),
        };
        let locals = usize::from(
            arguments
                .checked_add(additional_locals)
                .ok_or(Error::Encoding)?,
        );
        let arguments = usize::from(arguments);
        let described_constructor =
            matches!(&entry, Entry::Method(sig) if sig.invocation == Invocation::Constructor);
        let can_create_applet = matches!(entry, Entry::Install | Entry::Method(_));
        let internal_call = |hi, lo, invocation| {
            let offset = usize::from(u16::from_be_bytes([hi, lo]));
            let method = internal_methods
                .binary_search_by_key(&offset, |s| s.0)
                .map_err(|_| Error::Encoding)?;
            let signature = &internal_methods[method].1;
            if matches!(
                signature.invocation,
                Invocation::HelperConstructor(_) | Invocation::HelperPrivate(_)
            ) && invocation == Invocation::Private
            {
                return Ok(Op::InvokeInternal(method, signature.clone()));
            }
            if signature.invocation == Invocation::Constructor && invocation == Invocation::Private
            {
                if !can_create_applet && !described_constructor {
                    return Err(Error::Encoding);
                }
                return Ok(Op::InvokeConstructor {
                    method,
                    signature: signature.clone(),
                    delegating: described_constructor,
                });
            }
            if signature.invocation != invocation {
                return Err(Error::Encoding);
            }
            Ok(Op::InvokeInternal(method, signature.clone()))
        };
        // The referenced class determines the receiver type at the call site;
        // the method body can be inherited from an ancestor.
        let helper_call = |owner, lookup_class, token, dynamic: bool| {
            let pin_class = u16::from_be_bytes([framework, 9]);
            let native = interfaces.platform_token(lookup_class, token);
            if matches!(native, Some(1..=8))
                && interfaces.is_subclass(lookup_class, pin_class)
                && !interfaces
                    .helper_virtuals
                    .contains_key(&(lookup_class, token))
            {
                let method = PinMethod::resolve(native.ok_or(Error::Encoding)?, false)?;
                let receiver = if matches!(native, Some(3 | 7)) {
                    let caller = declaring_class
                        .filter(|c| interfaces.owner_pin_slots.contains_key(c))
                        .ok_or(Error::Encoding)?;
                    if !interfaces.is_subclass(owner, caller) {
                        return Err(Error::Encoding);
                    }
                    MethodType::Helper(owner)
                } else {
                    imports.reference_type(owner, class_offset)?
                };
                return Ok(if dynamic {
                    Op::Pin(method, receiver)
                } else {
                    Op::PinSuper(method, receiver)
                });
            }
            if matches!(native, Some(1 | 2))
                && matches!(
                    interfaces.exception_class(lookup_class),
                    Some(class) if class.method_type().exception_ancestors().any(|ty| matches!(ty, MethodType::CardException | MethodType::CardRuntimeException))
                )
                && !interfaces
                    .helper_virtuals
                    .contains_key(&(lookup_class, token))
            {
                return Ok(Op::FrameworkReason {
                    owner: imports.reference_type(owner, class_offset)?,
                    write: native == Some(2),
                    virtual_call: dynamic,
                });
            }
            if let Some(package) = imports.framework_service {
                let base = u16::from_be_bytes([package, 3]);
                let platform_body = interfaces
                    .helper_virtuals
                    .get(&(lookup_class, token))
                    .is_none_or(|&index| index >= internal_methods.len());
                if platform_body
                    && interfaces.is_subclass(lookup_class, base + 1)
                    && matches!(native, Some(2 | 19))
                {
                    let method = if native == Some(2) {
                        rmi::Method::Process
                    } else {
                        rmi::Method::SetInstruction
                    };
                    return Ok(Op::Rmi(owner, method, native.filter(|_| dynamic)));
                }
                if interfaces.is_subclass(lookup_class, base)
                    && matches!(native, Some(1..=18))
                    && !interfaces
                        .helper_virtuals
                        .contains_key(&(lookup_class, token))
                {
                    return Ok(Op::BasicService(
                        owner,
                        basic_service::Method::resolve(native.ok_or(Error::Encoding)?)?,
                        native.filter(|_| dynamic),
                    ));
                }
            }
            if !interfaces
                .helper_virtuals
                .contains_key(&(lookup_class, token))
            {
                if let Some((base_id, defining_token, class, method)) =
                    interfaces.library_virtual(lookup_class, token)
                {
                    let receiver = if class.protected_virtuals.contains(&defining_token) {
                        let caller = declaring_class
                            .filter(|&c| interfaces.is_subclass(c, base_id))
                            .ok_or(Error::Encoding)?;
                        if interfaces.is_subclass(owner, caller) {
                            owner
                        } else if interfaces.is_subclass(caller, owner) {
                            caller
                        } else {
                            return Err(Error::Encoding);
                        }
                    } else {
                        owner
                    };
                    let mut signature = method.signature.clone();
                    let mut args = signature.arguments.to_vec();
                    args[0] = MethodType::Helper(receiver);
                    signature.arguments = args.into();
                    return Ok(Op::InvokeLibraryVirtual(
                        method.clone(),
                        signature,
                        dynamic.then_some((lookup_class, token)),
                    ));
                }
            }
            let method = *interfaces
                .helper_virtuals
                .get(&(lookup_class, token))
                .ok_or(Error::Encoding)?;
            let mut signature = internal_methods
                .get(method)
                .ok_or(Error::Encoding)?
                .1
                .clone();
            let mut arguments = signature.arguments.to_vec();
            *arguments.first_mut().ok_or(Error::Encoding)? = MethodType::Helper(owner);
            signature.arguments = arguments.into();
            Ok(if dynamic {
                Op::InvokeHelperVirtual(token, signature)
            } else {
                Op::InvokeInternal(method, signature)
            })
        };
        let result_type = match &entry {
            Entry::Select => Some(MethodType::Short),
            Entry::Method(sig) => sig.result,
            _ => None,
        };
        let valid = match entry {
            Entry::Method(ref sig) => arguments == words(&sig.arguments),
            Entry::Select | Entry::Deselect => arguments == 1,
            Entry::Install => arguments == 3,
            Entry::Process => arguments == 2,
            Entry::Constructor => arguments >= 1,
        };
        if abstract_method
            && !matches!(&entry, Entry::Method(sig)
            if matches!(sig.invocation, Invocation::HelperVirtual(class, _) if interfaces.abstract_helpers.contains(&class))
                || matches!(sig.invocation, Invocation::Virtual(_)) && !imports.applet_ancestors.is_empty())
        {
            return Err(Error::Encoding);
        }
        // JCVM 3.0.5 §2.2.4.4 limits the bytecodes array of each method.
        if code.len() > MAX_METHOD_BYTES {
            return Err(Error::Encoding);
        }
        if !valid || code.is_empty() != abstract_method {
            return Err(Error::Unsupported);
        }
        let mut pc = 0;
        let mut offsets = BTreeMap::new();
        let mut ops = Vec::new();
        let mut switches = Vec::new();
        while pc < code.len() {
            let start = pc;
            offsets.insert(start, ops.len());
            let mut byte = || {
                let b = *code.get(pc).ok_or(Error::Encoding)?;
                pc += 1;
                Ok(b)
            };
            let opcode = byte()?;
            let op = match opcode {
                1 => Op::Null,
                2..=8 => Op::Push(i16::from(opcode) - 3),
                0x10 => Op::Push(byte()? as i8 as i16),
                0x11 => Op::Push(i16::from_be_bytes([byte()?, byte()?])),
                9..=15
                | 0x12..=0x14
                | 0x17
                | 0x20..=0x23
                | 0x2a
                | 0x33..=0x36
                | 0x42
                | 0x44
                | 0x46
                | 0x48
                | 0x4a
                | 0x4c
                | 0x4e
                | 0x50
                | 0x52
                | 0x54
                | 0x56
                | 0x58
                | 0x5a
                | 0x5c..=0x5f
                | 0x97
                    if imports.scalar_int =>
                {
                    Op::Integer(IntegerOp::decode(opcode, byte, locals)?)
                }
                0x15 | 0x16 => Op::Load(byte()?.into(), opcode == 0x15),
                0x18..=0x1b => Op::Load((opcode - 0x18).into(), true),
                0x1c..=0x1f => Op::Load((opcode - 0x1c).into(), false),
                0x28 | 0x29 => Op::Store(byte()?.into(), opcode == 0x28),
                0x2b..=0x2e => Op::Store((opcode - 0x2b).into(), true),
                0x2f..=0x32 => Op::Store((opcode - 0x2f).into(), false),
                0x7b..=0x82 => {
                    let cp = usize::from(u16::from_be_bytes([byte()?, byte()?]));
                    let entry = *pool.get(cp).ok_or(Error::Encoding)?;
                    if let [5, pkg @ 0x80..=0xff, class, token] = entry {
                        let owner = u16::from_be_bytes([pkg, class]);
                        if interfaces.class_imports.get(&owner).is_some_and(|class| {
                            (opcode >= 0x7f && class.final_static_fields.contains(&token))
                                || (class.protected_static_fields.contains(&token)
                                    && !declaring_class.is_some_and(|caller| {
                                        interfaces.is_subclass(caller, owner)
                                    }))
                        }) {
                            return Err(Error::Encoding);
                        }
                        let field = imports
                            .library_dependencies
                            .map_or(&interfaces.field_imports, |dependencies| {
                                &dependencies.fields
                            })
                            .get(&(owner, token))
                            .ok_or(Error::Encoding)?;
                        let ty = field.ty;
                        let write = opcode >= 0x7f;
                        match (opcode, ty) {
                            (0x7b, ty) if ty.reference() => (),
                            (0x7f, ty) if ty.ordinary_object() || ty.array_kind().is_some() => {}
                            (0x7f, ty) if ty.reference() => return Err(Error::Unsupported),
                            (0x7c | 0x80, FieldType::Byte | FieldType::Boolean)
                            | (0x7d | 0x81, FieldType::Short) => (),
                            (0x7e | 0x82, FieldType::Int) if imports.scalar_int => (),
                            _ => return Err(Error::Encoding),
                        }
                        Op::LibraryField {
                            field: field.clone(),
                            write,
                        }
                    } else {
                        let [5, 0, hi, lo] = entry else {
                            return Err(Error::Encoding);
                        };
                        let offset = usize::from(u16::from_be_bytes([hi, lo]));
                        let index = static_fields
                            .binary_search_by_key(&offset, |(at, _)| *at)
                            .map_err(|_| Error::Encoding)?;
                        let ty = static_fields[index].1;
                        let write = opcode >= 0x7f;
                        if matches!(opcode, 0x7e | 0x82) {
                            if !imports.scalar_int || ty != FieldType::Int {
                                return Err(Error::Encoding);
                            }
                            // Full-width fields keep their low words after the ordinary slots.
                            let low = static_fields.len()
                                + static_fields[..index]
                                    .iter()
                                    .filter(|f| f.1 == FieldType::Int)
                                    .count();
                            Op::StaticInt {
                                high: index,
                                low,
                                write,
                            }
                        } else {
                            let byte = matches!(opcode, 0x7c | 0x80);
                            if ty == FieldType::Int
                                || ty.reference() != matches!(opcode, 0x7b | 0x7f)
                                || ty.byte() != byte
                            {
                                return Err(Error::Encoding);
                            }
                            Op::StaticField { index, ty, write }
                        }
                    }
                }
                0x83..=0x8a | 0xa9..=0xb8 => {
                    let implicit = matches!(opcode, 0xad..=0xb0 | 0xb5..=0xb8);
                    if implicit
                        && (entry == Entry::Install
                            || matches!(&entry, Entry::Method(sig) if sig.invocation == Invocation::Static))
                    {
                        return Err(Error::Encoding);
                    }
                    let idx = if matches!(opcode, 0xa9..=0xac | 0xb1..=0xb4) {
                        usize::from(u16::from_be_bytes([byte()?, byte()?]))
                    } else {
                        usize::from(byte()?)
                    };
                    let [2, hi, lo, field] = *pool.get(idx).ok_or(Error::Encoding)? else {
                        return Err(Error::Encoding);
                    };
                    if hi >= 0x80
                        && !interfaces
                            .class_imports
                            .contains_key(&u16::from_be_bytes([hi, lo]))
                    {
                        return Err(Error::Unsupported);
                    }
                    let reference = matches!(opcode, 0x83 | 0x87 | 0xa9 | 0xad | 0xb1 | 0xb5);
                    let int = matches!(opcode, 0x86 | 0x8a | 0xac | 0xb0 | 0xb4 | 0xb8);
                    let byte = matches!(opcode, 0x84 | 0x88 | 0xaa | 0xae | 0xb2 | 0xb6);
                    if int && (!imports.scalar_int || field_types.is_none()) {
                        return Err(Error::Unsupported);
                    }
                    let class = u16::from_be_bytes([hi, lo]);
                    let slot = usize::from(field);
                    let (owner, field_types, index) =
                        if let Some(range) = interfaces.applet_field_ranges.get(&class) {
                            if slot >= range.len() {
                                return Err(Error::Encoding);
                            }
                            (MethodType::This, field_types, range.start + slot)
                        } else if class == class_offset {
                            if field >= field_count {
                                return Err(Error::Encoding);
                            }
                            (MethodType::This, field_types, slot)
                        } else {
                            let types = helper_fields.get(&class).ok_or(Error::Encoding)?;
                            // CAP field tokens address only fields declared in the named class.
                            let index = interfaces
                                .helper_field_ranges
                                .get(&class)
                                .and_then(|range| range.clone().nth(slot))
                                .ok_or(Error::Encoding)?;
                            (MethodType::Helper(class), Some(types.as_slice()), index)
                        };
                    let ty = if let Some(types) = field_types {
                        let declared = *types.get(index).ok_or(Error::Encoding)?;
                        if declared == FieldType::IntLow
                            || (declared == FieldType::Int) != int
                            || declared.byte() != byte
                            || declared.reference() != reference
                        {
                            return Err(Error::Encoding);
                        }
                        declared
                    } else if reference {
                        return Err(Error::Unsupported);
                    } else if byte {
                        FieldType::Byte
                    } else {
                        FieldType::Short
                    };
                    // Across packages a protected field is accessible only from a
                    // subclass, on a receiver of that subclass or a descendant.
                    // Keep the slot from the declaring class layout.
                    let write = matches!(opcode, 0x87..=0x8a | 0xb1..=0xb8);
                    if write
                        && interfaces
                            .class_imports
                            .get(&class)
                            .is_some_and(|base| base.final_fields.contains(&field))
                    {
                        return Err(Error::Encoding);
                    }
                    let owner = if interfaces
                        .class_imports
                        .get(&class)
                        .is_some_and(|base| base.protected_fields.contains(&field))
                    {
                        let caller = declaring_class
                            .filter(|&id| interfaces.is_subclass(id, class))
                            .ok_or(Error::Encoding)?;
                        MethodType::Helper(caller)
                    } else {
                        owner
                    };
                    Op::Field {
                        declared_here: declaring_class.is_none_or(|owner| owner == class),
                        owner,
                        index,
                        implicit,
                        write,
                        ty,
                    }
                }
                0x93 => Op::Throw,
                0x94 | 0x95 => {
                    let atype = byte()?;
                    let index = u16::from_be_bytes([byte()?, byte()?]);
                    let (target, applet_class) = match atype {
                        0 | 14 => {
                            let [1, hi, lo, 0] =
                                *pool.get(usize::from(index)).ok_or(Error::Encoding)?
                            else {
                                return Err(Error::Encoding);
                            };
                            reference(method.len() - code.len() + start + 2, 2)?;
                            let class = u16::from_be_bytes([hi, lo]);
                            let ty = imports.reference_type(class, class_offset)?;
                            if atype == 0 {
                                (ty, (ty == MethodType::This).then_some(class))
                            } else if ty == MethodType::Object {
                                (MethodType::ObjectArray, None)
                            } else {
                                (MethodType::TypedArray(class), None)
                            }
                        }
                        10..=13 if index != 0 => return Err(Error::Encoding),
                        10 => (MethodType::BooleanArray, None),
                        11 => (MethodType::Buffer, None),
                        12 => (MethodType::ShortArray, None),
                        13 if imports.scalar_int => (MethodType::IntArray, None),
                        13 => return Err(Error::Unsupported),
                        _ => return Err(Error::Encoding),
                    };
                    Op::TypeCheck {
                        applet_class,
                        target,
                        cast: opcode == 0x94,
                    }
                }
                0x90 => Op::NewArray {
                    transient: false,
                    kind: match byte()? {
                        10 => ArrayKind::Boolean,
                        11 => ArrayKind::Byte,
                        12 => ArrayKind::Short,
                        13 if imports.scalar_int => ArrayKind::Int,
                        _ => return Err(Error::Unsupported),
                    },
                },
                0x91 => {
                    let index = usize::from(u16::from_be_bytes([byte()?, byte()?]));
                    let [1, hi, lo, 0] = *pool.get(index).ok_or(Error::Encoding)? else {
                        return Err(Error::Encoding);
                    };
                    let class = u16::from_be_bytes([hi, lo]);
                    if imports.reference_type(class, class_offset)? == MethodType::Object {
                        Op::NewArray {
                            transient: false,
                            kind: ArrayKind::Reference,
                        }
                    } else if interfaces.array_components.contains_key(&class) {
                        Op::NewReferenceArray(class)
                    } else {
                        return Err(Error::Encoding);
                    }
                }
                0x24 | 0x26 | 0x37 | 0x39 => Op::ArrayWord {
                    kind: if matches!(opcode, 0x24 | 0x37) {
                        ArrayKind::Reference
                    } else {
                        ArrayKind::Short
                    },
                    write: opcode >= 0x37,
                },
                0x27 | 0x3a if imports.scalar_int => Op::ArrayWord {
                    kind: ArrayKind::Int,
                    write: opcode == 0x3a,
                },
                0x92 => Op::ArrayLength,
                0x25 => Op::ByteLoad,
                0x38 => Op::ByteStore,
                0x41 => Op::Binary(ShortOp::Add),
                0x43 => Op::Binary(ShortOp::Sub),
                0x45 => Op::Binary(ShortOp::Mul),
                0x47 => Op::Binary(ShortOp::Div),
                0x49 => Op::Binary(ShortOp::Rem),
                0x4d => Op::Binary(ShortOp::Shl),
                0x4f => Op::Binary(ShortOp::Shr),
                0x51 => Op::Binary(ShortOp::Ushr),
                0x53 => Op::Binary(ShortOp::And),
                0x55 => Op::Binary(ShortOp::Or),
                0x57 => Op::Binary(ShortOp::Xor),
                0x4b => Op::Negate,
                0x59 | 0x96 => {
                    let index = usize::from(byte()?);
                    let amount = if opcode == 0x59 {
                        i16::from(byte()? as i8)
                    } else {
                        i16::from_be_bytes([byte()?, byte()?])
                    };
                    Op::Increment(index, amount)
                }
                0x5b => Op::Narrow,
                0x60..=0x70 | 0x98..=0xa8 => {
                    let (opcode, delta) = if opcode >= 0x98 {
                        (opcode - 0x38, i16::from_be_bytes([byte()?, byte()?]))
                    } else {
                        (opcode, i16::from(byte()? as i8))
                    };
                    let target = start
                        .checked_add_signed(isize::from(delta))
                        .ok_or(Error::Encoding)?;
                    if opcode == 0x70 {
                        Op::Jump(target)
                    } else {
                        Op::Test(opcode, target)
                    }
                }
                0x71 => {
                    let offset = i16::from_be_bytes([byte()?, byte()?]);
                    Op::Jsr(
                        start
                            .checked_add_signed(isize::from(offset))
                            .ok_or(Error::Encoding)?,
                    )
                }
                0x72 => Op::Ret(usize::from(byte()?)),
                0x73..=0x76 if matches!(opcode, 0x73 | 0x75) || imports.scalar_int => {
                    let int_key = matches!(opcode, 0x74 | 0x76);
                    let mut word = || -> Result<i16> { Ok(i16::from_be_bytes([byte()?, byte()?])) };
                    let target = |delta: i16| {
                        start
                            .checked_add_signed(isize::from(delta))
                            .ok_or(Error::Encoding)
                    };
                    fn key(int_key: bool, word: &mut impl FnMut() -> Result<i16>) -> Result<i32> {
                        let first = i32::from(word()?);
                        Ok(if int_key {
                            (first << 16) | i32::from(word()? as u16)
                        } else {
                            first
                        })
                    }
                    let default = target(word()?)?;
                    let mut targets = Vec::new();
                    let keys = if matches!(opcode, 0x73 | 0x74) {
                        let low = key(int_key, &mut word)?;
                        let high = key(int_key, &mut word)?;
                        if high < low {
                            return Err(Error::Encoding);
                        }
                        for _ in low..=high {
                            targets.push(target(word()?)?);
                        }
                        SwitchKeys::Dense { low }
                    } else {
                        let count = word()? as u16;
                        let mut keys = Vec::new();
                        for _ in 0..count {
                            let key = key(int_key, &mut word)?;
                            if keys.last().is_some_and(|&last| key <= last) {
                                return Err(Error::Encoding);
                            }
                            keys.push(key);
                            targets.push(target(word()?)?);
                        }
                        SwitchKeys::Sparse(keys)
                    };
                    switches.push(Switch {
                        default,
                        targets,
                        keys,
                        int_key,
                    });
                    Op::Switch(switches.len() - 1)
                }
                0x00 => Op::Stack(StackOp::Nop),
                0x3b | 0x3c => Op::Stack(StackOp::Pop(usize::from(opcode - 0x3a))),
                0x3d | 0x3e => Op::Stack(StackOp::Dup {
                    count: usize::from(opcode - 0x3c),
                    depth: 0,
                }),
                0x3f => {
                    let operand = byte()?;
                    let count = usize::from(operand >> 4);
                    let depth = usize::from(operand & 15);
                    // §7.5.18 sets these encoding limits by VM capability.
                    // Reachable groups are checked separately against the stack.
                    if !(1..=4).contains(&count)
                        || (depth != 0 && !(count..=count + 4).contains(&depth))
                    {
                        return Err(Error::Encoding);
                    }
                    Op::Stack(StackOp::Dup { count, depth })
                }
                0x40 => {
                    let operand = byte()?;
                    let top_words = usize::from(operand >> 4);
                    let below_words = usize::from(operand & 15);
                    // The VM supports int even when this package needs only 16-bit values.
                    if !(1..=2).contains(&top_words) || !(1..=2).contains(&below_words) {
                        return Err(Error::Encoding);
                    }
                    Op::Stack(StackOp::Swap {
                        top_words,
                        below_words,
                    })
                }
                0x8f => {
                    let idx = u16::from_be_bytes([byte()?, byte()?]) as usize;
                    let [hi, lo] = class_offset.to_be_bytes();
                    match *pool.get(idx).ok_or(Error::Encoding)? {
                        [1, p, c, 0]
                            if imports.library_dependencies.is_some_and(|d| {
                                d.allocations.contains_key(&u16::from_be_bytes([p, c]))
                            }) =>
                        {
                            let class = u16::from_be_bytes([p, c]);
                            let slots = imports
                                .library_dependencies
                                .and_then(|d| d.allocations.get(&class))
                                .ok_or(Error::Encoding)?;
                            Op::NewHelper {
                                class,
                                slots: *slots,
                            }
                        }
                        [1, p, 0, 0] if Some(p) == imports.java_lang => Op::NewObject,
                        [1, p, 9, 0] if p == framework => Op::NewPin,
                        [1, p, 16, 0] if Some(p) == imports.security => Op::NewHelper {
                            class: u16::from_be_bytes([p, 16]),
                            slots: 0,
                        },
                        [1, hi, lo, 0]
                            if !imports
                                .applet_ancestors
                                .contains(&u16::from_be_bytes([hi, lo]))
                                && helper_fields.contains_key(&u16::from_be_bytes([hi, lo])) =>
                        {
                            let class = u16::from_be_bytes([hi, lo]);
                            if interfaces.abstract_helpers.contains(&class)
                                || (Some(hi) == interfaces.security_package && lo == 15)
                                || interfaces.owns_private_bytes(Some(class))
                            {
                                return Err(Error::Encoding);
                            }
                            Op::NewHelper {
                                class,
                                slots: helper_fields[&class].len(),
                            }
                        }
                        entry_ref if can_create_applet && entry_ref == [1, hi, lo, 0] => Op::New,
                        _ => return Err(Error::Unsupported),
                    }
                }
                0x8c => {
                    let idx = usize::from(u16::from_be_bytes([byte()?, byte()?]));
                    match *pool.get(idx).ok_or(Error::Encoding)? {
                        [4, hi, lo, token] if imports.library_dependencies.is_some() => {
                            let declaring = u16::from_be_bytes([hi, lo]);
                            let (parent, local_index, sig) = imports
                                .library_dependencies
                                .and_then(|d| d.supers.get(&(declaring, token)))
                                .ok_or(Error::Encoding)?;
                            if interfaces.helper_parent(declaring) != Some(*parent) {
                                return Err(Error::Encoding);
                            }
                            if let Some(index) = local_index {
                                Op::InvokeInternal(*index, sig.clone())
                            } else {
                                Op::InvokeDependencySuper(*parent, token, sig.clone())
                            }
                        }
                        [6, p, c, token]
                            if imports.library_dependencies.is_some_and(|d| {
                                d.constructors
                                    .contains_key(&(u16::from_be_bytes([p, c]), token))
                            }) =>
                        {
                            let owner = u16::from_be_bytes([p, c]);
                            let sig = imports
                                .library_dependencies
                                .and_then(|d| d.constructors.get(&(owner, token)))
                                .ok_or(Error::Encoding)?;
                            let protected = imports.library_dependencies.is_some_and(|d| {
                                d.protected_constructors.contains(&(owner, token))
                            });
                            Op::ConstructDependency(owner, token, sig.clone(), protected)
                        }
                        [6, p, c, token]
                            if interfaces
                                .class_imports
                                .get(&u16::from_be_bytes([p, c]))
                                .is_some_and(|class| class.constructors.contains_key(&token)) =>
                        {
                            let owner = u16::from_be_bytes([p, c]);
                            let class = &interfaces.class_imports[&owner];
                            let protected = class.protected_constructors.contains(&token);
                            if protected
                                && !declaring_class.is_some_and(|caller| {
                                    interfaces.helper_parents.get(&caller) == Some(&owner)
                                })
                            {
                                return Err(Error::Encoding);
                            }
                            Op::ConstructLibrary {
                                owner,
                                method: class.constructors[&token].clone(),
                                protected,
                            }
                        }
                        [6, p, 3, 0] if Some(p) == imports.globalplatform => {
                            Op::ConstructEmptyHelper(u16::from_be_bytes([p, 3]))
                        }
                        [6, p, 0, 0] if Some(p) == imports.java_lang => Op::ConstructObject,
                        [6, p, token @ 1..=11, 0] if Some(p) == imports.java_lang => {
                            Op::ConstructEmptyHelper(u16::from_be_bytes([p, token]))
                        }
                        [6, p, 0, 0]
                            if Some(u16::from_be_bytes([p, 0]))
                                == interfaces.io_exception_class =>
                        {
                            Op::ConstructEmptyHelper(u16::from_be_bytes([p, 0]))
                        }
                        [6, p, 1, 0] if Some(p) == imports.java_rmi => {
                            Op::ConstructEmptyHelper(u16::from_be_bytes([p, 1]))
                        }
                        [6, p, class @ (4 | 5), 0] if Some(p) == imports.framework_service => {
                            Op::Rmi(
                                u16::from_be_bytes([p, class]),
                                if class == 4 {
                                    rmi::Method::ConstructService
                                } else {
                                    rmi::Method::ConstructRemote
                                },
                                None,
                            )
                        }
                        [6, p, 3, 0] if Some(p) == imports.framework_service => Op::BasicService(
                            u16::from_be_bytes([p, 3]),
                            basic_service::Method::Construct,
                            None,
                        ),
                        [6, p, 6, 0] if Some(p) == imports.framework_service => Op::Dispatcher(
                            u16::from_be_bytes([p, 6]),
                            dispatcher::Method::Construct,
                        ),
                        [6, p, 1, 0] if Some(p) == imports.suci_package => {
                            Op::ConstructReasonException(u16::from_be_bytes([p, 1]))
                        }
                        [6, p, 3, 0] if Some(p) == imports.geo_package => {
                            Op::ConstructReasonException(u16::from_be_bytes([p, 3]))
                        }
                        [6, p, 4, 0] if Some(p) == imports.geo_package => {
                            Op::ConstructEmptyHelper(u16::from_be_bytes([p, 4]))
                        }
                        [6, p, 2, 0]
                            if Some(p) == imports.sim_access || Some(p) == imports.uicc_access =>
                        {
                            Op::ConstructReasonException(u16::from_be_bytes([p, 2]))
                        }
                        [6, p, 7, 1] if Some(p) == imports.sim_toolkit => {
                            Op::ConstructReasonException(u16::from_be_bytes([p, 7]))
                        }
                        [6, p, class, 0]
                            if (Some(p) == imports.uicc_admin && class == 1)
                                || (Some(p) == imports.uicc_system && class == 4)
                                || (Some(p) == imports.suspend_resume && class == 2)
                                || (Some(p) == imports.time && class == 0) =>
                        {
                            Op::ConstructReasonException(u16::from_be_bytes([p, class]))
                        }
                        [6, p, 13, 0] if Some(p) == imports.toolkit => {
                            Op::ConstructReasonException(u16::from_be_bytes([p, 13]))
                        }
                        [6, p, 7, 0] if Some(p) == imports.framework_service => {
                            Op::ConstructReasonException(u16::from_be_bytes([p, 7]))
                        }
                        [6, p, token @ (0 | 2), 0] if Some(p) == imports.math => {
                            Op::ConstructEmptyHelper(u16::from_be_bytes([p, token]))
                        }
                        [6, p, token @ (0 | 1), 0] if Some(p) == imports.tlv => {
                            Op::ConstructEmptyHelper(u16::from_be_bytes([p, token]))
                        }
                        [6, p, c, 0]
                            if (Some(p) == imports.string && c == 0)
                                || (Some(p) == imports.array_logic && c == 1)
                                || (Some(p) == imports.tlv && c == 6) =>
                        {
                            Op::ConstructReasonException(u16::from_be_bytes([p, c]))
                        }
                        [6, p, token @ (2 | 4), 0] if Some(p) == imports.tlv => Op::TlvObject(
                            u16::from_be_bytes([p, token]),
                            ber_tag::primitive::Method::Construct,
                            None,
                        ),
                        [6, p, token @ (3 | 5), 0] if Some(p) == imports.tlv => {
                            Op::ConstructEmptyHelper(u16::from_be_bytes([p, token]))
                        }
                        [6, p, 1, 0] if Some(p) == imports.math => {
                            Op::BigNumber(u16::from_be_bytes([p, 1]), big_number::Method::Construct)
                        }
                        [6, p, 15, 0] if p == framework => {
                            Op::ConstructEmptyHelper(u16::from_be_bytes([p, 15]))
                        }
                        [6, p, token @ (4 | 5 | 7 | 11 | 12 | 13 | 14), 0]
                        | [6, p, token @ 15, 1]
                            if p == framework =>
                        {
                            Op::ConstructReasonException(u16::from_be_bytes([p, token]))
                        }
                        [6, p, 6, 0] if p == framework => {
                            Op::ConstructAid(u16::from_be_bytes([p, 6]))
                        }
                        [6, p, 9, 0] if p == framework => Op::ConstructPin,
                        [6, p, t @ (11 | 14 | 15 | 21 | 22), 1] | [6, p, t @ 26, 0]
                            if Some(p) == imports.security =>
                        {
                            Op::ConstructEmptyHelper(u16::from_be_bytes([p, t]))
                        }
                        [6, p, t @ 1, 1] | [6, p, t @ 3, 0] if Some(p) == imports.crypto => {
                            Op::ConstructEmptyHelper(u16::from_be_bytes([p, t]))
                        }
                        [6, p, 12, 0] if Some(p) == imports.security => {
                            Op::ConstructReasonException(u16::from_be_bytes([p, 12]))
                        }
                        [6, p, 16, token @ 0..=1] if Some(p) == imports.security => {
                            Op::UnavailableKeyPairConstructor {
                                class: u16::from_be_bytes([p, 16]),
                                from_keys: token == 1,
                            }
                        }
                        [6, 0, hi, lo]
                            if entry == Entry::Install
                                && constructor_offset.is_some_and(|offset| {
                                    offset == usize::from(u16::from_be_bytes([hi, lo]))
                                }) =>
                        {
                            Op::Construct
                        }
                        [6, 0, hi, lo] => internal_call(hi, lo, Invocation::Private)?,
                        [6, package, 3, 0]
                            if package == framework
                                && (entry == Entry::Constructor || described_constructor) =>
                        {
                            Op::Call([3, 0])
                        }
                        [4, hi, lo, token]
                            if !imports.applet_ancestors.is_empty()
                                && imports.reference_type(
                                    u16::from_be_bytes([hi, lo]),
                                    class_offset,
                                )? == MethodType::This =>
                        {
                            let owner = u16::from_be_bytes([hi, lo]);
                            let parent = interfaces
                                .applet_family
                                .windows(2)
                                .find(|pair| pair[1] == owner)
                                .map(|pair| pair[0]);
                            let native = parent.map_or(Some(token), |id| {
                                interfaces.applet_native_token(id, token)
                            });
                            match interfaces.applet_supers.get(&(owner, token)) {
                                Some(Some(index)) => Op::InvokeInternal(
                                    *index,
                                    internal_methods
                                        .get(*index)
                                        .ok_or(Error::Encoding)?
                                        .1
                                        .clone(),
                                ),
                                Some(None) => Op::VirtualApplet {
                                    token: native.ok_or(Error::Encoding)?,
                                    local: true,
                                },
                                None if native == Some(0) => Op::Equals {
                                    owner: MethodType::This,
                                    dispatch: EqualsDispatch::Super,
                                },
                                None if native == Some(5) => Op::AppletShareable {
                                    receiver: MethodType::This,
                                    virtual_call: false,
                                },
                                None if matches!(native, Some(4 | 6)) => {
                                    Op::Call([3, native.ok_or(Error::Encoding)?])
                                }
                                None => return Err(Error::Unsupported),
                            }
                        }
                        // A super_method_ref names the calling class.
                        [4, hi, lo, token]
                            if hi < 0x80
                                && interfaces
                                    .helper_parents
                                    .contains_key(&u16::from_be_bytes([hi, lo])) =>
                        {
                            let owner = u16::from_be_bytes([hi, lo]);
                            let parent = interfaces.helper_parents[&owner];
                            if interfaces.equals_slot(parent) == Some(token)
                                && !interfaces.helper_virtuals.contains_key(&(parent, token))
                                && interfaces.library_virtual(parent, token).is_none()
                            {
                                Op::Equals {
                                    owner: MethodType::Helper(owner),
                                    dispatch: EqualsDispatch::Super,
                                }
                            } else {
                                helper_call(owner, parent, token, false)?
                            }
                        }
                        [4, hi, lo, 0] if hi < 0x80 => {
                            let owner = imports
                                .reference_type(u16::from_be_bytes([hi, lo]), class_offset)?;
                            Op::Equals {
                                owner,
                                dispatch: EqualsDispatch::Super,
                            }
                        }
                        [4, hi, lo, 5] if u16::from_be_bytes([hi, lo]) == class_offset => {
                            Op::AppletShareable {
                                receiver: MethodType::This,
                                virtual_call: false,
                            }
                        }
                        [4, hi, lo, token @ (4 | 6)]
                            if u16::from_be_bytes([hi, lo]) == class_offset =>
                        {
                            Op::Call([3, token])
                        }
                        _ => return Err(Error::Unsupported),
                    }
                }
                0x8e => {
                    let nargs = byte()?;
                    let index = usize::from(u16::from_be_bytes([byte()?, byte()?]));
                    let token = byte()?;
                    reference(method.len() - code.len() + start + 2, 2)?;
                    match *pool.get(index).ok_or(Error::Encoding)? {
                        [1, hi, lo, 0]
                            if hi < 0x80
                                || (Some(hi) == imports.globalplatform
                                    && !matches!(lo, 2..=4)
                                    && lo <= 11)
                                || (Some(hi) == imports.security
                                    && matches!(lo, 1..=3 | 5..=9 | 17..=19 | 24 | 25 | 27..=29))
                                || (Some(hi) == imports.crypto && lo == 0)
                                || (Some(hi) == imports.suci_package && lo == 0)
                                || (Some(hi) == imports.geo_package && lo == 1)
                                || (Some(hi) == imports.framework_service && lo <= 2)
                                || interfaces.applet_event
                                    == Some(u16::from_be_bytes([hi, lo]))
                                || interfaces
                                    .imported
                                    .contains_key(&u16::from_be_bytes([hi, lo])) =>
                        {
                            let iface = u16::from_be_bytes([hi, lo]);
                            let sig = interfaces
                                .methods
                                .get(&(iface, token))
                                .ok_or(Error::Encoding)?;
                            if usize::from(nargs) != words(&sig.arguments) {
                                return Err(Error::Encoding);
                            }
                            Op::InvokeInterface(iface, token, sig.clone())
                        }
                        [1, p, 2, 0] if Some(p) == imports.globalplatform => {
                            let method = gp_secure::Method::resolve(token)?;
                            if usize::from(nargs) != 1 + method.args().len() {
                                return Err(Error::Encoding);
                            }
                            Op::GpSecure(method, u16::from_be_bytes([p, 2]))
                        }
                        [1, p, 4, 0] if Some(p) == imports.globalplatform => {
                            let method = gp_registry::Method::resolve(token)?;
                            if usize::from(nargs) != 1 + method.args().len() {
                                return Err(Error::Encoding);
                            }
                            Op::GpRegistry(u16::from_be_bytes([p, 4]), method)
                        }
                        [1, p, class @ (0 | 2), 0] if Some(p) == imports.geo_package => {
                            let call = geo::Call::interface(p, class, token)?;
                            if call.result() == Some(MethodType::Int) && !imports.scalar_int {
                                return Err(Error::Unsupported);
                            }
                            if usize::from(nargs) != call.arity() + 1 {
                                return Err(Error::Encoding);
                            }
                            Op::Geo(call)
                        }
                        [1, p, 0, 0]
                            if Some(p) == imports.uicc_access
                                || Some(p) == imports.sim_access
                                || Some(p) == imports.uicc_admin =>
                        {
                            let method = if Some(p) == imports.sim_access {
                                file_view::Method::sim_interface(token)?
                            } else {
                                match (Some(p) == imports.uicc_admin, token) {
                                    (true, 12) => file_view::Method::Delete,
                                    (true, 13) => file_view::Method::Create,
                                    (true, 14) => file_view::Method::Resize,
                                    _ => file_view::Method::interface(token)?,
                                }
                            };
                            if usize::from(nargs) != 1 + method.args().len() {
                                return Err(Error::Encoding);
                            }
                            Op::FileView(u16::from_be_bytes([p, 0]), method)
                        }
                        [1, p, 9, 0] if Some(p) == imports.toolkit => {
                            let method = registry::Method::interface(token)?;
                            if usize::from(nargs) != 1 + method.args().len() {
                                return Err(Error::Encoding);
                            }
                            Op::Registry(u16::from_be_bytes([p, 9]), method)
                        }
                        [1, p, class, 0]
                            if (Some(p) == imports.toolkit && matches!(class, 0..=6 | 10))
                                || (Some(p) == imports.usat && class == 1) =>
                        {
                            let call = if Some(p) == imports.usat {
                                handler::Call::usat_interface(p, token)?
                            } else {
                                handler::Call::interface(p, class, token)?
                            };
                            if usize::from(nargs) != 1 + call.args().len() {
                                return Err(Error::Encoding);
                            }
                            Op::Handler(call)
                        }
                        [1, p, class @ (0 | 4 | 10 | 20 | 23), 0]
                            if Some(p) == imports.security =>
                        {
                            let method = secret_key::Method::interface(class, token)?;
                            if usize::from(nargs) != 1 + method.args().len() {
                                return Err(Error::Encoding);
                            }
                            Op::SecretKey(u16::from_be_bytes([p, class]), method, token)
                        }
                        [1, p, class @ (1 | 19 | 20), 0] if p == framework => {
                            let method = PinMethod::interface_method(class, token)?;
                            if usize::from(nargs) != 1 + method.arguments().len() {
                                return Err(Error::Encoding);
                            }
                            Op::Pin(
                                method,
                                imports
                                    .reference_type(u16::from_be_bytes([p, class]), class_offset)?,
                            )
                        }
                        [1, p, 17, 0] if p == framework => {
                            if token > 1 || nargs != 2 {
                                return Err(Error::Encoding);
                            }
                            Op::InvokeMulti {
                                token,
                                receiver: MethodType::MultiSelectable {
                                    implemented_by_this: imports.multiselectable,
                                },
                            }
                        }
                        _ => return Err(Error::Unsupported),
                    }
                }
                0x8b | 0x8d => {
                    let idx = u16::from_be_bytes([byte()?, byte()?]) as usize;
                    let [kind, package, class, token] = *pool.get(idx).ok_or(Error::Encoding)?;
                    let owner_class = u16::from_be_bytes([package, class]);
                    let local = owner_class == class_offset
                        || imports.applet_ancestors.contains(&owner_class);
                    let applet_callback = if local {
                        interfaces.applet_native_token(owner_class, token)
                    } else {
                        Some(token)
                    };
                    if let Some(signature) = imports
                        .library_dependencies
                        .and_then(|d| d.virtuals.get(&(owner_class, token)))
                        .filter(|_| (opcode, kind) == (0x8b, 3))
                    {
                        let mut signature = signature.clone();
                        if interfaces
                            .class_imports
                            .get(&owner_class)
                            .is_some_and(|class| class.protected_virtuals.contains(&token))
                        {
                            let caller = declaring_class
                                .filter(|&id| interfaces.is_subclass(id, owner_class))
                                .ok_or(Error::Encoding)?;
                            let mut arguments = signature.arguments.to_vec();
                            arguments[0] = MethodType::Helper(caller);
                            signature.arguments = arguments.into();
                        }
                        Op::InvokeDependencyVirtual(owner_class, token, signature)
                    } else if (opcode, kind, package) == (0x8d, 6, 0) {
                        // The last two bytes of an internal static reference are a Method offset.
                        internal_call(class, token, Invocation::Static)?
                    } else if (opcode, kind) == (0x8b, 3)
                        && if local {
                            applet_callback == Some(0)
                        } else {
                            interfaces.equals_slot(owner_class) == Some(token)
                        }
                    {
                        let owner = imports
                            .reference_type(u16::from_be_bytes([package, class]), class_offset)?;
                        if matches!(
                            owner,
                            MethodType::Pin
                                | MethodType::ExtendedLength { .. }
                                | MethodType::MultiSelectable { .. }
                        ) {
                            return Err(Error::Unsupported);
                        }
                        let override_method = interfaces.applet_equals;
                        Op::Equals {
                            owner,
                            dispatch: EqualsDispatch::Virtual {
                                applet: override_method,
                            },
                        }
                    } else if (opcode, kind, package, class, token) == (0x8d, 6, framework, 3, 1) {
                        Op::AppletInstall
                    } else if (opcode, kind) == (0x8b, 3)
                        && (local || (package == framework && class == 3))
                        && applet_callback == Some(5)
                    {
                        Op::AppletShareable {
                            receiver: if local {
                                MethodType::This
                            } else {
                                MethodType::Applet
                            },
                            virtual_call: true,
                        }
                    } else if (opcode, kind, package, class, token) == (0x8d, 6, framework, 3, 2) {
                        Op::ReselectingApplet
                    } else if (opcode, kind, package, class, token) == (0x8d, 6, framework, 21, 0) {
                        Op::BuildOwnerPin
                    } else if (opcode, kind, package, class) == (0x8b, 3, framework, 9) {
                        let owner = if matches!(token, 3 | 7) {
                            let caller = declaring_class
                                .filter(|c| interfaces.owner_pin_slots.contains_key(c))
                                .ok_or(Error::Encoding)?;
                            MethodType::Helper(caller)
                        } else {
                            MethodType::OwnerPin
                        };
                        Op::Pin(PinMethod::resolve(token, false)?, owner)
                    } else if (opcode, kind, package) == (0x8b, 3, framework)
                        && matches!(class, 4 | 5)
                        && matches!(token, 1 | 2)
                    {
                        Op::FrameworkReason {
                            owner: imports.reference_type(owner_class, class_offset)?,
                            write: token == 2,
                            virtual_call: true,
                        }
                    } else if Some(package) == imports.globalplatform {
                        match (opcode, kind, class, token) {
                            (0x8d, 6, 3, 1) => Op::CardContentState,
                            (0x8d, 6, 3, 2) => Op::CardState,
                            // SGP.22 Annex A / SGP.02 Annex C forbid assigning Card Lock
                            // and Card Terminate on an eUICC. Both requests return false.
                            (0x8d, 6, 3, 5 | 6) => Op::DenyCardLifecycleChange,
                            (0x8d, 6, 3, 3) => Op::LookupCvm(u16::from_be_bytes([package, 1])),
                            (0x8d, 6, 3, 7) => Op::SetAtrHistBytes,
                            (0x8d, 6, 3, 4) => {
                                Op::GpSecureChannel(u16::from_be_bytes([package, 2]))
                            }
                            (0x8d, 6, 3, 9) => Op::LookupGpEntry(u16::from_be_bytes([package, 4])),
                            (0x8d, 6, 3, 8) => Op::SetCardContentState,
                            (0x8d, 6, 3, 10) => {
                                Op::LookupGlobalService(u16::from_be_bytes([package, 5]))
                            }
                            _ => return Err(Error::Unsupported),
                        }
                    } else if package == framework && class == 23 {
                        Op::Resource(match (opcode, kind, token) {
                            (0x8d, 6, 0) => ResourceMethod::Instance,
                            (0x8b, 3, 1) => ResourceMethod::Size,
                            (0x8b, 3, 2) => ResourceMethod::View,
                            (0x8b, 3, 3) => ResourceMethod::Range,
                            _ => return Err(Error::Unsupported),
                        })
                    } else if Some(package) == imports.sensitive
                        && (opcode, kind, class) == (0x8d, 6, 0)
                    {
                        Op::AssertResult(sensitive::Method::resolve(token)?)
                    } else if Some(package) == imports.string {
                        match (opcode, kind, class, token) {
                            (0x8d, 6, 1, token) => Op::String(string::Method::resolve(token)?),
                            (0x8d, 6, 0, 1) => Op::Raise(ExceptionClass::String),
                            (0x8b, 3, 0, 1 | 2) => {
                                Op::virtual_reason(MethodType::StringException, token)
                            }
                            _ => return Err(Error::Unsupported),
                        }
                    } else if Some(package) == imports.suci_package {
                        match (opcode, kind, class, token) {
                            (0x8d, 6, 2, t @ 0..=3) => Op::SuciRegistry {
                                package,
                                explicit: t & 1 == 0,
                                register: t < 2,
                            },
                            (0x8d, 6, 1, 1) => Op::Raise(ExceptionClass::Suci),
                            (0x8b, 3, 1, 1 | 2) => {
                                Op::virtual_reason(MethodType::SuciException, token)
                            }
                            _ => return Err(Error::Unsupported),
                        }
                    } else if Some(package) == imports.geo_package {
                        match (opcode, kind, class, token) {
                            (0x8d, 6, 4, 1) => Op::Geo(geo::Call::builder(package)),
                            (0x8d, 6, 3, 1) => Op::Raise(ExceptionClass::Geo),
                            (0x8b, 3, 3, 1 | 2) => {
                                Op::virtual_reason(MethodType::GeoException, token)
                            }
                            _ => return Err(Error::Unsupported),
                        }
                    } else if Some(package) == imports.sim_access {
                        match (opcode, kind, class, token) {
                            (0x8d, 6, 1, 0) => Op::FileView(
                                u16::from_be_bytes([package, 0]),
                                file_view::Method::SimFactory,
                            ),
                            (0x8d, 6, 2, 1) => Op::Raise(ExceptionClass::SimView),
                            (0x8b, 3, 2, 1 | 2) => {
                                Op::virtual_reason(MethodType::SimViewException, token)
                            }
                            _ => return Err(Error::Unsupported),
                        }
                    } else if Some(package) == imports.uicc_access
                        || Some(package) == imports.uicc_admin
                    {
                        let (builder, exception_class, exception) =
                            if Some(package) == imports.uicc_admin {
                                (2, 1, ExceptionClass::UiccAdmin)
                            } else {
                                (3, 2, ExceptionClass::UiccAccess)
                            };
                        match (opcode, kind, class, token) {
                            (0x8d, 6, c, t @ 0..=2) if c == builder => Op::FileView(
                                u16::from_be_bytes([package, 0]),
                                match t {
                                    0 => file_view::Method::Factory,
                                    1 => file_view::Method::AdfAid,
                                    _ => file_view::Method::AdfBytes,
                                },
                            ),
                            (0x8d, 6, c, 1) if c == exception_class => Op::Raise(exception),
                            (0x8b, 3, c, 1 | 2) if c == exception_class => {
                                Op::virtual_reason(exception.method_type(), token)
                            }
                            _ => return Err(Error::Unsupported),
                        }
                    } else if Some(package) == imports.usat {
                        if (opcode, kind, class, token) != (0x8d, 6, 3, 0) {
                            return Err(Error::Unsupported);
                        }
                        Op::Handler(handler::Call {
                            owner: u16::from_be_bytes([package, 1]),
                            method: handler::Method::UsatEnvelope,
                        })
                    } else if Some(package) == imports.sim_toolkit
                        && matches!(class, 2 | 4..=6 | 8 | 10)
                    {
                        let owner = u16::from_be_bytes([package, class]);
                        let call = match (opcode, kind, token) {
                            (0x8d, 6, 0) => handler::Call {
                                owner,
                                method: match class {
                                    5 => handler::Method::ProactiveResponse,
                                    6 => handler::Method::Response,
                                    8 => handler::Method::Envelope,
                                    10 => handler::Method::Proactive,
                                    _ => return Err(Error::Unsupported),
                                },
                            },
                            (0x8b, 3, token) => handler::Call::sim_virtual(package, class, token)?,
                            _ => return Err(Error::Unsupported),
                        };
                        Op::Handler(call)
                    } else if Some(package) == imports.sim_toolkit && class == 3 {
                        if (opcode, kind) != (0x8d, 6) {
                            return Err(Error::Unsupported);
                        }
                        use terminal_profile::Method;
                        Op::TerminalProfile(match token {
                            0 | 2 => Method::CheckBit,
                            1 => Method::CheckMask,
                            3 => Method::Copy,
                            4 => Method::GetValue,
                            _ => return Err(Error::Unsupported),
                        })
                    } else if Some(package) == imports.sim_toolkit && class == 7 {
                        match (opcode, kind, token) {
                            (0x8d, 6, 0) => Op::Raise(ExceptionClass::Toolkit),
                            (0x8b, 3, 1 | 2) => {
                                Op::virtual_reason(MethodType::ToolkitException, token)
                            }
                            _ => return Err(Error::Unsupported),
                        }
                    } else if Some(package) == imports.sim_toolkit {
                        use registry::Method;
                        let method = match (opcode, kind, class, token) {
                            (0x8d, 6, 9, 0) => Method::Entry,
                            (0x8b, 3, 9, 1) => Method::SetByteList,
                            (0x8b, 3, 9, 2) => Method::DisableMenu,
                            (0x8b, 3, 9, 3) => Method::EnableMenu,
                            (0x8b, 3, 9, 4) => Method::ChangeMenu,
                            (0x8b, 3, 9, 5) => Method::AllocateTimer,
                            (0x8b, 3, 9, 6) => Method::Clear,
                            (0x8b, 3, 9, 7) => Method::IsSet,
                            (0x8b, 3, 9, 8) => Method::ReleaseTimer,
                            (0x8b, 3, 9, 9) => Method::Set,
                            (0x8b, 3, 9, 10) => Method::GetPoll,
                            (0x8b, 3, 9, 11) => Method::InitMenu,
                            (0x8b, 3, 9, 12) => Method::RequestPoll,
                            _ => return Err(Error::Unsupported),
                        };
                        Op::Registry(u16::from_be_bytes([package, 9]), method)
                    } else if Some(package) == imports.toolkit {
                        match (opcode, kind, class, token) {
                            (0x8d, 6, 11, t) => {
                                Op::TerminalProfile(terminal_profile::Method::resolve(t)?)
                            }
                            (0x8d, 6, 12, 0) => Op::Handler(handler::Call {
                                owner: u16::from_be_bytes([package, 3]),
                                method: handler::Method::Envelope,
                            }),
                            (0x8d, 6, system @ (14 | 17), 0) => Op::Handler(handler::Call {
                                owner: u16::from_be_bytes([
                                    package,
                                    if system == 14 { 5 } else { 6 },
                                ]),
                                method: if system == 14 {
                                    handler::Method::Proactive
                                } else {
                                    handler::Method::ProactiveResponse
                                },
                            }),
                            (0x8d, 6, 15, 0) => Op::Handler(handler::Call {
                                owner: u16::from_be_bytes([package, 4]),
                                method: handler::Method::Response,
                            }),
                            (0x8d, 6, 16, 0) => Op::Registry(
                                u16::from_be_bytes([package, 9]),
                                registry::Method::Entry,
                            ),
                            (0x8d, 6, 16, 1) => Op::PrioritizedHandlerAvailable,
                            (0x8d, 6, 13, 1) => Op::Raise(ExceptionClass::Toolkit),
                            (0x8b, 3, 13, 1 | 2) => Op::FrameworkReason {
                                owner: MethodType::ToolkitException,
                                write: token == 2,
                                virtual_call: true,
                            },
                            _ => return Err(Error::Unsupported),
                        }
                    } else if Some(package) == imports.suspend_resume {
                        match (opcode, kind, class, token) {
                            (0x8d, 6, 2, 1) => Op::Raise(ExceptionClass::Suspend),
                            (0x8b, 3, 2, 1 | 2) => {
                                Op::virtual_reason(MethodType::SuspendException, token)
                            }
                            (0x8d, 6, 3, t) => Op::SuspendUtil(suspend::Method::resolve(t)?),
                            _ => return Err(Error::Unsupported),
                        }
                    } else if Some(package) == imports.uicc_system {
                        match (opcode, kind, class, token) {
                            (0x8d, 6, 0, token @ 0..=1) => Op::Handler(handler::Call::builder(
                                imports.toolkit.ok_or(Error::Unsupported)?,
                                token,
                            )),
                            (0x8d, 6, 1, 0) => Op::UiccVolatileArray,
                            (0x8d, 6, 3, 0) => Op::Handler(handler::Call {
                                owner: u16::from_be_bytes([
                                    imports.toolkit.ok_or(Error::Unsupported)?,
                                    1,
                                ]),
                                method: handler::Method::TerminalCapability,
                            }),
                            (0x8d, 6, 4, 1) => Op::Raise(ExceptionClass::UiccSystem),
                            (0x8b, 3, 4, 1 | 2) => {
                                Op::virtual_reason(MethodType::UiccSystemException, token)
                            }
                            _ => return Err(Error::Unsupported),
                        }
                    } else if Some(package) == imports.apdu_util {
                        if (opcode, kind, class) != (0x8d, 6, 0) {
                            return Err(Error::Unsupported);
                        }
                        Op::InspectCla(
                            util::ClaMethod::from_token(token).ok_or(Error::Unsupported)?,
                        )
                    } else if Some(package) == imports.tlv {
                        use ber_tag::{value, Method};
                        match (opcode, kind, class, token) {
                            (0x8d, 6, 0, 1) => Op::TlvObject(
                                u16::from_be_bytes([package, 0]),
                                ber_tag::primitive::Method::Factory,
                                None,
                            ),
                            (0x8b, 3, 0, 1..=5) | (0x8b, 3, 4, 1..=9) | (0x8b, 3, 2, 1..=11) => {
                                Op::TlvObject(
                                    u16::from_be_bytes([package, class]),
                                    ber_tag::primitive::Method::resolve(class, token)?,
                                    Some(token),
                                )
                            }
                            (0x8d, 6, 2, 1..=3) | (0x8d, 6, 4, 1..=3) => Op::BerTag(Method::Value(
                                value::Method::from_token(class, token).ok_or(Error::Encoding)?,
                            )),
                            (0x8d, 6, 1, 1) | (0x8b, 3, 1 | 3 | 5, 1..=7) | (0x8b, 3, 3 | 5, 8) => {
                                Op::TagObject(ber_tag::object_api::Call::resolve(
                                    package,
                                    class,
                                    token,
                                    opcode == 0x8d,
                                )?)
                            }
                            (0x8d, 6, 0, 2) => Op::BerTag(Method::VerifyTlv),
                            (0x8d, 6, 0, 3) => Op::BerTag(Method::CopyTag),
                            (0x8d, 6, 0, 4) => Op::BerTag(Method::ValueLength),
                            (0x8d, 6, 1, 2) => Op::BerTag(Method::Encode),
                            (0x8d, 6, 1, 3) => Op::BerTag(Method::Size),
                            (0x8d, 6, 1, 4) => Op::BerTag(Method::Number),
                            (0x8d, 6, 1, 5) => Op::BerTag(Method::Constructed),
                            (0x8d, 6, 1, 6) => Op::BerTag(Method::Class),
                            (0x8d, 6, 1, 7) => Op::BerTag(Method::Verify),
                            (0x8d, 6, 6, 1) => Op::Raise(ExceptionClass::Tlv),
                            (0x8b, 3, 6, 1 | 2) => {
                                Op::virtual_reason(MethodType::TlvException, token)
                            }
                            _ => return Err(Error::Unsupported),
                        }
                    } else if Some(package) == imports.framework_service {
                        match (opcode, kind, class, token) {
                            (0x8b, 3, 4, 2) => Op::Rmi(owner_class, rmi::Method::Process, Some(2)),
                            (0x8b, 3, 4, 19) => {
                                Op::Rmi(owner_class, rmi::Method::SetInstruction, Some(19))
                            }
                            (0x8d, 6, 5, t @ (1 | 2)) => Op::Rmi(
                                owner_class,
                                if t == 1 {
                                    rmi::Method::Export
                                } else {
                                    rmi::Method::Unexport
                                },
                                None,
                            ),
                            (0x8b, 3, 3 | 4, 1..=18) => Op::BasicService(
                                owner_class,
                                basic_service::Method::resolve(token)?,
                                Some(token),
                            ),
                            (0x8b, 3, 6, 1..=4) => Op::Dispatcher(
                                u16::from_be_bytes([package, class]),
                                dispatcher::Method::from_token(token)?,
                            ),
                            (0x8d, 6, 7, 1) => Op::Raise(ExceptionClass::Service),
                            (0x8b, 3, 7, 1 | 2) => {
                                Op::virtual_reason(MethodType::ServiceException, token)
                            }
                            _ => return Err(Error::Unsupported),
                        }
                    } else if Some(package) == imports.intx && (opcode, kind, class) == (0x8d, 6, 0)
                    {
                        if token == 4 {
                            Op::NewArray {
                                kind: ArrayKind::Int,
                                transient: true,
                            }
                        } else {
                            Op::Intx(integer::Intx::from_token(token)?)
                        }
                    } else if Some(package) == imports.array_logic {
                        use array_logic::Method;
                        match (opcode, kind, class, token) {
                            (0x8d, 6, 0, 0 | 1) => {
                                Op::ArrayLogic(Method::Copy { atomic: token == 0 })
                            }
                            (0x8d, 6, 0, 2 | 5) => {
                                Op::ArrayLogic(Method::Fill { atomic: token == 5 })
                            }
                            (0x8d, 6, 0, 3) => Op::ArrayLogic(Method::Compare),
                            (0x8d, 6, 0, 4) => Op::ArrayLogic(Method::Find),
                            (0x8d, 6, 1, 1) => Op::Raise(ExceptionClass::Util),
                            (0x8b, 3, 1, 1 | 2) => {
                                Op::virtual_reason(MethodType::UtilException, token)
                            }
                            _ => return Err(Error::Unsupported),
                        }
                    } else if Some(package) == imports.math && (opcode, kind, class) == (0x8b, 3, 1)
                    {
                        Op::BigNumber(
                            u16::from_be_bytes([package, 1]),
                            big_number::Method::virtual_method(token)?,
                        )
                    } else if Some(package) == imports.math {
                        let (0x8d, 6) = (opcode, kind) else {
                            return Err(Error::Unsupported);
                        };
                        Op::Math(match (class, token) {
                            (0 | 1, 1) => MathMethod::Maximum,
                            (0, 2) => MathMethod::ToHex,
                            (0, 3) => MathMethod::ToBcd,
                            (0, 4) => MathMethod::IsBcd,
                            (2, 1) => MathMethod::SetParity,
                            _ => return Err(Error::Unsupported),
                        })
                    } else if Some(package) == imports.time {
                        match (opcode, kind, class, token) {
                            (0x8d, 6, 0, 1) => Op::Raise(ExceptionClass::DateTime),
                            (0x8b, 3, 0, 1 | 2) => {
                                Op::virtual_reason(MethodType::DateTimeException, token)
                            }
                            (0x8d, 6, 1, 0) => Op::Uptime(u16::from_be_bytes([package, 2])),
                            (_, _, 2, _) => Op::Duration(
                                u16::from_be_bytes([package, class]),
                                duration::Method::resolve(opcode, kind, token)?,
                            ),
                            _ => return Err(Error::Unsupported),
                        }
                    } else if Some(package) == imports.counter && class == 0 {
                        Op::Counter(
                            u16::from_be_bytes([package, class]),
                            counter::Method::resolve(opcode, kind, token)?,
                        )
                    } else if Some(package) == imports.crypto
                        && class == 3
                        && (opcode, kind) == (0x8b, 3)
                    {
                        // AEADCipher is abstract even when GCM and CCM are unavailable.
                        let sig = cipher::aead_signature(package, imports.security, token)?;
                        Op::InvokeHelperVirtual(token, sig)
                    } else if Some(package) == imports.crypto && matches!(class, 1 | 2) {
                        Op::Cipher(cipher::Call::resolve(
                            opcode,
                            kind,
                            token,
                            package,
                            imports.security,
                            class == 2,
                        )?)
                    } else if Some(package) == imports.security {
                        match (opcode, kind, class, token) {
                            (0x8d, 6, 13, 2) => {
                                Op::UnavailableSharedDomainKey(u16::from_be_bytes([package, 0]))
                            }
                            (0x8d, 6, 13, 0 | 1 | 4) => Op::SecretKey(
                                u16::from_be_bytes([package, 0]),
                                match token {
                                    0 => secret_key::Method::Build,
                                    1 => secret_key::Method::BuildByAlgorithm,
                                    _ => secret_key::Method::MemoryType,
                                },
                                token,
                            ),
                            (0x8d, 6, 11, 2) => Op::Security(
                                SecurityMethod::NewInitializedDigest(u16::from_be_bytes([
                                    package, 26,
                                ])),
                                None,
                                (owner_class, token),
                            ),
                            (0x8d, 6, 22, 0) => Op::UnavailableCryptoFactory {
                                result: owner_class,
                            },
                            (_, _, 15 | 33, _) => Op::Signature(
                                u16::from_be_bytes([package, class]),
                                signature::Method::resolve(opcode, kind, token, class == 33)?,
                                token,
                            ),
                            (_, _, 11 | 14 | 21 | 26 | 30..=32, _) => Op::Security(
                                SecurityMethod::resolve(opcode, kind, class, token)?,
                                if class == 26 {
                                    Some(MethodType::Helper(u16::from_be_bytes([package, class])))
                                } else {
                                    OneShotKind::from_class(class).map(MethodType::OneShot)
                                },
                                (owner_class, token),
                            ),
                            (0x8b, 3, 22, 1..=3) => {
                                use MethodType::{Buffer, Helper, Interface, Short};
                                let mut arguments = vec![Helper(owner_class)];
                                match token {
                                    1 => {
                                        arguments.push(Interface(u16::from_be_bytes([package, 2])))
                                    }
                                    3 => arguments.extend([Buffer, Short, Short, Buffer, Short]),
                                    _ => (),
                                }
                                Op::InvokeHelperVirtual(
                                    token,
                                    MethodSignature {
                                        invocation: Invocation::HelperVirtual(owner_class, token),
                                        arguments: arguments.into(),
                                        result: (token != 1).then_some(Short),
                                    },
                                )
                            }
                            (0x8b, 3, 16, 1..=3) => {
                                let result = match token {
                                    2 | 3 => Some(MethodType::Interface(u16::from_be_bytes([
                                        package, token,
                                    ]))),
                                    _ => None,
                                };
                                Op::InvokeHelperVirtual(
                                    token,
                                    MethodSignature {
                                        invocation: Invocation::HelperVirtual(owner_class, token),
                                        arguments: Shared::from([MethodType::Helper(owner_class)]),
                                        result,
                                    },
                                )
                            }
                            (0x8b, 3, 12, 1 | 2) => {
                                Op::virtual_reason(MethodType::CryptoException, token)
                            }
                            (0x8d, 6, 12, 1) => Op::Raise(ExceptionClass::Crypto),
                            _ => return Err(Error::Unsupported),
                        }
                    } else if opcode == 0x8b
                        && kind == 3
                        && (local || (package == framework && class == 3))
                        && matches!(applet_callback, Some(4 | 6 | 7))
                    {
                        Op::VirtualApplet {
                            token: applet_callback.ok_or(Error::Encoding)?,
                            local,
                        }
                    } else if (opcode, kind) == (0x8b, 3)
                        && interfaces.class_imports.contains_key(&owner_class)
                    {
                        helper_call(owner_class, owner_class, token, true)?
                    } else if let Some(method) = imports
                        .library_dependencies
                        .map_or(&interfaces.static_imports, |dependencies| {
                            &dependencies.methods
                        })
                        .get(&(owner_class, token))
                    {
                        if (opcode, kind) != (0x8d, 6) {
                            return Err(Error::Encoding);
                        }
                        if interfaces
                            .class_imports
                            .get(&owner_class)
                            .is_some_and(|class| class.protected_statics.contains(&token))
                            && !declaring_class
                                .is_some_and(|caller| interfaces.is_subclass(caller, owner_class))
                        {
                            return Err(Error::Encoding);
                        }
                        if imports
                            .library_dependencies
                            .is_some_and(|d| d.bound_static_calls.contains(&(owner_class, token)))
                        {
                            Op::InvokeDependencyStatic(owner_class, token, method.signature.clone())
                        } else {
                            Op::InvokeLibrary(method.clone())
                        }
                    } else if (opcode, kind) == (0x8b, 3)
                        && !local
                        // Internal class references encode a Class component offset.
                        // Imported framework classes use their native method table below.
                        && package < 0x80
                        && helper_fields.contains_key(&owner_class)
                    {
                        helper_call(owner_class, owner_class, token, true)?
                    } else if (opcode, kind) == (0x8b, 3) && local {
                        let method = if imports.applet_ancestors.is_empty() {
                            internal_methods
                                .iter()
                                .position(|(_, sig)| sig.invocation == Invocation::Virtual(token))
                        } else {
                            interfaces
                                .applet_virtuals
                                .get(&(owner_class, token))
                                .copied()
                        }
                        .ok_or(Error::Unsupported)?;
                        let signature = &internal_methods.get(method).ok_or(Error::Encoding)?.1;
                        Op::InvokeInternal(method, signature.clone())
                    } else {
                        if package != framework
                            || !matches!(
                                (opcode, kind, class, token),
                                (0x8b, 3, 4 | 5 | 7 | 11..=15, 1 | 2)
                                    | (0x8b, 3, 3, 1..=3)
                                    | (0x8b, 3, 6, 1..=5)
                                    | (0x8b, 3, 10, 1..=17)
                                    | (0x8d, 6, 10, 0..=6)
                                    | (0x8d, 6, 8, 0..=22 | 24 | 25)
                                    | (0x8d, 6, 16, 0..=7)
                                    | (0x8d, 6, 22, 0..=4)
                                    | (0x8d, 6, 4 | 5 | 7 | 11..=14, 1)
                                    | (0x8d, 6, 15, 2)
                            )
                        {
                            return Err(Error::Unsupported);
                        }
                        match (opcode, class, token) {
                            (0x8b, 4 | 5 | 7 | 11..=15, 1 | 2) => {
                                let owner = imports.reference_type(
                                    u16::from_be_bytes([package, class]),
                                    class_offset,
                                )?;
                                Op::virtual_reason(owner, token)
                            }
                            (0x8d, 8, 4) => Op::GetShareable(u16::from_be_bytes([framework, 2])),
                            (0x8d, 4, 1) => Op::Raise(ExceptionClass::Card),
                            (0x8d, 5, 1) => Op::Raise(ExceptionClass::CardRuntime),
                            (0x8d, 7, 1) => Op::Raise(ExceptionClass::Iso),
                            (0x8d, 11, 1) => Op::Raise(ExceptionClass::Pin),
                            (0x8d, 12, 1) => Op::Raise(ExceptionClass::ApduError),
                            (0x8d, 13, 1) => Op::Raise(ExceptionClass::System),
                            (0x8d, 14, 1) => Op::Raise(ExceptionClass::Transaction),
                            (0x8d, 15, 2) => Op::Raise(ExceptionClass::User),
                            (0x8d, 8, token @ 12..=15) => Op::NewArray {
                                transient: true,
                                kind: match token {
                                    12 => ArrayKind::Boolean,
                                    13 => ArrayKind::Byte,
                                    14 => ArrayKind::Reference,
                                    _ => ArrayKind::Short,
                                },
                            },
                            (0x8d, 10, 0) => Op::InBlockSize,
                            (0x8d, 10, 1) => Op::OutBlockSize,
                            (0x8d, 10, 2) => Op::Protocol,
                            (0x8d, 10, 3) => Op::WaitExtension,
                            (0x8d, 10, 4) => Op::CurrentApdu,
                            (0x8d, 10, 5) => Op::CurrentBuffer,
                            (0x8d, 10, 6) => Op::ClaChannel,
                            _ => Op::Call([class, token]),
                        }
                    }
                }
                0x79 if result_type == Some(MethodType::Int) => Op::Return(result_type),
                0x78 if result_type == Some(MethodType::Short) => Op::Return(result_type),
                0x77 if result_type
                    .is_some_and(|ty| !matches!(ty, MethodType::Short | MethodType::Int)) =>
                {
                    Op::Return(result_type)
                }
                0x7a if result_type.is_none() => Op::Return(None),
                _ => return Err(Error::Unsupported),
            };
            if matches!(op,Op::Store(i,_)|Op::Load(i,_)|Op::Increment(i,_)|Op::Ret(i) if i>=locals)
            {
                return Err(Error::Encoding);
            }
            // JCVM §6.12 describes encoded constant-pool operands. Their
            // locations do not depend on the native implementation selected.
            // invokeinterface and type checks record their shifted operands
            // in the decoder, where the array type is also available.
            if matches!(opcode, 0x7b..=0x8d | 0x8f | 0x91 | 0xa9..=0xb8) {
                let operand = start + 1;
                reference(method.len() - code.len() + operand, pc - operand)?;
            }
            ops.push(op);
        }
        for op in &mut ops {
            if let Op::Jump(target) | Op::Test(_, target) | Op::Jsr(target) = op {
                *target = *offsets.get(target).ok_or(Error::Encoding)?;
            }
        }
        for switch in &mut switches {
            for target in core::iter::once(&mut switch.default).chain(switch.targets.iter_mut()) {
                *target = *offsets.get(target).ok_or(Error::Encoding)?;
            }
        }
        // The exception table uses absolute component offsets. Branch targets
        // and the decoder map use byte offsets relative to the first opcode.
        let code_start = method_offset + method.len() - code.len();
        let mut linked_handlers = Vec::new();
        for &[a, b, c, d, e, f, g, h] in handlers {
            let start = usize::from(u16::from_be_bytes([a, b]))
                .checked_sub(code_start)
                .ok_or(Error::Encoding)?;
            let end = start + usize::from(u16::from_be_bytes([c, d]) & 0x7fff);
            let target = usize::from(u16::from_be_bytes([e, f]))
                .checked_sub(code_start)
                .ok_or(Error::Encoding)?;
            let start = *offsets.get(&start).ok_or(Error::Encoding)?;
            let end = if end == code.len() {
                ops.len()
            } else {
                *offsets.get(&end).ok_or(Error::Encoding)?
            };
            let target = *offsets.get(&target).ok_or(Error::Encoding)?;
            let catch = usize::from(u16::from_be_bytes([g, h]));
            let exception = if catch == 0 {
                MethodType::Throwable
            } else {
                let [1, package, class, 0] = *pool.get(catch).ok_or(Error::Encoding)? else {
                    return Err(Error::Encoding);
                };
                let ty =
                    imports.reference_type(u16::from_be_bytes([package, class]), class_offset)?;
                if !matches!(ty, MethodType::Helper(c) if interfaces.exception_class(c).is_some())
                    && !ty
                        .exception_ancestors()
                        .any(|owner| owner == MethodType::Throwable)
                {
                    return Err(Error::Unsupported);
                }
                ty
            };
            linked_handlers.push(Handler {
                exception,
                range: start..end,
                target,
            });
        }
        let program = Self {
            interfaces: interfaces.clone(),
            handlers: linked_handlers,
            internal_methods: Shared::default(),
            switches,
            arguments,
            peer_callable: ops.iter().all(shareable::peer_instruction),
            ops,
            locals,
            stack: usize::from(stack),
        };
        if let Entry::Method(sig) = entry {
            // Abstract declarations carry only their frame and signature. Every
            // concrete receiver's method table was checked during CAP linking.
            if !abstract_method {
                program.verify_method(&sig)?;
            }
        } else if entry == Entry::Process {
            program.verify_process()?;
        } else if matches!(entry, Entry::Select | Entry::Deselect) {
            program.verify_lifecycle()?;
        }
        if log::log_enabled!(log::Level::Trace) {
            // The operation buffer stays with the method when its Program is moved.
            // Map instruction indices to bytecodes without retaining another copy.
            let method_id = program.ops.as_ptr();
            for (offset, index) in offsets {
                log::trace!(
                    "JCVM link method={method_id:p} class={class_offset} method_offset={method_offset} instruction={index} byte_offset={offset} opcode=0x{:02X}",
                    code[offset]
                );
            }
        }
        Ok(program)
    }
}
