//! Infer reference types at internal call sites from linked field declarations.
use super::{signatures::operands, *};

#[derive(Clone, Copy)]
enum Source {
    Unknown,
    Type(MethodType),
    Parameter(usize, usize),
}

// An int occupies two adjacent VM words, including for in-place increments.
pub(super) fn invalidate_local<T>(op: u8, args: &[u8], locals: &mut BTreeMap<usize, T>) {
    let slot = match op {
        0x28..=0x2a | 0x59..=0x5a | 0x96..=0x97 => usize::from(args[0]),
        0x2b..=0x36 => usize::from((op - 0x2b) % 4),
        _ => return,
    };
    locals.remove(&slot);
    if matches!(op, 0x2a | 0x33..=0x36 | 0x5a | 0x97) {
        locals.remove(&(slot + 1));
    }
}

// A CAP without Descriptor components still identifies the type of a local
// field when every write agrees. Direct callers can pass that field through
// multiple methods. Collect those constraints before linking their bodies.
pub(super) fn recover(
    methods: &[u8],
    starts: &mut [(usize, Entry)],
    pool: &[[u8; 4]],
    fields: &BTreeMap<(u16, u8), FieldType>,
    applet: u16,
    (statics, locals): (&[(usize, FieldType)], &references::LocalTypes),
    imports: Imports,
) -> Result<bool> {
    let virtuals: BTreeMap<_, _> = starts
        .iter()
        .enumerate()
        .filter_map(|(i, (_, entry))| {
            let Entry::Method(sig) = entry else {
                return None;
            };
            let (class, token) = match sig.invocation {
                Invocation::HelperVirtual(c, t) => (c, t),
                Invocation::Virtual(t) => (applet, t),
                _ => return None,
            };
            Some(((class, token), i))
        })
        .collect();
    let mut evidence: BTreeMap<(usize, usize), Vec<Source>> = BTreeMap::new();
    let mut required: BTreeMap<(usize, usize), Option<MethodType>> = BTreeMap::new();
    let mut require = |source, ty| {
        if let Some(Source::Parameter(i, a)) = source {
            required
                .entry((i, a))
                .and_modify(|prev| {
                    if *prev != Some(ty) {
                        *prev = None;
                    }
                })
                .or_insert(Some(ty));
        }
    };
    let mut targets = handler_targets(methods)?;
    for (i, (start, entry)) in starts.iter().enumerate() {
        let end = starts.get(i + 1).map_or(methods.len(), |method| method.0);
        let code = method_code(methods, *start, end)?;
        let mut initial = BTreeMap::new();
        // The framework calls process(APDU) with the applet and APDU in slots 0 and 1.
        if matches!(entry, Entry::Process) {
            initial.insert(0, Source::Type(MethodType::This));
            initial.insert(1, Source::Type(MethodType::Apdu));
        }
        if let Entry::Method(sig) = entry {
            let mut slot = 0;
            for (arg, &ty) in sig.arguments.iter().enumerate() {
                let source = match ty {
                    MethodType::Unused => Source::Unknown,
                    MethodType::Object => Source::Parameter(i, arg),
                    _ => Source::Type(ty),
                };
                initial.insert(slot, source);
                slot += if ty == MethodType::Int { 2 } else { 1 };
            }
        }
        let mut unchanged = initial.clone();
        scan_locals(code, end, &mut targets, &mut unchanged)?;
        // A load before the first write constrains the incoming parameter
        // if a forward path from entry reaches it. A handler, ret or backward
        // edge alone could bring a later value to an earlier load. At those
        // sites use only locals that survive the entire method unchanged.
        let mut reachable = true;
        let mut forward = BTreeSet::new();
        let mut rest = code;
        let mut stack = Vec::new();
        while !rest.is_empty() {
            let pc = end - rest.len();
            let op = bytes(&mut rest, 1)?[0];
            let args = operands(op, &mut rest)?;
            if targets.contains(&pc) {
                stack.clear();
            }
            if initial.len() != unchanged.len() {
                reachable |= forward.remove(&pc);
                if reachable {
                    signatures::branch_targets(op, args, pc, |target| {
                        if target > pc {
                            forward.insert(target);
                        }
                    })?;
                    reachable = !matches!(op, 0x70..=0x7a | 0x93 | 0xa8);
                }
            }
            invalidate_local(op, args, &mut initial);
            match op {
                0x15 | 0x18..=0x1b => {
                    let slot = if op == 0x15 { args[0] } else { op - 0x18 };
                    let params = if reachable { &initial } else { &unchanged };
                    stack.push(
                        params
                            .get(&usize::from(slot))
                            .copied()
                            .or_else(|| {
                                locals
                                    .get(&(*start, usize::from(slot)))
                                    .copied()
                                    .map(Source::Type)
                            })
                            .unwrap_or(Source::Unknown),
                    );
                }
                0x01..=0x08 | 0x10..=0x11 | 0x16 | 0x1c..=0x1f => stack.push(Source::Unknown),
                0x25 | 0x26 => {
                    stack.pop();
                    let array = stack.pop();
                    if op == 0x26 {
                        require(array, MethodType::ShortArray);
                    }
                    stack.push(Source::Unknown);
                }
                0x38 | 0x39 => {
                    stack.pop();
                    stack.pop();
                    let array = stack.pop();
                    if op == 0x39 {
                        require(array, MethodType::ShortArray);
                    }
                }
                0x41 | 0x43 | 0x45 | 0x47 | 0x49 | 0x4d | 0x4f | 0x51 | 0x53 | 0x55 | 0x57 => {
                    stack.pop();
                    stack.pop();
                    stack.push(Source::Unknown);
                }
                0x4b | 0x5b | 0x92 => {
                    stack.pop();
                    stack.push(Source::Unknown);
                }
                0x7b..=0x7d => {
                    let cp = usize::from(u16::from_be_bytes([args[0], args[1]]));
                    let ty = pool.get(cp).and_then(|entry| {
                        let &[5, 0, hi, lo] = entry else { return None };
                        let at = usize::from(u16::from_be_bytes([hi, lo]));
                        statics
                            .binary_search_by_key(&at, |f| f.0)
                            .ok()
                            .map(|i| statics[i].1)
                    });
                    stack.push(match ty {
                        Some(FieldType::ByteArray) => Source::Type(MethodType::Buffer),
                        Some(FieldType::ShortArray) => Source::Type(MethodType::ShortArray),
                        Some(FieldType::BooleanArray) => Source::Type(MethodType::BooleanArray),
                        _ => Source::Unknown,
                    });
                }
                0x83..=0x89 | 0xa9..=0xb3 => {
                    // putfield[_w] consumes the value above the receiver.
                    // Two-word int stores and implicit-this stores remain
                    // barriers because they supply no tracked receiver.
                    let store = matches!(op, 0x87..=0x89 | 0xb1..=0xb3);
                    if store {
                        stack.pop();
                    }
                    let receiver = if matches!(op, 0xad..=0xb0) {
                        None
                    } else {
                        stack.pop()
                    };
                    let cp = match args {
                        [lo] => usize::from(*lo),
                        [hi, lo] => usize::from(u16::from_be_bytes([*hi, *lo])),
                        _ => return Err(Error::Encoding),
                    };
                    if let Some(&[2, hi, lo, _]) = pool.get(cp) {
                        let class = u16::from_be_bytes([hi, lo]);
                        if hi < 0x80 {
                            require(
                                receiver,
                                if class == applet {
                                    MethodType::This
                                } else {
                                    MethodType::Helper(class)
                                },
                            );
                        }
                    }
                    if store {
                        continue;
                    }
                    let source = match pool.get(cp) {
                        Some(&[2, hi, lo, token]) => match fields
                            .get(&(u16::from_be_bytes([hi, lo]), token))
                        {
                            Some(FieldType::ByteArray) => Source::Type(MethodType::Buffer),
                            Some(FieldType::ShortArray) => Source::Type(MethodType::ShortArray),
                            Some(FieldType::BooleanArray) => Source::Type(MethodType::BooleanArray),
                            Some(FieldType::IntArray) => Source::Type(MethodType::IntArray),
                            Some(FieldType::Interface(id)) => {
                                Source::Type(MethodType::Interface(*id))
                            }
                            Some(FieldType::Helper(class)) => {
                                Source::Type(MethodType::Helper(*class))
                            }
                            _ => Source::Unknown,
                        },
                        _ => Source::Unknown,
                    };
                    if matches!(op, 0x86 | 0xac | 0xb0) {
                        stack.clear();
                    } else {
                        stack.push(source);
                    }
                }
                // nargs counts VM words. Only one-word producers are tracked.
                0x8e => {
                    let n = usize::from(args[0]);
                    let cp = usize::from(u16::from_be_bytes([args[1], args[2]]));
                    if let Some(&[1, hi, lo, 0]) = pool.get(cp) {
                        let parameters = if Some(hi) == imports.toolkit {
                            crate::jcvm::handler::interface_arguments(hi, lo, args[3]).ok()
                        } else if Some(hi) == imports.uicc_access && lo == 0 {
                            crate::jcvm::file_view::interface_arguments(args[3]).ok()
                        } else {
                            None
                        };
                        for (&ty, source) in parameters
                            .unwrap_or_default()
                            .iter()
                            .rev()
                            .zip(stack.iter().rev())
                        {
                            if matches!(ty, MethodType::Buffer | MethodType::ShortArray) {
                                require(Some(*source), ty);
                            }
                        }
                        if n > 0 && stack.len() >= n {
                            require(
                                Some(stack[stack.len() - n]),
                                MethodType::Interface(u16::from_be_bytes([hi, lo])),
                            );
                        }
                    }
                    stack.clear();
                }
                0x8b..=0x8d => {
                    let cp = u16::from_be_bytes([args[0], args[1]]);
                    if let Some(&[6, p, 16, token]) = pool.get(usize::from(cp)) {
                        if p == imports.framework && op == 0x8d {
                            if let Some((_, params)) =
                                framework_api::util_descriptor(token).and_then(|d| d.split_last())
                            {
                                for ty in params.iter().rev() {
                                    let source = stack.pop();
                                    if *ty == DescriptorType::Primitive(11) {
                                        require(source, MethodType::Buffer);
                                    }
                                }
                                stack.push(Source::Unknown);
                                continue;
                            }
                        }
                    }
                    let target = match pool.get(usize::from(cp)) {
                        Some(&[6, 0, hi, lo]) if op != 0x8b => {
                            let address = usize::from(u16::from_be_bytes([hi, lo]));
                            starts.binary_search_by_key(&address, |m| m.0).ok()
                        }
                        Some(&[3, hi, lo, token]) if op == 0x8b && hi < 0x80 => virtuals
                            .get(&(u16::from_be_bytes([hi, lo]), token))
                            .copied(),
                        _ => None,
                    };
                    if let Some(target) = target {
                        if let Entry::Method(sig) = &starts[target].1 {
                            for (arg, &ty) in sig.arguments.iter().enumerate().rev() {
                                let source = stack.pop().unwrap_or(Source::Unknown);
                                if ty == MethodType::Object
                                    || matches!(source, Source::Parameter(_, _))
                                {
                                    evidence.entry((target, arg)).or_default().push(source);
                                }
                            }
                            stack.clear();
                            if sig.result == Some(MethodType::Buffer) {
                                stack.push(Source::Type(MethodType::Buffer));
                            }
                            continue;
                        }
                    }
                    stack.clear();
                }
                _ => stack.clear(),
            }
        }
    }
    // Each caller must prove assignability to the same receiver bound.
    let mut refined = false;
    for ((i, arg), ty) in required {
        if let (Some(ty), Entry::Method(sig)) = (ty, &mut starts[i].1) {
            if sig.arguments[arg] == MethodType::Object {
                Shared::make_mut(&mut sig.arguments)[arg] = ty;
                refined = true;
            }
        }
    }
    // Each signature slot can become concrete only once. A cycle without
    // independent evidence retains its generic reference type.
    loop {
        let mut changed = false;
        for (&(target, arg), sources) in &evidence {
            let Entry::Method(sig) = &starts[target].1 else {
                continue;
            };
            let expected = sig.arguments[arg];
            if !matches!(
                expected,
                MethodType::Object | MethodType::Short | MethodType::Int
            ) {
                for source in sources {
                    if let Source::Parameter(i, a) = *source {
                        if let Entry::Method(caller) = &mut starts[i].1 {
                            if caller.arguments[a] == MethodType::Object {
                                Shared::make_mut(&mut caller.arguments)[a] = expected;
                                changed = true;
                            }
                        }
                    }
                }
                continue;
            }
            let mut common = None;
            for source in sources {
                let ty = match *source {
                    Source::Unknown => None,
                    Source::Type(ty) => Some(ty),
                    Source::Parameter(i, a) => match &starts[i].1 {
                        Entry::Method(sig) if sig.arguments[a] != MethodType::Object => {
                            Some(sig.arguments[a])
                        }
                        _ => None,
                    },
                };
                // Unknown producers give no constraint. Program::link checks
                // them against any signature recovered from other call sites.
                if ty.is_none() {
                    continue;
                }
                if common.is_some() && common != ty {
                    common = None;
                    break;
                }
                common = ty;
            }
            if let (Some(ty), Entry::Method(sig)) = (common, &mut starts[target].1) {
                if sig.arguments[arg] == MethodType::Object
                    && !matches!(ty, MethodType::Int | MethodType::Short | MethodType::Object)
                {
                    Shared::make_mut(&mut sig.arguments)[arg] = ty;
                    changed = true;
                }
            }
        }
        if !changed {
            return Ok(refined);
        }
        refined = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncated_handlers_return_encoding_error() {
        for methods in [&[][..], &[1], &[1, 0, 0]] {
            assert_eq!(handler_targets(methods), Err(Error::Encoding));
        }
    }

    #[test]
    fn integer_increment_invalidates_both_local_words() {
        for code in [&[0x5a, 1, 1][..], &[0x97, 1, 0, 1]] {
            let mut locals = BTreeMap::from([(0, ()), (1, ()), (2, ()), (3, ())]);
            scan_locals(code, code.len(), &mut BTreeSet::new(), &mut locals).unwrap();
            assert_eq!(locals, BTreeMap::from([(0, ()), (3, ())]));
        }
    }

    fn argument_type(handlers: &[u8], code: &[u8]) -> MethodType {
        let start = handlers.len();
        let methods = [handlers, &[2, 0x11], code].concat();
        let mut starts = [(
            start,
            Entry::Method(MethodSignature {
                invocation: Invocation::Static,
                arguments: Shared::from([MethodType::Object]),
                result: None,
            }),
        )];
        recover(
            &methods,
            &mut starts,
            &[],
            &BTreeMap::new(),
            0,
            (&[], &BTreeMap::new()),
            Imports::default(),
        )
        .unwrap();
        let Entry::Method(sig) = &starts[0].1 else {
            unreachable!()
        };
        sig.arguments[0]
    }

    #[test]
    fn a_forward_path_to_saload_constrains_a_reused_argument() {
        // Both the entry jump and a loop after astore_0 reach aload_0.
        // The first iteration still constrains the incoming parameter.
        let code = [
            0x70, 3, 0x7a, 0x18, 3, 0x26, 0x3b, 1, 0x2b, 3, 0x61, 0xf9, 0x7a,
        ];
        assert!(argument_type(&[0], &code) == MethodType::ShortArray);
        let overwritten = [1, 0x2b, 0x18, 3, 0x26, 0x3b, 0x7a];
        assert!(argument_type(&[0], &overwritten) == MethodType::Object);
    }

    #[test]
    fn indirect_paths_do_not_recover_an_overwritten_argument() {
        // The only path to aload_0 takes a backward branch after astore_0.
        let loop_body = [0x70, 7, 0x18, 3, 0x26, 0x3b, 0x7a, 1, 0x2b, 0x70, 0xf9];
        assert!(argument_type(&[0], &loop_body) == MethodType::Object);
        // jsr returns to aload_0 after the subroutine overwrites slot zero.
        let subroutine = [
            0x71, 0, 8, 0x18, 3, 0x26, 0x3b, 0x7a, 0x2c, 1, 0x2b, 0x72, 1,
        ];
        assert!(argument_type(&[0], &subroutine) == MethodType::Object);
        // The handler at offset 13 catches athrow after astore_0.
        let handler = [1, 0, 21, 0x80, 2, 0, 13, 0, 0];
        let caught = [0x70, 8, 0x3b, 0x18, 3, 0x26, 0x3b, 0x7a, 1, 0x2b, 1, 0x93];
        assert!(argument_type(&handler, &caught) == MethodType::Object);
    }

    #[test]
    fn explicit_stores_constrain_the_receiver_below_the_value() {
        // JCVM §7.5.56, §7.5.75, §7.5.77. process passes two references.
        // The static method stores a value into a field on its second argument.
        let link = |store: &[u8], classes: [u16; 2]| {
            let methods = [
                &[0, 2, 0x20, 0xad, 0, 0xad, 1, 0x8d, 0, 2, 0x7a][..],
                &[2, 0x20, 0x19],
                store,
                &[0x7a],
            ]
            .concat();
            let pool = [[2, 0, 0, 0], [2, 0, 0, 1], [6, 0, 0, 11], [2, 0, 9, 0]];
            let fields = classes.map(FieldType::Helper);
            let stored_type = if store[0] == 1 {
                FieldType::Object
            } else {
                FieldType::Short
            };
            let mut starts = [
                (1, Entry::Process),
                (
                    11,
                    Entry::Method(MethodSignature {
                        invocation: Invocation::Static,
                        arguments: Shared::from([MethodType::Object, MethodType::Object]),
                        result: None,
                    }),
                ),
            ];
            recover(
                &methods,
                &mut starts,
                &pool,
                &BTreeMap::from([((0, 0), fields[0]), ((0, 1), fields[1])]),
                0,
                (&[], &BTreeMap::new()),
                Imports::default(),
            )
            .unwrap();
            let Entry::Method(sig) = &starts[1].1 else {
                unreachable!()
            };
            let linkage = Linkage {
                declaring_class: None,
                pool: &pool,
                imports: Imports::default(),
                class_offset: 0,
                field_count: 2,
                interfaces: &Shared::new(InterfaceTable {
                    helper_field_ranges: BTreeMap::from([(9, 0..1)]),
                    ..InterfaceTable::default()
                }),
                helper_fields: &BTreeMap::from([(9, alloc::vec![stored_type])]),
                field_types: Some(&fields),
                static_fields: &[],
                internal_methods: &[(11, sig.clone())],
                constructor_offset: None,
            };
            Program::link_with_locations(
                starts[1].1.clone(),
                &methods[11..],
                &linkage,
                11,
                &[],
                |_, _| Ok(()),
            )
            .unwrap();
            Program::link_with_locations(
                Entry::Process,
                &methods[1..11],
                &linkage,
                1,
                &[],
                |_, _| Ok(()),
            )
        };
        // A null reference or a short constant each occupy one word.
        for store in [
            &[1, 0x87, 3][..],
            &[3, 0x89, 3],
            &[1, 0xb1, 0, 3],
            &[3, 0xb3, 0, 3],
        ] {
            assert!(link(store, [12, 9]).is_ok());
            assert!(matches!(link(store, [9, 12]), Err(Error::Encoding)));
        }
    }

    #[test]
    fn forwards_a_known_field_through_two_methods() {
        // First method forwards a field to the second. The third receives
        // the second method's unmodified argument.
        let mut methods = alloc::vec![
            0, 1, 0, 0xad, 0, 0x8d, 0, 1, 0x7a, 1, 0x10, 0x18, 0x8d, 0, 2, 0x7a, 1, 0x10, 0x7a
        ];
        let pool = [[2, 0, 25, 0], [6, 0, 0, 9], [6, 0, 0, 16]];
        let fields = BTreeMap::from([((25, 0), FieldType::ByteArray)]);
        let entries = |methods: &[u8]| {
            let make = || {
                Entry::Method(MethodSignature {
                    invocation: Invocation::Static,
                    arguments: Shared::from([MethodType::Object]),
                    result: None,
                })
            };
            let mut starts = [(1, Entry::Constructor), (9, make()), (16, make())];
            recover(
                methods,
                &mut starts,
                &pool,
                &fields,
                25,
                (&[], &BTreeMap::new()),
                Imports::default(),
            )
            .unwrap();
            starts.map(|(_, m)| match m {
                Entry::Method(s) => Some(s.arguments[0]),
                _ => None,
            })
        };
        assert!(entries(&methods) == [None, Some(MethodType::Buffer), Some(MethodType::Buffer)]);
        methods[11] = 0x01; // aconst_null supplies no concrete reference type
        assert!(entries(&methods) == [None, Some(MethodType::Buffer), Some(MethodType::Object)]);
    }
}
