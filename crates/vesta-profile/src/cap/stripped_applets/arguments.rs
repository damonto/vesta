//! Infer reference types at internal call sites from linked field declarations.
use super::{signatures::operands, *};

#[derive(Clone, Copy)]
enum Source {
    Unknown,
    Type(MethodType),
    Parameter(usize, usize),
}

// A CAP without Descriptor components still identifies the type of a local
// field when every write agrees. Direct callers can pass that field through
// multiple methods. Collect those constraints before linking their bodies.
pub(in crate::cap) fn recover(
    methods: &[u8],
    starts: &mut [(usize, Entry)],
    pool: &[[u8; 4]],
    fields: &BTreeMap<(u16, u8), FieldType>,
    applet: u16,
    statics: &[(usize, FieldType)],
    imports: Imports,
) -> Result<()> {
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
                let source = if ty == MethodType::Object {
                    Source::Parameter(i, arg)
                } else {
                    Source::Type(ty)
                };
                initial.insert(slot, source);
                slot += if ty == MethodType::Int { 2 } else { 1 };
            }
        }
        scan_locals(code, end, &mut targets, &mut initial)?;
        let mut rest = code;
        let mut stack = Vec::new();
        while !rest.is_empty() {
            let pc = end - rest.len();
            let op = bytes(&mut rest, 1)?[0];
            let args = operands(op, &mut rest)?;
            if targets.contains(&pc) {
                stack.clear();
            }
            match op {
                0x15 | 0x18..=0x1b => {
                    let slot = if op == 0x15 { args[0] } else { op - 0x18 };
                    stack.push(
                        initial
                            .get(&usize::from(slot))
                            .copied()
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
                0x83..=0x86 | 0xa9..=0xb0 => {
                    let receiver = if op < 0xad { stack.pop() } else { None };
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
                        }
                    }
                    stack.clear();
                }
                _ => stack.clear(),
            }
        }
    }
    // Each caller must prove assignability to the same receiver bound.
    for ((i, arg), ty) in required {
        if let (Some(ty), Entry::Method(sig)) = (ty, &mut starts[i].1) {
            if sig.arguments[arg] == MethodType::Object {
                Shared::make_mut(&mut sig.arguments)[arg] = ty;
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
            return Ok(());
        }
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
                &[],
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
