//! Recover VM argument and return categories from compact Method bytecode.
use super::*;

pub(super) enum CallSites<'a> {
    // A named entry can have no local callers, e.g. a virtual method.
    Referenced(&'a [usize]),
    // No install entry, virtual table entry or constant pool reference.
    Unreferenced,
}

pub(super) fn infer_signature(
    methods: &[u8],
    boundaries: &BTreeSet<usize>,
    offset: usize,
    invocation: Invocation,
    calls: CallSites<'_>,
) -> Result<MethodSignature> {
    let end = *boundaries
        .range(offset + 1..)
        .next()
        .ok_or(Error::Encoding)?;
    let (count, mut code) = match methods.get(offset..end).ok_or(Error::Encoding)? {
        [flags, packed, code @ ..] if flags & 0xf0 == 0 => (packed >> 4, code),
        [0x80, _, args, _, code @ ..] => (*args, code),
        _ => return Err(Error::Unsupported),
    };
    let receiver = match invocation {
        Invocation::Private | Invocation::Virtual(_) => Some(MethodType::This),
        Invocation::HelperPrivate(class)
        | Invocation::HelperConstructor(class)
        | Invocation::HelperVirtual(class, _) => Some(MethodType::Helper(class)),
        Invocation::Static => None,
        _ => return Err(Error::Unsupported),
    };
    let arguments = arguments(code, usize::from(count), receiver, || match calls {
        CallSites::Referenced(sites) => {
            call_suffix(methods, boundaries, sites, usize::from(count)).map(Some)
        }
        CallSites::Unreferenced => Ok(None),
    })?;
    // Program::link checks every return against this first decoded return.
    let result = loop {
        if code.is_empty() {
            return Err(Error::Unsupported);
        }
        let opcode = bytes(&mut code, 1)?[0];
        operands(opcode, &mut code)?;
        match opcode {
            0x77 => break Some(MethodType::Object),
            0x78 => break Some(MethodType::Short),
            0x79 => break Some(MethodType::Int),
            0x7a => break None,
            _ => (),
        }
    };
    if matches!(invocation, Invocation::HelperConstructor(_)) && result.is_some() {
        return Err(Error::Encoding);
    }
    Ok(MethodSignature {
        invocation,
        arguments: arguments.into(),
        result,
    })
}

// A callee can ignore incoming parameters. Recover the trailing argument
// categories from direct pushes, including getfield_a_this, which consumes
// no stack word. Decode from the Method header to skip operand bytes.
// The verifier checks the recovered signature against every reachable call.
fn call_suffix(
    methods: &[u8],
    boundaries: &BTreeSet<usize>,
    calls: &[usize],
    count: usize,
) -> Result<Vec<MethodType>> {
    let mut best = Vec::new();
    let mut previous_call = 0;
    for &call in calls {
        let start = *boundaries
            .range(..call)
            .next_back()
            .ok_or(Error::Encoding)?;
        // Relocations are ordered. A previous invoke ends any run of
        // pushes, so avoid decoding the entire caller again for each site.
        let mut code = if previous_call > start {
            methods.get(previous_call..call).ok_or(Error::Encoding)?
        } else {
            match methods.get(start..call).ok_or(Error::Encoding)? {
                [flags, _, code @ ..] if flags & 0xf0 == 0 => code,
                [0x80, _, _, _, code @ ..] => code,
                _ => continue,
            }
        };
        previous_call = call;
        let mut suffix = Vec::new();
        while !code.is_empty() {
            let op = bytes(&mut code, 1)?[0];
            operands(op, &mut code)?;
            let ty = match op {
                0x01 | 0x15 | 0x18..=0x1b | 0xad => Some(MethodType::Object),
                0x02..=0x08 | 0x10..=0x11 | 0x16 | 0x1c..=0x1f => Some(MethodType::Short),
                _ => None,
            };
            if let Some(ty) = ty {
                suffix.push(ty);
            } else {
                suffix.clear();
            }
        }
        if suffix.len() >= count {
            return Ok(suffix.split_off(suffix.len() - count));
        }
        // Another caller may supply more of the ignored argument words.
        if suffix.len() > best.len() {
            best = suffix;
        }
    }
    if best.is_empty() {
        Err(Error::Unsupported)
    } else {
        Ok(best)
    }
}

// A parameter read on a path from entry without a write to the argument
// frame constrains its incoming type. Stop that path on an argument write.
// All edges and types are independently checked by Program::link.
fn arguments(
    code: &[u8],
    count: usize,
    receiver: Option<MethodType>,
    call_arguments: impl FnOnce() -> Result<Option<Vec<MethodType>>>,
) -> Result<Vec<MethodType>> {
    let mut slots = alloc::vec![None; count];
    if let Some(receiver) = receiver {
        *slots.first_mut().ok_or(Error::Encoding)? = Some((0, receiver));
    }
    let mut remaining = count - usize::from(receiver.is_some());
    let mut edges = alloc::vec![0];
    let mut seen = BTreeSet::new();
    while remaining != 0 {
        let Some(mut pc) = edges.pop() else {
            let Some(suffix) = call_arguments()? else {
                // Without a callable entry the header gives a frame size,
                // not types for unused words. Keep their local indices but
                // leave them uninitialized for full control-flow verification.
                for (index, slot) in slots.iter_mut().enumerate() {
                    slot.get_or_insert((index, MethodType::Unused));
                }
                break;
            };
            for (index, ty) in (count - suffix.len()..count).zip(suffix) {
                if index == 0 && receiver.is_some() && ty == MethodType::Object {
                    continue;
                }
                if slots[index]
                    .replace((index, ty))
                    .is_some_and(|old| old != (index, ty))
                {
                    return Err(Error::Encoding);
                }
            }
            if slots.iter().any(Option::is_none) {
                return Err(Error::Unsupported);
            }
            break;
        };
        while remaining != 0 && seen.insert(pc) {
            let mut rest = code.get(pc..).ok_or(Error::Encoding)?;
            let opcode = bytes(&mut rest, 1)?[0];
            let args = operands(opcode, &mut rest)?;
            let start = pc;
            pc = code.len() - rest.len();

            // A conditional branch constrains the incoming frame on both
            // successors. Goto and switch have no fall-through.
            if matches!(opcode, 0x60..=0x71 | 0x73..=0x76 | 0x98..=0xa8) {
                branch_targets(opcode, args, start, |target| edges.push(target))?;
                if matches!(opcode, 0x70..=0x71 | 0x73..=0x76 | 0xa8) {
                    break;
                }
                continue;
            }

            let (index, ty) = match opcode {
                0x15..=0x17 => {
                    let ty = [MethodType::Object, MethodType::Short, MethodType::Int]
                        [usize::from(opcode - 0x15)];
                    (usize::from(args[0]), ty)
                }
                0x18..=0x1b => (usize::from(opcode - 0x18), MethodType::Object),
                0x1c..=0x1f => (usize::from(opcode - 0x1c), MethodType::Short),
                0x20..=0x23 => (usize::from(opcode - 0x20), MethodType::Int),
                // sinc and iinc read the old local and preserve its type.
                0x59 | 0x96 => (usize::from(args[0]), MethodType::Short),
                0x5a | 0x97 => (usize::from(args[0]), MethodType::Int),
                0x28..=0x36 => {
                    let index = match opcode {
                        0x2b..=0x2e => opcode - 0x2b,
                        0x2f..=0x32 => opcode - 0x2f,
                        0x33..=0x36 => opcode - 0x33,
                        _ => args[0],
                    };
                    if usize::from(index) < count {
                        break;
                    }
                    continue;
                }
                0x72 | 0x77..=0x7a | 0x93 => break,
                _ => continue,
            };
            if index >= count || (index == 0 && receiver.is_some() && ty == MethodType::Object) {
                continue;
            }
            let width = if ty == MethodType::Int { 2 } else { 1 };
            let argument = (index, ty);
            for slot in slots.get_mut(index..index + width).ok_or(Error::Encoding)? {
                match slot.replace(argument) {
                    Some(previous) if previous != argument => return Err(Error::Encoding),
                    None => remaining -= 1,
                    _ => (),
                }
            }
        }
    }
    Ok(slots
        .into_iter()
        .enumerate()
        .filter_map(|(index, slot)| {
            let (start, ty) = slot?;
            (start == index).then_some(ty)
        })
        .collect())
}

// All displacements are relative to the opcode, including each switch case.
pub(super) fn branch_targets(
    opcode: u8,
    args: &[u8],
    start: usize,
    mut edge: impl FnMut(usize),
) -> Result<()> {
    if !matches!(opcode, 0x60..=0x71 | 0x73..=0x76 | 0x98..=0xa8) {
        return Ok(());
    }
    let delta = if opcode <= 0x70 {
        isize::from(args[0] as i8)
    } else {
        isize::from(i16::from_be_bytes([args[0], args[1]]))
    };
    if matches!(opcode, 0x73..=0x76) {
        let (header, width) = match opcode {
            0x73 => (6, 2),
            0x74 => (10, 2),
            0x75 => (4, 4),
            _ => (4, 6),
        };
        for entry in args[header..].chunks_exact(width) {
            let target = i16::from_be_bytes([entry[width - 2], entry[width - 1]]);
            edge(
                start
                    .checked_add_signed(isize::from(target))
                    .ok_or(Error::Encoding)?,
            );
        }
    }
    edge(start.checked_add_signed(delta).ok_or(Error::Encoding)?);
    Ok(())
}

// Applet.install receives a byte array in local zero. Track direct forwarding
// of that reference at internal calls. A jump, handler or stack operation
// ends the run of direct argument pushes. Only specialize a formal when
// every direct call to the method agrees. Program::link checks every use.
pub(super) fn install_buffers(
    methods: &[u8],
    boundaries: &BTreeSet<usize>,
    modules: &[(&[u8], usize)],
    calls: &[(usize, u8, [u8; 4])],
    helpers: &mut [(usize, Entry)],
) -> Result<()> {
    let has_reference_parameter = helpers.iter().any(|(_, entry)| {
        matches!(entry, Entry::Method(sig) if sig.arguments.contains(&MethodType::Object))
    });
    if !has_reference_parameter {
        return Ok(());
    }
    let mut depths = BTreeMap::new();
    for &(_, install) in modules {
        let end = *boundaries
            .range(install + 1..)
            .next()
            .ok_or(Error::Encoding)?;
        let header = if methods[install] & 0x80 == 0 { 2 } else { 4 };
        let start = install + header;
        let code = methods.get(start..end).ok_or(Error::Encoding)?;
        let handlers = methods
            .get(1..1 + usize::from(methods[0]) * 8)
            .ok_or(Error::Encoding)?;
        let mut targets: BTreeSet<_> = handlers
            .as_chunks::<8>()
            .0
            .iter()
            .map(|h| usize::from(u16::from_be_bytes([h[4], h[5]])))
            .collect();
        let mut rest = code;
        let mut overwritten = false;
        while !rest.is_empty() {
            let pc = end - rest.len();
            let op = bytes(&mut rest, 1)?[0];
            let args = operands(op, &mut rest)?;
            if matches!(op, 0x2b | 0x2f | 0x33)
                || matches!(op, 0x28..=0x2a | 0x59..=0x5a | 0x96..=0x97) && args[0] == 0
            {
                overwritten = true;
                break;
            }
            branch_targets(op, args, pc, |t| {
                targets.insert(t);
            })?;
            if op == 0x71 {
                targets.insert(end - rest.len());
            }
        }
        if overwritten {
            continue;
        }
        let mut depth = None;
        let mut rest = code;
        while !rest.is_empty() {
            let pc = end - rest.len();
            let op = bytes(&mut rest, 1)?[0];
            let args = operands(op, &mut rest)?;
            if targets.contains(&pc) {
                depth = None;
            }
            depth = match op {
                0x18 => Some(0usize),
                0x15 if args[0] == 0 => Some(0),
                0x01..=0x23 => depth.map(|n| n + 1),
                0x8c | 0x8d => {
                    if let Some(n) = depth {
                        depths.insert(pc + 1, n);
                    }
                    None
                }
                _ => None,
            };
        }
    }
    let mut candidates = BTreeMap::new();
    for &(operand, op, entry) in calls {
        let [6, 0, hi, lo] = entry else { continue };
        if !matches!(op, 0x8c | 0x8d) {
            continue;
        }
        let offset = usize::from(u16::from_be_bytes([hi, lo]));
        let depth = depths.get(&operand).copied();
        candidates
            .entry(offset)
            .and_modify(|prev| {
                if *prev != depth {
                    *prev = None;
                }
            })
            .or_insert(depth);
    }
    for (offset, entry) in helpers {
        let Entry::Method(sig) = entry else { continue };
        let Some(Some(depth)) = candidates.get(offset) else {
            continue;
        };
        let Some(i) = sig.arguments.len().checked_sub(1 + depth) else {
            continue;
        };
        if sig.arguments[i] == MethodType::Object {
            Shared::make_mut(&mut sig.arguments)[i] = MethodType::Buffer;
        }
    }
    Ok(())
}

// JCVM §7.5. Switch counts determine byte length without allocating a table.
// Program::link resolves CP references, verifies targets, and checks operands.
pub(super) fn operands<'a>(opcode: u8, code: &mut &'a [u8]) -> Result<&'a [u8]> {
    let count = match opcode {
        0..=0x0f
        | 0x18..=0x27
        | 0x2b..=0x3e
        | 0x41..=0x58
        | 0x5b..=0x5f
        | 0x77..=0x7a
        | 0x92..=0x93 => 0,
        0x10
        | 0x12
        | 0x15..=0x17
        | 0x28..=0x2a
        | 0x3f..=0x40
        | 0x60..=0x70
        | 0x72
        | 0x83..=0x8a
        | 0x90
        | 0xad..=0xb0
        | 0xb5..=0xb8 => 1,
        0x11
        | 0x13
        | 0x59..=0x5a
        | 0x71
        | 0x7b..=0x82
        | 0x8b..=0x8d
        | 0x8f
        | 0x91
        | 0x98..=0xac
        | 0xb1..=0xb4 => 2,
        0x94..=0x97 => 3,
        0x14 | 0x8e => 4,
        0x73..=0x76 => {
            let mut table = *code;
            word(&mut table)?; // default branch
            let (entries, width) = match opcode {
                0x73 | 0x74 => {
                    let mut key = || -> Result<i64> {
                        if opcode == 0x73 {
                            Ok(i64::from(i16::from_be_bytes(fixed(&mut table)?)))
                        } else {
                            Ok(i64::from(i32::from_be_bytes(fixed(&mut table)?)))
                        }
                    };
                    let low = key()?;
                    let high = key()?;
                    if high < low {
                        return Err(Error::Encoding);
                    }
                    (
                        usize::try_from(high - low + 1).map_err(|_| Error::Encoding)?,
                        2,
                    )
                }
                _ => (word(&mut table)?, if opcode == 0x75 { 4 } else { 6 }),
            };
            bytes(
                &mut table,
                entries.checked_mul(width).ok_or(Error::Encoding)?,
            )?;
            code.len() - table.len()
        }
        _ => return Err(Error::Unsupported),
    };
    bytes(code, count)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn infer(
        methods: &[u8],
        boundaries: &BTreeSet<usize>,
        offset: usize,
        invocation: Invocation,
    ) -> Result<MethodSignature> {
        infer_signature(
            methods,
            boundaries,
            offset,
            invocation,
            CallSites::Referenced(&[]),
        )
    }

    fn infer_static(code: &[u8]) -> Result<MethodSignature> {
        infer(code, &BTreeSet::from([code.len()]), 0, Invocation::Static)
    }

    #[test]
    fn specializes_only_an_install_buffer_forwarded_at_every_call() {
        fn first_parameter(code: &[u8], calls: &[usize]) -> MethodType {
            let mut methods = alloc::vec![0, 2, 0x30];
            methods.extend_from_slice(code);
            let target = methods.len();
            methods.extend_from_slice(&[2, 0x20, 0x18, 0x1d, 0x25, 0x78]);
            let boundaries = BTreeSet::from([1, target, methods.len()]);
            let signature = infer(&methods, &boundaries, target, Invocation::Static).unwrap();
            let mut helpers = [(target, Entry::Method(signature))];
            let calls: Vec<_> = calls
                .iter()
                .map(|p| (*p + 4, 0x8d, [6, 0, 0, target as u8]))
                .collect();
            install_buffers(&methods, &boundaries, &[(&[], 1)], &calls, &mut helpers).unwrap();
            let Entry::Method(sig) = &helpers[0].1 else {
                unreachable!()
            };
            sig.arguments[0]
        }
        // aload_0; sload_1; invokestatic; sreturn.
        assert!(first_parameter(&[0x18, 0x1d, 0x8d, 0, 0, 0x78], &[2]) == MethodType::Buffer);
        // A second call passes another reference.
        assert!(
            first_parameter(
                &[0x18, 0x1d, 0x8d, 0, 0, 0x3b, 0x01, 0x03, 0x8d, 0, 0, 0x78],
                &[2, 8]
            ) == MethodType::Object
        );
        // A branch can supply the reference already on the stack.
        assert!(
            first_parameter(
                &[0x01, 0x1d, 0x60, 4, 0x3b, 0x18, 0x1d, 0x8d, 0, 0, 0x78],
                &[7]
            ) == MethodType::Object
        );
        // Local zero has been reused.
        assert!(
            first_parameter(&[0x01, 0x2b, 0x18, 0x1d, 0x8d, 0, 0, 0x78], &[4])
                == MethodType::Object
        );
    }

    #[test]
    fn unused_arguments_follow_decoded_call_operands() {
        let code = [
            3, 0x30, 0x18, 0x19, 0x1e, 0x8c, 0, 0, 0x7a, 1, 0x30, 0x18, 0x3b, 0x7a,
        ];
        let bounds = BTreeSet::from([0, 9, code.len()]);
        let sig = infer_signature(
            &code,
            &bounds,
            9,
            Invocation::Private,
            CallSites::Referenced(&[5]),
        )
        .unwrap();
        assert!(
            sig.arguments.as_ref() == [MethodType::This, MethodType::Object, MethodType::Short]
        );
        assert!(matches!(
            infer(&code, &bounds, 9, Invocation::Private),
            Err(Error::Unsupported)
        ));
    }

    #[test]
    fn a_partial_call_suffix_does_not_hide_a_later_complete_call() {
        // A getstatic followed by sconst_0 only proves the last word.
        // The next call directly loads both arguments. The callee ignores both.
        let code = [
            2, 0x10, 0x7b, 0, 0, 3, 0x8d, 0, 1, 0x18, 3, 0x8d, 0, 1, 0x7a, 0, 0x20, 0x7a,
        ];
        let bounds = BTreeSet::from([0, 15, code.len()]);
        let infer = |calls: &[usize]| {
            infer_signature(
                &code,
                &bounds,
                15,
                Invocation::Static,
                CallSites::Referenced(calls),
            )
        };
        assert!(matches!(infer(&[6]), Err(Error::Unsupported)));
        assert!(
            infer(&[6, 11]).unwrap().arguments.as_ref() == [MethodType::Object, MethodType::Short]
        );
    }

    #[test]
    fn increments_read_the_incoming_local_at_its_declared_width() {
        for op in [0x59, 0x5a, 0x96, 0x97] {
            let (words, ty) = if matches!(op, 0x59 | 0x96) {
                (1, MethodType::Short)
            } else {
                (2, MethodType::Int)
            };
            let mut code = alloc::vec![0, words << 4, op, 0, 1];
            if op >= 0x96 {
                code.push(0);
            }
            code.push(0x7a);
            assert!(infer_static(&code).unwrap().arguments.as_ref() == [ty]);
        }
        assert!(matches!(
            infer_static(&[0, 0x10, 0x5a, 0, 1, 0x7a]),
            Err(Error::Encoding)
        ));
        assert!(matches!(
            infer_static(&[1, 0x10, 3, 0x2f, 0x59, 0, 1, 0x7a]),
            Err(Error::Unsupported)
        ));
    }

    #[test]
    fn reads_argument_slots_independently_of_load_order() {
        // Extended frame: sload_2; iload_0. The int occupies slots zero and one.
        let sig = infer_static(&[0x80, 3, 3, 0, 0x1e, 0x20, 0x3c, 0x78]).unwrap();
        assert!(sig.arguments.as_ref() == [MethodType::Int, MethodType::Short]);
        assert!(sig.result == Some(MethodType::Short));
    }

    #[test]
    fn derives_return_category_only_from_return_instructions() {
        // Both bytes of goto_w's displacement can resemble return instructions.
        assert!(matches!(
            infer_static(&[0, 0, 0xa8, 0x78, 0x79]),
            Err(Error::Unsupported)
        ));
        // An exception on the other branch can follow the normal return.
        let sig = infer_static(&[1, 0, 0x03, 0x60, 4, 0x03, 0x78, 0x01, 0x93]).unwrap();
        assert!(sig.result == Some(MethodType::Short));
    }

    #[test]
    fn skips_switch_offsets_even_when_they_resemble_return_instructions() {
        let bytes = [0x73, 0, 0, 0, 4, 0, 4, 0, 0x79];
        let mut method = alloc::vec![1, 0];
        method.extend_from_slice(&bytes);
        assert!(matches!(infer_static(&method), Err(Error::Unsupported)));
        method.push(0x7a);
        assert!(infer_static(&method).unwrap().result.is_none());
        assert!(matches!(
            infer_static(&[1, 0, 0x76, 0, 0, 0xff, 0xff, 0x7a]),
            Err(Error::Encoding)
        ));
    }

    #[test]
    fn follows_conditional_targets_and_ignores_writes_to_scratch_slots() {
        // sload_0; ifeq L; sconst_0; sreturn; L: sconst_0; sstore_2; sload_1; sreturn.
        let sig =
            infer_static(&[1, 0x21, 0x1c, 0x60, 4, 0x03, 0x78, 0x03, 0x31, 0x1d, 0x78]).unwrap();
        assert!(sig.arguments.as_ref() == [MethodType::Short, MethodType::Short]);
        assert!(matches!(
            infer_static(&[1, 0x10, 0x70, 0]),
            Err(Error::Unsupported)
        ));
    }

    #[test]
    fn follows_switch_cases_when_default_returns_without_reading_an_argument() {
        for (opcode, keys) in [
            (0x73, &[0, 0, 0, 0][..]),
            (0x74, &[0; 8][..]),
            (0x75, &[0, 1, 0, 0][..]),
            (0x76, &[0, 1, 0, 0, 0, 0][..]),
        ] {
            let default = (5 + keys.len()) as u8;
            let constant = if matches!(opcode, 0x74 | 0x76) {
                0x0a
            } else {
                0x03
            };
            let mut code = alloc::vec![2, 0x10, constant, opcode, 0, default];
            code.extend_from_slice(keys);
            code.extend_from_slice(&[0, default + 2, 0x03, 0x78, 0x1c, 0x78]);
            assert!(infer_static(&code).unwrap().arguments.as_ref() == [MethodType::Short]);
        }
    }

    #[test]
    fn does_not_read_an_operand_as_an_argument_or_reuse_a_stored_local() {
        // The operand of dup_x resembles sload_0.
        assert!(matches!(
            infer_static(&[1, 0x10, 0x3f, 0x1c, 0x7a]),
            Err(Error::Unsupported)
        ));
        assert!(matches!(
            infer_static(&[1, 0x10, 0x03, 0x2f, 0x1c, 0x78]),
            Err(Error::Unsupported)
        ));
        assert!(matches!(
            infer_static(&[2, 0x30, 0x1d, 0x20, 0x79]),
            Err(Error::Encoding)
        ));
    }
}
