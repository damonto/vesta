//! Recover VM argument and return categories from compact Method bytecode.
use super::*;

pub(super) fn infer(
    methods: &[u8],
    boundaries: &BTreeSet<usize>,
    offset: usize,
    invocation: Invocation,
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
    let arguments = arguments(code, usize::from(count), receiver)?;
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

// A parameter read on a path from entry without a write to the argument
// frame constrains its incoming type. Stop that path on an argument write.
// All edges and types are independently checked by Program::link.
fn arguments(code: &[u8], count: usize, receiver: Option<MethodType>) -> Result<Vec<MethodType>> {
    let mut slots = alloc::vec![None; count];
    if let Some(receiver) = receiver {
        *slots.first_mut().ok_or(Error::Encoding)? = Some((0, receiver));
    }
    let mut remaining = count - usize::from(receiver.is_some());
    let mut edges = alloc::vec![0];
    let mut seen = BTreeSet::new();
    while remaining != 0 {
        let mut pc = edges.pop().ok_or(Error::Unsupported)?;
        while remaining != 0 && seen.insert(pc) {
            let mut rest = code.get(pc..).ok_or(Error::Encoding)?;
            let opcode = bytes(&mut rest, 1)?[0];
            let args = operands(opcode, &mut rest)?;
            let start = pc;
            pc = code.len() - rest.len();

            // A conditional branch constrains the incoming frame on both
            // successors. Goto and switch have no fall-through. The default
            // case is sufficient evidence if it reads the remaining parameters.
            if matches!(opcode, 0x60..=0x71 | 0x73..=0x76 | 0x98..=0xa8) {
                let delta = if opcode <= 0x70 {
                    isize::from(args[0] as i8)
                } else {
                    isize::from(i16::from_be_bytes([args[0], args[1]]))
                };
                edges.push(start.checked_add_signed(delta).ok_or(Error::Encoding)?);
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
                0x28..=0x36 | 0x59..=0x5a | 0x96..=0x97 => {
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

// JCVM §7.5. Switch counts determine byte length without allocating a table.
// Program::link resolves CP references, verifies targets, and checks operands.
fn operands<'a>(opcode: u8, code: &mut &'a [u8]) -> Result<&'a [u8]> {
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

    fn infer_static(code: &[u8]) -> Result<MethodSignature> {
        infer(code, &BTreeSet::from([code.len()]), 0, Invocation::Static)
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
