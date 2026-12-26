//! Recover local helper references passed through fields, locals and returns.
use super::{signatures::operands, *};

// (Method component offset, local variable slot) -> inferred reference type.
pub(super) type LocalTypes = BTreeMap<(usize, usize), MethodType>;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Slot {
    Receiver(u16),
    Bytes,
    Null,
    JoinedLocal(usize, usize),
    Static(usize),
    Field(u16, u8),
    Result(usize),
}

impl Slot {
    // JCVM §§6.8, 7.5. Resolve local field and static method references
    // by their targets, since multiple constant pool entries may alias.
    fn decode(start: usize, op: u8, args: &[u8], pool: &[[u8; 4]]) -> Option<Self> {
        if op == 0x77 {
            return Some(Self::Result(start));
        }
        let index = match args {
            [lo] => usize::from(*lo),
            [hi, lo] => usize::from(u16::from_be_bytes([*hi, *lo])),
            _ => return None,
        };
        match (op, *pool.get(index)?) {
            (0x7b | 0x7f, [5, 0, hi, lo]) => {
                Some(Self::Static(usize::from(u16::from_be_bytes([hi, lo]))))
            }
            (0x83 | 0x87 | 0xa9 | 0xad | 0xb1 | 0xb5, [2, hi, lo, token]) if hi < 0x80 => {
                Some(Self::Field(u16::from_be_bytes([hi, lo]), token))
            }
            (0x8d, [6, 0, hi, lo]) => Some(Self::Result(usize::from(u16::from_be_bytes([hi, lo])))),
            _ => None,
        }
    }
}

// Propagate helper identities through direct copies. Program::link checks
// every assignment and return against the resulting candidate types.
pub(super) fn recover(
    methods: &[u8],
    starts: &mut [(usize, Entry)],
    pool: &[[u8; 4]],
    statics: &mut [(usize, FieldType)],
    helpers: &mut BTreeMap<u16, Vec<FieldType>>,
    imports: Imports,
) -> Result<LocalTypes> {
    let virtuals: BTreeMap<_, _> = starts
        .iter()
        .filter_map(|(at, entry)| {
            let Entry::Method(sig) = entry else {
                return None;
            };
            let Invocation::Virtual(token) = sig.invocation else {
                return None;
            };
            Some((token, *at))
        })
        .collect();
    let mut edges: BTreeMap<Slot, Vec<Slot>> = BTreeMap::new();
    let mut pending = alloc::vec![(Slot::Bytes, Some(MethodType::Buffer))];
    for &(offset, ty) in statics.iter() {
        if ty == FieldType::ByteArray {
            pending.push((Slot::Static(offset), Some(MethodType::Buffer)));
        }
    }
    let mut targets = handler_targets(methods)?;
    for (i, (start, entry)) in starts.iter().enumerate() {
        let end = starts.get(i + 1).map_or(methods.len(), |s| s.0);
        let mut code = method_code(methods, *start, end)?;
        let mut locals = BTreeMap::new();
        let mut argument_words = if matches!(entry, Entry::Process) {
            2
        } else {
            usize::MAX
        };
        if let Entry::Method(sig) = entry {
            argument_words = sig
                .arguments
                .iter()
                .map(|ty| if *ty == MethodType::Int { 2 } else { 1 })
                .sum();
            if let Some(&MethodType::Helper(class)) = sig.arguments.first() {
                locals.insert(0, Slot::Receiver(class));
                pending.push((Slot::Receiver(class), Some(MethodType::Helper(class))));
            }
        }
        let mut unchanged = locals.clone();
        scan_locals(code, end, &mut targets, &mut unchanged)?;
        let mut previous = None;
        while !code.is_empty() {
            let pc = end - code.len();
            let op = bytes(&mut code, 1)?[0];
            let args = operands(op, &mut code)?;
            // A local aliases its latest direct source only within this
            // block. At a join even the receiver may have been overwritten.
            if targets.contains(&pc) {
                previous = None;
                locals.clone_from(&unchanged);
            }
            arguments::invalidate_local(op, args, &mut locals);
            match op {
                0x3d => {} // dup preserves the source of the top word.
                0x8b | 0x8d => {
                    let cp = usize::from(u16::from_be_bytes([args[0], args[1]]));
                    previous = match pool.get(cp) {
                        // APDU.getBuffer and UICCPlatform.getTheVolatileByteArray.
                        Some(&[3, p, 10, 1]) if op == 0x8b && p == imports.framework => {
                            Some(Slot::Bytes)
                        }
                        Some(&[6, p, 1, 0]) if op == 0x8d && Some(p) == imports.uicc_system => {
                            Some(Slot::Bytes)
                        }
                        _ if op == 0x8d => Slot::decode(*start, op, args, pool),
                        Some([3, hi, lo, token])
                            if *hi < 0x80
                                && !helpers.contains_key(&u16::from_be_bytes([*hi, *lo])) =>
                        {
                            virtuals.get(token).copied().map(Slot::Result)
                        }
                        _ => None,
                    };
                }
                0x01 => previous = Some(Slot::Null),
                0x90 if args == [11] => previous = Some(Slot::Bytes),
                0x15 | 0x18..=0x1b => {
                    let index = if op == 0x15 { args[0] } else { op - 0x18 };
                    let index = usize::from(index);
                    // At a loop header, the initial value and the back edge
                    // can both prove the same helper class. Arguments also
                    // have an incoming value, so only merge non-parameters.
                    previous = locals.get(&index).copied().or_else(|| {
                        (index >= argument_words).then_some(Slot::JoinedLocal(*start, index))
                    });
                }
                0x28 | 0x2b..=0x2e => {
                    let index = if op == 0x28 { args[0] } else { op - 0x2b };
                    let index = usize::from(index);
                    let joined = Slot::JoinedLocal(*start, index);
                    if let Some(source) = previous.take() {
                        locals.insert(index, source);
                        if index >= argument_words {
                            edges.entry(source).or_default().push(joined);
                        }
                    } else if index >= argument_words {
                        // An unrecognized store kills the cross-block proof.
                        pending.push((joined, None));
                    }
                }
                0x7f | 0x87 | 0xb1 | 0xb5 | 0x77 => {
                    if let (Some(source), Some(dest)) =
                        (previous.take(), Slot::decode(*start, op, args, pool))
                    {
                        edges.entry(source).or_default().push(dest);
                    }
                }
                _ => previous = Slot::decode(*start, op, args, pool),
            }
        }
    }

    // Each slot changes at most twice, from unseen to a class, then to
    // ambiguous. Propagate ambiguity even through a previously visited cycle.
    let mut types: BTreeMap<Slot, Option<MethodType>> = BTreeMap::new();
    while let Some((slot, ty)) = pending.pop() {
        let value = match types.get(&slot) {
            Some(old) if old.is_none() || *old == ty => continue,
            Some(_) => None,
            None => ty,
        };
        types.insert(slot, value);
        for &next in edges.get(&slot).into_iter().flatten() {
            pending.push((next, value));
        }
    }
    let mut locals = BTreeMap::new();
    for (slot, ty) in types {
        let Some(bound) = ty else { continue };
        let field = match slot {
            Slot::Static(offset) => statics
                .binary_search_by_key(&offset, |f| f.0)
                .ok()
                .map(|i| &mut statics[i].1),
            Slot::Field(owner, token) => helpers
                .get_mut(&owner)
                .and_then(|f| f.get_mut(usize::from(token))),
            Slot::Result(offset) => {
                let i = starts
                    .binary_search_by_key(&offset, |s| s.0)
                    .map_err(|_| Error::Encoding)?;
                if let Entry::Method(sig) = &mut starts[i].1 {
                    if sig.result == Some(MethodType::Object) {
                        sig.result = Some(bound);
                    }
                }
                continue;
            }
            Slot::JoinedLocal(start, index) => {
                locals.insert((start, index), bound);
                continue;
            }
            Slot::Bytes | Slot::Null | Slot::Receiver(_) => continue,
        };
        if let (Some(ty @ FieldType::Object), MethodType::Helper(class)) = (field, bound) {
            *ty = FieldType::Helper(class);
        }
    }
    Ok(locals)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn helper(class: u16) -> Entry {
        Entry::Method(MethodSignature {
            invocation: Invocation::HelperPrivate(class),
            arguments: Shared::from([MethodType::Helper(class)]),
            result: None,
        })
    }

    #[test]
    fn propagates_class_and_conflicts_through_a_field_cycle_and_static_calls() {
        // Two callers publish this to the same static via different CP entries.
        // The second also copies the static through a local to a helper field,
        // then back. A getter reads the static and a wrapper returns its result.
        let methods = [
            0, 1, 0x10, 0x18, 0x7f, 0, 0, 0x7a, 1, 0x11, 0x18, 0x7f, 0, 1, 0x7b, 0, 0, 0x2c, 0x19,
            0xb5, 2, 0xad, 2, 0x7f, 0, 1, 0x7a, 1, 0, 0x7b, 0, 1, 0x77, 1, 0, 0x8d, 0, 3, 0x77,
        ];
        let pool = [[5, 0, 0, 6], [5, 0, 0, 6], [2, 0, 9, 0], [6, 0, 0, 27]];
        let getter = || {
            Entry::Method(MethodSignature {
                invocation: Invocation::Static,
                arguments: [].into(),
                result: Some(MethodType::Object),
            })
        };
        for (owner, field, result) in [
            (9, FieldType::Helper(9), MethodType::Helper(9)),
            (10, FieldType::Object, MethodType::Object),
        ] {
            let mut starts = [
                (1, helper(owner)),
                (8, helper(9)),
                (27, getter()),
                (33, getter()),
            ];
            let mut statics = [(6, FieldType::Object)];
            let mut helpers =
                BTreeMap::from([(9, alloc::vec![FieldType::Object]), (10, Vec::new())]);
            recover(
                &methods,
                &mut starts,
                &pool,
                &mut statics,
                &mut helpers,
                Imports::default(),
            )
            .unwrap();
            assert_eq!(statics[0].1, field);
            assert_eq!(helpers[&9][0], field);
            for (_, entry) in &starts[2..] {
                let Entry::Method(sig) = entry else {
                    unreachable!()
                };
                assert!(sig.result == Some(result));
            }
        }
    }

    #[test]
    fn process_tracks_byte_arrays_from_recognized_packages_and_static_fields() {
        let methods = [
            0, 2, 0x23, 0x19, 0x8b, 0, 0, 0x3d, 0x2d, 0x3b, 0x8d, 0, 1, 0x2e, 0x7b, 0, 2, 0x28, 4,
            0x7a,
        ];
        let imports = Imports {
            framework: 0x80,
            uicc_system: Some(0x81),
            ..Imports::default()
        };
        for (framework, uicc, recognized) in [(0x80, 0x81, true), (0x81, 0x80, false)] {
            let pool = [[3, framework, 10, 1], [6, uicc, 1, 0], [5, 0, 0, 6]];
            let locals = recover(
                &methods,
                &mut [(1, Entry::Process)],
                &pool,
                &mut [(6, FieldType::ByteArray)],
                &mut BTreeMap::new(),
                imports,
            )
            .unwrap();
            for slot in [2, 3] {
                assert!(
                    locals.get(&(1, slot)).copied() == recognized.then_some(MethodType::Buffer)
                );
            }
            assert!(locals.get(&(1, 4)) == Some(&MethodType::Buffer));
        }
    }

    #[test]
    fn reused_local_does_not_publish_the_previous_helper() {
        // Copy this through slot 1, then reuse that slot for a byte array.
        // The first static keeps its helper type, the second has no evidence.
        let methods = [
            0, 1, 0x11, 0x18, 0x2c, 0x19, 0x7f, 0, 0, 3, 0x90, 11, 0x28, 1, 0x15, 1, 0x7f, 0, 1,
            0x7a,
        ];
        let mut statics = [(0, FieldType::Object), (2, FieldType::Object)];
        recover(
            &methods,
            &mut [(1, helper(9))],
            &[[5, 0, 0, 0], [5, 0, 0, 2]],
            &mut statics,
            &mut BTreeMap::new(),
            Imports::default(),
        )
        .unwrap();
        assert_eq!(statics[0].1, FieldType::Helper(9));
        assert_eq!(statics[1].1, FieldType::Object);
    }

    #[test]
    fn merged_local_retains_only_consistent_helper_evidence() {
        // this -> local 1; ifeq join; another value -> local 1;
        // join: aload_1; putstatic_a. A new array invalidates the proof.
        for (source, expected) in [
            (&[0x18][..], FieldType::Helper(9)),
            (&[3, 0x90, 11][..], FieldType::Object),
        ] {
            let methods = [
                &[0, 1, 0x11, 0x18, 0x2c, 3, 0x60, 3 + source.len() as u8][..],
                source,
                &[0x2c, 0x19, 0x7f, 0, 0, 0x7a],
            ]
            .concat();
            let mut statics = [(0, FieldType::Object)];
            recover(
                &methods,
                &mut [(1, helper(9))],
                &[[5, 0, 0, 0]],
                &mut statics,
                &mut BTreeMap::new(),
                Imports::default(),
            )
            .unwrap();
            assert_eq!(statics[0].1, expected);
        }
    }

    #[test]
    fn branch_into_a_store_does_not_prove_the_previous_receiver() {
        // aconst_null; sconst_0; ifeq store; pop; aload_0; store: putstatic_a
        let methods = [0, 2, 0x10, 1, 3, 0x60, 4, 0x3b, 0x18, 0x7f, 0, 0, 0x7a];
        let mut statics = [(0, FieldType::Object)];
        recover(
            &methods,
            &mut [(1, helper(9))],
            &[[5, 0, 0, 0]],
            &mut statics,
            &mut BTreeMap::new(),
            Imports::default(),
        )
        .unwrap();
        assert_eq!(statics[0].1, FieldType::Object);
    }
}
