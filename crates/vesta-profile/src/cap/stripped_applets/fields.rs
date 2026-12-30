//! Recover local reference field types from the instructions that assign them.
use super::{signatures::operands, *};

pub(super) fn recover(
    methods: &[u8],
    starts: &[(usize, Entry)],
    pool: &[[u8; 4]],
    access: &MemberAccess,
    imports: Imports,
    applet: u16,
    statics: &mut [(usize, FieldType)],
) -> Result<BTreeMap<(u16, u8), FieldType>> {
    let aid_class = u16::from_be_bytes([imports.framework, 6]);
    let mut static_writes = BTreeMap::new();
    let mut writes = BTreeMap::new();
    let mut targets = handler_targets(methods)?;
    for (index, (start, entry)) in starts.iter().enumerate() {
        let end = starts.get(index + 1).map_or(methods.len(), |e| e.0);
        let code = method_code(methods, *start, end)?;
        let mut parameters = BTreeMap::new();
        // Only the applet constructor has an implicit applet receiver here.
        // scan_locals removes the proof if slot zero is ever overwritten.
        if matches!(entry, Entry::Constructor) {
            parameters.insert(0, FieldType::This);
        }
        if let Entry::Method(sig) = entry {
            let mut slot = 0;
            for &ty in sig.arguments.iter() {
                let field = match ty {
                    MethodType::Helper(class) => Some(FieldType::Helper(class)),
                    MethodType::Interface(id) => Some(FieldType::Interface(id)),
                    MethodType::Buffer => Some(FieldType::ByteArray),
                    MethodType::ShortArray => Some(FieldType::ShortArray),
                    MethodType::BooleanArray => Some(FieldType::BooleanArray),
                    MethodType::IntArray => Some(FieldType::IntArray),
                    _ => None,
                };
                if let Some(field) = field {
                    parameters.insert(slot, field);
                }
                slot += if ty == MethodType::Int { 2 } else { 1 };
            }
        }
        scan_locals(code, end, &mut targets, &mut parameters)?;
        let mut value = None;
        let mut allocation = None;
        let mut constructor_args = None;
        let mut prev = None;
        let mut rest = code;
        while !rest.is_empty() {
            let pc = end - rest.len();
            let op = bytes(&mut rest, 1)?[0];
            let args = operands(op, &mut rest)?;
            if targets.contains(&pc) {
                value = None;
                allocation = None;
                constructor_args = None;
                prev = None;
            }
            let entry = match args {
                [lo] => pool.get(usize::from(*lo)),
                [hi, lo] => pool.get(usize::from(u16::from_be_bytes([*hi, *lo]))),
                _ => None,
            };
            if let (0x87 | 0xb1 | 0xb5, Some(&[2, hi, lo, token])) = (op, entry) {
                if hi < 0x80 && prev != Some(0x01) {
                    writes
                        .entry((u16::from_be_bytes([hi, lo]), token))
                        .and_modify(|other| {
                            if *other != value {
                                *other = None;
                            }
                        })
                        .or_insert(value);
                }
            }
            if let (0x7f, Some(&[5, 0, hi, lo])) = (op, entry) {
                // Alias constant pool entries by image offset. Null is compatible
                // with every reference type, but a branch to putstatic loses the proof.
                if prev != Some(0x01) {
                    static_writes
                        .entry(usize::from(u16::from_be_bytes([hi, lo])))
                        .and_modify(|other| {
                            if *other != value {
                                *other = None;
                            }
                        })
                        .or_insert(value);
                }
            }
            value = match (op, entry) {
                // getstatic_a can initialize an instance alias. Only a local
                // reference with a known array type provides array evidence.
                (0x7b, Some(&[5, 0, hi, lo])) => {
                    let offset = usize::from(u16::from_be_bytes([hi, lo]));
                    statics
                        .binary_search_by_key(&offset, |field| field.0)
                        .ok()
                        .map(|i| statics[i].1)
                        .filter(|ty| ty.array_kind().is_some())
                }
                (0x15 | 0x18..=0x1b, _) => {
                    let slot = if op == 0x15 { args[0] } else { op - 0x18 };
                    parameters.get(&usize::from(slot)).copied()
                }
                (0x8c, Some(&[6, 0, hi, lo])) => {
                    let target = usize::from(u16::from_be_bytes([hi, lo]));
                    constructor_args.and_then(|(class, words)| {
                        if access.callers.get(&target) != Some(&(class, true)) {
                            return None;
                        }
                        let index = starts.binary_search_by_key(&target, |s| s.0).ok()?;
                        let Entry::Method(sig) = &starts[index].1 else {
                            return None;
                        };
                        // Include the receiver in nargs. A matching constructor
                        // must leave the original reference below the arguments.
                        (sig.arguments.len() == words + 1
                            && !sig.arguments.contains(&MethodType::Int))
                        .then_some(FieldType::Helper(class))
                    })
                }
                (0x8c, Some(&[6, package, 6, 0]))
                    if package == imports.framework && constructor_args == Some((aid_class, 3)) =>
                {
                    Some(FieldType::Aid)
                }
                (0x8c, Some(&[6, package, class, token]))
                    if imports.reason_constructor_token(package, class) == Some(token) =>
                {
                    let class = u16::from_be_bytes([package, class]);
                    (constructor_args == Some((class, 1))).then_some(FieldType::Helper(class))
                }
                (0x90, _) => match args {
                    [10] => Some(FieldType::BooleanArray),
                    [11] => Some(FieldType::ByteArray),
                    [12] => Some(FieldType::ShortArray),
                    [13] if imports.scalar_int => Some(FieldType::IntArray),
                    _ => None,
                },
                // Match anewarray's component resolution in the instruction linker.
                (0x91, Some(&[1, hi, lo, 0])) => {
                    let class = u16::from_be_bytes([hi, lo]);
                    imports.reference_type(class, applet).ok().map(|component| {
                        if component == MethodType::Object {
                            FieldType::ObjectArray
                        } else {
                            FieldType::TypedArray(class)
                        }
                    })
                }
                (0x94, _) => match args {
                    [0, hi, lo] => match pool.get(usize::from(u16::from_be_bytes([*hi, *lo]))) {
                        Some(&[1, hi, lo, 0]) => {
                            let class = u16::from_be_bytes([hi, lo]);
                            match imports.reference_type(class, applet) {
                                Ok(MethodType::This) => Some(FieldType::This),
                                Ok(MethodType::Interface(id)) => Some(FieldType::Interface(id)),
                                Ok(MethodType::Helper(id)) => Some(FieldType::Helper(id)),
                                _ => None,
                            }
                        }
                        _ => None,
                    },
                    _ => None,
                },
                (0x8d, Some(&[6, 0, hi, lo])) => {
                    let target = usize::from(u16::from_be_bytes([hi, lo]));
                    starts
                        .binary_search_by_key(&target, |s| s.0)
                        .ok()
                        .and_then(|i| match &starts[i].1 {
                            Entry::Method(sig)
                                if sig.invocation == Invocation::Static
                                    && sig.result == Some(MethodType::Buffer) =>
                            {
                                Some(FieldType::ByteArray)
                            }
                            _ => None,
                        })
                }
                (0x8d, Some(&[6, p, 16, 0])) if Some(p) == imports.toolkit => {
                    Some(FieldType::Interface(u16::from_be_bytes([p, 9])))
                }
                (0x8d, Some(&[6, p, 3, 0..=2])) if Some(p) == imports.uicc_access => {
                    Some(FieldType::Interface(u16::from_be_bytes([p, 0])))
                }
                (0x8d, Some(&[6, p, 14, 0])) if Some(p) == imports.security => {
                    Some(FieldType::RandomData)
                }
                (0x8d, Some(&[6, p, c @ 1, 0 | 2] | &[6, p, c @ 2, 0]))
                    if Some(p) == imports.crypto =>
                {
                    Some(FieldType::Helper(u16::from_be_bytes([p, c])))
                }
                (0x8d, Some(&[6, p, 8, token])) if p == imports.framework => match token {
                    12 => Some(FieldType::BooleanArray),
                    13 => Some(FieldType::ByteArray),
                    14 => Some(FieldType::ObjectArray),
                    15 => Some(FieldType::ShortArray),
                    _ => None,
                },
                _ => None,
            };
            // JCVM §§7.5.17, 7.5.55. Count argument words above the duplicated
            // receiver until invokespecial. The verifier checks their types.
            constructor_args = match op {
                0x3d => allocation.map(|class| (class, 0usize)),
                0x01..=0x08
                | 0x10..=0x11
                | 0x15..=0x16
                | 0x18..=0x1f
                | 0x7b..=0x7d
                | 0xad..=0xaf => constructor_args.map(|(class, words)| (class, words + 1)),
                0x25 | 0x41 | 0x43 => constructor_args
                    .filter(|&(_, words)| words >= 2)
                    .map(|(class, words)| (class, words - 1)),
                0x5b | 0x83..=0x85 | 0x92 | 0xa9..=0xab => {
                    constructor_args.filter(|&(_, words)| words >= 1)
                }
                _ => None,
            };
            allocation = match (op, entry) {
                (0x8f, Some(&[1, hi, lo, 0])) => Some(u16::from_be_bytes([hi, lo])),
                _ => None,
            };
            prev = Some(op);
        }
    }
    for (offset, ty) in statics {
        if *ty == FieldType::Object {
            if let Some(Some(
                reference @ (FieldType::This
                | FieldType::Interface(_)
                | FieldType::ByteArray
                | FieldType::BooleanArray
                | FieldType::ShortArray
                | FieldType::IntArray),
            )) = static_writes.get(offset)
            {
                *ty = *reference;
            }
        }
    }
    Ok(writes
        .into_iter()
        .filter_map(|(field, ty)| Some((field, ty?)))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn single(code: &[u8]) -> Result<Option<FieldType>> {
        let mut methods = alloc::vec![0, 3, 0x10];
        methods.extend_from_slice(code);
        let pool = [[2, 0, 20, 0]];
        Ok(recover(
            &methods,
            &[(1, Entry::Constructor)],
            &pool,
            &MemberAccess::default(),
            Imports::default(),
            20,
            &mut [],
        )?
        .get(&(20, 0))
        .copied())
    }

    #[test]
    fn instance_alias_requires_a_known_local_array_type() {
        let alias = |source, ty| {
            let methods = [0, 2, 0x10, 0x18, 0x7b, 0, 1, 0x87, 0, 0x7a];
            recover(
                &methods,
                &[(1, Entry::Constructor)],
                &[[2, 0, 20, 0], source],
                &MemberAccess::default(),
                Imports::default(),
                20,
                &mut [(2, ty)],
            )
            .unwrap()
            .get(&(20, 0))
            .copied()
        };
        for ty in [
            FieldType::ByteArray,
            FieldType::BooleanArray,
            FieldType::ShortArray,
            FieldType::IntArray,
        ] {
            assert_eq!(alias([5, 0, 0, 2], ty), Some(ty));
        }
        assert_eq!(alias([5, 0x80, 0, 2], FieldType::ByteArray), None);
        assert_eq!(alias([5, 0, 0, 0], FieldType::ByteArray), None);
        assert_eq!(alias([5, 0, 0, 2], FieldType::Object), None);
    }

    #[test]
    fn identical_array_writes_include_nullable_fields() {
        assert_eq!(
            single(&[0x03, 0x90, 11, 0xb5, 0, 0x01, 0xb5, 0, 0x7a]),
            Ok(Some(FieldType::ByteArray))
        );
    }

    #[test]
    fn aid_field_requires_a_duplicated_receiver_and_three_arguments() {
        let field = |setup: &[u8], constructor| {
            let mut methods = alloc::vec![0, 7, 0x10];
            methods.extend_from_slice(setup);
            methods.extend_from_slice(&[0x8c, 0, 1, 0xb5, 2, 0x7a]);
            let pool = [
                [1, 0x80, 6, 0],
                constructor,
                [2, 0, 20, 0],
                [5, 0, 0, 0],
                [2, 0, 20, 1],
            ];
            recover(
                &methods,
                &[(1, Entry::Constructor)],
                &pool,
                &MemberAccess::default(),
                Imports {
                    framework: 0x80,
                    ..Imports::default()
                },
                20,
                &mut [],
            )
            .unwrap()
            .get(&(20, 0))
            .copied()
        };
        let init = [6, 0x80, 6, 0];
        // new AID, dup, static buffer, zero, buffer.length converted to byte.
        let setup = [0x8f, 0, 0, 0x3d, 0x7b, 0, 3, 0x03, 0x7b, 0, 3, 0x92, 0x5b];
        assert_eq!(field(&setup, init), Some(FieldType::Aid));
        // Read the length from a byte array using a computed index.
        assert_eq!(
            field(
                &[0x8f, 0, 0, 0x3d, 0xad, 4, 0x04, 0xad, 4, 0x03, 0x04, 0x41, 0x25],
                init
            ),
            Some(FieldType::Aid)
        );
        assert_eq!(field(&setup, [6, 0x81, 6, 0]), None);
        assert_eq!(field(&setup[..8], init), None);
        assert_eq!(field(&[0x8f, 0, 0, 0xad, 4, 3, 4], init), None);
        // A unary operation without an argument would consume the receiver.
        assert_eq!(field(&[0x8f, 0, 0, 0x3d, 0x92, 0xad, 4, 3, 4], init), None);
        // A branch entering just after dup invalidates the allocation evidence.
        assert_eq!(
            field(&[0x03, 0x60, 6, 0x8f, 0, 0, 0x3d, 0xad, 4, 3, 4], init),
            None
        );
    }

    #[test]
    fn exception_fields_accept_a_reason_loaded_from_an_instance_or_static_field() {
        let inferred = |setup: &[u8], constructor| {
            let methods = [
                &[0, 3, 0x10, 0x8f, 0, 0][..],
                setup,
                &[0x8c, 0, 1, 0xb5, 4, 0x7a],
            ]
            .concat();
            let pool = [
                [1, 0x81, 13, 0],
                constructor,
                [2, 0, 20, 0],
                [5, 0, 0, 2],
                [2, 0, 20, 1],
            ];
            recover(
                &methods,
                &[(1, Entry::Constructor)],
                &pool,
                &MemberAccess::default(),
                Imports {
                    toolkit: Some(0x81),
                    ..Imports::default()
                },
                20,
                &mut [(2, FieldType::Short)],
            )
            .unwrap()
            .get(&(20, 1))
            .copied()
        };
        let constructor = [6, 0x81, 13, 0];
        for setup in [
            &[0x3d, 0xaf, 2][..],
            &[0x3d, 0x18, 0x85, 2],
            &[0x3d, 0x7d, 0, 3],
        ] {
            assert_eq!(
                inferred(setup, constructor),
                Some(FieldType::Helper(0x810d))
            );
            assert_eq!(inferred(&setup[1..], constructor), None);
            assert_eq!(inferred(setup, [6, 0x81, 13, 1]), None);
        }
    }

    #[test]
    fn initialized_helper_requires_a_matching_constructor() {
        let field = |setup: &[u8], owner, constructor, args: &[MethodType]| {
            let arguments = [&[MethodType::Helper(owner)][..], args].concat();
            let methods = [
                &[
                    0,
                    0,
                    (arguments.len() as u8) << 4,
                    0x7a,
                    5,
                    0x13,
                    0x8f,
                    0,
                    0,
                ][..],
                setup,
                &[0x8c, 0, 1, 0xb5, 2, 0x7a],
            ]
            .concat();
            let pool = [[1, 0, 9, 0], [6, 0, 0, 1], [2, 0, 20, 0]];
            let mut access = MemberAccess::default();
            access.callers.insert(1, (owner, constructor));
            let init = Entry::Method(MethodSignature {
                invocation: Invocation::HelperConstructor(owner),
                arguments: arguments.into(),
                result: None,
            });
            recover(
                &methods,
                &[(1, init), (4, Entry::Constructor)],
                &pool,
                &access,
                Imports::default(),
                20,
                &mut [],
            )
            .unwrap()
            .get(&(20, 0))
            .copied()
        };
        use MethodType::{Object, Short};
        for (setup, args) in [
            (&[0x3d][..], &[][..]),
            (&[0x3d, 1, 1], &[Object, Object]),
            (&[0x3d, 0xad, 2, 1], &[Object, Object]),
            (&[0x3d, 3, 0x10, 1, 0x11, 0, 1], &[Short, Short, Short]),
            (&[0x3d, 0x1d], &[Short]),
            (&[0x3d, 0x19, 0x1e], &[Object, Short]),
            (&[0x3d, 0x15, 1, 0x16, 2], &[Object, Short]),
        ] {
            assert_eq!(field(setup, 9, true, args), Some(FieldType::Helper(9)));
            assert_eq!(field(setup, 9, false, args), None);
            assert_eq!(field(setup, 10, true, args), None);
            // No duplicate remains to supply the field value.
            assert_eq!(field(&setup[1..], 9, true, args), None);
        }
        assert_eq!(field(&[0x3d, 0x1d], 9, true, &[]), None);
        assert_eq!(field(&[0x3d, 0x1d], 9, true, &[Short, Short]), None);
    }

    #[test]
    fn a_local_static_byte_array_result_supplies_a_field() {
        let methods = [0, 1, 0, 1, 0x77, 1, 0x10, 0x8d, 0, 0, 0xb5, 1, 0x7a];
        for (ty, expected) in [
            (MethodType::Buffer, Some(FieldType::ByteArray)),
            (MethodType::Object, None),
        ] {
            let getter = Entry::Method(MethodSignature {
                invocation: Invocation::Static,
                arguments: [].into(),
                result: Some(ty),
            });
            let fields = recover(
                &methods,
                &[(1, getter), (5, Entry::Constructor)],
                &[[6, 0, 0, 1], [2, 0, 20, 0]],
                &MemberAccess::default(),
                Imports::default(),
                20,
                &mut [],
            )
            .unwrap();
            assert_eq!(fields.get(&(20, 0)).copied(), expected);
        }
    }

    #[test]
    fn reference_array_fields_follow_the_class_reference() {
        let field = |component| {
            let pool = [[2, 0, 20, 0], component];
            let methods = [0, 1, 0x10, 3, 0x91, 0, 1, 0xb5, 0, 0x7a];
            recover(
                &methods,
                &[(1, Entry::Constructor)],
                &pool,
                &MemberAccess::default(),
                Imports {
                    java_lang: Some(0x80),
                    ..Imports::default()
                },
                20,
                &mut [],
            )
            .unwrap()
            .get(&(20, 0))
            .copied()
        };
        assert_eq!(field([1, 0, 9, 0]), Some(FieldType::TypedArray(9)));
        assert_eq!(field([1, 0x80, 0, 0]), Some(FieldType::ObjectArray));
        assert_eq!(field([1, 0x81, 0, 0]), None);
        assert_eq!(field([2, 0, 9, 0]), None);
        assert_eq!(field([1, 0, 9, 1]), None);
    }

    #[test]
    fn static_applet_requires_an_unchanged_constructor_receiver() {
        let field = |entry, code: &[u8]| {
            let methods = [&[0, 2, 0x11][..], code, &[0x7f, 0, 0, 0x7a]].concat();
            let mut statics = [(0, FieldType::Object)];
            recover(
                &methods,
                &[(1, entry)],
                &[[5, 0, 0, 0], [5, 0, 0, 0]],
                &MemberAccess::default(),
                Imports::default(),
                20,
                &mut statics,
            )
            .unwrap();
            statics[0].1
        };
        use FieldType::{Object, This};
        assert_eq!(field(Entry::Constructor, &[0x18]), This);
        assert_eq!(field(Entry::Constructor, &[0x15, 0]), This);
        assert_eq!(field(Entry::Install, &[0x18]), Object);
        // An alias may clear the static, but cannot assign an unrelated type.
        assert_eq!(field(Entry::Constructor, &[0x18, 0x7f, 0, 1, 1]), This);
        assert_eq!(
            field(Entry::Constructor, &[0x18, 0x7f, 0, 1, 3, 0x90, 11]),
            Object
        );
        assert_eq!(field(Entry::Constructor, &[1, 0x2b, 0x18]), Object);
        // A branch to putstatic can bypass the receiver load.
        assert_eq!(field(Entry::Constructor, &[1, 3, 0x60, 3, 0x18]), Object);
    }

    #[test]
    fn native_static_requires_a_recognized_factory_and_consistent_writes() {
        let field = |factory, other: &[u8]| {
            let pool = [factory, [5, 0, 0, 2], [5, 0, 0, 2]];
            let methods = [
                &[0, 1, 0x10, 0x8d, 0, 0, 0x7f, 0, 1][..],
                other,
                &[0x7f, 0, 2, 0x7a],
            ]
            .concat();
            let mut statics = [(2, FieldType::Object)];
            recover(
                &methods,
                &[(1, Entry::Constructor)],
                &pool,
                &MemberAccess::default(),
                Imports {
                    toolkit: Some(0x81),
                    uicc_access: Some(0x82),
                    ..Imports::default()
                },
                20,
                &mut statics,
            )
            .unwrap();
            statics[0].1
        };
        use FieldType::{Interface, Object};
        let registry = [6, 0x81, 16, 0];
        assert_eq!(field(registry, &[1]), Interface(0x8109));
        assert_eq!(field([6, 0x82, 3, 0], &[1]), Interface(0x8200));
        assert_eq!(field([6, 0x83, 16, 0], &[1]), Object);
        assert_eq!(field(registry, &[3, 0x90, 11]), Object);
    }

    #[test]
    fn static_arrays_require_consistent_writes_to_the_same_image_offset() {
        let field = |initial, second: &[u8]| {
            // makeTransientShortArray followed by a store through an alias.
            let pool = [[6, 0x80, 8, 15], [5, 0, 0, 4], [5, 0, 0, 4]];
            let methods = [
                &[0, 2, 0x10, 4, 4, 0x8d, 0, 0, 0x7f, 0, 1][..],
                second,
                &[0x7f, 0, 2, 0x7a],
            ]
            .concat();
            let mut statics = [(4, initial)];
            recover(
                &methods,
                &[(1, Entry::Constructor)],
                &pool,
                &MemberAccess::default(),
                Imports {
                    framework: 0x80,
                    ..Imports::default()
                },
                20,
                &mut statics,
            )
            .unwrap();
            statics[0].1
        };
        use FieldType::{ByteArray, Object, ShortArray};
        assert_eq!(field(Object, &[1]), ShortArray);
        assert_eq!(field(Object, &[3, 0x90, 12]), ShortArray);
        assert_eq!(field(Object, &[3, 0x90, 11]), Object);
        assert_eq!(field(Object, &[0x19]), Object);
        assert_eq!(field(ByteArray, &[1]), ByteArray);
        // A branch directly to putstatic bypasses the last allocation.
        assert_eq!(field(Object, &[1, 3, 0x60, 5, 3, 0x90, 12]), Object);
    }

    #[test]
    fn conflicting_or_ambiguous_writes_keep_the_erased_field() {
        assert_eq!(
            single(&[0x03, 0x90, 11, 0xb5, 0, 0x03, 0x90, 12, 0xb5, 0, 0x7a]),
            Ok(None)
        );
        // The branch can enter the store without executing newarray.
        assert_eq!(
            single(&[0x01, 0x03, 0x60, 5, 0x03, 0x90, 11, 0xb5, 0, 0x7a]),
            Ok(None)
        );
    }
}
