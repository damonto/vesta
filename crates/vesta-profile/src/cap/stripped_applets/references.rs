//! Recover reference types through fields, locals and returns.
use super::{signatures::operands, *};

// (Method component offset, local variable slot) -> inferred reference type.
pub(super) type LocalTypes = BTreeMap<(usize, usize), MethodType>;

pub(super) struct Recovered {
    pub(super) locals: LocalTypes,
    pub(super) fields: BTreeMap<(u16, u8), FieldType>,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Slot {
    Parameter(usize, usize),
    Interface(u16),
    Bytes,
    Null,
    Unknown,
    JoinedLocal(usize, usize),
    Static(usize),
    Field(u16, u8),
    Result(usize),
}

impl Slot {
    // Identify sources independently of the copy graph. The field pass
    // can prove a constructor's result even if the operand stack was lost.
    fn source_type(
        self,
        starts: &[(usize, Entry)],
        statics: &[(usize, FieldType)],
        fields: &BTreeMap<(u16, u8), FieldType>,
    ) -> Option<MethodType> {
        let field = match self {
            Self::Bytes => return Some(MethodType::Buffer),
            Self::Interface(id) => return Some(MethodType::Interface(id)),
            Self::Parameter(i, arg) => {
                let Entry::Method(sig) = &starts[i].1 else {
                    return None;
                };
                use MethodType::{Buffer, Helper, Interface};
                let ty = sig.arguments[arg];
                return matches!(ty, Helper(_) | Interface(_) | Buffer).then_some(ty);
            }
            Self::Static(offset) => {
                let i = statics.binary_search_by_key(&offset, |f| f.0).ok()?;
                statics[i].1
            }
            Self::Field(owner, token) => *fields.get(&(owner, token))?,
            _ => return None,
        };
        match field {
            FieldType::ByteArray => Some(MethodType::Buffer),
            FieldType::Helper(class) => Some(MethodType::Helper(class)),
            FieldType::Interface(id) => Some(MethodType::Interface(id)),
            _ => None,
        }
    }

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

// The bytecode determines which slots are copied. Only their types can
// change when a call site refines an Object parameter in a later pass.
#[derive(Default)]
pub(super) struct Copies {
    edges: BTreeMap<Slot, Vec<Slot>>,
}

impl Copies {
    fn assign(&mut self, dest: Slot, source: Slot) {
        if source != Slot::Null {
            self.edges.entry(source).or_default().push(dest);
        }
    }

    fn resolve(
        &self,
        starts: &[(usize, Entry)],
        statics: &[(usize, FieldType)],
        fields: &BTreeMap<(u16, u8), FieldType>,
    ) -> BTreeMap<Slot, Option<MethodType>> {
        let mut pending = Vec::new();
        for (&slot, targets) in &self.edges {
            if let Some(ty) = slot.source_type(starts, statics, fields) {
                pending.push((slot, Some(ty)));
            } else if matches!(slot, Slot::Unknown | Slot::Parameter(..)) {
                for &dest in targets {
                    if matches!(dest, Slot::JoinedLocal(..)) {
                        pending.push((dest, None));
                    }
                }
            }
        }
        let mut types = BTreeMap::new();
        self.propagate(&mut types, pending);
        // A byte[] requires a known source for every non-null write. In
        // particular, the verifier reads an unwritten Object field as Object.
        // A helper receiver can instead be identified by its class, with the
        // verifier checking constructor and other untracked writes.
        let mut unknown: Vec<_> = self
            .edges
            .keys()
            .copied()
            .filter(|source| !types.contains_key(source))
            .collect();
        while let Some(source) = unknown.pop() {
            for &dest in self.edges.get(&source).into_iter().flatten() {
                if types.get(&dest) == Some(&Some(MethodType::Buffer)) {
                    types.remove(&dest);
                    unknown.push(dest);
                }
            }
        }
        types
    }

    fn propagate(
        &self,
        types: &mut BTreeMap<Slot, Option<MethodType>>,
        mut pending: Vec<(Slot, Option<MethodType>)>,
    ) {
        // Propagate conflicts even through cycles. A slot changes at most
        // twice, from unseen to a candidate and then to ambiguous.
        while let Some((slot, ty)) = pending.pop() {
            let value = match types.get(&slot) {
                Some(old) if old.is_none() || *old == ty => continue,
                Some(_) => None,
                None => ty,
            };
            types.insert(slot, value);
            for &next in self.edges.get(&slot).into_iter().flatten() {
                pending.push((next, value));
            }
        }
    }
}

pub(super) fn scan(
    methods: &[u8],
    starts: &[(usize, Entry)],
    pool: &[[u8; 4]],
    applet: u16,
    imports: Imports,
) -> Result<Copies> {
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
    let mut copies = Copies::default();
    let mut targets = handler_targets(methods)?;
    for (i, (start, entry)) in starts.iter().enumerate() {
        let end = starts.get(i + 1).map_or(methods.len(), |s| s.0);
        let mut code = method_code(methods, *start, end)?;
        let mut locals = BTreeMap::new();
        let argument_words = match entry {
            Entry::Process => 2,
            Entry::Method(sig) => {
                let mut words = 0;
                for (arg, &ty) in sig.arguments.iter().enumerate() {
                    if !matches!(ty, MethodType::Int | MethodType::Short | MethodType::Unused) {
                        locals.insert(words, Slot::Parameter(i, arg));
                    }
                    words += if ty == MethodType::Int { 2 } else { 1 };
                }
                words
            }
            _ => usize::MAX,
        };
        let mut unchanged = locals.clone();
        scan_locals(code, end, &mut targets, &mut unchanged)?;
        let mut stack = Vec::new();
        while !code.is_empty() {
            let pc = end - code.len();
            let op = bytes(&mut code, 1)?[0];
            let args = operands(op, &mut code)?;
            // A local aliases its latest direct source only within this
            // block. At a join even the receiver may have been overwritten.
            if targets.contains(&pc) {
                stack.clear();
                locals.clone_from(&unchanged);
            }
            arguments::invalidate_local(op, args, &mut locals);
            match op {
                // JCVM §§7.5.13, 7.5.17, 7.5.71: retain the lower array reference.
                // newarray; dup; index; value; bastore leaves the original array.
                0x3d => stack.push(stack.last().copied().unwrap_or(Slot::Unknown)),
                0x02..=0x08 | 0x10..=0x11 | 0x16 | 0x1c..=0x1f => stack.push(Slot::Unknown),
                0x38 => stack.truncate(stack.len().saturating_sub(3)),
                0x8b | 0x8d => {
                    let cp = usize::from(u16::from_be_bytes([args[0], args[1]]));
                    let source = match pool.get(cp) {
                        // APDU.getBuffer, JCSystem.makeTransientByteArray and
                        // UICCPlatform.getTheVolatileByteArray.
                        Some(&[3, p, 10, 1]) if op == 0x8b && p == imports.framework => {
                            Some(Slot::Bytes)
                        }
                        Some(&[6, p, 8, 13]) if op == 0x8d && p == imports.framework => {
                            Some(Slot::Bytes)
                        }
                        Some(&[6, p, 1, 0]) if op == 0x8d && Some(p) == imports.uicc_system => {
                            Some(Slot::Bytes)
                        }
                        Some(&[6, p, class, token])
                            if op == 0x8d && Some(p) == imports.sim_toolkit =>
                        {
                            crate::jcvm::handler::sim_factory_class(p, class, token)
                                .map(Slot::Interface)
                        }
                        _ if op == 0x8d => Slot::decode(*start, op, args, pool),
                        Some([3, hi, lo, token]) if u16::from_be_bytes([*hi, *lo]) == applet => {
                            virtuals.get(token).copied().map(Slot::Result)
                        }
                        _ => None,
                    };
                    stack.clear();
                    stack.push(source.unwrap_or(Slot::Unknown));
                }
                0x01 => stack.push(Slot::Null),
                0x90 if args == [11] => {
                    stack.pop();
                    stack.push(Slot::Bytes);
                }
                0x15 | 0x18..=0x1b => {
                    let index = if op == 0x15 { args[0] } else { op - 0x18 };
                    let index = usize::from(index);
                    // At a loop header, the initial value and the back edge
                    // can both prove the same helper class. Arguments also
                    // have an incoming value, so only merge non-parameters.
                    let incoming = if index >= argument_words {
                        Slot::JoinedLocal(*start, index)
                    } else {
                        Slot::Unknown
                    };
                    stack.push(locals.get(&index).copied().unwrap_or(incoming));
                }
                0x28 | 0x2b..=0x2e => {
                    let index = if op == 0x28 { args[0] } else { op - 0x2b };
                    let index = usize::from(index);
                    let source = stack.pop().unwrap_or(Slot::Unknown);
                    locals.insert(index, source);
                    if index >= argument_words {
                        copies.assign(Slot::JoinedLocal(*start, index), source);
                    }
                }
                0x7f | 0x87 | 0xb1 | 0xb5 | 0x77 => {
                    let source = stack.pop().unwrap_or(Slot::Unknown);
                    if let Some(dest) = Slot::decode(*start, op, args, pool) {
                        copies.assign(dest, source);
                    }
                    if matches!(op, 0x87 | 0xb1) {
                        stack.pop(); // Explicit instance receiver.
                    }
                }
                _ => {
                    stack.clear();
                    if let Some(source) = Slot::decode(*start, op, args, pool) {
                        stack.push(source);
                    }
                }
            }
        }
    }

    Ok(copies)
}

impl Copies {
    // Propagate reference types through direct copies. Program::link checks
    // every assignment and return against the resulting candidate types.
    pub(super) fn recover(
        &self,
        starts: &mut [(usize, Entry)],
        statics: &mut [(usize, FieldType)],
        mut fields: BTreeMap<(u16, u8), FieldType>,
    ) -> Result<Recovered> {
        let mut locals = LocalTypes::new();
        for (slot, ty) in self.resolve(starts, statics, &fields) {
            let Some(bound) = ty else { continue };
            let field = match bound {
                MethodType::Helper(class) => FieldType::Helper(class),
                MethodType::Buffer => FieldType::ByteArray,
                MethodType::Interface(id) => FieldType::Interface(id),
                _ => continue,
            };
            match slot {
                Slot::Static(offset) => {
                    if let Ok(i) = statics.binary_search_by_key(&offset, |f| f.0) {
                        if statics[i].1 == FieldType::Object {
                            statics[i].1 = field;
                        }
                    }
                }
                Slot::Field(owner, token) => {
                    fields.entry((owner, token)).or_insert(field);
                }
                Slot::Result(offset) => {
                    let i = starts
                        .binary_search_by_key(&offset, |s| s.0)
                        .map_err(|_| Error::Encoding)?;
                    if let Entry::Method(sig) = &mut starts[i].1 {
                        if sig.result == Some(MethodType::Object) {
                            sig.result = Some(bound);
                        }
                    }
                }
                Slot::JoinedLocal(start, index) => {
                    locals.insert((start, index), bound);
                }
                Slot::Bytes
                | Slot::Null
                | Slot::Unknown
                | Slot::Parameter(..)
                | Slot::Interface(_) => {}
            }
        }
        Ok(Recovered { fields, locals })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recover(
        methods: &[u8],
        starts: &mut [(usize, Entry)],
        pool: &[[u8; 4]],
        statics: &mut [(usize, FieldType)],
        applet: u16,
        imports: Imports,
    ) -> Result<Recovered> {
        scan(methods, starts, pool, applet, imports)?.recover(starts, statics, BTreeMap::new())
    }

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
            let recovered = recover(
                &methods,
                &mut starts,
                &pool,
                &mut statics,
                0,
                Imports::default(),
            )
            .unwrap();
            assert_eq!(statics[0].1, field);
            let inferred = recovered.fields.get(&(9, 0)).copied();
            assert_eq!(inferred.unwrap_or(FieldType::Object), field);
            for (_, entry) in &starts[2..] {
                let Entry::Method(sig) = entry else {
                    unreachable!()
                };
                assert!(sig.result == Some(result));
            }
        }
    }

    #[test]
    fn untracked_constructor_writes_preserve_helper_receiver_evidence() {
        // A helper publishes this. A second method publishes a new instance
        // of the same class, whose constructor call clears the source stack.
        let methods = [
            0, 1, 0x10, 0x18, 0x7f, 0, 0, 0x7a, 2, 0x20, 0x8f, 0, 1, 0x3d, 0x8c, 0, 2, 0x7f, 0, 0,
            0x7a, 1, 0x10, 0x7a,
        ];
        let pool = [[5, 0, 0, 0], [1, 0, 9, 0], [6, 0, 0, 21]];
        let mut statics = [(0, FieldType::Object)];
        let constructor = Entry::Method(MethodSignature {
            invocation: Invocation::HelperConstructor(9),
            arguments: Shared::from([MethodType::Helper(9)]),
            result: None,
        });
        let mut starts = [(1, helper(9)), (8, Entry::Process), (21, constructor)];
        recover(
            &methods,
            &mut starts,
            &pool,
            &mut statics,
            0,
            Imports::default(),
        )
        .unwrap();
        assert_eq!(statics[0].1, FieldType::Helper(9));
    }

    #[test]
    fn field_types_reach_getters_without_a_copy_source() {
        // getfield_a_this; areturn. The initializer is known to the field
        // pass even if the copy pass cannot follow its constructor call.
        let methods = [0, 1, 0x10, 0xad, 0, 0x77];
        for (field, result) in [
            (FieldType::Helper(7), MethodType::Helper(7)),
            (FieldType::ByteArray, MethodType::Buffer),
            (FieldType::Object, MethodType::Object),
        ] {
            let getter = Entry::Method(MethodSignature {
                invocation: Invocation::HelperVirtual(9, 1),
                arguments: Shared::from([MethodType::Helper(9)]),
                result: Some(MethodType::Object),
            });
            let mut starts = [(1, getter)];
            let copies = scan(&methods, &starts, &[[2, 0, 9, 0]], 0, Imports::default()).unwrap();
            copies
                .recover(&mut starts, &mut [], BTreeMap::from([((9, 0), field)]))
                .unwrap();
            assert!(matches!(&starts[0].1, Entry::Method(sig) if sig.result == Some(result)));
        }
    }

    #[test]
    fn sim_handler_factories_preserve_the_concrete_type_in_locals() {
        // invokestatic; astore_2; return
        let methods = [0, 1, 0x21, 0x8d, 0, 0, 0x2d, 0x7a];
        let imports = Imports {
            sim_toolkit: Some(0x82),
            ..Imports::default()
        };
        for (package, class, token, expected) in [
            (0x82, 5, 0, Some(0x8205)),
            (0x82, 6, 0, Some(0x8206)),
            (0x82, 8, 0, Some(0x8208)),
            (0x82, 10, 0, Some(0x820a)),
            (0x81, 6, 0, None),
            (0x82, 4, 0, None),
            (0x82, 6, 1, None),
        ] {
            let recovered = recover(
                &methods,
                &mut [(1, Entry::Process)],
                &[[6, package, class, token]],
                &mut [],
                0,
                imports,
            )
            .unwrap();
            assert!(recovered.locals.get(&(1, 2)).copied() == expected.map(MethodType::Interface));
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
            let recovered = recover(
                &methods,
                &mut [(1, Entry::Process)],
                &pool,
                &mut [(6, FieldType::ByteArray)],
                0,
                imports,
            )
            .unwrap();
            for slot in [2, 3] {
                assert!(
                    recovered.locals.get(&(1, slot)).copied()
                        == recognized.then_some(MethodType::Buffer)
                );
            }
            assert!(recovered.locals.get(&(1, 4)) == Some(&MethodType::Buffer));
        }
    }

    // Exercise the same field layout and method signature in recovery and verification.
    fn link_static(
        methods: &[u8],
        pool: &[[u8; 4]],
        statics: &mut [(usize, FieldType)],
        result: Option<MethodType>,
    ) -> Result<Program> {
        let mut starts = [(
            1,
            Entry::Method(MethodSignature {
                invocation: Invocation::Static,
                arguments: [].into(),
                result,
            }),
        )];
        recover(methods, &mut starts, pool, statics, 0, Imports::default())?;
        let [(_, entry)] = starts;
        Program::link_with_locations(
            entry,
            &methods[1..],
            &Linkage {
                declaring_class: None,
                interfaces: &Shared::default(),
                helper_fields: &BTreeMap::new(),
                pool,
                imports: Imports::default(),
                class_offset: 0,
                field_count: 0,
                field_types: None,
                static_fields: statics,
                internal_methods: &[],
                constructor_offset: None,
            },
            1,
            &[],
            |_, _| Ok(()),
        )
    }

    #[test]
    fn initialized_byte_array_survives_local_and_static_aliases() {
        // Construct {42, 43}, publish through a local, read through a CP alias.
        let methods = [
            0, 4, 0x01, 5, 0x90, 11, 0x3d, 3, 0x10, 42, 0x38, 0x3d, 4, 0x10, 43, 0x38, 0x2b, 0x18,
            0x7f, 0, 0, 0x7b, 0, 1, 3, 0x25, 0x78,
        ];
        let pool = [[5, 0, 0, 0], [5, 0, 0, 0]];
        let check = |methods: &[u8], expected| {
            let mut statics = [(0, FieldType::Object)];
            let result = link_static(methods, &pool, &mut statics, Some(MethodType::Short));
            assert_eq!(statics[0].1, expected);
            result.map(|_| ())
        };
        assert_eq!(check(&methods, FieldType::ByteArray), Ok(()));

        // The verifier still checks the index operand of bastore.
        let mut invalid = methods;
        invalid[12] = 1; // aconst_null
        assert_eq!(check(&invalid, FieldType::ByteArray), Err(Error::Encoding));

        let mut invalid = methods;
        invalid[5] = 12; // newarray short
        assert_eq!(check(&invalid, FieldType::Object), Err(Error::Encoding));
    }

    #[test]
    fn mixed_array_writes_keep_aliases_and_returns_generic() {
        use FieldType::Object;
        let methods = [
            0, 1, 0, 3, 0x90, 11, 0x7f, 0, 0, 3, 0x90, 12, 0x7f, 0, 0, 0x7b, 0, 0, 0x7f, 0, 1,
            0x7b, 0, 1, 0x77,
        ];
        let pool = [[5, 0, 0, 0], [5, 0, 0, 2]];
        let mut statics = [(0, Object), (2, Object)];
        link_static(&methods, &pool, &mut statics, Some(MethodType::Object)).unwrap();
        assert_eq!(statics, [(0, Object), (2, Object)]);
    }

    #[test]
    fn copying_an_unresolved_or_non_byte_field_prevents_specialization() {
        use FieldType::{BooleanArray, IntArray, Object, ObjectArray, ShortArray};
        // The source at offset 0 has no writes in this method.
        let methods = [
            0, 1, 0, 3, 0x90, 11, 0x7f, 0, 0, 0x7b, 0, 1, 0x7f, 0, 0, 0x7b, 0, 0, 0x7f, 0, 2, 0x7a,
        ];
        let pool = [[5, 0, 0, 2], [5, 0, 0, 0], [5, 0, 0, 4]];
        for ty in [BooleanArray, ShortArray, IntArray, ObjectArray, Object] {
            let mut statics = [(0, ty), (2, Object), (4, Object)];
            link_static(&methods, &pool, &mut statics, None).unwrap();
            assert_eq!(statics, [(0, ty), (2, Object), (4, Object)]);
        }
    }

    #[test]
    fn transient_and_persistent_byte_arrays_agree_on_the_return_type() {
        // One branch allocates via JCSystem, the other via newarray.
        let methods = [
            0, 2, 0, 3, 0x60, 8, 4, 4, 0x8d, 0, 0, 0x77, 4, 0x90, 11, 0x77,
        ];
        let getter = Entry::Method(MethodSignature {
            invocation: Invocation::Static,
            arguments: [].into(),
            result: Some(MethodType::Object),
        });
        let imports = Imports {
            framework: 0x80,
            ..Imports::default()
        };
        for (package, token, expected) in [
            (0x80, 13, MethodType::Buffer),
            (0x80, 15, MethodType::Object),
            (0x81, 13, MethodType::Object),
        ] {
            let mut starts = [(1, getter.clone())];
            recover(
                &methods,
                &mut starts,
                &[[6, package, 8, token]],
                &mut [],
                0,
                imports,
            )
            .unwrap();
            assert!(matches!(&starts[0].1, Entry::Method(sig) if sig.result == Some(expected)));
        }
    }

    #[test]
    fn different_array_returns_keep_the_method_result_generic() {
        // ifeq selects between a byte[] initializer and a short[] allocation.
        let methods = [
            0, 4, 0, 3, 0x60, 10, 4, 0x90, 11, 0x3d, 3, 4, 0x38, 0x77, 3, 0x90, 12, 0x77,
        ];
        link_static(&methods, &[], &mut [], Some(MethodType::Object)).unwrap();
    }

    #[test]
    fn reused_local_does_not_publish_the_previous_helper() {
        // Copy this through slot 1, then reuse that slot for a byte array.
        // Each static retains the source of its own assignment.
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
            0,
            Imports::default(),
        )
        .unwrap();
        assert_eq!(statics[0].1, FieldType::Helper(9));
        assert_eq!(statics[1].1, FieldType::ByteArray);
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
                0,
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
            0,
            Imports::default(),
        )
        .unwrap();
        assert_eq!(statics[0].1, FieldType::Object);
    }
}
