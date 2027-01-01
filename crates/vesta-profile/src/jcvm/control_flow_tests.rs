use super::*;

fn process(code: &[u8]) -> Result<Program> {
    let mut method = vec![2, 0x21];
    method.extend_from_slice(code);
    Program::link(Entry::Process, &method, &[], 0x80, 0, 0)
}

#[test]
fn process_method_bytecode_length_excludes_its_header() {
    let mut code = vec![0; i16::MAX as usize];
    *code.last_mut().unwrap() = 0x7a;
    let program = process(&code).unwrap();
    assert_eq!(program.run(&[0; 4], false, &[], &false.into()), Ok(vec![]));
    code.insert(0, 0);
    assert!(matches!(process(&code), Err(Error::Encoding)));
}

#[test]
fn uninstall_aborts_open_transactions_and_propagates_vm_faults() {
    let pool = [[6, 0x80, 8, 1], [2, 0, 0, 0], [6, 0x80, 7, 1]];
    for (ending, expected) in [
        (&[0x7a][..], Ok(())),      // return
        (&[3, 0x8d, 0, 2], Ok(())), // ISOException.throwIt
        (&[0x70, 0], Err(FAULT)),   // instruction budget exhausted
    ] {
        let entry = Entry::Method(MethodSignature {
            invocation: Invocation::Virtual(8),
            arguments: vec![MethodType::This].into(),
            result: None,
        });
        // Begin a transaction, then write 42 to the instance's short field.
        let mut code = vec![1, 0x10, 0x8d, 0, 0, 0x10, 42, 0xb7, 1];
        code.extend_from_slice(ending);
        let callback = Program::link(entry, &code, &pool, 0x80, 0, 1).unwrap();
        let mut program = process(&[0x7a]).unwrap();
        program.internal_methods = vec![callback].into();
        let slots = [core::cell::Cell::new(17)];
        let dirty = false.into();
        assert_eq!(
            program.uninstall(
                0,
                0,
                InstanceFields {
                    slots: &slots,
                    arrays: &mut Vec::new(),
                    engines: &mut Vec::new(),
                    objects: &mut Vec::new(),
                    pins: &mut Vec::new(),
                },
                &dirty,
                AppletEnvironment::default(),
            ),
            expected
        );
        assert_eq!(slots[0].get(), 17);
        assert!(!dirty.get());
    }
}

#[test]
fn returns_discard_remaining_operands_and_transfer_only_the_result() {
    for (ty, opcode, operand, expected) in [
        (None, 0x7a, 0x04, None),
        (Some(MethodType::Short), 0x78, 0x04, Some(Value::Short(1))),
        (Some(MethodType::Object), 0x77, 0x01, Some(Value::Null)),
    ] {
        let entry = Entry::Method(MethodSignature {
            invocation: Invocation::Static,
            arguments: Shared::default(),
            result: ty,
        });
        let link = |value| Program::link(entry.clone(), &[2, 0, 3, value, opcode], &[], 0x80, 0, 0);
        let method = link(operand).unwrap();
        let actual = method
            .execute(
                &mut method.instance_execution(
                    InstanceFields {
                        slots: &[],
                        arrays: &mut vec![],
                        engines: &mut vec![],
                        objects: &mut vec![],
                        pins: &mut vec![],
                    },
                    &false.into(),
                    AppletEnvironment::default(),
                    &mut [],
                    0,
                ),
                &[],
            )
            .unwrap();
        assert!(actual == expected);
        if ty.is_some() {
            let wrong_type = if operand == 0x04 { 0x01 } else { 0x04 };
            assert!(matches!(link(wrong_type), Err(Error::Encoding)));
        }
    }
}

#[test]
fn runtime_array_leaves_the_last_application_slot_available_to_resources() {
    let method = process(&[0x7a]).unwrap();
    let resources = BTreeMap::from([(1, Shared::from([0xa5].as_slice()))]);
    let mut arrays = vec![HeapArray::default(); MAX_ARRAYS];
    arrays[0].bytes.resize(UICC_VOLATILE_BYTES, 0);
    let mut engines = Vec::new();
    let mut objects = Vec::new();
    let mut pins = Vec::new();
    let dirty = false.into();
    let mut cx = method.instance_execution(
        InstanceFields {
            slots: &[],
            arrays: &mut arrays,
            engines: &mut engines,
            objects: &mut objects,
            pins: &mut pins,
        },
        &dirty,
        AppletEnvironment {
            resources: Some(&resources),
            ..Default::default()
        },
        &mut [],
        0,
    );
    cx.volatile_array = Some(0);
    let args = [Value::Resources, Value::Short(1)];
    assert!(matches!(
        ResourceMethod::View.invoke(&mut cx, &args, Some(&resources)),
        Ok(Some(Value::Array(MAX_ARRAYS, ArrayKind::Byte)))
    ));
    assert_eq!(cx.arrays[MAX_ARRAYS].bytes, [0xa5]);
    assert!(matches!(
        ResourceMethod::View.invoke(&mut cx, &args, Some(&resources)),
        Ok(None)
    ));
    assert!(matches!(cx.raised, Some(ExceptionClass::System)));
}

#[test]
fn handler_builder_reports_no_resource_before_publishing_an_object() {
    let code = process(&[0x7a]).unwrap();
    let mut arrays = Vec::new();
    let mut objects = Vec::new();
    let mut engines = Vec::new();
    let mut pins = Vec::new();
    let dirty = false.into();
    let mut buffer = [0x5a];
    let mut cx = code.instance_execution(
        InstanceFields {
            slots: &[],
            arrays: &mut arrays,
            engines: &mut engines,
            objects: &mut objects,
            pins: &mut pins,
        },
        &dirty,
        AppletEnvironment {
            quota: crate::security_domain::MemoryQuota {
                nonvolatile: Some(8),
                ..Default::default()
            },
            ..Default::default()
        },
        &mut buffer,
        0,
    );
    // The four handler fields occupy all eight bytes of this instance quota.
    for (token, extra) in [
        (0, &[][..]),
        (1, &[Value::Buffer, Value::Short(0), Value::Short(1)]),
    ] {
        let args = [&[Value::Short(1), Value::Short(1)][..], extra].concat();
        let result = handler::Call::builder(0x81, token).invoke(&mut cx, &args);
        assert!(matches!(result, Ok(None)));
        assert!(matches!(cx.raised.take(), Some(ExceptionClass::System)));
        assert_eq!(cx.reasons[ExceptionClass::System as usize], 5);
        assert!(cx.objects.is_empty() && cx.arrays.is_empty());
    }
    let args = [Value::Short(1), Value::Short(0)];
    assert!(matches!(
        handler::Call::builder(0x81, 0).invoke(&mut cx, &args),
        Ok(Some(Value::Object(0)))
    ));
}

#[test]
fn available_memory_respects_independent_instance_pools() {
    use crate::security_domain::{LoadMemory, MemoryQuota};
    let code = process(&[0x7a]).unwrap();
    let mut arrays = Vec::new();
    let mut objects = Vec::new();
    let mut engines = Vec::new();
    let mut pins = Vec::new();
    let dirty = false.into();
    let mut cx = code.instance_execution(
        InstanceFields {
            slots: &[],
            arrays: &mut arrays,
            objects: &mut objects,
            engines: &mut engines,
            pins: &mut pins,
        },
        &dirty,
        AppletEnvironment {
            available_memory: Some(LoadMemory {
                volatile: 7,
                nonvolatile: 100,
            }),
            quota: MemoryQuota {
                volatile: Some(9),
                nonvolatile: Some(5),
                ..Default::default()
            },
            ..Default::default()
        },
        &mut [],
        0,
    );
    assert!(cx
        .allocate_array(ArrayKind::Byte, 5, Lifetime::Persistent, false)
        .is_some());
    assert_eq!(cx.remaining_heap_bytes(), 0);
    assert!(cx
        .allocate_array(ArrayKind::Byte, 1, Lifetime::Persistent, false)
        .is_none());
    assert_eq!(cx.raised.take(), Some(ExceptionClass::System));
    assert_eq!(cx.reasons[ExceptionClass::System as usize], 5);
    assert_eq!(cx.arrays.len(), 1);
    assert_eq!(cx.available_data(Lifetime::Reset), 7);
    assert!(cx
        .allocate_array(ArrayKind::Byte, 7, Lifetime::Deselect, false)
        .is_some());
    assert_eq!(cx.available_data(Lifetime::Reset), 0);
    assert!(cx
        .allocate_array(ArrayKind::Byte, 1, Lifetime::Reset, false)
        .is_none());
    assert_eq!(cx.raised.take(), Some(ExceptionClass::System));
    assert_eq!(cx.reasons[ExceptionClass::System as usize], 2);
    assert_eq!(cx.arrays.len(), 2);
}

#[test]
fn large_int_arrays_store_element_counts() {
    for (elements, encoded) in [
        (16_383, &[0x3f, 0xff][..]),
        (16_384, &[0x40, 0]),
        (32_767, &[0x7f, 0xff]),
    ] {
        let array = HeapArray {
            kind: ArrayKind::Int,
            bytes: vec![0; elements * 4],
            ..Default::default()
        };
        let mut bytes = Vec::new();
        array.write_snapshot_length(&mut bytes);
        assert_eq!(bytes, encoded);
        let mut input = encoded;
        assert_eq!(
            ArrayKind::Int.read_snapshot_length(&mut input),
            Ok(elements * 4)
        );
        assert!(input.is_empty());
    }
    for mut invalid in [&[0xff, 0xff][..], &[0x80, 0], &[0x7f]] {
        assert_eq!(
            ArrayKind::Int.read_snapshot_length(&mut invalid),
            Err(Error::Encoding)
        );
    }
}

#[test]
fn full_array_table_still_leaves_persistent_memory_for_objects() {
    let pool = [[6, 0x80, 8, 16], [6, 0x80, 7, 1]];
    let mut arrays = vec![HeapArray::default(); MAX_ARRAYS];
    arrays[0].kind = ArrayKind::Int;
    arrays[0].bytes.resize(MAX_HEAP_BYTES - 8, 0);
    for (kind, expected) in [(0, 8), (1, 0), (2, 0)] {
        let code = [1, 0x20, 0x03 + kind, 0x8d, 0, 0, 0x8d, 0, 1];
        let method = Program::link(Entry::Process, &code, &pool, 0x80, 0, 0).unwrap();
        let response = method
            .run_with_select(
                &[0x80, 0x6f, 0, 0],
                false,
                InstanceFields {
                    slots: &[],
                    arrays: &mut arrays,
                    engines: &mut Vec::new(),
                    objects: &mut Vec::new(),
                    pins: &mut Vec::new(),
                },
                &false.into(),
                AppletEnvironment::default(),
            )
            .unwrap();
        assert_eq!(response.into_data(), Err(expected));
    }
}

#[test]
fn commit_capacity_reports_exact_snapshot_headroom_and_releases_it_on_completion() {
    let slots = vec![core::cell::Cell::new(0); usize::from(u8::MAX)];
    let statics = vec![core::cell::Cell::new(0); usize::from(u16::MAX)];
    let mut arrays = vec![HeapArray::default(); MAX_ARRAYS];
    // The transient allocation uses heap space but its contents never
    // occupy the undo buffer. Everything else is at its supported limit.
    arrays[0].kind = ArrayKind::Int;
    arrays[0].bytes.resize(MAX_HEAP_BYTES - 96, 0);
    arrays[1].bytes.resize(3, 0);
    arrays[2].bytes.resize(93, 0);
    arrays[2].lifetime = Lifetime::Reset;
    for (calls, expected) in [
        (&[8][..], 32767),   // outside a transaction
        (&[1, 8], 93),       // unused while the snapshot is held
        (&[1, 5], 32767),    // total capacity is unchanged
        (&[1, 2, 8], 32767), // commit releases it
        (&[1, 0, 8], 32767), // so does abort
    ] {
        let mut pool = vec![[6, 0x80, 7, 1]]; // ISOException.throwIt
        let mut code = vec![1, 0x20];
        for &token in calls {
            pool.push([6, 0x80, 8, token]);
            code.extend([0x8d, 0, (pool.len() - 1) as u8]);
        }
        code.extend([0x8d, 0, 0]);
        let program = Program::link(Entry::Process, &code, &pool, 0x80, 0, u8::MAX).unwrap();
        let response = program
            .run_with_select(
                &[0x80, 0x75, 0, 0],
                false,
                InstanceFields {
                    slots: &slots,
                    arrays: &mut arrays,
                    engines: &mut Vec::new(),
                    objects: &mut Vec::new(),
                    pins: &mut Vec::new(),
                },
                &false.into(),
                AppletEnvironment {
                    statics: &statics,
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(response.into_data(), Err(expected));
    }
}

#[test]
fn static_field_access_requires_a_declared_offset_and_matching_width() {
    let pool = [[5, 0, 0, 0], [5, 0, 0, 1], [5, 0, 0, 2], [2, 0, 0, 0]];
    let linkage = Linkage {
        declaring_class: None,
        pool: &pool,
        imports: Imports {
            framework: 0x80,
            scalar_int: true,
            ..Imports::default()
        },
        class_offset: 0,
        field_count: 0,
        interfaces: &Shared::default(),
        helper_fields: &BTreeMap::new(),
        field_types: None,
        static_fields: &[(0, FieldType::Short), (2, FieldType::Byte)],
        internal_methods: &[],
        constructor_offset: None,
    };
    let link = |code: &[u8]| {
        Program::link_with_locations(Entry::Process, code, &linkage, 0, &[], |_, _| Ok(()))
    };
    // Fetch a short, then narrow it by storing it into a byte field.
    let code = [1, 0x20, 0x7d, 0, 0, 0x80, 0, 2, 0x7a];
    assert!(link(&code).is_ok());
    for (position, invalid) in [(2, 0x7c), (4, 1), (4, 3), (5, 0x81), (7, 0)] {
        let mut bad = code;
        bad[position] = invalid;
        assert!(matches!(link(&bad), Err(Error::Encoding)));
    }
    assert!(matches!(
        link(&[1, 0x20, 1, 0x80, 0, 2, 0x7a]),
        Err(Error::Encoding)
    ));
}

#[test]
fn putstatic_array_requires_package_storage_and_rejects_global_arrays() {
    let mut program = process(&[0x7a]).unwrap();
    program.ops.insert(
        0,
        Op::StaticField {
            index: 0,
            ty: FieldType::ByteArray,
            write: true,
        },
    );
    program.interfaces = Shared::new(InterfaceTable {
        static_arrays: (1..=2)
            .map(|start| StaticArray {
                ty: FieldType::ByteArray,
                start,
                len: 1,
            })
            .collect(),
        ..Default::default()
    });
    // First two heap entries denote package roots. The last is instance-local.
    for (value, global, expected, raised) in [
        (Value::Array(1, ArrayKind::Byte), false, Ok(2), None),
        (Value::Array(2, ArrayKind::Byte), false, Err(FAULT), None),
        (
            Value::Array(2, ArrayKind::Byte),
            true,
            Err(FAULT),
            Some(ExceptionClass::Security),
        ),
        (
            Value::Buffer,
            false,
            Err(FAULT),
            Some(ExceptionClass::Security),
        ),
    ] {
        let mut arrays = vec![HeapArray::default(); 3];
        arrays[2].global = global;
        let statics = [1.into()];
        let dirty = false.into();
        let fields = InstanceFields {
            slots: &[],
            arrays: &mut arrays,
            engines: &mut vec![],
            objects: &mut vec![],
            pins: &mut vec![],
        };
        let mut cx = program.instance_execution(
            fields,
            &dirty,
            AppletEnvironment {
                statics: &statics,
                static_dirty: Some(&dirty),
                ..Default::default()
            },
            &mut [],
            0,
        );
        let result = program.execute_frame(&mut cx, vec![], vec![value], 0, &[], None);
        assert_eq!(result.map(|_| statics[0].get()), expected);
        assert_eq!(cx.raised, raised);
        assert_eq!(statics[0].get(), expected.unwrap_or(1));
        assert_eq!(dirty.get(), expected.is_ok());
    }
}

#[test]
fn native_static_roots_are_typed_transactional_instance_fields() {
    const VIEW: u16 = 0x8200;
    const REGISTRY: u16 = 0x8109;
    let mut program = process(&[0x7a]).unwrap();
    program.interfaces = Shared::new(InterfaceTable {
        file_view_class: Some(VIEW),
        registry_class: Some(REGISTRY),
        implementations: BTreeMap::from([
            ((Some(VIEW), VIEW), vec![]),
            ((Some(REGISTRY), REGISTRY), vec![]),
        ]),
        native_static_roots: BTreeMap::from([(0, 1)]),
        ..Default::default()
    });
    for (ty, result, value, invalid, word) in [
        (
            FieldType::Interface(VIEW),
            MethodType::Interface(VIEW),
            Value::Object(0),
            Value::Object(1),
            pack_object(FieldType::Object, 1).unwrap(),
        ),
        (
            FieldType::Interface(REGISTRY),
            MethodType::Interface(REGISTRY),
            Value::Object(1),
            Value::Object(0),
            pack_object(FieldType::Object, 2).unwrap(),
        ),
        (
            FieldType::This,
            MethodType::This,
            Value::This,
            Value::Object(0),
            1,
        ),
    ] {
        let access = |write| Op::StaticField {
            index: 0,
            ty,
            write,
        };
        program.ops = vec![access(true), access(false), Op::Return(Some(result))];
        let statics = [0.into()];
        let static_dirty = false.into();
        let slots = [42.into(), 0.into()];
        let dirty = false.into();
        let fields = InstanceFields {
            slots: &slots,
            arrays: &mut vec![],
            engines: &mut vec![],
            objects: &mut Vec::from([VIEW, REGISTRY].map(|id| HeapObject {
                class: Some(id),
                ..Default::default()
            })),
            pins: &mut vec![],
        };
        let mut cx = program.instance_execution(
            fields,
            &dirty,
            AppletEnvironment {
                interfaces: Some(&program.interfaces),
                statics: &statics,
                static_dirty: Some(&static_dirty),
                ..Default::default()
            },
            &mut [],
            0,
        );
        let read = |cx: &mut Execution<'_>| program.execute_frame(cx, vec![], vec![], 1, &[], None);
        let write = |cx: &mut Execution<'_>, value| {
            program.execute_frame(cx, vec![], vec![value], 0, &[], None)
        };
        let stored = Ok(Some(value));
        assert_eq!(read(&mut cx), Ok(Some(Value::Null)));
        assert_eq!(write(&mut cx, value), stored);
        assert!(dirty.get());
        assert_eq!(slots[1].get(), word);
        assert_eq!(write(&mut cx, invalid), Err(FAULT));
        assert_eq!(read(&mut cx), stored);
        cx.begin_transaction();
        assert_eq!(write(&mut cx, Value::Null), Ok(Some(Value::Null)));
        cx.abort_transaction().unwrap();
        assert_eq!(read(&mut cx), stored);
        assert_eq!(slots[0].get(), 42);
        assert_eq!(statics[0].get(), 0);
        assert!(!static_dirty.get());
    }
}

#[test]
fn arithmetic_exception_matches_java_lang_ancestors() {
    let exception = Value::Exception(ExceptionClass::Arithmetic);
    for ty in [
        MethodType::ArithmeticException,
        MethodType::RuntimeException,
        MethodType::Exception,
        MethodType::Throwable,
    ] {
        assert!(ty.accepts(exception));
    }
    assert!(!MethodType::CardRuntimeException.accepts(exception));
    assert!(!MethodType::IsoException.accepts(exception));
}

#[test]
fn importing_a_marker_does_not_make_the_linked_class_implement_it() {
    for implemented_by_this in [false, true] {
        let imports = Imports {
            framework: 0x80,
            scalar_int: true,
            apdu: Some((0x81, implemented_by_this)),
            ..Imports::default()
        };
        let marker = imports.reference_type(0x8100, 0).unwrap();
        assert!(marker.accepts(Value::Null));
        assert!(!marker.accepts(Value::Apdu));
        assert_eq!(marker.accepts(Value::This), implemented_by_this);
        let method = MethodSignature {
            invocation: Invocation::Static,
            arguments: Shared::from([marker]),
            result: None,
        };
        let linkage = Linkage {
            declaring_class: None,
            pool: &[[6, 0, 0, 42]],
            imports,
            class_offset: 0,
            field_count: 0,
            interfaces: &Shared::default(),
            helper_fields: &BTreeMap::new(),
            field_types: None,
            static_fields: &[],
            internal_methods: &[(42, method)],
            constructor_offset: None,
        };
        // Invoke helper(ExtendedLength) with this, without a checkcast.
        let code = [1, 0x20, 0x18, 0x8d, 0, 0, 0x7a];
        let linked =
            Program::link_with_locations(Entry::Process, &code, &linkage, 0, &[], |_, _| Ok(()));
        assert_eq!(linked.is_ok(), implemented_by_this);
    }
}

#[test]
fn imported_static_field_access_uses_declaring_class_for_reads_and_writes() {
    let owner = 0x8200;
    let fields = LibraryFields::new(
        &[1, 2, 3, 4, 5],
        vec![(0, FieldType::Short), (2, FieldType::Short)],
        vec![0, 0],
    );
    let table = Shared::new(InterfaceTable {
        class_imports: [(
            owner,
            Shared::new(LibraryClass {
                protected_static_fields: [1].into(),
                ..Default::default()
            }),
        )]
        .into(),
        field_imports: [
            ((owner, 0), BoundLibraryField::local(&fields, 0)),
            ((owner, 1), BoundLibraryField::local(&fields, 1)),
        ]
        .into(),
        helper_parents: [(10, owner), (20, 10)].into(),
        ..Default::default()
    });
    for (declaring_class, subclass) in [
        (Some(10), true),
        (Some(20), true),
        (Some(30), false),
        (None, false),
    ] {
        for token in [0, 1] {
            let linkage = Linkage {
                declaring_class,
                interfaces: &table,
                helper_fields: &BTreeMap::new(),
                pool: &[[5, 0x82, 0, token]],
                imports: Imports::default(),
                class_offset: 0,
                field_count: 0,
                field_types: None,
                static_fields: &[],
                internal_methods: &[],
                constructor_offset: None,
            };
            for (body, result) in [
                (&[1, 0, 0x7d, 0, 0, 0x78][..], Some(MethodType::Short)),
                (&[1, 0, 3, 0x81, 0, 0, 0x7a][..], None),
            ] {
                let entry = Entry::Method(MethodSignature {
                    invocation: Invocation::Static,
                    arguments: [].into(),
                    result,
                });
                let linked =
                    Program::link_with_locations(entry, body, &linkage, 0, &[], |_, _| Ok(()));
                if token == 0 || subclass {
                    assert!(linked.is_ok());
                } else {
                    assert!(matches!(linked, Err(Error::Encoding)));
                }
            }
        }
    }
}

#[test]
fn shared_finally_subroutine_returns_to_each_caller() {
    // Two calls into one subroutine, which calls a second subroutine
    // to increment local 2. Report the final counter via ISOException.
    let code = [
        1, 0x23, 3, 0x31, 0x71, 0, 10, 0x71, 0, 7, 0x1e, 0x8d, 0, 0, 0x2e, 0x71, 0, 5, 0x72, 3,
        0x28, 4, 0x59, 2, 1, 0x72, 4,
    ];
    let pool = [[6, 0x80, 7, 1]];
    let link = |code: &[u8]| Program::link(Entry::Process, code, &pool, 0x80, 0, 0);
    let method = link(&code).unwrap();
    assert!(method.peer_callable);
    assert_eq!(method.run(&[0; 4], false, &[], &false.into()), Err(2));
    for (index, replacement) in [
        (6, 9),  // jump into a constant pool operand
        (17, 0), // recursive subroutine
        (26, 3), // inner ret uses the outer return address
        (26, 5), // nonexistent local
    ] {
        let mut invalid = code;
        invalid[index] = replacement;
        assert!(link(&invalid).is_err());
    }
    // aload cannot convert a returnAddress into an object.
    assert!(link(&[1, 0x21, 0x71, 0, 4, 0x7a, 0x2d, 0x1a, 0x3b, 0x72, 2]).is_err());
    assert!(link(&[1, 0x21, 1, 0x2d, 0x72, 2]).is_err());
}

#[test]
fn rethrow_requires_exception_reference() {
    for operand in [0x03, 0x18, 0x19] {
        // short, applet and APDU
        assert!(matches!(process(&[operand, 0x93]), Err(Error::Encoding)));
    }
    let null_throw = process(&[1, 0x93]).unwrap();
    assert_eq!(
        null_throw.run(&[0; 4], false, &[], &false.into()),
        Err(FAULT)
    );
}

#[test]
fn null_receivers_throw_before_field_and_method_access() {
    let pool = [
        [2, 0, 0, 0],     // short field
        [1, 0x81, 7, 0],  // NullPointerException
        [3, 0x80, 10, 1], // APDU.getBuffer()
        [3, 0x80, 10, 5], // APDU.sendBytesLong()
        [3, 0x80, 3, 7],  // Applet.process()
        [6, 0x80, 7, 1],  // ISOException.throwIt()
        [6, 0, 0, 42],    // private helper(short)
        [3, 0x80, 10, 2], // APDU.getNAD()
        [3, 0x82, 16, 1], // KeyPair.genKeyPair()
        [3, 0x82, 16, 2], // KeyPair.getPrivate()
        [3, 0x82, 16, 3], // KeyPair.getPublic()
        [1, 0x82, 16, 0], // KeyPair
        [6, 0x82, 16, 1], // KeyPair(PublicKey, PrivateKey)
    ];
    let helper = MethodSignature {
        invocation: Invocation::Private,
        arguments: Shared::from([MethodType::This, MethodType::Short]),
        result: None,
    };
    let linkage = Linkage {
        declaring_class: None,
        pool: &pool,
        imports: Imports {
            framework: 0x80,
            security: Some(0x82),
            scalar_int: true,
            java_lang: Some(0x81),
            ..Imports::default()
        },
        class_offset: 0,
        field_count: 1,
        interfaces: &Shared::default(),
        helper_fields: &BTreeMap::new(),
        field_types: None,
        static_fields: &[],
        internal_methods: &[(42, helper)],
        constructor_offset: None,
    };
    for body in [
        &[1, 0x85, 0, 0x3b][..],           // read
        &[1, 4, 0x89, 0],                  // write
        &[1, 0x2b, 0xaf, 0, 0x3b],         // implicit receiver replaced by null
        &[1, 0x8b, 0, 2, 0x3b],            // getBuffer
        &[0x8f, 0, 11, 1, 1, 0x8c, 0, 12], // null key arguments
        &[1, 0x8b, 0, 8],
        &[1, 0x8b, 0, 9, 0x3b],
        &[1, 0x8b, 0, 10, 0x3b],
        &[1, 0x8b, 0, 7, 0x3b],    // getNAD
        &[1, 1, 2, 2, 0x8b, 0, 3], // null receiver, null buffer and invalid range
        &[1, 0x19, 0x8b, 0, 4],    // virtual call with an argument
        &[1, 4, 0x8c, 0, 6],       // private call with an argument
    ] {
        let mut method = vec![4, 0x20];
        method.extend_from_slice(body);
        method.push(0x7a);
        let handler = method.len() as u8;
        method.extend([0x3b, 4, 0x8d, 0, 5]); // report caught NPE with SW 0001
        let program = Program::link_with_locations(
            Entry::Process,
            &method,
            &linkage,
            0,
            &[[0, 2, 0x80, body.len() as u8, 0, handler, 0, 1]],
            |_, _| Ok(()),
        )
        .unwrap();
        let fields = [9.into()];
        let dirty = false.into();
        assert_eq!(program.run(&[0; 4], false, &fields, &dirty), Err(1));
        assert_eq!(fields[0].get(), 9);
        assert!(!dirty.get());
    }
}

#[test]
fn abort_restores_normal_exception_fields_and_preserves_framework_reasons() {
    let begin = Program::link(
        Entry::Process,
        &[0, 0x20, 0x8d, 0, 0, 0x7a],
        &[[6, 0x80, 8, 1]],
        0x80,
        0,
        0,
    )
    .unwrap();
    let table = InterfaceTable {
        java_lang: Some(0x81),
        framework: Some(0x80),
        helper_parents: [(4, 0x8103), (8, 0x8004), (12, 0x8005)].into(),
        service_exception_class: Some(0x8207),
        ..Default::default()
    };
    let mut objects = [4, 0x8207, 8, 12]
        .into_iter()
        .map(|class| HeapObject {
            class: Some(class),
            fields: vec![42.into(), 9.into()],
            ..Default::default()
        })
        .collect();
    let dirty = false.into();
    let fields = InstanceFields {
        slots: &[],
        objects: &mut objects,
        arrays: &mut vec![],
        engines: &mut vec![],
        pins: &mut vec![],
    };
    let mut cx = begin.instance_execution(
        fields,
        &dirty,
        AppletEnvironment {
            interfaces: Some(&table),
            ..Default::default()
        },
        &mut [],
        0,
    );
    assert!(matches!(
        begin.execute(&mut cx, &[Value::This, Value::Apdu]),
        Ok(None)
    ));
    for object in cx.objects.iter() {
        object.fields[0].set(17);
        object.fields[1].set(3);
    }
    cx.abort_transaction().unwrap();
    assert_eq!(cx.objects[0].fields[0].get(), 42);
    for object in &cx.objects[1..] {
        assert_eq!(object.fields[0].get(), 17);
        assert_eq!(object.fields[1].get(), 9);
    }
}

#[test]
fn framework_reason_calls_distinguish_virtual_and_super_dispatch() {
    let child = 10;
    for (package, class, receiver, exception) in [
        (
            0x80,
            5,
            MethodType::CardRuntimeException,
            ExceptionClass::Iso,
        ),
        (
            0x81,
            13,
            MethodType::ToolkitException,
            ExceptionClass::Toolkit,
        ),
    ] {
        let base = u16::from_be_bytes([package, class]);
        let table = Shared::new(InterfaceTable {
            framework: Some(0x80),
            toolkit_package: Some(0x81),
            helper_parents: [(child, base)].into(),
            helper_virtuals: [((child, 1), 0)].into(),
            ..Default::default()
        });
        let override_sig = MethodSignature {
            invocation: Invocation::HelperVirtual(child, 1),
            arguments: [MethodType::Helper(child)].into(),
            result: Some(MethodType::Short),
        };
        let methods = [(1, override_sig.clone())];
        let pool = [
            [3, package, class, 1],
            [4, 0, 10, 1],
            [3, package, class, 2],
        ];
        let linkage = Linkage {
            interfaces: &table,
            imports: Imports {
                framework: 0x80,
                toolkit: Some(0x81),
                ..Default::default()
            },
            pool: &pool,
            declaring_class: Some(child),
            helper_fields: &BTreeMap::new(),
            class_offset: 0,
            field_count: 0,
            field_types: None,
            static_fields: &[],
            internal_methods: &methods,
            constructor_offset: None,
        };
        // The override calls super.getReason() then adds one.
        let link = |entry, bytes: &[u8]| {
            Program::link_with_locations(entry, bytes, &linkage, 0, &[], |_, _| Ok(())).unwrap()
        };
        let getter = link(
            Entry::Method(override_sig),
            &[2, 0x10, 0x18, 0x8c, 0, 1, 4, 0x41, 0x78],
        );
        let entry = Entry::Method(MethodSignature {
            invocation: Invocation::Static,
            arguments: [receiver].into(),
            result: Some(MethodType::Short),
        });
        // Write 42 with the inherited setter and read through the platform base.
        let mut caller = link(
            entry,
            &[2, 0x10, 0x18, 0x10, 42, 0x8b, 0, 2, 0x18, 0x8b, 0, 0, 0x78],
        );
        caller.internal_methods = vec![getter].into();
        let mut objects = vec![HeapObject {
            class: Some(child),
            fields: vec![0.into()],
            ..Default::default()
        }];
        let fields = InstanceFields {
            slots: &[],
            objects: &mut objects,
            arrays: &mut vec![],
            engines: &mut vec![],
            pins: &mut vec![],
        };
        let dirty = false.into();
        let mut cx = caller.instance_execution(
            fields,
            &dirty,
            AppletEnvironment {
                interfaces: Some(&table),
                ..Default::default()
            },
            &mut [],
            0,
        );
        assert!(matches!(
            caller.execute(&mut cx, &[Value::Object(0)]),
            Ok(Some(Value::Short(43)))
        ));
        assert_eq!(cx.objects[0].fields[0].get(), 42);
        assert!(matches!(
            caller.execute(&mut cx, &[Value::Exception(exception)]),
            Ok(Some(Value::Short(42)))
        ));
    }
}

#[test]
fn typed_handlers_skip_siblings_and_rethrow_the_original_object() {
    let (parent, child, sibling) = (10, 20, 30);
    let table = Shared::new(InterfaceTable {
        java_lang: Some(0x81),
        helper_parents: [(parent, 0x8103), (child, parent), (sibling, parent)].into(),
        ..Default::default()
    });
    let pool = [
        [0; 4],
        [1, 0, sibling as u8, 0],
        [1, 0, parent as u8, 0],
        [1, 0x81, 3, 0],
    ];
    let linkage = Linkage {
        interfaces: &table,
        imports: Imports {
            java_lang: Some(0x81),
            framework: 0x80,
            ..Default::default()
        },
        pool: &pool,
        helper_fields: &BTreeMap::new(),
        class_offset: 0,
        declaring_class: None,
        field_count: 0,
        field_types: None,
        static_fields: &[],
        internal_methods: &[],
        constructor_offset: None,
    };
    let entry = Entry::Method(MethodSignature {
        invocation: Invocation::Static,
        arguments: [MethodType::Helper(child)].into(),
        result: Some(MethodType::Object),
    });
    // Throw the argument. The sibling handler returns null, the parent
    // rethrows, and the outer RuntimeException handler returns its operand.
    let method = [1, 0x10, 0x18, 0x93, 0x3b, 1, 0x77, 0x93, 0x77];
    let handlers = [
        [0, 2, 0, 2, 0, 4, 0, 1],
        [0, 2, 0x80, 2, 0, 7, 0, 2],
        [0, 7, 0x80, 1, 0, 8, 0, 3],
    ];
    let program =
        Program::link_with_locations(entry, &method, &linkage, 0, &handlers, |_, _| Ok(()))
            .unwrap();
    let mut objects = vec![HeapObject {
        class: Some(child),
        ..Default::default()
    }];
    let fields = InstanceFields {
        slots: &[],
        objects: &mut objects,
        arrays: &mut vec![],
        engines: &mut vec![],
        pins: &mut vec![],
    };
    let dirty = false.into();
    let environment = AppletEnvironment {
        interfaces: Some(&table),
        ..Default::default()
    };
    let mut cx = program.instance_execution(fields, &dirty, environment, &mut [], 0);
    assert!(matches!(
        program.execute(&mut cx, &[Value::Object(0)]),
        Ok(Some(Value::Object(0)))
    ));
    assert!(cx.raised.is_none() && cx.raised_object.is_none());
    // Neither handler covering the original athrow accepts SecurityException.
    assert!(matches!(
        cx.invoke(&program, &[Value::ForeignObject(0)]),
        Ok(None)
    ));
    assert_eq!(cx.raised, Some(ExceptionClass::Security));
    assert!(cx.raised_object.is_none());
}

#[test]
fn catch_all_can_rethrow_null_pointer_into_a_typed_handler() {
    // At offset 2 throw null, catch any exception at 4 and rethrow it.
    let method = [1, 0x20, 1, 0x93, 0x93, 0x3b, 0x7a];
    let linkage = Linkage {
        declaring_class: None,
        pool: &[[0; 4], [1, 0x81, 7, 0]],
        imports: Imports {
            framework: 0x80,
            scalar_int: true,
            java_lang: Some(0x81),
            ..Imports::default()
        },
        class_offset: 0,
        field_count: 0,
        interfaces: &Shared::default(),
        helper_fields: &BTreeMap::new(),
        field_types: None,
        static_fields: &[],
        internal_methods: &[],
        constructor_offset: None,
    };
    let mut program = Program::link_with_locations(
        Entry::Process,
        &method,
        &linkage,
        0,
        &[[0, 2, 0x80, 2, 0, 4, 0, 0], [0, 4, 0x80, 1, 0, 5, 0, 1]],
        |_, _| Ok(()),
    )
    .unwrap();
    assert_eq!(program.run(&[0; 4], false, &[], &false.into()), Ok(vec![]));

    // Inject a VM-internal type mismatch after successful verification. The
    // same catch-all covers this instruction, but cannot handle a VM fault.
    program.ops[0] = Op::Load(0, false); // Slot zero contains the receiver.
    assert_eq!(program.run(&[0; 4], false, &[], &false.into()), Err(FAULT));
}

#[test]
fn exception_boundaries_exclude_instruction_operands() {
    // At component offset 12: sspush (3 bytes), pop, return.
    let method = [1, 0x20, 0x11, 0, 7, 0x3b, 0x7a, 0x3b, 0x7a];
    let linkage = Linkage {
        declaring_class: None,
        pool: &[[0; 4], [1, 0x80, 7, 0]],
        imports: Imports {
            framework: 0x80,
            scalar_int: true,
            ..Imports::default()
        },
        class_offset: 0,
        field_count: 0,
        interfaces: &Shared::default(),
        helper_fields: &BTreeMap::new(),
        field_types: None,
        static_fields: &[],
        internal_methods: &[],
        constructor_offset: None,
    };
    let link = |start, len, target| {
        Program::link_with_locations(
            Entry::Process,
            &method,
            &linkage,
            10,
            &[[0, start, 0x80, len, 0, target, 0, 1]],
            |_, _| Ok(()),
        )
    };
    assert!(link(12, 7, 17).is_ok());
    assert!(link(12, 3, 17).is_ok());
    assert!(matches!(link(12, 3, 16), Err(Error::Encoding)));
    for (start, len, target) in [(13, 2, 15), (12, 1, 15), (12, 3, 14)] {
        assert!(matches!(link(start, len, target), Err(Error::Encoding)));
    }
}

#[test]
fn implicit_field_access_requires_the_original_instance() {
    for write in [false, true] {
        let mut program = process(&[0x7a]).unwrap();
        program.ops = vec![Op::Load(1, true), Op::Store(0, true)];
        if write {
            program.ops.push(Op::Push(7));
        }
        program.ops.push(Op::Field {
            owner: MethodType::Helper(4),
            index: 0,
            implicit: true,
            write,
            ty: FieldType::Short,
            declared_here: true,
        });
        program.ops.push(Op::Return(if write {
            None
        } else {
            Some(MethodType::Short)
        }));
        let mut objects: Vec<_> = [1, 2]
            .into_iter()
            .map(|value| HeapObject {
                class: Some(4),
                fields: vec![value.into()],
                ..Default::default()
            })
            .collect();
        let fields = InstanceFields {
            slots: &[],
            arrays: &mut vec![],
            engines: &mut vec![],
            objects: &mut objects,
            pins: &mut vec![],
        };
        let dirty = false.into();
        let mut cx = program.instance_execution(fields, &dirty, Default::default(), &mut [], 0);
        let invoke = |cx: &mut Execution<'_>, other| {
            program.execute(cx, &[Value::Object(0), Value::Object(other)])
        };
        assert!(matches!(invoke(&mut cx, 1), Err(FAULT)));
        assert_eq!(cx.objects[1].fields[0].get(), 2);
        let result = invoke(&mut cx, 0).unwrap();
        assert!(if write {
            result.is_none()
        } else {
            result == Some(Value::Short(1))
        });
        assert_eq!(cx.objects[0].fields[0].get(), if write { 7 } else { 1 });
    }
}

#[test]
fn static_methods_require_an_explicit_instance_field_receiver() {
    let link = |method: &[u8], invocation| {
        let entry = Entry::Method(MethodSignature {
            invocation,
            arguments: [MethodType::This].into(),
            result: None,
        });
        Program::link(entry, method, &[[2, 0, 0, 0]], 0x80, 0, 1)
    };
    // Even a static method taking the same class in slot zero has no this.
    for method in [
        &[1, 0x10, 0xaf, 0, 0x3b, 0x7a][..],
        &[1, 0x10, 3, 0xb7, 0, 0x7a],
    ] {
        assert!(matches!(
            link(method, Invocation::Static),
            Err(Error::Encoding)
        ));
        assert!(link(method, Invocation::Private).is_ok());
    }
    assert!(link(&[1, 0x10, 0x18, 0x85, 0, 0x3b, 0x7a], Invocation::Static).is_ok());
}

#[test]
fn instance_field_access_respects_the_receivers_context() {
    let entry = Entry::Method(MethodSignature {
        invocation: Invocation::Static,
        arguments: [MethodType::This].into(),
        result: Some(MethodType::Short),
    });
    for (body, local_result) in [
        (&[0x18, 0x85, 0, 0x78][..], 7),
        (&[0x18, 0x10, 17, 0x89, 0, 0x18, 0x85, 0, 0x78], 17),
    ] {
        let mut code = vec![2, 0x10];
        code.extend(body);
        let method = Program::link(entry.clone(), &code, &[[2, 0, 0, 0]], 0x80, 0, 1).unwrap();
        for (receiver, expected, exception) in [
            (Value::This, Some(local_result), None),
            (
                Value::ForeignObject(0),
                None,
                Some(ExceptionClass::Security),
            ),
        ] {
            let slots = [7.into()];
            let fields = InstanceFields {
                slots: &slots,
                arrays: &mut vec![],
                objects: &mut vec![],
                pins: &mut vec![],
                engines: &mut vec![],
            };
            let dirty = false.into();
            let mut cx = method.instance_execution(fields, &dirty, Default::default(), &mut [], 0);
            let actual = cx.invoke(&method, &[receiver]).unwrap();
            assert!(actual == expected.map(Value::Short));
            assert_eq!(cx.raised, exception);
            assert_eq!(slots[0].get(), expected.unwrap_or(7));
        }
    }
}

#[test]
fn virtual_select_inherits_framework_default() {
    // Return the boolean result through ISOException.throwIt for observation.
    let code = [1, 0x20, 0x18, 0x8b, 0, 0, 0x8d, 0, 1];
    for owner in [[3, 0, 0, 6], [3, 0x80, 3, 6]] {
        let method =
            Program::link(Entry::Process, &code, &[owner, [6, 0x80, 7, 1]], 0x80, 0, 0).unwrap();
        assert_eq!(method.run(&[0; 4], false, &[], &false.into()), Err(1));
    }
}

#[test]
fn library_array_return_follows_the_declared_interface_direction() {
    let parent = 2;
    let child = 4;
    let unrelated = 6;
    let parents = Shared::new(crate::cap::RuntimeParents {
        interfaces: [(child, vec![parent])].into(),
        ..Default::default()
    });
    let link = |actual, expected| {
        let signature = MethodSignature {
            invocation: Invocation::Static,
            arguments: [MethodType::TypedArray(actual)].into(),
            result: Some(MethodType::TypedArray(expected)),
        };
        ScalarMethod::link_program(
            &signature,
            LibraryMethodBody {
                code: &[1, 0x10, 0x18, 0x77], // aload_0; areturn
                ..Default::default()
            },
            false,
            &[],
            &[],
            LibraryFieldLayout {
                ancestry: Some(parents.clone()),
                interface_ids: &[parent, child, unrelated],
                ..Default::default()
            },
            |_, _| Err(Error::Encoding),
        )
    };
    assert!(link(child, parent).is_ok());
    assert!(matches!(link(parent, child), Err(Error::Encoding)));
    assert!(matches!(link(unrelated, parent), Err(Error::Encoding)));
}

#[test]
fn local_scalar_call_uses_both_bytes_of_the_method_offset() {
    let signature = ScalarMethod::signature(
        &[crate::cap::DescriptorType::Primitive(1)],
        false,
        0x80,
        None,
    )
    .unwrap();
    // A local reference to offset 0x0302 has the same low bytes as Applet.reSelectingApplet.
    let method = ScalarMethod::link_program(
        &signature,
        LibraryMethodBody {
            code: &[0, 0, 0x8d, 0, 0, 0x7a],
            ..Default::default()
        },
        false,
        &[[6, 0, 3, 2]],
        &[(0x0302, signature.clone())],
        LibraryFieldLayout::default(),
        |_, _| Ok(()),
    )
    .unwrap();
    assert!(matches!(method.ops[0], Op::InvokeInternal(0, _)));
}

#[test]
fn imported_scalar_method_preserves_mixed_width_arguments_and_caller_stack() {
    use crate::cap::DescriptorType::Primitive;
    // (short, int, short) -> int. The last argument starts at local 3.
    let descriptor = [Primitive(4), Primitive(5), Primitive(4), Primitive(5)];
    let body = [4, 0x40, 0x21, 0x1f, 0x5c, 0x42, 0x1c, 0x5c, 0x42, 0x79];
    let signature = ScalarMethod::signature(&descriptor, true, 0x80, None).unwrap();
    let program = ScalarMethod::link_program(
        &signature,
        LibraryMethodBody {
            code: &body,
            ..Default::default()
        },
        true,
        &[],
        &[],
        LibraryFieldLayout::default(),
        |_, _| Err(Error::Encoding),
    )
    .unwrap();
    let method = ScalarMethod {
        class_refs: None,
        descriptor: descriptor.into(),
        signature,
        programs: vec![program].into(),
        entry: 0,
    };
    let mut interfaces = InterfaceTable::default();
    interfaces
        .static_imports
        .insert((0x8100, 0), Shared::new(method));
    let linkage = Linkage {
        declaring_class: None,
        interfaces: &Shared::new(interfaces),
        helper_fields: &BTreeMap::new(),
        pool: &[[6, 0x81, 0, 0], [6, 0x80, 7, 1]],
        imports: Imports {
            scalar_int: true,
            framework: 0x80,
            ..Default::default()
        },
        class_offset: 0,
        field_count: 0,
        field_types: None,
        static_fields: &[],
        internal_methods: &[],
        constructor_offset: None,
    };
    // Keep 0x1234 on the stack while max-int + 2 + (-1) wraps to min-int.
    let code = [
        5, 0x20, 0x11, 0x12, 0x34, 5, 0x14, 0x7f, 0xff, 0xff, 0xff, 2, 0x8d, 0, 0, 0x12, 16, 0x52,
        0x5e, 0x57, 0x8d, 0, 1,
    ];
    let caller =
        Program::link_with_locations(Entry::Process, &code, &linkage, 0, &[], |_, _| Ok(()))
            .unwrap();
    assert_eq!(caller.run(&[0; 4], false, &[], &false.into()), Err(0x9234));
}

#[test]
fn scalar_int_uses_two_frame_words_and_keeps_signed_32_bit_results() {
    let reason = [[6, 0x80, 7, 1]];
    // iload/istore use two local slots. Unsigned shift exposes the high word.
    let method = [
        4, 0x22, 0x14, 0x80, 1, 0, 0, 0x35, 0x22, 0x12, 16, 0x52, 0x5e, 0x8d, 0, 0,
    ];
    let program = Program::link(Entry::Process, &method, &reason, 0x80, 0, 0).unwrap();
    program.verify_process().unwrap();
    assert_eq!(program.run(&[0; 4], false, &[], &false.into()), Err(0x8001));
    for method in [
        &[1, 0x20, 0x09, 0x3c, 0x7a][..], // int exceeds maximum stack
        &[2, 0x20, 0x09, 0x3b, 0x7a],     // pop splits a two-word value
        &[2, 0x21, 0x09, 0x35, 0x7a],     // store overlaps the end of locals
        &[2, 0x22, 0x09, 0x35, 3, 0x32, 0x22, 0x3c, 0x7a], // overwrote high local's second slot
    ] {
        assert!(Program::link(Entry::Process, method, &[], 0x80, 0, 0)
            .and_then(|p| p.verify_process())
            .is_err());
    }
}

#[test]
fn dup_x_operand_limits_are_independent_of_the_package_int_flag() {
    let sig = ScalarMethod::signature(
        &[crate::cap::DescriptorType::Primitive(1)],
        false,
        0x80,
        None,
    )
    .unwrap();
    let link = |code: &[u8]| {
        ScalarMethod::link_program(
            &sig,
            LibraryMethodBody {
                code,
                ..Default::default()
            },
            false,
            &[],
            &[],
            LibraryFieldLayout::default(),
            |_, _| Ok(()),
        )
    };
    // Unreachable bytecode is decoded but has no live operand stack.
    assert!(link(&[0, 0, 0x7a, 0x3f, 0x48]).is_ok());
    assert!(matches!(
        link(&[0, 0, 0x7a, 0x3f, 0x49]),
        Err(Error::Encoding)
    ));
    assert!(matches!(
        link(&[8, 0, 3, 3, 3, 3, 0x3f, 0x40, 0x7a]),
        Err(Error::Encoding)
    ));
}

#[test]
fn mixed_word_stack_instructions_verify_and_execute() {
    let reason = [[6, 0x80, 7, 1]]; // ISOException.throwIt
    for (code, expected) in [
        (&[0x0c, 4, 0x40, 0x12, 0x5e, 0x43][..], 0xffff), // 1 - 2
        (&[4, 0x0c, 0x40, 0x21, 0x5c, 0x44, 0x5e], 1),    // 2 - 1
        (&[0x0b, 0x0c, 0x40, 0x22, 0x44, 0x5e], 1),
        // Swap [short 1, short 2] with [int 1], preserving both short values.
        (&[4, 5, 0x0b, 0x40, 0x22, 0x43, 0x5c, 0x44, 0x5e], 2),
        // [1, 2, 3, 4] becomes [3, 4, 1, 2].
        (&[4, 5, 6, 7, 0x40, 0x22, 0x3c, 0x3b], 3),
        // [1, 2, 3] -> [2, 3, 1, 2, 3], with 2 stored as an int.
        (
            &[4, 0x0c, 6, 0x3f, 0x34, 0x3b, 0x3c, 0x3b, 0x5c, 0x44, 0x5e],
            0xffff,
        ),
        // Duplicate the top two ints beneath two other ints.
        (
            &[
                0x0b, 0x0c, 0x0d, 0x0e, 0x3f, 0x48, 0x3c, 0x3c, 0x3c, 0x3c, 0x44, 0x5e,
            ],
            0xffff,
        ),
    ] {
        let mut method = vec![12, 0x20];
        method.extend_from_slice(code);
        method.extend([0x8d, 0, 0]);
        let program = Program::link(Entry::Process, &method, &reason, 0x80, 0, 0).unwrap();
        program.verify_process().unwrap();
        assert_eq!(
            program.run(&[0; 4], false, &[], &false.into()),
            Err(expected)
        );
    }
    for code in [
        &[4, 5, 6, 0x3f, 0x30][..], // three short values in the copied group
        &[4, 5, 6, 4, 0x3f, 0x14],  // three short values in the displaced group
        &[0x0b, 0x0c, 0x40, 0x12],  // splits the top int
    ] {
        let mut method = vec![12, 0x20];
        method.extend_from_slice(code);
        method.push(0x7a);
        assert!(Program::link(Entry::Process, &method, &[], 0x80, 0, 0)
            .and_then(|p| p.verify_process())
            .is_err());
    }
}

#[test]
fn word_stack_instructions_preserve_order_and_frame_bounds() {
    for (count, depth, expected) in [
        (1, 0, &[1, 2, 3, 4, 4][..]),
        (1, 3, &[1, 4, 2, 3, 4]),
        (2, 2, &[1, 2, 3, 4, 3, 4]),
        (2, 4, &[3, 4, 1, 2, 3, 4]),
    ] {
        let mut stack = vec![
            Value::Short(1),
            Value::Short(2),
            Value::Short(3),
            Value::Short(4),
        ];
        StackOp::Dup { count, depth }.apply(&mut stack).unwrap();
        assert_eq!(
            stack
                .into_iter()
                .map(|v| v.short().unwrap())
                .collect::<Vec<_>>(),
            expected
        );
    }
    // Swap a reference and a short. Both typed stores must succeed.
    let method = [2, 0x22, 0x18, 3, 0x40, 0x11, 0x2d, 0x32, 0, 0x7a];
    let program = Program::link(Entry::Process, &method, &[], 0x80, 0, 0).unwrap();
    assert_eq!(program.run(&[0; 4], false, &[], &false.into()), Ok(vec![]));
    for code in [
        &[3, 0x3c, 0x7a][..],            // pop2 underflow
        &[3, 0x3e, 0x7a],                // dup2 underflow
        &[3, 4, 0x3e, 0x3c, 0x3c, 0x7a], // max_stack = 2
        &[3, 4, 0x3f, 0x13, 0x7a],       // insertion below stack
        &[3, 4, 0x3f, 0x21, 0x7a],       // depth smaller than count
        &[3, 4, 0x40, 0x12, 0x7a],       // lower operand has only one word
    ] {
        assert!(matches!(process(code), Err(Error::Encoding)));
    }
}

#[test]
fn signed_short_branches_match_for_narrow_and_wide_offsets() {
    let pool = [[6, 0x80, 7, 1]];
    for left in [i16::MIN, 0, i16::MAX] {
        for right in [i16::MIN, 0, i16::MAX] {
            let expected = [
                left == right,
                left != right,
                left < right,
                left >= right,
                left > right,
                left <= right,
            ];
            for (condition, taken) in expected.into_iter().enumerate() {
                for single in [false, true] {
                    if single && right != 0 {
                        continue;
                    }
                    for wide in [false, true] {
                        let mut method = vec![2, 0x20, 0x11];
                        method.extend(left.to_be_bytes());
                        if !single {
                            method.push(0x11);
                            method.extend(right.to_be_bytes());
                        }
                        let base = if single { 0x60 } else { 0x6a };
                        let opcode = base + condition as u8;
                        if wide {
                            method.extend([opcode + 0x38, 0, 4]);
                        } else {
                            method.extend([opcode, 3]);
                        }
                        method.extend([0x7a, 4, 0x8d, 0, 0]);
                        let p = Program::link(Entry::Process, &method, &pool, 0x80, 0, 0).unwrap();
                        assert_eq!(
                            p.run(&[0; 4], false, &[], &false.into()),
                            if taken { Err(1) } else { Ok(vec![]) }
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn short_and_wide_reference_branches_compare_identity() {
    let pool = [[6, 0x80, 7, 1]];
    for wide in [false, true] {
        for (opcode, operands, taken) in [
            (0x66, &[1][..], true),
            (0x66, &[0x19], false),
            (0x67, &[0x19], true),
            (0x67, &[1], false),
            (0x68, &[0x19, 0x19], true),
            (0x68, &[0x18, 0x19], false),
            (0x69, &[0x19, 1], true),
            (0x69, &[1, 1], false),
        ] {
            let mut method = vec![2, 0x20];
            method.extend(operands);
            if wide {
                method.extend([opcode + 0x38, 0, 4]);
            } else {
                method.extend([opcode, 3]);
            }
            method.extend([0x7a, 0x04, 0x8d, 0, 0]);
            let p = Program::link(Entry::Process, &method, &pool, 0x80, 0, 0).unwrap();
            let result = p.run(&[0; 4], false, &[], &false.into());
            assert_eq!(result, if taken { Err(1) } else { Ok(vec![]) });
        }
    }
    assert!(matches!(process(&[3, 0x66, 2, 0x7a]), Err(Error::Encoding)));
    // Merge null with APDU before calling APDU.getBuffer().
    let method = [
        1, 0x20, 3, 0x60, 5, 1, 0x70, 3, 0x19, 0x8b, 0, 0, 0x3b, 0x7a,
    ];
    let p = Program::link(Entry::Process, &method, &[[3, 0x80, 10, 1]], 0x80, 0, 0).unwrap();
    assert_eq!(p.run(&[0; 4], false, &[], &false.into()), Ok(vec![]));
}

#[test]
fn installation_verifies_alternate_paths_and_constructor_arguments() {
    let pool = [[1, 0, 2, 0], [6, 0, 0, 1], [6, 0x80, 3, 0]];
    let link = |entry, code: &[u8]| Program::link(entry, code, &pool, 0x80, 2, 0).unwrap();
    // Pass the installation buffer to the constructor. It uses arraylength.
    let ctor = link(
        Entry::Constructor,
        &[1, 0x20, 0x18, 0x8c, 0, 2, 0x19, 0x92, 0x3b, 0x7a],
    );
    let mut code = [2, 0x30, 0x8f, 0, 0, 0x18, 0x8c, 0, 1, 0x7a];
    assert!(link(Entry::Install, &code)
        .verify_legacy_install(&ctor)
        .is_ok());
    code[5] = 3; // short argument, valid only if the constructor accepts it
    assert!(matches!(
        link(Entry::Install, &code).verify_legacy_install(&ctor),
        Err(Error::Encoding)
    ));
    // This branch always skips an invalid arraylength at runtime.
    let branch = [1, 0x30, 3, 0x60, 5, 3, 0x92, 0x3b, 0x7a];
    assert!(matches!(
        link(Entry::Install, &branch).verify_legacy_install(&ctor),
        Err(Error::Encoding)
    ));
}

#[test]
fn install_counts_all_three_lv_fields_and_aborts_an_open_transaction() {
    let pool = [
        [1, 0, 2, 0],
        [6, 0, 0, 1],
        [6, 0x80, 3, 0],
        [3, 0x80, 3, 1],
        [6, 0x80, 8, 1],
        [2, 0, 2, 0],
    ];
    let link = |entry, code: &[u8]| Program::link(entry, code, &pool, 0x80, 2, 1).unwrap();
    let ctor = link(Entry::Constructor, &[1, 0x10, 0x18, 0x8c, 0, 2, 0x7a]);
    // Keep the initialized receiver across register(). Write 17 before
    // beginTransaction and 42 inside the transaction, then return without commit.
    let installer = link(
        Entry::Install,
        &[
            3, 0x30, 0x8f, 0, 0, 0x3d, 0x8c, 0, 1, 0x3d, 0x8b, 0, 3, 0x3d, 0x10, 17, 0x89, 5, 0x8d,
            0, 4, 0x10, 42, 0x89, 5, 0x7a,
        ],
    );
    installer.verify_legacy_install(&ctor).unwrap();
    let aid = [1, 2, 3, 4, 5];
    let slots = [core::cell::Cell::new(0)];
    let install = |application: &[u8]| {
        installer.install(
            Some(&ctor),
            AppletEnvironment::default(),
            &process(&[0x7a]).unwrap(),
            InstanceFields {
                slots: &slots,
                arrays: &mut Vec::new(),
                engines: &mut Vec::new(),
                objects: &mut Vec::new(),
                pins: &mut Vec::new(),
            },
            InstallParameters {
                aid: &aid,
                privileges: &[0],
                application,
            },
        )
    };
    // Registration survives the implicit exception at the end of install().
    let check = || {
        assert_eq!(install(&[0; 118]), Ok(aid.to_vec()));
        assert_eq!(slots[0].get(), 17);
        slots[0].set(0);
        assert_eq!(install(&[0; 119]), Err(Error::Limit));
        assert_eq!(slots[0].get(), 0);
    };
    #[cfg(feature = "local-replay")]
    replay::observe_installers(check);
    #[cfg(not(feature = "local-replay"))]
    check();
}

#[test]
fn install_exception_preserves_successful_registration() {
    for (class, reason) in [(7, 1), (13, 2), (13, 5)] {
        let pool = [
            [1, 0, 2, 0],
            [6, 0, 0, 1],
            [6, 0x80, 3, 0],
            [3, 0x80, 3, 1],
            [6, 0x80, class, 1],
        ];
        let link = |entry, code: &[u8]| Program::link(entry, code, &pool, 0x80, 2, 0).unwrap();
        let ctor = link(Entry::Constructor, &[1, 0x10, 0x18, 0x8c, 0, 2, 0x7a]);
        for registered in [false, true] {
            let mut code = vec![2, 0x30, 0x8f, 0, 0, 0x3d, 0x8c, 0, 1];
            if registered {
                code.extend([0x8b, 0, 3]);
            } else {
                code.push(0x3b);
            }
            code.extend([3 + reason, 0x8d, 0, 4]);
            let installer = link(Entry::Install, &code);
            installer.verify_legacy_install(&ctor).unwrap();
            let result = installer.install(
                Some(&ctor),
                AppletEnvironment {
                    quota: crate::security_domain::MemoryQuota {
                        nonvolatile: Some(64),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                &process(&[0x7a]).unwrap(),
                InstanceFields {
                    slots: &[],
                    arrays: &mut Vec::new(),
                    engines: &mut Vec::new(),
                    objects: &mut Vec::new(),
                    pins: &mut Vec::new(),
                },
                InstallParameters {
                    aid: &[1, 2, 3, 4, 5],
                    privileges: &[0],
                    application: &[],
                },
            );
            assert_eq!(
                result,
                if registered {
                    Ok(vec![1, 2, 3, 4, 5])
                } else {
                    Err(Error::Encoding)
                }
            );
        }
    }
}

#[test]
fn constructor_initializes_all_aliases_once() {
    let pool = [[1, 0, 2, 0], [6, 0, 0, 1], [6, 0x80, 3, 0], [3, 0x80, 3, 1]];
    let link = |entry, code: &[u8]| Program::link(entry, code, &pool, 0x80, 2, 0).unwrap();
    // Keep one alias on the stack and one in local 3 across construction.
    let install = [
        2, 0x31, 0x8f, 0, 0, 0x3d, 0x2e, 0x3d, 0x8c, 0, 1, 0x3b, 0x1b, 0x8b, 0, 3, 0x7a,
    ];
    let installer = link(Entry::Install, &install);
    // Use an alias in local 1 as the receiver of super().
    let ctor = link(
        Entry::Constructor,
        &[1, 0x11, 0x18, 0x2c, 0x19, 0x8c, 0, 2, 0x7a],
    );
    assert!(installer.verify_legacy_install(&ctor).is_ok());
    for invalid in [
        &[0, 0x10, 0x7a][..],                                 // returns without super()
        &[1, 0x10, 0x18, 0x8b, 0, 3, 0x7a],                   // register before super()
        &[1, 0x10, 0x18, 0x8c, 0, 2, 0x18, 0x8c, 0, 2, 0x7a], // second super()
    ] {
        assert!(matches!(
            installer.verify_legacy_install(&link(Entry::Constructor, invalid)),
            Err(Error::Encoding)
        ));
    }
    let mut twice = install;
    twice[13..16].copy_from_slice(&[0x8c, 0, 1]); // second construction through alias
    assert!(matches!(
        link(Entry::Install, &twice).verify_legacy_install(&ctor),
        Err(Error::Encoding)
    ));
}

#[test]
fn wide_field_access_resolves_full_pool_index_and_requires_receiver() {
    let mut pool = vec![[0; 4]; 258];
    pool[0] = [6, 0x80, 7, 1]; // ISOException.throwIt
    pool[257] = [2, 0, 2, 1]; // instance slot 1
    for (get, put, expected) in [(0xaa, 0xb2, -2_i16), (0xab, 0xb3, 0x12fe)] {
        let mut method = [
            2, 0x20, 0x18, 0x11, 0x12, 0xfe, put, 1, 1, 0x18, get, 1, 1, 0x8d, 0, 0,
        ];
        let link = |code: &[u8]| Program::link(Entry::Process, code, &pool, 0x80, 2, 2);
        let fields = [0.into(), 0.into()];
        let dirty = false.into();
        assert_eq!(
            link(&method).unwrap().run(&[0; 4], false, &fields, &dirty),
            Err(expected as u16)
        );
        assert_eq!(
            (fields[0].get(), fields[1].get(), dirty.get()),
            (0, expected, true)
        );
        method[2] = 0x19; // APDU cannot receive a field write
        assert!(matches!(link(&method), Err(Error::Encoding)));
        method[2] = 0x18;
        method[12] = 2; // beyond the end of the pool
        assert!(matches!(link(&method), Err(Error::Encoding)));
    }
}

#[test]
fn extended_header_links_large_frames_and_validates_limits() {
    // Exercise the highest addressable local. Push 255 words, then consume
    // them in the same frame and pass the stored value to ISOException.
    let mut method = vec![0x80, 255, 2, 253];
    method.extend([0x08; 255]);
    method.extend([0x29, 254]);
    method.extend([0x3c; 127]);
    method.extend([0x16, 254, 0x8d, 0, 0]);
    let pool = [[6, 0x80, 7, 1]];
    let link = |code: &[u8]| Program::link(Entry::Process, code, &pool, 0x80, 0, 0);
    assert_eq!(
        link(&method)
            .unwrap()
            .run(&[0; 4], false, &[], &false.into()),
        Err(5)
    );
    for (index, value) in [(0, 0x81), (0, 0xa0), (1, 254), (3, 252), (3, 254)] {
        let mut invalid = method.clone();
        invalid[index] = value;
        assert!(matches!(link(&invalid), Err(Error::Encoding)));
    }
    assert!(matches!(link(&[0x80, 1, 2]), Err(Error::Encoding)));
}

#[test]
fn channel_is_preserved_when_the_applet_reuses_the_header() {
    let pool = [[6, 0x80, 10, 5], [6, 0x80, 10, 6], [6, 0x80, 7, 1]];
    // Overwrite buffer[0] with 0 before querying getCLAChannel().
    let method = [3, 0x20, 0x8d, 0, 0, 3, 3, 0x38, 0x8d, 0, 1, 0x8d, 0, 2];
    let p = Program::link(Entry::Process, &method, &pool, 0x80, 0, 0).unwrap();
    for (cla, channel) in [
        (0, 0),
        (0x83, 3),
        (0x40, 4),
        (0xcf, 19),
        (0xff, 0),
        (0x3f, 0),
    ] {
        assert_eq!(
            p.run(&[cla, 0, 0, 0], false, &[], &false.into()),
            Err(channel)
        );
    }
}

#[test]
fn cla_queries_use_the_correct_channel_coding() {
    let cases = [
        (0x03, [0, 0, 1, 1]),
        (0x1c, [1, 1, 1, 1]),
        (0x3c, [0, 0, 1, 0]),
        (0x4c, [0, 0, 1, 1]),
        (0x70, [1, 1, 1, 1]),
        (0x8c, [0, 1, 0, 1]),
        (0xff, [0, 0, 0, 0]),
    ];
    for (column, token) in [12, 13, 14, 17].into_iter().enumerate() {
        // Return the predicate through ISOException.throwIt for observation.
        let pool = [[3, 0x80, 10, token], [6, 0x80, 7, 1]];
        let method = [1, 0x20, 0x19, 0x8b, 0, 0, 0x8d, 0, 1];
        let p = Program::link(Entry::Process, &method, &pool, 0x80, 0, 0).unwrap();
        for (cla, expected) in cases {
            assert_eq!(
                p.run(&[cla, 0, 0, 0], false, &[], &false.into()),
                Err(expected[column])
            );
        }
    }
}

#[test]
fn arraylength_requires_an_array_operand() {
    // this, APDU and a short are each invalid as an array reference.
    for push in [0x18, 0x19, 0x03] {
        assert!(matches!(
            process(&[push, 0x92, 0x3b, 0x7a]),
            Err(Error::Encoding)
        ));
    }
}

#[test]
fn scalar_arithmetic_obeys_java_card_width_and_shift_rules() {
    // Run the decoded instructions, comparing the full int before narrowing.
    let pool = [[6, 0x80, 7, 1]];
    for (opcode, left, right, expected) in [
        (0x42, i32::MAX, 1, i32::MIN),
        (0x44, i32::MIN, 1, i32::MAX),
        (0x46, i32::MAX, 2, -2),
        (0x48, i32::MIN, -1, i32::MIN),
        (0x48, -7, 3, -2),
        (0x4a, i32::MIN, -1, 0),
        (0x4a, -7, 3, -1),
        (0x4e, 1, -1, i32::MIN),
        (0x50, i32::MIN, 63, -1),
        (0x52, i32::MIN, 63, 1),
    ] {
        let mut method = vec![4, 0x20, 0x14];
        method.extend(left.to_be_bytes());
        method.push(0x14);
        method.extend(i32::to_be_bytes(right));
        method.extend([opcode, 0x14]);
        method.extend(expected.to_be_bytes());
        method.extend([0x5f, 0x8d, 0, 0]);
        let program = Program::link(Entry::Process, &method, &pool, 0x80, 0, 0).unwrap();
        assert_eq!(program.run(&[0; 4], false, &[], &false.into()), Err(0));
    }
    for (opcode, left, right, expected) in [
        (0x41, i16::MAX, 1, i16::MIN),
        (0x43, i16::MIN, 1, i16::MAX),
        (0x45, i16::MAX, 2, -2),
        (0x47, i16::MIN, -1, i16::MIN),
        (0x47, -7, 3, -2),
        (0x49, -7, 3, -1),
        (0x4d, 1, 16, 0),
        (0x4f, i16::MIN, 31, -1),
        (0x51, -1, 16, -1),
        (0x51, i16::MIN, 31, 1),
    ] {
        let mut method = vec![2, 0x20, 0x11];
        method.extend(left.to_be_bytes());
        method.push(0x11);
        method.extend(i16::to_be_bytes(right));
        method.extend([opcode, 0x8d, 0, 0]);
        let program = Program::link(Entry::Process, &method, &pool, 0x80, 0, 0).unwrap();
        assert_eq!(
            program.run(&[0; 4], false, &[], &false.into()),
            Err(expected as u16)
        );
    }
}

#[test]
fn short_increment_checks_slot_type_and_signed_constant() {
    // Increment the short local 2 by -257 and expose it as an ISO status.
    let method = [1, 0x21, 3, 0x31, 0x96, 2, 0xfe, 0xff, 0x1e, 0x8d, 0, 0];
    let program = Program::link(Entry::Process, &method, &[[6, 0x80, 7, 1]], 0x80, 0, 0).unwrap();
    assert_eq!(program.run(&[0; 4], false, &[], &false.into()), Err(0xfeff));
    for slot in [0, 1, 2, 3] {
        assert!(matches!(
            process(&[0x59, slot, 1, 0x7a]),
            Err(Error::Encoding)
        ));
    }
}

#[test]
fn int_switches_match_signed_full_width_keys() {
    for opcode in [0x74, 0x76] {
        for key in [i32::MIN, i32::MAX] {
            for (input, expected) in [(key, 1), (!key, 2)] {
                let mut method = vec![2, 0x20, 0x14];
                method.extend(input.to_be_bytes());
                let case: i16 = if opcode == 0x74 { 13 } else { 11 };
                method.push(opcode);
                method.extend((case + 4).to_be_bytes());
                if opcode == 0x74 {
                    method.extend(key.to_be_bytes());
                } else {
                    method.extend(1u16.to_be_bytes());
                }
                method.extend(key.to_be_bytes());
                method.extend(case.to_be_bytes());
                method.extend([4, 0x8d, 0, 0, 5, 0x8d, 0, 0]);
                let program =
                    Program::link(Entry::Process, &method, &[[6, 0x80, 7, 1]], 0x80, 0, 0).unwrap();
                program.verify_process().unwrap();
                assert_eq!(
                    program.run(&[0; 4], false, &[], &false.into()),
                    Err(expected)
                );
            }
        }
    }
    assert!(process(&[3, 0x76, 0, 5, 0, 0, 0x7a]).is_err());
    assert!(process(&[10, 0x74, 0, 0, 0, 0, 0, 0, 0x7f, 0xff, 0xff, 0xff]).is_err());
}

#[test]
fn dense_short_switch_fits_the_maximum_method_length() {
    // One key push, a seven-byte stableswitch header, case offsets and return.
    const CASES: i16 = 16_379;
    let mut code = vec![0x03, 0x73];
    let target = (7 + 2 * CASES).to_be_bytes();
    code.extend(target);
    code.extend((1 - CASES).to_be_bytes());
    code.extend(0i16.to_be_bytes());
    for _ in 0..CASES {
        code.extend(target);
    }
    code.push(0x7a);
    assert_eq!(code.len(), MAX_METHOD_BYTES);
    let program = process(&code).unwrap();
    program.verify_process().unwrap();
    assert_eq!(program.run(&[0; 4], false, &[], &false.into()), Ok(vec![]));
}

#[test]
fn dense_switch_verifies_every_distinct_case_destination() {
    const CASES: i16 = 9_000;
    let first_target = 7 + 2 * CASES;
    let mut code = vec![0x03, 0x73];
    code.extend(first_target.to_be_bytes());
    code.extend(0i16.to_be_bytes());
    code.extend((CASES - 1).to_be_bytes());
    for offset in first_target..first_target + CASES {
        code.extend(offset.to_be_bytes());
    }
    code.resize(code.len() + CASES as usize, 0x7a);
    let program = process(&code).unwrap();
    program.verify_process().unwrap();
    assert_eq!(program.run(&[0; 4], false, &[], &false.into()), Ok(vec![]));
}

#[test]
fn switch_table_and_all_successors_are_verified() {
    // One case and default, both targeting return.
    let mut code = [3, 0x73, 0, 9, 0, 0, 0, 0, 0, 9, 0x7a];
    assert!(process(&code).is_ok());
    code[9] = 8; // inside the last operand
    assert!(matches!(process(&code), Err(Error::Encoding)));
    code[9] = 0; // back edge to switch without a key
    assert!(matches!(process(&code), Err(Error::Encoding)));
    code[5] = 1; // high below low
    assert!(matches!(process(&code), Err(Error::Encoding)));
    let unsorted = [3, 0x75, 0, 13, 0, 2, 0, 1, 0, 13, 0, 0, 0, 13, 0x7a];
    assert!(matches!(process(&unsorted), Err(Error::Encoding)));
}

#[test]
fn absent_crypto_factories_raise_catchable_no_such_algorithm() {
    for (package, class, token, operands) in [
        (0x81, 11, 2, &[0x10, 127, 3][..]),
        (0x81, 22, 0, &[0x10, 127, 3]),
        (0x81, 16, 0, &[0x10, 127, 3]),
        (0x81, 31, 0, &[0x10, 127]),
        (0x82, 1, 0, &[0x10, (-12i8) as u8, 3]), // ALG_AES_CCM
        (0x82, 1, 0, &[0x10, (-13i8) as u8, 3]), // ALG_AES_GCM
        (0x82, 1, 2, &[0x10, (-14i8) as u8, 3, 3]), // CIPHER_AES_CCM, PAD_NULL
        (0x82, 1, 2, &[0x10, (-15i8) as u8, 3, 3]), // CIPHER_AES_GCM, PAD_NULL
    ] {
        let pool = [
            [6, package, class, token],
            [1, 0x81, 12, 0], // CryptoException
            [3, 0x81, 12, 1], // getReason()
            [6, 0x80, 7, 1],  // ISOException.throwIt(short)
            [1, 0x81, 16, 0], // KeyPair
        ];
        let linkage = Linkage {
            declaring_class: None,
            pool: &pool,
            imports: Imports {
                framework: 0x80,
                security: Some(0x81),
                crypto: Some(0x82),
                ..Default::default()
            },
            class_offset: 0,
            interfaces: &Default::default(),
            helper_fields: &BTreeMap::new(),
            field_count: 0,
            field_types: None,
            static_fields: &[],
            internal_methods: &[],
            constructor_offset: None,
        };
        let mut code = vec![4, 0x20];
        if class == 16 {
            code.extend([0x8f, 0, 4, 0x3d]); // new; dup
        }
        code.extend_from_slice(operands);
        let call = code.len() as u8;
        code.extend([if class == 16 { 0x8c } else { 0x8d }, 0, 0, 0x3b, 0x7a]);
        let handler = code.len() as u8;
        code.extend([0x8b, 0, 2, 0x8d, 0, 3]);
        let method = Program::link_with_locations(
            Entry::Process,
            &code,
            &linkage,
            0,
            &[[0, call, 0, 3, 0, handler, 0, 1]],
            |_, _| Ok(()),
        )
        .unwrap();
        assert_eq!(method.run(&[0; 4], false, &[], &false.into()), Err(3));
    }
}

#[test]
fn initialized_one_shot_resumes_sha256_and_closes_idempotently() {
    use sha2::{Digest, Sha256};
    let pool = [
        [6, 0x81, 31, 0], // InitializedMessageDigest.OneShot.open(byte)
        [3, 0x81, 26, 6], // InitializedMessageDigest.setInitialDigest
        [3, 0x81, 11, 1], // MessageDigest.doFinal
        [3, 0x81, 31, 7], // InitializedMessageDigest.OneShot.close
        [3, 0x80, 10, 6], // APDU.setIncomingAndReceive
        [3, 0x80, 10, 1], // APDU.getBuffer
        [3, 0x80, 10, 8], // APDU.setOutgoingAndSend
        [1, 0x81, 12, 0], // CryptoException
        [3, 0x81, 12, 1], // getReason
        [6, 0x80, 7, 1],  // ISOException.throwIt
    ];
    let interface_table = InterfaceTable {
        security_package: Some(0x81),
        ..Default::default()
    };
    let linkage = Linkage {
        declaring_class: None,
        pool: &pool,
        imports: Imports {
            framework: 0x80,
            security: Some(0x81),
            ..Default::default()
        },
        class_offset: 0,
        interfaces: &Shared::new(interface_table),
        helper_fields: &BTreeMap::new(),
        field_count: 0,
        field_types: None,
        static_fields: &[],
        internal_methods: &[],
        constructor_offset: None,
    };
    let code = [
        7, 0x22, 0x19, 0x8b, 0, 4, 0x3b, // receive command data
        0x19, 0x8b, 0, 5, 0x2e, // buf = apdu.getBuffer()
        7, 0x8d, 0, 0, 0x2d, // digest = open(ALG_SHA_256)
        0x1a, 0x1b, 8, 0x10, 32, 0x1b, 0x10, 37, 4, 0x8b, 0, 1, // setInitialDigest
        0x1a, 0x1b, 0x10, 38, 4, 0x1b, 3, 0x8b, 0, 2, 0x3b, // hash last byte
        0x1a, 0x1b, 0x10, 38, 4, 0x1b, 0x10, 32, 0x8b, 0, 2, 0x3b, // hash again after reset
        0x1a, 0x8b, 0, 3, 0x1a, 0x8b, 0, 3, // close twice
        0x19, 3, 0x10, 64, 0x8b, 0, 6, 0x7a, 0x8b, 0, 8, 0x8d, 0, 9, // report caught reason
    ];
    let set_initial = code.windows(3).position(|op| op == [0x8b, 0, 1]).unwrap() as u8;
    let handler = code.len() as u8 - 6;
    let method = Program::link_with_locations(
        Entry::Process,
        &code,
        &linkage,
        0,
        &[[0, set_initial, 0, 3, 0, handler, 0, 7]],
        |_, _| Ok(()),
    )
    .unwrap();
    method.verify_process().unwrap();
    // OpenSSL SHA256_Update over 64 zero bytes gives these intermediate words.
    let mut apdu = vec![0, 0, 0, 0, 34];
    for word in [
        0xda5698be_u32,
        0x17b9b469,
        0x62335799,
        0x779fbeca,
        0x8ce5d491,
        0xc0d26243,
        0xbafef9ea,
        0x1837a9d8,
    ] {
        apdu.extend(word.to_be_bytes());
    }
    apdu.extend([64, 0, 64]);
    let response = method.run(&apdu, false, &[], &false.into()).unwrap();
    assert_eq!(&response[..32], &Sha256::digest([0; 65])[..]);
    assert_eq!(&response[32..], &Sha256::digest([0])[..]);
    for invalid_length in [0, 63] {
        apdu[37] = invalid_length;
        assert_eq!(method.run(&apdu, false, &[], &false.into()), Err(1));
    }
}

#[test]
fn nested_subroutines_return_through_independent_locals() {
    for depth in [16, 17] {
        // Each subroutine keeps its own return address and calls the next.
        let mut method = vec![0x80, 1, 2, depth, 0x71, 0, 4, 0x7a];
        for level in 0..depth {
            let slot = level + 2;
            method.extend([0x28, slot]);
            if level + 1 < depth {
                method.extend([0x71, 0, 5]);
            }
            method.extend([0x72, slot]);
        }
        let p = Program::link(Entry::Process, &method, &[], 0x80, 0, 0).unwrap();
        assert_eq!(p.run(&[0; 4], false, &[], &false.into()), Ok(vec![]));
    }
}

#[test]
fn gp_calls_from_unprivileged_applet_observe_unavailable_services() {
    for (token, args, reference) in [
        (3, &[0x04][..], true),          // getCVM(byte)
        (10, &[0x01, 0x04], true),       // getService(null, short)
        (7, &[0x01, 0x03, 0x04], false), // setATRHistBytes(null, 0, 1)
    ] {
        let pool = [[6, 0x81, 3, token], [6, 0x80, 7, 1]];
        let linkage = Linkage {
            declaring_class: None,
            pool: &pool,
            imports: Imports {
                framework: 0x80,
                globalplatform: Some(0x81),
                ..Default::default()
            },
            class_offset: 0,
            interfaces: &Default::default(),
            helper_fields: &BTreeMap::new(),
            field_count: 0,
            field_types: None,
            static_fields: &[],
            internal_methods: &[],
            constructor_offset: None,
        };
        let mut code = vec![3, 0x20];
        code.extend_from_slice(args);
        code.extend([0x8d, 0, 0]);
        // Null or false returns normally. Any other result throws ISOException.
        code.extend([if reference { 0x66 } else { 0x60 }, 6, 4, 0x8d, 0, 1, 0x7a]);
        let program =
            Program::link_with_locations(Entry::Process, &code, &linkage, 0, &[], |_, _| Ok(()))
                .unwrap();
        assert_eq!(program.run(&[0; 4], false, &[], &false.into()), Ok(vec![]));
    }
}

#[test]
fn deselect_array_access_checks_context_before_subscript() {
    for (array_type, kind, load, store) in [
        (MethodType::Buffer, ArrayKind::Byte, 0x25, 0x38),
        (MethodType::ShortArray, ArrayKind::Short, 0x26, 0x39),
        (MethodType::ObjectArray, ArrayKind::Reference, 0x24, 0x37),
        (MethodType::IntArray, ArrayKind::Int, 0x27, 0x3a),
    ] {
        for write in [false, true] {
            let entry = Entry::Method(MethodSignature {
                invocation: Invocation::Static,
                arguments: [array_type].into(),
                result: None,
            });
            // The array is empty. An index of zero is always out of bounds.
            let mut code = vec![4, 0x10, 0x18, 3];
            if write {
                code.extend([
                    match kind {
                        ArrayKind::Reference => 1,
                        ArrayKind::Int => 0x0a,
                        _ => 3,
                    },
                    store,
                ]);
            } else {
                code.extend([load, if kind == ArrayKind::Int { 0x3c } else { 0x3b }]);
            }
            code.push(0x7a);
            let program = Program::link(entry, &code, &[], 0x80, 0, 0).unwrap();
            for (outside, arg, expected) in [
                (true, Value::Array(0, kind), ExceptionClass::Security),
                (false, Value::Array(0, kind), ExceptionClass::ArrayBounds),
                (true, Value::Null, ExceptionClass::NullPointer),
            ] {
                let mut arrays = vec![HeapArray {
                    kind,
                    lifetime: Lifetime::Deselect,
                    ..Default::default()
                }];
                let dirty = false.into();
                let (mut objects, mut pins, mut engines) = (Vec::new(), Vec::new(), Vec::new());
                let mut frame = program.instance_execution(
                    InstanceFields {
                        arrays: &mut arrays,
                        slots: &[],
                        objects: &mut objects,
                        pins: &mut pins,
                        engines: &mut engines,
                    },
                    &dirty,
                    AppletEnvironment {
                        outside_selected_context: outside,
                        ..Default::default()
                    },
                    &mut [],
                    0,
                );
                frame.invoke(&program, &[arg]).unwrap();
                assert_eq!(frame.raised, Some(expected));
            }
        }
    }
}

#[test]
fn transient_array_length_and_type_checks_observe_the_selected_context() {
    // Each method takes a byte array and returns a short.
    for (instructions, selected, null_result, null_error) in [
        (&[0x92][..], 2, None, Some(ExceptionClass::NullPointer)),
        (&[0x95, 11, 0, 0], 1, Some(0), None), // instanceof byte[]
        (&[0x95, 12, 0, 0], 0, Some(0), None), // instanceof short[]
        (
            &[0x94, 11, 0, 0, 0x92],
            2,
            None,
            Some(ExceptionClass::NullPointer),
        ),
    ] {
        let mut code = vec![1, 0x10, 0x18];
        code.extend_from_slice(instructions);
        code.push(0x78);
        let entry = Entry::Method(MethodSignature {
            invocation: Invocation::Static,
            arguments: [MethodType::Buffer].into(),
            result: Some(MethodType::Short),
        });
        let method = Program::link(entry, &code, &[], 0x80, 0, 0).unwrap();
        let array = Value::Array(0, ArrayKind::Byte);
        for (outside, argument, result, error) in [
            (false, array, Some(selected), None),
            (true, array, None, Some(ExceptionClass::Security)),
            (true, Value::Null, null_result, null_error),
        ] {
            let mut arrays = vec![HeapArray {
                bytes: vec![11, 12],
                lifetime: Lifetime::Deselect,
                ..Default::default()
            }];
            let dirty = false.into();
            let (mut objects, mut pins, mut engines) = (Vec::new(), Vec::new(), Vec::new());
            let mut frame = method.instance_execution(
                InstanceFields {
                    arrays: &mut arrays,
                    slots: &[],
                    objects: &mut objects,
                    pins: &mut pins,
                    engines: &mut engines,
                },
                &dirty,
                AppletEnvironment {
                    outside_selected_context: outside,
                    ..Default::default()
                },
                &mut [],
                0,
            );
            let actual = frame.invoke(&method, &[argument]).unwrap();
            assert_eq!(frame.raised, error);
            assert!(actual == result.map(Value::Short));
        }
    }
}

#[test]
fn is_transient_reports_foreign_library_array_lifetime() {
    let method = Program::link(
        Entry::Method(MethodSignature {
            invocation: Invocation::Static,
            arguments: [MethodType::Object].into(),
            result: Some(MethodType::Short),
        }),
        &[1, 0x10, 0x18, 0x8d, 0, 0, 0x78],
        &[[6, 0x80, 8, 10]], // JCSystem.isTransient(Object)
        0x80,
        0,
        0,
    )
    .unwrap();
    let field = LibraryFields::new(b"library", vec![(0, FieldType::ByteArray)], vec![0]);
    for lifetime in [Lifetime::Persistent, Lifetime::Reset, Lifetime::Deselect] {
        let owner = Default::default();
        let peer = Default::default();
        let mut arrays = vec![HeapArray {
            lifetime,
            ..Default::default()
        }];
        let aids = [b"owner".to_vec(), b"reader".to_vec()];
        let dirty = false.into();
        let fields = InstanceFields {
            slots: &[],
            objects: &mut vec![],
            arrays: &mut arrays,
            engines: &mut vec![],
            pins: &mut vec![],
        };
        let mut cx = method.instance_execution(
            fields,
            &dirty,
            AppletEnvironment {
                aids: &aids,
                package_arrays: Some(&owner),
                ..Default::default()
            },
            &mut [],
            0,
        );
        library_fields::access(&mut cx, &field, 0, Some(Value::Array(0, ArrayKind::Byte))).unwrap();
        cx.environment.current = 1;
        cx.environment.package_arrays = Some(&peer);
        let reference = library_fields::access(&mut cx, &field, 0, None)
            .unwrap()
            .unwrap();
        assert!(matches!(reference, Value::ForeignArray(..)));
        let value = cx
            .invoke(&method, &[reference])
            .unwrap()
            .unwrap()
            .short()
            .unwrap();
        assert_eq!(value, lifetime as i16);
    }
}

#[test]
fn array_equals_checks_the_receiver_context_only() {
    let entry = Entry::Method(MethodSignature {
        invocation: Invocation::Static,
        arguments: [MethodType::Buffer, MethodType::Object].into(),
        result: Some(MethodType::Short),
    });
    let linkage = Linkage {
        pool: &[
            [3, 0x81, 0, 0], // Object.equals(Object)
            [6, 0x80, 8, 3], // JCSystem.getAID()
            [6, 0x80, 8, 6], // JCSystem.getPreviousContextAID()
        ],
        imports: Imports {
            java_lang: Some(0x81),
            framework: 0x80,
            ..Default::default()
        },
        declaring_class: None,
        class_offset: 0,
        field_count: 0,
        interfaces: &Shared::default(),
        helper_fields: &BTreeMap::new(),
        field_types: None,
        static_fields: &[],
        internal_methods: &[],
        constructor_offset: None,
    };
    let method = Program::link_with_locations(
        entry,
        &[
            3, 0x22, // max_stack = 3, two arguments and two local references
            0x8d, 0, 1, 0x2d, // Save the caller's current AID in local 2.
            0x8d, 0, 2, 0x2e, // Save its previous context AID in local 3.
            0x18, 0x19, 0x8b, 0, 0, // receiver.equals(argument)
            0x1a, 0x8d, 0, 1, 0x69, 9, // if current AID changed, fail
            0x1b, 0x8d, 0, 2, 0x69, 3,    // if previous context AID changed, fail
            0x78, // Return the result of equals.
            0x3b, 0x02, 0x78, // Discard the result and report failure (-1).
        ],
        &linkage,
        0,
        &[],
        |_, _| Ok(()),
    )
    .unwrap();
    let local = Value::Array(0, ArrayKind::Byte);
    let foreign = Value::ForeignArray(0, ArrayKind::Byte);
    for (receiver, argument, outside, result, exception) in [
        (local, local, false, Some(1), None),
        (local, foreign, false, Some(0), None),
        (Value::Buffer, Value::Buffer, true, Some(1), None),
        (foreign, local, false, None, Some(ExceptionClass::Security)),
        (local, local, true, None, Some(ExceptionClass::Security)),
    ] {
        let mut arrays = vec![HeapArray {
            lifetime: Lifetime::Deselect,
            ..Default::default()
        }];
        let fields = InstanceFields {
            arrays: &mut arrays,
            slots: &[],
            objects: &mut vec![],
            pins: &mut vec![],
            engines: &mut vec![],
        };
        let dirty = false.into();
        let mut cx = method.instance_execution(
            fields,
            &dirty,
            AppletEnvironment {
                outside_selected_context: outside,
                ..Default::default()
            },
            &mut [],
            0,
        );
        let actual = cx.invoke(&method, &[receiver, argument]).unwrap();
        assert_eq!(cx.raised, exception);
        assert!(actual == result.map(Value::Short));
    }
}

#[test]
fn call_frame_limit_stops_before_the_next_method_and_restores_the_depth() {
    let signature = MethodSignature {
        invocation: Invocation::Static,
        arguments: Shared::default(),
        result: Some(MethodType::Short),
    };
    let method = Program::link(
        Entry::Method(signature),
        &[1, 0, 0x04, 0x78],
        &[],
        0x80,
        0,
        0,
    )
    .unwrap();
    // Represent the already active callers without consuming the host test thread's stack.
    for (active, expected) in [(15, Ok(Some(Value::Short(1)))), (16, Err(FAULT))] {
        let mut arrays = Vec::new();
        let mut engines = Vec::new();
        let mut objects = Vec::new();
        let mut pins = Vec::new();
        let dirty = false.into();
        let mut frame = method.instance_execution(
            InstanceFields {
                slots: &[],
                arrays: &mut arrays,
                engines: &mut engines,
                objects: &mut objects,
                pins: &mut pins,
            },
            &dirty,
            AppletEnvironment::default(),
            &mut [],
            0,
        );
        frame.call_depth = active;
        let remaining = frame.remaining;
        let result = frame.invoke(&method, &[]);
        assert!(result == expected);
        assert_eq!(frame.call_depth, active);
        assert_eq!(frame.remaining == remaining, active == 16);
    }
}

#[test]
fn ordinary_interface_operations_check_the_shared_receivers_package() {
    let mut packages = Vec::new();
    let mut applets = Vec::new();
    for mut pe in [
        include_bytes!("../../../vesta-testkit/fixtures/javacard/peer-buffer.der").as_slice(),
        include_bytes!("../../../vesta-testkit/fixtures/javacard/peer-buffer-foreign.der")
            .as_slice(),
    ] {
        let mut fields = crate::required(&mut pe, 0xa8).unwrap();
        crate::required(&mut fields, 0xa0).unwrap();
        crate::application::install(
            fields,
            true,
            crate::ApduTransport::T0.into(),
            core::iter::empty(),
            &mut packages,
            &mut applets,
            None,
        )
        .unwrap();
    }
    let package = applets[0].linked_package();
    // Use the same PeerValue.value interface and token as PeerBuffer.process.
    let (interface, token) = package
        .program
        .ops
        .iter()
        .find_map(|op| match op {
            Op::InvokeInterface(interface, token, _) => Some((*interface, *token)),
            _ => None,
        })
        .unwrap();
    let [hi, lo] = interface.to_be_bytes();
    let linkage = Linkage {
        interfaces: &package.interfaces,
        pool: &[[1, hi, lo, 0]],
        imports: Imports {
            interfaces: &[interface],
            framework: 0x80,
            ..Default::default()
        },
        declaring_class: None,
        helper_fields: &package.helper_fields,
        class_offset: u16::MAX,
        field_count: 0,
        field_types: None,
        static_fields: &[],
        internal_methods: &[],
        constructor_offset: None,
    };
    // Each linked method takes a single reference and returns a short. Neither
    // body contains a checkcast, so any exception comes from the tested opcode.
    for (argument, instruction, same_package) in [
        (MethodType::Object, &[0x95, 0, 0, 0][..], 1),
        (
            MethodType::Interface(interface),
            &[0x8e, 1, 0, 0, token][..],
            17,
        ),
    ] {
        let mut body = vec![1, 0x10, 0x18];
        body.extend_from_slice(instruction);
        body.push(0x78);
        let entry = Entry::Method(MethodSignature {
            invocation: Invocation::Static,
            arguments: [argument].into(),
            result: Some(MethodType::Short),
        });
        let method =
            Program::link_with_locations(entry, &body, &linkage, 0, &[], |_, _| Ok(())).unwrap();
        for (owner, expected, exception) in [
            (2, Some(same_package), None),
            (3, None, Some(ExceptionClass::Security)),
        ] {
            let dirty = false.into();
            let (mut arrays, mut objects, mut engines, mut pins) =
                (Vec::new(), Vec::new(), Vec::new(), Vec::new());
            let mut frame = method.instance_execution(
                InstanceFields {
                    slots: &[],
                    arrays: &mut arrays,
                    objects: &mut objects,
                    engines: &mut engines,
                    pins: &mut pins,
                },
                &dirty,
                AppletEnvironment {
                    peer_applets: &applets,
                    current: 0,
                    selected_applet: Some(0),
                    interfaces: Some(&package.interfaces),
                    ..Default::default()
                },
                &mut [],
                0,
            );
            let receiver = Value::Shared(shareable::Reference::applet(owner));
            let result = frame.invoke(&method, &[receiver]);
            assert!(
                result == Ok(expected.map(Value::Short)),
                "opcode {:02x}, owner {owner}, fault {:?}",
                instruction[0],
                result.err()
            );
            assert_eq!(frame.raised, exception);
        }
    }
}

#[test]
fn single_use_signature_and_cipher_can_be_released_and_reacquired() {
    for (pkg, class, base, close, algorithm, args, expected) in [
        (0x81, 33, 15, 14, 1, &[3, 0x10, 10, 6][..], 49), // CMAC
        (0x82, 2, 1, 8, 2, &[4, 4][..], 13),              // AES CBC no padding
    ] {
        let pool = [
            [6, pkg, class, 0],
            [3, pkg, class, close],
            [3, pkg, base, algorithm],
            [6, 0x80, 7, 1],
            [1, 0x81, 12, 0], // CryptoException
            [3, 0x81, 12, 1], // getReason
        ];
        let interfaces = InterfaceTable {
            security_package: Some(0x81),
            cipher_class: Some(0x8201),
            ..Default::default()
        };
        let linkage = Linkage {
            declaring_class: None,
            pool: &pool,
            imports: Imports {
                framework: 0x80,
                security: Some(0x81),
                crypto: Some(0x82),
                ..Default::default()
            },
            class_offset: 0,
            interfaces: &Shared::new(interfaces),
            helper_fields: &BTreeMap::new(),
            field_count: 0,
            field_types: None,
            static_fields: &[],
            internal_methods: &[],
            constructor_offset: None,
        };
        let mut code = vec![4, 0x21];
        code.extend_from_slice(args);
        code.extend([0x8d, 0, 0, 0x2d, 0x1a, 0x8b, 0, 1]); // open, store, close
        code.extend_from_slice(args);
        code.extend([0x8d, 0, 0, 0x1a, 0x8b, 0, 1, 0x8b, 0, 2, 0x8d, 0, 3]); // stale close, base getter
        let program =
            Program::link_with_locations(Entry::Process, &code, &linkage, 0, &[], |_, _| Ok(()))
                .unwrap();
        program.verify_process().unwrap();
        assert_eq!(
            program.run(&[0; 4], false, &[], &false.into()),
            Err(expected)
        );
        // The same imports also resolve when the requested combination is absent.
        let mut code = vec![4, 0x20];
        let mut unknown = args.to_vec();
        *unknown.last_mut().unwrap() = 2; // padding byte -1
        code.extend_from_slice(&unknown);
        let call = code.len() as u8;
        code.extend([0x8d, 0, 0, 0x3b, 0x7a]);
        let catch = code.len() as u8;
        code.extend([0x8b, 0, 5, 0x8d, 0, 3]);
        let program = Program::link_with_locations(
            Entry::Process,
            &code,
            &linkage,
            0,
            &[[0, call, 0, 3, 0, catch, 0, 4]],
            |_, _| Ok(()),
        )
        .unwrap();
        assert_eq!(program.run(&[0; 4], false, &[], &false.into()), Err(3));
    }
}

#[test]
fn single_use_crypto_known_answers_and_errors() {
    use Value::{Buffer, Object, Short};
    let program = process(&[0x7a]).unwrap();
    let dirty = false.into();
    let mut buffer = [0; 64];
    let mut key_bytes = vec![0; 17];
    key_bytes[0] = 1; // initialized 128-bit AES key
    let mut arrays = vec![HeapArray {
        kind: ArrayKind::Byte,
        bytes: key_bytes,
        ..Default::default()
    }];
    let mut objects = vec![HeapObject {
        class: Some(0x8114),
        fields: vec![1.into()],
        ..Default::default()
    }];
    let mut pins = Vec::new();
    let mut engines = Vec::new();
    let mut cx = program.instance_execution(
        InstanceFields {
            slots: &[],
            arrays: &mut arrays,
            objects: &mut objects,
            engines: &mut engines,
            pins: &mut pins,
        },
        &dirty,
        Default::default(),
        &mut buffer,
        0,
    );
    let cipher =
        |op, kind, token| cipher::Call::resolve(op, kind, token, 0x82, Some(0x81), true).unwrap();
    let open_cipher = cipher(0x8d, 6, 0);
    let open_signature = signature::Method::Open;
    let report = |cx: &mut Execution<'_>, class: ExceptionClass, reason: u16| {
        assert!(cx.raised.take() == Some(class));
        assert_eq!(cx.reasons[class as usize], reason);
    };
    open_cipher
        .invoke(&mut cx, &[Short(127), Short(0)])
        .ok()
        .unwrap();
    report(&mut cx, ExceptionClass::Crypto, 3);
    open_signature
        .invoke(0x8121, &mut cx, &[Short(127), Short(0), Short(0)])
        .ok()
        .unwrap();
    report(&mut cx, ExceptionClass::Crypto, 3);
    let enc = open_cipher
        .invoke(&mut cx, &[Short(1), Short(1)])
        .ok()
        .flatten()
        .unwrap();
    let sig_args = [Short(0), Short(10), Short(3)];
    let sig = open_signature
        .invoke(0x8121, &mut cx, &sig_args)
        .ok()
        .flatten()
        .unwrap();
    open_signature
        .invoke(0x8121, &mut cx, &sig_args)
        .ok()
        .unwrap();
    report(&mut cx, ExceptionClass::System, 5);
    open_cipher
        .invoke(&mut cx, &[Short(1), Short(1)])
        .ok()
        .unwrap();
    report(&mut cx, ExceptionClass::System, 5);
    cipher(0x8b, 3, 3)
        .invoke(&mut cx, &[enc, Object(0), Short(2)])
        .ok()
        .unwrap();
    cipher(0x8b, 3, 1)
        .invoke(
            &mut cx,
            &[enc, Buffer, Short(0), Short(16), Buffer, Short(0)],
        )
        .ok()
        .unwrap();
    assert_eq!(
        cx.buffer[..16],
        [
            0x66, 0xe9, 0x4b, 0xd4, 0xef, 0x8a, 0x2c, 0x3b, 0x88, 0x4c, 0xfa, 0x59, 0xca, 0x34,
            0x2b, 0x2e
        ]
    );
    signature::Method::Init
        .invoke(0x810f, &mut cx, &[sig, Object(0), Short(1)])
        .ok()
        .unwrap();
    signature::Method::Sign
        .invoke(
            0x810f,
            &mut cx,
            &[sig, Buffer, Short(0), Short(0), Buffer, Short(0)],
        )
        .ok()
        .unwrap();
    assert_eq!(
        cx.buffer[..16],
        [
            0x43, 0x87, 0xc1, 0x4b, 0x46, 0xef, 0x7e, 0x17, 0x6d, 0xce, 0xef, 0xa8, 0x62, 0xd7,
            0x2f, 0xf9
        ]
    );
    signature::Method::Update
        .invoke(0x810f, &mut cx, &[sig, Buffer, Short(0), Short(0)])
        .ok()
        .unwrap();
    report(&mut cx, ExceptionClass::Crypto, 5);
    cipher(0x8b, 3, 5)
        .invoke(
            &mut cx,
            &[enc, Buffer, Short(0), Short(0), Buffer, Short(0)],
        )
        .ok()
        .unwrap();
    report(&mut cx, ExceptionClass::Crypto, 5);
    let owner = cx.environment.current;
    cx.environment.current = owner + 1;
    assert!(matches!(
        signature::Method::Close.invoke(0x8121, &mut cx, &[sig]),
        Err(util::UtilError::Raised(ExceptionClass::Security))
    ));
    assert!(matches!(
        cipher(0x8b, 3, 2).invoke(&mut cx, &[enc]),
        Err(util::UtilError::Raised(ExceptionClass::Security))
    ));
    cx.environment.current = owner;
    signature::Method::Close
        .invoke(0x8121, &mut cx, &[sig])
        .ok()
        .unwrap();
    signature::Method::Algorithm
        .invoke(0x810f, &mut cx, &[sig])
        .ok()
        .unwrap();
    report(&mut cx, ExceptionClass::Crypto, 5);
    cipher(0x8b, 3, 8).invoke(&mut cx, &[enc]).ok().unwrap();
    cipher(0x8b, 3, 2).invoke(&mut cx, &[enc]).ok().unwrap();
    report(&mut cx, ExceptionClass::Crypto, 5);
    assert_eq!((cx.objects.len(), cx.arrays.len()), (1, 1));
}

/// Link a package method and call it from a client whose NullPointerException
/// handler returns -1. The normal path returns the library result unchanged.
fn run_imported_short_method(code: &[u8], pool: &[[u8; 4]]) -> i16 {
    let descriptor = [crate::cap::DescriptorType::Primitive(4)];
    let signature = ScalarMethod::signature(&descriptor, false, 0x81, None).unwrap();
    let provider = ScalarMethod::link_program(
        &signature,
        LibraryMethodBody {
            code,
            ..Default::default()
        },
        false,
        pool,
        &[],
        LibraryFieldLayout {
            java_lang: 0x81,
            ancestry: Some(Shared::default()),
            ..Default::default()
        },
        |_, _| Ok(()),
    )
    .unwrap();
    let method = ScalarMethod {
        class_refs: None,
        descriptor: descriptor.into(),
        signature: signature.clone(),
        programs: vec![provider].into(),
        entry: 0,
    };
    let mut table = InterfaceTable::default();
    table
        .static_imports
        .insert((0x8200, 0), Shared::new(method));
    let linkage = Linkage {
        declaring_class: None,
        interfaces: &Shared::new(table),
        helper_fields: &BTreeMap::new(),
        pool: &[[6, 0x82, 0, 0], [1, 0x81, 7, 0]],
        imports: Imports {
            framework: 0x80,
            java_lang: Some(0x81),
            ..Default::default()
        },
        class_offset: 0,
        field_count: 0,
        field_types: None,
        static_fields: &[],
        internal_methods: &[],
        constructor_offset: None,
    };
    let caller = Program::link_with_locations(
        Entry::Method(signature),
        &[1, 0, 0x8d, 0, 0, 0x78, 0x3b, 2, 0x78],
        &linkage,
        0,
        &[[0, 2, 0x80, 3, 0, 6, 0, 1]],
        |_, _| Ok(()),
    )
    .unwrap();
    let mut arrays = Vec::new();
    let fields = InstanceFields {
        slots: &[],
        arrays: &mut arrays,
        engines: &mut vec![],
        objects: &mut vec![],
        pins: &mut vec![],
    };
    let dirty = false.into();
    let mut context = caller.instance_execution(fields, &dirty, Default::default(), &mut [], 0);
    caller
        .execute(&mut context, &[])
        .unwrap()
        .unwrap()
        .short()
        .unwrap()
}

#[test]
fn imported_method_throws_to_callers_handler() {
    assert_eq!(run_imported_short_method(&[1, 0, 1, 0x93], &[]), -1);
}

#[test]
fn imported_method_returns_from_finally_subroutine() {
    // Initialize local 0, call a finally block twice, then return the counter.
    let code = [
        1, 2, 3, 0x2f, 0x71, 0, 8, 0x71, 0, 5, 0x1c, 0x78, 0x2c, 0x59, 0, 1, 0x72, 1,
    ];
    assert_eq!(run_imported_short_method(&code, &[]), 2);
}

#[test]
fn imported_method_can_use_an_object_array_locally() {
    // Allocate Object[1], store and read null at 0, return the array length.
    let code = [
        3, 1, 4, 0x91, 0, 0, 0x2b, 0x18, 3, 1, 0x37, 0x18, 3, 0x24, 0x3b, 0x18, 0x92, 0x78,
    ];
    assert_eq!(run_imported_short_method(&code, &[[1, 0x81, 0, 0]]), 1);
}

#[test]
fn imported_method_allocates_and_initializes_plain_objects() {
    // Two completed allocations compare unequal by reference.
    let code = [
        3, 0, 0x8f, 0, 0, 0x3d, 0x8c, 0, 1, 0x8f, 0, 0, 0x3d, 0x8c, 0, 1, 0x69, 4, 3, 0x78, 4, 0x78,
    ];
    let pool = [[1, 0x81, 0, 0], [6, 0x81, 0, 0]];
    assert_eq!(run_imported_short_method(&code, &pool), 1);
}

#[test]
fn volatile_array_getter_checks_selected_and_triggered_contexts() {
    let mut program = process(&[0x7a]).unwrap();
    program.ops = vec![
        Op::Native(Native::UiccVolatileArray),
        Op::ArrayLength,
        Op::Return(Some(MethodType::Short)),
    ];
    assert!(shareable::peer_instruction(&Op::Native(
        Native::UiccVolatileArray
    )));
    for (current, allowed) in [(0, true), (1, true), (2, false), (64, false)] {
        let mut arrays = Vec::new();
        let mut engines = Vec::new();
        let mut objects = Vec::new();
        let mut pins = Vec::new();
        let dirty = false.into();
        let mut cx = program.instance_execution(
            InstanceFields {
                slots: &[],
                arrays: &mut arrays,
                engines: &mut engines,
                objects: &mut objects,
                pins: &mut pins,
            },
            &dirty,
            AppletEnvironment {
                current,
                volatile_array_contexts: 0b11,
                ..Default::default()
            },
            &mut [],
            0,
        );
        let result = program.execute(&mut cx, &[Value::This, Value::Apdu]);
        if allowed {
            assert!(matches!(result, Ok(Some(Value::Short(256)))));
        } else {
            assert!(result.is_err());
            assert!(cx.raised == Some(ExceptionClass::Security));
            assert!(cx.arrays.is_empty());
        }
    }
}

#[test]
fn external_cipher_factories_use_reset_memory_and_validate_arguments() {
    use Value::{Object, Short};
    let program = process(&[0x7a]).unwrap();
    let dirty = false.into();
    let mut arrays = Vec::new();
    let mut objects = Vec::new();
    let mut engines = Vec::new();
    let mut pins = Vec::new();
    let mut cx = program.instance_execution(
        InstanceFields {
            slots: &[],
            arrays: &mut arrays,
            objects: &mut objects,
            engines: &mut engines,
            pins: &mut pins,
        },
        &dirty,
        Default::default(),
        &mut [],
        0,
    );
    let factory = |token| cipher::Call::resolve(0x8d, 6, token, 0x82, Some(0x81), false).unwrap();
    let algorithm = cipher::Call::resolve(0x8b, 3, 2, 0x82, Some(0x81), false).unwrap();
    for (token, args) in [
        (0, &[Short(13), Short(1)][..]),
        (2, &[Short(1), Short(1), Short(1)][..]),
    ] {
        let Ok(Some(cipher @ Object(_))) = factory(token).invoke(&mut cx, args) else {
            panic!("external AES CBC factory failed");
        };
        assert!(matches!(
            algorithm.invoke(&mut cx, &[cipher]),
            Ok(Some(Short(13)))
        ));
        assert!(cx.raised.is_none());
    }
    assert_eq!(cx.arrays.len(), 2);
    assert!(cx.arrays.iter().all(|a| a.lifetime == Lifetime::Reset));
    for (token, args) in [
        (0, &[Short(13), Short(2)][..]),
        (0, &[Short(127), Short(1)][..]),
        (2, &[Short(1), Short(1), Short(-1)][..]),
        (2, &[Short(1), Short(127), Short(1)][..]),
    ] {
        assert!(matches!(factory(token).invoke(&mut cx, args), Ok(None)));
        assert_eq!(cx.raised.take(), Some(ExceptionClass::Crypto));
        assert_eq!(cx.reasons[ExceptionClass::Crypto as usize], 3);
    }
    assert_eq!((cx.objects.len(), cx.arrays.len()), (2, 2));
}

#[test]
fn library_file_view_keeps_its_owner_and_relocates_the_interface() {
    const PROVIDER: u16 = 0x8200;
    const VIEW: u16 = 0x8400;
    let ty = FieldType::Interface(VIEW);
    let image = LibraryFields::new(
        b"library",
        vec![(0, FieldType::Interface(PROVIDER))],
        vec![0],
    );
    let signature = MethodSignature {
        invocation: Invocation::Static,
        arguments: [MethodType::Interface(PROVIDER)].into(),
        result: None,
    };
    // Store the argument in the library, reload it and call FileView.select(short).
    let link = |count, token| {
        ScalarMethod::link_program(
            &signature,
            LibraryMethodBody {
                code: &[
                    2, 0x10, 0x18, 0x7f, 0, 0, 0x7b, 0, 0, 3, 0x8e, count, 0, 1, token, 0x7a,
                ],
                ..Default::default()
            },
            false,
            &[[5, 0, 0, 0], [1, 0x82, 0, 0]],
            &[],
            LibraryFieldLayout {
                java_lang: 0x80,
                framework: Some(0x81),
                uicc_access: Some(0x82),
                statics: Some(&image),
                ..Default::default()
            },
            |_, _| Ok(()),
        )
    };
    assert!(matches!(link(1, 1), Err(Error::Encoding)));
    assert!(matches!(link(2, 12), Err(Error::Unsupported)));
    let method = ScalarMethod {
        descriptor: vec![],
        signature: signature.clone(),
        programs: [link(2, 1).unwrap()].into(),
        entry: 0,
        class_refs: Some(Shared::new(LibraryClassRefs {
            imports: [(0x82, 0x84)].into(),
            ..Default::default()
        })),
    };
    let mut program = process(&[0x7a]).unwrap();
    program.interfaces = Shared::new(InterfaceTable {
        file_view_class: Some(VIEW),
        implementations: [((Some(VIEW), VIEW), vec![])].into(),
        package_natives: [VIEW].into(),
        object_fields: vec![0],
        ..Default::default()
    });
    let table = &program.interfaces;
    let schemas = [(VIEW, vec![FieldType::ByteArray])].into();
    let heap = core::cell::RefCell::new(package_arrays::PackageArrays::default());
    let aids = [b"owner".to_vec(), b"other".to_vec()];
    let statics = [0.into()];
    let dirty = false.into();
    let env = AppletEnvironment {
        aids: &aids,
        interfaces: Some(table),
        object_schemas: Some(&schemas),
        package_arrays: Some(&heap),
        statics: &statics,
        ..Default::default()
    };
    let fields = InstanceFields {
        slots: &[],
        engines: &mut vec![],
        pins: &mut vec![],
        arrays: &mut vec![HeapArray {
            bytes: vec![0; 12],
            ..Default::default()
        }],
        objects: &mut vec![HeapObject {
            class: Some(VIEW),
            fields: vec![1.into()],
            ..Default::default()
        }],
    };
    let mut cx = program.instance_execution(fields, &dirty, env, &mut [], 0);
    let view = Value::Object(0);
    cx.begin_transaction();
    cx.static_field(table, 0, ty, Some(view)).unwrap();
    assert_eq!(cx.invoke_library(&method, &[view]), Ok(None));
    // The relocated call reached the platform. There is no MF access grant.
    assert_eq!(cx.raised.take(), Some(ExceptionClass::UiccAccess));
    assert_eq!(
        library_fields::access(&mut cx, &image, 0, None),
        Ok(Some(view))
    );
    cx.abort_transaction().unwrap();
    assert!(!heap.borrow().has_roots());
    assert_eq!(image.modified_fields(), Some(vec![0, 0]));
    assert_eq!(statics[0].get(), 0);
    assert_eq!(cx.objects[0].fields[0].get(), 1);
    cx.static_field(table, 0, ty, Some(view)).unwrap();
    library_fields::access(&mut cx, &image, 0, Some(view)).unwrap();
    let encoded = image.modified_fields().unwrap();
    assert!(heap
        .borrow()
        .validate_object_views(cx.objects, b"other", table)
        .is_err());
    assert!(heap
        .borrow()
        .validate_object_views(cx.objects, b"owner", table)
        .is_ok());
    assert!(cx.arrays[0].package_id.is_none());
    assert!(heap.borrow().objects.0[&1].fields.is_empty());
    let restored = LibraryFields::new(b"library", image.fields.clone(), vec![0]);
    restored
        .restore(&encoded, |aid, id, _| {
            heap.borrow().root_identity(aid, id, ty, table)
        })
        .unwrap();
    assert_eq!(
        library_fields::access(&mut cx, &restored, 0, None),
        Ok(Some(view))
    );
    assert!(restored
        .restore(&encoded, |aid, id, _| heap.borrow().root_identity(
            aid,
            id,
            FieldType::Interface(PROVIDER),
            table
        ))
        .is_err());
    let fields = InstanceFields {
        slots: &[],
        engines: &mut vec![],
        pins: &mut vec![],
        arrays: &mut vec![],
        objects: &mut vec![],
    };
    let mut sibling = program.instance_execution(
        fields,
        &dirty,
        AppletEnvironment { current: 1, ..env },
        &mut [],
        0,
    );
    let foreign = sibling.static_field(table, 0, ty, None).unwrap().unwrap();
    assert!(matches!(foreign, Value::ForeignObject(_)));
    assert_eq!(
        library_fields::access(&mut sibling, &restored, 0, None),
        Ok(Some(foreign))
    );
    sibling.invoke_library(&method, &[foreign]).unwrap();
    assert_eq!(sibling.raised, Some(ExceptionClass::Security));
    assert!(sibling.objects.is_empty());
    drop(sibling);
    drop(restored);
    cx.library_references.clear();
    cx.static_field(table, 0, ty, Some(Value::Null)).unwrap();
    cx.collect_package(&mut heap.borrow_mut());
    assert!(heap.borrow().has_roots());
    library_fields::access(&mut cx, &image, 0, Some(Value::Null)).unwrap();
    cx.collect_package(&mut heap.borrow_mut());
    assert!(!heap.borrow().has_roots());
    assert!(cx.objects[0].package_id.is_none());
}
