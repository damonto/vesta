use super::*;

#[test]
fn mf_domains_decode_full_bitmap_and_no_access() {
    for (fields, domain) in [
        (&[0, 1, 0, 0][..], FileAccessDomain::Full),
        (
            &[0, 4, 2, 1, 0x80, 2, 0][..],
            FileAccessDomain::Uicc([1, 0x80, 2]),
        ),
        (&[0, 1, 0xff, 0][..], FileAccessDomain::NoAccess),
    ] {
        assert_eq!(
            AccessDomains::parse(fields, &[], DapPolicy::Online(None))
                .unwrap()
                .mf,
            domain
        );
    }
    assert_eq!(
        AccessDomains::parse(&[0, 1, 1, 0], &[], DapPolicy::Online(None)),
        Err(Error::Unsupported)
    );
    assert_eq!(
        AccessDomains::parse(&[0, 1, 0, 1, 0], &[], DapPolicy::Online(None)),
        Err(Error::Unsupported)
    );
    assert!(AccessDomains::parse(&[0, 4, 2, 0, 0], &[], DapPolicy::Online(None)).is_err());
}

#[test]
fn administrative_domains_are_independent_and_check_each_online_dap() {
    let aid = [0xf0, 0x11, 0x22, 0x33, 0x44];
    let params = [
        0xea, 21, 0x81, 4, 0, 1, 0xff, 0, 0x82, 13, 0, 1, 0, 0, 5, 0xf0, 0x11, 0x22, 0x33, 0x44, 1,
        0xff, 0,
    ];
    let (_, grants) = uicc_parameters(&params, &aid, DapPolicy::Online(None), true).unwrap();
    assert_eq!(grants.domain(&[]), FileAccessDomain::NoAccess);
    assert_eq!(grants.admin_domain(&[]), FileAccessDomain::Full);
    assert_eq!(grants.domain(&aid), FileAccessDomain::Absent);
    assert_eq!(grants.admin_domain(&aid), FileAccessDomain::NoAccess);

    let key: [u8; 16] = core::array::from_fn(|i| i as u8);
    let policy = DapPolicy::Online(Some(crate::parameter_dap::Key::Aes {
        bytes: &key,
        mac_len: 4,
    }));
    // Truncated AES-CMAC for this instance, MF, and full access.
    let mut signed = [0xea, 10, 0x82, 8, 0, 1, 0, 4, 0x7c, 0x19, 0xb0, 0x84];
    let (_, grants) = uicc_parameters(&signed, &aid, policy, true).unwrap();
    assert_eq!(grants.domain(&[]), FileAccessDomain::Absent);
    assert_eq!(grants.admin_domain(&[]), FileAccessDomain::Full);
    signed[6] = 0xff;
    assert_eq!(
        uicc_parameters(&signed, &aid, policy, true),
        Err(Error::Encoding)
    );
}

#[test]
fn sim_toolkit_uses_its_own_access_domain_and_has_no_service_count() {
    let mut params = alloc::vec![1, 0, 1, 0, 10, 3, 1, 2, 2, 3, 3, 5, 0, 0, 3, 0x55, 0x55, 0x55];
    let (config, access) = sim_parameters(&params, true).unwrap();
    assert_eq!(access.sim, FileAccessDomain::Full);
    assert_eq!(access.domain(&[]), FileAccessDomain::Absent);
    assert_eq!(access.admin_domain(&[]), FileAccessDomain::Absent);
    assert_eq!(config.services, 0);
    assert_eq!(config.menus, [[1, 2], [2, 3], [3, 5]]);
    assert_eq!(config.routing.addresses, [[0x55; 3]]);
    params.push(0);
    assert_eq!(sim_parameters(&params, true), Err(Error::Encoding));
    params.truncate(2);
    assert_eq!(sim_parameters(&params, true), Err(Error::Encoding));
}

#[test]
fn toolkit_parameters_validate_resource_counts_and_ignore_extensions() {
    fn parse(data: &[u8]) -> Result<Option<u8>> {
        let mut params = alloc::vec![0xea, (data.len() + 2) as u8, 0x80, data.len() as u8];
        params.extend_from_slice(data);
        uicc_parameters(&params, &[], DapPolicy::ProfilePackage, true)
            .map(|p| p.0.map(|config| config.priority))
    }
    assert_eq!(
        uicc_parameters(&[], &[], DapPolicy::ProfilePackage, true),
        Ok((None, FileAccess::default()))
    );
    assert_eq!(parse(&[1, 0, 0, 0, 0, 0, 0, 0, 0xfe]), Ok(Some(1)));
    // The parser preserves the wire priority until the installer knows its mode.
    assert_eq!(parse(&[0; 8]), Ok(Some(0)));
    assert!(matches!(
        uicc_parameters(
            &[0xea, 10, 0x80, 8, 0, 0, 0, 0, 0, 0, 0, 0],
            &[],
            DapPolicy::Online(None),
            true
        ),
        Err(Error::Encoding)
    ));
    assert_eq!(parse(&[1, 0, 0, 1, 2]), Err(Error::Encoding));
    assert_eq!(parse(&[1, 0, 0, 0, 0, 0, 1, 2, 0]), Err(Error::Encoding));
    assert_eq!(parse(&[1, 0, 4, 1, 1, 2, 0, 0, 0, 0]), Ok(Some(1)));
    assert_eq!(parse(&[1, 0, 0, 0, 0, 0, 3, 1, 2, 3, 0]), Ok(Some(1)));
    assert_eq!(parse(&[1, 0, 0, 0, 7, 0, 0, 0]), Ok(Some(1)));
    assert_eq!(parse(&[1, 0, 0, 0, 8, 0, 0, 0]), Err(Error::Encoding));
}

#[test]
fn toolkit_uses_instance_tar_only_when_no_addresses_are_supplied() {
    let mut aid = [0xf0; 16];
    aid[12..].copy_from_slice(&[0x42, 2, 3, 4]);
    for len in [15, 16] {
        let mut routing = ToolkitRouting::parse(&[1, 0x16], &[]).unwrap();
        routing.apply_instance_aid(&aid[..len]);
        assert_eq!(routing.addresses, [[0x42, 2, 3]]);
        assert_eq!(routing.minimum, Some(0x16));
    }
    let mut explicit = ToolkitRouting::parse(&[], &[1, 2, 3, 4, 5, 6]).unwrap();
    explicit.apply_instance_aid(&aid);
    assert_eq!(explicit.addresses, [[1, 2, 3], [4, 5, 6]]);

    let mut empty = ToolkitRouting::default();
    empty.apply_instance_aid(&aid[..14]);
    assert!(empty.addresses.is_empty());
    for reserved in [[0; 3], [0xb0, 0, 0], [0xbf, 0xff, 0xff]] {
        aid[12..15].copy_from_slice(&reserved);
        empty.apply_instance_aid(&aid);
        assert!(empty.addresses.is_empty());
    }
}

#[test]
fn toolkit_routing_rejects_duplicate_tars_and_preserves_skipped_optional_instances() {
    let duplicate = [1, 0, 0, 0, 0, 2, 1, 0x16, 6, 1, 2, 3, 1, 2, 3, 0];
    assert_eq!(
        toolkit_parameters(&duplicate, ToolkitFormat::Uicc, true),
        Err(Error::Encoding)
    );
    assert_eq!(
        toolkit_parameters(&duplicate, ToolkitFormat::Uicc, false),
        Err(Error::Unsupported)
    );
    assert_eq!(ToolkitRouting::parse(&[1, 0xe0], &[]), Err(Error::Encoding));
    assert_eq!(ToolkitRouting::parse(&[0x80], &[]), Err(Error::Unsupported));
}

#[test]
fn package_inventory_can_hold_a_consumer_and_128_dependencies() {
    let mut pe: &[u8] =
        include_bytes!("../../../vesta-testkit/fixtures/javacard/scalar-library.der");
    let mut load = required(&mut pe, 0xa8).unwrap();
    required(&mut load, 0xa0).unwrap();
    let mut block = load;
    let mut body = required(&mut block, 0xa1).unwrap();
    let aid = required(&mut body, 0x4f).unwrap();
    let positions: Vec<_> = load
        .windows(aid.len())
        .enumerate()
        .filter_map(|(i, bytes)| (bytes == aid).then_some(i + aid.len() - 1))
        .collect();
    assert_eq!(positions.len(), 2); // SAIP load record and CAP Header
    let mut packages = Vec::new();
    let mut applets = Vec::new();
    for suffix in 0..=129 {
        let mut record = load.to_vec();
        for &i in &positions {
            record[i] = suffix;
        }
        let result = install(
            &record,
            true,
            ApduTransport::T0.into(),
            core::iter::empty(),
            &mut packages,
            &mut applets,
            None,
        );
        if suffix == 129 {
            assert!(matches!(result, Err(Error::Limit)));
        } else {
            result.unwrap();
        }
    }
    assert_eq!(packages.len(), 129);
}

#[test]
fn optional_toolkit_parameters_install_one_instance() {
    let mut pe: &[u8] = include_bytes!("../../../vesta-testkit/fixtures/javacard/registry.der");
    let mut body = required(&mut pe, 0xa8).unwrap();
    required(&mut body, 0xa0).unwrap();
    let records = body;
    required(&mut body, 0xa1).unwrap();
    let load = &records[..records.len() - body.len()];
    let mut instances = required(&mut body, 0xa2).unwrap();
    let original = required(&mut instances, 0x30).unwrap();
    let toolkit = [0x80, 8, 0x20, 0, 0, 0, 0, 0, 0, 0];
    let prefix = original
        .strip_suffix(&[&[0xea, 10], &toolkit[..]].concat()[..])
        .unwrap();
    for extra in [
        &[0xc3, 4, 1, 2, 3, 4][..],
        &[0x82, 4, 0, 1, 0, 0],
        &[0x82, 0],
    ] {
        let mut instance = prefix.to_vec();
        instance.extend([0xea, (toolkit.len() + extra.len()) as u8]);
        instance.extend(toolkit);
        instance.extend(extra);
        let mut record = alloc::vec![0xa2, (instance.len() + 2) as u8, 0x30, instance.len() as u8];
        record.extend(instance);

        let mut packages = Vec::new();
        let mut applets = Vec::new();
        let installation = crate::Installation::from(ApduTransport::T0);
        install(
            load,
            true,
            installation,
            core::iter::empty(),
            &mut packages,
            &mut applets,
            None,
        )
        .unwrap();
        install(
            &record,
            false,
            installation,
            core::iter::empty(),
            &mut packages,
            &mut applets,
            None,
        )
        .unwrap();
        assert_eq!(applets.len(), 1);
    }
}

#[test]
fn saip_maps_reserved_uicc_priority_on_install_and_relink() {
    let mut pe: &[u8] = include_bytes!("../../../vesta-testkit/fixtures/javacard/registry.der");
    let mut body = required(&mut pe, 0xa8).unwrap();
    required(&mut body, 0xa0).unwrap();
    let records = body;
    required(&mut body, 0xa1).unwrap();
    let load = &records[..records.len() - body.len()];
    let mut record = body.to_vec();
    let at = record.len() - 8;
    assert_eq!(
        &record[at - 4..],
        &[0xea, 10, 0x80, 8, 0x20, 0, 0, 0, 0, 0, 0, 0]
    );
    for (mode, mandated, priority, expected) in [
        (InstallMode::AdmitProfile(None), true, 0, Ok(1)),
        (InstallMode::AdmitProfile(None), false, 0, Ok(1)),
        (InstallMode::RelinkProfile, true, 0, Ok(1)),
        (InstallMode::AdmitProfile(None), true, 0x20, Ok(0x20)),
        (InstallMode::AdmitProfile(None), true, 0xff, Ok(0xff)),
        (InstallMode::ReplayRecord, false, 0, Err(Error::Encoding)),
    ] {
        let mut packages = Vec::new();
        let mut applets = Vec::new();
        let mut installation = crate::Installation::from(ApduTransport::T0);
        install(
            load,
            true,
            installation,
            core::iter::empty(),
            &mut packages,
            &mut applets,
            None,
        )
        .unwrap();
        installation.mode = mode;
        record[at] = priority;
        let result = install(
            &record,
            mandated,
            installation,
            core::iter::empty(),
            &mut packages,
            &mut applets,
            None,
        );
        assert_eq!(result.map(|_| applets[0].toolkit_priority()), expected);
        assert_eq!(record[at], priority);
    }
}

#[test]
fn toolkit_interface_requires_parameters_on_install_and_replay() {
    let mut pe: &[u8] = include_bytes!("../../../vesta-testkit/fixtures/javacard/registry.der");
    let mut body = required(&mut pe, 0xa8).unwrap();
    required(&mut body, 0xa0).unwrap();
    let records = body;
    required(&mut body, 0xa1).unwrap();
    let load = &records[..records.len() - body.len()];
    let mut instances = required(&mut body, 0xa2).unwrap();
    let instance = required(&mut instances, 0x30).unwrap();
    let legacy = instance
        .strip_suffix(&[0xea, 10, 0x80, 8, 0x20, 0, 0, 0, 0, 0, 0, 0])
        .unwrap();
    let mut record = alloc::vec![0xa2, (legacy.len() + 2) as u8, 0x30, legacy.len() as u8];
    record.extend(legacy);
    let mut packages = Vec::new();
    let mut applets = Vec::new();
    let mut installation = crate::Installation::from(ApduTransport::T0);
    install(
        load,
        true,
        installation,
        core::iter::empty(),
        &mut packages,
        &mut applets,
        None,
    )
    .unwrap();
    for mandated in [true, false] {
        assert!(matches!(
            install(
                &record,
                mandated,
                installation,
                core::iter::empty(),
                &mut packages,
                &mut applets,
                None,
            ),
            Err(Error::Encoding)
        ));
    }
    installation.mode = InstallMode::ReplayRecord;
    assert!(matches!(
        install(
            &record,
            true,
            installation,
            core::iter::empty(),
            &mut packages,
            &mut applets,
            None
        ),
        Err(Error::Encoding)
    ));
    assert!(applets.is_empty());
}

#[test]
fn replay_validates_process_data_without_running_callbacks() {
    let mut pe: &[u8] =
        include_bytes!("../../../vesta-testkit/fixtures/javacard/gp-personalization.der");
    let mut fields = required(&mut pe, 0xa8).unwrap();
    required(&mut fields, 0xa0).unwrap();
    let records = fields;
    required(&mut fields, 0xa1).unwrap();
    let load = &records[..records.len() - fields.len()];
    let read = [0x80, 0x40, 0, 0, 1];

    // Inspect the linked instance before its snapshot can mask a repeated callback.
    for (mode, expected) in [
        (InstallMode::AdmitProfile(None), 69),
        (InstallMode::Live, 69),
        (InstallMode::RelinkProfile, 0),
        (InstallMode::ReplayRecord, 0),
    ] {
        let mut applets = Vec::new();
        let mut packages = Vec::new();
        let mut installation = crate::Installation::from(ApduTransport::T0);
        installation.mode = mode;
        if matches!(mode, InstallMode::Live) {
            installation.parameter_dap = DapPolicy::Online(None);
        } else {
            installation.entropy = Some(|_| panic!("unexpected entropy request"));
        }
        for record in [load, fields] {
            install(
                record,
                true,
                installation,
                core::iter::empty(),
                &mut packages,
                &mut applets,
                None,
            )
            .unwrap();
        }
        assert_eq!(applets[0].dirty.get(), expected != 0, "{mode:?}");
        assert_eq!(
            applets[0].process(&read, false),
            Ok(alloc::vec![expected]),
            "{mode:?}"
        );
    }

    // A journal still has to carry a SEQUENCE of OCTET STRINGs. Keep the
    // lengths intact and change the final block's tag to INTEGER.
    let mut invalid = records.to_vec();
    let tag = invalid.len() - 3;
    assert_eq!(&invalid[tag..], &[4, 1, 20]);
    invalid[tag] = 2;
    let mut applets = Vec::new();
    let mut installation = crate::Installation::from(ApduTransport::T0);
    installation.mode = InstallMode::ReplayRecord;
    assert!(matches!(
        install(
            &invalid,
            true,
            installation,
            core::iter::empty(),
            &mut Vec::new(),
            &mut applets,
            None
        ),
        Err(Error::Encoding)
    ));
    assert!(applets.is_empty());
}

#[test]
fn transient_edges_release_their_subgraph_on_the_clear_event() {
    let mut input: &[u8] =
        include_bytes!("../../../vesta-testkit/fixtures/javacard/reference-graph.der");
    let mut pe = required(&mut input, 0xa8).unwrap();
    required(&mut pe, 0xa0).unwrap();
    let mut applets = Vec::new();
    install(
        pe,
        true,
        ApduTransport::T0.into(),
        core::iter::empty(),
        &mut Vec::new(),
        &mut applets,
        None,
    )
    .unwrap();
    let app = applets.pop().unwrap();
    for event in [Lifetime::Reset, Lifetime::Deselect] {
        app.process(&[0x80, 0x40, 0xb6, 0], false).unwrap();
        let count = app.arrays.borrow().len();
        assert_eq!(app.objects.borrow().len(), 1);
        let mut arrays = app.arrays.borrow_mut();
        arrays
            .iter_mut()
            .find(|a| a.lifetime == Lifetime::Reset)
            .unwrap()
            .lifetime = event;
        drop(arrays);
        app.clear_deselect_memory();
        if event == Lifetime::Reset {
            assert_eq!(app.arrays.borrow().len(), count);
            app.reset_transient_memory();
        }
        assert!(app.objects.borrow().is_empty());
        assert_eq!(app.arrays.borrow().len(), count - 1);
        assert_eq!(
            app.process(&[0x80, 0x41, 0, 0, 1], false),
            Ok(alloc::vec![0xb6])
        );
    }
}

fn snapshot_applet() -> Applet {
    let mut input: &[u8] = include_bytes!("../../../vesta-testkit/fixtures/javacard/echo.der");
    let mut pe = required(&mut input, 0xa8).unwrap();
    required(&mut pe, 0xa0).unwrap();
    let mut applets = Vec::new();
    install(
        pe,
        true,
        ApduTransport::T0.into(),
        core::iter::empty(),
        &mut Vec::new(),
        &mut applets,
        None,
    )
    .unwrap();
    applets.pop().unwrap()
}

#[test]
fn native_static_requires_one_private_payload_in_the_named_applet() {
    const VIEW: u16 = 0x8100;
    let mut app = snapshot_applet();
    let package = Shared::get_mut(&mut app.package).unwrap();
    package.storage_cells = 0;
    package.field_types = None;
    package.static_fields = alloc::vec![(0, FieldType::Interface(VIEW))];
    package
        .helper_fields
        .insert(VIEW, alloc::vec![FieldType::ByteArray]);
    package.interfaces = Shared::new(crate::jcvm::InterfaceTable {
        file_view_class: Some(VIEW),
        package_natives: [VIEW].into(),
        implementations: [((Some(VIEW), VIEW), Vec::new())].into(),
        object_fields: alloc::vec![0],
        ..Default::default()
    });
    app.statics = SharedStatics::new(&[0]);
    app.fields.clear();
    app.dirty.set(true);
    let empty = app.modified_fields().unwrap();
    // A package record has a class and owner, but no FileView state.
    let mut record = Vec::from(*b"\x80\x01JCO1\0\x01\x80\x01\x81\0");
    record.push(app.aid().len() as u8);
    record.extend(app.aid());
    let restore = |app: &Applet, data: &[u8]| {
        app.statics
            .restore_static_fields(data, &app.package, core::slice::from_ref(app), &[])
    };
    assert_eq!(restore(&app, &record), Err(Error::Encoding));
    app.objects.get_mut().push(HeapObject {
        package_id: Some(Shared::new(1)),
        class: Some(VIEW),
        fields: alloc::vec![1.into()],
        ..Default::default()
    });
    app.arrays.get_mut().push(HeapArray {
        bytes: alloc::vec![0; 12],
        ..Default::default()
    });
    let mut unknown = record.clone();
    *unknown.last_mut().unwrap() ^= 1;
    assert_eq!(restore(&app, &unknown), Err(Error::Encoding));
    let mut no_owner = record[..12].to_vec();
    no_owner[8] = 0;
    assert_eq!(restore(&app, &no_owner), Err(Error::Encoding));
    restore(&app, &record).unwrap();
    app.collect_objects();
    let saved = app.modified_fields().unwrap();
    app.restore_fields(&saved).unwrap();
    assert_eq!(app.objects.borrow()[0].fields[0].get(), 1);
    assert_eq!(app.arrays.borrow()[0].bytes.len(), 12);
    assert_eq!(app.restore_fields(&empty), Err(Error::Encoding));
    let mut corrupt = saved.clone();
    // Header, owner mask, count, class, package ID, private byte array slot.
    assert_eq!(&corrupt[14..20], &[0x81, 0, 0, 1, 0, 1]);
    for offset in [17, 19] {
        corrupt[offset] = 2;
        assert_eq!(app.restore_fields(&corrupt), Err(Error::Encoding));
        corrupt[offset] = 1;
    }
    app.dirty.set(true);
    assert_eq!(app.modified_fields().unwrap(), saved);
}

#[test]
fn interface_snapshot_checks_concrete_membership_and_preserves_aliases() {
    const READING: u16 = 2;
    const METER: u16 = 3;
    const NON_READER: u16 = 4;
    const ABSTRACT_READER: u16 = 5;

    let mut app = snapshot_applet();
    let package = Shared::get_mut(&mut app.package).unwrap();
    let interface = FieldType::Interface(READING);
    package.storage_cells = 3;
    package.field_types = Some(alloc::vec![interface, interface, FieldType::Object]);
    package.helper_fields.insert(METER, alloc::vec![interface]);
    package
        .helper_fields
        .insert(NON_READER, alloc::vec![interface]);
    package
        .helper_fields
        .insert(ABSTRACT_READER, alloc::vec![interface]);
    let mut interfaces = crate::jcvm::InterfaceTable::default();
    interfaces.abstract_helpers.insert(ABSTRACT_READER);
    interfaces
        .implementations
        .insert((Some(ABSTRACT_READER), READING), Vec::new());
    interfaces
        .implementations
        .insert((None, READING), Vec::new());
    interfaces
        .implementations
        .insert((Some(METER), READING), Vec::new());
    package.interfaces = Shared::new(interfaces);

    let this = pack_object(FieldType::Applet, 1).unwrap();
    let object = |index| pack_object(FieldType::Object, index).unwrap();
    app.fields = [this, object(2), object(2)].map(Cell::new).into();
    *app.objects.get_mut() = alloc::vec![
        HeapObject::default(),
        HeapObject {
            class: Some(METER),
            fields: alloc::vec![Cell::new(object(2))],
            ..Default::default()
        },
    ];
    app.collect_objects();
    // The second allocation moves to slot one, including its self-reference.
    assert_eq!(app.fields[1].get(), object(1));
    assert_eq!(app.objects.borrow()[0].fields[0].get(), object(1));
    app.dirty.set(true);
    let saved = app.modified_fields().unwrap();
    assert!(saved.starts_with(b"JCH1"));
    app.restore_fields(&saved).unwrap();
    app.dirty.set(true);
    assert_eq!(app.modified_fields().unwrap(), saved);

    let mut corrupt = saved.clone();
    // Header, three field words, object count, first object's class.
    assert_eq!(&corrupt[20..22], &METER.to_be_bytes());
    for class in [NON_READER, ABSTRACT_READER] {
        corrupt[20..22].copy_from_slice(&class.to_be_bytes());
        assert_eq!(app.restore_fields(&corrupt), Err(Error::Encoding));
        assert_eq!(app.modified_fields().unwrap(), saved);
    }

    app.fields[1].set(0);
    app.fields[2].set(0);
    app.collect_objects();
    let saved = app.modified_fields().unwrap();
    assert!(saved.starts_with(b"JCH1"));
    app.restore_fields(&saved).unwrap();
    assert_eq!(app.fields[0].get(), this);
    assert_eq!(app.fields[1].get(), 0);
}

#[test]
fn object_snapshot_checks_reachability_types_and_aliases_before_replacing_state() {
    // Exercise the snapshot boundary directly with a mixed declared field schema.
    let mut app = snapshot_applet();
    let schema = alloc::vec![
        FieldType::ByteArray,
        FieldType::Object, // aliases the concrete field
        FieldType::Object, // sole short[] root
        FieldType::Object, // sole Checksum root
        FieldType::Object, // sole OwnerPIN root
    ];
    let package = Shared::get_mut(&mut app.package).unwrap();
    package.storage_cells = schema.len() as u16;
    package.field_types = Some(schema);
    let word = |ty, index| pack_object(ty, index).unwrap();
    app.fields = [
        2,
        word(FieldType::ByteArray, 2),
        word(FieldType::ShortArray, 3),
        word(FieldType::Checksum, 2),
        word(FieldType::OwnerPin, 2),
    ]
    .map(Cell::new)
    .into();
    *app.arrays.get_mut() = alloc::vec![
        HeapArray::default(),
        HeapArray {
            bytes: alloc::vec![17],
            ..HeapArray::default()
        },
        HeapArray {
            bytes: alloc::vec![1, 2],
            kind: ArrayKind::Short,
            ..HeapArray::default()
        },
    ];
    *app.engines.get_mut() =
        alloc::vec![Engine::restore(1).unwrap(), Engine::restore(0x81).unwrap()];
    *app.pins.get_mut() = alloc::vec![
        OwnerPin::default(),
        OwnerPin::decode(&mut &[3, 4, 1, 0][..]).unwrap()
    ];
    app.collect_objects();
    app.dirty.set(true);
    let saved = app.modified_fields().unwrap();
    assert!(saved.starts_with(b"JCH1"));
    assert_eq!(app.fields[0].get(), 1);
    assert_eq!(app.fields[1].get(), word(FieldType::ByteArray, 1));
    assert_eq!(app.fields[2].get(), word(FieldType::ShortArray, 2));
    assert_eq!(app.fields[3].get(), word(FieldType::Checksum, 1));
    assert_eq!(app.fields[4].get(), word(FieldType::OwnerPin, 1));

    app.restore_fields(&saved).unwrap();
    app.dirty.set(true);
    assert_eq!(app.modified_fields().unwrap(), saved);
    for (index, bad_word) in [
        (1, -1),                            // unknown class
        (1, 2),                             // invalid singleton
        (1, word(FieldType::ByteArray, 3)), // missing array
        (2, word(FieldType::ByteArray, 2)), // wrong array kind
        (3, word(FieldType::Digest, 1)),    // wrong engine kind
        (4, word(FieldType::OwnerPin, 2)),  // missing PIN
        (2, 0),                             // orphaned array
        (3, 0),                             // orphaned engine
        (4, 0),                             // orphaned PIN
    ] {
        let mut corrupt = saved.clone();
        let offset = 12 + 2 * index;
        corrupt[offset..offset + 2].copy_from_slice(&bad_word.to_be_bytes());
        assert_eq!(app.restore_fields(&corrupt), Err(Error::Encoding));
        assert_eq!(app.modified_fields().unwrap(), saved);
    }
    let mut legacy = saved.clone();
    legacy[..4].copy_from_slice(b"JCA5");
    for bad in [legacy.as_slice(), &saved[..saved.len() - 1]] {
        assert_eq!(app.restore_fields(bad), Err(Error::Encoding));
        assert_eq!(app.modified_fields().unwrap(), saved);
    }
}

#[test]
fn service_abort_releases_its_new_object_at_entry_exit() {
    extern crate std;
    let archive = std::path::Path::new(
        "../vesta-testkit/fixtures/standards/GSMA_TS48_eSIM_GTP_Profile_Package-v2.0.zip",
    );
    let output = std::process::Command::new("unzip")
        .arg("-p")
        .arg(archive)
        .arg("TS48 V2 eSIM_GTP_SAIP2.1_NoBERTLV.rename2der")
        .output()
        .unwrap();
    assert!(output.status.success());
    let mut upp = output.stdout;
    let end = upp.split_off(upp.len() - 9);
    upp.extend(include_bytes!("../../tests/fixtures/server-objects.der"));
    upp.extend(include_bytes!(
        "../../../vesta-testkit/fixtures/javacard/counter-client.der"
    ));
    upp.extend(end);
    let mut image = crate::install(&upp).unwrap();
    let (peers, files) = image.applet_files();
    let before = peers[1].objects.borrow().len();
    let mut call = alloc::vec![0x80, 0x40, 0, 0, 7];
    call.extend(peers[1].aid());
    call.push(2);
    let session = AppletSession {
        writable_files: Some(&files),
        ..ApduTransport::T0.into()
    };
    let response = peers[2]
        .process_with_transport(&call, false, session)
        .unwrap();
    assert_eq!(response.completion, Ok(()));
    assert_eq!(response.data, [0, 23]);
    assert_eq!(peers[1].objects.borrow().len(), before);
}
