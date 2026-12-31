//! Link package modules against installed dependencies.
use super::*;

impl Package {
    #[cfg(test)]
    pub(super) fn link(block: &[u8]) -> Result<Self> {
        Self::link_modules(block)?.pop().ok_or(Error::Encoding)
    }

    #[cfg(test)]
    pub(super) fn link_modules(block: &[u8]) -> Result<Vec<Self>> {
        Self::link_against(&parse_components(block)?, &[])
    }

    pub(super) fn link_against(
        components: &Components<'_>,
        installed: &[LoadPackage],
    ) -> Result<Vec<Self>> {
        let standard = &components.standard;
        let modules = applet_entries(standard[3].ok_or(Error::Encoding)?)?;
        let header = PackageHeader::read(components, &modules)?;
        let owners = match standard[11] {
            Some(descriptor) if modules.len() > 1 => install_owners(descriptor, &modules)?,
            _ => Vec::new(),
        };
        let resources = Shared::new(
            standard[13]
                .map(static_resources)
                .transpose()?
                .unwrap_or_default(),
        );
        (0..modules.len())
            .map(|index| {
                Self::link_module(
                    components,
                    &header,
                    &modules,
                    &owners,
                    index,
                    resources.clone(),
                    installed,
                )
            })
            .collect()
    }

    fn link_module(
        parsed: &Components<'_>,
        header: &PackageHeader<'_>,
        modules: &[(&[u8], usize)],
        owners: &[u16],
        index: usize,
        resources: Shared<BTreeMap<u16, Shared<[u8]>>>,
        installed: &[LoadPackage],
    ) -> Result<Self> {
        let components = &parsed.standard;
        let (class, install) = modules[index];
        let component = |n: usize| components[n].ok_or(Error::Encoding);
        let PackageHeader {
            minor,
            scalar_int,
            package,
            version,
            name: package_name,
            static_sizes: [image_size, array_count, array_bytes],
            import_count: n,
            mut imports,
        } = *header;
        let mut apdu_package = None;
        let mut time = None;
        let mut counter = None;
        let mut sensitive = None;
        let mut string = None;
        let mut suci_package = None;
        let mut geo_package = None;
        let mut sim_access = None;
        let mut uicc_access = None;
        let mut uicc_admin = None;
        let mut toolkit = None;
        let mut sim_toolkit = None;
        let mut usat = None;
        let mut usim_access = None;
        let mut uicc_system = None;
        let mut suspend_resume = None;
        let mut apdu_util = None;
        let mut framework = None;
        let mut framework_service = None;
        let mut java_lang = None;
        let mut java_io = None;
        let mut java_rmi = None;
        let mut crypto = None;
        let mut security = None;
        let mut math = None;
        let mut array_logic = None;
        let mut intx = None;
        let mut tlv = None;
        let mut globalplatform = None;
        let mut external = BTreeMap::new();
        let mut imported_packages = BTreeSet::new();
        for i in 0..n {
            let v = bytes(&mut imports, 2)?;
            let id = aid(&mut imports)?;
            if id == package {
                return Err(Error::Encoding);
            }
            if !imported_packages.insert(id) {
                return Err(Error::Unsupported);
            }
            let Some(library) = Library::platform_package(id, v[1], v[0])? else {
                let exports = package_exports(installed, id, v[1], v[0])?;
                external.insert(i | 0x80, (Shared::<[u8]>::from(id), exports));
                continue;
            };
            let slot = match library {
                Library::Framework => &mut framework,
                Library::FrameworkService => &mut framework_service,
                Library::Time => &mut time,
                Library::Counter => &mut counter,
                Library::Sensitive => &mut sensitive,
                Library::String => &mut string,
                Library::Suci => &mut suci_package,
                Library::GeoLocation => &mut geo_package,
                Library::SimAccess => &mut sim_access,
                Library::UiccAccess => &mut uicc_access,
                Library::UiccAdmin => &mut uicc_admin,
                Library::Toolkit => &mut toolkit,
                Library::SimToolkit => &mut sim_toolkit,
                Library::UsimAccess => &mut usim_access,
                Library::Usat => &mut usat,
                Library::UiccSystem => &mut uicc_system,
                Library::SuspendResume => &mut suspend_resume,
                Library::ApduUtil => &mut apdu_util,
                Library::Apdu => &mut apdu_package,
                Library::GlobalPlatform => &mut globalplatform,
                Library::Intx if scalar_int => &mut intx,
                Library::Intx => return Err(Error::Unsupported),
                Library::ArrayLogic => &mut array_logic,
                Library::Tlv => &mut tlv,
                Library::Math => &mut math,
                Library::Crypto => &mut crypto,
                Library::Security => &mut security,
                Library::Lang => &mut java_lang,
                Library::Io => &mut java_io,
                Library::Rmi => &mut java_rmi,
            };
            *slot = Some(0x80 | i);
        }
        if !imports.is_empty() {
            return Err(Error::Encoding);
        }
        let framework = framework.ok_or(Error::Unsupported)?;
        // A UICC Toolkit applet can also use SIM Toolkit handlers. Only the
        // selected callback ABI is accepted by the class interface parser.
        let toolkit_interface = toolkit
            .map(|p| u16::from_be_bytes([p, 8]))
            .or_else(|| sim_toolkit.map(|p| u16::from_be_bytes([p, 1])));
        let shareable = u16::from_be_bytes([framework, 2]);
        let remote_marker = java_rmi.map(|p| u16::from_be_bytes([p, 0]));
        let toolkit_exception_class = toolkit.map(|p| u16::from_be_bytes([p, 13]));
        let uicc_exception_class = uicc_access.map(|p| u16::from_be_bytes([p, 2]));
        let reason_exception_classes = [
            toolkit_exception_class,
            sim_toolkit.map(|p| u16::from_be_bytes([p, 7])),
            sim_access.map(|p| u16::from_be_bytes([p, 2])),
            uicc_admin.map(|p| u16::from_be_bytes([p, 1])),
            time.map(|p| u16::from_be_bytes([p, 0])),
            uicc_exception_class,
            uicc_system.map(|p| u16::from_be_bytes([p, 4])),
            suspend_resume.map(|p| u16::from_be_bytes([p, 2])),
            security.map(|p| u16::from_be_bytes([p, 12])),
            string.map(|p| u16::from_be_bytes([p, 0])),
            array_logic.map(|p| u16::from_be_bytes([p, 1])),
            tlv.map(|p| u16::from_be_bytes([p, 6])),
        ];
        let io_exception_class = java_io.map(|p| u16::from_be_bytes([p, 0]));
        let mut imports_table = InterfaceTable {
            framework: Some(framework),
            file_view_class: uicc_access.map(|p| u16::from_be_bytes([p, 0])),
            io_exception_class,
            java_lang,
            remote_marker,
            shareable,
            ..Default::default()
        };
        let entries = constant_pool(component(5)?, n)?;
        // A pool entry names a declaration even if no instruction uses it.
        for &[kind, package, class, token] in entries {
            if external.get(&package).is_some_and(|(_, exports)| {
                exports.hidden_classes.contains_key(&class)
                    || match kind {
                        2 => match exports.class_exports.get(&class) {
                            Some(owner) => {
                                owner.hidden_fields.contains(&token)
                                    || matches!(
                                        owner
                                            .fields
                                            .get(owner.inherited_slots + usize::from(token)),
                                        None | Some(FieldType::IntLow)
                                    )
                            }
                            None => !exports.unlinked_instance_fields.contains(&(class, token)),
                        },
                        5 => !exports.field_exports.contains_key(&(class, token)),
                        6 => {
                            !exports.static_exports.contains_key(&(class, token))
                                && !exports
                                    .class_exports
                                    .get(&class)
                                    .is_some_and(|c| c.constructors.contains_key(&token))
                        }
                        3 if exports.class_exports.contains_key(&class) && token != 0 => {
                            exports.class_exports[&class].library_parent.is_none()
                                && !exports.class_exports[&class].virtuals.contains_key(&token)
                        }
                        _ => false,
                    }
            }) {
                return Err(Error::Encoding);
            }
        }
        let (mut external_interfaces, runtime_parents) = imports_table.import_packages(
            external,
            ImportContext {
                scalar_int,
                declarations_only: false,
                type_only_classes: true,
                indirect: Some((n, installed)),
                bindings: None,
            },
        )?;
        for &[kind, package, class, token] in entries {
            let owner = u16::from_be_bytes([package, class]);
            if kind == 3
                && token != 0
                && imports_table.class_imports.contains_key(&owner)
                && imports_table.library_virtual(owner, token).is_none()
            {
                return Err(Error::Encoding);
            }
        }
        if entries.iter().any(|entry| match *entry {
            [5, pkg @ 0x80..=0xff, class, token] => !imports_table
                .field_imports
                .contains_key(&(u16::from_be_bytes([pkg, class]), token)),
            _ => false,
        }) {
            return Err(Error::Unsupported);
        }
        imports_table.import_usim_access(usim_access, &mut external_interfaces);
        // ETSI TS 102 241 and TS 31.130 Annex B. The USIM constants
        // interface extends the UICC constants interface. Neither has methods.
        let suspend_constants = suspend_resume.map(|p| u16::from_be_bytes([p, 0]));
        let suspend_mechanism = suspend_resume.map(|p| u16::from_be_bytes([p, 1]));
        if let Some(id) = suspend_mechanism {
            imports_table.import_suspend_mechanism(id, &mut external_interfaces);
        }
        let service_constants = uicc_system.map(|p| u16::from_be_bytes([p, 2]));
        let uicc_constants = uicc_access.map(|p| u16::from_be_bytes([p, 1]));
        // TS 43.019 Annex B, sim.toolkit.ToolkitConstants has no methods.
        let sim_constants = sim_toolkit.map(|p| u16::from_be_bytes([p, 0]));
        let toolkit_constants = toolkit.map(|p| u16::from_be_bytes([p, 7]));
        let usat_constants = usat.map(|p| u16::from_be_bytes([p, 0]));
        // javacard.framework.ISO7816 (export token 0) declares constants only.
        let iso7816 = u16::from_be_bytes([framework, 0]);
        let constant_interfaces = [
            Some(iso7816),
            uicc_constants,
            service_constants,
            suspend_constants,
            toolkit_constants,
            sim_constants,
            usat_constants,
        ];
        for id in constant_interfaces.into_iter().flatten() {
            let parents = if Some(id) == usat_constants {
                toolkit_constants.into_iter().collect()
            } else {
                Vec::new()
            };
            imports_table.parents.insert(id, parents);
            external_interfaces.push(ImportedInterface {
                id,
                methods: Some(Vec::new()),
            });
        }
        external_interfaces.sort_unstable_by_key(|iface| iface.id);
        if let Some(package) = suci_package {
            let id = u16::from_be_bytes([package, 0]);
            imports_table.parents.insert(id, alloc::vec![shareable]);
            imports_table.methods.insert(
                (id, 0),
                MethodSignature {
                    invocation: Invocation::Static,
                    arguments: Shared::from([
                        MethodType::Interface(id),
                        MethodType::Buffer,
                        MethodType::Short,
                        MethodType::Short,
                    ]),
                    result: Some(MethodType::Short),
                },
            );
            external_interfaces.push(ImportedInterface {
                id,
                methods: Some(alloc::vec![alloc::vec![
                    DescriptorType::Primitive(0xb),
                    DescriptorType::Primitive(4),
                    DescriptorType::Primitive(4),
                    DescriptorType::Primitive(4)
                ]]),
            });
            external_interfaces.sort_unstable_by_key(|iface| iface.id);
        }
        if let Some(package) = geo_package {
            let id = u16::from_be_bytes([package, 1]);
            let info = u16::from_be_bytes([package, 2]);
            imports_table.parents.insert(id, alloc::vec![shareable]);
            imports_table.methods.insert(
                (id, 0),
                MethodSignature {
                    invocation: Invocation::Static,
                    arguments: Shared::from([
                        MethodType::Interface(id),
                        MethodType::Interface(info),
                    ]),
                    result: None,
                },
            );
            external_interfaces.push(ImportedInterface {
                id,
                methods: Some(alloc::vec![alloc::vec![
                    DescriptorType::Reference {
                        array: false,
                        class: info
                    },
                    DescriptorType::Primitive(1)
                ]]),
            });
            external_interfaces.sort_unstable_by_key(|iface| iface.id);
        }
        if let Some(id) = remote_marker {
            external_interfaces.push(ImportedInterface {
                id,
                methods: Some(Vec::new()),
            });
            external_interfaces.sort_unstable_by_key(|iface| iface.id);
        }
        if let Some(package) = framework_service {
            imports_table.import_service_interfaces(package, framework, &mut external_interfaces);
        }
        if let Some(package) = globalplatform {
            gp_api::import(
                &mut imports_table,
                &mut external_interfaces,
                package,
                framework,
            );
        }
        if let Some(package) = security {
            security_api::import(&mut imports_table, &mut external_interfaces, package);
        }
        if let Some(package) = crypto {
            security_api::import_key_encryption(
                &mut imports_table,
                &mut external_interfaces,
                package,
            );
        }

        let applet_events = true;
        let class_component = read_class_component(
            component(6)?,
            minor,
            framework,
            java_lang,
            InterfaceImports {
                security,
                crypto,
                io_exception_class: imports_table.io_exception_class,
                reason_exception_classes,
                tlv,
                usim_access,
                gp_personalization: globalplatform,
                rmi: java_rmi,
                apdu: apdu_package,
                toolkit_interface,
                applet_events,
                framework_service,
                library_classes: Some(&imports_table.class_imports),
                imported_parents: Some(&imports_table.parents),
                // Platform callbacks have independent storage capability markers.
                geo_listener: geo_package,
                suci_calculator: suci_package,
                shareables: { &external_interfaces },
            },
        )?;
        // A single applet can also retain overloads with no constant pool
        // references. A count of static method targets cannot delimit bodies.
        let stripped = if components[11].is_none() {
            Some(stripped_applets::Installers::read(
                component(7)?,
                component(9)?,
                entries,
                modules,
                &class_component.classes,
            )?)
        } else {
            None
        };
        let owners = stripped
            .as_ref()
            .map_or(owners, |value| value.owners.as_slice());
        let Classes {
            remote_names,
            remote_signatures,

            applet: applet_class,
            applet_ancestors,
            helpers: helper_classes,
            interface_ids,
            mut parents,
        } = select_applet(class_component, owners, index)?;
        if remote_signatures
            .values()
            .flatten()
            .any(|ty| !ty.in_import_range(n))
        {
            return Err(Error::Encoding);
        }
        let ClassInfo {
            offset: class_offset,
            field_count,
            first_ref,
            ref_count,
            ref interfaces,
            ref virtuals,
            ..
        } = applet_class;
        for &[kind, high, low, token] in entries {
            if matches!(kind, 1..=4) && high < 0x80 {
                let owner = u16::from_be_bytes([high, low]);
                // A stripped single-class CAP still declares its own field count.
                if components[11].is_none()
                    && kind == 2
                    && owner == class_offset
                    && token >= field_count
                {
                    return Err(Error::Encoding);
                }
                if owner != class_offset
                    && !helper_classes.contains_key(&owner)
                    && !(kind == 1 && interface_ids.binary_search(&owner).is_ok())
                {
                    return Err(Error::Encoding);
                }
            }
        }
        let imported_callbacks = if stripped.is_some() {
            stripped_applets::imported_callbacks(&applet_class, globalplatform, suspend_mechanism)?
        } else {
            Vec::new()
        };
        let local_interface = |id: u16| interface_ids.binary_search(&id).is_ok();
        let constant_marker = |id: u16, slots: &[u8]| {
            let [package, token] = id.to_be_bytes();
            slots.is_empty()
                && (Some(id) != usat_constants || toolkit_constants.is_some())
                && (constant_interfaces.contains(&Some(id))
                    || (Some(package) == usim_access && token <= 1))
        };
        if stripped.is_some() {
            let supported_interface =
                |id, slots: &[u8]| local_interface(id) || constant_marker(id, slots);
            if !applet_ancestors.is_empty()
                || interfaces.declared.iter().any(|(&id, slots)| {
                    !supported_interface(id, slots)
                        && !imported_callbacks
                            .iter()
                            .any(|&(interface, _)| interface == id)
                })
            {
                return Err(Error::Unsupported);
            }
            let object = java_lang.map(|p| u16::from_be_bytes([p, 0]));
            for helper in helper_classes.values() {
                if helper.extends_applet {
                    if !owners.contains(&helper.offset) || helper.parent.is_some() {
                        return Err(Error::Unsupported);
                    }
                    continue;
                }
                let known_parent = Some(helper.declared_parent) == object
                    || (helper.parent.is_none() && helper.extends_card_exception);
                if !known_parent || helper.remote.is_some() {
                    return Err(Error::Unsupported);
                }
                // Framework callbacks such as MultiSelectable are recorded
                // separately from declared slots and belong only on applets.
                for &reference in &helper.interfaces.references {
                    let id = u16::from_be_bytes(reference);
                    let slots = helper
                        .interfaces
                        .declared
                        .get(&id)
                        .ok_or(Error::Unsupported)?;
                    if !supported_interface(id, slots) {
                        return Err(Error::Unsupported);
                    }
                }
            }
        }
        let external_classes: Vec<_> = imports_table.class_imports.keys().copied().collect();
        let imported = Imports {
            library_dependencies: None,
            external_classes: &external_classes,
            applet_event: applet_events.then_some(u16::from_be_bytes([framework, 18])),
            external_interfaces: &external_interfaces,
            applet_ancestors: &applet_ancestors,
            interfaces: &interface_ids,
            framework,
            java_lang,
            java_io,
            java_rmi,
            framework_service,
            math,
            string,
            counter,
            time,
            sensitive,
            suci_package,
            geo_package,
            sim_access,
            scalar_int,
            uicc_access,
            uicc_admin,
            toolkit,
            sim_toolkit,
            usat,
            uicc_system,
            suspend_resume,
            apdu_util,
            array_logic,
            intx,
            tlv,
            globalplatform,
            security,
            crypto,
            apdu: apdu_package.map(|p| (p, interfaces.extended)),
            multiselectable: interfaces.multi.is_some(),
        };
        let callback_offset = |native| applet_class.callback(native).map(|(_, offset)| offset);
        let select = callback_offset(6);
        let process = callback_offset(7).ok_or(Error::Encoding)?;
        let image = StaticImage::read(component(8)?, image_size, array_count, array_bytes)?;
        let stripped_local_reference_fields = components[11].is_none() && ref_count != 0;
        if !scalar_int
            && image
                .arrays
                .iter()
                .any(|(ty, _)| *ty == FieldType::IntArray)
        {
            return Err(Error::Unsupported);
        }
        let methods = component(7)?;
        let handlers = exception_handlers(methods, entries)?;
        let method_component = MethodComponent {
            body: methods,
            handlers: &handlers,
        };
        let mut raw = component(9)?;
        let mut narrow = Locations::read(&mut raw)?;
        let mut wide = Locations::read(&mut raw)?;
        if !raw.is_empty() {
            return Err(Error::Encoding);
        }
        for (index, handler) in method_component.handlers.iter().enumerate() {
            if handler[6..8] != [0, 0] {
                wide.consume(1 + 8 * index + 6)?;
            }
        }
        let mut starts = alloc::vec![(install, Entry::Install), (process, Entry::Process)];
        if let Some(offset) = callback_offset(4) {
            starts.push((offset, Entry::Deselect));
        }
        if let Some(offset) = select {
            starts.push((offset, Entry::Select));
        }
        // Both descriptor paths populate the final table in place. Returning
        // it in DescribedFields would reserve another table on the linker stack.
        let mut linked = Shared::<InterfaceTable>::default();
        let interface_table = Shared::get_mut(&mut linked).expect("unpublished interface table");
        let table = &mut *interface_table;
        let (mut field_types, static_fields, member_access, mut helper_fields) =
            if let Some(descriptor) = components[11] {
                let types = check_descriptors(
                    descriptor,
                    (&applet_class, &helper_classes),
                    &mut starts,
                    &method_component,
                    descriptors::DescriptorContext {
                        pool: entries,
                        imported_methods: &imports_table,
                        import_count: n,
                        minor,
                        imports: imported,
                    },
                    table,
                    modules,
                )?;
                // VM §4.3.7.5 makes reference tokens contiguous even when
                // externally visible and private fields are both present.
                let DescribedFields {
                    helper_fields,
                    instance: mut types,
                    statics,
                    access,
                    exported_interfaces,
                } = types;
                table.exported = check_interface_exports(
                    components[10],
                    exported_interfaces
                        .into_iter()
                        .filter(|(_, id)| parents[id].contains(&shareable))
                        .collect(),
                )?;
                let exported: BTreeSet<_> = table.exported.values().copied().collect();
                table
                    .remote_interfaces
                    .append(&mut imports_table.remote_interfaces);
                table.descriptors.append(&mut imports_table.descriptors);
                parents.append(&mut imports_table.parents);
                remote::link(
                    table,
                    (&applet_class, &helper_classes),
                    &remote_names,
                    &remote_signatures,
                    &parents,
                    remote_marker,
                    package_name,
                )?;
                table.descriptors.retain(|id, _| exported.contains(id));
                table.link_parents(parents)?;
                let concrete = table
                    .applet_field_ranges
                    .get(&class_offset)
                    .cloned()
                    .unwrap_or(0..types.len());
                let declared = types.get(concrete).ok_or(Error::Encoding)?;
                if declared.len() != usize::from(field_count)
                    || declared.iter().enumerate().any(|(slot, ty)| {
                        ty.reference() != (first_ref..first_ref + ref_count).contains(&slot)
                    })
                {
                    return Err(Error::Encoding);
                }
                if applet_class.remote.is_some() {
                    // Keep the runtime remote ID and export flag outside all CAP-declared field ranges.
                    table
                        .applet_field_ranges
                        .entry(class_offset)
                        .or_insert(0..types.len());
                    types.push(FieldType::Short);
                    table.remote_applet_class = Some(class_offset);
                }
                (Some(types), statics, access, helper_fields)
            } else {
                stripped_applets::callbacks(
                    &applet_class,
                    &imports_table,
                    &imported_callbacks,
                    &mut starts,
                )?;
                let inferred = stripped.as_ref().ok_or(Error::Encoding)?;
                let access = inferred.methods(index, modules, &helper_classes, &mut starts)?;
                starts.push((inferred.constructors[index], Entry::Constructor));
                starts.sort_unstable_by_key(|s| s.0);
                // Local interfaces get concrete targets after type inference.
                // Only imported markers and callbacks need empty entries here.
                let mut register_imports = |owner, class: &ClassInfo| {
                    for &id in class.interfaces.declared.keys() {
                        if !local_interface(id) {
                            table.implementations.insert((owner, id), Vec::new());
                            table.parents.entry(id).or_insert_with(|| {
                                imports_table.parents.get(&id).cloned().unwrap_or_default()
                            });
                        }
                    }
                };
                register_imports(None, &applet_class);
                let mut helper_fields = BTreeMap::new();
                for (&id, helper) in helper_classes.iter().filter(|(_, c)| !c.extends_applet) {
                    let (fields, _) = stripped_layout(
                        id,
                        (
                            helper.field_count,
                            helper.first_ref..helper.first_ref + helper.ref_count,
                        ),
                        scalar_int,
                        entries,
                        methods,
                        narrow,
                        wide,
                    )?;
                    register_imports(Some(id), helper);
                    helper_fields.insert(id, fields);
                }
                if interfaces.shareable {
                    table.implementations.insert((None, shareable), Vec::new());
                }
                let mut instance = stripped_instance_fields(
                    class_offset,
                    (field_count, first_ref..first_ref + ref_count),
                    scalar_int,
                    entries,
                    methods,
                    narrow,
                    wide,
                )?;
                let mut statics =
                    stripped_static_fields(image_size, &image, entries, methods, wide, true)?;
                if modules.len() == 1 {
                    stripped_applets::FieldLayouts {
                        instance: instance.as_deref_mut(),
                        statics: &mut statics,
                        helpers: &mut helper_fields,
                    }
                    .recover(
                        methods,
                        &mut starts,
                        entries,
                        &access,
                        imported,
                        class_offset,
                    )?;
                }
                // Bind the final inferred parameter and return types on every receiver.
                if !interface_ids.is_empty() || components[10].is_some() {
                    stripped_interfaces::link(
                        (&applet_class, &helper_classes),
                        &interface_ids,
                        parents,
                        components[10],
                        shareable,
                        starts
                            .iter()
                            .filter(|(offset, _)| !access.sibling_methods.contains(offset)),
                        table,
                    )?;
                }
                // CAP field tokens index the declared fields. Place the native reason
                // before them in the heap once inference has finished using those tokens.
                for (&id, fields) in &mut helper_fields {
                    let inherits_reason = helper_classes[&id].extends_card_exception;
                    if inherits_reason {
                        fields.insert(0, FieldType::Short);
                    }
                    table
                        .helper_field_ranges
                        .insert(id, usize::from(inherits_reason)..fields.len());
                }
                (instance, statics, access, helper_fields)
            };
        if let Some(package) = framework_service {
            let class = u16::from_be_bytes([package, 7]);
            if entries.contains(&[1, package, 6, 0]) {
                interface_table.dispatcher_class = Some(u16::from_be_bytes([package, 6]));
                helper_fields.insert(
                    u16::from_be_bytes([package, 6]),
                    alloc::vec![FieldType::ObjectArray, FieldType::ByteArray],
                );
            }
            interface_table.service_exception_class = Some(class);
            helper_fields.insert(class, alloc::vec![FieldType::Short]);
        }
        interface_table.stripped_local_reference_fields = stripped_local_reference_fields;
        interface_table.framework = Some(framework);
        for token in [4, 5, 7, 11, 12, 13, 14, 15] {
            helper_fields.insert(
                u16::from_be_bytes([framework, token]),
                alloc::vec![FieldType::Short],
            );
        }
        interface_table.java_lang = java_lang;
        interface_table.io_exception_class = imports_table.io_exception_class;
        if let Some(class) = interface_table.io_exception_class {
            helper_fields.insert(class, Vec::new());
        }
        interface_table
            .applet_family
            .extend_from_slice(imported.applet_ancestors);
        interface_table.applet_family.push(class_offset);
        // A method can allocate or cast an array whose type never appears
        // in a descriptor. Its operand instead names a CONSTANT_Classref.
        for &[tag, hi, lo, _] in entries {
            if tag == 1 {
                let class = u16::from_be_bytes([hi, lo]);
                if let Ok(component) = imported.reference_type(class, class_offset) {
                    interface_table.array_components.insert(class, component);
                }
            }
        }
        if let Some(package) = java_lang {
            for token in 1..=11 {
                helper_fields.insert(u16::from_be_bytes([package, token]), Vec::new());
            }
        }
        if let Some(package) = java_rmi {
            let class = u16::from_be_bytes([package, 1]);
            interface_table.remote_exception_class = Some(class);
            helper_fields.insert(class, Vec::new());
        }
        if entries.contains(&[6, framework, 6, 0]) {
            let class = u16::from_be_bytes([framework, 6]);
            interface_table.aid_class = Some(class);
            interface_table.static_aids = crate::jcvm::aid::StaticLayout::new(&static_fields)?;
            helper_fields.insert(
                class,
                alloc::vec![FieldType::Short; interface_table.static_aids.object_slots()],
            );
        }
        interface_table.shareable = shareable;
        interface_table.imported = imports_table.imported;
        interface_table.ordinary_interfaces = imports_table.ordinary_interfaces;
        for (&class, metadata) in &imports_table.class_imports {
            interface_table
                .helper_field_ranges
                .insert(class, metadata.inherited_slots..metadata.fields.len());
            helper_fields.insert(class, metadata.fields.clone());
            if metadata.abstract_class {
                interface_table.abstract_helpers.insert(class);
            }
        }
        interface_table
            .array_components
            .append(&mut imports_table.array_components);
        interface_table.class_imports = imports_table.class_imports;
        for class in core::iter::once(&applet_class)
            .chain(applet_ancestors.iter().map(|id| &helper_classes[id]))
        {
            interface_table
                .applet_native_slots
                .insert(class.offset, class.applet_slots);
        }
        interface_table.static_imports = imports_table.static_imports;
        interface_table.dependency_static_targets = imports_table.dependency_static_targets;
        interface_table.dependency_virtual_targets = imports_table.dependency_virtual_targets;
        interface_table.library_indirect_types = imports_table.library_indirect_types;
        interface_table.field_imports = imports_table.field_imports;
        interface_table.library_field_components = imports_table.library_field_components;
        interface_table.static_dependencies = imports_table.static_dependencies;
        interface_table.methods.append(&mut imports_table.methods);
        // A stripped client has no local Descriptor hierarchy to merge at link_parents.
        interface_table.parents.append(&mut imports_table.parents);
        // Hidden heap types become usable only after validating the wire declarations.
        interface_table.parents.extend(runtime_parents.interfaces);
        interface_table
            .helper_parents
            .extend(runtime_parents.classes);
        let view_class = |p| u16::from_be_bytes([p, 0]);
        interface_table.suci_package = suci_package;
        if let Some(p) = suci_package {
            let mut schema = alloc::vec![FieldType::Short; 10];
            schema[0] = FieldType::Object;
            helper_fields.insert(crate::jcvm::suci::record_class(p), schema);
            helper_fields.insert(u16::from_be_bytes([p, 1]), alloc::vec![FieldType::Short]);
        }
        interface_table.gp_registry_class = globalplatform.map(|p| u16::from_be_bytes([p, 4]));
        if let Some(package) = globalplatform {
            helper_fields.insert(u16::from_be_bytes([package, 3]), Vec::new());
        }
        interface_table.geo_package = geo_package;
        if let Some(package) = geo_package {
            let request = u16::from_be_bytes([package, 0]);
            helper_fields.insert(request, alloc::vec![FieldType::ByteArray]);
            helper_fields.insert(
                u16::from_be_bytes([package, 3]),
                alloc::vec![FieldType::Short],
            );
            helper_fields.insert(u16::from_be_bytes([package, 4]), Vec::new());
            interface_table
                .implementations
                .insert((Some(request), request), Vec::new());
        }
        interface_table.sim_view_class = sim_access.map(view_class);
        if let Some(package) = sim_access {
            helper_fields.insert(
                u16::from_be_bytes([package, 2]),
                alloc::vec![FieldType::Short],
            );
        }
        interface_table.file_view_class = imports_table.file_view_class;
        interface_table.admin_file_view_class = uicc_admin.map(view_class);
        for (class, base) in [
            (interface_table.sim_view_class, None),
            (interface_table.file_view_class, None),
            (
                interface_table.admin_file_view_class,
                interface_table.file_view_class,
            ),
        ] {
            let Some(class) = class else { continue };
            let parents: Vec<_> = core::iter::once(shareable).chain(base).collect();
            helper_fields.insert(class, alloc::vec![FieldType::ByteArray]);
            let adf = if Some(class) == interface_table.sim_view_class {
                helper_fields.insert(
                    crate::jcvm::file_view::toolkit_context_class(class),
                    alloc::vec![FieldType::ByteArray],
                );
                None
            } else {
                let adf = crate::jcvm::file_view::adf_class(class);
                helper_fields.insert(adf, alloc::vec![FieldType::ByteArray, FieldType::Short]);
                Some(adf)
            };
            for iface in core::iter::once(&class).chain(&parents) {
                for concrete in core::iter::once(class).chain(adf) {
                    interface_table
                        .implementations
                        .insert((Some(concrete), *iface), Vec::new());
                }
            }
            interface_table.parents.insert(class, parents);
        }
        interface_table.usat_package = usat;
        if let (Some(usat), Some(toolkit)) = (usat, toolkit) {
            interface_table.parents.insert(
                u16::from_be_bytes([usat, 1]),
                [0, 1, 3]
                    .map(|token| u16::from_be_bytes([toolkit, token]))
                    .to_vec(),
            );
        }
        interface_table.sim_toolkit_package = sim_toolkit;
        if let Some(package) = sim_toolkit {
            let class = |token| u16::from_be_bytes([package, token]);
            for (token, parents) in [
                (4, &[2][..]),
                (5, &[2]),
                (6, &[2, 4]),
                (8, &[2]),
                (10, &[2, 4]),
            ] {
                interface_table
                    .parents
                    .insert(class(token), parents.iter().copied().map(class).collect());
            }
        }
        interface_table.uicc_system_package = uicc_system;
        interface_table.suspend_resume_package = suspend_resume;
        interface_table.toolkit_package = toolkit;
        for class in reason_exception_classes.into_iter().flatten() {
            helper_fields.insert(class, alloc::vec![FieldType::Short]);
        }
        interface_table.toolkit_interface = toolkit_interface;
        if let Some(interface) = toolkit_interface {
            let package = interface.to_be_bytes()[0];
            let class = |token| u16::from_be_bytes([package, token]);
            if interfaces.process_toolkit.is_some()
                || helper_classes
                    .values()
                    .any(|c| !c.extends_applet && c.interfaces.process_toolkit.is_some())
            {
                interface_table.registry_class = Some(class(9));
                helper_fields.insert(
                    class(9),
                    alloc::vec![
                        FieldType::Short,
                        FieldType::Interface(interface),
                        FieldType::Short,
                        FieldType::Short,
                        FieldType::Short,
                    ],
                );
                interface_table
                    .implementations
                    .insert((Some(class(9)), class(9)), Vec::new());
            }
        }
        if let Some(package) = toolkit {
            let class = |token| u16::from_be_bytes([package, token]);
            for (token, parents) in [
                (1, &[0][..]),
                (2, &[0]),
                (3, &[0, 1]),
                (4, &[0, 2]),
                (5, &[0, 2]),
                (6, &[0]),
                (10, &[0, 1, 2]),
            ] {
                interface_table
                    .parents
                    .insert(class(token), parents.iter().copied().map(class).collect());
                if matches!(token, 2 | 10) {
                    helper_fields.insert(
                        class(token),
                        alloc::vec![
                            FieldType::ByteArray,
                            FieldType::Short,
                            FieldType::Short,
                            FieldType::Byte
                        ],
                    );
                    for interface in parents.iter().copied().chain(core::iter::once(token)) {
                        interface_table
                            .implementations
                            .insert((Some(class(token)), class(interface)), Vec::new());
                    }
                }
            }
        }
        if let Some(pkg) = time {
            let class = u16::from_be_bytes([pkg, 2]);
            interface_table.duration_class = Some(class);
            helper_fields.insert(class, alloc::vec![FieldType::ByteArray]);
        }
        if let Some(pkg) = counter {
            let class = u16::from_be_bytes([pkg, 0]);
            interface_table.counter_class = Some(class);
            helper_fields.insert(class, alloc::vec![FieldType::ByteArray]);
        }
        if let Some(package) = crypto {
            let class = u16::from_be_bytes([package, 1]);
            interface_table.cipher_class = Some(class);
            interface_table
                .helper_parents
                .insert(u16::from_be_bytes([package, 3]), class);
            let key = security.map_or(FieldType::Object, |p| {
                FieldType::Helper(u16::from_be_bytes([p, 0]))
            });
            helper_fields.insert(
                class,
                alloc::vec![
                    FieldType::Short,
                    FieldType::Short,
                    key,
                    FieldType::ByteArray
                ],
            );
        }
        if let Some(package) = security {
            let class = |token| u16::from_be_bytes([package, token]);
            interface_table.security_package = Some(package);
            interface_table.helper_parents.insert(class(26), class(11));
            helper_fields.insert(
                class(15),
                alloc::vec![
                    FieldType::Short,
                    FieldType::Short,
                    FieldType::Helper(class(0))
                ],
            );
            interface_table
                .parents
                .insert(class(4), alloc::vec![class(0)]);
            for concrete in [class(10), class(20), class(23)] {
                helper_fields.insert(concrete, alloc::vec![FieldType::ByteArray]);
                interface_table
                    .parents
                    .insert(concrete, alloc::vec![class(4), class(0)]);
                for interface in [class(0), class(4), concrete] {
                    interface_table
                        .implementations
                        .insert((Some(concrete), interface), Vec::new());
                }
            }
        }
        interface_table.string_package = string;
        interface_table.util_package = array_logic;
        if let Some(package) = math {
            for token in [0, 2] {
                helper_fields.insert(u16::from_be_bytes([package, token]), Vec::new());
            }
            let class = u16::from_be_bytes([package, 1]);
            interface_table.big_number_class = Some(class);
            helper_fields.insert(
                class,
                alloc::vec![FieldType::Short; crate::jcvm::big_number::SLOTS],
            );
        }
        if let Some(package) = tlv {
            interface_table.tlv_package = Some(package);
            let tlv_class = |token| u16::from_be_bytes([package, token]);
            interface_table.abstract_helpers.insert(tlv_class(0));
            interface_table
                .helper_parents
                .insert(tlv_class(2), tlv_class(0));
            helper_fields.insert(
                tlv_class(2),
                alloc::vec![
                    FieldType::Helper(tlv_class(3)),
                    FieldType::ObjectArray,
                    FieldType::Short
                ],
            );
            interface_table
                .helper_parents
                .insert(tlv_class(4), tlv_class(0));
            helper_fields.insert(
                tlv_class(4),
                alloc::vec![
                    FieldType::Helper(tlv_class(5)),
                    FieldType::ByteArray,
                    FieldType::Short
                ],
            );
            let base = u16::from_be_bytes([package, 1]);
            interface_table.abstract_helpers.insert(base);
            for token in [3, 5] {
                let class = u16::from_be_bytes([package, token]);
                interface_table.helper_parents.insert(class, base);
                helper_fields.insert(class, alloc::vec![FieldType::Byte, FieldType::Short]);
            }
        }
        interface_table.object_fields = static_fields
            .iter()
            .enumerate()
            .filter_map(|(i, (_, ty))| {
                matches!(ty, FieldType::Helper(_) | FieldType::Interface(_)).then_some(i)
            })
            .collect();
        interface_table.array_fields = static_fields
            .iter()
            .enumerate()
            .filter_map(|(i, (_, ty))| ty.array_kind().is_some().then_some(i))
            .collect();
        let mut initial_statics = image.values(&static_fields)?;
        initial_statics.resize(
            initial_statics.len() + interface_table.static_aids.extra_slots(),
            0,
        );
        for (ty, data) in image.arrays {
            interface_table
                .static_arrays
                .push(crate::jcvm::StaticArray {
                    ty,
                    start: initial_statics.len(),
                    len: data.len(),
                });
            initial_statics.extend(
                data.chunks(2)
                    .map(|pair| i16::from_be_bytes([pair[0], pair.get(1).copied().unwrap_or(0)])),
            );
        }
        if initial_statics.len() > usize::from(u16::MAX) {
            return Err(Error::Limit);
        }
        for &(token, offset) in virtuals {
            let i = starts
                .binary_search_by_key(&offset, |s| s.0)
                .map_err(|_| Error::Encoding)?;
            match &starts[i].1 {
                Entry::Deselect if applet_class.applet_callback(token) == Some(4) => (),
                Entry::Select if applet_class.applet_callback(token) == Some(6) => (),
                Entry::Process if applet_class.applet_callback(token) == Some(7) => (),
                Entry::Method(sig)
                    if sig.invocation == Invocation::Virtual(token)
                        || applet_ancestors.iter().any(|id| {
                            helper_classes[id].virtuals.iter().any(|&(t, address)| {
                                address == offset && sig.invocation == Invocation::Virtual(t)
                            })
                        }) => {}
                _ => return Err(Error::Encoding),
            }
        }
        if starts[0].0 != 1 + 8 * method_component.handlers.len() {
            return Err(Error::Encoding);
        }
        let internal_methods: Vec<_> = starts
            .iter()
            .filter(|(offset, _)| !member_access.sibling_methods.contains(offset))
            .filter_map(|(offset, entry)| match entry {
                Entry::Method(signature) => Some((*offset, signature.clone())),
                _ => None,
            })
            .collect();
        if stripped.is_some() {
            for (index, (_, sig)) in internal_methods.iter().enumerate() {
                if let Invocation::HelperVirtual(class, token) = sig.invocation {
                    interface_table
                        .helper_virtuals
                        .insert((class, token), index);
                }
            }
        }
        // Peer calls dispatch through the receiving module's leaf table even
        // when its applet directly extends the framework Applet.
        if let Some(address) = callback_offset(0) {
            let index = internal_methods
                .binary_search_by_key(&address, |method| method.0)
                .map_err(|_| Error::Encoding)?;
            interface_table.applet_equals = Some(index);
        }
        for (&id, info) in &helper_classes {
            let [package, token] = info.declared_parent.to_be_bytes();
            if engine_slots(security, crypto, info.declared_parent).is_some()
                || Some(info.declared_parent) == interface_table.io_exception_class
                || (Some(package) == tlv && token <= 1)
                || reason_exception_classes.contains(&Some(info.declared_parent))
                || (Some(package) == java_lang && matches!(token, 1..=11))
                || (package == framework && matches!(token, 4 | 5 | 7 | 9 | 11..=15))
                || (Some(package) == framework_service && token == 5)
            {
                interface_table
                    .helper_parents
                    .insert(id, info.declared_parent);
            }
            if info.extends_owner_pin {
                let schema = helper_fields.get_mut(&id).ok_or(Error::Encoding)?;
                interface_table.owner_pin_slots.insert(id, schema.len());
                schema.push(FieldType::OwnerPin);
            }
            if info.extends_rmi_service {
                let schema = helper_fields.get_mut(&id).ok_or(Error::Encoding)?;
                interface_table.rmi_service_offsets.insert(id, schema.len());
                schema.extend(crate::jcvm::rmi::SERVICE_FIELDS);
            }
            if info.remote.is_some() {
                helper_fields
                    .get_mut(&id)
                    .ok_or(Error::Encoding)?
                    .push(FieldType::Short);
            }
        }
        interface_table.remote_marker = remote_marker;
        let rmi_service = framework_service.filter(|&p| {
            entries.contains(&[1, p, 4, 0])
                || helper_classes.values().any(|info| info.extends_rmi_service)
        });
        let basic_service = framework_service.filter(|&p| {
            rmi_service.is_some()
                || entries.contains(&[1, p, 3, 0])
                || helper_classes.values().any(|c| c.extends_basic_service)
        });
        if let Some(package) = basic_service {
            let base = u16::from_be_bytes([package, 3]);
            helper_fields.insert(base, Vec::new());
            let interface = u16::from_be_bytes([package, 0]);
            let default_callbacks = (internal_methods.len()..).take(3).collect::<Vec<_>>();
            interface_table
                .implementations
                .insert((Some(base), interface), default_callbacks);
            for (&class, info) in helper_classes
                .iter()
                .filter(|(_, c)| c.extends_basic_service)
            {
                if info.parent.is_none() {
                    interface_table.helper_parents.insert(
                        class,
                        if info.extends_rmi_service {
                            base + 1
                        } else {
                            base
                        },
                    );
                }
                if info.extends_rmi_service {
                    if let Some(key) = interface_table.platform_dispatch_slot(class, 2) {
                        interface_table
                            .helper_virtuals
                            .entry(key)
                            .or_insert(internal_methods.len() + 3);
                    }
                }
                let callbacks = (1..=3)
                    .zip(internal_methods.len()..)
                    .map(|(t, default)| {
                        interface_table
                            .platform_dispatch_slot(class, t)
                            .and_then(|key| interface_table.helper_virtuals.get(&key))
                            .copied()
                            .unwrap_or(default)
                    })
                    .collect::<Vec<_>>();
                if info.extends_rmi_service {
                    interface_table
                        .implementations
                        .insert((Some(class), interface + 2), callbacks.clone());
                }
                if interface_table
                    .implementations
                    .insert((Some(class), interface), callbacks.clone())
                    .is_some_and(|previous| previous != callbacks)
                {
                    return Err(Error::Encoding);
                }
            }
        }
        if let Some(p) = rmi_service {
            let class = u16::from_be_bytes([p, 4]);
            helper_fields.insert(class, crate::jcvm::rmi::SERVICE_FIELDS.to_vec());
            interface_table.rmi_service_offsets.insert(class, 0);
            let base = u16::from_be_bytes([p, 3]);
            interface_table.helper_parents.insert(class, base);
            let first = internal_methods.len();
            let process = first + 3;
            interface_table.helper_virtuals.insert((class, 2), process);
            for token in [0, 2] {
                interface_table.implementations.insert(
                    (Some(class), u16::from_be_bytes([p, token])),
                    alloc::vec![first, process, first + 2],
                );
            }
        }
        let resolve_callback = |token| {
            if applet_ancestors.is_empty() {
                internal_methods
                    .iter()
                    .position(|(_, sig)| sig.invocation == Invocation::Virtual(token))
            } else {
                interface_table
                    .applet_virtuals
                    .get(&(class_offset, token))
                    .copied()
            }
            .ok_or(Error::Encoding)
        };
        let multi_callbacks = interfaces
            .multi
            .map(|[a, b]| Ok([resolve_callback(a)?, resolve_callback(b)?]))
            .transpose()?;
        let process_data = if let Some(token) = interfaces.process_data[1] {
            Some(crate::jcvm::PersonalizationMethod::WithResponse(
                resolve_callback(token)?,
            ))
        } else {
            interfaces.process_data[0]
                .map(resolve_callback)
                .transpose()?
                .map(crate::jcvm::PersonalizationMethod::Application)
        };
        let shareable_getter = applet_class
            .applet_slot(5)
            .and_then(|slot| resolve_callback(slot).ok());
        // A stripped compact CAP has no Descriptor dispatch table. Its Class
        // mapping and the framework export determine the callback signature.
        if components[11].is_none() {
            for (interface, slots) in imported_callbacks {
                let methods = slots
                    .iter()
                    .copied()
                    .map(resolve_callback)
                    .collect::<Result<_>>()?;
                interface_table
                    .implementations
                    .insert((None, interface), methods);
            }
            if let Some(token) = interfaces.uninstall {
                let method = resolve_callback(token)?;
                let interface = imported.applet_event.ok_or(Error::Encoding)?;
                interface_table
                    .implementations
                    .insert((None, interface), alloc::vec![method]);
            }
        }
        if let Some(id) = imported.applet_event {
            if interface_table.applet_event == Some(id)
                || interfaces.uninstall.is_some()
                || helper_classes
                    .values()
                    .any(|c| c.interfaces.uninstall.is_some())
                || entries.contains(&[1, framework, 18, 0])
                || interface_table
                    .parents
                    .values()
                    .any(|parents| parents.contains(&id))
            {
                interface_table.applet_event = Some(id);
                interface_table.methods.insert(
                    (id, 0),
                    MethodSignature {
                        invocation: Invocation::Static,
                        arguments: Shared::from([MethodType::Interface(id)]),
                        result: None,
                    },
                );
            }
        }
        if let Some(method) = shareable_getter {
            let signature = &internal_methods[method].1;
            if signature.arguments.as_ref()
                != [MethodType::This, MethodType::Aid, MethodType::Short]
                || signature.result
                    != Some(MethodType::Interface(u16::from_be_bytes([framework, 2])))
            {
                return Err(Error::Encoding);
            }
        }
        let toolkit_getter = if interface_table.registry_class.is_some() {
            if let Some(token) = interfaces.process_toolkit {
                let process = resolve_callback(token)?;
                let class = toolkit_interface.ok_or(Error::Encoding)?;
                interface_table
                    .implementations
                    .insert((None, class), alloc::vec![process]);
            }
            shareable_getter
        } else {
            None
        };
        // All wire references and descriptions have been resolved against the exports.
        // Publish library-private layouts for virtual dispatch, heap tracing and recovery.
        for (class, definition) in runtime_parents.runtime_classes {
            interface_table
                .array_components
                .insert(class, MethodType::Helper(class));
            helper_fields.insert(class, definition.fields.clone());
            interface_table.class_imports.insert(class, definition);
        }
        let first_library_equals = internal_methods.len()
            + usize::from(basic_service.is_some()) * 3
            + usize::from(rmi_service.is_some());
        let mut library_equals = Vec::new();
        for (&class, definition) in &interface_table.class_imports {
            if let Some((method, _)) = definition
                .equals_slot
                .and_then(|token| definition.virtuals.get(&token))
            {
                interface_table
                    .library_equals_methods
                    .insert(class, first_library_equals + library_equals.len());
                library_equals.push(method.clone());
            }
        }
        interface_table.include_library_interfaces();
        // Keep instance-local roots outside the range addressable by
        // getfield/putfield and before the RMI word. A library can retain
        // a FileView across entries from different instances, so give it
        // a package identity in a client of such a library.
        let private_cells = usize::from(interface_table.remote_applet_class.is_some());
        let storage_cells = field_types
            .as_ref()
            .map_or(usize::from(field_count), Vec::len);
        let field_count = u8::try_from(storage_cells - private_cells).map_err(|_| Error::Limit)?;
        if let Some(view) = interface_table.file_view_class.filter(|id| {
            interface_table
                .library_field_components
                .values()
                .any(|fields| fields.values().any(|c| c == id))
        }) {
            interface_table
                .package_natives
                .extend([view, crate::jcvm::file_view::adf_class(view)]);
        }
        for (slot, &(_, ty)) in static_fields.iter().enumerate() {
            match ty {
                FieldType::Interface(id)
                    if Some(id) == interface_table.registry_class
                        || (Some(id) == interface_table.file_view_class
                            && !interface_table.opaque_native(Some(id))) => {}
                FieldType::This => (),
                FieldType::Interface(id) | FieldType::Helper(id)
                    if shareable_static_type(ty, imported) =>
                {
                    interface_table.package_natives.insert(id);
                    continue;
                }
                FieldType::Interface(_) => return Err(Error::Unsupported),
                _ => continue,
            }
            if modules.len() != 1 {
                return Err(Error::Unsupported);
            }
            // With only scalar instance fields, the stripped layout normally
            // omits the schema. A private reference root needs it for tracing.
            if field_types.is_none() {
                field_types = Some(
                    stripped_layout(
                        class_offset,
                        (field_count, first_ref..first_ref + ref_count),
                        scalar_int,
                        entries,
                        methods,
                        narrow,
                        wide,
                    )?
                    .0,
                );
            }
            let fields = field_types.as_mut().ok_or(Error::Encoding)?;
            let root = fields.len() - private_cells;
            fields.insert(root, ty);
            interface_table.native_static_roots.insert(slot, root);
        }
        let storage_cells = storage_cells + interface_table.native_static_roots.len();
        let interface_table = linked;
        let constructor_offset = starts
            .iter()
            .find_map(|(offset, entry)| (*entry == Entry::Constructor).then_some(*offset));
        let linkage = Linkage {
            declaring_class: None,
            interfaces: &interface_table,
            helper_fields: &helper_fields,
            pool: entries,
            imports: imported,
            class_offset,
            field_count,
            field_types: field_types.as_deref(),
            static_fields: &static_fields,
            internal_methods: &internal_methods,
            constructor_offset,
        };
        let mut constructor = None;
        let mut installer = None;
        let mut program = None;
        let mut selector = None;
        let mut deselector = None;
        let mut helpers = Vec::new();
        for (index, (start, entry)) in starts.iter().cloned().enumerate() {
            let end = starts.get(index + 1).map_or(methods.len(), |next| next.0);
            if member_access.sibling_methods.contains(&start) {
                narrow.skip_method(start, end)?;
                wide.skip_method(start, end)?;
                continue;
            }
            let code = methods.get(start..end).ok_or(Error::Encoding)?;
            let range = method_component.handler_range(start, end)?;
            let reference = |position: usize, width: usize| {
                let (locations, cp) = match code.get(position..position + width) {
                    Some([lo]) => (&mut narrow, usize::from(*lo)),
                    Some([hi, lo]) => (&mut wide, usize::from(u16::from_be_bytes([*hi, *lo]))),
                    _ => return Err(Error::Encoding),
                };
                // All field stores place the pool index immediately after the opcode.
                let writes_field = matches!(
                    code[..position].last(),
                    Some(0x7f..=0x82 | 0x87..=0x8a | 0xb1..=0xb8)
                );
                member_access.check(start, cp, writes_field)?;
                locations.consume(start + position)
            };
            let linked = Program::link_with_locations(
                entry.clone(),
                code,
                &Linkage {
                    declaring_class: member_access.callers.get(&start).map(|entry| entry.0),
                    ..linkage
                },
                start,
                &method_component.handlers[range],
                reference,
            )?;
            let slot = match entry {
                Entry::Method(_) => {
                    helpers.push(linked);
                    continue;
                }
                Entry::Constructor => &mut constructor,
                Entry::Install => &mut installer,
                Entry::Process => &mut program,
                Entry::Select => &mut selector,
                Entry::Deselect => &mut deselector,
            };
            *slot = Some(linked);
        }
        if !narrow.deltas.is_empty() || !wide.deltas.is_empty() {
            return Err(Error::Encoding);
        }
        if basic_service.is_some() {
            // Preserve distinct method identities for inherited interface
            // bindings. A subclass may override any one of the three slots.
            helpers.extend(
                (1..=3).map(|_| Program::default_service_callback(interface_table.clone())),
            );
        }
        if rmi_service.is_some() {
            helpers.push(Program::rmi_callback(interface_table.clone()));
        }
        helpers.extend(
            library_equals
                .into_iter()
                .map(|method| Program::library_equals(method, interface_table.clone())),
        );
        Program::link_peer_calls(&mut helpers, &interface_table, shareable_getter)?;
        let helpers: Shared<[Program]> = helpers.into();
        for root in [&mut program, &mut selector, &mut deselector, &mut installer]
            .into_iter()
            .flatten()
        {
            root.internal_methods = helpers.clone();
        }
        let installer = installer.ok_or(Error::Encoding)?;
        if let Some(legacy_constructor) = &constructor {
            installer.verify_legacy_install(legacy_constructor)?;
        } else {
            installer.verify_described_install()?;
        }
        Ok(Self {
            scalar_int,
            process_data,
            interfaces: interface_table,
            helper_fields,
            extended_length: interfaces.extended,
            resources,
            gp_api: globalplatform.is_some(),
            multi_callbacks,
            shareable_getter,
            toolkit_getter,
            aid: package.into(),
            version,
            class: class.into(),
            storage_cells: u16::try_from(storage_cells).map_err(|_| Error::Limit)?,
            field_types,
            static_fields,
            initial_statics,
            program: program.ok_or(Error::Encoding)?,
            selector,
            deselector,
            installer,
            constructor,
        })
    }
}
