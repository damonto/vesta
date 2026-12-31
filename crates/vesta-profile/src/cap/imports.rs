//! Bind imported interfaces and validate package exports.
use super::*;

#[derive(Clone, Copy, Default)]
pub(super) struct ImportContext<'a> {
    pub(super) type_only_classes: bool,
    /// Installed type providers outside an applet's wire import namespace.
    pub(super) indirect: Option<(u8, &'a [LoadPackage])>,
    pub(super) bindings: Option<&'a crate::jcvm::LibraryClassRefs>,
    pub(super) scalar_int: bool,
    /// Pure interfaces can declare array parameters without crossing applet contexts.
    pub(super) declarations_only: bool,
}

impl InterfaceTable {
    // Library code runs in the caller's namespace. An applet exporting
    // a Shareable interface keeps its own imports on a context switch.
    pub(super) fn requires_file_view_binding(&self) -> bool {
        self.applet_family.is_empty() && self.file_view_class.is_some()
    }

    /// Translate offsets in this CAP and its Import component to a consumer's class references.
    pub(super) fn bind_types(
        &self,
        package: u8,
        consumer: &Self,
        package_slot: impl Fn(&[u8]) -> Option<u8>,
    ) -> Result<Shared<crate::jcvm::LibraryClassRefs>> {
        if self.requires_file_view_binding() && consumer.file_view_class.is_none() {
            return Err(Error::Unsupported);
        }
        let package_pair = |(from, to): (u16, u16)| (from.to_be_bytes()[0], to.to_be_bytes()[0]);
        let imports = self
            .library_type_imports
            .iter()
            .filter_map(|(&foreign, aid)| Some((foreign, package_slot(aid)?)))
            .chain(self.java_lang.zip(consumer.java_lang))
            .chain(self.framework.zip(consumer.framework))
            .chain(
                self.file_view_class
                    .zip(consumer.file_view_class)
                    .map(package_pair),
            )
            .chain(
                self.io_exception_class
                    .zip(consumer.io_exception_class)
                    .map(package_pair),
            )
            .collect();
        Ok(Shared::new(crate::jcvm::LibraryClassRefs {
            tokens: self.library_class_tokens.clone(),
            package,
            imports,
        }))
    }

    // TS 31.130 Annex B exports two constant-only interfaces, tokens 0 and 1.
    pub(super) fn import_usim_access(
        &mut self,
        package: Option<u8>,
        imports: &mut Vec<ImportedInterface>,
    ) {
        if let Some(package) = package {
            for token in [0, 1] {
                let id = u16::from_be_bytes([package, token]);
                self.parents.insert(id, Vec::new());
                imports.push(ImportedInterface {
                    id,
                    methods: Some(Vec::new()),
                });
            }
            imports.sort_unstable_by_key(|iface| iface.id);
        }
    }

    /// ETSI TS 102 241 Annex B, SuspendMechanism 1.0. No Shareable parent.
    pub(super) fn import_suspend_mechanism(
        &mut self,
        id: u16,
        declarations: &mut Vec<ImportedInterface>,
    ) {
        use DescriptorType::Primitive as P;
        let methods = alloc::vec![
            alloc::vec![P(3), P(4), P(3), P(4), P(4)],
            alloc::vec![P(3), P(4), P(1)],
            alloc::vec![P(1)],
        ];
        self.parents.insert(id, Vec::new());
        for (token, descriptor) in methods.iter().enumerate() {
            let mut arguments = alloc::vec![MethodType::Short; descriptor.len()];
            arguments[0] = MethodType::Interface(id);
            self.methods.insert(
                (id, token as u8),
                MethodSignature {
                    invocation: Invocation::Static,
                    arguments: arguments.into(),
                    result: (descriptor.last() == Some(&P(4))).then_some(MethodType::Short),
                },
            );
        }
        declarations.push(ImportedInterface {
            id,
            methods: Some(methods),
        });
    }

    /// Java Card Classic service.exp 1.0. SecurityService and RemoteService
    /// inherit the three Service callbacks. They run in the applet's context.
    pub(super) fn import_service_interfaces(
        &mut self,
        package: u8,
        framework: u8,
        declarations: &mut Vec<ImportedInterface>,
    ) {
        use DescriptorType::Primitive as P;
        let apdu = DescriptorType::Reference {
            array: false,
            class: u16::from_be_bytes([framework, 10]),
        };
        for class in 0..=2 {
            let id = u16::from_be_bytes([package, class]);
            let mut methods = Vec::new();
            for (token, descriptor) in [apdu, apdu, apdu, P(4), P(3), P(3)]
                .into_iter()
                .take(if class == 1 { 6 } else { 3 })
                .enumerate()
            {
                methods.push(alloc::vec![descriptor, P(2)]);
                self.methods.insert(
                    (id, token as u8),
                    MethodSignature {
                        invocation: Invocation::Static,
                        arguments: Shared::from([
                            MethodType::Interface(id),
                            if descriptor == apdu {
                                MethodType::Apdu
                            } else {
                                MethodType::Short
                            },
                        ]),
                        result: Some(MethodType::Short),
                    },
                );
            }
            declarations.push(ImportedInterface {
                id,
                methods: Some(methods),
            });
        }
        declarations.sort_unstable_by_key(|iface| iface.id);
    }

    pub(super) fn import_packages(
        &mut self,
        external: ImportedPackages<'_>,
        context: ImportContext,
    ) -> Result<(Vec<ImportedInterface>, RuntimeParents)> {
        let mut external_interfaces = Vec::new();
        let visible = external
            .iter()
            .flat_map(|(&package, (aid, exports))| {
                exports.exported.iter().map(move |(&token, &offset)| {
                    ((aid.clone(), offset), u16::from_be_bytes([package, token]))
                })
            })
            .collect();
        let mut type_packages: BTreeMap<_, _> = external
            .iter()
            .map(|(&token, (aid, exports))| (aid.as_ref(), (token, *exports)))
            .collect();
        let mut next_slot = context
            .indirect
            .map_or(0x100, |(count, _)| 0x80 + u16::from(count));
        let mut assign_hidden = |aid, types: &mut BTreeMap<_, _>| -> Result<()> {
            if types.contains_key(aid) {
                return Ok(());
            }
            let (_, installed) = context.indirect.ok_or(Error::Unsupported)?;
            let slot = u8::try_from(next_slot).map_err(|_| Error::Unsupported)?;
            let exports = installed
                .iter()
                .find(|p| p.aid == aid)
                .ok_or(Error::RequiredLibrary)?
                .exports();
            types.insert(aid, (slot, exports));
            next_slot += 1;
            Ok(())
        };
        if context.indirect.is_some() {
            // Assign the existing first-level type IDs before deeper dependencies.
            let hidden: BTreeSet<_> = external
                .values()
                .flat_map(|(_, exports)| exports.library_type_imports.values())
                .map(|aid| aid.as_ref())
                .collect();
            for aid in hidden {
                assign_hidden(aid, &mut type_packages)?;
            }
        }
        // A class used solely as an array component does not execute its methods.
        // Bind transitive providers when a library calls a virtual method or constructs an object.
        let mut pending: Vec<_> = external.values().map(|(_, exports)| *exports).collect();
        let mut visited: BTreeSet<_> = external.keys().copied().collect();
        while let Some(bridge) = pending.pop() {
            let calls = bridge
                .virtual_dependencies
                .iter()
                .map(|&(owner, token)| (owner, Some(token)));
            let layouts = bridge
                .constructed_dependencies
                .iter()
                .map(|&owner| (owner, None));
            let parents = bridge
                .class_exports
                .values()
                .filter_map(|class| class.library_parent.filter(|parent| *parent >= 0x8000))
                .map(|owner| (owner, None));
            let static_calls = bridge
                .bound_static_calls
                .iter()
                .map(|&(owner, token)| (owner, Some(token)));
            for ((owner, token), is_static) in calls
                .chain(layouts)
                .chain(parents)
                .map(|call| (call, false))
                .chain(static_calls.map(|call| (call, true)))
            {
                let [foreign, class] = owner.to_be_bytes();
                let aid = bridge
                    .library_type_imports
                    .get(&foreign)
                    .ok_or(Error::Encoding)?;
                let &(package, provider) =
                    type_packages.get(aid.as_ref()).ok_or(Error::Unsupported)?;
                let runtime_class = u16::from_be_bytes([package, class]);
                if visited.insert(package) {
                    pending.push(provider);
                }
                for aid in provider.library_type_imports.values() {
                    assign_hidden(aid.as_ref(), &mut type_packages)?;
                }
                let binding = provider
                    .bind_types(package, self, |aid| type_packages.get(aid).map(|p| p.0))?;
                if is_static {
                    let token = token.ok_or(Error::Encoding)?;
                    let method = provider
                        .static_exports
                        .get(&(class, token))
                        .ok_or(Error::Encoding)?;
                    self.dependency_static_targets.insert(
                        (runtime_class, token),
                        crate::jcvm::ScalarMethod::imported(method, &binding),
                    );
                    for (&token, definition) in provider
                        .class_exports
                        .iter()
                        .chain(&provider.type_only_exports)
                    {
                        let id = u16::from_be_bytes([package, token]);
                        self.class_imports.entry(id).or_insert_with(|| {
                            crate::jcvm::LibraryClass::imported(definition, &binding)
                        });
                        self.array_components.insert(id, MethodType::Helper(id));
                    }
                    for &token in provider.exported.keys() {
                        let id = u16::from_be_bytes([package, token]);
                        self.array_components.insert(id, MethodType::Interface(id));
                    }
                    for &class in provider.array_components.keys() {
                        if let Some(id) = binding.reference(class) {
                            self.array_components
                                .insert(id, binding.relocate(provider.array_components[&class]));
                        }
                    }
                    continue;
                }
                let definition = provider.class_exports.get(&class).ok_or(Error::Encoding)?;
                if let Some(token) = token {
                    let (method, _) = definition.virtuals.get(&token).ok_or(Error::Encoding)?;
                    self.dependency_virtual_targets
                        .entry((runtime_class, token))
                        .or_insert_with(|| crate::jcvm::ScalarMethod::imported(method, &binding));
                } else {
                    self.class_imports.entry(runtime_class).or_insert_with(|| {
                        crate::jcvm::LibraryClass::imported(definition, &binding)
                    });
                }
            }
        }
        self.library_indirect_types |= type_packages.len() != external.len();
        for (&package_token, (package_aid, exports)) in &external {
            for aid in exports.library_type_imports.values() {
                // A foreign token has meaning only within the provider's Import component.
                let &(local, types) = type_packages.get(aid.as_ref()).ok_or(Error::Unsupported)?;
                if exports.library_class_array_signatures {
                    for &token in types.class_exports.keys() {
                        let id = u16::from_be_bytes([local, token]);
                        self.array_components.insert(id, MethodType::Helper(id));
                    }
                    for &token in types.exported.keys() {
                        let id = u16::from_be_bytes([local, token]);
                        self.array_components.insert(id, MethodType::Interface(id));
                    }
                }
            }
            let bindings = exports.bind_types(package_token, self, |aid| {
                type_packages.get(aid).map(|p| p.0)
            })?;
            if exports.library_array_covariance {
                for (&class, &component) in &exports.array_components {
                    let package = Some(class.to_be_bytes()[0]);
                    if package == exports.java_lang || package == exports.framework {
                        let id = bindings.reference(class).ok_or(Error::Unsupported)?;
                        self.array_components
                            .insert(id, bindings.relocate(component));
                    }
                }
            }
            if context.type_only_classes && !exports.type_only_exports.is_empty() {
                self.static_dependencies.insert(package_aid.clone());
                for (&token, class) in &exports.type_only_exports {
                    let id = u16::from_be_bytes([package_token, token]);
                    self.class_imports
                        .insert(id, crate::jcvm::LibraryClass::imported(class, &bindings));
                }
            }
            if !exports.class_exports.is_empty() {
                self.static_dependencies.insert(package_aid.clone());
                if exports.library_class_array_signatures {
                    // A library can create a typed array inside a helper and return
                    // it as Object. The client need not mention its component.
                    for &token in exports.class_exports.keys() {
                        let class = u16::from_be_bytes([package_token, token]);
                        self.array_components
                            .insert(class, MethodType::Helper(class));
                    }
                }
                self.class_imports
                    .extend(exports.class_exports.iter().map(|(&token, class)| {
                        let id = u16::from_be_bytes([package_token, token]);
                        (id, crate::jcvm::LibraryClass::imported(class, &bindings))
                    }));
            }
            if let Some(image) = &exports.scalar_fields {
                self.static_dependencies.insert(package_aid.clone());
                for (&(class, token), &index) in &exports.field_exports {
                    if let Some(field) =
                        crate::jcvm::BoundLibraryField::imported(image, index, &bindings)
                    {
                        self.field_imports
                            .insert((u16::from_be_bytes([package_token, class]), token), field);
                    }
                }
            }
            if !exports.static_exports.is_empty() {
                self.static_dependencies.insert(package_aid.clone());
                for (&(class, token), method) in &exports.static_exports {
                    let class = u16::from_be_bytes([package_token, class]);
                    self.static_imports.insert(
                        (class, token),
                        crate::jcvm::ScalarMethod::imported(method, &bindings),
                    );
                }
            }
            self.import_interfaces(
                package_token,
                package_aid.clone(),
                ImportContext {
                    bindings: Some(&bindings),
                    ..context
                },
                exports,
                &visible,
                &mut external_interfaces,
            );
        }
        let mut runtime_parents = if self.library_indirect_types
            || type_packages
                .values()
                .any(|(_, p)| !p.hidden_classes.is_empty())
            || self
                .class_imports
                .values()
                .any(|c| c.library_parent.is_some())
        {
            RuntimeParents::from_packages(&type_packages, self)
        } else {
            RuntimeParents::default()
        };
        for (&aid, &(package, exports)) in &type_packages {
            let binding =
                exports.bind_types(package, self, |id| type_packages.get(id).map(|p| p.0))?;
            if context.indirect.is_some() {
                for (&token, class) in exports.hidden_classes.iter().chain(&exports.class_exports) {
                    let id = u16::from_be_bytes([package, token]);
                    if !self.class_imports.contains_key(&id) {
                        runtime_parents
                            .runtime_classes
                            .insert(id, crate::jcvm::LibraryClass::imported(class, &binding));
                    }
                }
            }
            if let Some(fields) = &exports.scalar_fields {
                let components: BTreeMap<_, _> = fields
                    .fields
                    .iter()
                    .filter_map(|&(_, ty)| match ty {
                        FieldType::TypedArray(class)
                        | FieldType::Helper(class)
                        | FieldType::Interface(class) => Some((class, binding.reference(class)?)),
                        _ => None,
                    })
                    .collect();
                if !components.is_empty() {
                    self.library_field_components.insert(aid.into(), components);
                }
            }
        }
        Ok((external_interfaces, runtime_parents))
    }

    pub(super) fn import_interfaces(
        &mut self,
        package_token: u8,
        aid: Shared<[u8]>,
        context: ImportContext,
        exports: &Self,
        visible: &BTreeMap<(Shared<[u8]>, u16), u16>,
        declarations: &mut Vec<ImportedInterface>,
    ) {
        let mut imported_ids: BTreeMap<_, _> = exports
            .exported
            .iter()
            .map(|(&token, &offset)| (offset, u16::from_be_bytes([package_token, token])))
            .collect();
        // The exporter may itself inherit an interface from a third package.
        // Translate its class reference via the defining AID and class offset.
        for (&foreign, definition) in &exports.imported {
            if let Some(&local) = visible.get(definition) {
                imported_ids.insert(foreign, local);
            }
        }
        if exports.shareable != u16::MAX && self.shareable != u16::MAX {
            imported_ids.insert(exports.shareable, self.shareable);
        }
        if let (Some(foreign), Some(local)) = (exports.remote_marker, self.remote_marker) {
            imported_ids.insert(foreign, local);
        }
        let translate_class = |class: u16| {
            let [package, token] = class.to_be_bytes();
            if exports.shareable != u16::MAX
                && self.shareable != u16::MAX
                && package == exports.shareable.to_be_bytes()[0]
                && token == 6
            {
                Some(u16::from_be_bytes([self.shareable.to_be_bytes()[0], 6])) // AID
            } else if Some(package) == exports.java_lang && token == 0 {
                self.java_lang.map(|p| u16::from_be_bytes([p, 0])) // Object
            } else {
                imported_ids
                    .get(&class)
                    .copied()
                    .or_else(|| context.bindings?.reference(class))
            }
        };
        let translate_descriptor = |ty, local: bool| match ty {
            DescriptorType::Primitive(10..=12) => Some(ty),
            DescriptorType::Primitive(5) if context.scalar_int => Some(ty),
            DescriptorType::Primitive(13) if context.scalar_int => Some(ty),
            DescriptorType::Primitive(1..=4) => Some(ty),
            DescriptorType::Reference { array, class }
                if !array
                    || local
                    || exports
                        .java_lang
                        .is_some_and(|p| class == u16::from_be_bytes([p, 0])) =>
            {
                Some(DescriptorType::Reference {
                    array,
                    class: translate_class(class)?,
                })
            }
            _ => None,
        };
        let translate = |ty, local: bool| match ty {
            MethodType::Short | MethodType::Aid => Some(ty),
            MethodType::TypedArray(class) if local => {
                translate_class(class).map(MethodType::TypedArray)
            }
            MethodType::ObjectArray => Some(ty),
            MethodType::Object => Some(ty),
            MethodType::BooleanArray | MethodType::Buffer | MethodType::ShortArray => Some(ty),
            MethodType::IntArray if context.scalar_int => Some(ty),
            MethodType::Int if context.scalar_int => Some(ty),
            MethodType::Helper(offset) if local => translate_class(offset).map(MethodType::Helper),
            MethodType::Interface(offset) => translate_class(offset).map(MethodType::Interface),
            _ => None,
        };
        for (&token, &offset) in &exports.exported {
            let id = u16::from_be_bytes([package_token, token]);
            let ordinary = exports.ordinary_interfaces.contains(&offset);
            let local = context.declarations_only || ordinary;
            if ordinary {
                self.ordinary_interfaces.insert(id);
                if exports.library_interface_signatures {
                    self.array_components.insert(id, MethodType::Interface(id));
                }
            }
            let remote = exports.remote_interfaces.get(&offset);
            if let Some(name) = remote {
                self.remote_interfaces.insert(id, name.clone());
            }
            let descriptors = exports.descriptors.get(&offset);
            let methods: Option<Vec<Vec<DescriptorType>>> = descriptors.and_then(|entries| {
                entries
                    .iter()
                    .map(|method| {
                        method
                            .iter()
                            .copied()
                            .map(|ty| translate_descriptor(ty, local))
                            .collect()
                    })
                    .collect()
            });
            self.imported.insert(id, (aid.clone(), offset));
            if let (Some(_), Some(descriptors)) = (remote, &methods) {
                self.descriptors.insert(id, descriptors.clone());
            }
            let ancestors = exports.parents[&offset]
                .iter()
                .filter(|parent| {
                    Some(**parent) != exports.remote_marker || self.remote_marker.is_some()
                })
                .map(|parent| imported_ids.get(parent).copied())
                .collect::<Option<Vec<_>>>();
            let methods = if let Some(ancestors) = ancestors {
                self.parents.insert(id, ancestors);
                methods
            } else {
                // Reference-only imports do not require an implementation table.
                // Implementing this interface requires its complete ancestry.
                None
            };
            declarations.push(ImportedInterface { id, methods });
            for (&(_, method), signature) in exports.methods.range((offset, 0)..=(offset, u8::MAX))
            {
                // Even a reference refined by local bytecode (e.g. byte[])
                // cannot establish a declared type at the package boundary.
                // Exclude the interface receiver itself from this check.
                if descriptors.is_none()
                    && signature
                        .arguments
                        .iter()
                        .skip(1)
                        .chain(&signature.result)
                        .any(|ty| !matches!(ty, MethodType::Short | MethodType::Int))
                {
                    continue;
                }
                let Some(arguments) = signature
                    .arguments
                    .iter()
                    .copied()
                    .map(|ty| translate(ty, local))
                    .collect::<Option<Vec<_>>>()
                else {
                    continue;
                };
                let result = match signature.result {
                    Some(ty) => {
                        let Some(ty) = translate(ty, local) else {
                            continue;
                        };
                        Some(ty)
                    }
                    None => None,
                };
                self.methods.insert(
                    (id, method),
                    MethodSignature {
                        invocation: signature.invocation,
                        arguments: arguments.into(),
                        result,
                    },
                );
            }
        }
    }

    pub(super) fn link_parents(&mut self, parents: BTreeMap<u16, Vec<u16>>) -> Result<()> {
        for (&(owner, interface), targets) in &self.implementations {
            for parent in parents.get(&interface).ok_or(Error::Encoding)? {
                let inherited = self
                    .implementations
                    .get(&(owner, *parent))
                    .ok_or(Error::Encoding)?;
                // Interface tokens are local to each interface (JCVM 4.3.7.7).
                // A call to an inherited method must reach the same concrete
                // method through the child and parent on this receiver.
                if !inherited.iter().all(|target| targets.contains(target)) {
                    return Err(Error::Encoding);
                }
            }
        }
        self.parents = parents;
        Ok(())
    }
}

// JCVM §6.13: each class token indexes its Export component entry.
pub(super) fn check_interface_exports(
    exports: Option<&[u8]>,
    mut expected: Vec<(u8, u16)>,
) -> Result<BTreeMap<u8, u16>> {
    expected.sort_unstable();
    let entries = read_interface_exports(exports)?;
    if entries.iter().map(|(&token, &id)| (token, id)).ne(expected) {
        return Err(Error::Encoding);
    }
    Ok(entries)
}

pub(super) fn read_interface_exports(exports: Option<&[u8]>) -> Result<BTreeMap<u8, u16>> {
    let mut entries = BTreeMap::new();
    let Some(mut data) = exports else {
        return Ok(entries);
    };
    let count = bytes(&mut data, 1)?[0];
    if count == 0 {
        return Err(Error::Encoding);
    }
    let mut seen = BTreeSet::new();
    for token in 0..count {
        let offset = word(&mut data)? as u16;
        if bytes(&mut data, 2)? != [0, 0] || !seen.insert(offset) {
            return Err(Error::Encoding);
        }
        entries.insert(token, offset);
    }
    if !data.is_empty() {
        return Err(Error::Encoding);
    }
    Ok(entries)
}
