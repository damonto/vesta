//! Compact CAP libraries with scalar methods and static fields.
use super::descriptors::{link_interface_methods, signature_at, ClassDescriptor};
use super::*;
use crate::jcvm::{LibraryFieldLayout, LibraryMethodBody, ScalarMethod};

pub(super) fn link(
    components: &[Option<&[u8]>; 14],
    header: &PackageHeader<'_>,
    resources: Shared<crate::jcvm::ResourceDirectory>,
    installed: &[LoadPackage],
) -> Result<(Vec<u8>, [u8; 2], PackageCode)> {
    let component = |n: usize| components[n].ok_or(Error::Encoding);
    let [image_size, array_count, array_bytes] = header.static_sizes;
    if array_count != 0 || array_bytes != 0 {
        return Err(Error::Unsupported);
    }
    let image = StaticImage::read(component(8)?, image_size, array_count, array_bytes)?;
    let mut imports = header.imports;
    let mut java_lang = None;
    let mut java_io = None;
    let mut framework = None;
    let mut uicc_access = None;
    let mut external = ImportedPackages::new();
    let mut seen = BTreeSet::new();
    for index in 0..header.import_count {
        let [minor, major] = fixed(&mut imports)?;
        let id = aid(&mut imports)?;
        if !seen.insert(id) || id == header.package {
            return Err(Error::Encoding);
        }
        let package = 0x80 | index;
        match Library::platform_package(id, major, minor)? {
            Some(Library::Framework) => framework = Some(package),
            Some(Library::Io) => java_io = Some(package),
            Some(Library::Lang) => java_lang = Some(package),
            Some(Library::UiccAccess) => uicc_access = Some(package),
            None => {
                external.insert(
                    package,
                    (
                        Shared::from(id),
                        package_exports(installed, id, major, minor)?,
                    ),
                );
            }
            _ => return Err(Error::Unsupported),
        }
    }
    if !imports.is_empty() {
        return Err(Error::Encoding);
    }
    let lang = java_lang.ok_or(Error::Unsupported)?;
    let io_exception_class = java_io.map(|p| u16::from_be_bytes([p, 0]));
    let shareable = framework.map_or(u16::MAX, |p| u16::from_be_bytes([p, 2]));
    let file_view_class = uicc_access.map(|p| u16::from_be_bytes([p, 0]));
    let mut imported = InterfaceTable {
        framework,
        io_exception_class,
        java_lang,
        shareable,
        file_view_class,
        ..Default::default()
    };
    let visible = external
        .iter()
        .flat_map(|(&package, (aid, exports))| {
            exports.exported.iter().map(move |(&token, &offset)| {
                ((aid.clone(), offset), u16::from_be_bytes([package, token]))
            })
        })
        .collect();
    let mut bindings = BTreeMap::new();
    let mut external_classes = Vec::new();
    let mut external_interfaces = Vec::new();
    for (&package, (aid, exports)) in &external {
        let binding = exports.bind_types(package, &imported, |aid| {
            external
                .iter()
                .find(|(_, (id, _))| id.as_ref() == aid)
                .map(|(&slot, _)| slot)
        })?;
        if let Some(image) = &exports.scalar_fields {
            for (&(class, token), &slot) in &exports.field_exports {
                if let Some(field) = crate::jcvm::BoundLibraryField::imported(image, slot, &binding)
                {
                    imported
                        .field_imports
                        .insert((u16::from_be_bytes([package, class]), token), field);
                }
            }
        }
        for (&token, class) in &exports.class_exports {
            let id = u16::from_be_bytes([package, token]);
            external_classes.push(id);
            imported
                .class_imports
                .insert(id, crate::jcvm::LibraryClass::imported(class, &binding));
        }
        imported.import_interfaces(
            package,
            aid.clone(),
            ImportContext {
                scalar_int: header.scalar_int,
                bindings: Some(&binding),
                ..Default::default()
            },
            exports,
            &visible,
            &mut external_interfaces,
        );
        bindings.insert(package, binding);
    }
    let array_component = |hi, lo| {
        let id = u16::from_be_bytes([hi, lo]);
        hi < 0x80
            || (hi == lang && lo <= 11)
            || (Some(hi) == framework && framework_api::LIBRARY_CLASSES.contains(&lo))
            || external_classes.binary_search(&id).is_ok()
            || ImportedInterface::find(&external_interfaces, id).is_some()
    };
    let pool = constant_pool(component(5)?, header.import_count)?;
    let body = component(7)?;
    let handlers = exception_handlers(body, pool)?;
    let component_methods = MethodComponent {
        body,
        handlers: &handlers,
    };
    let mut library_class_array_signatures = false;
    let mut dependencies = crate::jcvm::LibraryDependencies::default();
    let imported_constructor = |package: u8, class: u8, token: u8| {
        external
            .get(&package)
            .and_then(|(_, provider)| provider.class_exports.get(&class))
            .is_some_and(|definition| definition.constructors.contains_key(&token))
    };
    for entry in pool {
        match entry {
            // Method tokens and their complete descriptors are checked below.
            [3 | 6, pkg, _, _] if Some(*pkg) == framework => {}
            [1, pkg, 0, 0] if Some(*pkg) == uicc_access => {}
            [1, pkg, 0, 0] if *pkg == lang || Some(*pkg) == java_io => {}
            [1, hi, lo, 0] if array_component(*hi, *lo) => {
                library_class_array_signatures = true;
            }
            [2, package, class, token] if external.contains_key(package) => {
                let owner = u16::from_be_bytes([*package, *class]);
                let class = imported.class_imports.get(&owner).ok_or(Error::Encoding)?;
                if class.hidden_fields.contains(token)
                    || matches!(
                        class
                            .fields
                            .get(class.inherited_slots + usize::from(*token)),
                        None | Some(FieldType::IntLow)
                    )
                {
                    return Err(Error::Encoding);
                }
            }
            [2 | 3, 0..=0x7f, _, _] => {}
            [3, package, _, _] if external.contains_key(package) => {}
            [4, 0..=0x7f, _, _] | [5, 0, _, _] => {}
            [5, package, class, token] if external.contains_key(package) => {
                let owner = u16::from_be_bytes([*package, *class]);
                let field = imported
                    .field_imports
                    .get(&(owner, *token))
                    .ok_or(Error::Encoding)?;
                if field.ty == FieldType::Int && !header.scalar_int {
                    return Err(Error::Encoding);
                }
                dependencies.fields.insert((owner, *token), field.clone());
            }
            [6, pkg, 0, 0] if *pkg == lang => {}
            [6, pkg, 1..=11, 0] if *pkg == lang => {}
            [6, package, class, token] if imported_constructor(*package, *class, *token) => {
                let owner = u16::from_be_bytes([*package, *class]);
                let definition = &external[package].1.class_exports[class];
                if definition.protected_constructors.contains(token) {
                    dependencies.protected_constructors.insert((owner, *token));
                }
                if !definition.abstract_class {
                    dependencies
                        .allocations
                        .insert(owner, definition.fields.len());
                }
            }
            [6, package, class, token] if external.contains_key(package) => {
                let exports = external[package].1;
                let method = exports
                    .static_exports
                    .get(&(*class, *token))
                    .ok_or(Error::Encoding)?;
                let owner = u16::from_be_bytes([*package, *class]);
                if !method.callable_without_class_binding() {
                    dependencies.bound_static_calls.insert((owner, *token));
                }
                dependencies.methods.insert(
                    (owner, *token),
                    ScalarMethod::imported(method, &bindings[package]),
                );
            }
            [6, 0, _, _] => (),
            _ => return Err(Error::Unsupported),
        }
    }

    let mut class_data = component(6)?;
    let class_size = class_data.len();
    if header.minor >= 2 && word(&mut class_data)? != 0 {
        return Err(Error::Unsupported);
    }
    let mut classes = BTreeMap::new();
    let mut parents = BTreeMap::new();
    let mut interface_ids = Vec::new();
    // Build the exported table in its final allocation. Keep only class
    // and field bindings on the import side during method linking.
    let mut interfaces = alloc::boxed::Box::<InterfaceTable>::default();
    interfaces.framework = framework;
    interfaces.io_exception_class = io_exception_class;
    interfaces.java_lang = java_lang;
    interfaces.shareable = shareable;
    interfaces.imported = core::mem::take(&mut imported.imported);
    interfaces.parents = core::mem::take(&mut imported.parents);
    if framework.is_some() {
        interfaces.parents.insert(shareable, Vec::new());
    }
    while !class_data.is_empty() {
        let offset = u16::try_from(class_size - class_data.len()).map_err(|_| Error::Encoding)?;
        if class_data[0] & 0x80 != 0 {
            if !classes.is_empty() || offset >= 0x8000 {
                return Err(Error::Encoding);
            }
            let (parents, _) = read_interface(
                &mut class_data,
                offset,
                framework,
                InterfaceImports {
                    imported_parents: Some(&interfaces.parents),
                    ..Default::default()
                },
            )?;
            for parent in &parents {
                if !interfaces
                    .parents
                    .get(parent)
                    .ok_or(Error::Encoding)?
                    .iter()
                    .all(|p| parents.contains(p))
                {
                    return Err(Error::Encoding);
                }
            }
            if !parents.contains(&shareable) {
                interfaces.ordinary_interfaces.insert(offset);
            }
            interfaces.parents.insert(offset, parents);
            interface_ids.push(offset);
            continue;
        }
        let fields = bytes(&mut class_data, 10)?;
        let parent = u16::from_be_bytes([fields[1], fields[2]]);
        let native = fields[1] == lang && fields[2] <= 11;
        if fields[0] & !0x0f != 0
            || offset >= 0x8000
            || !(native
                || classes.contains_key(&parent)
                || imported
                    .class_imports
                    .get(&parent)
                    .is_some_and(|c| !c.final_class))
        {
            return Err(Error::Unsupported);
        }
        let class = ClassInfo::read(
            &mut class_data,
            fields,
            offset,
            header.minor,
            0xff,
            InterfaceImports {
                shareables: &external_interfaces,
                library_classes: Some(&imported.class_imports),
                ..Default::default()
            },
            classes.get(&parent),
        )?;
        parents.insert(offset, parent);
        classes.insert(offset, class);
    }

    let mut descriptor = components[11].ok_or(Error::Unsupported)?;
    let declaration_count = classes.len() + interface_ids.len();
    if usize::from(bytes(&mut descriptor, 1)?[0]) != declaration_count {
        return Err(Error::Encoding);
    }
    let mut methods: BTreeMap<usize, (u16, u8, &[u8; 12])> = BTreeMap::new();
    let mut fields = Vec::new();
    let mut field_declarations = BTreeMap::new();
    let mut instance_types = BTreeMap::new();
    let mut exported_classes = BTreeMap::new();
    let mut type_only_exports = BTreeMap::new();
    let mut hidden_layouts = BTreeMap::new();
    let mut public = BTreeMap::new();
    let mut declarations = (0..declaration_count)
        .map(|_| ClassDescriptor::read(&mut descriptor, &interface_ids, None, &classes))
        .collect::<Result<Vec<_>>>()?;
    let type_size = descriptor.len();
    if word(&mut descriptor)? != pool.len() {
        return Err(Error::Encoding);
    }
    let pool_types = bytes(&mut descriptor, pool.len() * 2)?;
    let mut types = Vec::new();
    while !descriptor.is_empty() {
        let offset = type_size - descriptor.len();
        let signature = read_signature(&mut descriptor)?;
        if signature
            .iter()
            .any(|ty| !ty.in_import_range(header.import_count))
        {
            return Err(Error::Encoding);
        }
        types.push((offset, signature));
    }
    let field_imports = Imports {
        framework: framework.unwrap_or(0),
        uicc_access,
        external_classes: &external_classes,
        external_interfaces: &external_interfaces,
        interfaces: &interface_ids,
        java_lang,
        scalar_int: header.scalar_int,
        ..Default::default()
    };
    let mut library_typed_fields = false;
    // A Classref or descriptor may name a public class even when it has no
    // externally callable initializer or virtual method (JCVM 4.3.7.2).
    let referenced_types: BTreeSet<_> = types
        .iter()
        .flat_map(|(_, signature)| signature)
        .filter_map(|ty| match ty {
            DescriptorType::Reference { class, .. } => Some(*class),
            _ => None,
        })
        .chain(
            pool.iter()
                .filter_map(|&[tag, hi, lo, _]| (tag == 1).then_some(u16::from_be_bytes([hi, lo]))),
        )
        .collect();
    // An unused Import entry imposes no runtime requirement. Propagate
    // FileView for class references, signatures and transitive library code.
    interfaces.file_view_class = file_view_class.filter(|id| {
        referenced_types.contains(id)
            || external
                .values()
                .any(|(_, lib)| lib.requires_file_view_binding())
    });
    // Internal superclass offsets precede their subclasses in the Class component.
    declarations.sort_by_key(|d| d.offset);
    let local_tokens: BTreeMap<_, _> = declarations.iter().map(|d| (d.offset, d.token)).collect();
    if referenced_types
        .iter()
        .any(|id| *id < 0x8000 && !local_tokens.contains_key(id))
    {
        return Err(Error::Encoding);
    }
    let mut ancestors_of_public = BTreeSet::new();
    for decl in declarations.iter().filter(|d| d.token != 0xff) {
        ancestors_of_public.extend(core::iter::successors(
            parents.get(&decl.offset).copied(),
            |id| parents.get(id).copied(),
        ));
    }
    let mut virtual_declarations = BTreeMap::new();
    for class in &declarations {
        if let Some(info) = classes.get(&class.offset) {
            for &(token, address) in &info.virtuals {
                virtual_declarations.insert((class.offset, token), address);
            }
        }
    }
    // ClassInfo::read has already merged inherited addresses into each
    // local class's token namespace.
    let virtual_address = |class, token| virtual_declarations.get(&(class, token));
    let mut interface_declarations = BTreeMap::new();
    for class in declarations {
        if interface_ids.binary_search(&class.offset).is_ok() {
            if class.token != 0xff {
                if public
                    .insert(
                        class.token,
                        (class.offset, BTreeMap::new(), BTreeMap::new()),
                    )
                    .is_some()
                {
                    return Err(Error::Encoding);
                }
                interfaces.exported.insert(class.token, class.offset);
            }
            if interface_declarations.insert(class.offset, class).is_some() {
                return Err(Error::Encoding);
            }
            continue;
        }
        // VM 2.2.1.1.6 restricts members of a package-visible superclass
        // when it belongs to the hierarchy of a public class.
        if class.token == 0xff
            && ancestors_of_public.contains(&class.offset)
            && (class.methods.iter().any(|m| m[1] & 5 != 0)
                || class.fields.iter().any(|f| f[1] & 5 != 0))
        {
            return Err(Error::Encoding);
        }
        let info = classes.remove(&class.offset).ok_or(Error::Encoding)?;
        let external_base = imported.class_imports.get(&info.declared_parent);
        let local_parent = local_tokens.get(&info.declared_parent);
        let base = external_base.map(|c| c.as_ref()).or_else(|| {
            local_parent.and_then(|t| exported_classes.get(t).or_else(|| type_only_exports.get(t)))
        });
        let base = hidden_layouts.get(&info.declared_parent).or(base);
        if local_parent.is_some() && base.is_none_or(|c: &crate::jcvm::LibraryClass| c.final_class)
        {
            return Err(Error::Encoding);
        }
        let mut exported_class = crate::jcvm::LibraryClass {
            library_parent: base.map(|_| info.declared_parent),
            inherited_slots: base.map_or(0, |c| c.fields.len()),
            lang_parent: base.map_or(info.declared_parent.to_be_bytes()[1], |c| c.lang_parent),
            interface_slots: info.interfaces.declared.clone(),
            abstract_class: class.flags & 0x80 != 0,
            final_class: class.flags & 0x10 != 0,
            public_slots: info.public_slots,
            cap22_slots: info.cap22_slots,
            equals_slot: info.equals_slot,
            token_map: info.token_map.clone(),
            ..Default::default()
        };
        let mut virtuals = info.virtuals;
        if !class.fields.iter().all(|&[_, flags, _, _, _, hi, lo]| {
            let is_static = flags & 0x08 != 0;
            let supported_access = if is_static {
                matches!(flags & !0x10, 0x08..=0x0a | 0x0c)
            } else {
                matches!(flags, 0x00..=0x02 | 0x04 | 0x10..=0x12 | 0x14)
            };
            let supported_type = matches!((hi, lo), (0x80, 2..=5) | (0..=0x7f, _));
            supported_access && supported_type
        }) {
            return Err(Error::Unsupported);
        }
        // Instance tokens address the declaring class even when the client
        // allocates a subclass. Keep non-exported slots in its physical layout.
        exported_class.fields = instance_field_types(
            class.fields,
            InstanceFieldOwner::Class(class.offset),
            u16::MAX, // A library class denotes an ordinary object, including self references.
            &types,
            field_imports,
        )?;
        if exported_class.fields.len() != usize::from(info.field_count)
            || exported_class.fields.iter().enumerate().any(|(i, ty)| {
                ty.reference() != (info.first_ref..info.first_ref + info.ref_count).contains(&i)
            })
        {
            return Err(Error::Encoding);
        }
        for &ty in &exported_class.fields {
            if ty.reference() {
                if matches!(
                    ty,
                    FieldType::Helper(_) | FieldType::Interface(_) | FieldType::TypedArray(_)
                ) {
                    library_typed_fields = true;
                } else if !matches!(
                    ty,
                    FieldType::Object
                        | FieldType::ObjectArray
                        | FieldType::BooleanArray
                        | FieldType::ByteArray
                        | FieldType::ShortArray
                        | FieldType::IntArray
                ) {
                    return Err(Error::Unsupported);
                }
            }
        }
        for field in class.fields.iter().filter(|f| f[1] & 8 == 0) {
            if field[1] & 5 == 0 {
                exported_class.hidden_fields.insert(field[0]);
            }
            if field[1] & 0x10 != 0 {
                exported_class.final_fields.insert(field[0]);
            }
            if field[1] & 4 != 0 {
                exported_class.protected_fields.insert(field[0]);
            }
            instance_types.insert(
                (class.offset, field[0]),
                exported_class.fields[usize::from(field[0])],
            );
        }
        if let Some(base) = base {
            // A typed slot in the inherited prefix must be representable in this CAP.
            if external_base.is_some() {
                let provider = &external[&info.declared_parent.to_be_bytes()[0]]
                    .1
                    .class_exports[&info.declared_parent.to_be_bytes()[1]];
                for &ty in &provider.fields {
                    if let FieldType::Helper(id)
                    | FieldType::Interface(id)
                    | FieldType::TypedArray(id) = ty
                    {
                        if base
                            .field_refs
                            .as_ref()
                            .and_then(|refs| refs.reference(id))
                            .is_none()
                        {
                            return Err(Error::Unsupported);
                        }
                        library_typed_fields = true;
                    }
                }
            }
            exported_class
                .fields
                .splice(..0, base.fields.iter().copied());
        }
        fields.extend(described_static_fields(
            class.fields,
            &types,
            field_imports,
            u16::MAX, // A library class reference denotes a helper, including its declaring class.
            StaticFieldOwner::Library,
        )?);
        let mut field_offsets = BTreeMap::new();
        for field in class.fields.iter().filter(|field| field[1] & 8 != 0) {
            let offset = u16::from_be_bytes([field[3], field[4]]);
            if field_declarations
                .insert(
                    offset,
                    (
                        class.offset,
                        field[1],
                        u16::from_be_bytes([field[5], field[6]]),
                    ),
                )
                .is_some()
            {
                return Err(Error::Encoding);
            }
            if class.token != 0xff && field[1] & 5 != 0 {
                field_offsets.insert(field[0], usize::from(offset));
                if field[1] & 0x10 != 0 {
                    exported_class.final_static_fields.insert(field[0]);
                }
                if field[1] & 4 != 0 {
                    exported_class.protected_static_fields.insert(field[0]);
                }
            }
        }
        let mut offsets = BTreeMap::new();
        for method in class.methods {
            let offset = usize::from(u16::from_be_bytes([method[2], method[3]]));
            match method[1] {
                0x81 | 0x84 => {
                    if method[1] == 0x84 {
                        exported_class.protected_constructors.insert(method[0]);
                    }
                    exported_class.constructors.insert(method[0], None);
                }
                0x00 | 0x10 if method[0] & 0x80 != 0 => {
                    let index = virtuals
                        .iter()
                        .position(|v| *v == (method[0], offset))
                        .ok_or(Error::Encoding)?;
                    virtuals.swap_remove(index);
                }
                0x01 | 0x11 | 0x04 | 0x14 => {
                    if method[0] & 0x80 != 0 {
                        return Err(Error::Encoding);
                    }
                    let index = virtuals
                        .iter()
                        .position(|v| *v == (method[0], offset))
                        .ok_or(Error::Encoding)?;
                    let equals = Some(method[0]) == info.equals_slot;
                    if equals
                        && (method[1] & 7 != 1
                            || signature_at(&types, &method[4..6])?
                                != [
                                    DescriptorType::Reference {
                                        array: false,
                                        class: u16::from_be_bytes([lang, 0]),
                                    },
                                    DescriptorType::Primitive(2),
                                ])
                    {
                        return Err(Error::Encoding);
                    }
                    let parent_token = info.token_map.parent_token(method[0]);
                    if let Some(address) = local_parent
                        .and_then(|_| virtual_address(info.declared_parent, parent_token?))
                    {
                        let (_, _, parent_method) = methods.get(address).ok_or(Error::Encoding)?;
                        if parent_method[1] & 0x10 != 0
                            || method[1] & 4 != 0 && parent_method[1] & 4 == 0
                            || signature_at(&types, &parent_method[4..6])?
                                != signature_at(&types, &method[4..6])?
                        {
                            return Err(Error::Encoding);
                        }
                    }
                    if let Some(token) = parent_token.filter(|_| external_base.is_some()) {
                        if let Some((_, defining_token, defining, parent_method)) =
                            imported.library_virtual(info.declared_parent, token)
                        {
                            let is_final = defining.virtuals[&defining_token].1;
                            if is_final
                                || method[1] & 4 != 0
                                    && !defining.protected_virtuals.contains(&defining_token)
                                || !parent_method.matches_descriptor(
                                    signature_at(&types, &method[4..6])?,
                                    Some(lang),
                                )
                            {
                                return Err(Error::Encoding);
                            }
                        } else if !equals {
                            return Err(Error::Encoding);
                        }
                    }
                    virtuals.swap_remove(index);
                }
                0x0c | 0x1c if class.token != 0xff => {
                    exported_class.protected_statics.insert(method[0]);
                }
                0x02 | 0x12 | 0x08..=0x0a | 0x18..=0x1a | 0x80 | 0x82 => (),
                _ => return Err(Error::Unsupported),
            }
            if methods
                .insert(offset, (class.offset, class.token, method))
                .is_some()
            {
                return Err(Error::Encoding);
            }
            if class.token != 0xff
                && method[1] & 0x88 != 0
                && method[1] & 5 != 0
                && offsets.insert(method[0], offset).is_some()
            {
                return Err(Error::Encoding);
            }
        }
        if virtuals.iter().any(|&(t, offset)| {
            info.token_map
                .parent_token(t)
                .and_then(|token| virtual_address(info.declared_parent, token))
                != Some(&offset)
        }) {
            return Err(Error::Encoding);
        }
        if class.token != 0xff
            && (!exported_class.constructors.is_empty()
                || !exported_class.protected_fields.is_empty()
                || !exported_class.protected_static_fields.is_empty()
                || !exported_class.final_static_fields.is_empty()
                || !exported_class.protected_statics.is_empty()
                || class.methods.iter().any(|m| m[1] & 0x88 == 0)
                || referenced_types.contains(&class.offset))
        {
            exported_classes.insert(class.token, exported_class);
        } else if class.token == 0xff {
            hidden_layouts.insert(class.offset, exported_class);
        } else {
            type_only_exports.insert(class.token, exported_class);
            // Unused pool entries may name fields even on classes without callable exports.
            interfaces.unlinked_instance_fields.extend(
                class
                    .fields
                    .iter()
                    .filter(|field| field[1] & 0x09 == 1)
                    .map(|field| (class.token, field[0])),
            );
        }
        if class.token != 0xff
            && public
                .insert(class.token, (class.offset, field_offsets, offsets))
                .is_some()
        {
            return Err(Error::Encoding);
        }
    }
    if !classes.is_empty() || interface_declarations.len() != interface_ids.len() {
        return Err(Error::Encoding);
    }
    // A constructor named by a local static-method reference has a callable
    // frame even if its own body only invokes its superclass constructor.
    let mut delegated = BTreeSet::new();
    for &[tag, local, hi, lo] in pool {
        if (tag, local) == (6, 0) {
            let target = usize::from(u16::from_be_bytes([hi, lo]));
            if methods
                .get(&target)
                .is_some_and(|(_, _, m)| m[1] & 0x80 != 0)
            {
                delegated.insert(target);
            }
        }
    }
    let callable_initializer = |owner: u16, offset: usize, method: &[u8; 12]| {
        if delegated.contains(&offset) {
            return true;
        }
        let empty = matches!(
            body.get(offset..offset + 7),
            Some([1, 0x10, 0x18, 0x8c, hi, lo, 0x7a])
                if parents[&owner].to_be_bytes()[0] == lang && method[6..8] == [0, 5]
                    && pool.get(usize::from(u16::from_be_bytes([*hi, *lo]))) == Some(&[6, lang, parents[&owner] as u8, 0])
        );
        matches!(method[1], 0x81 | 0x84) && !empty
    };
    let mut class_tokens: BTreeMap<_, _> = public
        .iter()
        .filter(|(token, _)| {
            exported_classes.contains_key(token) || interfaces.exported.contains_key(token)
        })
        .map(|(&token, &(offset, _, _))| (offset, token))
        .collect();
    // CAP assigns no external token to package-visible classes. Give their
    // layout and ancestry a per-package runtime identity after every public token.
    for (index, &offset) in hidden_layouts.keys().enumerate() {
        let id = u8::try_from(public.len() + index).map_err(|_| Error::Encoding)?;
        class_tokens.insert(offset, id);
    }
    for &offset in &delegated {
        let (owner, token, _) = methods[&offset];
        let class = hidden_layouts
            .get(&owner)
            .or_else(|| exported_classes.get(&token))
            .or_else(|| type_only_exports.get(&token))
            .ok_or(Error::Encoding)?;
        if !class.abstract_class {
            dependencies.allocations.insert(owner, class.fields.len());
        }
    }
    for ty in instance_types.values() {
        if let FieldType::Helper(id) | FieldType::Interface(id) | FieldType::TypedArray(id) = ty {
            if !class_tokens.contains_key(id)
                && external_classes.binary_search(id).is_err()
                && ImportedInterface::find(&external_interfaces, *id).is_none()
            {
                return Err(Error::Unsupported);
            }
        }
    }
    let mut local_types: BTreeMap<_, _> = class_tokens
        .keys()
        .map(|&offset| {
            let ty = if interface_ids.binary_search(&offset).is_ok() {
                MethodType::Interface(offset)
            } else {
                MethodType::Helper(offset)
            };
            (offset, ty)
        })
        .collect();
    local_types.extend(
        external_classes
            .iter()
            .map(|&id| (id, MethodType::Helper(id))),
    );
    local_types.extend(
        external_interfaces
            .iter()
            .map(|i| (i.id, MethodType::Interface(i.id))),
    );
    for token in 1..=11 {
        let class = u16::from_be_bytes([lang, token]);
        local_types.insert(class, field_imports.reference_type(class, u16::MAX)?);
    }
    if let Some(package) = framework {
        for &token in framework_api::LIBRARY_CLASSES {
            let class = u16::from_be_bytes([package, token]);
            local_types.insert(class, field_imports.reference_type(class, u16::MAX)?);
        }
    }
    if let Some(class) = file_view_class {
        local_types.insert(class, MethodType::Interface(class));
    }
    link_interface_methods(
        &mut interfaces,
        &interface_declarations,
        &interface_ids,
        &types,
        |ty| ScalarMethod::method_type(ty, header.scalar_int, lang, Some(&local_types)),
    )?;
    super::library::check_inherited_declarations(
        &interfaces,
        &interface_ids,
        &external_interfaces,
    )?;
    for (&token, class) in &exported_classes {
        let offset = public[&token].0;
        for (iface, slots) in &class.interface_slots {
            let decls = interfaces
                .descriptors
                .get(iface)
                .or_else(|| {
                    ImportedInterface::find(&external_interfaces, *iface)?
                        .methods
                        .as_ref()
                })
                .ok_or(Error::Unsupported)?;
            if slots.len() != decls.len() {
                return Err(Error::Encoding);
            }
            for (&slot, descriptor) in slots.iter().zip(decls) {
                let addr = virtual_address(offset, slot).ok_or(Error::Encoding)?;
                let (_, _, method) = methods.get(addr).ok_or(Error::Encoding)?;
                if !matches!(method[1], 1 | 0x11)
                    || signature_at(&types, &method[4..6])? != descriptor.as_slice()
                {
                    return Err(Error::Encoding);
                }
            }
        }
    }
    let mut signatures = Vec::new();
    for (&offset, (owner, _, method)) in &methods {
        let constructor = callable_initializer(*owner, offset, method);
        if method[1] & 0x80 == 0 || constructor {
            let descriptor = signature_at(&types, &method[4..6])?;
            let mut signature =
                ScalarMethod::signature(descriptor, header.scalar_int, lang, Some(&local_types))?;
            library_class_array_signatures |= signature
                .arguments
                .iter()
                .chain(signature.result.iter())
                .any(|ty| matches!(ty, MethodType::TypedArray(_)));

            if method[1] & 8 == 0 {
                let mut arguments = signature.arguments.to_vec();
                arguments.insert(0, MethodType::Helper(*owner));
                signature.arguments = arguments.into();
                signature.invocation = if constructor {
                    if signature.result.is_some() {
                        return Err(Error::Encoding);
                    }
                    Invocation::HelperConstructor(*owner)
                } else if method[1] & 2 != 0 {
                    Invocation::HelperPrivate(*owner)
                } else {
                    Invocation::HelperVirtual(*owner, method[0])
                };
            }
            signatures.push((offset, signature));
        }
    }
    let mut package_virtuals = BTreeMap::new();
    for (&(class, token), address) in &virtual_declarations {
        if token & 0x80 == 0 {
            continue;
        }
        let class = *class_tokens.get(&class).ok_or(Error::Encoding)?;
        let index = signatures
            .binary_search_by_key(address, |s| s.0)
            .map_err(|_| Error::Encoding)?;
        package_virtuals.insert((class, token), index);
    }
    if !package_virtuals.is_empty() {
        dependencies.local_virtual_methods = Some(Shared::new(package_virtuals));
    }
    for (entry, ty) in pool.iter().zip(pool_types.as_chunks::<2>().0) {
        if entry[0] == 1 {
            let class = u16::from_be_bytes([entry[1], entry[2]]);
            if class < 0x8000 && !class_tokens.contains_key(&class) {
                return Err(Error::Encoding);
            }
            if ty != &[0xff, 0xff] {
                return Err(Error::Encoding);
            }
            continue;
        }
        if Some(entry[1]) == framework {
            let descriptor = signature_at(&types, ty)?;
            match framework_api::matches_method(*entry, java_lang, descriptor) {
                Some(true) => continue,
                Some(false) => return Err(Error::Encoding),
                None => return Err(Error::Unsupported),
            }
        }
        let field_signature;
        let expected = match *entry {
            [2, hi, lo, token] => {
                let owner = u16::from_be_bytes([hi, lo]);
                let ty = if let Some(class) = imported.class_imports.get(&owner) {
                    class.fields.get(class.inherited_slots + usize::from(token))
                } else {
                    instance_types.get(&(owner, token))
                }
                .ok_or(Error::Encoding)?;
                field_signature = [ty.descriptor(field_imports, owner)?];
                &field_signature
            }
            [5, 0, hi, lo] => {
                let &(owner, _, encoded) = field_declarations
                    .get(&u16::from_be_bytes([hi, lo]))
                    .ok_or(Error::Encoding)?;
                field_signature = [instance_field_type(encoded, &types, field_imports, owner)?
                    .descriptor(field_imports, owner)?];
                &field_signature
            }
            [5, package, class, token] => {
                let owner = u16::from_be_bytes([package, class]);
                let field = dependencies
                    .fields
                    .get(&(owner, token))
                    .ok_or(Error::Encoding)?;
                field_signature = [field.ty.descriptor(field_imports, owner)?];
                &field_signature
            }
            [kind @ (3 | 4), hi @ 0..=0x7f, lo, token] => {
                let declaring = u16::from_be_bytes([hi, lo]);
                let target = if kind == 4 {
                    *parents.get(&declaring).ok_or(Error::Encoding)?
                } else {
                    declaring
                };
                let descriptor = signature_at(&types, ty)?;
                let (local_index, mut signature) =
                    if let Some(address) = virtual_address(target, token) {
                        let (_, _, declared) = methods.get(address).ok_or(Error::Encoding)?;
                        if signature_at(&types, &declared[4..6])? != descriptor {
                            return Err(Error::Encoding);
                        }
                        let index = signatures
                            .binary_search_by_key(address, |s| s.0)
                            .map_err(|_| Error::Encoding)?;
                        (Some(index), signatures[index].1.clone())
                    } else {
                        let (_, _, _, method) = imported
                            .library_virtual(target, token)
                            .ok_or(Error::Unsupported)?;
                        if !method.matches_descriptor(descriptor, Some(lang)) {
                            return Err(Error::Encoding);
                        }
                        (None, method.signature.clone())
                    };
                let mut args = signature.arguments.to_vec();
                args[0] = MethodType::Helper(declaring);
                signature.arguments = args.into();
                if kind == 4 {
                    dependencies
                        .supers
                        .insert((declaring, token), (target, local_index, signature));
                } else {
                    signature.invocation = Invocation::HelperVirtual(declaring, token);
                    dependencies.virtuals.insert((declaring, token), signature);
                }
                continue;
            }
            [kind @ (3 | 6), package, class, token]
                if kind == 3 || imported_constructor(package, class, token) =>
            {
                let owner = u16::from_be_bytes([package, class]);
                let exported = imported.class_imports.get(&owner).ok_or(Error::Encoding)?;
                let constructor = kind == 6;
                let method = if constructor {
                    exported.constructors[&token].as_ref()
                } else {
                    Some(&exported.virtuals.get(&token).ok_or(Error::Unsupported)?.0)
                };
                let imported = signature_at(&types, ty)?;
                let matches = method.map_or_else(
                    || imported == [DescriptorType::Primitive(1)],
                    |m| m.matches_descriptor(imported, Some(lang)),
                );
                if !matches {
                    return Err(Error::Encoding);
                }
                let mut signature =
                    ScalarMethod::signature(imported, header.scalar_int, lang, Some(&local_types))?;
                let mut arguments = signature.arguments.to_vec();
                arguments.insert(0, MethodType::Helper(owner));
                signature.arguments = arguments.into();
                if constructor {
                    signature.invocation = Invocation::HelperConstructor(owner);
                    dependencies.constructors.insert((owner, token), signature);
                } else {
                    signature.invocation = Invocation::HelperVirtual(owner, token);
                    dependencies.virtuals.insert((owner, token), signature);
                }
                continue;
            }
            [6, 0, hi, lo] => {
                let offset = usize::from(u16::from_be_bytes([hi, lo]));
                let (_, _, target) = methods.get(&offset).ok_or(Error::Encoding)?;
                if target[1] & 0x88 != 8 && target[1] & 0x8a != 2 && !delegated.contains(&offset) {
                    return Err(Error::Encoding);
                }
                signature_at(&types, &target[4..6])?
            }
            [6, package, class, token] if external.contains_key(&package) => {
                let method = dependencies
                    .methods
                    .get(&(u16::from_be_bytes([package, class]), token))
                    .ok_or(Error::Encoding)?;
                check_dependency_signature(
                    method,
                    signature_at(&types, ty)?,
                    lang,
                    header.scalar_int,
                )?;
                continue;
            }
            _ => &[DescriptorType::Primitive(1)][..],
        };
        if signature_at(&types, ty)? != expected {
            return Err(Error::Encoding);
        }
    }
    fields.sort_unstable_by_key(|f| f.0);
    let initial = image.values(&fields)?;
    let mut field_exports = BTreeMap::new();
    // §6.13 assigns one Export entry per public class or interface.
    let mut export = match components[10] {
        Some([count, entries @ ..]) if *count > 0 && usize::from(*count) == public.len() => entries,
        None if public.is_empty() => &[],
        _ => return Err(Error::Encoding),
    };
    for index in 0..public.len() {
        let token = index as u8;
        let (class, field_offsets, offsets) = public.get(&token).ok_or(Error::Encoding)?;
        if word(&mut export)? != usize::from(*class)
            || usize::from(bytes(&mut export, 1)?[0]) != field_offsets.len()
            || usize::from(bytes(&mut export, 1)?[0]) != offsets.len()
        {
            return Err(Error::Encoding);
        }
        for field in 0..field_offsets.len() {
            let field = field as u8;
            let offset = word(&mut export)?;
            if field_offsets.get(&field) != Some(&offset) {
                return Err(Error::Encoding);
            }
            let slot = fields
                .binary_search_by_key(&offset, |f| f.0)
                .map_err(|_| Error::Encoding)?;
            field_exports.insert((token, field), slot);
        }
        for token in 0..offsets.len() {
            if offsets.get(&(token as u8)) != Some(&word(&mut export)?) {
                return Err(Error::Encoding);
            }
        }
    }
    if !export.is_empty() {
        return Err(Error::Encoding);
    }

    let scalar_fields = (!fields.is_empty())
        .then(|| crate::jcvm::LibraryFields::new(header.package, fields, initial));
    let mut relocations = component(9)?;
    let mut narrow = Locations::read(&mut relocations)?;
    let mut wide = Locations::read(&mut relocations)?;
    if !relocations.is_empty() {
        return Err(Error::Encoding);
    }
    for (index, handler) in handlers.iter().enumerate() {
        if handler[6..8] != [0, 0] {
            wide.consume(1 + 8 * index + 6)?;
        }
    }
    let ancestry = Some({
        let packages = external
            .iter()
            .map(|(&slot, (aid, exports))| (aid.as_ref(), (slot, *exports)))
            .collect();
        let mut ancestry = RuntimeParents::from_packages(&packages, &interfaces);
        ancestry.interfaces.extend(interfaces.parents.clone());
        ancestry.classes.extend(
            parents
                .iter()
                .filter(|(_, p)| **p != u16::from_be_bytes([lang, 0]))
                .map(|(&owner, &parent)| (owner, parent)),
        );
        Shared::new(ancestry)
    });
    let mut constructor_signatures = BTreeSet::new();
    let mut next = 1 + 8 * handlers.len();
    let mut programs = Vec::with_capacity(signatures.len());
    let mut exports = Vec::new();
    for (&offset, &(owner, class, method)) in &methods {
        let length = usize::from(u16::from_be_bytes([method[6], method[7]]));
        let frame_size = if body.get(offset).ok_or(Error::Encoding)? & 0x80 == 0 {
            2
        } else {
            4
        };
        if offset != next {
            return Err(Error::Encoding);
        }
        next = offset + frame_size + length;
        let code = body.get(offset..next).ok_or(Error::Encoding)?;
        let method_handlers = component_methods.described_handlers(offset, next, method)?;
        let descriptor = signature_at(&types, &method[4..6])?;
        if method[1] & 0x80 != 0 && !constructor_signatures.insert((owner, descriptor)) {
            return Err(Error::Encoding);
        }
        if method[1] & 0x80 != 0 && !callable_initializer(owner, offset, method) {
            // The only action of this initializer is the verified native superclass call.
            if !method_handlers.is_empty() {
                return Err(Error::Unsupported);
            }
            let [1, 0x10, 0x18, 0x8c, hi, lo, 0x7a] = code else {
                return Err(Error::Unsupported);
            };
            if parents[&owner].to_be_bytes()[0] != lang
                || descriptor != [DescriptorType::Primitive(1)]
                || pool.get(usize::from(u16::from_be_bytes([*hi, *lo])))
                    != Some(&[6, lang, parents[&owner] as u8, 0])
            {
                return Err(Error::Encoding);
            }
            wide.consume(offset + 4)?;
        } else {
            let entry = programs.len();
            let class_layout = exported_classes
                .get(&class)
                .or_else(|| hidden_layouts.get(&owner));
            let program = ScalarMethod::link_program(
                &signatures[entry].1,
                LibraryMethodBody {
                    code,
                    offset,
                    handlers: method_handlers,
                },
                header.scalar_int,
                pool,
                &signatures,
                LibraryFieldLayout {
                    imported_classes: Some(&imported.class_imports),
                    ancestry: ancestry.clone(),
                    library_dependencies: Some(&dependencies),
                    owner,
                    java_lang: lang,
                    java_io,
                    framework,
                    uicc_access,
                    resources: Some(resources.clone()),
                    external_classes: &external_classes,
                    external_interfaces: &external_interfaces,
                    lang_parent: class_layout.map_or(parents[&owner] as u8, |c| c.lang_parent),
                    library_parent: class_layout.and_then(|c| c.library_parent),
                    inherited_slots: class_layout.map_or(0, |c| c.inherited_slots),
                    statics: scalar_fields.as_ref(),
                    interface_ids: &interface_ids,
                    instance: class_layout.map_or(&[][..], |c| c.fields.as_slice()),
                },
                |relative, width| {
                    if width == 1 {
                        let index = usize::from(*code.get(relative).ok_or(Error::Encoding)?);
                        let Some(&[2, hi, lo, _]) = pool.get(index) else {
                            return Err(Error::Encoding);
                        };
                        if u16::from_be_bytes([hi, lo]) != owner
                            && !imported
                                .class_imports
                                .contains_key(&u16::from_be_bytes([hi, lo]))
                        {
                            return Err(Error::Unsupported);
                        }
                        return narrow.consume(offset + relative);
                    }
                    let Some([opcode, hi, lo, ..]) = code.get(relative.saturating_sub(1)..) else {
                        return Err(Error::Encoding);
                    };
                    if width != 2 {
                        return Err(Error::Encoding);
                    }
                    let index = usize::from(u16::from_be_bytes([*hi, *lo]));
                    // JCVM §7.5.54 puts nargs before the Classref index.
                    if relative >= 2
                        && code[relative - 2] == 0x8e
                        && matches!(pool.get(index), Some([1, pkg, 0, 0]) if Some(*pkg) == uicc_access)
                    {
                        return wide.consume(offset + relative);
                    }
                    // checkcast and instanceof have an atype byte before the pool index.
                    if matches!(opcode, 0 | 14)
                        && matches!(
                            relative.checked_sub(2).and_then(|i| code.get(i)),
                            Some(0x94 | 0x95)
                        )
                    {
                        if let Some(&[1, hi, lo, 0]) = pool.get(index) {
                            if array_component(hi, lo) {
                                return wide.consume(offset + relative);
                            }
                        }
                    }
                    let (owner_class, flags) = match (opcode, pool.get(index)) {
                        (0x8d, Some([6, pkg, _, _])) | (0x8b, Some([3, pkg, _, _]))
                            if Some(*pkg) == framework =>
                        {
                            return wide.consume(offset + relative)
                        }
                        (0x91, Some([1, hi, lo, 0]))
                            if library_class_array_signatures && array_component(*hi, *lo) =>
                        {
                            return wide.consume(offset + relative);
                        }
                        (0x8f | 0x91, Some([1, pkg, 0, 0])) | (0x8c, Some([6, pkg, 0, 0]))
                            if *pkg == lang =>
                        {
                            return wide.consume(offset + relative);
                        }
                        (0x8c, Some([6, pkg, parent, 0]))
                            if *pkg == lang && method[1] & 0x80 != 0 =>
                        {
                            if parents[&owner] != u16::from_be_bytes([lang, *parent]) {
                                return Err(Error::Encoding);
                            }
                            return wide.consume(offset + relative);
                        }
                        (0xa9..=0xac | 0xb1..=0xb4, Some([2, hi, lo, _]))
                            if u16::from_be_bytes([*hi, *lo]) == owner
                                || imported
                                    .class_imports
                                    .contains_key(&u16::from_be_bytes([*hi, *lo])) =>
                        {
                            return wide.consume(offset + relative);
                        }
                        (0x8c, Some([6, 0, hi, lo])) => {
                            let target = usize::from(u16::from_be_bytes([*hi, *lo]));
                            let &(class, _, member) =
                                methods.get(&target).ok_or(Error::Encoding)?;
                            if !delegated.contains(&target) && member[1] & 0x8a != 2 {
                                return Err(Error::Encoding);
                            }
                            (class, member[1])
                        }
                        (0x8f, Some([1, package, class, 0]))
                            if dependencies
                                .allocations
                                .contains_key(&u16::from_be_bytes([*package, *class])) =>
                        {
                            return wide.consume(offset + relative);
                        }
                        (0x8c, Some([4, hi, lo, token])) => {
                            if u16::from_be_bytes([*hi, *lo]) != owner
                                || method[1] & 8 != 0
                                || !dependencies.supers.contains_key(&(owner, *token))
                            {
                                return Err(Error::Encoding);
                            }
                            return wide.consume(offset + relative);
                        }
                        (0x8c, Some([6, package, class, token]))
                            if dependencies.constructors.contains_key(&(
                                u16::from_be_bytes([*package, *class]),
                                *token,
                            )) =>
                        {
                            return wide.consume(offset + relative);
                        }
                        (0x8b, Some([3, package, class, token]))
                            if dependencies.virtuals.contains_key(&(
                                u16::from_be_bytes([*package, *class]),
                                *token,
                            )) =>
                        {
                            return wide.consume(offset + relative);
                        }
                        (0x8d, Some([6, package, class, token]))
                            if dependencies.methods.contains_key(&(
                                u16::from_be_bytes([*package, *class]),
                                *token,
                            )) =>
                        {
                            return wide.consume(offset + relative);
                        }
                        (0x8d, Some([6, 0, hi, lo])) => {
                            let address = usize::from(u16::from_be_bytes([*hi, *lo]));
                            let (class, _, method) =
                                methods.get(&address).ok_or(Error::Encoding)?;
                            (*class, method[1])
                        }
                        (0x7b..=0x82, Some([5, package, class, token]))
                            if dependencies.fields.contains_key(&(
                                u16::from_be_bytes([*package, *class]),
                                *token,
                            )) =>
                        {
                            return wide.consume(offset + relative);
                        }
                        (0x7b..=0x82, Some([5, 0, hi, lo])) => {
                            let address = u16::from_be_bytes([*hi, *lo]);
                            let &(class, flags, _) =
                                field_declarations.get(&address).ok_or(Error::Encoding)?;
                            if *opcode >= 0x7f && flags & 0x10 != 0 && class != owner {
                                return Err(Error::Encoding);
                            }
                            (class, flags)
                        }
                        _ => return Err(Error::Unsupported),
                    };
                    if flags & 2 != 0 && owner_class != owner {
                        return Err(Error::Encoding);
                    }
                    wide.consume(offset + relative)
                },
            )?;
            programs.push(program);
            if method[1] & 5 != 0 && (class != 0xff || method[1] & 0x88 == 0) {
                exports.push((owner, (class, method[0]), entry, descriptor, method[1]));
            }
        }
    }
    if next != body.len() || !narrow.deltas.is_empty() || !wide.deltas.is_empty() {
        return Err(Error::Encoding);
    }
    Program::link_peer_calls(&mut programs, &interfaces, None)?;
    let programs: Shared<[_]> = programs.into();
    interfaces.library_resources = Some(resources);
    interfaces.field_exports = field_exports;
    interfaces.library_class_tokens = Shared::new(class_tokens);
    interfaces.library_type_imports = external
        .iter()
        // Bound scalar fields need no class token in the eventual applet.
        // Superclasses and constructor or virtual targets need runtime type bindings.
        .filter(|&(&package, _)| {
            dependencies.fields.is_empty()
                || exported_classes.values().any(|class| {
                    class
                        .interface_slots
                        .keys()
                        .any(|id| id.to_be_bytes()[0] == package)
                })
                || parents.values().any(|p| p.to_be_bytes()[0] == package)
                || dependencies
                    .virtuals
                    .keys()
                    .chain(dependencies.constructors.keys())
                    .chain(dependencies.bound_static_calls.iter())
                    .any(|(owner, _)| owner.to_be_bytes()[0] == package)
                || referenced_types
                    .range(
                        u16::from_be_bytes([package, 0])..=u16::from_be_bytes([package, u8::MAX]),
                    )
                    .next()
                    .is_some()
        })
        .map(|(&token, (id, _))| (token, id.clone()))
        .collect();
    interfaces.library_array_covariance = true;
    interfaces.constructed_dependencies = dependencies
        .constructors
        .keys()
        .map(|&(class, _)| class)
        .collect();
    interfaces.virtual_dependencies = dependencies
        .virtuals
        .keys()
        .filter(|(owner, _)| *owner >= 0x8000)
        .copied()
        .collect();
    interfaces.static_dependencies = external.values().map(|(id, _)| id.clone()).collect();
    interfaces.library_class_array_signatures = library_class_array_signatures;
    interfaces.library_interface_signatures = !interface_ids.is_empty();
    interfaces.scalar_fields = scalar_fields;
    interfaces.bound_static_calls = dependencies.bound_static_calls;
    {
        // The caller may receive the array through Object[] without naming its
        // allocated component anywhere in its own CAP.
        let operands = pool
            .iter()
            .filter_map(|&[tag, hi, lo, _]| (tag == 1).then_some(u16::from_be_bytes([hi, lo])));
        let descriptors = types
            .iter()
            .flat_map(|(_, signature)| signature)
            .filter_map(|ty| match *ty {
                DescriptorType::Reference { array: true, class } => Some(class),
                _ => None,
            });
        for class in operands.chain(descriptors) {
            let [package, token] = class.to_be_bytes();
            if package == lang && (1..=11).contains(&token)
                || Some(package) == framework && framework_api::LIBRARY_CLASSES.contains(&token)
            {
                interfaces
                    .array_components
                    .insert(class, field_imports.reference_type(class, 0)?);
            }
        }
    }
    let class_refs = Some({
        Shared::new(crate::jcvm::LibraryClassRefs {
            tokens: interfaces.library_class_tokens.clone(),
            ..Default::default()
        })
    });
    for (owner, token, entry, descriptor, flags) in exports {
        let method = Shared::new(ScalarMethod {
            class_refs: class_refs.clone(),
            descriptor: descriptor.to_vec(),
            signature: signatures[entry].1.clone(),
            programs: programs.clone(),
            entry,
        });
        if flags & 0x80 != 0 {
            exported_classes
                .get_mut(&token.0)
                .ok_or(Error::Encoding)?
                .constructors
                .insert(token.1, Some(method));
        } else if flags & 8 != 0 {
            interfaces.static_exports.insert(token, method);
        } else {
            let class = hidden_layouts
                .get_mut(&owner)
                .or_else(|| exported_classes.get_mut(&token.0))
                .ok_or(Error::Encoding)?;
            if flags & 4 != 0 {
                class.protected_virtuals.insert(token.1);
            }
            if class
                .virtuals
                .insert(token.1, (method, flags & 0x10 != 0))
                .is_some()
            {
                return Err(Error::Encoding);
            }
        }
    }
    let bind_fields = |(token, mut class): (_, crate::jcvm::LibraryClass)| {
        if library_typed_fields {
            class.field_refs = class_refs.clone();
        }
        (token, Shared::new(class))
    };
    interfaces.hidden_classes = hidden_layouts
        .into_iter()
        .map(|(offset, class)| (interfaces.library_class_tokens[&offset], class))
        .map(bind_fields)
        .collect();
    interfaces.class_exports = exported_classes.into_iter().map(bind_fields).collect();
    interfaces.type_only_exports = type_only_exports.into_iter().map(bind_fields).collect();
    Ok((
        header.package.into(),
        header.version,
        PackageCode::Library(interfaces),
    ))
}

// External class references are relative to each CAP's Import component.
fn check_dependency_signature(
    method: &ScalarMethod,
    consumer: &[DescriptorType],
    consumer_lang: u8,
    scalar_int: bool,
) -> Result<()> {
    if !method.matches_descriptor(consumer, Some(consumer_lang)) {
        return Err(Error::Encoding);
    }
    if !scalar_int
        && consumer
            .iter()
            .any(|ty| matches!(ty, DescriptorType::Primitive(5 | 13)))
    {
        return Err(Error::Unsupported);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::required;

    fn components(mut profile: &[u8]) -> Components<'_> {
        let mut application = required(&mut profile, 0xa8).unwrap();
        required(&mut application, 0xa0).unwrap();
        let mut load = required(&mut application, 0xa1).unwrap();
        required(&mut load, 0x4f).unwrap();
        parse_components(required(&mut load, 0xc4).unwrap()).unwrap()
    }

    #[test]
    fn unused_uicc_access_import_does_not_bind_the_library_client() {
        let mut caps = components(include_bytes!(
            "../../../vesta-testkit/fixtures/javacard/scalar-library.der"
        ));
        let mut imports = caps.standard[4].unwrap().to_vec();
        imports[0] += 1;
        imports.extend([
            2, 1, 16, 0xa0, 0, 0, 0, 9, 0, 5, 255, 255, 255, 255, 0x89, 0x11, 0, 0, 0,
        ]);
        let mut directory = caps.standard[2].unwrap().to_vec();
        directory[6..8].copy_from_slice(&(imports.len() as u16).to_be_bytes());
        directory[28] = imports[0];
        caps.standard[2] = Some(&directory);
        caps.standard[4] = Some(&imports);
        let (_, _, library) = super::super::library::link(&caps, &[]).unwrap();
        let client = InterfaceTable {
            java_lang: Some(0x80),
            ..Default::default()
        };
        library
            .exports()
            .bind_types(0x81, &client, |_| None)
            .unwrap();
    }

    #[test]
    fn executable_library_orders_interfaces_before_classes() {
        for interface_first in [true, false] {
            let mut caps = components(include_bytes!(
                "../../../vesta-testkit/fixtures/javacard/scalar-library.der"
            ));
            let mut classes = caps.standard[6].unwrap().to_vec();
            let interface_offset = if interface_first { 0 } else { classes.len() };
            classes.insert(interface_offset, 0x80); // Package-visible marker.
            let mut descriptor = caps.standard[11].unwrap().to_vec();
            descriptor[0] += 1;
            descriptor[4] = u8::from(interface_first);
            descriptor.splice(1..1, [0xff, 0xc0, 0, interface_offset as u8, 0, 0, 0, 0, 0]);
            let mut exports = caps.standard[10].unwrap().to_vec();
            exports[2] = u8::from(interface_first);
            let mut directory = caps.standard[2].unwrap().to_vec();
            directory[10..12].copy_from_slice(&(classes.len() as u16).to_be_bytes());
            directory[20..22].copy_from_slice(&(descriptor.len() as u16).to_be_bytes());
            caps.standard[2] = Some(&directory);
            caps.standard[6] = Some(&classes);
            caps.standard[10] = Some(&exports);
            caps.standard[11] = Some(&descriptor);
            let linked = super::super::library::link(&caps, &[]);
            if interface_first {
                linked.unwrap();
            } else {
                assert_eq!(linked.err(), Some(Error::Encoding));
            }
        }
    }

    #[test]
    fn dependency_object_descriptor_uses_each_import_table_and_preserves_array_rank() {
        let object = |array, class| DescriptorType::Reference { array, class };
        let exported = [object(true, 0x8200), object(false, 0x8200)];
        let imported = [object(true, 0x8000), object(false, 0x8000)];
        let method = ScalarMethod {
            descriptor: exported.to_vec(),
            class_refs: Some(Shared::new(crate::jcvm::LibraryClassRefs {
                imports: [(0x82, 0x80)].into(),
                ..Default::default()
            })),
            signature: ScalarMethod::signature(&exported, false, 0x82, None).unwrap(),
            programs: Default::default(),
            entry: 0,
        };
        let check = |consumer: &[DescriptorType]| {
            check_dependency_signature(&method, consumer, 0x80, false)
        };
        assert_eq!(check(&imported), Ok(()));
        assert_eq!(check(&exported), Err(Error::Encoding));
        assert_eq!(check(&[imported[1], imported[0]]), Err(Error::Encoding));
        assert_eq!(check(&[imported[0]]), Err(Error::Encoding));
    }

    #[test]
    fn framework_refs_check_the_invocation_kind_and_declared_signature() {
        let fixture = include_bytes!("../../tests/fixtures/framework-library/library.der");
        let original = [6, 0x81, 16, 4]; // Util.getShort(byte[], short)
        for (replacement, expected) in [
            ([3, 0x81, 16, 4], Error::Unsupported),
            ([6, 0x81, 16, 6], Error::Encoding), // setShort takes one more short.
        ] {
            let mut caps = components(fixture);
            let mut pool = caps.standard[5].unwrap().to_vec();
            let (entries, _) = pool[2..].as_chunks_mut::<4>();
            let entry = entries.iter_mut().find(|e| **e == original).unwrap();
            *entry = replacement;
            caps.standard[5] = Some(&pool);
            assert_eq!(
                super::super::library::link(&caps, &[]).err(),
                Some(expected)
            );
        }
    }

    #[test]
    fn library_handlers_match_the_descriptor_and_relocation_tables() {
        let original = include_bytes!(
            "../../../vesta-testkit/fixtures/javacard/library-exception-handlers/base.der"
        );
        // The two exported methods have one and two handlers respectively.
        // Mutate the second method's first handler index, a typed catch's
        // relocation, and a protected range that would enter the next frame.
        for (tag, position, before, after) in [(11, 45, 1, 0), (9, 4, 7, 8), (7, 4, 4, 12)] {
            let mut caps = components(original);
            let mut bytes = caps.standard[tag].unwrap().to_vec();
            assert_eq!(bytes[position], before);
            bytes[position] = after;
            caps.standard[tag] = Some(&bytes);
            assert!(matches!(
                super::super::library::link(&caps, &[]),
                Err(Error::Encoding)
            ));
        }
    }

    #[test]
    fn library_public_virtuals_use_the_public_token_namespace() {
        let mut caps = components(include_bytes!(
            "../../../vesta-testkit/fixtures/javacard/protected-methods/base.der"
        ));
        let link = |caps: &Components<'_>| super::super::library::link(caps, &[]);
        link(&caps).unwrap();
        let mut class = caps.standard[6].unwrap().to_vec();
        let mut descriptor = caps.standard[11].unwrap().to_vec();
        // Keep both method bodies in place but put their offsets in the
        // package-visible table, leaving their access flags protected/public.
        assert_eq!(class[6..10], [1, 2, 0, 0]);
        class[7] = 0;
        class[9] = 2;
        assert_eq!([descriptor[22], descriptor[34]], [1, 2]);
        descriptor[22] = 0x80;
        descriptor[34] = 0x81;
        caps.standard[6] = Some(&class);
        caps.standard[11] = Some(&descriptor);
        assert!(matches!(link(&caps), Err(Error::Encoding)));
    }

    #[test]
    fn protected_initializer_keeps_its_own_export_token_and_method_body() {
        let mut caps = components(include_bytes!(
            "../../../vesta-testkit/fixtures/javacard/library-constructors/base.der"
        ));
        let mut descriptor = caps.standard[11].unwrap().to_vec();
        // Record() and Record(short, int) have distinct exported method tokens.
        assert_eq!(descriptor[29..31], [1, 0x81]);
        descriptor[30] = 0x84;
        caps.standard[11] = Some(&descriptor);
        let (_, _, code) = super::super::library::link(&caps, &[]).unwrap();
        let class = &code.exports().class_exports[&0];
        assert!(class.constructors[&0].is_some());
        assert!(class.constructors[&1].is_some());
        assert_eq!(class.protected_constructors, [1].into());
        assert!(code.exports().static_exports.is_empty());
    }

    #[test]
    fn earlier_linker_classifies_imported_constructors_as_static_method_references() {
        let mut item = include_bytes!(
            "../../../vesta-testkit/fixtures/javacard/library-construction-dependency/hidden/item.der"
        )
        .as_slice();
        let mut pe = required(&mut item, 0xa8).unwrap();
        required(&mut pe, 0xa0).unwrap();
        let mut installed = Vec::new();
        crate::application::install(
            pe,
            true,
            crate::ApduTransport::T0.into(),
            core::iter::empty(),
            &mut installed,
            &mut Vec::new(),
            None,
        )
        .unwrap();
        let factory = components(include_bytes!(
            "../../../vesta-testkit/fixtures/javacard/library-construction-dependency/hidden/factory.der"
        ));
        super::super::library::link(&factory, &installed).unwrap();
    }

    #[test]
    fn exported_constructors_cannot_reuse_a_parameter_signature() {
        let mut caps = components(include_bytes!(
            "../../../vesta-testkit/fixtures/javacard/library-constructors/base.der"
        ));
        let link = |caps: &Components<'_>| super::super::library::link(caps, &[]);
        link(&caps).unwrap();
        let mut descriptor = caps.standard[11].unwrap().to_vec();
        let mut methods = caps.standard[7].unwrap().to_vec();
        // Use the (short,int) signature for both constructors. Both method
        // bodies type-check independently; the first ignores its parameters.
        assert_eq!(&descriptor[17..23], &[0, 0x81, 0, 1, 0, 8]);
        assert_eq!(&descriptor[29..35], &[1, 0x81, 0, 12, 0, 10]);
        descriptor.copy_within(33..35, 21);
        methods[2] = 0x40;
        caps.standard[11] = Some(&descriptor);
        caps.standard[7] = Some(&methods);
        assert!(matches!(link(&caps), Err(Error::Encoding)));
    }

    #[test]
    fn public_component_class_does_not_export_its_private_initializer() {
        let caps = components(include_bytes!(
            "../../../vesta-testkit/fixtures/javacard/library-private-constructor/tokens.der"
        ));
        let (_, _, code) = super::super::library::link(&caps, &[]).unwrap();
        let exports = code.exports();
        assert!(exports.class_exports[&0].constructors.is_empty());
        assert!(exports.static_exports.contains_key(&(0, 0)));
    }

    #[test]
    fn public_class_exports_its_initializer_and_virtual_method_separately() {
        let components = components(include_bytes!(
            "../../../vesta-testkit/fixtures/javacard/inheritance/base.der"
        ));
        let (_, _, code) = super::super::library::link(&components, &[]).unwrap();
        let exports = code.exports();
        let class = &exports.class_exports[&0];
        assert!(class.constructors.contains_key(&0));
        assert!(!class.final_class && !class.abstract_class);
        assert_eq!(class.public_slots, 2);
        let (method, is_final) = &class.virtuals[&1];
        assert!(!*is_final);
        assert!(method.descriptor == [DescriptorType::Primitive(4), DescriptorType::Primitive(4)]);
        assert!(exports.static_exports.is_empty());
    }

    #[test]
    fn package_constructor_links_without_static_fields() {
        let mut components = components(include_bytes!(
            "../../../vesta-testkit/fixtures/javacard/scalar-library.der"
        ));
        let mut descriptor = components.standard[11].unwrap().to_vec();
        // The sole class declares a non-exported no-argument constructor at offset 1.
        assert_eq!(descriptor[10..14], [0xff, 0x82, 0, 1]);
        descriptor[11] = 0x80;
        components.standard[11] = Some(&descriptor);
        let link = || super::super::library::link(&components, &[]);
        let (_, _, code) = link().unwrap();
        assert!(code.exports().scalar_fields.is_none());
    }

    #[test]
    fn protected_static_fields_share_public_field_tokens_but_retain_visibility() {
        let mut caps = components(include_bytes!(
            "../../../vesta-testkit/fixtures/javacard/scalar-field-library.der"
        ));
        let mut descriptor = caps.standard[11].unwrap().to_vec();
        // Class 0 has only a private initializer. Fields 0 (short) and 1 (int)
        // have separate storage slots and share the same static token space.
        assert_eq!(&descriptor[17..19], &[1, 0x09]);
        descriptor[18] = 0x0c;
        caps.standard[11] = Some(&descriptor);
        let link = || super::super::library::link(&caps, &[]);
        let (_, _, code) = link().unwrap();
        let exports = code.exports();
        assert_eq!(exports.field_exports, [((0, 0), 0), ((0, 1), 1)].into());
        assert_eq!(
            exports.class_exports[&0].protected_static_fields,
            [1].into()
        );
    }

    #[test]
    fn protected_static_field_in_hidden_class_has_storage_but_no_export() {
        let caps = components(include_bytes!(
            "../../../vesta-testkit/fixtures/javacard/library-protected-static-fields/local-owner/base.der"
        ));
        let (_, _, code) = super::super::library::link(&caps, &[]).unwrap();
        let exports = code.exports();
        assert!(exports.scalar_fields.is_some());
        assert!(exports.field_exports.is_empty());
        assert!(exports.class_exports.is_empty());
    }

    #[test]
    fn exported_scalar_fields_match_the_descriptor_and_image() {
        let components = components(include_bytes!(
            "../../../vesta-testkit/fixtures/javacard/scalar-field-library.der"
        ));
        let link = |c: &Components<'_>| super::super::library::link(c, &[]);
        let (_, _, code) = link(&components).unwrap();
        assert_eq!(
            code.exports().field_exports,
            BTreeMap::from([((0, 0), 0), ((0, 1), 1)])
        );

        // Both public fields must use the offsets assigned to their tokens.
        let mut export = components.standard[10].unwrap().to_vec();
        export[5..9].copy_from_slice(&[0, 2, 0, 0]);
        let mut modified = components.clone();
        modified.standard[10] = Some(&export);
        assert!(matches!(link(&modified), Err(Error::Encoding)));

        let mut modified = components.clone();
        // Even matching export and descriptor offsets cannot overlap storage.
        let mut descriptor = components.standard[11].unwrap().to_vec();
        descriptor[21] = 1;
        export[5..9].copy_from_slice(&[0, 0, 0, 1]);
        modified.standard[10] = Some(&export);
        modified.standard[11] = Some(&descriptor);
        assert!(matches!(link(&modified), Err(Error::Encoding)));
    }
}
