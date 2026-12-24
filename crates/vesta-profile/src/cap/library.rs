//! Compact CAP libraries containing interface declarations (JCVM §6).
use super::descriptors::{link_interface_methods, ClassDescriptor};
use super::*;
use crate::jcvm::rmi::InterfaceName;

pub(super) fn link(
    parsed: &Components<'_>,
    installed: &[LoadPackage],
) -> Result<(Vec<u8>, [u8; 2], PackageCode)> {
    let header = PackageHeader::read(parsed, &[])?;
    let components = &parsed.standard;
    let resources = Shared::new(
        components[13]
            .map(static_resources)
            .transpose()?
            .unwrap_or_default(),
    );
    let component = |n: usize| components[n].ok_or(Error::Encoding);
    if component(7)? != [0] || header.static_sizes[0] != 0 {
        return super::scalar_library::link(components, &header, resources, installed);
    }
    // Only declaration-only libraries have no heap image, executable methods,
    // constants, or relocation sites.
    if header.static_sizes != [0; 3]
        || component(5)? != [0; 2]
        || component(7)? != [0]
        || component(8)? != [0; 10]
        || component(9)? != [0; 4]
    {
        return Err(Error::Unsupported);
    }
    let mut imports = header.imports;
    let mut framework = None;
    let mut java_lang = None;
    let mut usim_access = None;
    let mut rmi = None;
    let mut external = ImportedPackages::new();
    let mut seen = BTreeSet::new();
    for token in 0..header.import_count {
        let version = bytes(&mut imports, 2)?;
        let id = aid(&mut imports)?;
        if !seen.insert(id) || id == header.package {
            return Err(Error::Encoding);
        }
        match Library::platform_package(id, version[1], version[0])? {
            Some(Library::Lang) => java_lang = Some(0x80 | token),
            Some(Library::UsimAccess) => usim_access = Some(0x80 | token),
            Some(Library::Framework) => framework = Some(0x80 | token),
            Some(Library::Rmi) => rmi = Some(0x80 | token),
            None => {
                let exports = package_exports(installed, id, version[1], version[0])?;
                external.insert(token | 0x80, (Shared::from(id), exports));
            }
            Some(_) => return Err(Error::Unsupported),
        }
    }
    if !imports.is_empty() {
        return Err(Error::Encoding);
    }
    // Class tokens are 0..=254. FFFF cannot name an interface.
    let shareable = framework.map_or(u16::MAX, |p| u16::from_be_bytes([p, 2]));
    let mut table = InterfaceTable {
        library_resources: Some(resources),
        framework,
        shareable,
        java_lang,
        remote_marker: rmi.map(|p| u16::from_be_bytes([p, 0])),
        ..Default::default()
    };
    let (mut imported_interfaces, _) = table.import_packages(
        external,
        ImportContext {
            scalar_int: header.scalar_int,
            declarations_only: true,
            ..Default::default()
        },
    )?;
    table.import_usim_access(usim_access, &mut imported_interfaces);
    let imported_parents = core::mem::take(&mut table.parents);
    let extensions = InterfaceImports {
        usim_access,
        imported_parents: Some(&imported_parents),
        rmi,
        ..Default::default()
    };
    let mut classes = component(6)?;
    let size = classes.len();
    let signatures = if header.minor >= 2 {
        remote::read_signatures(&mut classes)?
    } else {
        BTreeMap::new()
    };
    let mut ids = Vec::new();
    if framework.is_some() {
        table.parents.insert(shareable, Vec::new());
    }
    if let Some(marker) = table.remote_marker {
        table.parents.insert(marker, Vec::new());
    }
    while let Some(flags) = classes.first() {
        if ids.len() == usize::from(u8::MAX) {
            return Err(Error::Encoding);
        }
        if flags & 0x80 == 0 {
            return Err(Error::Unsupported);
        }
        let offset = u16::try_from(size - classes.len()).map_err(|_| Error::Encoding)?;
        if offset >= 0x8000 {
            return Err(Error::Encoding);
        }
        let (parents, name) = read_interface(&mut classes, offset, framework, extensions)?;
        if !parents.contains(&shareable) {
            table.ordinary_interfaces.insert(offset);
        }
        if let Some(name) = name {
            if header.minor < 2 || header.name.is_empty() {
                return Err(Error::Encoding);
            }
            table.remote_interfaces.insert(
                offset,
                InterfaceName {
                    package: header.name.into(),
                    name: name.into(),
                },
            );
        }
        table.parents.insert(offset, parents);
        ids.push(offset);
    }
    // JCVM §6.9 permits a signature pool when this package defines a
    // remote interface, including packages containing only declarations.
    if !signatures.is_empty()
        && (!ids
            .iter()
            .any(|id| table.remote_interfaces.contains_key(id))
            || signatures
                .values()
                .flatten()
                .any(|ty| !ty.in_import_range(header.import_count)))
    {
        return Err(Error::Encoding);
    }
    table.parents.extend(imported_parents);
    for parents in table.parents.values() {
        for parent in parents {
            if !table
                .parents
                .get(parent)
                .ok_or(Error::Encoding)?
                .iter()
                .all(|id| parents.contains(id))
            {
                return Err(Error::Encoding);
            }
        }
    }
    let finish = |table| {
        Ok((
            header.package.to_vec(),
            header.version,
            PackageCode::Library(alloc::boxed::Box::new(table)),
        ))
    };
    let Some(mut desc) = components[11] else {
        link_stripped_markers(component(2)?, components[10], &ids, &mut table)?;
        check_inherited_declarations(&table, &ids, &imported_interfaces)?;
        return finish(table);
    };
    if ids.is_empty() || usize::from(bytes(&mut desc, 1)?[0]) != ids.len() {
        return Err(Error::Encoding);
    }
    let mut declarations = BTreeMap::new();
    let mut exported = Vec::new();
    for _ in &ids {
        let class = ClassDescriptor::read(&mut desc, &ids, None, &BTreeMap::new())?;
        if class.token != 0xff {
            exported.push((class.token, class.offset));
        }
        if declarations.insert(class.offset, class).is_some() {
            return Err(Error::Encoding);
        }
    }
    table.exported = check_interface_exports(components[10], exported)?;
    let type_size = desc.len();
    if word(&mut desc)? != 0 {
        return Err(Error::Encoding);
    }
    let mut types = Vec::new();
    let remote_marker = table.remote_marker;
    let method_type = |ty: &DescriptorType| {
        use DescriptorType::{Primitive, Reference};
        Ok(match *ty {
            Primitive(2..=4) => MethodType::Short,
            Primitive(5) if header.scalar_int => MethodType::Int,
            Primitive(10) => MethodType::BooleanArray,
            Primitive(11) => MethodType::Buffer,
            Primitive(12) => MethodType::ShortArray,
            Primitive(13) if header.scalar_int => MethodType::IntArray,
            Reference { array, class }
                if ids.binary_search(&class).is_ok()
                    || ImportedInterface::find(&imported_interfaces, class).is_some()
                    || (framework.is_some() && class == shareable)
                    || Some(class) == remote_marker =>
            {
                if array {
                    MethodType::TypedArray(class)
                } else {
                    MethodType::Interface(class)
                }
            }
            Reference { array, class }
                if framework.is_some_and(|p| class == u16::from_be_bytes([p, 6])) =>
            {
                if array {
                    MethodType::TypedArray(class)
                } else {
                    MethodType::Aid
                }
            }
            Reference { array, class }
                if java_lang.is_some_and(|p| class == u16::from_be_bytes([p, 0])) =>
            {
                if array {
                    MethodType::ObjectArray
                } else {
                    MethodType::Object
                }
            }
            _ => return Err(Error::Unsupported),
        })
    };
    while !desc.is_empty() {
        let offset = type_size - desc.len();
        let signature = read_signature(&mut desc)?;
        for ty in signature
            .iter()
            .filter(|ty| **ty != DescriptorType::Primitive(1))
        {
            method_type(ty)?;
        }
        types.push((offset, signature));
    }
    link_interface_methods(&mut table, &declarations, &ids, &types, method_type)?;
    check_inherited_declarations(&table, &ids, &imported_interfaces)?;
    finish(table)
}

fn link_stripped_markers(
    mut directory: &[u8],
    exports: Option<&[u8]>,
    ids: &[u16],
    table: &mut InterfaceTable,
) -> Result<()> {
    // For an empty constant pool, the minimum Descriptor consists of a
    // u1 class_count, nine header bytes per interface and a u2 zero.
    // Every interface method or type descriptor increases that size.
    bytes(&mut directory, 2 * (11 - 1))?; // Directory.component_sizes[Descriptor - 1]
    let descriptor_size = word(&mut directory)?;
    if ids.is_empty() || descriptor_size != 3 + 9 * ids.len() {
        return Err(Error::Unsupported);
    }
    table.exported = read_interface_exports(exports)?;
    if table
        .exported
        .values()
        .any(|id| ids.binary_search(id).is_err())
    {
        return Err(Error::Encoding);
    }
    table
        .descriptors
        .extend(ids.iter().map(|&id| (id, Vec::new())));
    Ok(())
}

// JCVM §6.14.2 includes inherited interface methods in each Descriptor.
// Tokens are local to each interface. Distinct methods can have the same
// descriptor, while multiple parents can share an inherited declaration.
pub(super) fn check_inherited_declarations(
    table: &InterfaceTable,
    local: &[u16],
    imports: &[ImportedInterface],
) -> Result<()> {
    for child in local {
        for parent in &table.parents[child] {
            if *parent == table.shareable || Some(*parent) == table.remote_marker {
                continue;
            }
            let inherited = match ImportedInterface::find(imports, *parent) {
                Some(import) => import.methods.as_ref().ok_or(Error::Encoding)?,
                None => table.descriptors.get(parent).ok_or(Error::Encoding)?,
            };
            let mut available: Vec<_> = table.descriptors[child].iter().collect();
            for signature in inherited {
                let index = available
                    .iter()
                    .position(|s| *s == signature)
                    .ok_or(Error::Encoding)?;
                available.swap_remove(index);
            }
        }
    }
    Ok(())
}
