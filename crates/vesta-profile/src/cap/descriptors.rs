//! Validate CAP class and member descriptors and link their signatures.
use super::*;

fn pin_signature(token: u8) -> Result<&'static [DescriptorType]> {
    use DescriptorType::Primitive as P;
    match token {
        0 => Ok(&[P(3), P(3), P(1)]),
        1 => Ok(&[P(11), P(4), P(3), P(2)]),
        2 => Ok(&[P(3)]),
        3 | 4 => Ok(&[P(2)]),
        5 | 6 => Ok(&[P(1)]),
        7 => Ok(&[P(2), P(1)]),
        8 => Ok(&[P(11), P(4), P(3), P(1)]),
        _ => Err(Error::Encoding),
    }
}

pub(super) struct DescribedFields {
    pub(super) helper_fields: BTreeMap<u16, Vec<FieldType>>,
    pub(super) instance: Vec<FieldType>,
    pub(super) statics: Vec<(usize, FieldType)>,
    pub(super) access: MemberAccess,
    pub(super) exported_interfaces: Vec<(u8, u16)>,
}

/// An internal reference encodes a package-wide offset. Java access checks
/// still depend on the declaring class of the instruction that uses it.
#[derive(Clone, Copy)]
enum Access {
    Exact(u16),
    FinalField(u16),
    AppletProtected,
    AppletConstructor(u16),
}
#[derive(Default)]
pub(super) struct MemberAccess {
    pub(super) callers: BTreeMap<usize, (u16, bool)>,
    pub(super) sibling_methods: BTreeSet<usize>,
    restricted: BTreeMap<usize, Access>,
    /// Ordered from the direct framework subclass to the exported applet.
    applet_family: Vec<u16>,
}

impl MemberAccess {
    pub(super) fn from_descriptors(
        classes: &BTreeMap<u16, ClassDescriptor<'_>>,
        pool: &[[u8; 4]],
        applet: u16,
        imports: Imports,
    ) -> Self {
        if classes.len() == 1 {
            return Self::default();
        }
        let mut members = BTreeMap::<[u8; 4], Access>::new();
        let mut access = MemberAccess::default();
        access
            .applet_family
            .extend_from_slice(imports.applet_ancestors);
        access.applet_family.push(applet);
        for class in classes.values() {
            for &[_, flags, hi, lo, member, _, _] in class.fields {
                let key = if flags & 8 == 0 {
                    // Even a word-offset descriptor uses the declaring
                    // class in CONSTANT_InstanceFieldref.
                    let [hi, lo] = class.offset.to_be_bytes();
                    [2, hi, lo, member]
                } else {
                    [5, hi, lo, member]
                };
                if flags & 2 != 0 {
                    members.insert(key, Access::Exact(class.offset));
                } else if flags & 0x10 != 0 {
                    members.insert(key, Access::FinalField(class.offset));
                }
            }
            for method in class.methods {
                let [hi, lo] = [method[2], method[3]];
                let address = usize::from(u16::from_be_bytes([hi, lo]));
                let constructor = method[1] & 0x80 != 0;
                access.callers.insert(address, (class.offset, constructor));
                if method[1] & 2 != 0 {
                    members.insert([6, 0, hi, lo], Access::Exact(class.offset));
                } else if constructor && imports.applet_ancestors.contains(&class.offset) {
                    members.insert([6, 0, hi, lo], Access::AppletConstructor(class.offset));
                }
            }
        }
        for (cp, entry) in pool.iter().enumerate() {
            let restriction = match *entry {
                [3, pkg, 3, 1..=3] if pkg == imports.framework => Some(Access::AppletProtected),
                [6, pkg, 3, 0] if pkg == imports.framework => {
                    Some(Access::Exact(access.applet_family[0]))
                }
                [4, hi, lo, _] if hi & 0x80 == 0 => {
                    Some(Access::Exact(u16::from_be_bytes([hi, lo])))
                }
                _ => members.get(entry).copied(),
            };
            if let Some(restriction) = restriction {
                access.restricted.insert(cp, restriction);
            }
        }
        access
    }

    pub(super) fn check(&self, method: usize, pool_index: usize, writes_field: bool) -> Result<()> {
        let Some(restriction) = self.restricted.get(&pool_index) else {
            return Ok(());
        };
        let &(caller, constructor) = self.callers.get(&method).ok_or(Error::Encoding)?;
        let allowed = match *restriction {
            Access::Exact(owner) => caller == owner,
            Access::FinalField(owner) => !writes_field || caller == owner,
            Access::AppletProtected => self.applet_family.contains(&caller),
            Access::AppletConstructor(owner) => {
                caller == owner
                    || constructor
                        && self
                            .applet_family
                            .windows(2)
                            .any(|pair| pair == [owner, caller])
            }
        };
        allowed.then_some(()).ok_or(Error::Encoding)
    }
}

pub(super) struct ClassDescriptor<'a> {
    pub(super) flags: u8,
    pub(super) token: u8,
    pub(super) offset: u16,
    pub(super) fields: &'a [[u8; 7]],
    pub(super) methods: &'a [[u8; 12]],
}

impl<'a> ClassDescriptor<'a> {
    pub(super) fn read(
        input: &mut &'a [u8],
        interface_ids: &[u16],
        applet: Option<(u16, &Interfaces)>,
        helpers: &BTreeMap<u16, ClassInfo>,
    ) -> Result<Self> {
        let token = bytes(input, 1)?[0];
        let flags = bytes(input, 1)?[0];
        if (flags & 1 == 0) != (token == 0xff) {
            return Err(Error::Encoding);
        }
        let offset = u16::from_be_bytes(fixed(input)?);
        let is_interface = interface_ids.binary_search(&offset).is_ok();
        let abstract_helper = helpers.contains_key(&offset) && flags & 0x80 != 0;
        if !abstract_helper
            && helpers.get(&offset).is_some_and(|c| {
                c.extends_applet && !c.virtuals.iter().any(|v| c.applet_callback(v.0) == Some(7))
            })
        {
            return Err(Error::Encoding);
        }
        let allowed = if abstract_helper { 0x81 } else { 0x11 };
        if (is_interface && flags & !1 != 0xc0) || (!is_interface && flags & !allowed != 0) {
            return Err(Error::Encoding);
        }
        let expected = if let Some((_, interfaces)) = applet.filter(|(id, _)| offset == *id) {
            interfaces.references.as_slice()
        } else if let Some(helper) = helpers.get(&offset) {
            helper.interfaces.references.as_slice()
        } else if is_interface {
            &[]
        } else {
            return Err(Error::Encoding);
        };
        let interfaces = usize::from(bytes(input, 1)?[0]);
        let fields = word(input)?;
        let methods = word(input)?;
        if is_interface && (fields != 0 || methods > 128) {
            return Err(Error::Encoding);
        }
        let declared = bytes(input, interfaces * 2)?.as_chunks::<2>().0;
        if declared.len() != expected.len() || !expected.iter().all(|r| declared.contains(r)) {
            return Err(Error::Encoding);
        }
        let fields = bytes(input, fields * 7)?.as_chunks::<7>().0;
        let methods = bytes(input, methods * 12)?.as_chunks::<12>().0;
        let mut public_tokens = Vec::new();
        for method in methods {
            let token = method[0];
            let flags = method[1];
            if is_interface {
                if flags != 0x41 || method[2..4] != [0, 0] || method[6..] != [0; 6] {
                    return Err(Error::Encoding);
                }
                public_tokens.push(usize::from(token));
                continue;
            }
            if flags & 0x40 != 0 && (!abstract_helper || !matches!(flags, 0x40 | 0x41 | 0x44)) {
                return Err(Error::Encoding);
            }
            if flags & 0x20 != 0 || !matches!(flags & 7, 0 | 1 | 2 | 4) {
                return Err(Error::Encoding);
            }
            if flags & 0x80 != 0 && flags & !0x87 != 0 {
                return Err(Error::Encoding);
            }
            if flags & 0x88 != 0 && flags & 5 != 0 {
                public_tokens.push(usize::from(token));
            } else if (flags & 0x88 != 0 || flags & 2 != 0) && token != 0xff {
                return Err(Error::Encoding);
            }
        }
        public_tokens.sort_unstable();
        if public_tokens.iter().copied().ne(0..public_tokens.len()) {
            return Err(Error::Encoding);
        }
        Ok(Self {
            flags,
            token,
            offset,
            fields,
            methods,
        })
    }
}

// The Descriptor is optional in a compact load file. When retained, it
// independently describes method boundaries and signature locations.
pub(super) fn signature_at<'a>(
    types: &'a [(usize, Vec<DescriptorType>)],
    offset: &[u8],
) -> Result<&'a [DescriptorType]> {
    let index = usize::from(u16::from_be_bytes(
        offset.try_into().map_err(|_| Error::Encoding)?,
    ));
    types
        .binary_search_by_key(&index, |t| t.0)
        .map(|i| types[i].1.as_slice())
        .map_err(|_| Error::Encoding)
}

pub(super) fn link_interface_methods(
    table: &mut InterfaceTable,
    classes: &BTreeMap<u16, ClassDescriptor<'_>>,
    ids: &[u16],
    types: &[(usize, Vec<DescriptorType>)],
    method_type: impl Fn(&DescriptorType) -> Result<MethodType>,
) -> Result<()> {
    for &iface in ids {
        // Interface method tokens form a contiguous range. The Descriptor
        // component need not list the declarations in token order.
        let mut methods: Vec<_> = classes[&iface].methods.iter().collect();
        methods.sort_unstable_by_key(|d| d[0]);
        let mut descriptors = Vec::with_capacity(methods.len());
        for method in methods {
            let descriptor = signature_at(types, &method[4..6])?;
            descriptors.push(descriptor.to_vec());
            let (result, args) = descriptor.split_last().ok_or(Error::Encoding)?;
            let arguments = core::iter::once(Ok(MethodType::Interface(iface)))
                .chain(args.iter().map(&method_type))
                .collect::<Result<Vec<_>>>()?;
            let result = if *result == DescriptorType::Primitive(1) {
                None
            } else {
                Some(method_type(result)?)
            };
            table.methods.insert(
                (iface, method[0]),
                MethodSignature {
                    invocation: Invocation::Static,
                    arguments: arguments.into(),
                    result,
                },
            );
        }
        table.descriptors.insert(iface, descriptors);
    }
    Ok(())
}

// VM §6.14.2 normally repeats the declaring class in each instance field.
// Some compact 2.1 descriptors consistently put the byte offset of the
// field word there instead. Require evidence across the whole component,
// never choose an owner from this offset or accept a single bad Classref.
fn word_offsets(classes: &BTreeMap<u16, ClassDescriptor<'_>>) -> bool {
    let mut differences = 0;
    for class in classes.values() {
        for &[token, flags, hi, lo, slot, ..] in class.fields {
            if flags & 8 != 0 {
                continue;
            }
            let offset = u16::from_be_bytes([hi, lo]);
            if token != slot || offset != 2 * u16::from(slot) {
                return false;
            }
            differences += usize::from(offset != class.offset);
        }
    }
    differences >= 2
}

pub(super) struct DescriptorContext<'a> {
    pub(super) pool: &'a [[u8; 4]],
    pub(super) imported_methods: &'a InterfaceTable,
    pub(super) import_count: u8,
    pub(super) minor: u8,
    pub(super) imports: Imports<'a>,
}

pub(super) fn check_descriptors(
    mut input: &[u8],
    class: (&ClassInfo, &BTreeMap<u16, ClassInfo>),
    starts: &mut Vec<(usize, Entry)>,
    component: &MethodComponent,
    context: DescriptorContext<'_>,
    table: &mut InterfaceTable,
    modules: &[(&[u8], usize)],
) -> Result<DescribedFields> {
    let (applet, helpers) = class;
    let DescriptorContext {
        pool,
        imported_methods,
        import_count,
        minor,
        imports,
    } = context;
    let applet_parent = applet.declared_parent;
    let class_offset = applet.offset;
    let applet_callback = |token| applet.applet_callback(token);
    let interfaces = &applet.interfaces;
    let virtuals = applet.virtuals.as_slice();
    let equals_slot = |owner| {
        helpers
            .get(&owner)
            .map(|class| class.equals_slot)
            .or_else(|| {
                imported_methods
                    .class_imports
                    .get(&owner)
                    .map(|class| class.equals_slot)
            })
            .unwrap_or(Some(0))
    };
    let platform_slot = |mut class, mut slot| {
        while let Some(info) = helpers.get(&class) {
            slot = info.token_map.parent_token(slot)?;
            class = info.declared_parent;
        }
        Some(slot)
    };
    let family = |owner| owner == class_offset || imports.applet_ancestors.contains(&owner);
    let library_base = |owner: &ClassInfo, token| {
        let (mut owner, mut token) = (owner, token);
        loop {
            token = owner.token_map.parent_token(token)?;
            let parent = owner.declared_parent;
            match helpers.get(&parent) {
                Some(class) => owner = class,
                None => return imported_methods.library_virtual(parent, token),
            }
        }
    };
    let methods = component.body;
    let class_count = usize::from(bytes(&mut input, 1)?[0]);
    if class_count != 1 + helpers.len() + imports.interfaces.len() {
        return Err(Error::Encoding);
    }
    let mut classes = BTreeMap::new();
    for _ in 0..class_count {
        let desc = ClassDescriptor::read(
            &mut input,
            imports.interfaces,
            Some((class_offset, interfaces)),
            helpers,
        )?;
        if classes.insert(desc.offset, desc).is_some() {
            return Err(Error::Encoding);
        }
    }
    let mut tokens: Vec<_> = classes
        .values()
        .map(|c| c.token)
        .filter(|t| *t != 0xff)
        .collect();
    tokens.sort_unstable();
    if tokens.iter().map(|t| usize::from(*t)).ne(0..tokens.len()) {
        return Err(Error::Encoding);
    }
    let applet = classes.get(&class_offset).ok_or(Error::Encoding)?;
    let descriptors = classes
        .values()
        .filter(|desc| imports.interfaces.binary_search(&desc.offset).is_err())
        .flat_map(|c| c.methods.iter().map(move |d| (c.offset, d)));
    let methods_by_address: BTreeMap<usize, _> = descriptors
        .clone()
        .map(|(owner, desc)| {
            (
                usize::from(u16::from_be_bytes([desc[2], desc[3]])),
                (owner, desc),
            )
        })
        .collect();
    let count = descriptors.clone().count();
    if methods_by_address.len() != count {
        return Err(Error::Encoding);
    }
    let types_size = input.len();
    if word(&mut input)? != pool.len() {
        return Err(Error::Encoding);
    }
    let pool_types = bytes(&mut input, pool.len() * 2)?;
    let mut types = Vec::new();
    while !input.is_empty() {
        types.push((types_size - input.len(), read_signature(&mut input)?));
    }
    // All internal class references in field and method signatures must resolve.
    for (_, signature) in &types {
        for ty in signature {
            if let DescriptorType::Reference { class, .. } = ty {
                if (*class < 0x8000 && !classes.contains_key(class))
                    || !ty.in_import_range(import_count)
                {
                    return Err(Error::Encoding);
                }
            }
        }
    }
    let offsets = minor == 1 && word_offsets(&classes);
    let layout = |class: &ClassDescriptor<'_>| {
        let owner = if offsets {
            InstanceFieldOwner::WordOffset
        } else {
            InstanceFieldOwner::Class(class.offset)
        };
        instance_field_types(class.fields, owner, class_offset, &types, imports)
    };
    let field_types = layout(applet)?;
    let mut helper_fields = BTreeMap::<u16, Vec<FieldType>>::new();
    let mut field_bases = BTreeMap::new();
    for (&owner, info) in helpers {
        if info.extends_applet && !family(owner) {
            continue;
        }
        let fields = layout(&classes[&owner])?;
        if fields.len() != usize::from(info.field_count)
            || fields.iter().enumerate().any(|(i, ty)| {
                ty.reference() != (info.first_ref..info.first_ref + info.ref_count).contains(&i)
            })
        {
            return Err(Error::Encoding);
        }
        if let Some(parent) = info.parent {
            if classes[&parent].flags & 0x10 != 0 {
                return Err(Error::Encoding);
            }
            let mut layout = helper_fields.get(&parent).ok_or(Error::Encoding)?.clone();
            field_bases.insert(owner, layout.len());
            layout.extend(fields);
            helper_fields.insert(owner, layout);
        } else if let Some(base) = imported_methods.class_imports.get(&info.declared_parent) {
            let mut layout = base.fields.clone();
            field_bases.insert(owner, layout.len());
            layout.extend(fields);
            helper_fields.insert(owner, layout);
        } else if info.extends_card_exception {
            // The framework reason precedes the fields declared by this CAP.
            field_bases.insert(owner, 1);
            let mut layout = alloc::vec![FieldType::Short];
            layout.extend(fields);
            helper_fields.insert(owner, layout);
        } else {
            helper_fields.insert(owner, fields);
        }
    }
    // The applet heap has one receiver. Preserve each declaring class's
    // independent field tokens and place ancestor fields first.
    let mut applet_field_ranges = BTreeMap::new();
    let field_types = if let Some(&parent) = imports.applet_ancestors.last() {
        for &owner in imports.applet_ancestors {
            let base = field_bases.get(&owner).copied().unwrap_or(0);
            applet_field_ranges.insert(owner, base..helper_fields[&owner].len());
        }
        if classes[&parent].flags & 0x10 != 0 {
            return Err(Error::Encoding);
        }
        let mut all = helper_fields[&parent].clone();
        let base = all.len();
        all.extend(field_types);
        field_bases.insert(class_offset, base);
        applet_field_ranges.insert(class_offset, base..all.len());
        all
    } else {
        field_types
    };
    let mut static_fields = Vec::new();
    for class in classes.values() {
        static_fields.extend(described_static_fields(
            class.fields,
            &types,
            imports,
            class_offset,
            StaticFieldOwner::Applet,
        )?);
    }
    static_fields.sort_unstable_by_key(|f| f.0);
    let mut access = MemberAccess::from_descriptors(&classes, pool, class_offset, imports);
    for (owner, desc) in descriptors.clone() {
        let offset = usize::from(u16::from_be_bytes([desc[2], desc[3]]));
        let peer_instance_method = desc[1] & 8 == 0
            && helpers.get(&owner).is_some_and(|info| info.extends_applet)
            && !family(owner);
        let peer_installer = owner != class_offset && modules.iter().any(|m| m.1 == offset);
        if peer_instance_method || peer_installer {
            access.sibling_methods.insert(offset);
        }
    }
    for (ty, entry) in pool_types.as_chunks::<2>().0.iter().zip(pool) {
        let offset = u16::from_be_bytes(*ty);
        if entry[0] == 1 {
            if offset != u16::MAX {
                return Err(Error::Encoding);
            }
            continue;
        }
        let index = types
            .binary_search_by_key(&usize::from(offset), |t| t.0)
            .map_err(|_| Error::Encoding)?;
        let [kind, package, class, token] = *entry;
        let owner = u16::from_be_bytes([package, class]);
        let library_class = imported_methods.class_imports.get(&owner);
        let constructor = library_class.and_then(|c| c.constructors.get(&token));
        let imported_signature = match kind {
            3 => imported_methods
                .library_virtual(owner, token)
                .map(|(_, _, _, method)| method),
            6 => imported_methods
                .static_imports
                .get(&(owner, token))
                .or_else(|| constructor.and_then(Option::as_ref)),
            _ => None,
        };
        if imported_signature
            .is_some_and(|m| !m.matches_descriptor(&types[index].1, imports.java_lang))
        {
            return Err(Error::Encoding);
        }
        let base_constructor = kind == 6
            && (matches!(constructor, Some(None))
                || token == 0
                    && ((Some(package) == imports.java_lang && class <= 11)
                        || Some(owner) == imported_methods.io_exception_class
                        || (Some(package) == imports.math && matches!(class, 0 | 2))
                        || (Some(package) == imports.tlv && class <= 1)
                        || (Some(package) == imports.java_rmi && class == 1)
                        || (package == imports.framework && class == 3)));
        if let [kind, package, class @ (0 | 2 | 4), token] = *entry {
            if Some(package) == imports.tlv {
                use DescriptorType::Primitive as P;
                let reference = |token| DescriptorType::Reference {
                    array: false,
                    class: u16::from_be_bytes([package, token]),
                };
                let expected: &[DescriptorType] = match (kind, class, token) {
                    (6, 2 | 4, 0) => &[P(4), P(1)],
                    (6, 0, 1) => &[P(0xb), P(4), P(4), reference(0)],
                    (3, 2, 6) => &[reference(3), reference(0), P(4)],
                    (3, 2, 7) => &[reference(3), P(0xb), P(4), P(4), P(4)],
                    (3, 2, 8) => &[reference(0), P(4)],
                    (3, 2, 9) => &[reference(0), P(4), P(4)],
                    (3, 2, 10) => &[reference(1), reference(0)],
                    (3, 2, 11) => &[reference(1), reference(0), P(4), reference(0)],
                    (3, _, 1) | (3, 4, 9) => &[P(0xb), P(4), P(4)],
                    (3, _, 2) => &[reference(1)],
                    (3, _, 3 | 4) => &[P(4)],
                    (3, _, 5) | (3, 4, 7 | 8) => &[P(0xb), P(4), P(4), P(4)],
                    (3, 4, 6) => &[reference(5), P(0xb), P(4), P(4), P(4)],
                    _ => &[],
                };
                if !expected.is_empty() && types[index].1 != expected {
                    return Err(Error::Encoding);
                }
            }
        }
        if let [kind, package, class @ (1 | 3 | 5), token] = *entry {
            if Some(package) == imports.tlv {
                use DescriptorType::Primitive as P;
                let base = DescriptorType::Reference {
                    array: false,
                    class: u16::from_be_bytes([package, 1]),
                };
                // Byte, boolean and short all occupy a short on the operand stack.
                // Check the original export signature before those types merge.
                let signature: &[DescriptorType] = match (kind, class, token) {
                    (6, 3 | 5, 0) => &[P(1)],
                    (6, 1, 1) => &[P(0xb), P(4), base],
                    (3, _, 1 | 5) => &[P(3)],
                    (3, _, 2) => &[P(0xb), P(4), P(4)],
                    (3, _, 3) => &[P(4)],
                    (3, _, 4) => &[P(2)],
                    (3, _, 6) => &[base, P(2)],
                    (3, _, 7) => &[P(0xb), P(4), P(1)],
                    (3, 3 | 5, 8) => &[P(3), P(4), P(1)],
                    _ => &[],
                };
                if !signature.is_empty() && types[index].1 != signature {
                    return Err(Error::Encoding);
                }
            }
        }
        {
            let [kind, pkg, class, token] = *entry;
            if Some(pkg) == imports.time && matches!(kind, 3 | 6) && !(kind == 3 && token == 0) {
                use DescriptorType::Primitive as P;
                let duration = DescriptorType::Reference {
                    array: false,
                    class: u16::from_be_bytes([pkg, 2]),
                };
                let signature: &[_] = match (kind, class, token) {
                    (6, 0, 0 | 1) | (3, 0, 2) => &[P(4), P(1)],
                    (3, 0, 1) => &[P(4)],
                    (6, 1, 0) => &[duration, P(1)],
                    (6, 2, 0) => &[P(3), duration],
                    (6, 2, 1) => &[P(3), P(4), P(4), duration],
                    (3, 2, 1) => &[P(3)],
                    (3, 2, 2) => &[P(2)],
                    (3, 2, 3..=5) => &[duration],
                    (3, 2, 6) => &[duration, P(4)],
                    (3, 2, 7) => &[P(4), P(4), P(4)],
                    (3, 2, 8 | 10) => &[duration, duration],
                    (3, 2, 9 | 11) => &[P(4), P(4), duration],
                    (3, 2, 12) => &[P(0xb), P(4), P(4), P(4), duration],
                    (3, 2, 13) => &[P(0xb), P(4), P(4), P(4), P(4)],
                    (3, 2, 14) => &[P(4), P(4)],
                    _ => return Err(Error::Unsupported),
                };
                if types[index].1 != signature {
                    return Err(Error::Encoding);
                }
            }
        }
        if let [kind, pkg, 0, token] = *entry {
            if Some(pkg) == imports.counter && matches!(kind, 3 | 6) {
                use DescriptorType::Primitive as P;
                let counter = DescriptorType::Reference {
                    array: false,
                    class: u16::from_be_bytes([pkg, 0]),
                };
                let signature: &[_] = match (kind, token) {
                    (6, 0) => &[P(4), P(3), counter],
                    (3, 1) => &[P(3)],
                    (3, 2) => &[P(4)],
                    (3, 3 | 6) => &[P(0xb), P(4), P(4), P(4)],
                    (3, 4) => &[P(0xb), P(4), P(4)],
                    (3, 5) => &[P(4), P(4)],
                    (3, 7) => &[counter, P(4)],
                    (3, 8) => &[P(2)],
                    _ => return Err(Error::Unsupported),
                };
                if types[index].1 != signature {
                    return Err(Error::Encoding);
                }
            }
        }
        if let [kind, package, 22, token] = *entry {
            if Some(package) == imports.security {
                use DescriptorType::Primitive as P;
                let reference = |token| DescriptorType::Reference {
                    array: false,
                    class: u16::from_be_bytes([package, token]),
                };
                let expected: &[_] = match (kind, token) {
                    (6, 0) => &[P(3), P(2), reference(22)],
                    (6, 1) => &[P(1)],
                    (3, 1) => &[reference(2), P(1)],
                    (3, 2) => &[P(3)],
                    (3, 3) => &[P(11), P(4), P(4), P(11), P(4), P(4)],
                    _ => &[],
                };
                if !expected.is_empty() && types[index].1 != expected {
                    return Err(Error::Encoding);
                }
            }
        }
        if let [6, package, class, token] = *entry {
            let constructor = if Some(package) == imports.security {
                matches!((class, token), (11 | 14 | 15 | 21 | 22, 1) | (26, 0))
            } else {
                Some(package) == imports.crypto && matches!((class, token), (1, 1) | (3, 0))
            };
            if constructor && types[index].1 != [DescriptorType::Primitive(1)] {
                return Err(Error::Encoding);
            }
        }
        if let [kind, package, 16, token] = *entry {
            if Some(package) == imports.security {
                use DescriptorType::Primitive as P;
                let key = |token| DescriptorType::Reference {
                    array: false,
                    class: u16::from_be_bytes([package, token]),
                };
                let expected: &[_] = match (kind, token) {
                    (6, 0) => &[P(3), P(4), P(1)],
                    (6, 1) => &[key(3), key(2), P(1)],
                    (3, 1) => &[P(1)],
                    (3, token @ (2 | 3)) => &[key(token)],
                    _ => &[],
                };
                if !expected.is_empty() && types[index].1 != expected {
                    return Err(Error::Encoding);
                }
            }
        }
        if let [kind @ (3 | 6), pkg, class @ (15 | 33), token] = *entry {
            if Some(pkg) == imports.security && !(kind == 3 && token == 0) {
                use DescriptorType::Primitive as P;
                let reference = |class| DescriptorType::Reference {
                    array: false,
                    class: u16::from_be_bytes([pkg, class]),
                };
                let signature: &[_] = match (kind, token) {
                    (6, 1) if class == 15 => &[P(1)],
                    (6, 0) if class == 33 => &[P(3), P(3), P(3), reference(33)],
                    (3, 14) if class == 33 => &[P(1)],
                    (6, 0) => &[P(3), P(2), reference(15)],
                    (6, 2) => &[P(3), P(3), P(3), P(2), reference(15)],
                    (3, 1 | 11..=13) => &[P(3)],
                    (3, 2) => &[P(4)],
                    (3, 3) => &[reference(0), P(3), P(1)],
                    (3, 4) => &[reference(0), P(3), P(0xb), P(4), P(4), P(1)],
                    (3, 5 | 9) => &[P(0xb), P(4), P(4), P(0xb), P(4), P(4)],
                    (3, 6) => &[P(0xb), P(4), P(4), P(1)],
                    (3, 7 | 10) => &[P(0xb), P(4), P(4), P(0xb), P(4), P(4), P(2)],
                    (3, 8) => &[P(0xb), P(4), P(4), P(0xb), P(4), P(4), P(1)],
                    _ => return Err(Error::Unsupported),
                };
                if types[index].1 != signature {
                    return Err(Error::Encoding);
                }
            }
        }
        if let [kind, pkg, 1, token] = *entry {
            if Some(pkg) == imports.math {
                use DescriptorType::Primitive as P;
                let class = DescriptorType::Reference {
                    array: false,
                    class: u16::from_be_bytes([pkg, 1]),
                };
                let expected: &[DescriptorType] = match (kind, token) {
                    (6, 0) => &[P(4), P(1)],
                    (6, 1) => &[P(4)],
                    (3, 1..=5 | 8) => &[P(0xb), P(4), P(4), P(3), P(1)],
                    (3, 6) => &[class, P(3)],
                    (3, 7) => &[P(0xb), P(4), P(4), P(3), P(3)],
                    (3, 9) => &[P(3), P(4)],
                    (3, 10) => &[P(1)],
                    _ => &[],
                };
                if !expected.is_empty() && types[index].1 != expected {
                    return Err(Error::Encoding);
                }
            }
        }
        if let [6, pkg, 3, token @ 1..=10] = *entry {
            if Some(pkg) == imports.globalplatform {
                use DescriptorType::Primitive as P;
                let expected: &[DescriptorType] = match token {
                    1 | 2 => &[P(3)],
                    3 => &[
                        P(3),
                        DescriptorType::Reference {
                            array: false,
                            class: u16::from_be_bytes([pkg, 1]),
                        },
                    ],
                    4 => &[DescriptorType::Reference {
                        array: false,
                        class: u16::from_be_bytes([pkg, 2]),
                    }],
                    5 | 6 => &[P(2)],
                    7 => &[P(0xb), P(4), P(3), P(2)],
                    8 => &[P(3), P(2)],
                    9 => &[
                        FieldType::Aid.descriptor(imports, class_offset)?,
                        DescriptorType::Reference {
                            array: false,
                            class: u16::from_be_bytes([pkg, 4]),
                        },
                    ],
                    10 => &[
                        FieldType::Aid.descriptor(imports, class_offset)?,
                        P(4),
                        DescriptorType::Reference {
                            array: false,
                            class: u16::from_be_bytes([pkg, 5]),
                        },
                    ],
                    _ => unreachable!(),
                };
                if types[index].1 != expected {
                    return Err(Error::Encoding);
                }
            }
        }
        if let [6, pkg, 0, token] = *entry {
            if Some(pkg) == imports.sensitive {
                use DescriptorType::Primitive as P;
                let expected: &[DescriptorType] = match token {
                    0 => &[FieldType::Object.descriptor(imports, class_offset)?, P(1)],
                    1..=5 | 9 => &[P(1)],
                    6..=8 => &[P(4), P(1)],
                    _ => return Err(Error::Unsupported),
                };
                if types[index].1 != expected {
                    return Err(Error::Encoding);
                }
            }
        }
        if let [6, pkg, 1, token] = *entry {
            if Some(pkg) == imports.string {
                let signature = crate::jcvm::string::Method::resolve(token)?.signature();
                if !types[index]
                    .1
                    .iter()
                    .copied()
                    .eq(signature.iter().copied().map(DescriptorType::Primitive))
                {
                    return Err(Error::Encoding);
                }
            }
        }
        let [kind, pkg, class, token] = *entry;
        if Some(pkg) == imports.framework_service {
            use DescriptorType::Primitive as P;
            let reference = |package, token| DescriptorType::Reference {
                array: false,
                class: u16::from_be_bytes([package, token]),
            };
            let apdu = reference(imports.framework, 10);
            let signature: &[DescriptorType] = match (kind, class, token) {
                (6, 4, 0) | (6, 5, 1 | 2) => {
                    &[reference(imports.java_rmi.ok_or(Error::Encoding)?, 0), P(1)]
                }
                (6, 3 | 5, 0) => &[P(1)],
                (3, 4, token @ 1..=18) => &service_signature(imports.framework, token)?,
                (3, 4, 19) => &[P(3), P(1)],
                (3, 3, token @ 1..=18) => &service_signature(imports.framework, token)?,
                (6, 6, 0) => &[P(4), P(1)],
                (3, 6, 1 | 2) => &[reference(pkg, 0), P(3), P(1)],
                (3, 6, 3) => &[
                    apdu,
                    P(3),
                    reference(imports.java_lang.ok_or(Error::Encoding)?, 2),
                ],
                (3, 6, 4) => &[apdu, P(1)],
                (6, 7, 0 | 1) | (3, 7, 2) => &[P(4), P(1)],
                (3, 7, 1) => &[P(4)],
                _ => return Err(Error::Unsupported),
            };
            if types[index].1 != signature {
                return Err(Error::Encoding);
            }
        }
        if Some(pkg) == imports.suci_package {
            use DescriptorType::Primitive as P;
            let reference = |p, c| DescriptorType::Reference {
                array: false,
                class: u16::from_be_bytes([p, c]),
            };
            let calc = reference(pkg, 0);
            let signature: &[DescriptorType] = match (kind, class, token) {
                (6, 2, 0 | 2) => &[reference(imports.framework, 6), calc, P(1)],
                (6, 2, 1 | 3) => &[calc, P(1)],
                (6, 1, 0 | 1) | (3, 1, 2) => &[P(4), P(1)],
                (3, 1, 1) => &[P(4)],
                _ => &[],
            };
            if !signature.is_empty() && types[index].1 != signature {
                return Err(Error::Encoding);
            }
        }
        if Some(pkg) == imports.geo_package {
            use DescriptorType::Primitive as P;
            let iface = |id| DescriptorType::Reference {
                array: false,
                class: u16::from_be_bytes([pkg, id]),
            };
            let signature: &[DescriptorType] = match (kind, class, token) {
                (6, 4, 1) => &[iface(0)],
                (6, 4, 0) => &[P(1)],
                (6, 3, 0 | 1) | (3, 3, 2) => &[P(4), P(1)],
                (3, 3, 1) => &[P(4)],
                _ => &[],
            };
            if !signature.is_empty() && types[index].1 != signature {
                return Err(Error::Encoding);
            }
        }
        if Some(pkg) == imports.uicc_access
            || Some(pkg) == imports.uicc_admin
            || Some(pkg) == imports.sim_access
        {
            use DescriptorType::Primitive as P;
            let reference = |package, class| DescriptorType::Reference {
                array: false,
                class: u16::from_be_bytes([package, class]),
            };
            let (builder, exception) = if Some(pkg) == imports.sim_access {
                (1, 2)
            } else if Some(pkg) == imports.uicc_admin {
                (2, 1)
            } else {
                (3, 2)
            };
            let view = reference(pkg, 0);
            let signature: &[DescriptorType] = match (kind, class, token) {
                (6, 1, 0) if Some(pkg) == imports.sim_access => &[view],
                (6, c, 0) if c == builder => &[P(3), view],
                (6, c, 1) if c == builder => &[reference(imports.framework, 6), P(3), view],
                (6, c, 2) if c == builder => &[P(0xb), P(4), P(3), P(3), view],
                (6, c, 0) if c == exception => &[P(4), P(1)],
                (3, c, 1) if c == exception => &[P(4)],
                (3, c, 2) | (6, c, 1) if c == exception => &[P(4), P(1)],
                _ => &[],
            };
            if !signature.is_empty() && types[index].1 != signature {
                return Err(Error::Encoding);
            }
        }
        if Some(pkg) == imports.usat && matches!(kind, 3 | 6) && !(kind == 3 && token == 0) {
            if (kind, class, token) != (6, 3, 0) {
                return Err(Error::Unsupported);
            }
            if types[index].1
                != [DescriptorType::Reference {
                    array: false,
                    class: u16::from_be_bytes([pkg, 1]),
                }]
            {
                return Err(Error::Encoding);
            }
        }
        if Some(pkg) == imports.sim_toolkit && matches!(kind, 3 | 6) && !(kind == 3 && token == 0) {
            use DescriptorType::Primitive as P;
            let signature: &[DescriptorType] = match (kind, class, token) {
                (6, c, t) if crate::jcvm::handler::sim_factory_class(pkg, c, t).is_some() => {
                    &[DescriptorType::Reference {
                        array: false,
                        class: u16::from_be_bytes([pkg, c]),
                    }]
                }
                (3, 2 | 4..=6 | 8 | 10, t @ 1..=11) => match t {
                    1 => &[P(3), P(3), P(3)],
                    2 => &[P(4), P(11), P(4), P(4), P(4)],
                    3 => &[P(4), P(11), P(4), P(4), P(3)],
                    4 => &[P(4), P(3)],
                    5 => &[P(3), P(11), P(4), P(4)],
                    6 => &[P(3), P(3), P(4), P(11), P(4), P(4), P(4)],
                    7 => &[P(3), P(11), P(4), P(3)],
                    8 => &[P(3), P(3), P(4), P(11), P(4), P(4), P(3)],
                    9 => &[P(11), P(4), P(4), P(4)],
                    _ => &[P(4)],
                },
                (3, 4 | 6 | 10, 12) => &[P(3), P(11), P(4), P(4), P(1)],
                (3, 4 | 6 | 10, 13) | (3, 6, 19) => &[P(3), P(3), P(1)],
                (3, 4 | 6 | 10, 14) | (3, 10, 21) => &[P(3), P(3), P(3), P(1)],
                (3, 4 | 6 | 10, 15) | (3, 10, 19 | 20) => &[P(3), P(3), P(11), P(4), P(4), P(1)],
                (3, 4 | 6 | 10, 16) => &[P(11), P(4), P(4), P(1)],
                (3, 4 | 6 | 10, 17) => &[P(1)],
                (3, 5 | 8, 12) | (3, 5, 17..=19) | (3, 8, 16 | 17) | (3, 10, 22) => &[P(3)],
                (3, 5, 13 | 14 | 21) | (3, 6, 20) | (3, 8, 13..=15 | 18 | 19) | (3, 10, 24) => {
                    &[P(4)]
                }
                (3, 5, 15) => &[P(11), P(4), P(4)],
                (3, 5, 16 | 20) => &[P(11), P(4), P(4), P(4)],
                (3, 6, 18) | (3, 10, 23) => &[P(3), P(1)],
                (3, 10, 18) => &[P(3), P(3), P(11), P(4), P(4), P(4), P(4), P(1)],
                (6, 3, 0) => &[P(3), P(2)],
                (6, 3, 1) => &[P(11), P(4), P(4), P(2)],
                (6, 3, 2) => &[P(4), P(2)],
                (6, 3, 3) => &[P(4), P(11), P(4), P(4), P(4)],
                (6, 3, 4) => &[P(4), P(4), P(4)],
                (6, 9, 0) => &[DescriptorType::Reference {
                    array: false,
                    class: u16::from_be_bytes([pkg, 9]),
                }],
                (6, 7, 0 | 1) | (3, 7, 2) => &[P(4), P(1)],
                (3, 7, 1) => &[P(4)],
                (3, 9, 1) => &[P(11), P(4), P(4), P(1)],
                (3, 9, 2 | 3 | 6 | 8 | 9) => &[P(3), P(1)],
                (3, 9, 4) => &[P(3), P(11), P(4), P(4), P(3), P(2), P(3), P(4), P(1)],
                (3, 9, 5) => &[P(3)],
                (3, 9, 7) => &[P(3), P(2)],
                (3, 9, 10) => &[P(4)],
                (3, 9, 11) => &[P(11), P(4), P(4), P(3), P(2), P(3), P(4), P(3)],
                (3, 9, 12) => &[P(4), P(1)],
                _ => return Err(Error::Unsupported),
            };
            if types[index].1 != signature {
                return Err(Error::Encoding);
            }
        }
        if Some(pkg) == imports.toolkit && matches!(kind, 3 | 6) && !(kind == 3 && token == 0) {
            use DescriptorType::Primitive as P;
            let sig: &[DescriptorType] = match (kind, class, token) {
                (6, 12, 0) => &[DescriptorType::Reference {
                    array: false,
                    class: u16::from_be_bytes([pkg, 3]),
                }],
                (6, system @ (14 | 17), 0) => &[DescriptorType::Reference {
                    array: false,
                    class: u16::from_be_bytes([pkg, if system == 14 { 5 } else { 6 }]),
                }],
                (6, 15, 0) => &[DescriptorType::Reference {
                    array: false,
                    class: u16::from_be_bytes([pkg, 4]),
                }],
                (6, 16, 0) => &[DescriptorType::Reference {
                    array: false,
                    class: u16::from_be_bytes([pkg, 9]),
                }],
                (6, 16, 1) => &[P(2)],
                (6, 11, 0) => &[P(3), P(2)],
                (6, 11, 1) => &[P(0xb), P(4), P(4), P(2)],
                (6, 11, 2) => &[P(4), P(2)],
                (6, 11, 3) => &[P(4), P(4), P(4)],
                (6, 11, 4) => &[P(4), P(0xb), P(4), P(4), P(4)],
                (3, 13, 1) => &[P(4)],
                (6, 13, 0 | 1) | (3, 13, 2) => &[P(4), P(1)],
                _ => return Err(Error::Unsupported),
            };
            if types[index].1 != sig {
                return Err(Error::Encoding);
            }
        }
        if Some(pkg) == imports.intx && (kind, class) == (6, 0) {
            use DescriptorType::Primitive as P;
            let expected: &[_] = match token {
                0 => &[P(3), P(3), P(3), P(3), P(5)],
                1 => &[P(4), P(4), P(5)],
                2 => &[P(0xb), P(4), P(5)],
                3 => &[P(0xb), P(4), P(5), P(4)],
                4 => &[P(4), P(3), P(0xd)],
                _ => return Err(Error::Unsupported),
            };
            if types[index].1 != expected {
                return Err(Error::Encoding);
            }
        }
        if Some(pkg) == imports.suspend_resume
            && matches!(kind, 3 | 6)
            && !(kind == 3 && token == 0)
        {
            use DescriptorType::Primitive as P;
            let signature: &[_] = match (kind, class, token) {
                (6, 2, 0 | 1) | (3, 2, 2) => &[P(4), P(1)],
                (3, 2, 1) => &[P(4)],
                (6, 3, 0) => &[P(3), P(4), P(4), P(3), P(4), P(2)],
                (6, 3, 1) => &[P(3), P(4), P(0xb), P(4), P(4)],
                (6, 3, 2) => &[P(0xb), P(4), P(4), P(4)],
                _ => return Err(Error::Unsupported),
            };
            if types[index].1 != signature {
                return Err(Error::Encoding);
            }
        }
        if Some(pkg) == imports.uicc_system && (kind, class) == (6, 0) {
            use DescriptorType::Primitive as P;
            let result = DescriptorType::Reference {
                array: false,
                class: u16::from_be_bytes([imports.toolkit.ok_or(Error::Unsupported)?, 0]),
            };
            let signature: &[DescriptorType] = match token {
                0 => &[P(3), P(4), result],
                1 => &[P(3), P(4), P(0xb), P(4), P(4), result],
                _ => return Err(Error::Unsupported),
            };
            if types[index].1 != signature {
                return Err(Error::Encoding);
            }
        }
        if Some(pkg) == imports.uicc_system
            && class != 0
            && matches!(kind, 3 | 6)
            && !(kind == 3 && token == 0)
        {
            use DescriptorType::Primitive as P;
            let signature: &[_] = match (kind, class, token) {
                (6, 1, 0) => &[P(0xb)],
                (6, 3, 0) => &[DescriptorType::Reference {
                    array: false,
                    class: u16::from_be_bytes([imports.toolkit.ok_or(Error::Unsupported)?, 1]),
                }],
                (6, 4, 0 | 1) | (3, 4, 2) => &[P(4), P(1)],
                (3, 4, 1) => &[P(4)],
                _ => return Err(Error::Unsupported),
            };
            if types[index].1 != signature {
                return Err(Error::Encoding);
            }
        }
        if let [6, pkg, 0, token @ 0..=4] = *entry {
            if Some(pkg) == imports.apdu_util {
                use DescriptorType::Primitive as P;
                if types[index].1 != [P(3), P(if token == 0 { 3 } else { 2 })] {
                    return Err(Error::Encoding);
                }
            }
        }
        if pkg == imports.framework {
            match framework_api::matches_method(*entry, imports.java_lang, &types[index].1) {
                Some(false) => return Err(Error::Encoding),
                None if class == 23 && (kind, token) != (3, 0) => return Err(Error::Unsupported),
                _ => (),
            }
        }
        if *entry == [6, imports.framework, 6, 0] {
            use DescriptorType::Primitive as P;
            if types[index].1 != [P(0xb), P(4), P(3), P(1)] {
                return Err(Error::Encoding);
            }
        }
        if *entry == [6, imports.framework, 21, 0] {
            use DescriptorType::Primitive as P;
            if types[index].1
                != [
                    P(3),
                    P(3),
                    P(3),
                    FieldType::Pin.descriptor(imports, class_offset)?,
                ]
            {
                return Err(Error::Encoding);
            }
        }
        if let [kind, package, 9, token] = *entry {
            if package == imports.framework {
                let signature: &[u8] = match (kind, token) {
                    (6, 0) => &[3, 3, 1],      // OwnerPIN(byte, byte)
                    (3, 1) => &[0xb, 4, 3, 2], // check
                    (3, 2) => &[3],            // getTriesRemaining
                    (3, 4) => &[2],            // isValidated
                    (3, 5 | 6) => &[1],        // reset, resetAndUnblock
                    (3, 8) => &[0xb, 4, 3, 1], // update
                    _ => &[],
                };
                if !signature.is_empty()
                    && !types[index]
                        .1
                        .iter()
                        .copied()
                        .eq(signature.iter().copied().map(DescriptorType::Primitive))
                {
                    return Err(Error::Encoding);
                }
            }
        }
        if let [kind, package, class @ 1..=3, token] = *entry {
            if Some(package) == imports.crypto {
                use DescriptorType::Primitive as P;
                let reference = |p, token| DescriptorType::Reference {
                    array: false,
                    class: u16::from_be_bytes([p, token]),
                };
                let cipher = reference(package, 1);
                let key = || {
                    imports
                        .security
                        .map(|p| reference(p, 0))
                        .ok_or(Error::Encoding)
                };
                let expected: &[_] = match (kind, token) {
                    (6, 0) if class == 2 => &[P(3), P(3), reference(package, 2)],
                    (3, 8) if class == 2 => &[P(1)],
                    (6, 0) if class == 1 => &[P(3), P(2), cipher],
                    (6, 2) if class == 1 => &[P(3), P(3), P(2), cipher],
                    (3, 1 | 5) => &[P(0xb), P(4), P(4), P(0xb), P(4), P(4)],
                    (3, 2 | 6 | 7) => &[P(3)],
                    (3, 3) => &[key()?, P(3), P(1)],
                    (3, 4) => &[key()?, P(3), P(0xb), P(4), P(4), P(1)],
                    (3, 8) if class == 3 => {
                        &[key()?, P(3), P(0xb), P(4), P(4), P(4), P(4), P(4), P(1)]
                    }
                    (3, 9) if class == 3 => &[P(0xb), P(4), P(4), P(1)],
                    (3, 10) if class == 3 => &[P(0xb), P(4), P(4), P(4)],
                    (3, 11) if class == 3 => &[P(0xb), P(4), P(4), P(4), P(2)],
                    _ => &[],
                };
                if !expected.is_empty() && types[index].1 != expected {
                    return Err(Error::Encoding);
                }
            }
        }
        if let [6, package, 13, token @ (0..=2 | 4)] = *entry {
            if Some(package) == imports.security {
                use DescriptorType::Primitive as P;
                let key = DescriptorType::Reference {
                    array: false,
                    class: u16::from_be_bytes([package, 0]),
                };
                let expected: &[_] = match token {
                    0 => &[P(3), P(4), P(2), key],
                    1 => &[P(3), P(3), P(4), P(2), key],
                    2 => &[P(3), P(3), key, P(2), key],
                    _ => &[key, P(3)],
                };
                if types[index].1 != expected {
                    return Err(Error::Encoding);
                }
            }
        }
        if let [kind, package, class @ (14 | 30..=32), token] = *entry {
            if Some(package) == imports.security {
                use DescriptorType::Primitive as P;
                let signature: &[DescriptorType] = match (kind, token) {
                    (6, 0) => &[
                        P(3),
                        DescriptorType::Reference {
                            array: false,
                            class: u16::from_be_bytes([package, class]),
                        },
                    ],
                    (3, 1) if matches!(class, 30 | 31) => &[P(0xb), P(4), P(4), P(0xb), P(4), P(4)],
                    (3, 2 | 3) if matches!(class, 30 | 31) => &[P(3)],
                    (3, 6) if class == 31 => &[P(0xb), P(4), P(4), P(0xb), P(4), P(4), P(1)],
                    (3, 7) if class == 31 => &[P(1)],
                    (3, 4 | 6) if matches!(class, 30 | 31) => &[P(1)],
                    (3, 5) if matches!(class, 30 | 31) => &[P(0xb), P(4), P(4), P(1)],
                    (3, 1 | 2) => &[P(0xb), P(4), P(4), P(1)],
                    (3, 3) => &[P(0xb), P(4), P(4), P(4)],
                    (3, 4) => &[P(3)],
                    (3, 5) if class == 32 => &[P(1)],
                    _ => &[],
                };
                if !signature.is_empty() && types[index].1 != signature {
                    return Err(Error::Encoding);
                }
            }
        }
        if let [kind, pkg, 9, token] = *entry {
            if pkg == imports.framework
                && ((kind == 6 && token == 0) || (kind == 3 && (1..=8).contains(&token)))
                && types[index].1 != pin_signature(token)?
            {
                return Err(Error::Encoding);
            }
        }
        if let [kind, pkg, class @ (4 | 5 | 7 | 11..=15), token] = *entry {
            if pkg == imports.framework {
                let expected = match (kind, class, token) {
                    (6, 15, 0) => Some(&[DescriptorType::Primitive(1)][..]),
                    (6, 15, 1) | (6, 4 | 5 | 7 | 11..=14, 0) => {
                        Some(&[DescriptorType::Primitive(4), DescriptorType::Primitive(1)][..])
                    }
                    _ => None,
                };
                if expected.is_some_and(|ty| types[index].1 != ty) {
                    return Err(Error::Encoding);
                }
            }
        }
        if kind == 6
            && token == 0
            && ((Some(pkg) == imports.string && class == 0)
                || (Some(pkg) == imports.array_logic && class == 1)
                || (Some(pkg) == imports.tlv && class == 6))
            && types[index].1 != [DescriptorType::Primitive(4), DescriptorType::Primitive(1)]
        {
            return Err(Error::Encoding);
        }
        if base_constructor && types[index].1 != [DescriptorType::Primitive(1)] {
            return Err(Error::Encoding);
        }
        let equals_ref = match *entry {
            [3, hi, lo, t] if u16::from_be_bytes([hi, lo]) == class_offset => {
                applet_callback(t) == Some(0)
            }
            [3, hi, lo, t] => equals_slot(u16::from_be_bytes([hi, lo])) == Some(t),
            [4, hi, lo, t] => {
                helpers
                    .get(&u16::from_be_bytes([hi, lo]))
                    .map(|info| info.declared_parent)
                    .or_else(|| {
                        (u16::from_be_bytes([hi, lo]) == class_offset).then_some(applet_parent)
                    })
                    .map_or(Some(0), equals_slot)
                    == Some(t)
            }
            _ => false,
        };
        if equals_ref && !is_equals_signature(&types[index].1, imports) {
            return Err(Error::Encoding);
        }
        if let [5, padding, hi, lo] = *entry {
            if padding & 0x80 != 0 {
                let field = imported_methods
                    .field_imports
                    .get(&(u16::from_be_bytes([padding, hi]), lo))
                    .ok_or(Error::Unsupported)?;
                if types[index].1 != [field.ty.descriptor(imports, class_offset)?] {
                    return Err(Error::Encoding);
                }
                continue;
            }
            if padding != 0 {
                return Err(Error::Encoding);
            }
            let address = usize::from(u16::from_be_bytes([hi, lo]));
            let field = static_fields
                .binary_search_by_key(&address, |field| field.0)
                .map_err(|_| Error::Encoding)?;
            // Compact 2.1 can erase Object[] to Object in the declaration.
            // Narrow only after a matching pool entry. Subsequent entries
            // must agree, even if no instruction references them.
            let declared = &mut static_fields[field].1;
            let expected = if offsets && *declared == FieldType::Object {
                FieldType::ObjectArray
            } else {
                *declared
            };
            if types[index].1 != [expected.descriptor(imports, class_offset)?] {
                return Err(Error::Encoding);
            }
            *declared = expected;
        }
        if let [2, hi, owner, slot] = *entry {
            let owner = u16::from_be_bytes([hi, owner]);
            if let Some(base) = imported_methods.class_imports.get(&owner) {
                let ty = base
                    .fields
                    .get(base.inherited_slots + usize::from(slot))
                    .ok_or(Error::Encoding)?;
                if *ty == FieldType::IntLow
                    || types[index].1 != [ty.descriptor(imports, class_offset)?]
                {
                    return Err(Error::Encoding);
                }
                continue;
            }
            let field = classes
                .get(&owner)
                .and_then(|class| class.fields.iter().find(|f| f[1] & 8 == 0 && f[4] == slot))
                .ok_or(Error::Encoding)?;
            let encoded = u16::from_be_bytes([field[5], field[6]]);
            let matches = if encoded & 0x8000 == 0 {
                let declared = types
                    .binary_search_by_key(&usize::from(encoded), |t| t.0)
                    .map_err(|_| Error::Encoding)?;
                types[index].1 == types[declared].1
            } else {
                types[index].1 == [DescriptorType::Primitive((encoded & 0x7fff) as u8)]
            };
            if !matches {
                return Err(Error::Encoding);
            }
        }
    }
    // No pool evidence, or an ordinary descriptor with an Object field.
    if static_fields.iter().any(|&(_, ty)| ty == FieldType::Object) {
        return Err(Error::Unsupported);
    }
    // Static-method references identify constructors, private methods and invokestatic
    // targets. The descriptor flags distinguish them independently of order.
    let declared_entries = starts.len();
    if starts.iter().any(|(address, entry)| {
        methods_by_address.get(address).is_none_or(|&(owner, _)| {
            !family(owner) || (*entry == Entry::Install && owner != class_offset)
        })
    }) {
        return Err(Error::Encoding);
    }
    let method_type = |ty: &DescriptorType| match ty {
        DescriptorType::Primitive(2..=4) => Ok(MethodType::Short),
        DescriptorType::Primitive(5) if imports.scalar_int => Ok(MethodType::Int),
        DescriptorType::Primitive(0xa) => Ok(MethodType::BooleanArray),
        DescriptorType::Primitive(0xb) => Ok(MethodType::Buffer),
        DescriptorType::Primitive(0xc) => Ok(MethodType::ShortArray),
        DescriptorType::Primitive(0xd) if imports.scalar_int => Ok(MethodType::IntArray),
        DescriptorType::Reference { array: true, class } => Ok(
            if imports.reference_type(*class, class_offset)? == MethodType::Object {
                MethodType::ObjectArray
            } else {
                MethodType::TypedArray(*class)
            },
        ),
        DescriptorType::Reference {
            array: false,
            class,
        } => imports.reference_type(*class, class_offset),
        _ => Err(Error::Unsupported),
    };
    let lookup = |offset: &[u8]| signature_at(&types, offset);
    table.applet_field_ranges = applet_field_ranges;
    table.applet_event = imports.applet_event.filter(|id| {
        types
            .iter()
            .flat_map(|(_, sig)| sig)
            .any(|ty| matches!(ty, DescriptorType::Reference { class, .. } if class == id))
    });
    for (_, signature) in &types {
        for ty in signature {
            if let DescriptorType::Reference { array: true, class } = *ty {
                if let Ok(component) = imports.reference_type(class, class_offset) {
                    table.array_components.insert(class, component);
                }
            }
        }
    }
    link_interface_methods(table, &classes, imports.interfaces, &types, method_type)?;
    let mut constructor_signatures = BTreeSet::new();
    for (owner, desc) in descriptors.clone() {
        let offset = usize::from(u16::from_be_bytes([desc[2], desc[3]]));
        if starts[..declared_entries].iter().any(|s| s.0 == offset) {
            continue;
        }
        let entry = {
            let invocation = match desc[1] & 0xcf {
                0x80 | 0x81 | 0x82 | 0x84 if family(owner) => Invocation::Constructor,
                0x80 | 0x81 | 0x82 | 0x84 => Invocation::HelperConstructor(owner),
                2 if !family(owner) => Invocation::HelperPrivate(owner),
                0 | 1 | 4 | 0x40 | 0x41 | 0x44
                    if !family(owner)
                        && helpers
                            .get(&owner)
                            .is_some_and(|info| info.virtuals.contains(&(desc[0], offset)))
                        && ((desc[1] & 7 == 0) == (desc[0] & 0x80 != 0)) =>
                {
                    Invocation::HelperVirtual(owner, desc[0])
                }
                8 | 9 | 10 | 12 => Invocation::Static,
                2 if family(owner) => Invocation::Private,
                0 | 1 | 4 | 0x40 | 0x41 | 0x44
                    if family(owner)
                        && (if owner == class_offset {
                            virtuals
                        } else {
                            &helpers[&owner].virtuals
                        })
                        .contains(&(desc[0], offset))
                        && ((desc[1] & 7 == 0) == (desc[0] & 0x80 != 0)) =>
                {
                    Invocation::Virtual(desc[0])
                }
                _ => return Err(Error::Unsupported),
            };
            let signature = usize::from(u16::from_be_bytes([desc[4], desc[5]]));
            let index = types
                .binary_search_by_key(&signature, |t| t.0)
                .map_err(|_| Error::Encoding)?;
            let (result, args) = types[index].1.split_last().ok_or(Error::Encoding)?;
            use DescriptorType::Primitive;
            // Overloads can differ in source-level parameter types that share a VM
            // stack type, such as byte and short. Compare the original descriptors.
            if matches!(
                invocation,
                Invocation::Constructor | Invocation::HelperConstructor(_)
            ) && (*result != Primitive(1) || !constructor_signatures.insert((owner, args)))
            {
                return Err(Error::Encoding);
            }
            let arguments = (invocation != Invocation::Static)
                .then_some(Ok(if family(owner) {
                    MethodType::This
                } else {
                    MethodType::Helper(owner)
                }))
                .into_iter()
                .chain(args.iter().map(method_type))
                .collect::<Result<Vec<_>>>()?;
            Entry::Method(MethodSignature {
                invocation,
                arguments: arguments.into(),
                result: if *result == Primitive(1) {
                    None
                } else {
                    Some(method_type(result)?)
                },
            })
        };
        starts.push((offset, entry));
    }
    if !constructor_signatures
        .iter()
        .any(|(owner, _)| *owner == class_offset)
        || starts.len() != count
    {
        return Err(Error::Encoding);
    }
    starts.sort_unstable_by_key(|s| s.0);
    if starts.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Err(Error::Encoding);
    }
    let mut signatures = alloc::vec![0; count];
    let mut seen = alloc::vec![false; count];
    for (owner, desc) in descriptors {
        let applet_callback = |token| {
            helpers
                .get(&owner)
                .unwrap_or(class.0)
                .applet_callback(token)
        };
        let offset = usize::from(u16::from_be_bytes([desc[2], desc[3]]));
        let index = starts
            .binary_search_by_key(&offset, |s| s.0)
            .map_err(|_| Error::Encoding)?;
        let end = starts.get(index + 1).map_or(methods.len(), |next| next.0);
        let header = if methods.get(offset).ok_or(Error::Encoding)? & 0x80 != 0 {
            4
        } else {
            2
        };
        let signature = usize::from(u16::from_be_bytes([desc[4], desc[5]]));
        signatures[index] = signature;
        let size = usize::from(u16::from_be_bytes([desc[6], desc[7]]));
        let handlers = component.described_handlers(offset, end, desc)?;
        if core::mem::replace(&mut seen[index], true) || offset + header + size != end {
            return Err(Error::Encoding);
        }
        let flags = desc[1];
        if (flags & 0x40 != 0) != (methods[offset] & 0x40 != 0)
            || (flags & 0x40 != 0 && (size != 0 || !handlers.is_empty()))
        {
            return Err(Error::Encoding);
        }
        let role_matches = match starts[index].1 {
            Entry::Method(_) => true, // Flags were checked while decoding the signature.
            Entry::Constructor => flags & 0xc8 == 0x80,
            Entry::Install => flags & 0xc9 == 0x09,
            Entry::Deselect => applet_callback(desc[0]) == Some(4) && flags & 0xc9 == 1,
            Entry::Select => applet_callback(desc[0]) == Some(6) && flags & 0xc9 == 1,
            Entry::Process => applet_callback(desc[0]) == Some(7) && flags & 0xc9 == 1,
        };
        let ty = types
            .binary_search_by_key(&signature, |t| t.0)
            .map_err(|_| Error::Encoding)?;
        let signature = types[ty].1.as_slice();
        use DescriptorType::{Primitive, Reference};
        let signature_matches = match starts[index].1 {
            Entry::Method(ref sig)
                if matches!(sig.invocation, Invocation::HelperVirtual(owner, slot) if equals_slot(owner) == Some(slot))
                    || matches!(sig.invocation, Invocation::Virtual(t) if applet_callback(t) == Some(0)) =>
            {
                flags & 7 == 1 && is_equals_signature(signature, imports)
            }
            Entry::Method(ref sig) if matches!(sig.invocation, Invocation::Virtual(t) if applet_callback(t) == Some(5)) =>
            {
                let class = |token| Reference {
                    array: false,
                    class: u16::from_be_bytes([imports.framework, token]),
                };
                flags & 7 == 1 && signature == [class(6), Primitive(3), class(2)]
            }
            Entry::Method(ref sig) if matches!(sig.invocation, Invocation::Virtual(token) if Some(token) == interfaces.process_toolkit) => {
                flags & 7 == 1
                    && signature
                        == [
                            Primitive(if imports.toolkit.is_none() { 3 } else { 4 }),
                            Primitive(1),
                        ]
            }
            Entry::Method(ref sig) if interfaces.multi.is_some() => {
                match (sig.invocation, interfaces.multi) {
                    (Invocation::Virtual(token), Some([select, _])) if token == select => {
                        flags & 7 == 1 && signature == [Primitive(2), Primitive(2)]
                    }
                    (Invocation::Virtual(token), Some([_, deselect])) if token == deselect => {
                        flags & 7 == 1 && signature == [Primitive(2), Primitive(1)]
                    }
                    _ => true,
                }
            }
            Entry::Method(_) => true, // Derived from this descriptor above.
            Entry::Install => {
                signature == [Primitive(0xb), Primitive(4), Primitive(3), Primitive(1)]
            }
            Entry::Deselect => signature == [Primitive(1)],
            Entry::Select => signature == [Primitive(2)],
            Entry::Process => {
                signature
                    == [
                        Reference {
                            array: false,
                            class: u16::from_be_bytes([imports.framework, 10]),
                        },
                        Primitive(1),
                    ]
            }
            // The descriptor path discovers and types every applet constructor.
            Entry::Constructor => return Err(Error::Encoding),
        };
        if !role_matches || !signature_matches {
            return Err(Error::Encoding);
        }
    }
    for (entry, ty) in pool.iter().zip(pool_types.as_chunks::<2>().0) {
        let target = match *entry {
            [3 | 4, hi, lo, _]
                if {
                    let owner = u16::from_be_bytes([hi, lo]);
                    !family(owner) && helpers.get(&owner).is_some_and(|info| info.extends_applet)
                } =>
            {
                None
            } // Checked with that module's receiver and superclass.
            [kind @ (3 | 4), hi, lo, token]
                if !imports.applet_ancestors.is_empty() && family(u16::from_be_bytes([hi, lo])) =>
            {
                let owner = u16::from_be_bytes([hi, lo]);
                let parent = if owner == class_offset {
                    imports.applet_ancestors.last().copied()
                } else {
                    helpers[&owner].parent
                };
                let slots = match (kind, owner == class_offset) {
                    (3, true) => virtuals,
                    (3, false) => &helpers[&owner].virtuals,
                    _ => parent.map_or(&[][..], |p| helpers[&p].virtuals.as_slice()),
                };
                let target = slots.iter().find(|v| v.0 == token).map(|v| v.1);
                if target.is_none() {
                    let scope = if kind == 4 {
                        parent.map(|p| &helpers[&p])
                    } else {
                        Some(helpers.get(&owner).unwrap_or(class.0))
                    };
                    let native = scope.map_or(Some(token), |info| info.applet_callback(token));
                    match native {
                        Some(0) => (), // equals signature checked above.
                        Some(t @ 4..=6)
                            if framework_api::matches_method(
                                [3, imports.framework, 3, t],
                                imports.java_lang,
                                lookup(ty)?,
                            ) == Some(true) => {}
                        _ => return Err(Error::Encoding),
                    }
                }
                target
            }
            [4, hi, lo, token @ 4..=6] if u16::from_be_bytes([hi, lo]) == class_offset => {
                if framework_api::matches_method(
                    [3, imports.framework, 3, token],
                    imports.java_lang,
                    lookup(ty)?,
                ) != Some(true)
                {
                    return Err(Error::Encoding);
                }
                None
            }
            [6, 0, hi, lo] => Some(usize::from(u16::from_be_bytes([hi, lo]))),
            // An inherited Object.equals already had its signature checked above.
            [3, hi, lo, t]
                if u16::from_be_bytes([hi, lo]) == class_offset
                    && applet_callback(t) == Some(0)
                    && !virtuals.iter().any(|v| v.0 == t) =>
            {
                None
            }
            [3, hi, lo, t]
                if u16::from_be_bytes([hi, lo]) == class_offset
                    && matches!(applet_callback(t), Some(4..=6))
                    && !virtuals.iter().any(|v| v.0 == t) =>
            {
                // The compact class table can omit inherited lifecycle methods.
                if framework_api::matches_method(
                    [
                        3,
                        imports.framework,
                        3,
                        applet_callback(t).ok_or(Error::Encoding)?,
                    ],
                    imports.java_lang,
                    lookup(ty)?,
                ) != Some(true)
                {
                    return Err(Error::Encoding);
                }
                None
            }
            [3, hi, lo, token] if u16::from_be_bytes([hi, lo]) == class_offset => Some(
                virtuals
                    .iter()
                    .find(|v| v.0 == token)
                    .ok_or(Error::Encoding)?
                    .1,
            ),
            [kind @ (3 | 4), hi, lo, token]
                if hi < 0x80 && helpers.contains_key(&u16::from_be_bytes([hi, lo])) =>
            {
                let owner = &helpers[&u16::from_be_bytes([hi, lo])];
                let info = if kind == 4 {
                    owner.parent.and_then(|p| helpers.get(&p))
                } else {
                    Some(owner)
                };
                let target = info.and_then(|class| class.virtuals.iter().find(|v| v.0 == token));
                let lookup_owner = if kind == 4 {
                    owner.declared_parent
                } else {
                    owner.offset
                };
                if equals_slot(lookup_owner) != Some(token) && target.is_none() {
                    let valid = if let Some((_, _, _, method)) = library_base(owner, token) {
                        method.matches_descriptor(lookup(ty)?, imports.java_lang)
                    } else if owner.extends_owner_pin {
                        lookup(ty)?
                            == pin_signature(
                                platform_slot(lookup_owner, token).ok_or(Error::Encoding)?,
                            )?
                    } else if owner.extends_card_exception {
                        lookup(ty)?
                            == reason_accessor_signature(
                                platform_slot(lookup_owner, token).ok_or(Error::Encoding)?,
                            )?
                    } else {
                        let token = platform_slot(lookup_owner, token).ok_or(Error::Encoding)?;
                        owner.extends_basic_service
                            && token <= if owner.extends_rmi_service { 19 } else { 18 }
                            && lookup(ty)? == service_signature(imports.framework, token)?
                    };
                    if !valid {
                        return Err(Error::Encoding);
                    }
                }
                target.map(|v| v.1)
            }
            _ => None,
        };
        if let Some(offset) = target {
            if matches!(entry[0], 4 | 6) && methods.get(offset).ok_or(Error::Encoding)? & 0x40 != 0
            {
                return Err(Error::Encoding);
            }
            let i = starts
                .binary_search_by_key(&offset, |s| s.0)
                .map_err(|_| Error::Encoding)?;
            let actual = usize::from(u16::from_be_bytes(*ty));
            if signatures[i] != actual {
                let lookup = |offset| {
                    types
                        .binary_search_by_key(&offset, |t| t.0)
                        .map_err(|_| Error::Encoding)
                };
                if types[lookup(actual)?].1 != types[lookup(signatures[i])?].1 {
                    return Err(Error::Encoding);
                }
            }
        }
    }
    // Use interface-token order for each receiver's dispatch table. Compare
    // original descriptors: several distinct Java types share a VM slot type.
    let linked: BTreeMap<usize, usize> = starts
        .iter()
        .filter_map(|(offset, entry)| {
            (matches!(entry, Entry::Method(_)) && !access.sibling_methods.contains(offset))
                .then_some(*offset)
        })
        .enumerate()
        .map(|(index, offset)| (offset, index))
        .collect();
    if class.0.remote.is_some() || !imports.applet_ancestors.is_empty() {
        let family_classes: Vec<_> = imports
            .applet_ancestors
            .iter()
            .map(|id| &helpers[id])
            .chain(core::iter::once(class.0))
            .collect();
        for (position, &info) in family_classes.iter().enumerate() {
            let owner = info.offset;
            for &(token, address) in &info.virtuals {
                let &(declaring, method) =
                    methods_by_address.get(&address).ok_or(Error::Encoding)?;
                let inherited = info.parent.and_then(|p| {
                    let t = info.token_map.parent_token(token)?;
                    helpers[&p].virtuals.iter().find(|v| v.0 == t)
                });
                if let Some(&(super_slot, super_address)) = inherited {
                    let index = linked.get(&super_address).copied();
                    table.applet_supers.insert((owner, super_slot), index);
                }
                if method[1] & 0x8a != 0 || (declaring == owner && method[0] != token) {
                    return Err(Error::Encoding);
                }
                if declaring != owner {
                    if inherited.map(|v| v.1) != Some(address) {
                        return Err(Error::Encoding);
                    }
                } else if let Some(&(_, overridden)) = inherited {
                    let (_, previous) =
                        methods_by_address.get(&overridden).ok_or(Error::Encoding)?;
                    if previous[1] & 0x10 != 0
                        || (previous[1] & 1 != 0 && method[1] & 1 == 0)
                        || lookup(&method[4..6])? != lookup(&previous[4..6])?
                    {
                        return Err(Error::Encoding);
                    }
                }
                let mut target_owner = info;
                let mut target_slot = token;
                for &child in &family_classes[position + 1..] {
                    let Some(next) = child.token_map.child_token(target_slot) else {
                        break;
                    };
                    target_owner = child;
                    target_slot = next;
                }
                let target = target_owner
                    .virtuals
                    .iter()
                    .find(|v| v.0 == target_slot)
                    .ok_or(Error::Encoding)?
                    .1;
                if methods.get(target).ok_or(Error::Encoding)? & 0x40 != 0 {
                    return Err(Error::Encoding);
                }
                if let Some(&index) = linked.get(&target) {
                    table.applet_virtuals.insert((owner, token), index);
                } else if !matches!(info.applet_callback(token), Some(4 | 6 | 7)) {
                    return Err(Error::Encoding);
                }
            }
        }
    }
    for (&owner, info) in helpers.iter().filter(|(_, info)| !info.extends_applet) {
        table.virtual_tokens.insert(owner, info.token_map.clone());
        table.helper_equals_slots.insert(owner, info.equals_slot);
        let is_abstract = classes[&owner].flags & 0x80 != 0;
        if is_abstract {
            table.abstract_helpers.insert(owner);
        }
        if info.parent.is_some()
            || imported_methods
                .class_imports
                .contains_key(&info.declared_parent)
        {
            table.helper_parents.insert(owner, info.declared_parent);
        }
        for &(token, address) in &info.virtuals {
            if !is_abstract && methods.get(address).ok_or(Error::Encoding)? & 0x40 != 0 {
                return Err(Error::Encoding);
            }
            let inherited = info.parent.and_then(|p| {
                helpers[&p]
                    .virtuals
                    .iter()
                    .find(|v| Some(v.0) == info.token_map.parent_token(token))
            });
            let declared = classes[&owner].methods.iter().find(|m| {
                m[0] == token && usize::from(u16::from_be_bytes([m[2], m[3]])) == address
            });
            if let Some(method) = declared {
                if let Some((_, defining_token, base, base_method)) = library_base(info, token) {
                    let visibility = method[1] & 7;
                    if base.virtuals[&defining_token].1
                        || !(visibility == 1
                            || visibility == 4 && base.protected_virtuals.contains(&defining_token))
                        || !base_method
                            .matches_descriptor(lookup(&method[4..6])?, imports.java_lang)
                    {
                        return Err(Error::Encoding);
                    }
                }
                if info.extends_owner_pin {
                    if let Some(native @ 1..=8) = platform_slot(owner, token) {
                        if !(method[1] & 7 == 1 || method[1] & 7 == 4 && matches!(native, 3 | 7))
                            || lookup(&method[4..6])? != pin_signature(native)?
                        {
                            return Err(Error::Encoding);
                        }
                    }
                }
                if info.extends_card_exception {
                    if let Some(native @ (1 | 2)) = platform_slot(owner, token) {
                        if method[1] & 7 != 1
                            || lookup(&method[4..6])? != reason_accessor_signature(native)?
                        {
                            return Err(Error::Encoding);
                        }
                    }
                }
                if info.extends_basic_service {
                    if let Some(native @ 1..=19) = platform_slot(owner, token) {
                        if (native == 19 && !info.extends_rmi_service)
                            || method[1] & 7 != 1
                            || lookup(&method[4..6])?
                                != service_signature(imports.framework, native)?
                        {
                            return Err(Error::Encoding);
                        }
                    }
                }
                if let Some(&(_, overridden)) = inherited {
                    let &(super_owner, super_method) =
                        methods_by_address.get(&overridden).ok_or(Error::Encoding)?;
                    if super_owner == owner
                        || super_method[1] & 0x10 != 0
                        || (super_method[1] & 1 != 0 && method[1] & 1 == 0)
                        || lookup(&method[4..6])? != lookup(&super_method[4..6])?
                    {
                        return Err(Error::Encoding);
                    }
                }
                let i = starts
                    .binary_search_by_key(&address, |s| s.0)
                    .map_err(|_| Error::Encoding)?;
                if !matches!(&starts[i].1, Entry::Method(sig) if sig.invocation == Invocation::HelperVirtual(owner,token))
                {
                    return Err(Error::Encoding);
                }
            } else if inherited.map(|v| v.1) != Some(address) {
                return Err(Error::Encoding);
            }
            table.helper_virtuals.insert(
                (owner, token),
                *linked.get(&address).ok_or(Error::Encoding)?,
            );
        }
    }
    for (owner, mappings, virtuals) in core::iter::once((None, interfaces, virtuals)).chain(
        helpers
            .iter()
            .filter(|(id, info)| !info.extends_applet || family(**id))
            .map(|(&owner, info)| (Some(owner), &info.interfaces, info.virtuals.as_slice())),
    ) {
        if mappings.shareable {
            let receiver = owner.filter(|id| !family(*id));
            table.implementations.insert(
                (receiver, u16::from_be_bytes([imports.framework, 2])),
                Vec::new(),
            );
        }
        // The concrete applet already inherits its ancestors' public slots.
        // Ordinary helper objects dispatch against their own class.
        let receiver = owner.filter(|id| !family(*id));
        let uninstall = mappings
            .uninstall
            .filter(|_| receiver == owner)
            .map(|token| {
                (
                    token,
                    imports.applet_event,
                    &[DescriptorType::Primitive(1)][..],
                )
            });
        let toolkit = mappings
            .process_toolkit
            .filter(|_| receiver.is_some())
            .map(|token| {
                (
                    token,
                    imports
                        .toolkit
                        .map(|p| u16::from_be_bytes([p, 8]))
                        .or_else(|| imports.sim_toolkit.map(|p| u16::from_be_bytes([p, 1]))),
                    if imports.toolkit.is_none() {
                        &[P(3), P(1)][..]
                    } else {
                        &[P(4), P(1)][..]
                    },
                )
            });
        use DescriptorType::Primitive as P;
        let process_data = mappings
            .process_data
            .into_iter()
            .enumerate()
            .filter(|_| receiver == owner)
            .filter_map(|(index, slot)| {
                let (class, signature): (_, &[DescriptorType]) = if index == 0 {
                    (0, &[P(11), P(4), P(4), P(1)])
                } else {
                    (8, &[P(11), P(4), P(4), P(11), P(4), P(4)])
                };
                Some((
                    slot?,
                    imports
                        .globalplatform
                        .map(|p| u16::from_be_bytes([p, class])),
                    signature,
                ))
            });
        for (token, interface, signature) in
            uninstall.into_iter().chain(toolkit).chain(process_data)
        {
            let interface = interface.ok_or(Error::Encoding)?;
            let (_, offset) = virtuals
                .iter()
                .find(|(t, _)| *t == token)
                .ok_or(Error::Encoding)?;
            let (_, method) = methods_by_address.get(offset).ok_or(Error::Encoding)?;
            if method[1] & 7 != 1 || lookup(&method[4..6])? != signature {
                return Err(Error::Encoding);
            }
            table.implementations.insert(
                (receiver, interface),
                alloc::vec![*linked.get(offset).ok_or(Error::Encoding)?],
            );
        }
        for (&iface, slots) in &mappings.declared {
            let declarations = match ImportedInterface::find(imports.external_interfaces, iface) {
                Some(import) => import.methods.as_ref().ok_or(Error::Unsupported)?,
                None => table.descriptors.get(&iface).ok_or(Error::Encoding)?,
            };
            if slots.len() != declarations.len() {
                return Err(Error::Encoding);
            }
            let mut targets = Vec::with_capacity(slots.len());
            for (&implementation, descriptor) in slots.iter().zip(declarations) {
                let Some(&(_, offset)) = virtuals.iter().find(|v| v.0 == implementation) else {
                    // A local class may implement an interface method with
                    // an imported BasicService callback inherited unchanged.
                    let implementation = owner
                        .and_then(|id| platform_slot(id, implementation))
                        .ok_or(Error::Encoding)?;
                    if owner.is_some_and(|id| helpers[&id].extends_basic_service)
                        && (1..=3).contains(&implementation)
                        && *descriptor == service_signature(imports.framework, implementation)?
                    {
                        let callback = if implementation == 2
                            && owner.is_some_and(|id| helpers[&id].extends_rmi_service)
                        {
                            3
                        } else {
                            usize::from(implementation - 1)
                        };
                        targets.push(linked.len() + callback);
                        continue;
                    }
                    return Err(Error::Unsupported);
                };
                let (_, declared) = methods_by_address.get(&offset).ok_or(Error::Encoding)?;
                if !matches!(declared[1], 1 | 0x11 | 0x41)
                    || lookup(&declared[4..6])? != descriptor.as_slice()
                {
                    return Err(Error::Encoding);
                }
                targets.push(*linked.get(&offset).ok_or(Error::Unsupported)?);
            }
            // There is one concrete applet receiver. When an ancestor declares
            // the interface, map its public slots through the leaf overrides.
            let receiver = if let Some(id) = owner.filter(|id| family(*id)) {
                for (target, &slot) in targets.iter_mut().zip(slots) {
                    *target = *table
                        .applet_virtuals
                        .get(&(id, slot))
                        .ok_or(Error::Encoding)?;
                }
                None
            } else {
                owner
            };
            match table.implementations.entry((receiver, iface)) {
                alloc::collections::btree_map::Entry::Occupied(previous)
                    if *previous.get() != targets =>
                {
                    return Err(Error::Encoding);
                }
                entry => {
                    entry.or_insert(targets);
                }
            }
        }
    }
    // A child inherits its parent's interface bindings even if its compact
    // class_info omits the interface. Each token still dispatches virtually.
    let method_tokens: BTreeMap<usize, (u16, u8)> = linked
        .iter()
        .map(|(offset, index)| {
            let (owner, desc) = methods_by_address[offset];
            (*index, (owner, desc[0]))
        })
        .collect();
    for (&owner, info) in helpers.iter().filter(|(_, info)| !info.extends_applet) {
        let Some(parent) = info.parent else { continue };
        let inherited = table
            .implementations
            .range((Some(parent), 0)..=(Some(parent), u16::MAX))
            .map(|(&(_, interface), methods)| {
                let methods = methods
                    .iter()
                    .map(|index| {
                        if *index >= linked.len() {
                            let native = [1, 2, 3, 2]
                                .get(*index - linked.len())
                                .ok_or(Error::Encoding)?;
                            return Ok(table
                                .helper_virtuals
                                .get(&(owner, *native))
                                .copied()
                                .unwrap_or(*index));
                        }
                        let (declaring, token) = method_tokens[index];
                        let slot = table
                            .dispatch_slot(owner, declaring, token)
                            .ok_or(Error::Encoding)?;
                        table
                            .helper_virtuals
                            .get(&slot)
                            .copied()
                            .ok_or(Error::Encoding)
                    })
                    .collect::<Result<Vec<_>>>()?;
                Ok((interface, methods))
            })
            .collect::<Result<Vec<_>>>()?;
        for (interface, methods) in inherited {
            let declared = table.implementations.entry((Some(owner), interface));
            match declared {
                alloc::collections::btree_map::Entry::Occupied(existing)
                    if existing.get() != &methods =>
                {
                    return Err(Error::Encoding);
                }
                _ => {
                    declared.or_insert(methods);
                }
            }
        }
    }
    // Inherited interface sets can exceed the per-class declaration count.
    // The verifier represents each receiver's interface intersection in 16 bits.
    for receiver in core::iter::once(None).chain(helpers.keys().copied().map(Some)) {
        if table
            .implementations
            .range((receiver, 0)..=(receiver, u16::MAX))
            .count()
            > 16
        {
            return Err(Error::Limit);
        }
    }
    helper_fields.retain(|owner, _| !helpers[owner].extends_applet);
    for (&owner, fields) in &helper_fields {
        let start = field_bases.get(&owner).copied().unwrap_or(0);
        table.helper_field_ranges.insert(owner, start..fields.len());
    }
    Ok(DescribedFields {
        helper_fields,
        instance: field_types,
        statics: static_fields,
        access,
        exported_interfaces: classes
            .values()
            .filter(|class| {
                class.token != 0xff && imports.interfaces.binary_search(&class.offset).is_ok()
            })
            .map(|class| (class.token, class.offset))
            .collect(),
    })
}
