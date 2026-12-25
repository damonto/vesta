//! Read class components and resolve the entry points of each selected applet.
use super::*;

pub(super) struct ClassInfo {
    pub(super) remote: Option<remote::Class>,
    pub(super) declared_parent: u16,
    pub(super) extends_card_exception: bool,
    pub(super) extends_owner_pin: bool,
    pub(super) extends_basic_service: bool,
    pub(super) extends_rmi_service: bool,
    pub(super) extends_applet: bool,
    pub(super) parent: Option<u16>,
    pub(super) public_slots: u8,
    pub(super) cap22_slots: u8,
    pub(super) equals_slot: Option<u8>,
    pub(super) applet_slots: [Option<u8>; 8],
    pub(super) token_map: crate::jcvm::VirtualTokens,
    // End of the tables physically present in this class (§6.9.2.3).
    // A table containing only overrides can end below the inherited slot count.
    table_ends: [u8; 2],
    implemented_interfaces: Vec<[u8; 2]>,
    pub(super) offset: u16,
    pub(super) field_count: u8,
    total_field_cells: usize,
    pub(super) first_ref: usize,
    pub(super) ref_count: usize,
    pub(super) interfaces: Interfaces,
    pub(super) virtuals: Vec<(u8, usize)>,
}
impl ClassInfo {
    pub(super) fn applet_callback(&self, slot: u8) -> Option<u8> {
        self.applet_slots
            .iter()
            .position(|&v| v == Some(slot))
            .map(|i| i as u8)
    }

    pub(super) fn applet_slot(&self, callback: u8) -> Option<u8> {
        self.applet_slots[usize::from(callback)]
    }

    pub(super) fn virtual_offset(&self, slot: u8) -> Option<usize> {
        self.virtuals.iter().find(|v| v.0 == slot).map(|v| v.1)
    }

    pub(super) fn callback(&self, native: u8) -> Option<(u8, usize)> {
        let slot = self.applet_slot(native)?;
        Some((slot, self.virtual_offset(slot)?))
    }

    pub(super) fn read(
        input: &mut &[u8],
        header: &[u8],
        offset: u16,
        minor: u8,
        framework: u8,
        extensions: InterfaceImports<'_>,
        superclass: Option<&Self>,
    ) -> Result<Self> {
        let field_count = header[3];
        let declared_parent = u16::from_be_bytes([header[1], header[2]]);
        let imported_parent = extensions
            .library_classes
            .and_then(|classes| classes.get(&declared_parent));
        let inherited_cells = superclass.map_or_else(
            || imported_parent.map_or(0, |parent| parent.fields.len()),
            |parent| parent.total_field_cells,
        );
        let total_field_cells = inherited_cells + usize::from(field_count);
        if total_field_cells > usize::from(u8::MAX) {
            return Err(Error::Encoding);
        }
        let first_ref = usize::from(header[4]);
        let ref_count = usize::from(header[5]);
        if (ref_count == 0 && first_ref != 255)
            || (ref_count != 0 && first_ref + ref_count > usize::from(field_count))
        {
            return Err(Error::Encoding);
        }
        let direct_applet = header[1..3] == [framework, 3];
        let applet = direct_applet || superclass.is_some_and(|class| class.extends_applet);
        let direct_service = extensions.framework_service == Some(header[1]) && header[2] == 3;
        let direct_rmi = extensions.framework_service == Some(header[1]) && header[2] == 4;
        let extends_rmi_service = direct_rmi || superclass.is_some_and(|c| c.extends_rmi_service);
        let extends_basic_service =
            direct_service || direct_rmi || superclass.is_some_and(|c| c.extends_basic_service);
        let direct_exception = (header[1] == framework && matches!(header[2], 4 | 5 | 7 | 11..=15))
            || extensions
                .reason_exception_classes
                .contains(&Some(declared_parent));
        let extends_card_exception =
            direct_exception || superclass.is_some_and(|c| c.extends_card_exception);
        let direct_pin = header[1..3] == [framework, 9];
        let extends_owner_pin = direct_pin || superclass.is_some_and(|c| c.extends_owner_pin);
        let inherited = if let Some(slots) =
            engine_slots(extensions.security, extensions.crypto, declared_parent)
        {
            slots
        } else if Some(header[1]) == extensions.tlv && header[2] <= 1 {
            // BERTLV exports virtual slots 0..5, BERTag exports 0..7.
            if header[2] == 0 {
                6
            } else {
                8
            }
        } else if direct_pin {
            9
        } else if direct_applet {
            8
        } else if direct_exception {
            3
        } else if direct_rmi {
            20
        } else if direct_service {
            19
        } else {
            superclass.map_or_else(
                || {
                    imported_parent.map_or(1, |parent| {
                        if minor < 3 {
                            parent.cap22_slots
                        } else {
                            parent.public_slots
                        }
                    })
                },
                |c| {
                    if minor < 3 {
                        c.cap22_slots
                    } else {
                        c.public_slots
                    }
                },
            )
        };
        let is_remote = header[0] & 0x20 != 0;
        if is_remote && minor < 2 {
            return Err(Error::Unsupported);
        }
        if header[0] & 0x90 != 0
            || (header[8] != 0 && superclass.is_none())
            || if direct_applet && minor < 3 {
                !matches!(header[6], 0 | 4..=7) && !(extensions.applet_events && header[6] == 8)
            } else {
                header[6] > inherited
            }
        {
            return Err(Error::Unsupported);
        }
        let mut virtuals = Vec::new();
        let mut external_slots = Vec::new();
        for (base, count, namespace) in [(header[6], header[7], 0), (header[8], header[9], 0x80)] {
            for slot in 0..count {
                let token = base
                    .checked_add(slot)
                    .filter(|t| *t < 128)
                    .ok_or(Error::Encoding)?;
                let offset = word(input)?;
                if offset == 0xffff {
                    // JCVM §6.9.2.3 reserves FFFF for methods implemented in
                    // an imported package (for example BasicService or Object).
                    // A local override, including an abstract declaration,
                    // must carry its Method component offset.
                    if namespace != 0 {
                        return Err(Error::Encoding);
                    }
                    external_slots.push(token);
                } else {
                    virtuals.push((namespace | token, offset));
                }
            }
        }
        let mut interfaces = Interfaces::read(input, header[0] & 15, framework, extensions)?;
        let public_slots = header[6]
            .checked_add(header[7])
            .filter(|&n| n <= 128)
            .ok_or(Error::Encoding)?;
        let package_end = header[8]
            .checked_add(header[9])
            .filter(|&n| n <= 128)
            .ok_or(Error::Encoding)?;
        if let Some(parent) = superclass {
            // A same-package class is converted with its parent. In compact
            // 2.3 its two tables must cover the inherited token ranges.
            if minor == 3
                && (public_slots < parent.table_ends[0]
                    || package_end < parent.table_ends[1]
                    || header[8] > parent.table_ends[1])
            {
                return Err(Error::Encoding);
            }
            if (header[7] == 0 && header[6] != parent.table_ends[0])
                || (header[9] == 0 && header[8] != parent.table_ends[1])
            {
                return Err(Error::Encoding);
            }
        }
        let remote = is_remote.then(|| remote::Class::read(input)).transpose()?;
        let (token_map, cap22_slots) = if minor == 3 {
            read_token_mapping(input, public_slots, inherited)?
        } else {
            (
                crate::jcvm::VirtualTokens::identity(inherited),
                public_slots.max(inherited),
            )
        };
        let mut implemented_interfaces = superclass
            .map(|parent| parent.implemented_interfaces.clone())
            .unwrap_or_default();
        for reference in &interfaces.references {
            if !implemented_interfaces.contains(reference) {
                implemented_interfaces.push(*reference);
            }
        }
        if implemented_interfaces.len() > 15 {
            return Err(Error::Encoding);
        }
        interfaces.shareable |= superclass.is_some_and(|class| class.interfaces.shareable);
        if (header[0] & 0x40 != 0) != interfaces.shareable {
            return Err(Error::Encoding);
        }
        // Descriptor references describe this class; runtime marker semantics
        // also include interfaces inherited through its superclass.
        interfaces.extended |= superclass.is_some_and(|class| class.interfaces.extended);
        if let Some([a, b]) = superclass.and_then(|class| class.interfaces.multi) {
            let inherited = [
                token_map.child_token(a).ok_or(Error::Encoding)?,
                token_map.child_token(b).ok_or(Error::Encoding)?,
            ];
            if interfaces
                .multi
                .replace(inherited)
                .is_some_and(|slots| slots != inherited)
            {
                return Err(Error::Encoding);
            }
        }
        if let Some(parent) = superclass {
            let inherit = |target: &mut Option<u8>, inherited| -> Result<()> {
                if let Some(slot) = inherited {
                    let slot = token_map.child_token(slot).ok_or(Error::Encoding)?;
                    if target
                        .replace(slot)
                        .is_some_and(|previous| previous != slot)
                    {
                        return Err(Error::Encoding);
                    }
                }
                Ok(())
            };
            inherit(&mut interfaces.uninstall, parent.interfaces.uninstall)?;
            inherit(
                &mut interfaces.process_toolkit,
                parent.interfaces.process_toolkit,
            )?;
            for (slot, inherited) in interfaces
                .process_data
                .iter_mut()
                .zip(parent.interfaces.process_data)
            {
                inherit(slot, inherited)?;
            }
        }
        for (index, slot) in interfaces.process_data.iter().enumerate() {
            if slot.is_some_and(|s| {
                interfaces.process_data[..index].contains(&Some(s))
                    || interfaces.multi.is_some_and(|slots| slots.contains(&s))
                    || interfaces.uninstall == Some(s)
                    || interfaces.process_toolkit == Some(s)
            }) {
                return Err(Error::Encoding);
            }
        }
        if interfaces.uninstall.is_some_and(|token| {
            interfaces.multi.is_some_and(|slots| slots.contains(&token))
                || interfaces.process_toolkit == Some(token)
        }) {
            return Err(Error::Encoding);
        }
        if !applet && (interfaces.multi.is_some() || interfaces.extended) {
            return Err(Error::Unsupported);
        }
        // Interface slot numbers belong to the implementing class. A local
        // callback cannot simultaneously override an unrelated Applet method.
        let applet_slots = core::array::from_fn(|native| {
            let parent = superclass.map_or(Some(native as u8), |p| p.applet_slots[native]);
            token_map.child_token(parent?)
        });
        let reserved = |slot| {
            if applet {
                applet_slots.contains(&Some(slot))
            } else {
                slot == 0
            }
        };
        if interfaces
            .process_data
            .iter()
            .flatten()
            .copied()
            .chain(interfaces.uninstall)
            .chain(interfaces.multi.into_iter().flatten())
            .any(reserved)
        {
            return Err(Error::Encoding);
        }
        if interfaces.process_toolkit.is_some_and(reserved) {
            return Err(Error::Unsupported);
        }
        for token in external_slots {
            let parent_token = token_map.parent_token(token).ok_or(Error::Encoding)?;
            if superclass.is_some_and(|p| p.virtuals.iter().any(|v| v.0 == parent_token)) {
                return Err(Error::Encoding);
            }
        }
        if applet
            && virtuals
                .iter()
                .any(|&(slot, _)| applet_slots[1..4].contains(&Some(slot)))
        {
            return Err(Error::Unsupported);
        }
        if let Some(parent) = superclass {
            // A shortened table inherits any omitted slots directly.
            for &(token, address) in &parent.virtuals {
                if let Some(token) = token_map
                    .child_token(token)
                    .filter(|&t| !virtuals.iter().any(|v| v.0 == t))
                {
                    virtuals.push((token, address));
                }
            }
        }
        let parent_equals = superclass
            .map(|parent| parent.equals_slot)
            .or_else(|| imported_parent.map(|parent| parent.equals_slot))
            .unwrap_or(Some(0));
        Ok(Self {
            applet_slots,
            equals_slot: parent_equals.and_then(|slot| token_map.child_token(slot)),
            remote,
            declared_parent,
            extends_card_exception,
            extends_owner_pin,
            extends_basic_service,
            extends_rmi_service,
            extends_applet: applet,
            parent: superclass.map(|c| c.offset),
            cap22_slots,
            token_map,
            public_slots: if minor == 3 {
                public_slots
            } else {
                public_slots.max(inherited)
            },
            table_ends: [public_slots, package_end],
            implemented_interfaces,
            offset,
            field_count,
            total_field_cells,
            first_ref,
            ref_count,
            interfaces,
            virtuals,
        })
    }
}

pub(super) fn read_token_mapping(
    input: &mut &[u8],
    count: u8,
    inherited: u8,
) -> Result<(crate::jcvm::VirtualTokens, u8)> {
    let entries = bytes(input, usize::from(count))?;
    let mut previous = None;
    for &token in entries.iter().filter(|&&t| t != 0xff) {
        if token >= inherited || previous.is_some_and(|p| token <= p) {
            return Err(Error::Encoding);
        }
        previous = Some(token);
    }
    let limit = bytes(input, 1)?[0];
    if limit > count {
        return Err(Error::Encoding);
    }
    Ok((crate::jcvm::VirtualTokens::explicit(entries), limit))
}

pub(super) struct Classes {
    pub(super) remote_names: BTreeMap<u16, Vec<u8>>,
    pub(super) remote_signatures: BTreeMap<u16, Vec<DescriptorType>>,

    pub(super) applet: ClassInfo,
    pub(super) applet_ancestors: Vec<u16>,
    pub(super) helpers: BTreeMap<u16, ClassInfo>,
    pub(super) interface_ids: Vec<u16>,
    pub(super) parents: BTreeMap<u16, Vec<u16>>,
}

// Read only the install method's declaring class from the Descriptor. The full
// pass checks signatures, access, class tokens and exact method boundaries.
pub(super) fn install_owners(
    mut descriptor: &[u8],
    modules: &[(&[u8], usize)],
) -> Result<Vec<u16>> {
    let mut declarations = BTreeMap::new();
    for _ in 0..bytes(&mut descriptor, 1)?[0] {
        let header = bytes(&mut descriptor, 9)?;
        let owner = u16::from_be_bytes([header[2], header[3]]);
        let fields = usize::from(u16::from_be_bytes([header[5], header[6]]));
        let methods = usize::from(u16::from_be_bytes([header[7], header[8]]));
        bytes(&mut descriptor, usize::from(header[4]) * 2 + fields * 7)?;
        for method in bytes(&mut descriptor, methods * 12)?.as_chunks::<12>().0 {
            if method[1] & 0xc9 == 9 {
                let offset = usize::from(u16::from_be_bytes([method[2], method[3]]));
                declarations.insert(offset, owner);
            }
        }
    }
    let owners: Vec<_> = modules
        .iter()
        .map(|(_, offset)| declarations.get(offset).copied().ok_or(Error::Encoding))
        .collect::<Result<_>>()?;
    if owners.iter().collect::<BTreeSet<_>>().len() != owners.len() {
        return Err(Error::Encoding);
    }
    Ok(owners)
}

pub(super) fn read_interface(
    input: &mut &[u8],
    offset: u16,
    framework: Option<u8>,
    extensions: InterfaceImports<'_>,
) -> Result<(Vec<u16>, Option<Vec<u8>>)> {
    let marker = framework.map(|p| u16::from_be_bytes([p, 2]));
    let remote_marker = extensions.rmi.map(|p| u16::from_be_bytes([p, 0]));
    let applet_event = framework
        .filter(|_| extensions.applet_events)
        .map(|p| u16::from_be_bytes([p, 18]));
    let flags = bytes(input, 1)?[0];
    if flags & 0x10 != 0 {
        return Err(Error::Unsupported);
    }
    let count = usize::from(flags & 0xf);
    if count == 15 {
        return Err(Error::Encoding);
    }
    let mut ancestors = Vec::with_capacity(count);
    for id in bytes(input, count * 2)?.as_chunks::<2>().0 {
        let id = u16::from_be_bytes(*id);
        if id >= 0x8000
            && Some(id) != marker
            && !(Some(id.to_be_bytes()[0]) == extensions.usim_access && id.to_be_bytes()[1] <= 1)
            && Some(id) != remote_marker
            && !extensions
                .imported_parents
                .is_some_and(|p| p.contains_key(&id))
            && Some(id) != applet_event
            && !(Some(id.to_be_bytes()[0]) == extensions.framework_service
                && id.to_be_bytes()[1] <= 2)
        {
            return Err(Error::Unsupported);
        }
        // JCVM §6.9 orders local superinterfaces before their subinterfaces.
        if (offset..0x8000).contains(&id) || ancestors.contains(&id) {
            return Err(Error::Encoding);
        }
        ancestors.push(id);
    }
    if (flags & 0x40 != 0) != marker.is_some_and(|m| ancestors.contains(&m)) {
        return Err(Error::Encoding);
    }
    let is_remote = flags & 0x20 != 0;
    if is_remote != remote_marker.is_some_and(|m| ancestors.contains(&m)) {
        return Err(Error::Encoding);
    }
    if is_remote {
        return Ok((ancestors, Some(remote::read_name(input)?)));
    }
    Ok((ancestors, None))
}

pub(super) struct ClassComponent {
    pub(super) remote_names: BTreeMap<u16, Vec<u8>>,
    pub(super) remote_signatures: BTreeMap<u16, Vec<DescriptorType>>,
    pub(super) classes: BTreeMap<u16, ClassInfo>,
    pub(super) interface_ids: Vec<u16>,
    pub(super) parents: BTreeMap<u16, Vec<u16>>,
}

pub(super) fn read_class_component(
    mut input: &[u8],
    minor: u8,
    framework: u8,
    java_lang: Option<u8>,
    extensions: InterfaceImports<'_>,
) -> Result<ClassComponent> {
    let size = input.len();
    let remote_signatures = if minor >= 2 {
        remote::read_signatures(&mut input)?
    } else {
        BTreeMap::new()
    };
    let mut remote_names = BTreeMap::new();
    let remote_marker = extensions.rmi.map(|p| u16::from_be_bytes([p, 0]));
    let mut interface_ids = Vec::new();
    let marker = u16::from_be_bytes([framework, 2]);
    let mut parents = BTreeMap::from([(marker, Vec::new())]);
    if let Some(id) = remote_marker {
        parents.insert(id, Vec::new());
    }
    let applet_event = extensions
        .applet_events
        .then_some(u16::from_be_bytes([framework, 18]));
    if let Some(event) = applet_event {
        parents.insert(event, Vec::new());
    }
    if let Some(package) = extensions.gp_personalization {
        for class in [0, 2, 4, 8] {
            parents.insert(u16::from_be_bytes([package, class]), alloc::vec![marker]);
        }
    }
    if let Some(interface) = extensions.toolkit_interface {
        parents.insert(interface, alloc::vec![marker]);
    }
    if let Some(package) = extensions.framework_service {
        let service = u16::from_be_bytes([package, 0]);
        parents.insert(service, Vec::new());
        for token in [1, 2] {
            parents.insert(u16::from_be_bytes([package, token]), alloc::vec![service]);
        }
    }
    let mut classes = BTreeMap::<u16, ClassInfo>::new();
    while !input.is_empty() {
        if classes.len() + interface_ids.len() >= usize::from(u8::MAX) {
            return Err(Error::Encoding);
        }
        // The high bit of a compact class_ref selects the external form.
        let offset = u16::try_from(size - input.len()).map_err(|_| Error::Encoding)?;
        if offset & 0x8000 != 0 {
            return Err(Error::Encoding);
        }
        if input[0] & 0x80 != 0 {
            if !classes.is_empty() {
                return Err(Error::Encoding);
            }
            let (ancestors, name) =
                read_interface(&mut input, offset, Some(framework), extensions)?;
            if let Some(name) = name {
                if minor < 2 {
                    return Err(Error::Encoding);
                }
                remote_names.insert(offset, name);
            }
            parents.insert(offset, ancestors);
            interface_ids.push(offset);
            continue;
        }
        let header = bytes(&mut input, 10)?;

        let parent_offset = u16::from_be_bytes([header[1], header[2]]);
        let superclass = if parent_offset < 0x8000 {
            Some(classes.get(&parent_offset).ok_or(Error::Encoding)?)
        } else if extensions
            .library_classes
            .and_then(|classes| classes.get(&parent_offset))
            .is_some_and(|c| !c.final_class)
            || (header[1] == framework && matches!(header[2], 3..=5 | 7 | 9 | 11..=15))
            || engine_slots(extensions.security, extensions.crypto, parent_offset).is_some()
            || Some(parent_offset) == extensions.io_exception_class
            || extensions
                .reason_exception_classes
                .contains(&Some(parent_offset))
            || (Some(header[1]) == java_lang && matches!(header[2], 0..=11))
            || (Some(header[1]) == extensions.tlv && header[2] <= 1)
            || (Some(header[1]) == extensions.framework_service && matches!(header[2], 3..=5))
        {
            None
        } else {
            return Err(Error::Unsupported);
        };
        let class = ClassInfo::read(
            &mut input, header, offset, minor, framework, extensions, superclass,
        )?;
        {
            let declared = &class.interfaces.references;
            for reference in declared {
                let id = u16::from_be_bytes(*reference);
                let ancestors = parents
                    .get(&id)
                    .or_else(|| extensions.imported_parents?.get(&id));
                if ancestors
                    .is_some_and(|ids| ids.iter().any(|id| !declared.contains(&id.to_be_bytes())))
                {
                    return Err(Error::Encoding);
                }
            }
        }
        classes.insert(offset, class);
    }
    // JCVM §6.9 reserves the signature pool for packages defining remote types.
    if !remote_signatures.is_empty()
        && remote_names.is_empty()
        && classes.values().all(|class| class.remote.is_none())
    {
        return Err(Error::Encoding);
    }
    // JCVM 6.9.2 lists every direct and indirect superinterface. Requiring
    // closure and excluding self above also rejects cycles.
    for ancestors in parents.values() {
        for parent in ancestors {
            if !parents
                .get(parent)
                .or_else(|| extensions.imported_parents?.get(parent))
                .ok_or(Error::Encoding)?
                .iter()
                .all(|id| ancestors.contains(id))
            {
                return Err(Error::Encoding);
            }
        }
    }
    Ok(ClassComponent {
        remote_names,
        remote_signatures,
        classes,
        interface_ids,
        parents,
    })
}
pub(super) fn select_applet(
    component: ClassComponent,
    owners: &[u16],
    selected: usize,
) -> Result<Classes> {
    let ClassComponent {
        remote_names,
        remote_signatures,
        mut classes,
        interface_ids,
        parents,
    } = component;
    let mut applet_ancestors = Vec::new();
    // All classes on a receiver's inheritance chain are checked together.
    // Reject unlisted applet branches: every excluded method must be checked
    // by another exported applet's link pass.
    let mut covered = BTreeSet::new();
    let fallback;
    let owners = if owners.is_empty() {
        fallback = [classes
            .values()
            .rev()
            .find(|c| c.extends_applet)
            .ok_or(Error::Encoding)?
            .offset];
        &fallback
    } else {
        owners
    };
    for &leaf in owners {
        let mut next = Some(leaf);
        while let Some(owner) = next {
            let info = classes
                .get(&owner)
                .filter(|c| c.extends_applet)
                .ok_or(Error::Encoding)?;
            if !covered.insert(owner) {
                break;
            }
            next = info.parent;
        }
    }
    if classes
        .values()
        .any(|info| info.extends_applet && !covered.contains(&info.offset))
    {
        return Err(Error::Unsupported);
    }
    // JCRE 4.3 requires uniform multiselection capability within a CAP.
    if owners.windows(2).any(|pair| {
        classes[&pair[0]].interfaces.multi.is_some() != classes[&pair[1]].interfaces.multi.is_some()
    }) {
        return Err(Error::Encoding);
    }
    let applet = classes.remove(&owners[selected]).ok_or(Error::Encoding)?;
    let mut next = applet.parent;
    while let Some(owner) = next {
        applet_ancestors.push(owner);
        next = classes[&owner].parent;
    }
    applet_ancestors.reverse();
    Ok(Classes {
        remote_names,
        remote_signatures,

        applet,
        applet_ancestors,
        helpers: classes,
        interface_ids,
        parents,
    })
}
