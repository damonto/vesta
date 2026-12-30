//! Resolve virtual dispatch and interface inheritance across packages.
use super::*;

#[derive(Default)]
pub(crate) struct InterfaceTable {
    pub library_resources: Option<Shared<ResourceDirectory>>,
    /// Class describes the applet reference slots but omits their exact types.
    pub stripped_local_reference_fields: bool,
    /// Framework class reference when this CAP uses AppletEvent.
    pub applet_event: Option<u16>,
    pub shareable: u16,
    pub ordinary_interfaces: alloc::collections::BTreeSet<u16>,
    pub library_interface_signatures: bool,
    pub library_array_covariance: bool,
    pub library_indirect_types: bool,
    pub library_class_array_signatures: bool,
    /// Package-visible virtual method bodies, addressed by runtime class token and private virtual token.
    pub local_virtual_methods: Option<Shared<BTreeMap<(u8, u8), usize>>>,
    /// Package-visible classes have runtime identities but no external CAP tokens.
    pub hidden_classes: BTreeMap<u8, Shared<LibraryClass>>,
    pub class_exports: BTreeMap<u8, Shared<LibraryClass>>,
    /// Public types whose identity is only needed when an importing CAP names them.
    pub type_only_exports: BTreeMap<u8, Shared<LibraryClass>>,
    /// Public instance fields of exported classes with no linked instance methods
    /// or constructors. Unused pool entries may still name these fields.
    pub unlinked_instance_fields: alloc::collections::BTreeSet<(u8, u8)>,
    /// Virtual references in a library's own package-token namespace.
    pub virtual_dependencies: alloc::collections::BTreeSet<(u16, u8)>,
    pub bound_static_calls: alloc::collections::BTreeSet<(u16, u8)>,
    pub dependency_static_targets: BTreeMap<(u16, u8), Shared<ScalarMethod>>,
    pub constructed_dependencies: alloc::collections::BTreeSet<u16>,
    /// Default implementations bound to the executing applet's type namespace.
    pub dependency_virtual_targets: BTreeMap<(u16, u8), Shared<ScalarMethod>>,
    pub class_imports: BTreeMap<u16, Shared<LibraryClass>>,
    pub static_exports: BTreeMap<(u8, u8), Shared<ScalarMethod>>,
    pub scalar_fields: Option<Shared<LibraryFields>>,
    pub field_exports: BTreeMap<(u8, u8), usize>,
    pub field_imports: ImportedFields,
    /// Library field component IDs in this client's namespace, by defining package.
    pub library_field_components: BTreeMap<Shared<[u8]>, BTreeMap<u16, u16>>,
    pub static_imports: BTreeMap<(u16, u8), Shared<ScalarMethod>>,
    /// Provider class offsets and dependency package tokens, before client relocation.
    pub library_class_tokens: Shared<BTreeMap<u16, u8>>,
    pub library_type_imports: BTreeMap<u8, Shared<[u8]>>,
    pub static_dependencies: alloc::collections::BTreeSet<Shared<[u8]>>,
    /// Export class token to local Class component offset.
    pub exported: BTreeMap<u8, u16>,
    /// Exact CAP method descriptors retained for externally visible interfaces.
    pub descriptors: BTreeMap<u16, Vec<Vec<crate::cap::DescriptorType>>>,
    /// Imported class reference to defining package AID and Class component offset.
    pub imported: BTreeMap<u16, (Shared<[u8]>, u16)>,
    /// Per-declaring-class slots in the single concrete applet instance.
    pub applet_field_ranges: BTreeMap<u16, core::ops::Range<usize>>,
    /// Concrete destination of a virtual call through a family class.
    pub applet_native_slots: BTreeMap<u16, [Option<u8>; 8]>,
    pub applet_equals: Option<usize>,
    pub applet_virtuals: BTreeMap<(u16, u8), usize>,
    /// A local super implementation is either an internal program or the
    /// selected lifecycle callback (which is stored separately).
    pub applet_supers: BTreeMap<(u16, u8), Option<usize>>,
    pub tlv_package: Option<u8>,
    pub string_package: Option<u8>,
    pub util_package: Option<u8>,
    pub uicc_system_package: Option<u8>,
    pub suspend_resume_package: Option<u8>,
    pub toolkit_package: Option<u8>,
    pub sim_toolkit_package: Option<u8>,
    pub toolkit_interface: Option<u16>,
    pub usat_package: Option<u8>,
    pub dispatcher_class: Option<u16>,
    pub remote_interfaces: BTreeMap<u16, rmi::InterfaceName>,
    pub remote_classes: BTreeMap<u16, rmi::RemoteClass>,
    pub rmi_package_name: Vec<u8>,
    pub remote_applet_class: Option<u16>,
    pub remote_marker: Option<u16>,
    pub helper_field_ranges: BTreeMap<u16, core::ops::Range<usize>>,
    pub owner_pin_slots: BTreeMap<u16, usize>,
    pub rmi_service_offsets: BTreeMap<u16, usize>,
    pub java_lang: Option<u8>,
    pub framework: Option<u8>,
    pub service_exception_class: Option<u16>,
    pub remote_exception_class: Option<u16>,
    pub io_exception_class: Option<u16>,
    pub aid_class: Option<u16>,
    pub static_aids: aid::StaticLayout,
    pub static_arrays: Vec<StaticArray>,
    /// Static slot to private heap root for instance-owned native interfaces.
    pub native_static_roots: BTreeMap<usize, usize>,
    /// Native classes whose identity can outlive a call through a static field.
    pub package_natives: alloc::collections::BTreeSet<u16>,
    pub object_fields: Vec<usize>,
    pub array_fields: Vec<usize>,
    pub applet_family: Vec<u16>,
    pub array_components: BTreeMap<u16, MethodType>,
    pub suci_package: Option<u8>,
    pub geo_package: Option<u8>,
    pub sim_view_class: Option<u16>,
    pub file_view_class: Option<u16>,
    pub admin_file_view_class: Option<u16>,
    pub registry_class: Option<u16>,
    pub gp_registry_class: Option<u16>,
    pub duration_class: Option<u16>,
    pub counter_class: Option<u16>,
    pub security_package: Option<u8>,
    pub cipher_class: Option<u16>,
    pub big_number_class: Option<u16>,
    pub abstract_helpers: alloc::collections::BTreeSet<u16>,
    pub helper_parents: BTreeMap<u16, u16>,
    pub(crate) library_ancestry: Option<Shared<crate::cap::RuntimeParents>>,
    pub helper_virtuals: BTreeMap<(u16, u8), usize>,
    pub helper_equals_slots: BTreeMap<u16, Option<u8>>,
    pub library_equals_methods: BTreeMap<u16, usize>,
    pub virtual_tokens: BTreeMap<u16, VirtualTokens>,
    pub parents: BTreeMap<u16, Vec<u16>>,
    pub methods: BTreeMap<(u16, u8), MethodSignature>,
    pub implementations: BTreeMap<(Option<u16>, u16), Vec<usize>>,
}

/// VM 3.1 §6.9.2.7. Entries name direct superclass tokens in the
/// subclass namespace. Package-visible tokens retain their own namespace.
#[derive(Clone, Default)]
pub(crate) struct VirtualTokens {
    inherited: u8,
    mapping: Option<Shared<[u8]>>,
}

impl VirtualTokens {
    pub(crate) fn identity(inherited: u8) -> Self {
        Self {
            inherited,
            mapping: None,
        }
    }

    pub(crate) fn explicit(entries: &[u8]) -> Self {
        Self {
            inherited: 0,
            mapping: Some(entries.into()),
        }
    }

    pub(crate) fn parent_token(&self, child: u8) -> Option<u8> {
        if child >= 128 {
            return Some(child);
        }
        match &self.mapping {
            Some(entries) => entries
                .get(usize::from(child))
                .copied()
                .filter(|&t| t != 0xff),
            None => (child < self.inherited).then_some(child),
        }
    }

    pub(crate) fn child_token(&self, parent: u8) -> Option<u8> {
        if parent >= 128 {
            return Some(parent);
        }
        match &self.mapping {
            Some(entries) => entries.iter().position(|&t| t == parent).map(|i| i as u8),
            None => (parent < self.inherited).then_some(parent),
        }
    }
}

impl InterfaceTable {
    pub(crate) fn initialized_digest_class(&self) -> Option<u16> {
        self.security_package
            .map(|package| u16::from_be_bytes([package, 26]))
    }

    pub(crate) fn static_array_prefix<'a, T>(&self, image: &'a [T]) -> &'a [T] {
        &image[..self
            .static_arrays
            .first()
            .map_or(image.len(), |root| root.start)]
    }

    // Package array references use one-based indices into the fixed roots
    // present in the same order in every instance heap. Zero is null.
    pub(crate) fn valid_static_array(&self, ty: FieldType, reference: i16) -> bool {
        reference == 0
            || usize::try_from(reference)
                .ok()
                .and_then(|word| word.checked_sub(1))
                .and_then(|id| self.static_arrays.get(id))
                .is_some_and(|root| root.ty == ty)
    }

    pub(super) fn tokens(&self, class: u16) -> Option<&VirtualTokens> {
        self.virtual_tokens
            .get(&class)
            .or_else(|| Some(&self.class_imports.get(&class)?.token_map))
    }

    /// Translate the referenced slot toward the receiver. If a subclass
    /// cannot name a method added to a newer superclass, lookup resumes at
    /// the closest ancestor with a corresponding token (§7.5.57.1).
    pub(crate) fn dispatch_slot(&self, receiver: u16, owner: u16, token: u8) -> Option<(u16, u8)> {
        let mut path = Vec::new();
        let mut class = receiver;
        while class != owner {
            path.push(class);
            class = self.helper_parent(class)?;
        }
        let mut slot = token;
        for child in path.into_iter().rev() {
            if let Some(map) = self.tokens(child) {
                let Some(next) = map.child_token(slot) else {
                    break;
                };
                slot = next;
            }
            class = child;
        }
        Some((class, slot))
    }

    pub(crate) fn equals_slot(&self, class: u16) -> Option<u8> {
        self.helper_equals_slots
            .get(&class)
            .copied()
            .or_else(|| {
                self.class_imports
                    .get(&class)
                    .map(|definition| definition.equals_slot)
            })
            .unwrap_or(Some(0))
    }

    pub(crate) fn helper_equals(&self, class: u16) -> Option<&usize> {
        core::iter::successors(Some(class), |c| self.helper_parent(*c)).find_map(|owner| {
            self.helper_virtuals
                .get(&(owner, self.equals_slot(owner)?))
                .or_else(|| self.library_equals_methods.get(&owner))
        })
    }

    pub(super) fn applet_native_token(&self, owner: u16, token: u8) -> Option<u8> {
        self.applet_native_slots
            .get(&owner)
            .map_or(Some(token), |slots| {
                slots
                    .iter()
                    .position(|slot| *slot == Some(token))
                    .map(|i| i as u8)
            })
    }

    pub(super) fn platform_token(&self, mut class: u16, mut token: u8) -> Option<u8> {
        while class < 0x8000 {
            token = self.tokens(class)?.parent_token(token)?;
            class = self.helper_parent(class)?;
        }
        Some(token)
    }

    pub(crate) fn platform_dispatch_slot(&self, class: u16, token: u8) -> Option<(u16, u8)> {
        let mut platform = class;
        while platform < 0x8000 {
            platform = self.helper_parent(platform)?;
        }
        self.dispatch_slot(class, platform, token)
    }

    pub(super) fn helper_parent(&self, class: u16) -> Option<u16> {
        let [pkg, token] = class.to_be_bytes();
        if token == 33 && Some(pkg) == self.security_package {
            return Some(u16::from_be_bytes([pkg, 15]));
        }
        if token == 2 && self.cipher_class == Some(class - 1) {
            return self.cipher_class;
        }
        self.helper_parents
            .get(&class)
            .copied()
            .or_else(|| self.class_imports.get(&class)?.library_parent)
            .or_else(|| self.library_ancestry.as_ref()?.classes.get(&class).copied())
    }

    pub(crate) fn include_library_interfaces(&mut self) {
        // The verifier and snapshot tracer use this map for interface membership.
        // Library-owned implementations dispatch by virtual token in the defining package.
        let mut inherited = Vec::new();
        for &class in self.helper_parents.keys().chain(self.class_imports.keys()) {
            let hierarchy = core::iter::successors(Some(class), |id| self.helper_parent(*id));
            for ancestor in hierarchy {
                if let Some(definition) = self.class_imports.get(&ancestor) {
                    inherited.extend(
                        definition
                            .interface_slots
                            .keys()
                            .map(|&id| (Some(class), id)),
                    );
                }
            }
        }
        for entry in inherited {
            self.implementations.entry(entry).or_default();
        }
    }

    pub(super) fn library_interface_slots(
        &self,
        class: u16,
        interface: u16,
    ) -> Option<(u16, &[u8])> {
        core::iter::successors(Some(class), |id| self.helper_parent(*id)).find_map(|id| {
            self.class_imports
                .get(&id)?
                .interface_slots
                .get(&interface)
                .map(|slots| (id, slots.as_slice()))
        })
    }

    pub(crate) fn library_virtual(
        &self,
        class: u16,
        token: u8,
    ) -> Option<(u16, u8, &LibraryClass, &Shared<ScalarMethod>)> {
        let (mut class, mut token) = (class, token);
        loop {
            if let Some((definition, (method, _))) = self
                .class_imports
                .get(&class)
                .and_then(|d| Some((d.as_ref(), d.virtuals.get(&token)?)))
            {
                return Some((class, token, definition, method));
            }
            if let Some(map) = self.tokens(class) {
                token = map.parent_token(token)?;
            }
            class = self.helper_parent(class)?;
        }
    }

    pub(crate) fn gp_interface(&self, ty: FieldType, interface: u16) -> bool {
        interface == self.shareable
            || self.gp_registry_class.is_some_and(|id| {
                interface
                    == if ty == FieldType::GpSecureChannel {
                        id - 2
                    } else {
                        id
                    }
            })
    }

    pub(super) fn interface_ancestors(&self, id: u16) -> &[u16] {
        self.parents
            .get(&id)
            .or_else(|| self.library_ancestry.as_ref()?.interfaces.get(&id))
            .map_or(&[], Vec::as_slice)
    }

    pub(super) fn exception_class(&self, class: u16) -> Option<ExceptionClass> {
        let root = core::iter::successors(Some(class), |c| self.helper_parent(*c)).last()?;
        if let Some(imported) = self.class_imports.get(&root) {
            return ExceptionClass::java_lang(imported.lang_parent);
        }
        self.platform_exception_class(root)
    }

    // Match a platform class itself, without widening an application class to its ancestor.
    pub(super) fn platform_exception_class(&self, class: u16) -> Option<ExceptionClass> {
        if Some(class) == self.file_view_class.map(|id| id | 2) {
            return Some(ExceptionClass::UiccAccess);
        }
        if Some(class) == self.io_exception_class {
            return Some(ExceptionClass::Io);
        }
        let [package, token] = class.to_be_bytes();
        if Some(package) == self.suspend_resume_package && token == 2 {
            return Some(ExceptionClass::Suspend);
        }
        if Some(package) == self.uicc_system_package && token == 4 {
            return Some(ExceptionClass::UiccSystem);
        }
        if Some(package) == self.string_package && token == 0 {
            return Some(ExceptionClass::String);
        }
        if Some(package) == self.util_package && token == 1 {
            return Some(ExceptionClass::Util);
        }
        if Some(package) == self.tlv_package && token == 6 {
            return Some(ExceptionClass::Tlv);
        }
        if Some(package) == self.security_package && token == 12 {
            return Some(ExceptionClass::Crypto);
        }
        if Some(class) == self.admin_file_view_class.map(|c| c + 1) {
            return Some(ExceptionClass::UiccAdmin);
        }
        if Some(class) == self.duration_class.map(|c| c - 2) {
            return Some(ExceptionClass::DateTime);
        }
        if (Some(package) == self.toolkit_package && token == 13)
            || (Some(package) == self.sim_toolkit_package && token == 7)
        {
            return Some(ExceptionClass::Toolkit);
        }
        if Some(package) == self.framework {
            return ExceptionClass::framework(token);
        }
        if Some(package) == self.java_lang {
            return ExceptionClass::java_lang(token);
        }
        if self
            .suci_package
            .is_some_and(|p| class == u16::from_be_bytes([p, 1]))
        {
            Some(ExceptionClass::Suci)
        } else if Some(class) == self.service_exception_class {
            Some(ExceptionClass::Service)
        } else if self
            .geo_package
            .is_some_and(|p| class == u16::from_be_bytes([p, 3]))
        {
            Some(ExceptionClass::Geo)
        } else if Some(class) == self.sim_view_class.map(|id| id | 2) {
            Some(ExceptionClass::SimView)
        } else if Some(class) == self.remote_exception_class {
            Some(ExceptionClass::Remote)
        } else {
            None
        }
    }

    pub(crate) fn rmi_service_offset(&self, class: Option<u16>) -> Option<usize> {
        self.rmi_service_offsets.get(&class?).copied()
    }

    pub(super) fn is_file_view(&self, class: u16) -> bool {
        Some(class) == self.sim_view_class
            || Some(class) == self.sim_view_class.map(file_view::toolkit_context_class)
            || file_view::is_native(class, self.file_view_class)
            || file_view::is_native(class, self.admin_file_view_class)
    }

    // Only identity is shared for these native objects. Selection state,
    // keys and cipher buffers stay in the creating instance's traced heap.
    pub(crate) fn opaque_native(&self, class: Option<u16>) -> bool {
        class.is_some_and(|id| self.package_natives.contains(&id))
    }

    pub(crate) fn is_secret_key(&self, class: Option<u16>) -> bool {
        matches!(class.map(u16::to_be_bytes), Some([p, 10 | 20 | 23]) if Some(p) == self.security_package)
    }

    pub(crate) fn owns_private_bytes(&self, class: Option<u16>) -> bool {
        handler::is_native(class, self.toolkit_package)
            || self.is_secret_key(class)
            || class.is_some_and(|id| {
                self.geo_package
                    .is_some_and(|p| id == u16::from_be_bytes([p, 0]))
                    || self.is_file_view(id)
                    || Some(id) == self.duration_class
                    || Some(id) == self.counter_class
                    || Some(id) == self.cipher_class
            })
    }

    pub(super) fn common_helper(&self, a: u16, b: u16) -> Option<u16> {
        core::iter::successors(Some(a), |class| {
            let [package, token] = class.to_be_bytes();
            if (Some(package) == self.toolkit_package && token == 13)
                || (Some(package) == self.uicc_system_package && token == 4)
                || (Some(package) == self.suspend_resume_package && token == 2)
                || Some(*class) == self.file_view_class.map(|id| id | 2)
            {
                self.framework.map(|p| u16::from_be_bytes([p, 5]))
            } else if Some(*class) == self.io_exception_class {
                self.java_lang.map(|p| u16::from_be_bytes([p, 2]))
            } else if Some(*class) == self.remote_exception_class {
                self.io_exception_class
                    .or_else(|| self.java_lang.map(|p| u16::from_be_bytes([p, 2])))
            } else if Some(package) == self.java_lang && (2..=3).contains(&token) {
                Some(u16::from_be_bytes([package, token - 1]))
            } else if Some(package) == self.java_lang && token == 5 {
                Some(u16::from_be_bytes([package, 4]))
            } else if Some(package) == self.java_lang && (4..=11).contains(&token) {
                Some(u16::from_be_bytes([package, 3]))
            } else if Some(package) == self.framework && matches!(token, 4 | 5) {
                self.java_lang.map(|p| u16::from_be_bytes([p, token - 2]))
            } else if let Some(imported) = self.class_imports.get(class) {
                imported.library_parent.or_else(|| {
                    self.java_lang
                        .map(|p| u16::from_be_bytes([p, imported.lang_parent]))
                })
            } else {
                self.helper_parent(*class)
            }
        })
        .find(|&class| self.is_subclass(b, class))
    }

    pub(crate) fn is_subclass(&self, actual: u16, expected: u16) -> bool {
        let [package, token] = expected.to_be_bytes();
        if Some(expected) == self.io_exception_class
            || (Some(package) == self.java_lang && matches!(token, 1..=11))
            || (Some(package) == self.framework && matches!(token, 4 | 5))
        {
            let Some(bound) = self
                .exception_class(expected)
                .map(ExceptionClass::method_type)
            else {
                return false;
            };
            return self.exception_class(actual).is_some_and(|class| {
                class
                    .method_type()
                    .exception_ancestors()
                    .any(|ty| ty == bound)
            });
        }
        core::iter::successors(Some(actual), |class| self.helper_parent(*class))
            .any(|class| class == expected)
    }
}
