//! Link library methods in their defining CAP and bind class references for importing packages.
use super::{
    ArrayKind, Entry, ImportedFields, Imports, InterfaceTable, Invocation, LibraryFields, Linkage,
    MethodSignature, MethodType, Op, Program,
};
use crate::cap::{DescriptorType, FieldType, ImportedInterface, RuntimeParents};
use crate::{Error, Result, Shared};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec,
    vec::Vec,
};

#[derive(Default)]
pub(crate) struct LibraryDependencies {
    pub(crate) virtuals: BTreeMap<(u16, u8), MethodSignature>,
    pub(crate) constructors: BTreeMap<(u16, u8), MethodSignature>,
    pub(crate) protected_constructors: BTreeSet<(u16, u8)>,
    pub(crate) local_virtual_methods: Option<Shared<BTreeMap<(u8, u8), usize>>>,
    pub(crate) supers: BTreeMap<(u16, u8), (u16, Option<usize>, MethodSignature)>,
    pub(crate) allocations: BTreeMap<u16, usize>,
    pub(crate) fields: ImportedFields,
    pub(crate) bound_static_calls: BTreeSet<(u16, u8)>,
    pub(crate) methods: BTreeMap<(u16, u8), Shared<ScalarMethod>>,
}

#[derive(Clone, Default)]
pub(crate) struct LibraryClass {
    pub(crate) field_refs: Option<Shared<LibraryClassRefs>>,
    pub(crate) library_parent: Option<u16>,
    pub(crate) interface_slots: BTreeMap<u16, Vec<u8>>,
    pub(crate) inherited_slots: usize,
    /// Closest ancestor token in the java.lang export file.
    pub(crate) lang_parent: u8,
    pub(crate) hidden_fields: BTreeSet<u8>,
    pub(crate) final_fields: BTreeSet<u8>,
    pub(crate) protected_fields: BTreeSet<u8>,
    pub(crate) protected_statics: BTreeSet<u8>,
    pub(crate) protected_static_fields: BTreeSet<u8>,
    pub(crate) protected_virtuals: BTreeSet<u8>,
    pub(crate) protected_constructors: BTreeSet<u8>,
    pub(crate) fields: Vec<FieldType>,
    pub(crate) final_class: bool,
    pub(crate) abstract_class: bool,
    pub(crate) public_slots: u8,
    pub(crate) cap22_slots: u8,
    pub(crate) equals_slot: Option<u8>,
    pub(crate) token_map: super::VirtualTokens,
    /// Constructors are exported in the static-method token namespace.
    /// None represents an initializer that only calls its java.lang superclass constructor.
    pub(crate) constructors: BTreeMap<u8, Option<Shared<ScalarMethod>>>,
    /// Public virtual method token to implementation and ACC_FINAL.
    pub(crate) virtuals: BTreeMap<u8, (Shared<ScalarMethod>, bool)>,
}

#[derive(Default)]
pub(crate) struct LibraryMethodBody<'a> {
    pub(crate) code: &'a [u8],
    pub(crate) offset: usize,
    pub(crate) handlers: &'a [[u8; 8]],
}

#[derive(Default)]
pub(crate) struct LibraryFieldLayout<'a> {
    pub(crate) framework: Option<u8>,
    pub(crate) resources: Option<Shared<super::ResourceDirectory>>,
    pub(crate) library_dependencies: Option<&'a LibraryDependencies>,
    pub(crate) imported_classes: Option<&'a BTreeMap<u16, Shared<LibraryClass>>>,
    pub(crate) ancestry: Option<Shared<RuntimeParents>>,
    pub(crate) java_lang: u8,
    pub(crate) java_io: Option<u8>,
    pub(crate) external_classes: &'a [u16],
    pub(crate) external_interfaces: &'a [ImportedInterface],
    pub(crate) lang_parent: u8,
    pub(crate) library_parent: Option<u16>,
    pub(crate) inherited_slots: usize,
    pub(crate) owner: u16,
    pub(crate) statics: Option<&'a Shared<LibraryFields>>,
    pub(crate) instance: &'a [FieldType],
    pub(crate) interface_ids: &'a [u16],
}

/// Translate a defining CAP's class offsets and import tokens into consumer references.
#[derive(Clone, Default)]
pub(crate) struct LibraryClassRefs {
    pub(crate) tokens: Shared<BTreeMap<u16, u8>>,
    pub(crate) imports: BTreeMap<u8, u8>,
    pub(crate) package: u8,
}

impl LibraryClassRefs {
    pub(crate) fn reference(&self, offset: u16) -> Option<u16> {
        let [package, token] = offset.to_be_bytes();
        if package & 0x80 != 0 {
            return self
                .imports
                .get(&package)
                .map(|&consumer| u16::from_be_bytes([consumer, token]));
        }
        self.tokens
            .get(&offset)
            .map(|&token| u16::from_be_bytes([self.package, token]))
    }

    pub(super) fn relocate_field(&self, ty: FieldType) -> FieldType {
        match ty {
            FieldType::Helper(offset) => {
                self.reference(offset).map(FieldType::Helper).unwrap_or(ty)
            }
            FieldType::Interface(offset) => self
                .reference(offset)
                .map(FieldType::Interface)
                .unwrap_or(ty),
            FieldType::TypedArray(offset) => self
                .reference(offset)
                .map(FieldType::TypedArray)
                .unwrap_or(ty),
            _ => ty,
        }
    }

    pub(crate) fn relocate(&self, ty: MethodType) -> MethodType {
        match ty {
            MethodType::TypedArray(offset) => self
                .reference(offset)
                .map(MethodType::TypedArray)
                .unwrap_or(ty),
            MethodType::Interface(offset) => self
                .reference(offset)
                .map(MethodType::Interface)
                .unwrap_or(ty),
            MethodType::Helper(offset) => {
                self.reference(offset).map(MethodType::Helper).unwrap_or(ty)
            }
            _ => ty,
        }
    }
}

/// Linked in its defining CAP. Array references use the caller’s execution heap.
#[derive(Clone)]
pub(crate) struct ScalarMethod {
    pub(crate) class_refs: Option<Shared<LibraryClassRefs>>,
    pub(crate) descriptor: Vec<DescriptorType>,
    pub(crate) signature: MethodSignature,
    pub(crate) programs: Shared<[Program]>,
    pub(crate) entry: usize,
}

impl Program {
    /// Library overrides use the same receiver and peer-call machinery as local equals methods.
    pub(crate) fn library_equals(
        method: Shared<ScalarMethod>,
        interfaces: Shared<InterfaceTable>,
    ) -> Self {
        let peer_callable = method.programs[method.entry].peer_callable;
        Self {
            interfaces,
            handlers: Vec::new(),
            internal_methods: Default::default(),
            arguments: 2,
            ops: vec![
                Op::Load(0, true),
                Op::Load(1, true),
                Op::InvokeLibrary(method),
                Op::Return(Some(MethodType::Short)),
            ],
            peer_callable,
            switches: Vec::new(),
            locals: 2,
            stack: 2,
        }
    }
}

impl LibraryClass {
    pub(crate) fn imported(
        class: &Shared<Self>,
        binding: &Shared<LibraryClassRefs>,
    ) -> Shared<Self> {
        if class.interface_slots.is_empty()
            && class.library_parent.is_none()
            && class.field_refs.is_none()
            && class
                .constructors
                .values()
                .flatten()
                .chain(class.virtuals.values().map(|v| &v.0))
                .all(|method| method.class_refs.is_none())
        {
            return class.clone();
        }
        let mut bound = (**class).clone();
        bound.interface_slots = class
            .interface_slots
            .iter()
            .filter_map(|(id, slots)| binding.reference(*id).map(|bound| (bound, slots.clone())))
            .collect();
        bound.library_parent = class
            .library_parent
            .and_then(|parent| binding.reference(parent));
        if let Some(refs) = &mut bound.field_refs {
            *refs = binding.clone();
            for ty in &mut bound.fields {
                *ty = refs.relocate_field(*ty);
            }
        }
        for method in bound
            .constructors
            .values_mut()
            .flatten()
            .chain(bound.virtuals.values_mut().map(|v| &mut v.0))
        {
            *method = ScalarMethod::imported(method, binding);
        }
        Shared::new(bound)
    }
}

fn needs_class_binding(ty: &MethodType) -> bool {
    matches!(
        ty,
        MethodType::Helper(_) | MethodType::Interface(_) | MethodType::TypedArray(_)
    )
}

impl ScalarMethod {
    /// A transitive library need not appear in the applet's import table. Check
    /// the reachable local call graph before using a method without that binding.
    pub(crate) fn callable_without_class_binding(&self) -> bool {
        let mut visited = vec![false; self.programs.len()];
        let mut pending = vec![self.entry];
        while let Some(index) = pending.pop() {
            let Some(seen) = visited.get_mut(index) else {
                return false;
            };
            if core::mem::replace(seen, true) {
                continue;
            }
            let program = &self.programs[index];
            if program
                .handlers
                .iter()
                .any(|handler| needs_class_binding(&handler.exception))
            {
                return false;
            }
            for op in &program.ops {
                match op {
                    Op::InvokeInternal(target, signature) => {
                        if signature.arguments.iter().any(needs_class_binding)
                            || signature.result.as_ref().is_some_and(needs_class_binding)
                        {
                            return false;
                        }
                        pending.push(*target);
                    }
                    Op::NewHelper { .. }
                    | Op::ConstructDependency(..)
                    | Op::InvokeDependencyStatic(..)
                    | Op::InvokeDependencySuper(..)
                    | Op::InvokeDependencyVirtual(..)
                    | Op::NewReferenceArray(_)
                    | Op::ConstructEmptyHelper(_)
                    | Op::DelegateLibraryConstructor { .. }
                    | Op::Field { .. } => return false,
                    Op::TypeCheck { target, .. } if needs_class_binding(target) => return false,
                    Op::Return(Some(ty)) if needs_class_binding(ty) => return false,
                    // InvokeLibrary installs the callee's own frame binding.
                    _ => (),
                }
            }
        }
        true
    }

    pub(crate) fn imported(
        method: &Shared<Self>,
        binding: &Shared<LibraryClassRefs>,
    ) -> Shared<Self> {
        if method.class_refs.is_none() {
            return method.clone();
        }
        let mut bound = (**method).clone();
        bound.signature.arguments = bound
            .signature
            .arguments
            .iter()
            .copied()
            .map(|ty| binding.relocate(ty))
            .collect();
        bound.signature.result = bound.signature.result.map(|ty| binding.relocate(ty));
        bound.class_refs = Some(binding.clone());
        Shared::new(bound)
    }

    /// Compare references after translating both package tokens and local class offsets.
    pub(crate) fn matches_descriptor(
        &self,
        consumer: &[DescriptorType],
        java_lang: Option<u8>,
    ) -> bool {
        use crate::cap::DescriptorType::{Primitive, Reference};
        self.descriptor.len() == consumer.len()
            && self
                .descriptor
                .iter()
                .zip(consumer)
                .all(|(provider, client)| match (*provider, *client) {
                    (Primitive(lhs), Primitive(rhs)) => lhs == rhs,
                    (
                        Reference {
                            array: lhs,
                            class: provider,
                        },
                        Reference { array: rhs, class },
                    ) => {
                        let expected = match &self.class_refs {
                            Some(refs) => refs.reference(provider),
                            // Single-import libraries without typed exports can only expose Object.
                            None if provider == 0x8000 => {
                                java_lang.map(|p| u16::from_be_bytes([p, 0]))
                            }
                            None => None,
                        };
                        lhs == rhs && expected == Some(class)
                    }
                    _ => false,
                })
    }

    pub(crate) fn method_type(
        ty: &DescriptorType,
        scalar_int: bool,
        java_lang: u8,
        local_types: Option<&BTreeMap<u16, MethodType>>,
    ) -> Result<MethodType> {
        use crate::cap::DescriptorType::{Primitive, Reference};
        match ty {
            Primitive(2..=4) => Ok(MethodType::Short),
            Primitive(5) if scalar_int => Ok(MethodType::Int),
            Reference {
                array: false,
                class,
            } if *class == u16::from_be_bytes([java_lang, 0]) => Ok(MethodType::Object),
            Reference { array: true, class } if *class == u16::from_be_bytes([java_lang, 0]) => {
                Ok(MethodType::ObjectArray)
            }
            Reference {
                array: false,
                class,
            } if class.to_be_bytes()[0] == java_lang => Err(Error::Unsupported),
            Reference { array, class } => {
                let component = local_types
                    .and_then(|types| types.get(class))
                    .copied()
                    .ok_or(Error::Unsupported)?;
                Ok(if *array {
                    MethodType::TypedArray(*class)
                } else {
                    component
                })
            }
            Primitive(10) => Ok(MethodType::BooleanArray),
            Primitive(11) => Ok(MethodType::Buffer),
            Primitive(12) => Ok(MethodType::ShortArray),
            Primitive(13) if scalar_int => Ok(MethodType::IntArray),
            _ => Err(Error::Unsupported),
        }
    }

    pub(crate) fn signature(
        descriptor: &[DescriptorType],
        scalar_int: bool,
        java_lang: u8,
        local_types: Option<&BTreeMap<u16, MethodType>>,
    ) -> Result<MethodSignature> {
        use crate::cap::DescriptorType::Primitive;
        let method_type = |ty| Self::method_type(ty, scalar_int, java_lang, local_types);
        let (result, arguments) = descriptor.split_last().ok_or(Error::Encoding)?;
        Ok(MethodSignature {
            invocation: Invocation::Static,
            arguments: arguments
                .iter()
                .map(method_type)
                .collect::<Result<Vec<_>>>()?
                .into(),
            result: (result != &Primitive(1))
                .then(|| method_type(result))
                .transpose()?,
        })
    }

    pub(crate) fn link_program(
        signature: &MethodSignature,
        body: LibraryMethodBody<'_>,
        scalar_int: bool,
        pool: &[[u8; 4]],
        methods: &[(usize, MethodSignature)],
        fields: LibraryFieldLayout<'_>,
        reference: impl FnMut(usize, usize) -> Result<()>,
    ) -> Result<Program> {
        let LibraryFieldLayout {
            framework,
            resources,
            library_dependencies,
            imported_classes,
            ancestry,
            lang_parent,
            library_parent,
            inherited_slots,
            java_lang,
            java_io,
            external_classes,
            external_interfaces,
            owner,
            statics: image,
            instance,
            interface_ids,
        } = fields;
        let constructor = matches!(signature.invocation, Invocation::HelperConstructor(_));
        let object_method = signature.uses_object_references()
            || image.is_some_and(|fields| {
                fields
                    .fields
                    .iter()
                    .any(|(_, ty)| *ty == FieldType::ObjectArray)
            });
        let mut interfaces = InterfaceTable {
            library_resources: resources,
            local_virtual_methods: library_dependencies
                .and_then(|deps| deps.local_virtual_methods.clone()),
            ..Default::default()
        };
        if let Some(parent) = library_parent {
            interfaces.helper_parents.insert(owner, parent);
        } else if lang_parent != 0 {
            interfaces.java_lang = Some(java_lang);
            interfaces
                .helper_parents
                .insert(owner, u16::from_be_bytes([java_lang, lang_parent]));
        }
        // A method can allocate an imported component array and return it as Object.
        let signature_arrays = signature
            .arguments
            .iter()
            .chain(signature.result.iter())
            .filter_map(|ty| {
                if let MethodType::TypedArray(id) = *ty {
                    Some(id)
                } else {
                    None
                }
            });
        let imported_components = pool.iter().filter_map(|entry| {
            let &[1, package, token, 0] = entry else {
                return None;
            };
            let id = u16::from_be_bytes([package, token]);
            (external_classes.binary_search(&id).is_ok()
                || ImportedInterface::find(external_interfaces, id).is_some()
                || (ancestry.is_some()
                    && (package < 0x80 || (package == java_lang && (1..=11).contains(&token)))))
            .then_some(id)
        });
        let field_components = image
            .into_iter()
            .flat_map(|image| &image.fields)
            .filter_map(|&(_, ty)| match ty {
                FieldType::TypedArray(class) => Some(class),
                _ => None,
            });
        for class in signature_arrays
            .chain(imported_components)
            .chain(field_components)
        {
            let component = if interface_ids.binary_search(&class).is_ok()
                || ImportedInterface::find(external_interfaces, class).is_some()
            {
                MethodType::Interface(class)
            } else {
                MethodType::Helper(class)
            };
            interfaces.array_components.insert(class, component);
        }
        let has_ancestry = ancestry.is_some();
        if has_ancestry {
            interfaces.java_lang = Some(java_lang);
            interfaces.library_ancestry = ancestry;
        }
        let typed_arrays = !interfaces.array_components.is_empty();
        let mut helper_fields = BTreeMap::new();
        if let Some(classes) = imported_classes {
            interfaces.class_imports.clone_from(classes);
            for (&id, class) in classes {
                interfaces
                    .helper_field_ranges
                    .insert(id, class.inherited_slots..class.fields.len());
                helper_fields.insert(id, class.fields.clone());
            }
        }
        let class_method = signature.invocation != Invocation::Static
            && matches!(signature.arguments.first(),Some(MethodType::Helper(id)) if *id == owner)
            || signature
                .arguments
                .iter()
                .skip(usize::from(signature.invocation != Invocation::Static))
                .chain(signature.result.iter())
                .any(needs_class_binding);
        let (class_offset, field_types) = match signature.invocation {
            _ if constructor || class_method || library_parent.is_some() => {
                helper_fields.insert(owner, instance.to_vec());
                interfaces
                    .helper_field_ranges
                    .insert(owner, inherited_slots..instance.len());
                (u16::MAX, Some(instance))
            }
            Invocation::HelperVirtual(owner, _) => (owner, Some(instance)),
            _ => (0, None),
        };
        interfaces.include_library_interfaces();
        let mut program = Program::link_with_locations(
            Entry::Method(signature.clone()),
            body.code,
            &Linkage {
                declaring_class: Some(owner),
                interfaces: &Shared::new(interfaces),
                helper_fields: &helper_fields,
                pool,
                imports: Imports {
                    framework: framework.unwrap_or(0),
                    library_dependencies,
                    java_io,
                    java_lang: (has_ancestry
                        || constructor
                        || object_method
                        || !body.handlers.is_empty())
                    .then_some(java_lang),
                    external_classes,
                    external_interfaces,
                    scalar_int,
                    interfaces: interface_ids,
                    ..Default::default()
                },
                class_offset,
                field_count: u8::try_from(instance.len()).map_err(|_| Error::Encoding)?,
                field_types,
                static_fields: image.map_or(&[], |i| i.fields.as_slice()),
                internal_methods: methods,
                constructor_offset: None,
            },
            body.offset,
            body.handlers,
            reference,
        )?;
        if let Some(image) = image {
            // The verifier checks widths against the library layout. Bind each
            // verified slot to that image before publishing a callable method.
            for op in &mut program.ops {
                let (index, write) = match *op {
                    Op::StaticInt { high, write, .. } => (high, write),
                    Op::StaticField {
                        ty, write: true, ..
                    } if ty.reference() && !ty.ordinary_object() && ty.array_kind().is_none() => {
                        return Err(Error::Unsupported)
                    }
                    Op::StaticField { index, write, .. } => (index, write),
                    _ => continue,
                };
                *op = Op::LibraryField {
                    field: super::BoundLibraryField::local(image, index),
                    write,
                };
            }
        }
        let virtual_method = matches!(signature.invocation, Invocation::HelperVirtual(..));
        let has_handlers = !body.handlers.is_empty();
        let class_fields = class_method || library_parent.is_some();
        let supported = |op: &Op| match op {
            Op::NewReferenceArray(_)
            | Op::TypeCheck {
                target: MethodType::TypedArray(_),
                ..
            } => typed_arrays,
            Op::TypeCheck {
                target: MethodType::Helper(class),
                ..
            } => library_dependencies.is_some_and(|deps| deps.allocations.contains_key(class)),
            Op::ArrayWord {
                kind: ArrayKind::Reference,
                ..
            }
            | Op::NewArray {
                kind: ArrayKind::Reference,
                transient: false,
            } => object_method || typed_arrays,
            Op::TypeCheck {
                target:
                    MethodType::BooleanArray
                    | MethodType::Buffer
                    | MethodType::ShortArray
                    | MethodType::IntArray
                    | MethodType::ObjectArray
                    | MethodType::Object,
                ..
            } => true,
            Op::Throw => has_handlers,
            Op::Field {
                owner: MethodType::Helper(_),
                ..
            } => class_fields || constructor,
            Op::Field {
                owner: MethodType::This,
                implicit,
                ..
            } => *implicit || virtual_method,
            Op::ConstructObject | Op::ConstructEmptyHelper(_) => constructor,
            Op::ArrayLength
            | Op::ByteLoad
            | Op::ByteStore
            | Op::ArrayWord {
                kind: ArrayKind::Short | ArrayKind::Int,
                ..
            }
            | Op::NewArray {
                transient: false,
                kind: ArrayKind::Boolean | ArrayKind::Byte | ArrayKind::Short | ArrayKind::Int,
            }
            | Op::Null
            | Op::Push(_)
            | Op::Integer(_)
            | Op::Load(..)
            | Op::Store(..)
            | Op::Stack(_)
            | Op::Binary(_)
            | Op::Negate
            | Op::Increment(..)
            | Op::Switch(_)
            | Op::Narrow
            | Op::Resource(_)
            | Op::LibraryField { .. }
            | Op::InvokeLibrary(_)
            | Op::InvokeDependencyStatic(..)
            | Op::NewHelper { .. }
            | Op::ConstructDependency(..)
            | Op::InvokeDependencySuper(..)
            | Op::InvokeDependencyVirtual(..)
            | Op::InvokeInternal(..)
            | Op::Jump(_)
            | Op::Test(..)
            | Op::Return(_) => true,
            _ => false,
        };
        if !program.ops.iter().all(supported) {
            return Err(Error::Unsupported);
        }
        // The verifier used the provider's field layout. The caller holds the
        // actual instance on its object heap, including for a local subclass.
        for op in &mut program.ops {
            if let Op::Field { owner, .. } = op {
                if !class_fields {
                    *owner = MethodType::Object;
                }
            } else if let Op::InvokeInternal(target, sig) = op {
                if matches!(sig.invocation, Invocation::HelperConstructor(_)) {
                    *op = Op::DelegateLibraryConstructor {
                        target: *target,
                        arguments: sig.arguments.len(),
                    };
                }
            }
        }
        Ok(program)
    }
}
